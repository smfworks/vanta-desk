//! SQLite WAL write-ahead action journal and SHA-256 hash-chained audit log.

use std::path::Path;

use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use vanta_desk_protocol::{
    AuditEvent, AuditEventType, AuditOutcome, AuditPlane, Plane, ReconciliationEffect,
    canonical_json, sha256_hex,
};

/// Genesis `prev_hash` for the first entry in an audit chain (64 hex zeroes).
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Errors returned by the action journal and audit log.
#[derive(Debug, Error)]
pub enum JournalError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("idempotency conflict for action_id '{action_id}': args hash mismatch")]
    IdempotencyConflict { action_id: String },
    #[error("action '{action_id}' not found in journal")]
    NotFound { action_id: String },
    #[error("action '{action_id}' is in state '{state:?}', expected uncertain")]
    InvalidStateTransition {
        action_id: String,
        state: JournalStatus,
    },
    #[error("audit chain tampered at row {row_id}: {reason}")]
    AuditChainTampered { row_id: i64, reason: String },
}

/// Persisted lifecycle state of an action in the write-ahead journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JournalStatus {
    Planned,
    InFlight,
    Succeeded,
    Failed,
    Denied,
    AwaitingApproval,
    RejectedStale,
    Uncertain,
    Reconciled,
    Stopped,
}

impl JournalStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::InFlight => "in_flight",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Denied => "denied",
            Self::AwaitingApproval => "awaiting_approval",
            Self::RejectedStale => "rejected_stale",
            Self::Uncertain => "uncertain",
            Self::Reconciled => "reconciled",
            Self::Stopped => "stopped",
        }
    }

    fn parse(s: &str) -> Self {
        match s {
            "planned" => Self::Planned,
            "in_flight" => Self::InFlight,
            "succeeded" => Self::Succeeded,
            "failed" => Self::Failed,
            "denied" => Self::Denied,
            "awaiting_approval" => Self::AwaitingApproval,
            "rejected_stale" => Self::RejectedStale,
            "uncertain" => Self::Uncertain,
            "reconciled" => Self::Reconciled,
            "stopped" => Self::Stopped,
            _ => Self::Uncertain,
        }
    }
}

/// Input required to record an action intent before dispatch.
#[derive(Debug, Clone)]
pub struct ActionIntent {
    pub action_id: String,
    pub session_id: String,
    pub plane: Plane,
    pub action_type: String,
    pub observation_id: Option<String>,
    pub args_sha256: String,
    pub reason: Option<String>,
}

/// Persisted action journal row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalEntry {
    pub action_id: String,
    pub session_id: String,
    pub plane: String,
    pub action_type: String,
    pub observation_id: Option<String>,
    pub args_sha256: String,
    pub reason: Option<String>,
    pub status: JournalStatus,
    pub result_json: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// Input for appending a new event to the hash-chained audit log.
#[derive(Debug, Clone)]
pub struct NewAuditEvent {
    pub session_id: String,
    pub caller: String,
    pub bot_id: Option<String>,
    pub event_type: AuditEventType,
    pub plane: Option<AuditPlane>,
    pub action_type: Option<String>,
    pub scope: Option<String>,
    pub outcome: AuditOutcome,
    pub code: Option<String>,
    pub reason: Option<String>,
    pub action_id: Option<String>,
    pub observation_id: Option<String>,
    pub args_sha256: Option<String>,
    pub evidence_sha256: Option<String>,
}

/// Summary returned by `ActionJournal::verify_audit_chain`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainVerification {
    pub verified_count: usize,
    pub head_hash: String,
}

/// SQLite-backed write-ahead action journal and tamper-evident audit chain.
pub struct ActionJournal {
    conn: Connection,
}

impl ActionJournal {
    /// Opens or creates a persistent SQLite journal at `path` in WAL mode.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, JournalError> {
        let conn = Connection::open(path)?;
        let journal = Self { conn };
        journal.init_schema(true)?;
        Ok(journal)
    }

    /// Opens an in-memory SQLite journal (useful for unit tests and conformance runs).
    pub fn open_in_memory() -> Result<Self, JournalError> {
        let conn = Connection::open_in_memory()?;
        let journal = Self { conn };
        journal.init_schema(false)?;
        Ok(journal)
    }

    fn init_schema(&self, enable_wal: bool) -> Result<(), JournalError> {
        if enable_wal {
            self.conn.pragma_update(None, "journal_mode", "WAL")?;
            self.conn.pragma_update(None, "synchronous", "FULL")?;
        }
        self.conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS action_journal (
                action_id      TEXT PRIMARY KEY,
                session_id     TEXT NOT NULL,
                plane          TEXT NOT NULL,
                action_type    TEXT NOT NULL,
                observation_id TEXT,
                args_sha256    TEXT NOT NULL,
                reason         TEXT,
                status         TEXT NOT NULL,
                result_json    TEXT,
                created_at     TEXT NOT NULL,
                updated_at     TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_action_journal_status
                ON action_journal(status);

            CREATE TABLE IF NOT EXISTS audit_events (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp       TEXT NOT NULL,
                session_id      TEXT NOT NULL,
                caller          TEXT NOT NULL,
                bot_id          TEXT,
                event_type      TEXT NOT NULL,
                plane           TEXT,
                action_type     TEXT,
                scope           TEXT,
                outcome         TEXT NOT NULL,
                code            TEXT,
                reason          TEXT,
                action_id       TEXT,
                observation_id  TEXT,
                args_sha256     TEXT,
                evidence_sha256 TEXT,
                prev_hash       TEXT NOT NULL,
                entry_hash      TEXT NOT NULL
            );
            "#,
        )?;
        Ok(())
    }

    /// Commits an action intent to the write-ahead journal as `in_flight` before dispatching.
    ///
    /// Enforces idempotency on `action_id`:
    /// - If `action_id` does not exist, inserts `in_flight` and returns the new entry.
    /// - If `action_id` exists with the same `args_sha256`, returns the existing entry.
    /// - If `action_id` exists with a different `args_sha256`, returns `IdempotencyConflict`.
    pub fn record_intent(&self, intent: &ActionIntent) -> Result<JournalEntry, JournalError> {
        if let Some(existing) = self.get_entry(&intent.action_id)? {
            if existing.args_sha256 != intent.args_sha256 {
                return Err(JournalError::IdempotencyConflict {
                    action_id: intent.action_id.clone(),
                });
            }
            return Ok(existing);
        }

        let now = Utc::now().to_rfc3339();
        let plane = serde_json::to_string(&intent.plane)?;
        let plane_trimmed = plane.trim_matches('"');

        self.conn.execute(
            r#"
            INSERT INTO action_journal (
                action_id, session_id, plane, action_type, observation_id,
                args_sha256, reason, status, result_json, created_at, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, ?9, ?9)
            "#,
            params![
                intent.action_id,
                intent.session_id,
                plane_trimmed,
                intent.action_type,
                intent.observation_id,
                intent.args_sha256,
                intent.reason,
                JournalStatus::InFlight.as_str(),
                now,
            ],
        )?;

        self.get_entry(&intent.action_id)?
            .ok_or_else(|| JournalError::NotFound {
                action_id: intent.action_id.clone(),
            })
    }

    /// Updates a journaled action to its terminal state and stores the serialized result.
    pub fn record_result(
        &self,
        action_id: &str,
        status: JournalStatus,
        result_json: Option<&str>,
    ) -> Result<JournalEntry, JournalError> {
        let now = Utc::now().to_rfc3339();
        let changed = self.conn.execute(
            r#"
            UPDATE action_journal
            SET status = ?1, result_json = ?2, updated_at = ?3
            WHERE action_id = ?4
            "#,
            params![status.as_str(), result_json, now, action_id],
        )?;
        if changed == 0 {
            return Err(JournalError::NotFound {
                action_id: action_id.to_string(),
            });
        }
        self.get_entry(action_id)?
            .ok_or_else(|| JournalError::NotFound {
                action_id: action_id.to_string(),
            })
    }

    /// Transitions all `in_flight` rows to `uncertain` on daemon startup/recovery.
    ///
    /// Returns the list of recovered `action_id`s so callers verify via fresh observation
    /// instead of blindly replaying side effects.
    pub fn mark_uncertain_on_recovery(&self) -> Result<Vec<String>, JournalError> {
        let in_flight: Vec<String> = self
            .list_by_status(JournalStatus::InFlight)?
            .into_iter()
            .map(|e| e.action_id)
            .collect();

        if !in_flight.is_empty() {
            let now = Utc::now().to_rfc3339();
            self.conn.execute(
                r#"
                UPDATE action_journal
                SET status = ?1, updated_at = ?2
                WHERE status = ?3
                "#,
                params![
                    JournalStatus::Uncertain.as_str(),
                    now,
                    JournalStatus::InFlight.as_str(),
                ],
            )?;
        }

        Ok(in_flight)
    }

    /// Reconciles an `uncertain` action once fresh observational evidence determines its effect.
    pub fn reconcile_uncertain(
        &self,
        action_id: &str,
        effect: ReconciliationEffect,
        evidence_observation_ids: &[String],
    ) -> Result<JournalEntry, JournalError> {
        let entry = self
            .get_entry(action_id)?
            .ok_or_else(|| JournalError::NotFound {
                action_id: action_id.to_string(),
            })?;
        if entry.status != JournalStatus::Uncertain {
            return Err(JournalError::InvalidStateTransition {
                action_id: action_id.to_string(),
                state: entry.status,
            });
        }
        let payload = serde_json::json!({
            "effect": effect,
            "evidence_observation_ids": evidence_observation_ids,
        });
        self.record_result(
            action_id,
            JournalStatus::Reconciled,
            Some(&payload.to_string()),
        )
    }

    /// Fetches a single journal entry by `action_id`.
    pub fn get_entry(&self, action_id: &str) -> Result<Option<JournalEntry>, JournalError> {
        let mut stmt = self.conn.prepare(
            r#"
            SELECT action_id, session_id, plane, action_type, observation_id,
                   args_sha256, reason, status, result_json, created_at, updated_at
            FROM action_journal
            WHERE action_id = ?1
            "#,
        )?;
        stmt.query_row(params![action_id], row_to_journal_entry)
            .optional()
            .map_err(JournalError::from)
    }

    /// Lists all journal entries currently in `status`.
    pub fn list_by_status(&self, status: JournalStatus) -> Result<Vec<JournalEntry>, JournalError> {
        let mut stmt = self.conn.prepare(
            r#"
            SELECT action_id, session_id, plane, action_type, observation_id,
                   args_sha256, reason, status, result_json, created_at, updated_at
            FROM action_journal
            WHERE status = ?1
            ORDER BY created_at ASC
            "#,
        )?;
        let rows = stmt.query_map(params![status.as_str()], row_to_journal_entry)?;
        let mut entries = Vec::new();
        for row in rows {
            entries.push(row?);
        }
        Ok(entries)
    }

    /// Appends a new event to the SHA-256 hash-chained audit log.
    pub fn append_audit_event(&self, input: &NewAuditEvent) -> Result<AuditEvent, JournalError> {
        let prev_hash: String = self
            .conn
            .query_row(
                "SELECT entry_hash FROM audit_events ORDER BY id DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or_else(|| GENESIS_HASH.to_string());

        let timestamp = Utc::now();
        let timestamp_str = timestamp.to_rfc3339();
        let event_type_str = serde_json::to_string(&input.event_type)?;
        let event_type_clean = event_type_str.trim_matches('"').to_string();
        let plane_clean = input
            .plane
            .map(|p| serde_json::to_string(&p).map(|s| s.trim_matches('"').to_string()))
            .transpose()?;
        let outcome_str = serde_json::to_string(&input.outcome)?;
        let outcome_clean = outcome_str.trim_matches('"').to_string();

        let entry_hash = compute_audit_hash(
            &timestamp_str,
            &input.session_id,
            &input.caller,
            input.bot_id.as_deref(),
            &event_type_clean,
            plane_clean.as_deref(),
            input.action_type.as_deref(),
            input.scope.as_deref(),
            &outcome_clean,
            input.code.as_deref(),
            input.reason.as_deref(),
            input.action_id.as_deref(),
            input.observation_id.as_deref(),
            input.args_sha256.as_deref(),
            input.evidence_sha256.as_deref(),
            &prev_hash,
        );

        self.conn.execute(
            r#"
            INSERT INTO audit_events (
                timestamp, session_id, caller, bot_id, event_type, plane,
                action_type, scope, outcome, code, reason, action_id,
                observation_id, args_sha256, evidence_sha256, prev_hash, entry_hash
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6,
                ?7, ?8, ?9, ?10, ?11, ?12,
                ?13, ?14, ?15, ?16, ?17
            )
            "#,
            params![
                timestamp_str,
                input.session_id,
                input.caller,
                input.bot_id,
                event_type_clean,
                plane_clean,
                input.action_type,
                input.scope,
                outcome_clean,
                input.code,
                input.reason,
                input.action_id,
                input.observation_id,
                input.args_sha256,
                input.evidence_sha256,
                prev_hash,
                entry_hash,
            ],
        )?;

        let id = self.conn.last_insert_rowid();

        Ok(AuditEvent {
            id,
            timestamp,
            session_id: input.session_id.clone(),
            caller: input.caller.clone(),
            bot_id: input.bot_id.clone(),
            event_type: input.event_type,
            plane: input.plane,
            action_type: input.action_type.clone(),
            scope: input.scope.clone(),
            outcome: input.outcome,
            code: input.code.clone(),
            reason: input.reason.clone(),
            action_id: input.action_id.clone(),
            observation_id: input.observation_id.clone(),
            args_sha256: input.args_sha256.clone(),
            evidence_sha256: input.evidence_sha256.clone(),
            prev_hash,
            entry_hash,
        })
    }

    /// Verifies the entire SHA-256 hash chain from genesis to head.
    pub fn verify_audit_chain(&self) -> Result<ChainVerification, JournalError> {
        let mut stmt = self.conn.prepare(
            r#"
            SELECT id, timestamp, session_id, caller, bot_id, event_type, plane,
                   action_type, scope, outcome, code, reason, action_id,
                   observation_id, args_sha256, evidence_sha256, prev_hash, entry_hash
            FROM audit_events
            ORDER BY id ASC
            "#,
        )?;

        let mut rows = stmt.query([])?;
        let mut expected_prev = GENESIS_HASH.to_string();
        let mut expected_id: i64 = 1;
        let mut count: usize = 0;

        while let Some(row) = rows.next()? {
            let id: i64 = row.get(0)?;
            let timestamp: String = row.get(1)?;
            let session_id: String = row.get(2)?;
            let caller: String = row.get(3)?;
            let bot_id: Option<String> = row.get(4)?;
            let event_type: String = row.get(5)?;
            let plane: Option<String> = row.get(6)?;
            let action_type: Option<String> = row.get(7)?;
            let scope: Option<String> = row.get(8)?;
            let outcome: String = row.get(9)?;
            let code: Option<String> = row.get(10)?;
            let reason: Option<String> = row.get(11)?;
            let action_id: Option<String> = row.get(12)?;
            let observation_id: Option<String> = row.get(13)?;
            let args_sha256: Option<String> = row.get(14)?;
            let evidence_sha256: Option<String> = row.get(15)?;
            let prev_hash: String = row.get(16)?;
            let stored_hash: String = row.get(17)?;

            if id != expected_id {
                return Err(JournalError::AuditChainTampered {
                    row_id: id,
                    reason: format!("non-contiguous audit id: expected {expected_id}, got {id}"),
                });
            }

            if prev_hash != expected_prev {
                return Err(JournalError::AuditChainTampered {
                    row_id: id,
                    reason: format!(
                        "prev_hash mismatch: expected {expected_prev}, got {prev_hash}"
                    ),
                });
            }

            let recomputed = compute_audit_hash(
                &timestamp,
                &session_id,
                &caller,
                bot_id.as_deref(),
                &event_type,
                plane.as_deref(),
                action_type.as_deref(),
                scope.as_deref(),
                &outcome,
                code.as_deref(),
                reason.as_deref(),
                action_id.as_deref(),
                observation_id.as_deref(),
                args_sha256.as_deref(),
                evidence_sha256.as_deref(),
                &prev_hash,
            );

            if recomputed != stored_hash {
                return Err(JournalError::AuditChainTampered {
                    row_id: id,
                    reason: "entry_hash does not match recomputed SHA-256".to_string(),
                });
            }

            // Validate timestamp parses as RFC3339
            if DateTime::parse_from_rfc3339(&timestamp).is_err() {
                return Err(JournalError::AuditChainTampered {
                    row_id: id,
                    reason: "invalid RFC3339 timestamp".to_string(),
                });
            }

            expected_prev = stored_hash;
            expected_id += 1;
            count += 1;
        }

        Ok(ChainVerification {
            verified_count: count,
            head_hash: expected_prev,
        })
    }

    /// Exposes a reference to the underlying SQLite connection for tests.
    #[cfg(test)]
    fn connection(&self) -> &Connection {
        &self.conn
    }
}

fn row_to_journal_entry(row: &rusqlite::Row<'_>) -> rusqlite::Result<JournalEntry> {
    let status_str: String = row.get(7)?;
    Ok(JournalEntry {
        action_id: row.get(0)?,
        session_id: row.get(1)?,
        plane: row.get(2)?,
        action_type: row.get(3)?,
        observation_id: row.get(4)?,
        args_sha256: row.get(5)?,
        reason: row.get(6)?,
        status: JournalStatus::parse(&status_str),
        result_json: row.get(8)?,
        created_at: row.get(9)?,
        updated_at: row.get(10)?,
    })
}

#[allow(clippy::too_many_arguments)]
fn compute_audit_hash(
    timestamp: &str,
    session_id: &str,
    caller: &str,
    bot_id: Option<&str>,
    event_type: &str,
    plane: Option<&str>,
    action_type: Option<&str>,
    scope: Option<&str>,
    outcome: &str,
    code: Option<&str>,
    reason: Option<&str>,
    action_id: Option<&str>,
    observation_id: Option<&str>,
    args_sha256: Option<&str>,
    evidence_sha256: Option<&str>,
    prev_hash: &str,
) -> String {
    let payload = serde_json::json!({
        "timestamp": timestamp,
        "session_id": session_id,
        "caller": caller,
        "bot_id": bot_id,
        "event_type": event_type,
        "plane": plane,
        "action_type": action_type,
        "scope": scope,
        "outcome": outcome,
        "code": code,
        "reason": reason,
        "action_id": action_id,
        "observation_id": observation_id,
        "args_sha256": args_sha256,
        "evidence_sha256": evidence_sha256,
        "prev_hash": prev_hash,
    });
    sha256_hex(canonical_json(&payload).as_bytes())
}

#[cfg(test)]
mod tests {
    use vanta_desk_protocol::canonical_args_sha256;

    use super::*;

    fn sample_intent(action_id: &str, args: serde_json::Value) -> ActionIntent {
        ActionIntent {
            action_id: action_id.to_string(),
            session_id: "ses_test".to_string(),
            plane: Plane::Computer,
            action_type: "pointer.click".to_string(),
            observation_id: Some("obs_1".to_string()),
            args_sha256: canonical_args_sha256(&args),
            reason: Some("Click target".to_string()),
        }
    }

    #[test]
    fn record_intent_and_result_lifecycle() {
        let journal = ActionJournal::open_in_memory().expect("open memory journal");
        let intent = sample_intent("act_1", serde_json::json!({"button": "left"}));

        let row = journal.record_intent(&intent).expect("record intent");
        assert_eq!(row.status, JournalStatus::InFlight);

        // Idempotent repeat with identical args returns existing row
        let repeated = journal.record_intent(&intent).expect("idempotent repeat");
        assert_eq!(repeated.action_id, "act_1");

        // Conflict with different args fails
        let conflicting = sample_intent("act_1", serde_json::json!({"button": "right"}));
        let err = journal
            .record_intent(&conflicting)
            .expect_err("must reject idempotency conflict");
        assert!(matches!(err, JournalError::IdempotencyConflict { .. }));

        // Terminal result update
        let finished = journal
            .record_result("act_1", JournalStatus::Succeeded, Some(r#"{"ok":true}"#))
            .expect("record result");
        assert_eq!(finished.status, JournalStatus::Succeeded);
        assert_eq!(finished.result_json.as_deref(), Some(r#"{"ok":true}"#));
    }

    #[test]
    fn crash_recovery_marks_in_flight_uncertain_and_allows_reconciliation() {
        let journal = ActionJournal::open_in_memory().expect("open memory journal");
        let intent = sample_intent("act_crash", serde_json::json!({"button": "left"}));
        journal.record_intent(&intent).expect("record intent");

        // Simulate restart recovery
        let recovered = journal
            .mark_uncertain_on_recovery()
            .expect("mark uncertain on recovery");
        assert_eq!(recovered, vec!["act_crash".to_string()]);

        let entry = journal
            .get_entry("act_crash")
            .expect("get entry")
            .expect("exists");
        assert_eq!(entry.status, JournalStatus::Uncertain);

        // Reconcile using fresh observation evidence
        let reconciled = journal
            .reconcile_uncertain(
                "act_crash",
                ReconciliationEffect::Applied,
                &["obs_after_crash".to_string()],
            )
            .expect("reconcile uncertain");
        assert_eq!(reconciled.status, JournalStatus::Reconciled);
    }

    #[test]
    fn audit_chain_verifies_and_detects_tampering() {
        let journal = ActionJournal::open_in_memory().expect("open memory journal");

        for i in 1..=3 {
            journal
                .append_audit_event(&NewAuditEvent {
                    session_id: "ses_1".to_string(),
                    caller: "test-harness".to_string(),
                    bot_id: None,
                    event_type: AuditEventType::ActionFinished,
                    plane: Some(AuditPlane::Computer),
                    action_type: Some("pointer.click".to_string()),
                    scope: Some("desk.input.pointer".to_string()),
                    outcome: AuditOutcome::Allow,
                    code: None,
                    reason: Some(format!("step {i}")),
                    action_id: Some(format!("act_{i}")),
                    observation_id: Some("obs_1".to_string()),
                    args_sha256: None,
                    evidence_sha256: None,
                })
                .expect("append audit event");
        }

        let summary = journal.verify_audit_chain().expect("chain must verify");
        assert_eq!(summary.verified_count, 3);
        assert_ne!(summary.head_hash, GENESIS_HASH);

        // Tamper with row 2 directly in SQLite
        journal
            .connection()
            .execute(
                "UPDATE audit_events SET reason = 'tampered' WHERE id = 2",
                [],
            )
            .expect("tamper row");

        let err = journal
            .verify_audit_chain()
            .expect_err("tampering must be detected");
        assert!(matches!(
            err,
            JournalError::AuditChainTampered { row_id: 2, .. }
        ));
    }

    #[test]
    fn audit_chain_detects_row_deletion() {
        let journal = ActionJournal::open_in_memory().expect("open memory journal");
        for i in 1..=3 {
            journal
                .append_audit_event(&NewAuditEvent {
                    session_id: "ses_1".to_string(),
                    caller: "test-harness".to_string(),
                    bot_id: None,
                    event_type: AuditEventType::Observe,
                    plane: Some(AuditPlane::Computer),
                    action_type: None,
                    scope: Some("desk.screen.observe".to_string()),
                    outcome: AuditOutcome::Allow,
                    code: None,
                    reason: Some(format!("obs {i}")),
                    action_id: None,
                    observation_id: Some(format!("obs_{i}")),
                    args_sha256: None,
                    evidence_sha256: None,
                })
                .expect("append");
        }

        journal
            .connection()
            .execute("DELETE FROM audit_events WHERE id = 2", [])
            .expect("delete middle row");

        let err = journal
            .verify_audit_chain()
            .expect_err("deletion must be detected");
        assert!(matches!(
            err,
            JournalError::AuditChainTampered { row_id: 3, .. }
        ));
    }
}
