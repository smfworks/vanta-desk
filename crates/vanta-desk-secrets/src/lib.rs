//! Host-side secret storage with OS keychain backends and automatic redaction.
//!
//! Secrets are wrapped in [`SecretValue`], which zeroizes memory on drop and
//! always formats as `[REDACTED]` in `Debug` and `Display`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Mutex;

use thiserror::Error;
use zeroize::Zeroizing;

/// Reserved index entry key used by [`OsKeychainStore`] to track stored key names.
const KEY_INDEX_ENTRY: &str = "__vanta_desk_key_index__";

/// Errors returned by [`SecretStore`] implementations.
#[derive(Debug, Error)]
pub enum SecretError {
    #[error("secret key not found: {0}")]
    NotFound(String),

    #[error("invalid secret key: {0}")]
    InvalidKey(String),

    #[error("secret store backend unavailable: {0}")]
    BackendUnavailable(String),

    #[error("secret store backend error: {0}")]
    Backend(String),
}

/// A secret string that zeroizes its buffer on drop and never leaks via `Debug` or `Display`.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretValue(Zeroizing<String>);

impl SecretValue {
    /// Wraps a plaintext secret string in a zeroizing, redacted container.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    /// Controlled access to the underlying secret material.
    #[must_use]
    pub fn expose(&self) -> &str {
        self.0.as_str()
    }

    /// Returns true if the underlying secret string is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Scrubs any non-empty secret values from `text`, replacing them with `[REDACTED]`.
#[must_use]
pub fn redact_secrets(text: &str, secrets: &[&SecretValue]) -> String {
    let mut out = text.to_string();
    for secret in secrets {
        let needle = secret.expose();
        if !needle.is_empty() {
            out = out.replace(needle, "[REDACTED]");
        }
    }
    out
}

fn validate_key(key: &str) -> Result<(), SecretError> {
    if key.is_empty() || key == KEY_INDEX_ENTRY {
        return Err(SecretError::InvalidKey(
            "key must be non-empty and not reserved".to_string(),
        ));
    }
    if key.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(SecretError::InvalidKey(
            "key must not contain whitespace or control characters".to_string(),
        ));
    }
    Ok(())
}

/// Trait implemented by host secret backends (OS keychains and in-memory test stores).
pub trait SecretStore: Send + Sync {
    /// Retrieves a secret by key.
    fn get(&self, key: &str) -> Result<SecretValue, SecretError>;

    /// Stores or overwrites a secret value under `key`.
    fn set(&self, key: &str, value: &SecretValue) -> Result<(), SecretError>;

    /// Deletes a secret by key.
    fn delete(&self, key: &str) -> Result<(), SecretError>;

    /// Lists all stored key names (never secret values).
    fn list_keys(&self) -> Result<Vec<String>, SecretError>;
}

/// Deterministic in-memory secret store for headless CI, sandboxes, and unit tests.
#[derive(Debug, Default)]
pub struct MemorySecretStore {
    entries: Mutex<BTreeMap<String, SecretValue>>,
}

impl MemorySecretStore {
    /// Creates an empty in-memory secret store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl SecretStore for MemorySecretStore {
    fn get(&self, key: &str) -> Result<SecretValue, SecretError> {
        validate_key(key)?;
        let guard = self
            .entries
            .lock()
            .map_err(|_| SecretError::Backend("memory store mutex poisoned".to_string()))?;
        guard
            .get(key)
            .cloned()
            .ok_or_else(|| SecretError::NotFound(key.to_string()))
    }

    fn set(&self, key: &str, value: &SecretValue) -> Result<(), SecretError> {
        validate_key(key)?;
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| SecretError::Backend("memory store mutex poisoned".to_string()))?;
        guard.insert(key.to_string(), value.clone());
        Ok(())
    }

    fn delete(&self, key: &str) -> Result<(), SecretError> {
        validate_key(key)?;
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| SecretError::Backend("memory store mutex poisoned".to_string()))?;
        if guard.remove(key).is_none() {
            return Err(SecretError::NotFound(key.to_string()));
        }
        Ok(())
    }

    fn list_keys(&self) -> Result<Vec<String>, SecretError> {
        let guard = self
            .entries
            .lock()
            .map_err(|_| SecretError::Backend("memory store mutex poisoned".to_string()))?;
        Ok(guard.keys().cloned().collect())
    }
}

/// Native OS keychain secret store backed by `keyring`:
/// - Linux: Secret Service (D-Bus)
/// - macOS: Keychain (Security.framework)
/// - Windows: Credential Manager (Win32)
#[derive(Debug, Clone)]
pub struct OsKeychainStore {
    service: String,
}

impl OsKeychainStore {
    /// Creates a new OS keychain store scoped to `service` (e.g., `"vanta-desk"`).
    #[must_use]
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }

    /// Returns the human-readable backend description for the current target OS.
    #[must_use]
    pub const fn backend_name() -> &'static str {
        #[cfg(target_os = "macos")]
        {
            "macOS Keychain (apple-native)"
        }
        #[cfg(target_os = "windows")]
        {
            "Windows Credential Manager (windows-native)"
        }
        #[cfg(target_os = "linux")]
        {
            "Linux Keyring (linux-native)"
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            "unsupported OS keychain"
        }
    }

    fn entry(&self, key: &str) -> Result<keyring::Entry, SecretError> {
        keyring::Entry::new(&self.service, key).map_err(map_keyring_error)
    }

    fn load_index(&self) -> Result<BTreeSet<String>, SecretError> {
        let entry = self.entry(KEY_INDEX_ENTRY)?;
        match entry.get_password() {
            Ok(raw) => {
                let keys: Vec<String> = serde_json::from_str(&raw).unwrap_or_default();
                Ok(keys.into_iter().collect())
            }
            Err(keyring::Error::NoEntry) => Ok(BTreeSet::new()),
            Err(err) => Err(map_keyring_error(err)),
        }
    }

    fn save_index(&self, keys: &BTreeSet<String>) -> Result<(), SecretError> {
        let entry = self.entry(KEY_INDEX_ENTRY)?;
        let list: Vec<&String> = keys.iter().collect();
        let json = serde_json::to_string(&list)
            .map_err(|e| SecretError::Backend(format!("failed to serialize key index: {e}")))?;
        entry.set_password(&json).map_err(map_keyring_error)
    }
}

impl Default for OsKeychainStore {
    fn default() -> Self {
        Self::new("vanta-desk")
    }
}

impl SecretStore for OsKeychainStore {
    fn get(&self, key: &str) -> Result<SecretValue, SecretError> {
        validate_key(key)?;
        let entry = self.entry(key)?;
        let raw = entry.get_password().map_err(|err| match err {
            keyring::Error::NoEntry => SecretError::NotFound(key.to_string()),
            other => map_keyring_error(other),
        })?;
        Ok(SecretValue::new(raw))
    }

    fn set(&self, key: &str, value: &SecretValue) -> Result<(), SecretError> {
        validate_key(key)?;
        let entry = self.entry(key)?;
        entry
            .set_password(value.expose())
            .map_err(map_keyring_error)?;
        let mut idx = self.load_index().unwrap_or_default();
        idx.insert(key.to_string());
        let _ = self.save_index(&idx);
        Ok(())
    }

    fn delete(&self, key: &str) -> Result<(), SecretError> {
        validate_key(key)?;
        let entry = self.entry(key)?;
        entry.delete_credential().map_err(|err| match err {
            keyring::Error::NoEntry => SecretError::NotFound(key.to_string()),
            other => map_keyring_error(other),
        })?;
        if let Ok(mut idx) = self.load_index() {
            idx.remove(key);
            let _ = self.save_index(&idx);
        }
        Ok(())
    }

    fn list_keys(&self) -> Result<Vec<String>, SecretError> {
        let idx = self.load_index()?;
        Ok(idx.into_iter().collect())
    }
}

fn map_keyring_error(err: keyring::Error) -> SecretError {
    match err {
        keyring::Error::NoEntry => SecretError::NotFound("entry not found".to_string()),
        keyring::Error::NoStorageAccess(inner) => {
            SecretError::BackendUnavailable(inner.to_string())
        }
        keyring::Error::PlatformFailure(inner) => {
            SecretError::BackendUnavailable(inner.to_string())
        }
        other => SecretError::Backend(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_value_always_redacts_debug_and_display() {
        let canary = "vdesk_canary_secret_9876543210";
        let secret = SecretValue::new(canary);

        let dbg = format!("{secret:?}");
        let disp = format!("{secret}");
        assert_eq!(dbg, "[REDACTED]");
        assert_eq!(disp, "[REDACTED]");
        assert!(!dbg.contains(canary));
        assert!(!disp.contains(canary));
        assert_eq!(secret.expose(), canary);
    }

    #[test]
    fn memory_secret_store_crud_lifecycle() {
        let store = MemorySecretStore::new();
        assert!(store.list_keys().expect("list empty").is_empty());

        let v1 = SecretValue::new("alpha-secret");
        let v2 = SecretValue::new("beta-secret");
        store.set("provider.openai", &v1).expect("set v1");
        store.set("provider.anthropic", &v2).expect("set v2");

        assert_eq!(
            store.list_keys().expect("list keys"),
            vec![
                "provider.anthropic".to_string(),
                "provider.openai".to_string()
            ]
        );
        assert_eq!(
            store.get("provider.openai").expect("get v1").expose(),
            "alpha-secret"
        );

        store
            .set("provider.openai", &SecretValue::new("alpha-rotated"))
            .expect("overwrite");
        assert_eq!(
            store.get("provider.openai").expect("get rotated").expose(),
            "alpha-rotated"
        );

        store.delete("provider.openai").expect("delete");
        assert!(matches!(
            store.get("provider.openai"),
            Err(SecretError::NotFound(_))
        ));
        assert!(matches!(
            store.delete("provider.openai"),
            Err(SecretError::NotFound(_))
        ));
    }

    #[test]
    fn rejects_invalid_and_reserved_keys() {
        let store = MemorySecretStore::new();
        let val = SecretValue::new("x");
        assert!(matches!(
            store.set("", &val),
            Err(SecretError::InvalidKey(_))
        ));
        assert!(matches!(
            store.set("bad key", &val),
            Err(SecretError::InvalidKey(_))
        ));
        assert!(matches!(
            store.set(KEY_INDEX_ENTRY, &val),
            Err(SecretError::InvalidKey(_))
        ));
    }

    #[test]
    fn redact_secrets_scrubs_canaries_from_output() {
        let canary = SecretValue::new("sk-canary-super-secret-value");
        let raw = "connecting with key=sk-canary-super-secret-value ok";
        let scrubbed = redact_secrets(raw, &[&canary]);
        assert_eq!(scrubbed, "connecting with key=[REDACTED] ok");
        assert!(!scrubbed.contains(canary.expose()));
    }
}
