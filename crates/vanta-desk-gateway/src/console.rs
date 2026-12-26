//! Self-contained, zero-dependency Live View & Approval Console served at `GET /`.
//!
//! Security notes:
//! - Zero external CDN links, fonts, or scripts.
//! - The operator Bearer token is held strictly in page memory (never written to
//!   browser storage, cookies, or URL query parameters).

/// Returns the static HTML/CSS/JS Live View & Approval Console document.
pub const CONSOLE_HTML: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Vanta Desk — Live View &amp; Approval Console</title>
<style>
  :root {
    --bg: #07090e;
    --panel: #0d121c;
    --panel-2: #131b2b;
    --border: #22304a;
    --text: #e6edf3;
    --muted: #93a4bd;
    --accent: #2f81f7;
    --accent-bright: #38bdf8;
    --ok: #22c55e;
    --warn: #f59e0b;
    --danger: #ef4444;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --sans: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  }
  * { box-sizing: border-box; }
  body { margin: 0; background: var(--bg); color: var(--text); font-family: var(--sans); line-height: 1.45; }
  header { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; padding: 14px 20px; background: var(--panel); border-bottom: 1px solid var(--border); }
  .brand { display: flex; align-items: center; gap: 10px; font-weight: 700; letter-spacing: 0.02em; }
  .brand-dot { width: 10px; height: 10px; border-radius: 50%; background: var(--accent-bright); box-shadow: 0 0 12px var(--accent); }
  .badge { font-family: var(--mono); font-size: 12px; padding: 3px 8px; border-radius: 999px; background: var(--panel-2); border: 1px solid var(--border); color: var(--accent-bright); }
  .auth-bar { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
  input[type="password"] { background: var(--bg); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 7px 10px; font-family: var(--mono); font-size: 13px; min-width: 260px; }
  button { background: var(--accent); color: #ffffff; border: 1px solid transparent; border-radius: 6px; padding: 7px 12px; font-size: 13px; font-weight: 600; cursor: pointer; }
  button:hover { background: #1f6feb; }
  button.secondary { background: var(--panel-2); color: var(--text); border-color: var(--border); }
  button.secondary:hover { border-color: var(--accent-bright); }
  button.danger { background: #b91c1c; }
  button.danger:hover { background: #dc2626; }
  button.ok { background: #15803d; }
  button.ok:hover { background: #16a34a; }
  main { display: grid; grid-template-columns: 1.35fr 1fr; gap: 16px; padding: 16px 20px; max-width: 1520px; margin: 0 auto; }
  @media (max-width: 980px) { main { grid-template-columns: 1fr; } }
  section.card { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; display: flex; flex-direction: column; gap: 12px; }
  .card-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; border-bottom: 1px solid var(--border); padding-bottom: 8px; }
  .card-head h2 { margin: 0; font-size: 15px; letter-spacing: 0.02em; }
  .frame-box { background: #04060a; border: 1px solid var(--border); border-radius: 8px; min-height: 280px; display: flex; align-items: center; justify-content: center; overflow: hidden; }
  .frame-box img { max-width: 100%; max-height: 520px; display: block; }
  .meta-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 8px; font-family: var(--mono); font-size: 12px; color: var(--muted); }
  .meta-item { background: var(--panel-2); border: 1px solid var(--border); border-radius: 6px; padding: 6px 8px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .meta-item strong { color: var(--text); display: block; font-size: 11px; }
  .approval-list { display: flex; flex-direction: column; gap: 10px; }
  .approval-card { background: var(--panel-2); border: 1px solid var(--accent); border-radius: 8px; padding: 10px 12px; display: flex; flex-direction: column; gap: 6px; }
  .approval-card .title { font-weight: 700; font-size: 14px; color: var(--accent-bright); }
  .approval-card .kv { font-family: var(--mono); font-size: 12px; color: var(--muted); word-break: break-all; }
  .approval-actions { display: flex; gap: 8px; margin-top: 4px; }
  .log-box { background: #04060a; border: 1px solid var(--border); border-radius: 8px; padding: 10px; font-family: var(--mono); font-size: 12px; max-height: 240px; overflow-y: auto; color: var(--muted); }
  .log-line { margin-bottom: 4px; }
  .log-line span.ev { color: var(--accent-bright); }
  .status-pill { font-family: var(--mono); font-size: 12px; padding: 4px 10px; border-radius: 999px; background: var(--panel-2); border: 1px solid var(--border); }
  .status-ok { color: var(--ok); border-color: #166534; }
  .status-warn { color: var(--warn); border-color: #854d0e; }
  .status-err { color: var(--danger); border-color: #991b1b; }
</style>
</head>
<body>
<header>
  <div class="brand">
    <span class="brand-dot" aria-hidden="true"></span>
    <span>Vanta Desk</span>
    <span class="badge">vanta.desk/v1</span>
  </div>
  <div class="auth-bar">
    <input id="tokenInput" type="password" autocomplete="off" spellcheck="false" placeholder="Paste gateway Bearer token (memory only)">
    <button id="connectBtn" type="button">Connect</button>
    <button id="disconnectBtn" type="button" class="secondary">Disconnect</button>
    <span id="connStatus" class="status-pill status-warn">Disconnected</span>
  </div>
</header>
<main>
  <section class="card" aria-label="Live View">
    <div class="card-head">
      <h2>Live View (Redacted Observation)</h2>
      <div style="display:flex;gap:8px;">
        <button id="createSessionBtn" type="button" class="secondary">New Session</button>
        <button id="observeBtn" type="button">Observe</button>
      </div>
    </div>
    <div class="frame-box" id="frameBox">
      <span style="color:var(--muted);font-size:13px;">No observation captured yet. Connect with Bearer token and click Observe.</span>
    </div>
    <div class="meta-grid">
      <div class="meta-item"><strong>Session</strong><span id="metaSession">—</span></div>
      <div class="meta-item"><strong>Observation ID</strong><span id="metaObsId">—</span></div>
      <div class="meta-item"><strong>Screen Hash</strong><span id="metaHash">—</span></div>
      <div class="meta-item"><strong>Sensitive State</strong><span id="metaSensitive">—</span></div>
    </div>
  </section>
  <div style="display:flex;flex-direction:column;gap:16px;">
    <section class="card" aria-label="Pending Approval Cards">
      <div class="card-head">
        <h2>Approval Cards</h2>
        <button id="refreshApprovalsBtn" type="button" class="secondary">Refresh</button>
      </div>
      <div id="approvalList" class="approval-list">
        <div style="color:var(--muted);font-size:13px;">No pending approval cards.</div>
      </div>
    </section>
    <section class="card" aria-label="Audit Chain and Event Stream">
      <div class="card-head">
        <h2>Audit Chain &amp; SSE Stream</h2>
        <button id="verifyAuditBtn" type="button" class="secondary">Verify Audit Chain</button>
      </div>
      <div class="meta-grid">
        <div class="meta-item"><strong>Audit Status</strong><span id="auditStatus">Unchecked</span></div>
        <div class="meta-item"><strong>Verified Rows</strong><span id="auditCount">—</span></div>
        <div class="meta-item"><strong>Head Hash</strong><span id="auditHead">—</span></div>
      </div>
      <div id="eventLog" class="log-box" role="log" aria-live="polite"></div>
    </section>
  </div>
</main>
<script>
(function () {
  var bearerToken = "";
  var activeSessionId = "";
  var sseController = null;
  var rpcSeq = 1;
  function byId(id) { return document.getElementById(id); }
  function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;" }[c];
    });
  }
  function logEvent(kind, msg) {
    var box = byId("eventLog");
    var line = document.createElement("div");
    line.className = "log-line";
    var ts = new Date().toLocaleTimeString();
    line.innerHTML = "<span style=\"color:#64748b\">[" + ts + "]</span> <span class=\"ev\">" + escapeHtml(kind) + "</span> " + escapeHtml(msg);
    box.prepend(line);
    while (box.children.length > 80) box.removeChild(box.lastChild);
  }
  function setConnStatus(text, cls) {
    var el = byId("connStatus");
    el.textContent = text;
    el.className = "status-pill " + cls;
  }
  async function rpc(method, params, operatorToken) {
    if (!bearerToken) throw new Error("Not connected (paste Bearer token first)");
    var headers = { "Content-Type": "application/json", "Authorization": "Bearer " + bearerToken };
    if (operatorToken) headers["X-Desk-Capture-Operator"] = operatorToken;
    var res = await fetch("/rpc", {
      method: "POST",
      headers: headers,
      body: JSON.stringify({ jsonrpc: "2.0", id: rpcSeq++, method: method, params: params || {} })
    });
    if (res.status === 401) {
      setConnStatus("Unauthorized (401)", "status-err");
      throw new Error("401 Unauthorized");
    }
    var payload = await res.json();
    if (payload.error) throw new Error(payload.error.code + ": " + payload.error.message);
    return payload.result;
  }
  function renderObservation(obs) {
    if (!obs) return;
    byId("metaObsId").textContent = obs.observation_id || "—";
    byId("metaHash").textContent = obs.screen_hash || "—";
    byId("metaSensitive").textContent = obs.sensitive_state || "none";
    var box = byId("frameBox");
    if (obs.frame && obs.frame.data_base64) {
      var mime = obs.frame.media_type === "image/jpeg" ? "image/jpeg" : "image/png";
      box.innerHTML = "<img alt=\"Redacted desktop observation\" src=\"data:" + mime + ";base64," + obs.frame.data_base64 + "\">";
    } else {
      box.innerHTML = "<span style=\"color:var(--muted);font-size:13px;\">Observation " + escapeHtml(obs.observation_id || "") + " recorded (no inline image payload).</span>";
    }
  }
  async function refreshApprovals() {
    try {
      var res = await rpc("desk.approvals.list", { include_resolved: false });
      var list = byId("approvalList");
      var items = (res && res.approvals) || [];
      if (items.length === 0) {
        list.innerHTML = "<div style=\"color:var(--muted);font-size:13px;\">No pending approval cards.</div>";
        return;
      }
      list.innerHTML = "";
      items.forEach(function (card) {
        var el = document.createElement("div");
        el.className = "approval-card";
        el.innerHTML =
          "<div class=\"title\">" + escapeHtml(card.action_type) + " · " + escapeHtml(card.scope) + "</div>" +
          "<div class=\"kv\">Summary: " + escapeHtml(card.summary) + "</div>" +
          "<div class=\"kv\">ID: " + escapeHtml(card.approval_id) + " · Session: " + escapeHtml(card.session_id) + "</div>" +
          "<div class=\"kv\">Args SHA-256: " + escapeHtml(card.args_sha256) + "</div>" +
          "<div class=\"kv\">Obs Hash: " + escapeHtml(card.observation_hash || "none") + " · Expires: " + escapeHtml(card.expires_at) + "</div>" +
          "<div class=\"approval-actions\">" +
          "<button type=\"button\" class=\"ok\" data-act=\"approve-run\">Approve &amp; Execute</button>" +
          "<button type=\"button\" class=\"secondary\" data-act=\"approve\">Approve Token</button>" +
          "<button type=\"button\" class=\"danger\" data-act=\"deny\">Deny</button>" +
          "</div>";
        if (card.action_type === "desk.observe") {
          el.querySelector("[data-act=approve]").remove();
          el.querySelector("[data-act=approve-run]").textContent = "Approve one capture";
          el.querySelector("[data-act=approve-run]").onclick = function () { confirmCapture(card, "approve"); };
          el.querySelector("[data-act=deny]").onclick = function () { confirmCapture(card, "deny"); };
          list.appendChild(el);
          return;
        }
        el.querySelector("[data-act=approve-run]").onclick = function () { resolveCard(card.approval_id, "approve", true); };
        el.querySelector("[data-act=approve]").onclick = function () { resolveCard(card.approval_id, "approve", false); };
        el.querySelector("[data-act=deny]").onclick = function () { resolveCard(card.approval_id, "deny", false); };
        list.appendChild(el);
      });
    } catch (err) {
      logEvent("error", "approvals.list: " + err.message);
    }
  }
  function confirmCapture(card, decision) {
    var dialog = document.createElement("dialog");
    var form = document.createElement("form");
    form.method = "dialog";
    var details = document.createElement("p");
    details.textContent = card.summary + " Session " + card.session_id + " · " + card.approval_id;
    var token = document.createElement("input");
    token.type = "password";
    token.autocomplete = "off";
    token.placeholder = "Capture operator token";
    token.required = true;
    var submit = document.createElement("button");
    submit.value = "confirm";
    submit.textContent = decision === "approve" ? "Capture now" : "Deny capture";
    var cancel = document.createElement("button");
    cancel.type = "button";
    cancel.textContent = "Cancel";
    cancel.onclick = function () { dialog.close(); };
    form.append(details, token, submit, cancel);
    dialog.append(form);
    dialog.onclose = function () {
      var secret = token.value;
      token.value = "";
      dialog.remove();
      if (dialog.returnValue === "confirm" && secret) {
        resolveCard(card.approval_id, decision, decision === "approve", secret);
      }
    };
    document.body.append(dialog);
    dialog.showModal();
  }
  async function resolveCard(approvalId, decision, execute, operatorToken) {
    try {
      var res = await rpc("desk.approvals.resolve", { approval_id: approvalId, decision: decision, approver: "console-operator", execute: execute }, operatorToken);
      if (res && res.observation) renderObservation(res.observation);
      logEvent("approval", approvalId + " -> " + decision + (execute ? " + executed" : ""));
      if (res && res.execution_result && res.execution_result.post_observation) {
        renderObservation(res.execution_result.post_observation);
      }
      await refreshApprovals();
      await verifyAudit();
    } catch (err) {
      logEvent("error", "approvals.resolve: " + err.message);
    }
  }
  async function verifyAudit() {
    try {
      var res = await rpc("desk.audit.verify", {});
      byId("auditStatus").textContent = res.valid ? "VALID" : "TAMPERED";
      byId("auditCount").textContent = String(res.verified_count || 0);
      byId("auditHead").textContent = res.head_hash || "—";
    } catch (err) {
      byId("auditStatus").textContent = "ERROR";
      logEvent("error", "audit.verify: " + err.message);
    }
  }
  async function startSse() {
    if (sseController) sseController.abort();
    sseController = new AbortController();
    try {
      var res = await fetch("/events", { headers: { "Authorization": "Bearer " + bearerToken }, signal: sseController.signal });
      if (!res.ok || !res.body) {
        setConnStatus("SSE Failed (" + res.status + ")", "status-err");
        return;
      }
      setConnStatus("Connected (SSE)", "status-ok");
      var reader = res.body.getReader();
      var dec = new TextDecoder();
      var buf = "";
      var currentEvent = "message";
      while (true) {
        var chunkRes = await reader.read();
        if (chunkRes.done) break;
        buf += dec.decode(chunkRes.value, { stream: true });
        var idx;
        while ((idx = buf.indexOf("\n\n")) !== -1) {
          var chunk = buf.slice(0, idx);
          buf = buf.slice(idx + 2);
          var dataLine = "";
          chunk.split("\n").forEach(function (line) {
            if (line.indexOf("event:") === 0) currentEvent = line.slice(6).trim();
            else if (line.indexOf("data:") === 0) dataLine += line.slice(5).trim();
          });
          if (!dataLine) continue;
          try {
            var parsed = JSON.parse(dataLine);
            logEvent(currentEvent, JSON.stringify(parsed).slice(0, 180));
            if (currentEvent === "observation" && parsed.observation) renderObservation(parsed.observation);
            else if (currentEvent === "approval_requested" || currentEvent === "approval_resolved") refreshApprovals();
          } catch (_) {
            logEvent(currentEvent, dataLine);
          }
        }
      }
    } catch (err) {
      if (err.name !== "AbortError") {
        setConnStatus("Disconnected", "status-warn");
        logEvent("sse", "stream closed: " + err.message);
      }
    }
  }
  byId("connectBtn").onclick = async function () {
    bearerToken = byId("tokenInput").value.trim();
    if (!bearerToken) return;
    try {
      var doc = await rpc("desk.doctor", {});
      logEvent("connected", doc.protocol + " on " + doc.os + "/" + doc.arch + " (" + doc.adapter + ")");
      await Promise.all([refreshApprovals(), verifyAudit()]);
      startSse();
    } catch (err) { logEvent("error", err.message); }
  };
  byId("disconnectBtn").onclick = function () {
    bearerToken = "";
    byId("tokenInput").value = "";
    if (sseController) sseController.abort();
    sseController = null;
    setConnStatus("Disconnected", "status-warn");
    logEvent("session", "disconnected and cleared in-memory token");
  };
  byId("createSessionBtn").onclick = async function () {
    try {
      var res = await rpc("desk.session.create", {
        caller: "live-view-console",
        label: "operator-session",
        scopes: { "desk.screen.observe": "allow", "desk.accessibility.read": "allow", "desk.input.pointer": "ask", "desk.input.keyboard": "ask" },
        ttl_seconds: 1800
      });
      activeSessionId = res.session_id;
      byId("metaSession").textContent = activeSessionId;
      logEvent("session", "created " + activeSessionId);
    } catch (err) { logEvent("error", "session.create: " + err.message); }
  };
  byId("observeBtn").onclick = async function () {
    try {
      if (!activeSessionId) {
        var created = await rpc("desk.session.create", {
          caller: "live-view-console",
          scopes: { "desk.screen.observe": "allow", "desk.accessibility.read": "allow" },
          ttl_seconds: 1800
        });
        activeSessionId = created.session_id;
        byId("metaSession").textContent = activeSessionId;
      }
      var obs = await rpc("desk.observe", { session_id: activeSessionId });
      if (obs.approval_card) {
        logEvent("observe", "Waiting for capture operator approval");
        await refreshApprovals();
        return;
      }
      renderObservation(obs);
      logEvent("observe", obs.observation_id + " (" + obs.screen_hash + ")");
      await verifyAudit();
    } catch (err) { logEvent("error", "observe: " + err.message); }
  };
  byId("refreshApprovalsBtn").onclick = refreshApprovals;
  byId("verifyAuditBtn").onclick = verifyAudit;
})();
</script>
</body>
</html>
"##;
