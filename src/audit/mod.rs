//! Non-destructive best-effort JSONL audit log for hook invocations (`audit.jsonl`).

pub(crate) mod state_dir;

use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::policy::GuardEnv;

const AUDIT_FILENAME: &str = "audit.jsonl";

/// Structured JSONL record appended to `<state_home>/.local/state/agent-quality-gate/audit.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub timestamp_ms: u128,
    pub client: String,
    pub scope: String,
    pub event: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub decision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Returns the current UNIX timestamp in milliseconds (or `0` if system clock precedes epoch).
#[must_use]
pub fn current_timestamp_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis())
}

/// Attempts to append `event` as a single JSONL line to `audit.jsonl`.
///
/// Returns `Ok(false)` when `env.state_home` is `None` (no-op without touching real `$HOME`),
/// `Ok(true)` when written, or `Err` on symlink/hardlink/FIFO/IO failures.
///
/// # Errors
///
/// Returns an error if serialization fails or the two-phase `state_dir` check rejects the path.
pub fn try_append_audit_event(env: &GuardEnv, event: &AuditEvent) -> Result<bool, String> {
    let Some(dir) = state_dir::resolve_state_dir(env, None, true)? else {
        return Ok(false);
    };
    let mut line = serde_json::to_string(event)
        .map_err(|err| format!("failed to serialize audit event: {err}"))?;
    line.push('\n');
    state_dir::append_file_line(&dir, AUDIT_FILENAME, line.as_bytes())?;
    Ok(true)
}

/// Best-effort wrapper around [`try_append_audit_event`]: never panics and never alters hook verdicts.
pub fn append_audit_event(env: &GuardEnv, event: &AuditEvent) {
    let _ = try_append_audit_event(env, event);
}
