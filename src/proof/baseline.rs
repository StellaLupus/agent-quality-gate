//! Unified SHA-256 Hybrid Baseline persisted per session and repository.

use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::audit::state_dir::{
    read_file_bounded, remove_file_safe, resolve_state_dir, write_file_atomic_create_new,
};
use crate::policy::GuardEnv;

use super::{compute_receipt_fingerprint_sanitized_env, hash_key_hex};

const BASELINES_SUBDIR: &str = "baselines";
const MAX_BASELINE_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HybridBaseline {
    fingerprint: String,
}

/// Extracts the client-isolated session key for an Antigravity hook payload.
#[must_use]
pub fn agy_session_key(obj: &Map<String, Value>) -> Option<String> {
    let id = non_empty_str(obj, "rootConversationId")
        .or_else(|| non_empty_str(obj, "conversationId"))?;
    Some(format!("agy-{id}"))
}

/// Extracts the client-isolated session key for a Claude hook payload.
#[must_use]
pub fn claude_session_key(obj: &Map<String, Value>) -> Option<String> {
    let id = non_empty_str(obj, "session_id")?;
    Some(format!("claude-{id}"))
}

fn non_empty_str<'a>(obj: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    obj.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

fn baseline_filename(session_key: &str, repo_root: &Path) -> String {
    let mut raw = Vec::from(session_key.as_bytes());
    raw.push(0);
    raw.extend_from_slice(repo_root.as_os_str().as_encoded_bytes());
    format!("{}.json", hash_key_hex(&raw))
}

/// Resolves the persisted Hybrid Baseline path for a session/repository, creating the
/// baselines directory when absent.
///
/// # Errors
///
/// Returns an error if `state_home` is missing, relative, or any state directory segment
/// is not a real directory, or if directory creation fails.
pub(crate) fn hybrid_baseline_path(
    env: &GuardEnv,
    repo_root: &Path,
    session_key: &str,
) -> Result<std::path::PathBuf, String> {
    let dir = resolve_state_dir(env, Some(BASELINES_SUBDIR), true)?
        .ok_or_else(|| "missing state_home for Hybrid Baseline (fail-closed)".to_owned())?;
    Ok(dir.join(baseline_filename(session_key, repo_root)))
}

fn parse_fingerprint(bytes: &[u8]) -> Result<String, String> {
    let raw = std::str::from_utf8(bytes)
        .map_err(|err| format!("invalid baseline UTF-8 (fail-closed): {err}"))?;
    let baseline: HybridBaseline = crate::policy::parse_json_no_duplicates::<HybridBaseline>(raw)
        .map_err(|err| format!("invalid baseline JSON: {err}"))?;
    if !is_sha256_hex(&baseline.fingerprint) {
        return Err("invalid baseline fingerprint (fail-closed)".to_owned());
    }
    Ok(baseline.fingerprint)
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Records a Hybrid Baseline if absent and the mode is not `off`.
///
/// Returns `Ok(false)` as a no-op when `state_home` or the session key is missing.
/// Never overwrites an existing baseline; validates it fail-closed instead.
///
/// # Errors
///
/// Returns an error if the existing baseline is a symlink/hardlink/FIFO/invalid JSON,
/// fingerprint computation fails, or atomic write fails.
pub fn record_hybrid_baseline(
    env: &GuardEnv,
    repo_root: &Path,
    session_key: Option<&str>,
) -> Result<bool, String> {
    let Some(key) = session_key else {
        return Ok(false);
    };
    if env.state_home.is_none() {
        return Ok(false);
    }
    let Some(dir) = resolve_state_dir(env, Some(BASELINES_SUBDIR), true)? else {
        return Ok(false);
    };
    let filename = baseline_filename(key, repo_root);
    if let Some(bytes) = read_file_bounded(&dir, &filename, MAX_BASELINE_BYTES)? {
        parse_fingerprint(&bytes)?;
        return Ok(true);
    }
    let fingerprint = compute_receipt_fingerprint_sanitized_env(repo_root)?;
    let payload = HybridBaseline { fingerprint };
    let bytes = serde_json::to_vec(&payload)
        .map_err(|err| format!("failed to serialize baseline: {err}"))?;
    if !write_file_atomic_create_new(&dir, &filename, &bytes)? {
        let Some(existing) = read_file_bounded(&dir, &filename, MAX_BASELINE_BYTES)? else {
            return Err(
                "concurrent baseline disappeared before validation (fail-closed)".to_owned(),
            );
        };
        parse_fingerprint(&existing)?;
    }
    Ok(true)
}

/// Checks whether the Hybrid Baseline allows skipping the stop gates.
///
/// Returns `Ok(true)` when `state_home` and session key are valid and the baseline is
/// absent or its fingerprint matches the current worktree (deleting the baseline on match).
/// Returns `Ok(false)` when gates must run (fingerprint changed, missing `state_home`/key).
///
/// # Errors
///
/// Returns an error if the baseline file is a symlink/hardlink/FIFO/invalid JSON or if
/// fingerprint computation/removal fails (fail-closed).
pub fn baseline_allows_stop(
    repo_root: &Path,
    env: &GuardEnv,
    session_key: Option<&str>,
) -> Result<bool, String> {
    if env.state_home.is_none() {
        return Ok(false);
    }
    let Some(key) = session_key else {
        return Ok(false);
    };
    let Some(dir) = resolve_state_dir(env, Some(BASELINES_SUBDIR), false)? else {
        return Ok(true);
    };
    let filename = baseline_filename(key, repo_root);
    let Some(bytes) = read_file_bounded(&dir, &filename, MAX_BASELINE_BYTES)? else {
        return Ok(true);
    };
    let saved = parse_fingerprint(&bytes)?;
    let current = compute_receipt_fingerprint_sanitized_env(repo_root)?;
    if saved != current {
        return Ok(false);
    }
    remove_file_safe(&dir, &filename)?;
    Ok(true)
}

/// Removes the persisted Hybrid Baseline for the session/repository, if any.
///
/// Returns `Ok(false)` when `state_home` or the session key is missing.
///
/// # Errors
///
/// Returns an error if the baseline path is a symlink/hardlink/FIFO or removal fails.
pub fn remove_hybrid_baseline(
    env: &GuardEnv,
    repo_root: &Path,
    session_key: Option<&str>,
) -> Result<bool, String> {
    if env.state_home.is_none() {
        return Ok(false);
    }
    let Some(key) = session_key else {
        return Ok(false);
    };
    let Some(dir) = resolve_state_dir(env, Some(BASELINES_SUBDIR), false)? else {
        return Ok(false);
    };
    let filename = baseline_filename(key, repo_root);
    remove_file_safe(&dir, &filename)
}

#[cfg(test)]
mod tests {
    use super::parse_fingerprint;

    #[test]
    fn parse_fingerprint_rejects_duplicate_keys() {
        let fingerprint = "a".repeat(64);
        let raw = format!(r#"{{"fingerprint":"0000","fingerprint":"{fingerprint}"}}"#);
        assert!(parse_fingerprint(raw.as_bytes()).is_err());
    }
}
