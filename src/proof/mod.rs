//! Sandbox-safe Proof-of-Done primitives: AST command matching, worktree SHA-256,
//! atomic receipts, stop-retry counters, Hybrid Baseline, and direct check execution.

mod baseline;
mod check_cmd;
mod exec;
pub(crate) mod git_sanitized;
mod stop;
mod worktree;

use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::audit::state_dir;
use crate::policy::{GuardEnv, parse_json_no_duplicates};

pub(crate) use baseline::hybrid_baseline_path;
pub use baseline::{
    agy_session_key, baseline_allows_stop, claude_session_key, record_hybrid_baseline,
    remove_hybrid_baseline,
};
pub use check_cmd::{DEFAULT_CHECK_CMD_PATTERNS, matches_check_cmd};
pub(crate) use exec::run_check_command_with_timeout_env;
pub use exec::run_checked_command;
pub use exec::{DEFAULT_STOP_CHECK_TIMEOUT, run_check_command_with_timeout, select_check_command};
pub(crate) use git_sanitized::remove_runtime_env;
pub use stop::{
    check_diff_stop_gate, compute_receipt_fingerprint, is_worktree_dirty, verify_claude_receipt,
    worktree_requires_fresh_check,
};
pub(crate) use stop::{compute_receipt_fingerprint_sanitized_env, evaluate_stop_gate, proof_mode};
pub use worktree::compute_worktree_sha256;
pub(crate) use worktree::{compute_worktree_sha256_sanitized, reject_non_ignored_special_files};

const RECEIPTS_SUBDIR: &str = "receipts";
const STOP_RETRIES_SUBDIR: &str = "stop_retries";
const MAX_STATE_JSON_BYTES: u64 = 64 * 1024;

/// Maximum number of forced stop-hook continuations/blocks per turn before allowing exit.
pub const MAX_STOP_RETRIES: u32 = 3;

/// Receipt proving a valid check command passed on a specific repository worktree state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub worktree_sha256: String,
    pub command: String,
    pub timestamp_ms: u128,
}

/// Persisted stop-hook retry counter for a conversation/session.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StopRetryState {
    pub count: u32,
}

/// Computes a lowercase hex SHA-256 key suitable for state filenames.
#[must_use]
pub fn hash_key_hex(raw: &[u8]) -> String {
    let digest = Sha256::digest(raw);
    worktree::encode_hex(&digest)
}

fn receipt_filename(repo_root: &Path) -> String {
    let key = hash_key_hex(path_bytes(repo_root));
    format!("{key}.json")
}

fn stop_retry_filename(key: &str) -> String {
    let hashed = hash_key_hex(key.as_bytes());
    format!("{hashed}.json")
}

fn path_bytes(path: &Path) -> &[u8] {
    path.as_os_str().as_encoded_bytes()
}

/// Atomically writes a [`Receipt`] for `repo_root` under `<state_home>/.local/state/agent-quality-gate/receipts/`.
///
/// Returns `Ok(false)` when `env.state_home` is `None` (write skipped).
///
/// # Errors
///
/// Returns an error if serialization fails or the two-phase `state_dir` check rejects the path.
pub fn write_receipt(env: &GuardEnv, repo_root: &Path, receipt: &Receipt) -> Result<bool, String> {
    let Some(dir) = state_dir::resolve_state_dir(env, Some(RECEIPTS_SUBDIR), true)? else {
        return Ok(false);
    };
    let bytes =
        serde_json::to_vec(receipt).map_err(|err| format!("failed to serialize receipt: {err}"))?;
    let filename = receipt_filename(repo_root);
    state_dir::write_file_atomic(&dir, &filename, &bytes)?;
    Ok(true)
}

/// Reads the persisted [`Receipt`] for `repo_root`, if present.
///
/// Returns `Ok(None)` when `env.state_home` is `None` or no receipt exists yet.
///
/// # Errors
///
/// Returns an error if the receipt path is a symlink/hardlink/FIFO, oversized, or invalid JSON.
pub fn read_receipt(env: &GuardEnv, repo_root: &Path) -> Result<Option<Receipt>, String> {
    let Some(dir) = state_dir::resolve_state_dir(env, Some(RECEIPTS_SUBDIR), false)? else {
        return Ok(None);
    };
    let filename = receipt_filename(repo_root);
    let Some(bytes) = state_dir::read_file_bounded(&dir, &filename, MAX_STATE_JSON_BYTES)? else {
        return Ok(None);
    };
    let raw =
        std::str::from_utf8(&bytes).map_err(|err| format!("receipt is not valid UTF-8: {err}"))?;
    let receipt: Receipt =
        parse_json_no_duplicates(raw).map_err(|err| format!("invalid receipt JSON: {err}"))?;
    Ok(Some(receipt))
}

/// Atomically writes a [`StopRetryState`] under `<state_home>/.local/state/agent-quality-gate/stop_retries/`.
///
/// Returns `Ok(false)` when `env.state_home` is `None` (write skipped).
///
/// # Errors
///
/// Returns an error if serialization fails or the two-phase `state_dir` check rejects the path.
pub fn save_stop_retries(
    env: &GuardEnv,
    key: &str,
    state: &StopRetryState,
) -> Result<bool, String> {
    let Some(dir) = state_dir::resolve_state_dir(env, Some(STOP_RETRIES_SUBDIR), true)? else {
        return Ok(false);
    };
    let bytes = serde_json::to_vec(state)
        .map_err(|err| format!("failed to serialize stop retry state: {err}"))?;
    let filename = stop_retry_filename(key);
    state_dir::write_file_atomic(&dir, &filename, &bytes)?;
    Ok(true)
}

/// Loads the persisted [`StopRetryState`] for `key`, if present.
///
/// Returns `Ok(None)` when `env.state_home` is `None` or no counter file exists yet.
///
/// # Errors
///
/// Returns an error if the file path is a symlink/hardlink/FIFO, oversized, or invalid JSON.
pub fn load_stop_retries(env: &GuardEnv, key: &str) -> Result<Option<StopRetryState>, String> {
    let Some(dir) = state_dir::resolve_state_dir(env, Some(STOP_RETRIES_SUBDIR), false)? else {
        return Ok(None);
    };
    let filename = stop_retry_filename(key);
    let Some(bytes) = state_dir::read_file_bounded(&dir, &filename, MAX_STATE_JSON_BYTES)? else {
        return Ok(None);
    };
    let raw = std::str::from_utf8(&bytes)
        .map_err(|err| format!("stop retry state is not valid UTF-8: {err}"))?;
    let state: StopRetryState =
        parse_json_no_duplicates(raw).map_err(|err| format!("invalid stop retry JSON: {err}"))?;
    Ok(Some(state))
}

/// Removes the persisted [`StopRetryState`] for `key` if present.
///
/// Returns `Ok(false)` when `env.state_home` is `None` or no counter file exists.
///
/// # Errors
///
/// Returns an error if the directory/file is a symlink, hardlink, or special file.
pub fn reset_stop_retries(env: &GuardEnv, key: &str) -> Result<bool, String> {
    let Some(dir) = state_dir::resolve_state_dir(env, Some(STOP_RETRIES_SUBDIR), false)? else {
        return Ok(false);
    };
    let filename = stop_retry_filename(key);
    state_dir::remove_file_safe(&dir, &filename)
}
