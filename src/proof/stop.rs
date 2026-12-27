//! Stop-hook and `TaskCompleted` stateless `check-diff` gate, dirty-worktree detection,
//! and Claude Code `PostToolUse` receipt helpers.

use std::path::Path;

use serde_json::{Map, Value};
use sha2::{Digest as _, Sha256};

use crate::audit::current_timestamp_ms;
use crate::git_diff::plumbing::{git_cmd, load_merge_heads};
use crate::git_diff::{DiffMode, DiffReport, Finding, check_diff};
use crate::guards::paths::{PathContext, resolve_path};
use crate::policy::{GuardEnv, GuardMode, PolicyEngine};

use super::worktree::encode_hex;
use super::{Receipt, compute_worktree_sha256, matches_check_cmd, read_receipt, write_receipt};

const MAX_REASON_FINDINGS: usize = 5;

/// Returns `true` when `repo_root` has uncommitted/untracked working-tree changes
/// (`git status --porcelain=v1 -z --untracked-files=normal`) or an active `MERGE_HEAD`.
///
/// Any Git or filesystem error fails closed (`Err`).
///
/// # Errors
///
/// Returns an error if `git status` fails or `MERGE_HEAD` is inaccessible/corrupt.
pub fn is_worktree_dirty(repo_root: &Path) -> Result<bool, String> {
    let status_out = git_cmd(repo_root)
        .args(["status", "--porcelain=v1", "-z", "--untracked-files=normal"])
        .output()
        .map_err(|err| format!("failed to run git status (fail-closed): {err}"))?;
    if !status_out.status.success() {
        let stderr = String::from_utf8_lossy(&status_out.stderr);
        return Err(format!(
            "git status failed ({}, fail-closed): {}",
            status_out.status,
            stderr.trim()
        ));
    }
    if !status_out.stdout.is_empty() {
        return Ok(true);
    }

    load_merge_heads(repo_root).map(|mh| mh.is_some())
}

/// Runs the stateless `check-diff` gate (`2B`) for `Stop` and `TaskCompleted`.
///
/// Blocks on:
/// - any `hard_violations` (Class A) or `exit_code == 2`;
/// - any `self_protection_changes` (Class B1);
/// - any `protected_changes` (Class B2) strictly when `engine.effective_mode() == GuardMode::Strict`.
///
/// In `GuardMode::Interactive`, Class B2 `protected_changes` are permitted.
///
/// # Errors
///
/// Returns a human-readable summary of blocking findings.
pub fn check_diff_stop_gate(repo_root: &Path, engine: &PolicyEngine) -> Result<(), String> {
    let report = check_diff(repo_root, &DiffMode::WorkingTree, engine.env());
    let mut blocking: Vec<&Finding> = Vec::new();
    blocking.extend(report.hard_violations.iter());
    blocking.extend(report.self_protection_changes.iter());
    if engine.effective_mode() == GuardMode::Strict {
        blocking.extend(report.protected_changes.iter());
    }

    if blocking.is_empty() && report.exit_code != 2 {
        return Ok(());
    }
    Err(format_blocking_findings(&report, &blocking))
}

fn format_blocking_findings(report: &DiffReport, blocking: &[&Finding]) -> String {
    if blocking.is_empty() {
        return format!(
            "check-diff failed with exit code {} (fail-closed)",
            report.exit_code
        );
    }
    let mut parts = Vec::new();
    for finding in blocking.iter().take(MAX_REASON_FINDINGS) {
        let loc = match (&finding.path, finding.line) {
            (Some(p), Some(l)) => format!("{p}:{l}: "),
            (Some(p), None) => format!("{p}: "),
            (None, _) => String::new(),
        };
        parts.push(format!("{loc}[{}] {}", finding.rule, finding.message));
    }
    let extra = blocking.len().saturating_sub(MAX_REASON_FINDINGS);
    let suffix = if extra > 0 {
        format!(" (+{extra} more)")
    } else {
        String::new()
    };
    format!(
        "working tree violates quality gate ({} finding(s)): {}{suffix}",
        blocking.len(),
        parts.join("; ")
    )
}

/// Best-effort Claude Code `PostToolUse` handler: writes a worktree+`MERGE_HEAD` SHA-256
/// receipt when `tool_name == "Bash"`, `effective_cwd` resolves to `repo_root`,
/// `tool_input.command` matches `check_cmd_patterns`, and `tool_response` (or `tool_output`)
/// is present, non-null, non-empty, and shows no error signals.
pub fn record_claude_post_tool_use(
    obj: &Map<String, Value>,
    repo_root: &Path,
    effective_cwd: &Path,
    engine: &PolicyEngine,
) {
    if obj.get("tool_name").and_then(Value::as_str) != Some("Bash") {
        return;
    }
    if !cwd_matches_repo_root(repo_root, effective_cwd) {
        return;
    }
    let Some(cmd) = obj
        .get("tool_input")
        .and_then(Value::as_object)
        .and_then(|input| input.get("command"))
        .and_then(Value::as_str)
    else {
        return;
    };
    let response = obj.get("tool_response").or_else(|| obj.get("tool_output"));
    if !is_valid_claude_tool_response(response) {
        return;
    }

    let patterns = engine
        .project()
        .map_or(&[][..], |p| p.proof_of_done.check_cmd_patterns.as_slice());
    let ctx = PathContext::new(repo_root, Some(effective_cwd));
    if !matches_check_cmd(cmd, patterns, ctx, engine) {
        return;
    }
    let Ok(worktree_sha256) = compute_receipt_fingerprint(repo_root) else {
        return;
    };
    let receipt = Receipt {
        worktree_sha256,
        command: cmd.to_owned(),
        timestamp_ms: current_timestamp_ms(),
    };
    let _ = write_receipt(engine.env(), repo_root, &receipt);
}

fn cwd_matches_repo_root(repo_root: &Path, effective_cwd: &Path) -> bool {
    let ctx = PathContext::new(repo_root, None);
    let Ok(repo_res) = resolve_path(repo_root, ctx) else {
        return false;
    };
    let Ok(cwd_res) = resolve_path(effective_cwd, ctx) else {
        return false;
    };
    cwd_res.canonical == repo_res.canonical
}

fn compute_receipt_fingerprint(repo_root: &Path) -> Result<String, String> {
    let wt_sha = compute_worktree_sha256(repo_root)?;
    let merge_heads = load_merge_heads(repo_root)?;
    let mut hasher = Sha256::new();
    hasher.update(b"WT:");
    hasher.update(wt_sha.as_bytes());
    match merge_heads {
        None => hasher.update(b"\0MERGE:NONE"),
        Some(parents) => {
            hasher.update(b"\0MERGE:ACTIVE");
            for parent in parents {
                hasher.update(b"\0");
                hasher.update(parent.as_bytes());
            }
        }
    }
    Ok(encode_hex(&hasher.finalize()))
}

fn is_valid_claude_tool_response(response: Option<&Value>) -> bool {
    let Some(val) = response else {
        return false;
    };
    match val {
        Value::String(text) => !text.trim().is_empty(),
        Value::Object(map) => is_valid_claude_response_object(map),
        _ => false,
    }
}

fn is_valid_claude_response_object(map: &Map<String, Value>) -> bool {
    if map.is_empty() || has_response_error_indicator(map) {
        return false;
    }
    !matches!(extract_structured_exit_code(map), Some(code) if code != 0)
}

/// Returns `true` when a tool response object carries an explicit error indicator
/// (`is_error`, `isError`, `interrupted` not strictly `false`; or `status` non-string
/// or case-insensitively `"error"` / `"failed"`).
#[must_use]
pub(crate) fn has_response_error_indicator(obj: &Map<String, Value>) -> bool {
    for bool_key in ["is_error", "isError", "interrupted"] {
        if let Some(val) = obj.get(bool_key)
            && val.as_bool() != Some(false)
        {
            return true;
        }
    }
    if let Some(status_val) = obj.get("status") {
        let Some(status) = status_val.as_str() else {
            return true;
        };
        if status.eq_ignore_ascii_case("error") || status.eq_ignore_ascii_case("failed") {
            return true;
        }
    }
    false
}

/// Extracts a structured exit code from standard response keys
/// (`exit_code`, `exitCode`, `returnCode`, `status_code`).
///
/// Any malformed or non-zero value fails closed by returning a non-zero code (`Some(code)`).
/// Returns `Some(0)` if at least one key was present and all were `0`, or `None` if absent.
#[must_use]
pub(crate) fn extract_structured_exit_code(obj: &Map<String, Value>) -> Option<i64> {
    let mut saw_zero = false;
    for key in ["exit_code", "exitCode", "returnCode", "status_code"] {
        if let Some(val) = obj.get(key) {
            let Some(code) = parse_exit_code_value(val) else {
                return Some(1);
            };
            if code != 0 {
                return Some(code);
            }
            saw_zero = true;
        }
    }
    if saw_zero { Some(0) } else { None }
}

fn parse_exit_code_value(val: &Value) -> Option<i64> {
    if let Some(n) = val.as_i64() {
        return Some(n);
    }
    if let Some(u) = val.as_u64() {
        return Some(i64::try_from(u).unwrap_or(1));
    }
    val.as_str().and_then(|s| s.trim().parse::<i64>().ok())
}

/// Verifies that a persisted SHA-256 receipt exists for `repo_root` and matches the
/// current worktree + `MERGE_HEAD` fingerprint.
///
/// # Errors
///
/// Returns an error if the receipt is missing, unreadable, or stale.
pub fn verify_claude_receipt(repo_root: &Path, env: &GuardEnv) -> Result<(), String> {
    let current_sha = compute_receipt_fingerprint(repo_root)?;
    let Some(receipt) = read_receipt(env, repo_root)? else {
        return Err(
            "fresh check receipt not found for dirty worktree; run the repository check command before stopping"
                .to_owned(),
        );
    };
    if receipt.worktree_sha256 != current_sha {
        return Err(
            "worktree changed since last verified check receipt; re-run the repository check command before stopping"
                .to_owned(),
        );
    }
    Ok(())
}
