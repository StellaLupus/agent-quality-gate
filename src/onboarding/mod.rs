//! Repository onboarding commands (`inspect`, `init`, `doctor`, `verify`) and workspace helpers.

pub mod workspace;

use std::path::Path;

use crate::escape_json_string;

/// Formats a fail-closed onboarding JSON error envelope (`exit_code: 2`) with trailing newline.
#[must_use]
pub fn format_onboarding_json_error(message: &str) -> String {
    let clean = if message.trim().is_empty() {
        "onboarding command failed (fail-closed)"
    } else {
        message
    };
    let escaped = escape_json_string(clean);
    format!("{{\"status\":\"error\",\"exit_code\":2,\"error\":\"{escaped}\"}}\n")
}

/// Temporary fail-closed handler for `inspect` until stack inspection is wired in task 2.2.
///
/// # Errors
///
/// Always returns an error (first verifying `cwd` is inside a Git repository).
pub fn run_inspect_stub(cwd: &Path) -> Result<(), String> {
    let _repo_root = workspace::find_repo_root(cwd)?;
    Err("inspect command is not yet implemented (fail-closed)".to_owned())
}

/// Temporary fail-closed handler for `init` until repository onboarding is wired in task 4.1.
///
/// # Errors
///
/// Always returns an error (first verifying `cwd` is inside a Git repository).
pub fn run_init_stub(cwd: &Path) -> Result<(), String> {
    let _repo_root = workspace::find_repo_root(cwd)?;
    Err("init command is not yet implemented (fail-closed)".to_owned())
}

/// Temporary fail-closed handler for `doctor` until diagnostics are wired in task 4.2.
///
/// # Errors
///
/// Always returns an error (first verifying `cwd` is inside a Git repository).
pub fn run_doctor_stub(cwd: &Path) -> Result<(), String> {
    let _repo_root = workspace::find_repo_root(cwd)?;
    Err("doctor command is not yet implemented (fail-closed)".to_owned())
}

/// Temporary fail-closed handler for `verify` until canary verification is wired in task 5.2.
///
/// # Errors
///
/// Always returns an error (first verifying `cwd` is inside a Git repository).
pub fn run_verify_stub(cwd: &Path) -> Result<(), String> {
    let _repo_root = workspace::find_repo_root(cwd)?;
    Err("verify command is not yet implemented (fail-closed)".to_owned())
}
