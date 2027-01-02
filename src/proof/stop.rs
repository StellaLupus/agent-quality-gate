//! Stop-hook and `TaskCompleted` stateless `check-diff` gate and dirty-worktree detection.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use sha2::{Digest as _, Sha256};

use crate::audit::state_dir::verify_no_symlink_ancestors;
use crate::git_diff::plumbing::{
    GitExec, git_cmd_with, head_or_empty_tree_sanitized, load_merge_heads,
    load_merge_heads_sanitized, load_merge_heads_with, ls_files_stage_entry_with,
    ls_tree_entries_with,
};
use crate::git_diff::{DiffMode, DiffReport, Finding, check_diff};
use crate::guards::paths::{
    RepoPathTier, classify_mixed_manifest, classify_repo_rel_path, is_unlocked_repo_rel,
};
use crate::policy::{GuardEnv, GuardMode, PolicyEngine, ProofOfDoneMode};

use super::worktree::{
    compute_worktree_sha256_sanitized, compute_worktree_sha256_with, encode_hex,
    reject_non_ignored_special_files,
};
use super::{baseline_allows_stop, compute_worktree_sha256, read_receipt, remove_hybrid_baseline};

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
    let stdout =
        run_git_status_porcelain_z(repo_root, GitExec::Default, &["--untracked-files=normal"])?;
    if !stdout.is_empty() {
        return Ok(true);
    }

    load_merge_heads(repo_root).map(|mh| mh.is_some())
}

fn run_git_status_porcelain_z(
    repo_root: &Path,
    exec: GitExec<'_>,
    extra_args: &[&str],
) -> Result<Vec<u8>, String> {
    let mut cmd = git_cmd_with(repo_root, exec);
    cmd.args(["status", "--porcelain=v1", "-z"])
        .args(extra_args);
    let status_out = cmd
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
    Ok(status_out.stdout)
}

/// Returns `true` when `repo_root` requires a fresh repository check before `Stop` / `TaskCompleted`.
///
/// Returns `Ok(false)` only when `MERGE_HEAD` is absent and either the working tree is clean
/// or every changed/untracked/deleted/renamed path (`git status --porcelain=v1 -z --untracked-files=all`)
/// satisfies all four safety invariants:
/// 1. Allowed clean prose (`.md`, `.markdown`, `.txt` excluding build/dependency manifests,
///    `.rst`, `.adoc`, case-insensitive, non-empty stem) or `OpenSpec` change metadata
///    (`openspec/changes/<change>/.openspec.yaml` or `openspec/changes/archive/<change>/.openspec.yaml`).
/// 2. Not a mixed manifest (`classify_mixed_manifest(path).is_none()`) and `RepoPathTier::Clean`.
/// 3. No symlink ancestors on disk and, when present on disk, a regular non-symlink file.
/// 4. If present in `HEAD` (non-unborn) or the Git index, its Git mode is a regular file
///    (`100644` or `100755`), rejecting symlinks (`120000`) and submodules (`160000`).
///
/// Any Git execution error, non-UTF-8 output, or corrupt `HEAD`/`MERGE_HEAD` fails closed (`Err`).
///
/// # Errors
///
/// Returns an error if Git commands fail, return non-UTF-8 output, or `HEAD`/`MERGE_HEAD` is corrupt.
pub fn worktree_requires_fresh_check(
    repo_root: &Path,
    engine: &PolicyEngine,
) -> Result<bool, String> {
    if load_merge_heads_sanitized(repo_root)?.is_some() {
        return Ok(true);
    }

    let stdout = run_git_status_porcelain_z(
        repo_root,
        GitExec::SanitizedEnv,
        &["--untracked-files=all", "--ignore-submodules=none"],
    )?;
    if stdout.is_empty() {
        reject_non_ignored_special_files(repo_root, true)?;
        return Ok(false);
    }

    let Some(paths) = parse_porcelain_v1_z_paths(&stdout)? else {
        return Ok(true);
    };
    if paths.is_empty() {
        reject_non_ignored_special_files(repo_root, true)?;
        return Ok(false);
    }

    for path in &paths {
        if !is_skippable_prose_or_openspec_path(path, repo_root, engine)? {
            return Ok(true);
        }
    }

    let head_state = head_or_empty_tree_sanitized(repo_root)?;
    if let Some(head_sha) = head_state.commit_sha() {
        let path_refs: Vec<&str> = paths.iter().map(String::as_str).collect();
        let head_entries =
            ls_tree_entries_with(repo_root, GitExec::SanitizedEnv, head_sha, &path_refs)?;
        for path in &paths {
            if let Some(entry) = head_entries.get(path.as_str())
                && !is_regular_git_file_mode(&entry.mode)
            {
                return Ok(true);
            }
        }
    }

    for path in &paths {
        if let Some((mode, _)) = ls_files_stage_entry_with(repo_root, GitExec::SanitizedEnv, path)?
            && !is_regular_git_file_mode(&mode)
        {
            return Ok(true);
        }
    }

    reject_non_ignored_special_files(repo_root, true)?;
    Ok(false)
}

fn parse_porcelain_v1_z_paths(stdout: &[u8]) -> Result<Option<Vec<String>>, String> {
    if !stdout.ends_with(&[0]) {
        return Ok(None);
    }
    let trimmed = &stdout[..stdout.len() - 1];
    let parts: Vec<&[u8]> = trimmed.split(|&b| b == 0).collect();

    let mut paths = Vec::new();
    let mut idx = 0;
    while idx < parts.len() {
        let entry = std::str::from_utf8(parts[idx])
            .map_err(|err| format!("non-UTF-8 entry in git status -z (fail-closed): {err}"))?;
        let bytes = entry.as_bytes();
        if bytes.len() < 4 || bytes[2] != b' ' {
            return Ok(None);
        }
        let x = bytes[0];
        let y = bytes[1];
        if !is_allowed_porcelain_status_byte(x)
            || !is_allowed_porcelain_status_byte(y)
            || (x == b'D' && y == b'D')
            || (x == b'A' && y == b'A')
        {
            return Ok(None);
        }

        let path = &entry[3..];
        if path.is_empty() {
            return Ok(None);
        }
        paths.push(path.to_owned());
        idx += 1;

        if matches!(x, b'R' | b'C') || matches!(y, b'R' | b'C') {
            let Some(orig_raw) = parts.get(idx) else {
                return Ok(None);
            };
            let orig_path = std::str::from_utf8(orig_raw).map_err(|err| {
                format!("non-UTF-8 orig path in git status -z (fail-closed): {err}")
            })?;
            if orig_path.is_empty() {
                return Ok(None);
            }
            paths.push(orig_path.to_owned());
            idx += 1;
        }
    }

    Ok(Some(paths))
}

fn is_skippable_prose_or_openspec_path(
    path: &str,
    repo_root: &Path,
    engine: &PolicyEngine,
) -> Result<bool, String> {
    if !is_allowed_prose_or_openspec_path(path) {
        return Ok(false);
    }
    if classify_mixed_manifest(path).is_some() {
        return Ok(false);
    }
    let tier = classify_repo_rel_path(path, false, engine).map_err(|err| err.to_string())?;
    if tier != RepoPathTier::Clean {
        return Ok(false);
    }

    let full_path = repo_root.join(path);
    if verify_no_symlink_ancestors(repo_root, &full_path).is_err() {
        return Ok(false);
    }
    match fs::symlink_metadata(&full_path) {
        Ok(meta) => {
            if !meta.file_type().is_file() || meta.file_type().is_symlink() {
                return Ok(false);
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(_) => return Ok(false),
    }

    Ok(true)
}

fn is_allowed_prose_or_openspec_path(path: &str) -> bool {
    if path.is_empty() || path.contains('\\') {
        return false;
    }
    let segments: Vec<&str> = path.split('/').collect();
    if segments
        .iter()
        .any(|seg| seg.is_empty() || *seg == "." || *seg == "..")
    {
        return false;
    }
    if is_openspec_change_metadata(&segments) {
        return true;
    }
    is_clean_prose_segments(&segments)
}

fn is_openspec_change_metadata(segments: &[&str]) -> bool {
    match segments {
        ["openspec", "changes", change, ".openspec.yaml"] => *change != "archive",
        ["openspec", "changes", "archive", _change, ".openspec.yaml"] => true,
        _ => false,
    }
}

fn is_clean_prose_segments(segments: &[&str]) -> bool {
    let Some((file_name, dir_segments)) = segments.split_last() else {
        return false;
    };
    let Some((stem, ext)) = file_name.rsplit_once('.') else {
        return false;
    };
    if stem.is_empty() {
        return false;
    }
    match ext.to_ascii_lowercase().as_str() {
        "md" | "markdown" | "rst" | "adoc" => true,
        "txt" => !is_txt_manifest_path(file_name, dir_segments),
        _ => false,
    }
}

fn is_txt_manifest_path(file_name: &str, dir_segments: &[&str]) -> bool {
    let lower = file_name.to_ascii_lowercase();
    if lower == "cmakelists.txt"
        || lower == "runtime.txt"
        || lower.contains("requirements")
        || lower.contains("constraints")
    {
        return true;
    }
    dir_segments.iter().any(|seg| {
        seg.eq_ignore_ascii_case("requirements") || seg.eq_ignore_ascii_case("constraints")
    })
}

fn is_allowed_porcelain_status_byte(b: u8) -> bool {
    matches!(b, b' ' | b'M' | b'A' | b'D' | b'R' | b'C' | b'?')
}

fn is_regular_git_file_mode(mode: &str) -> bool {
    matches!(mode, "100644" | "100755")
}

/// Returns the effective proof-of-done mode for `engine` (`Off` when no project config).
#[must_use]
pub(crate) fn proof_mode(engine: &PolicyEngine) -> ProofOfDoneMode {
    engine
        .project()
        .map_or(ProofOfDoneMode::Off, |p| p.proof_of_done.effective_mode())
}

/// Runs the Stop/TaskCompleted gate with preloaded repository context and Hybrid Baseline.
///
/// Skips the gate in `Off` mode, allows when the baseline is absent/matching (removing it),
/// otherwise runs `check_diff_stop_gate` and, in `Receipt` mode, the fresh-receipt check.
/// Removes the baseline only after the gate succeeds.
///
/// # Errors
///
/// Returns an error when baseline handling, `check-diff`, receipt verification, or baseline
/// removal fails (fail-closed).
pub(crate) fn evaluate_stop_gate(
    repo_root: &Path,
    engine: &PolicyEngine,
    env: &GuardEnv,
    session_key: Option<&str>,
) -> Result<(), String> {
    let mode = proof_mode(engine);
    if mode == ProofOfDoneMode::Off {
        return Ok(());
    }
    if baseline_allows_stop(repo_root, env, session_key)? {
        return Ok(());
    }
    check_diff_stop_gate(repo_root, engine)?;
    if mode == ProofOfDoneMode::Receipt && worktree_requires_fresh_check(repo_root, engine)? {
        verify_claude_receipt(repo_root, env)?;
    }
    let _ = remove_hybrid_baseline(env, repo_root, session_key)?;
    Ok(())
}

/// Runs the stateless `check-diff` gate (`2B`) for `Stop` and `TaskCompleted`.
///
/// Blocks on:
/// - any `hard_violations` (Class A) or `exit_code == 2` (never unlockable);
/// - any `self_protection_changes` (Class B1, never unlockable);
/// - any `protected_changes` (Class B2) except when skipped by one of the two explicit
///   allowlists:
///   - `Interactive` mode: `governance_file_path`, `governance_file_symlink`,
///     `security_suppression`;
///   - active `SessionUnlocks`: strictly `quality_config_path`, `governance_file_path`,
///     `mixed_manifest` whose finding path is a clean repo-relative path unlocked for
///     Level 2 (`*_symlink`, `security_suppression`, `submodule_gitlink`, and
///     `path: None` are never skipped).
///
/// `worktree_requires_fresh_check` remains on the pure engine and is never relaxed.
///
/// # Errors
///
/// Returns a human-readable summary of blocking findings.
pub fn check_diff_stop_gate(repo_root: &Path, engine: &PolicyEngine) -> Result<(), String> {
    let report = check_diff(repo_root, &DiffMode::WorkingTree, engine.env());
    let mut blocking: Vec<&Finding> = Vec::new();
    blocking.extend(report.hard_violations.iter());
    blocking.extend(report.self_protection_changes.iter());
    let interactive = engine.effective_mode() == GuardMode::Interactive;
    for finding in &report.protected_changes {
        let interactive_allowed = interactive && is_stop_interactive_allowed_rule(&finding.rule);
        let unlock_allowed = is_stop_session_unlock_allowed_rule(&finding.rule)
            && finding
                .path
                .as_deref()
                .is_some_and(|path| is_unlocked_repo_rel(path, engine));
        if !(interactive_allowed || unlock_allowed) {
            blocking.push(finding);
        }
    }

    if blocking.is_empty() && report.exit_code != 2 {
        return Ok(());
    }
    Err(format_blocking_findings(&report, &blocking))
}

fn is_stop_interactive_allowed_rule(rule: &str) -> bool {
    matches!(
        rule,
        "governance_file_path" | "governance_file_symlink" | "security_suppression"
    )
}

fn is_stop_session_unlock_allowed_rule(rule: &str) -> bool {
    matches!(
        rule,
        "quality_config_path" | "governance_file_path" | "mixed_manifest"
    )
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

/// Computes the SHA-256 receipt fingerprint for `repo_root` (worktree state + `MERGE_HEAD`).
///
/// # Errors
///
/// Returns an error if worktree hashing or `MERGE_HEAD` loading fails.
pub fn compute_receipt_fingerprint(repo_root: &Path) -> Result<String, String> {
    let wt_sha = compute_worktree_sha256(repo_root)?;
    let merge_heads = load_merge_heads(repo_root)?;
    Ok(combine_receipt_fingerprint(&wt_sha, merge_heads))
}

/// Sanitized variant of [`compute_receipt_fingerprint`] that strips inherited `GIT_*`
/// environment variables and disables global/system Git config.
///
/// # Errors
///
/// Returns an error if worktree hashing or `MERGE_HEAD` loading fails.
pub(crate) fn compute_receipt_fingerprint_sanitized_env(
    repo_root: &Path,
) -> Result<String, String> {
    let wt_sha = compute_worktree_sha256_sanitized(repo_root)?;
    let merge_heads = load_merge_heads_sanitized(repo_root)?;
    Ok(combine_receipt_fingerprint(&wt_sha, merge_heads))
}

/// Computes the receipt fingerprint with inherited `GIT_*` env stripped and an explicit
/// [`GitExec`] profile.
///
/// # Errors
///
/// Returns an error if worktree hashing or `MERGE_HEAD` loading fails.
pub(crate) fn compute_receipt_fingerprint_with(
    repo_root: &Path,
    exec: GitExec<'_>,
) -> Result<String, String> {
    let wt_sha = compute_worktree_sha256_with(repo_root, exec)?;
    let merge_heads = load_merge_heads_with(repo_root, exec)?;
    Ok(combine_receipt_fingerprint(&wt_sha, merge_heads))
}

fn combine_receipt_fingerprint(wt_sha: &str, merge_heads: Option<Vec<String>>) -> String {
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
    encode_hex(&hasher.finalize())
}

/// Verifies that a persisted SHA-256 receipt exists for `repo_root` and matches the
/// current worktree + `MERGE_HEAD` fingerprint.
///
/// # Errors
///
/// Returns an error if the receipt is missing, unreadable, or stale.
pub fn verify_claude_receipt(repo_root: &Path, env: &GuardEnv) -> Result<(), String> {
    let current_sha = compute_receipt_fingerprint_sanitized_env(repo_root)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_porcelain_v1_z_handles_rename_copy_and_rejects_unknown_or_truncated()
    -> Result<(), String> {
        let rc = b"R  docs/new.md\0docs/old.md\0C  docs/copy.md\0src/app.py\0";
        assert_eq!(
            parse_porcelain_v1_z_paths(rc)?,
            Some(vec![
                "docs/new.md".to_owned(),
                "docs/old.md".to_owned(),
                "docs/copy.md".to_owned(),
                "src/app.py".to_owned(),
            ])
        );

        for rejected in [
            &b"T  docs/link.md\0"[..],
            &b" T docs/link.md\0"[..],
            &b"UU docs/a.md\0"[..],
            &b"DD docs/a.md\0"[..],
            &b"AA docs/a.md\0"[..],
            &b"!! docs/a.md\0"[..],
            &b"X  docs/a.md\0"[..],
            &b"R  docs/only-new.md\0"[..],
            &b"C  docs/only-new.md\0"[..],
            &b" M docs/no-nul"[..],
        ] {
            assert_eq!(
                parse_porcelain_v1_z_paths(rejected)?,
                None,
                "expected None for {:?}",
                String::from_utf8_lossy(rejected)
            );
        }
        Ok(())
    }

    #[test]
    fn is_stop_interactive_allowed_rule_only_allows_known_governance_and_suppression() {
        for allowed in [
            "governance_file_path",
            "governance_file_symlink",
            "security_suppression",
        ] {
            assert!(is_stop_interactive_allowed_rule(allowed), "{allowed}");
        }
        for blocked in [
            "quality_config_path",
            "quality_config_symlink",
            "mixed_manifest",
            "submodule_gitlink",
            "unknown_rule",
        ] {
            assert!(!is_stop_interactive_allowed_rule(blocked), "{blocked}");
        }
    }

    #[test]
    fn is_stop_session_unlock_allowed_rule_only_allows_three_level2_rules() {
        for allowed in [
            "quality_config_path",
            "governance_file_path",
            "mixed_manifest",
        ] {
            assert!(is_stop_session_unlock_allowed_rule(allowed), "{allowed}");
        }
        for blocked in [
            "quality_config_symlink",
            "governance_file_symlink",
            "security_suppression",
            "submodule_gitlink",
            "self_protection_config",
            "unknown_rule",
        ] {
            assert!(!is_stop_session_unlock_allowed_rule(blocked), "{blocked}");
        }
    }
}
