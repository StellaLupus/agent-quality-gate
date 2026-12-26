//! Offline commit-message guard (`check-commit-msg <file>`, design §7 / `7A`).

use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Path, PathBuf};

use crate::policy::EmbeddedPolicies;

use super::plumbing::git_cmd;

/// Maximum permitted commit message file size (`16 MiB` = `16_777_216` bytes).
pub const MAX_COMMIT_MSG_BYTES: u64 = 16 * 1024 * 1024;

const SCISSORS_BODY: &str = " ------------------------ >8 ------------------------";

/// Validates a commit message file against forbidden CI-skip markers.
///
/// - Enforces strict UTF-8 and the `16 MiB` file size limit.
/// - Checks ordinary and commented lines (e.g., `# [ci skip]`).
/// - Strips ONLY a valid `git commit -v` scissors block (`<prefix> ------------------------ >8 ------------------------`
///   followed by empty or `<prefix>`-prefixed lines and then `diff --git `), using
///   `core.commentString`, falling back to `core.commentChar`, and defaulting to `"#"`.
///
/// # Errors
///
/// Returns a descriptive error string if the file cannot be read, exceeds `16 MiB`,
/// contains invalid UTF-8, or includes any forbidden CI-skip marker.
pub fn check_commit_msg_file(path: &Path, cwd: Option<&Path>) -> Result<(), String> {
    let raw = read_commit_msg_bounded(path)?;
    let prefix = resolve_comment_prefix(path, cwd);
    let effective = strip_valid_scissors_block(&raw, &prefix);

    let embedded = EmbeddedPolicies::load().map_err(|err| err.to_string())?;
    let lower = effective.to_ascii_lowercase();
    for marker in &embedded.hard_invariants.ci_skip_markers {
        if lower.contains(&marker.to_ascii_lowercase()) {
            return Err(format!(
                "commit message contains forbidden CI-skip marker '{marker}' (fail-closed)"
            ));
        }
    }
    Ok(())
}

fn read_commit_msg_bounded(path: &Path) -> Result<String, String> {
    let link_meta = fs::symlink_metadata(path).map_err(|err| {
        format!(
            "failed to stat commit message '{}' (fail-closed): {err}",
            path.display()
        )
    })?;
    let is_regular = if link_meta.file_type().is_symlink() {
        fs::metadata(path)
            .map_err(|err| {
                format!(
                    "failed to stat commit message target '{}' (fail-closed): {err}",
                    path.display()
                )
            })?
            .file_type()
            .is_file()
    } else {
        link_meta.file_type().is_file()
    };
    if !is_regular {
        return Err(format!(
            "commit message '{}' must be a regular file (fail-closed)",
            path.display()
        ));
    }

    let file = File::open(path).map_err(|err| {
        format!(
            "failed to open commit message '{}' (fail-closed): {err}",
            path.display()
        )
    })?;
    let mut buf = Vec::new();
    file.take(MAX_COMMIT_MSG_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| {
            format!(
                "failed to read commit message '{}' (fail-closed): {err}",
                path.display()
            )
        })?;
    if buf.len() as u64 > MAX_COMMIT_MSG_BYTES {
        return Err(format!(
            "commit message '{}' exceeds maximum size of {MAX_COMMIT_MSG_BYTES} bytes (fail-closed)",
            path.display()
        ));
    }
    String::from_utf8(buf).map_err(|err| {
        format!(
            "commit message '{}' is not valid UTF-8 (fail-closed): {err}",
            path.display()
        )
    })
}

fn resolve_comment_prefix(path: &Path, cwd: Option<&Path>) -> String {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if parent.is_absolute() {
            candidates.push(parent.to_path_buf());
        } else if let Some(c) = cwd {
            candidates.push(c.join(parent));
        } else {
            candidates.push(parent.to_path_buf());
        }
    }
    if let Some(c) = cwd {
        candidates.push(c.to_path_buf());
    }

    for dir in candidates {
        if !is_git_context_dir(&dir) {
            continue;
        }
        if let Some(prefix) = read_git_config_prefix(&dir, "core.commentString") {
            return prefix;
        }
        if let Some(prefix) = read_git_config_prefix(&dir, "core.commentChar") {
            return prefix;
        }
        return "#".to_owned();
    }
    "#".to_owned()
}

fn is_git_context_dir(dir: &Path) -> bool {
    git_cmd(dir)
        .args(["rev-parse", "--git-dir"])
        .output()
        .is_ok_and(|out| out.status.success())
}

fn read_git_config_prefix(dir: &Path, key: &str) -> Option<String> {
    let output = git_cmd(dir).args(["config", "--get", key]).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    sanitize_comment_prefix(&text)
}

fn sanitize_comment_prefix(raw: &str) -> Option<String> {
    let without_nl = raw.strip_suffix('\n').unwrap_or(raw);
    let without_cr = without_nl.strip_suffix('\r').unwrap_or(without_nl);
    if without_cr.is_empty()
        || without_cr.eq_ignore_ascii_case("auto")
        || without_cr.trim().is_empty()
        || without_cr.contains('\n')
        || without_cr.contains('\r')
    {
        None
    } else {
        Some(without_cr.to_owned())
    }
}

fn strip_valid_scissors_block<'a>(text: &'a str, prefix: &str) -> &'a str {
    let scissors_line = format!("{prefix}{SCISSORS_BODY}");
    let lines: Vec<(usize, &str)> = collect_line_offsets(text);
    for (idx, &(offset, line)) in lines.iter().enumerate() {
        if line == scissors_line && has_diff_after_scissors(&lines[idx + 1..], prefix) {
            return &text[..offset];
        }
    }
    text
}

fn has_diff_after_scissors(tail: &[(usize, &str)], prefix: &str) -> bool {
    for &(_, line) in tail {
        if line.starts_with("diff --git ") {
            return true;
        }
        if line.trim().is_empty() || line.starts_with(prefix) {
            continue;
        }
        return false;
    }
    false
}

fn collect_line_offsets(text: &str) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    let mut offset = 0;
    for raw_line in text.split_inclusive('\n') {
        let without_lf = raw_line.strip_suffix('\n').unwrap_or(raw_line);
        let stripped = without_lf.strip_suffix('\r').unwrap_or(without_lf);
        out.push((offset, stripped));
        offset += raw_line.len();
    }
    out
}
