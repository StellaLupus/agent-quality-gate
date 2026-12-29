//! Isolated Git plumbing commands and NUL-delimited output parsers.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufRead as _, BufReader, ErrorKind, Read as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const MAX_MERGE_HEAD_BYTES: u64 = 1024 * 1024;
const LS_TREE_CHUNK_SIZE: usize = 256;

/// Resolved state of `HEAD` in a repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeadState {
    /// Normal repository with an existing `HEAD` commit SHA.
    Commit(String),
    /// Unborn `HEAD` (before first commit) with dynamically computed empty-tree OID.
    Unborn { empty_tree_oid: String },
}

impl HeadState {
    /// Returns the treeish identifier (`HEAD` commit SHA or empty-tree OID).
    #[must_use]
    pub fn treeish(&self) -> &str {
        match self {
            Self::Commit(sha) => sha.as_str(),
            Self::Unborn { empty_tree_oid } => empty_tree_oid.as_str(),
        }
    }

    /// Returns `Some(commit_sha)` when `HEAD` points to an existing commit.
    #[must_use]
    pub fn commit_sha(&self) -> Option<&str> {
        match self {
            Self::Commit(sha) => Some(sha.as_str()),
            Self::Unborn { .. } => None,
        }
    }
}

/// Status code parsed from `git diff --raw -z`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiffStatus {
    Added,
    Modified,
    Deleted,
    TypeChanged,
    Renamed(u8),
    Copied(u8),
    Unmerged,
    Other(String),
}

/// A single entry parsed from `git diff --raw -z --no-abbrev ... -M`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawDiffEntry {
    pub old_mode: String,
    pub new_mode: String,
    pub old_oid: String,
    pub new_oid: String,
    pub status: DiffStatus,
    pub old_path: String,
    pub new_path: Option<String>,
}

impl RawDiffEntry {
    /// Returns the destination path (`new_path` for renames/copies, otherwise `old_path`).
    #[must_use]
    pub fn effective_path(&self) -> &str {
        self.new_path.as_deref().unwrap_or(self.old_path.as_str())
    }
}

/// A single tree entry parsed from `git ls-tree -z`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeEntry {
    pub mode: String,
    pub object_type: String,
    pub oid: String,
}

/// Builds an isolated `git` command pinned to `repo_root`.
///
/// Disables pagers, fsmonitor, path quoting, relative diff paths, commit signature
/// verification, lazy fetches, glob/magic pathspecs, and external diff drivers while
/// preserving `GIT_INDEX_FILE`.
#[must_use]
pub fn git_cmd(repo_root: &Path) -> Command {
    git_cmd_inner(repo_root, false)
}

/// Variant of [`git_cmd`] that strips inherited `GIT_*` environment variables and
/// disables global/system Git config while preserving `GIT_NO_LAZY_FETCH=1` and
/// `GIT_LITERAL_PATHSPECS=1`.
#[must_use]
pub(crate) fn git_cmd_sanitized(repo_root: &Path) -> Command {
    git_cmd_inner(repo_root, true)
}

fn git_cmd_inner(repo_root: &Path, strip_git_env: bool) -> Command {
    let mut cmd = Command::new("git");
    if strip_git_env {
        for (key, _) in std::env::vars_os() {
            if key.as_encoded_bytes().starts_with(b"GIT_") {
                cmd.env_remove(&key);
            }
        }
    }
    cmd.arg("-C")
        .arg(repo_root)
        .arg("--no-pager")
        .args(["-c", "core.fsmonitor=false"])
        .args(["-c", "core.quotePath=false"])
        .args(["-c", "diff.relative=false"])
        .args(["-c", "log.showSignature=false"])
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_LITERAL_PATHSPECS", "1")
        .env_remove("GIT_GLOB_PATHSPECS")
        .env_remove("GIT_NOGLOB_PATHSPECS")
        .env_remove("GIT_ICASE_PATHSPECS")
        .env_remove("GIT_EXTERNAL_DIFF")
        .env_remove("GIT_DIFF_OPTS");
    if strip_git_env {
        cmd.env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null");
    }
    cmd
}

/// Resolves the canonical repository root via `git rev-parse --show-toplevel`.
///
/// # Errors
///
/// Returns an error if `cwd` is not inside a Git work tree or `git` fails.
pub fn find_repo_root(cwd: &Path) -> Result<PathBuf, String> {
    let out = run_git_bytes(cwd, &["rev-parse", "--show-toplevel"])?;
    let text = String::from_utf8(out)
        .map_err(|err| format!("git show-toplevel returned invalid UTF-8: {err}"))?;
    let trimmed = text.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        return Err("git show-toplevel returned empty path (fail-closed)".to_owned());
    }
    Ok(PathBuf::from(trimmed))
}

/// Validates `--base <ref>` against flag and revision-range injection before invoking `git`.
///
/// # Errors
///
/// Returns an error if `raw` is empty, starts with `-`, contains control characters, `..`, or `@{`.
pub fn validate_base_ref(raw: &str) -> Result<(), String> {
    if raw.is_empty() {
        return Err("base ref must not be empty (fail-closed)".to_owned());
    }
    if raw.starts_with('-') {
        return Err(format!(
            "base ref '{raw}' must not start with '-' (fail-closed)"
        ));
    }
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("base ref contains control characters (fail-closed)".to_owned());
    }
    if raw.contains("..") || raw.contains("@{") {
        return Err(format!(
            "base ref '{raw}' must not contain '..' or '@{{' (fail-closed)"
        ));
    }
    Ok(())
}

/// Resolves a revision string to a full commit OID.
///
/// # Errors
///
/// Returns an error if the revision does not resolve to a valid commit SHA.
pub fn resolve_commit(repo_root: &Path, rev: &str) -> Result<String, String> {
    resolve_commit_inner(repo_root, rev, false)
}

fn resolve_commit_inner(
    repo_root: &Path,
    rev: &str,
    strip_git_env: bool,
) -> Result<String, String> {
    let target = format!("{rev}^{{commit}}");
    let out = run_git_bytes_inner(
        repo_root,
        strip_git_env,
        &[
            "rev-parse",
            "--verify",
            "--quiet",
            "--end-of-options",
            &target,
        ],
    )?;
    let sha = parse_single_sha(&out, &format!("commit '{rev}'"))?;
    Ok(sha)
}

/// Computes `git merge-base <base_sha> <head_sha>`.
///
/// # Errors
///
/// Returns an error if no merge-base exists (orphan branch or shallow clone).
pub fn merge_base(repo_root: &Path, base_sha: &str, head_sha: &str) -> Result<String, String> {
    let out = run_git_bytes(repo_root, &["merge-base", base_sha, head_sha])?;
    parse_single_sha(&out, "merge-base")
}

/// Returns `HEAD` commit SHA or, for an unborn `HEAD`, the dynamically computed empty-tree OID.
///
/// # Errors
///
/// Returns an error if `HEAD` is neither a valid commit nor a valid unborn symbolic ref.
pub fn head_or_empty_tree(repo_root: &Path) -> Result<HeadState, String> {
    head_or_empty_tree_inner(repo_root, false)
}

/// Variant of [`head_or_empty_tree`] that strips inherited `GIT_*` environment variables and
/// disables global/system Git config while preserving all corrupt-ref fail-closed checks.
///
/// # Errors
///
/// Returns an error if `HEAD` is neither a valid commit nor a valid unborn symbolic ref.
pub(crate) fn head_or_empty_tree_sanitized(repo_root: &Path) -> Result<HeadState, String> {
    head_or_empty_tree_inner(repo_root, true)
}

fn head_or_empty_tree_inner(repo_root: &Path, strip_git_env: bool) -> Result<HeadState, String> {
    if let Ok(sha) = resolve_commit_inner(repo_root, "HEAD", strip_git_env) {
        return Ok(HeadState::Commit(sha));
    }
    // Confirm HEAD is a legitimate unborn symbolic ref rather than a corrupt ref/repository.
    let sym = git_cmd_inner(repo_root, strip_git_env)
        .args(["symbolic-ref", "--quiet", "HEAD"])
        .output()
        .map_err(|err| format!("failed to run git symbolic-ref HEAD: {err}"))?;
    if !sym.status.success() {
        return Err(
            "HEAD is neither a valid commit nor an unborn symbolic ref (fail-closed)".to_owned(),
        );
    }
    let symref = String::from_utf8(sym.stdout)
        .map_err(|err| format!("git symbolic-ref HEAD returned invalid UTF-8: {err}"))?;
    let symref = symref.trim();
    if symref.is_empty() {
        return Err("git symbolic-ref HEAD returned empty ref (fail-closed)".to_owned());
    }
    verify_symref_is_truly_unborn(repo_root, symref, strip_git_env)?;

    let empty_tree_oid = compute_empty_tree_oid(repo_root, strip_git_env)?;
    Ok(HeadState::Unborn { empty_tree_oid })
}

fn verify_symref_is_truly_unborn(
    repo_root: &Path,
    symref: &str,
    strip_git_env: bool,
) -> Result<(), String> {
    // 1. Loose ref file must not exist (if it exists while HEAD failed to resolve, it is corrupt).
    let loose_path = resolve_git_path(repo_root, symref, strip_git_env)?;
    match fs::symlink_metadata(&loose_path) {
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Ok(_) => {
            return Err(format!(
                "HEAD target ref '{symref}' exists on disk but failed to resolve (corrupt ref, fail-closed)"
            ));
        }
        Err(err) => {
            return Err(format!(
                "failed to stat HEAD target ref '{symref}' (fail-closed): {err}"
            ));
        }
    }

    // 2. Packed refs must either not exist or be a readable regular UTF-8 file without symref.
    check_packed_refs_absent(repo_root, symref, strip_git_env)?;

    // 3. Git's ref backend (including reftable or non-commit targets) must not resolve symref.
    let verify = git_cmd_inner(repo_root, strip_git_env)
        .args([
            "rev-parse",
            "--verify",
            "--quiet",
            "--end-of-options",
            symref,
        ])
        .output()
        .map_err(|err| format!("failed to run git rev-parse --verify '{symref}': {err}"))?;
    if verify.status.success() {
        return Err(format!(
            "HEAD target ref '{symref}' exists but is not a valid commit (fail-closed)"
        ));
    }

    Ok(())
}

fn check_packed_refs_absent(
    repo_root: &Path,
    symref: &str,
    strip_git_env: bool,
) -> Result<(), String> {
    let packed_path = resolve_git_path(repo_root, "packed-refs", strip_git_env)?;
    let meta = match fs::symlink_metadata(&packed_path) {
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Ok(m) => m,
        Err(err) => {
            return Err(format!("failed to stat packed-refs (fail-closed): {err}"));
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(
            "packed-refs must be a regular file, not a symlink or directory (fail-closed)"
                .to_owned(),
        );
    }
    let file = File::open(&packed_path)
        .map_err(|err| format!("failed to open packed-refs (fail-closed): {err}"))?;
    let reader = BufReader::new(file);
    for line_res in reader.lines() {
        let line = line_res
            .map_err(|err| format!("failed to read packed-refs as UTF-8 (fail-closed): {err}"))?;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('^') {
            continue;
        }
        if let Some((_, ref_name)) = trimmed.split_once(' ')
            && ref_name.trim() == symref
        {
            return Err(format!(
                "HEAD target ref '{symref}' exists in packed-refs but failed to resolve (corrupt ref, fail-closed)"
            ));
        }
    }
    Ok(())
}

fn resolve_git_path(
    repo_root: &Path,
    sub_path: &str,
    strip_git_env: bool,
) -> Result<PathBuf, String> {
    let raw = run_git_bytes_inner(
        repo_root,
        strip_git_env,
        &["rev-parse", "--git-path", sub_path],
    )?;
    let text = String::from_utf8(raw)
        .map_err(|err| format!("git --git-path '{sub_path}' returned invalid UTF-8: {err}"))?;
    let trimmed = text.trim_end_matches(['\r', '\n']);
    let candidate = Path::new(trimmed);
    if candidate.is_absolute() {
        Ok(candidate.to_path_buf())
    } else {
        Ok(repo_root.join(candidate))
    }
}

fn compute_empty_tree_oid(repo_root: &Path, strip_git_env: bool) -> Result<String, String> {
    let mut child = git_cmd_inner(repo_root, strip_git_env)
        .args(["hash-object", "-t", "tree", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("failed to spawn git hash-object: {err}"))?;
    drop(child.stdin.take());
    let output = child
        .wait_with_output()
        .map_err(|err| format!("failed to wait on git hash-object: {err}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("git hash-object failed: {stderr}"));
    }
    parse_single_sha(&output.stdout, "empty tree OID")
}

/// Executes `git diff --raw -z --no-abbrev --no-ext-diff --no-textconv --no-relative -M`
/// with additional `extra_args` and parses the entries.
///
/// # Errors
///
/// Returns an error if `git diff` fails or returns malformed/non-UTF-8 output.
pub fn diff_raw_entries(
    repo_root: &Path,
    extra_args: &[&str],
) -> Result<Vec<RawDiffEntry>, String> {
    let mut args = vec![
        "diff",
        "--raw",
        "-z",
        "--no-abbrev",
        "--no-ext-diff",
        "--no-textconv",
        "--no-relative",
        "--ignore-submodules=none",
        "-M",
    ];
    args.extend_from_slice(extra_args);
    let out = run_git_bytes(repo_root, &args)?;
    parse_raw_diff_z(&out)
}

fn parse_raw_diff_z(bytes: &[u8]) -> Result<Vec<RawDiffEntry>, String> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let mut parts: Vec<&[u8]> = bytes.split(|&b| b == 0).collect();
    if parts.last().is_some_and(|p| p.is_empty()) {
        parts.pop();
    }
    let mut entries = Vec::new();
    let mut idx = 0;
    while idx < parts.len() {
        let header = std::str::from_utf8(parts[idx])
            .map_err(|err| format!("non-UTF-8 header in git diff --raw -z: {err}"))?;
        let Some(rest) = header.strip_prefix(':') else {
            return Err(format!("unexpected git diff --raw header '{header}'"));
        };
        let mut fields = rest.split_ascii_whitespace();
        let (Some(old_mode), Some(new_mode), Some(old_oid), Some(new_oid), Some(status_raw)) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            return Err(format!("malformed git diff --raw header '{header}'"));
        };
        let status = parse_diff_status(status_raw);
        let needs_two_paths = matches!(status, DiffStatus::Renamed(_) | DiffStatus::Copied(_));
        idx += 1;
        let Some(old_path_bytes) = parts.get(idx) else {
            return Err("truncated path in git diff --raw -z".to_owned());
        };
        let old_path = std::str::from_utf8(old_path_bytes)
            .map_err(|err| format!("non-UTF-8 path in git diff --raw -z: {err}"))?
            .to_owned();
        idx += 1;
        let new_path = if needs_two_paths {
            let Some(new_path_bytes) = parts.get(idx) else {
                return Err("truncated destination path in git diff --raw -z".to_owned());
            };
            let path = std::str::from_utf8(new_path_bytes)
                .map_err(|err| format!("non-UTF-8 destination path in git diff --raw -z: {err}"))?
                .to_owned();
            idx += 1;
            Some(path)
        } else {
            None
        };
        entries.push(RawDiffEntry {
            old_mode: old_mode.to_owned(),
            new_mode: new_mode.to_owned(),
            old_oid: old_oid.to_owned(),
            new_oid: new_oid.to_owned(),
            status,
            old_path,
            new_path,
        });
    }
    Ok(entries)
}

fn parse_diff_status(raw: &str) -> DiffStatus {
    match raw {
        "A" => DiffStatus::Added,
        "M" => DiffStatus::Modified,
        "D" => DiffStatus::Deleted,
        "T" => DiffStatus::TypeChanged,
        "U" => DiffStatus::Unmerged,
        other => {
            if let Some(score) = other.strip_prefix('R') {
                DiffStatus::Renamed(score.parse::<u8>().unwrap_or(100))
            } else if let Some(score) = other.strip_prefix('C') {
                DiffStatus::Copied(score.parse::<u8>().unwrap_or(100))
            } else {
                DiffStatus::Other(other.to_owned())
            }
        }
    }
}

/// Lists untracked, non-ignored files in the working tree.
///
/// # Errors
///
/// Returns an error if `git ls-files` fails or produces non-UTF-8 paths.
pub fn list_untracked(repo_root: &Path) -> Result<Vec<String>, String> {
    let out = run_git_bytes(
        repo_root,
        &[
            "ls-files",
            "--others",
            "--exclude-standard",
            "--full-name",
            "-z",
        ],
    )?;
    let mut paths = Vec::new();
    for raw in out.split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        let path =
            std::str::from_utf8(raw).map_err(|err| format!("non-UTF-8 untracked path: {err}"))?;
        paths.push(path.to_owned());
    }
    Ok(paths)
}

/// Checks `.git/index` for hidden (`skip-worktree`, `assume-unchanged`) or `unmerged` entries.
///
/// Returns a list of `(path, reason)` violations.
///
/// # Errors
///
/// Returns an error if `git ls-files` fails or outputs non-UTF-8 data.
pub fn check_index_flags(repo_root: &Path) -> Result<Vec<(String, String)>, String> {
    let mut violations = Vec::new();

    let verbose = run_git_bytes(repo_root, &["ls-files", "-v", "--cached", "-z"])?;
    for raw in verbose.split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        if raw.len() < 3 || raw[1] != b' ' {
            return Err("malformed entry in git ls-files -v -z (fail-closed)".to_owned());
        }
        let tag = raw[0];
        let path = std::str::from_utf8(&raw[2..])
            .map_err(|err| format!("non-UTF-8 path in git ls-files -v: {err}"))?
            .to_owned();
        if tag == b'H' {
            continue;
        }
        let reason = if tag == b'S' {
            "index entry has skip-worktree flag ('S') (fail-closed)".to_owned()
        } else if tag == b'M' {
            "index entry is unmerged ('M') (fail-closed)".to_owned()
        } else if tag.is_ascii_lowercase() {
            format!(
                "index entry has assume-unchanged flag ('{}') (fail-closed)",
                char::from(tag)
            )
        } else {
            format!(
                "index entry has unexpected status tag ('{}') (fail-closed)",
                char::from(tag)
            )
        };
        violations.push((path, reason));
    }

    let unmerged = run_git_bytes(repo_root, &["ls-files", "-u", "-z"])?;
    for raw in unmerged.split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        let text = std::str::from_utf8(raw)
            .map_err(|err| format!("non-UTF-8 path in git ls-files -u: {err}"))?;
        let path = text.split_once('\t').map_or(text, |(_, p)| p).to_owned();
        violations.push((
            path,
            "unmerged conflict entry in git index (fail-closed)".to_owned(),
        ));
    }

    Ok(violations)
}

/// Scans commits in `merge_base_sha..head_sha` for forbidden CI-skip markers.
///
/// Returns `(commit_sha, matched_marker)` pairs.
///
/// # Errors
///
/// Returns an error if `git log` fails or outputs malformed/non-UTF-8 records.
pub fn scan_base_commits_for_ci_skip(
    repo_root: &Path,
    merge_base_sha: &str,
    head_sha: &str,
    markers: &[String],
) -> Result<Vec<(String, String)>, String> {
    if merge_base_sha == head_sha {
        return Ok(Vec::new());
    }
    let range = format!("{merge_base_sha}..{head_sha}");
    let out = run_git_bytes(
        repo_root,
        &[
            "log",
            "-z",
            "--no-show-signature",
            "--format=%H%x00%B",
            &range,
        ],
    )?;
    if out.is_empty() {
        return Ok(Vec::new());
    }
    let trimmed = out.strip_suffix(&[0]).unwrap_or(&out);
    let parts: Vec<&[u8]> = trimmed.split(|&b| b == 0).collect();
    if !parts.len().is_multiple_of(2) {
        return Err("malformed NUL-delimited output from git log -z (fail-closed)".to_owned());
    }

    let lower_markers: Vec<(&str, String)> = markers
        .iter()
        .map(|m| (m.as_str(), m.to_ascii_lowercase()))
        .collect();

    let mut findings = Vec::new();
    for pair in parts.as_chunks::<2>().0 {
        let sha = std::str::from_utf8(pair[0])
            .map_err(|err| format!("non-UTF-8 commit SHA in git log: {err}"))?
            .trim()
            .to_owned();
        let body = std::str::from_utf8(pair[1])
            .map_err(|err| format!("non-UTF-8 commit message in git log: {err}"))?;
        let lower_body = body.to_ascii_lowercase();
        for (orig, lower) in &lower_markers {
            if lower_body.contains(lower.as_str()) {
                findings.push((sha.clone(), (*orig).to_owned()));
            }
        }
    }
    Ok(findings)
}

/// Reads and validates `MERGE_HEAD` if a merge is currently in progress.
///
/// Returns `Ok(None)` when `MERGE_HEAD` does not exist.
///
/// # Errors
///
/// Returns an error if `MERGE_HEAD` is a symlink, directory, empty, non-UTF-8,
/// or contains invalid/unresolvable commit SHAs.
pub fn load_merge_heads(repo_root: &Path) -> Result<Option<Vec<String>>, String> {
    let full_path = resolve_git_path(repo_root, "MERGE_HEAD", false)?;

    let meta = match fs::symlink_metadata(&full_path) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(format!(
                "failed to stat MERGE_HEAD '{}' (fail-closed): {err}",
                full_path.display()
            ));
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(
            "MERGE_HEAD must be a regular file, not a symlink or directory (fail-closed)"
                .to_owned(),
        );
    }

    let file = File::open(&full_path)
        .map_err(|err| format!("failed to open MERGE_HEAD (fail-closed): {err}"))?;
    let mut buf = Vec::new();
    file.take(MAX_MERGE_HEAD_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| format!("failed to read MERGE_HEAD (fail-closed): {err}"))?;
    if buf.len() as u64 > MAX_MERGE_HEAD_BYTES {
        return Err("MERGE_HEAD exceeds size limit (fail-closed)".to_owned());
    }
    let content = String::from_utf8(buf)
        .map_err(|err| format!("MERGE_HEAD is not valid UTF-8 (fail-closed): {err}"))?;

    let mut parents = Vec::new();
    for line in content.lines() {
        let trimmed_line = line.trim();
        if trimmed_line.is_empty() {
            continue;
        }
        if !is_valid_hex_sha(trimmed_line) {
            return Err(format!(
                "invalid commit SHA '{trimmed_line}' in MERGE_HEAD (fail-closed)"
            ));
        }
        let resolved = resolve_commit(repo_root, trimmed_line)?;
        parents.push(resolved);
    }
    if parents.is_empty() {
        return Err("MERGE_HEAD is empty (fail-closed)".to_owned());
    }
    Ok(Some(parents))
}

/// Queries `git ls-tree -z <treeish> -- <paths...>` for the given paths.
///
/// # Errors
///
/// Returns an error if `git ls-tree` fails or outputs malformed/non-UTF-8 entries.
pub fn ls_tree_entries(
    repo_root: &Path,
    treeish: &str,
    paths: &[&str],
) -> Result<HashMap<String, TreeEntry>, String> {
    let mut result = HashMap::new();
    if paths.is_empty() {
        return Ok(result);
    }
    for chunk in paths.chunks(LS_TREE_CHUNK_SIZE) {
        let mut args = vec!["ls-tree", "-z", treeish, "--"];
        args.extend_from_slice(chunk);
        let out = run_git_bytes(repo_root, &args)?;
        for raw in out.split(|&b| b == 0) {
            if raw.is_empty() {
                continue;
            }
            let text = std::str::from_utf8(raw)
                .map_err(|err| format!("non-UTF-8 entry in git ls-tree: {err}"))?;
            let Some((meta, path)) = text.split_once('\t') else {
                return Err(format!("malformed git ls-tree entry '{text}'"));
            };
            let mut fields = meta.split_ascii_whitespace();
            let (Some(mode), Some(object_type), Some(oid)) =
                (fields.next(), fields.next(), fields.next())
            else {
                return Err(format!("malformed git ls-tree metadata '{meta}'"));
            };
            result.insert(
                path.to_owned(),
                TreeEntry {
                    mode: mode.to_owned(),
                    object_type: object_type.to_owned(),
                    oid: oid.to_owned(),
                },
            );
        }
    }
    Ok(result)
}

/// Queries the staged index entry for a single path via `git ls-files --stage -z -- <path>`.
///
/// # Errors
///
/// Returns an error if `git ls-files` fails or returns malformed/non-UTF-8 output.
pub fn ls_files_stage_entry(
    repo_root: &Path,
    path: &str,
) -> Result<Option<(String, String)>, String> {
    let out = run_git_bytes(repo_root, &["ls-files", "--stage", "-z", "--", path])?;
    for raw in out.split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        let text = std::str::from_utf8(raw)
            .map_err(|err| format!("non-UTF-8 entry in git ls-files --stage: {err}"))?;
        let Some((meta, entry_path)) = text.split_once('\t') else {
            return Err(format!("malformed git ls-files --stage entry '{text}'"));
        };
        let mut fields = meta.split_ascii_whitespace();
        let (Some(mode), Some(oid), Some(stage)) = (fields.next(), fields.next(), fields.next())
        else {
            return Err(format!("malformed git ls-files --stage metadata '{meta}'"));
        };
        if stage == "0" && entry_path == path {
            return Ok(Some((mode.to_owned(), oid.to_owned())));
        }
    }
    Ok(None)
}

/// Returns `true` if `oid` consists solely of ASCII `'0'` characters (Git's null OID).
#[must_use]
pub fn is_zero_oid(oid: &str) -> bool {
    !oid.is_empty() && oid.bytes().all(|b| b == b'0')
}

fn run_git_bytes(repo_root: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    run_git_bytes_inner(repo_root, false, args)
}

fn run_git_bytes_inner(
    repo_root: &Path,
    strip_git_env: bool,
    args: &[&str],
) -> Result<Vec<u8>, String> {
    let out = git_cmd_inner(repo_root, strip_git_env)
        .args(args)
        .output()
        .map_err(|err| format!("failed to execute git {args:?}: {err}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "git {} failed ({}): {}",
            args.first().copied().unwrap_or(""),
            out.status,
            stderr.trim()
        ));
    }
    Ok(out.stdout)
}

fn parse_single_sha(bytes: &[u8], label: &str) -> Result<String, String> {
    let text = std::str::from_utf8(bytes)
        .map_err(|err| format!("git returned non-UTF-8 {label}: {err}"))?;
    let sha = text.trim();
    if !is_valid_hex_sha(sha) {
        return Err(format!("invalid {label} '{sha}' (fail-closed)"));
    }
    Ok(sha.to_owned())
}

fn is_valid_hex_sha(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}
