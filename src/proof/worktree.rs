//! Deterministic SHA-256 worktree fingerprinting for Proof-of-Done receipts.

use std::collections::{BTreeSet, HashSet};
use std::fs::{self, File};
use std::io::{ErrorKind, Read as _};
use std::path::{Path, PathBuf};

use sha2::{Digest as _, Sha256};

use crate::git_diff::plumbing::{
    HeadState, git_cmd, git_cmd_sanitized, head_or_empty_tree, head_or_empty_tree_sanitized,
};

use super::git_sanitized::SanitizedGit;

const STREAM_CHUNK_BYTES: usize = 64 * 1024;

type PathBytesSet = BTreeSet<Vec<u8>>;
type WorktreePathSets = (PathBytesSet, PathBytesSet);

/// Computes a deterministic lowercase hex SHA-256 fingerprint of the repository state:
/// `HEAD`, staged index diff (`--no-renames`), `git ls-files -v` flags, modified/deleted
/// tracked working-tree entries, and sorted untracked files.
///
/// Checks `fs::symlink_metadata` before opening any path so FIFOs/sockets/devices fail
/// closed immediately without hanging.
///
/// # Errors
///
/// Returns an error if Git commands fail, paths cannot be stat'd/read, or a FIFO/special
/// file is encountered in the working tree.
pub fn compute_worktree_sha256(repo_root: &Path) -> Result<String, String> {
    compute_worktree_sha256_inner(repo_root, false, None)
}

/// Variant of [`compute_worktree_sha256`] that strips inherited `GIT_*` environment variables
/// before invoking Git, used by `verify` Contour A under potentially poisoned environments.
///
/// # Errors
///
/// Returns an error if Git commands fail, paths cannot be stat'd/read, or a FIFO/special
/// file is encountered in the working tree.
pub(crate) fn compute_worktree_sha256_sanitized(repo_root: &Path) -> Result<String, String> {
    compute_worktree_sha256_inner(repo_root, true, None)
}

/// Variant of [`compute_worktree_sha256`] that runs an explicit sanitized absolute `git` binary.
///
/// # Errors
///
/// Returns an error if Git commands fail, paths cannot be stat'd/read, or a FIFO/special
/// file is encountered in the working tree.
pub(crate) fn compute_worktree_sha256_sanitized_with_git(
    repo_root: &Path,
    git: &SanitizedGit<'_>,
) -> Result<String, String> {
    compute_worktree_sha256_inner(repo_root, true, Some(git))
}

fn compute_worktree_sha256_inner(
    repo_root: &Path,
    strip_git_env: bool,
    git: Option<&SanitizedGit<'_>>,
) -> Result<String, String> {
    let mut hasher = Sha256::new();
    let head = resolve_head(repo_root, strip_git_env, git)?;
    match &head {
        HeadState::Commit(sha) => update_tagged(&mut hasher, b"HEAD:COMMIT", sha.as_bytes()),
        HeadState::Unborn { empty_tree_oid } => {
            update_tagged(&mut hasher, b"HEAD:UNBORN", empty_tree_oid.as_bytes());
        }
    }
    let (mut tracked_paths, untracked_paths) =
        hash_git_state(&mut hasher, repo_root, strip_git_env, git, &head)?;
    update_tagged(&mut hasher, b"SECTION", b"TRACKED_WT");
    for rel_bytes in std::mem::take(&mut tracked_paths) {
        hash_worktree_entry(&mut hasher, repo_root, &rel_bytes)?;
    }
    update_tagged(&mut hasher, b"SECTION", b"UNTRACKED");
    for rel_bytes in untracked_paths {
        hash_worktree_entry(&mut hasher, repo_root, &rel_bytes)?;
    }
    reject_non_ignored_special_files_inner(repo_root, strip_git_env, git)?;
    Ok(encode_hex(&hasher.finalize()))
}

fn resolve_head(
    repo_root: &Path,
    strip_git_env: bool,
    git: Option<&SanitizedGit<'_>>,
) -> Result<HeadState, String> {
    if let Some(git) = git {
        git.head_or_empty_tree()
    } else if strip_git_env {
        head_or_empty_tree_sanitized(repo_root)
    } else {
        head_or_empty_tree(repo_root)
    }
}

fn hash_git_state(
    hasher: &mut Sha256,
    repo_root: &Path,
    strip_git_env: bool,
    git: Option<&SanitizedGit<'_>>,
    head: &HeadState,
) -> Result<WorktreePathSets, String> {
    let cached_diff = run_git_bytes(
        repo_root,
        strip_git_env,
        git,
        &[
            "diff",
            "--raw",
            "-z",
            "--no-abbrev",
            "--no-ext-diff",
            "--no-textconv",
            "--no-relative",
            "--ignore-submodules=none",
            "--cached",
            "--no-renames",
            head.treeish(),
        ],
    )?;
    update_tagged(hasher, b"CACHED_DIFF", &cached_diff);
    let ls_files_v = run_git_bytes(
        repo_root,
        strip_git_env,
        git,
        &["ls-files", "-v", "--cached", "-z"],
    )?;
    update_tagged(hasher, b"LS_FILES_V", &ls_files_v);
    let diff_files = run_git_bytes(
        repo_root,
        strip_git_env,
        git,
        &[
            "diff-files",
            "--raw",
            "-z",
            "--no-abbrev",
            "--no-renames",
            "--ignore-submodules=none",
        ],
    )?;
    update_tagged(hasher, b"DIFF_FILES_RAW", &diff_files);
    let tracked_paths = parse_diff_files_paths(&diff_files)?;
    let untracked_out = run_git_bytes(
        repo_root,
        strip_git_env,
        git,
        &[
            "ls-files",
            "--others",
            "--exclude-standard",
            "--full-name",
            "-z",
        ],
    )?;
    let mut untracked_paths = BTreeSet::new();
    for raw in untracked_out.split(|&b| b == 0) {
        if !raw.is_empty() {
            untracked_paths.insert(raw.to_vec());
        }
    }
    Ok((tracked_paths, untracked_paths))
}

pub(crate) fn reject_non_ignored_special_files(
    repo_root: &Path,
    strip_git_env: bool,
) -> Result<(), String> {
    reject_non_ignored_special_files_inner(repo_root, strip_git_env, None)
}

fn reject_non_ignored_special_files_inner(
    repo_root: &Path,
    strip_git_env: bool,
    git: Option<&SanitizedGit<'_>>,
) -> Result<(), String> {
    let skip_entries = collect_ignored_and_gitlink_paths(repo_root, strip_git_env, git)?;

    let mut stack: Vec<(PathBuf, Vec<u8>)> = vec![(repo_root.to_path_buf(), Vec::new())];
    while let Some((dir, rel_prefix)) = stack.pop() {
        let entries = fs::read_dir(&dir).map_err(|err| {
            format!(
                "failed to read directory '{}' while scanning worktree: {err}",
                dir.display()
            )
        })?;
        for entry_res in entries {
            let entry = entry_res.map_err(|err| {
                format!(
                    "failed to iterate directory '{}' while scanning worktree: {err}",
                    dir.display()
                )
            })?;
            let name = entry.file_name();
            let name_bytes = name.as_encoded_bytes();
            if name_bytes == b".git" {
                continue;
            }
            let rel_bytes = join_rel_bytes(&rel_prefix, name_bytes);
            if skip_entries.contains(&rel_bytes) {
                continue;
            }
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).map_err(|err| {
                format!(
                    "failed to stat worktree entry '{}' (fail-closed): {err}",
                    path.display()
                )
            })?;
            let ft = meta.file_type();
            if ft.is_symlink() || ft.is_file() {
                continue;
            }
            if ft.is_dir() {
                stack.push((path, rel_bytes));
            } else {
                return Err(format!(
                    "refusing to hash special file (FIFO/socket/device) '{}' (fail-closed)",
                    path.display()
                ));
            }
        }
    }
    Ok(())
}

fn collect_ignored_and_gitlink_paths(
    repo_root: &Path,
    strip_git_env: bool,
    git: Option<&SanitizedGit<'_>>,
) -> Result<HashSet<Vec<u8>>, String> {
    let ignored_out = run_git_bytes(
        repo_root,
        strip_git_env,
        git,
        &[
            "ls-files",
            "--others",
            "--ignored",
            "--exclude-standard",
            "--directory",
            "--full-name",
            "-z",
        ],
    )?;
    let mut skip: HashSet<Vec<u8>> = HashSet::new();
    for raw in ignored_out.split(|&b| b == 0) {
        if !raw.is_empty() {
            let trimmed = raw.strip_suffix(b"/").unwrap_or(raw);
            skip.insert(trimmed.to_vec());
        }
    }
    let stage_out = run_git_bytes(
        repo_root,
        strip_git_env,
        git,
        &["ls-files", "--stage", "-z"],
    )?;
    for raw in stage_out.split(|&b| b == 0) {
        if raw.starts_with(b"160000 ")
            && let Some(tab_pos) = raw.iter().position(|&b| b == b'\t')
        {
            skip.insert(raw[tab_pos + 1..].to_vec());
        }
    }
    Ok(skip)
}

fn join_rel_bytes(prefix: &[u8], name: &[u8]) -> Vec<u8> {
    if prefix.is_empty() {
        return name.to_vec();
    }
    let mut out = Vec::with_capacity(prefix.len() + 1 + name.len());
    out.extend_from_slice(prefix);
    out.push(b'/');
    out.extend_from_slice(name);
    out
}

fn parse_diff_files_paths(bytes: &[u8]) -> Result<BTreeSet<Vec<u8>>, String> {
    let mut paths = BTreeSet::new();
    if bytes.is_empty() {
        return Ok(paths);
    }
    let mut parts: Vec<&[u8]> = bytes.split(|&b| b == 0).collect();
    if parts.last().is_some_and(|p| p.is_empty()) {
        parts.pop();
    }
    let mut idx = 0;
    while idx < parts.len() {
        let header = parts[idx];
        if !header.starts_with(b":") {
            return Err("unexpected header in git diff-files --raw -z (fail-closed)".to_owned());
        }
        idx += 1;
        let Some(path_bytes) = parts.get(idx) else {
            return Err("truncated path in git diff-files --raw -z (fail-closed)".to_owned());
        };
        paths.insert((*path_bytes).to_vec());
        idx += 1;
    }
    Ok(paths)
}

fn hash_worktree_entry(
    hasher: &mut Sha256,
    repo_root: &Path,
    rel_bytes: &[u8],
) -> Result<(), String> {
    update_tagged(hasher, b"PATH", rel_bytes);
    #[cfg(unix)]
    let full_path = {
        use std::os::unix::ffi::OsStrExt as _;
        repo_root.join(Path::new(std::ffi::OsStr::from_bytes(rel_bytes)))
    };
    #[cfg(not(unix))]
    let full_path = {
        let rel_str = std::str::from_utf8(rel_bytes)
            .map_err(|err| format!("non-UTF-8 path in worktree (fail-closed): {err}"))?;
        repo_root.join(Path::new(rel_str))
    };

    let meta = match fs::symlink_metadata(&full_path) {
        Err(err) if err.kind() == ErrorKind::NotFound => {
            update_tagged(hasher, b"KIND", b"Deleted");
            return Ok(());
        }
        Err(err) => {
            return Err(format!(
                "failed to stat worktree path '{}' (fail-closed): {err}",
                full_path.display()
            ));
        }
        Ok(m) => m,
    };

    let ft = meta.file_type();
    if ft.is_symlink() {
        let target = fs::read_link(&full_path).map_err(|err| {
            format!(
                "failed to read symlink '{}' (fail-closed): {err}",
                full_path.display()
            )
        })?;
        update_tagged(hasher, b"KIND", b"Symlink");
        update_tagged(hasher, b"LINK", target.as_os_str().as_encoded_bytes());
        return Ok(());
    }
    if ft.is_dir() {
        update_tagged(hasher, b"KIND", b"DirOrGitlink");
        return Ok(());
    }
    if !ft.is_file() {
        return Err(format!(
            "refusing to hash special file (FIFO/socket/device) '{}' (fail-closed)",
            full_path.display()
        ));
    }

    update_tagged(hasher, b"KIND", b"File");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let mode = meta.mode() & 0o7777;
        update_tagged(hasher, b"MODE", &mode.to_be_bytes());
    }
    stream_regular_file(hasher, &full_path, &meta)
}

fn stream_regular_file(
    hasher: &mut Sha256,
    full_path: &Path,
    link_meta: &fs::Metadata,
) -> Result<(), String> {
    let mut file = File::open(full_path).map_err(|err| {
        format!(
            "failed to open worktree file '{}' (fail-closed): {err}",
            full_path.display()
        )
    })?;
    let fd_meta = file.metadata().map_err(|err| {
        format!(
            "failed to stat open worktree file '{}' (fail-closed): {err}",
            full_path.display()
        )
    })?;
    if !fd_meta.file_type().is_file() {
        return Err(format!(
            "open worktree path '{}' is not a regular file (fail-closed)",
            full_path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if fd_meta.dev() != link_meta.dev() || fd_meta.ino() != link_meta.ino() {
            return Err(format!(
                "worktree file '{}' changed identity between stat and open (fail-closed)",
                full_path.display()
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = link_meta;

    let expected_len = fd_meta.len();
    hasher.update(expected_len.to_be_bytes());

    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    let mut total_read: u64 = 0;
    loop {
        let n = file.read(&mut buf).map_err(|err| {
            format!(
                "failed to read worktree file '{}' (fail-closed): {err}",
                full_path.display()
            )
        })?;
        if n == 0 {
            break;
        }
        total_read = total_read.saturating_add(n as u64);
        hasher.update(&buf[..n]);
    }
    if total_read != expected_len {
        return Err(format!(
            "worktree file '{}' size changed during hashing (expected {expected_len}, read {total_read}, fail-closed)",
            full_path.display()
        ));
    }
    Ok(())
}

fn update_tagged(hasher: &mut Sha256, tag: &[u8], data: &[u8]) {
    hasher.update(tag);
    hasher.update((data.len() as u64).to_be_bytes());
    hasher.update(data);
}

fn worktree_git_cmd(repo_root: &Path, strip_git_env: bool) -> std::process::Command {
    if strip_git_env {
        git_cmd_sanitized(repo_root)
    } else {
        git_cmd(repo_root)
    }
}

fn run_git_bytes(
    repo_root: &Path,
    strip_git_env: bool,
    git: Option<&SanitizedGit<'_>>,
    args: &[&str],
) -> Result<Vec<u8>, String> {
    let out = match git {
        Some(git) => git.command().args(args).output(),
        None => worktree_git_cmd(repo_root, strip_git_env)
            .args(args)
            .output(),
    }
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

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempDirGuard(PathBuf);

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn compute_worktree_sha256_sanitized_rejects_corrupt_loose_head_ref()
    -> Result<(), Box<dyn std::error::Error>> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "qg-worktree-corrupt-ref-{}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;
        let _guard = TempDirGuard(dir.clone());

        let init = Command::new("git")
            .args(["init", "-q", "-b", "main"])
            .current_dir(&dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .status()?;
        assert!(init.success(), "git init failed");

        let ref_path = dir.join(".git/refs/heads/main");
        if let Some(parent) = ref_path.parent() {
            fs::create_dir_all(parent)?;
        }
        // Valid 40-hex OID pointing to a missing object: symbolic-ref HEAD still succeeds,
        // so only verify_symref_is_truly_unborn catches the corrupt loose ref.
        fs::write(&ref_path, "1111111111111111111111111111111111111111\n")?;

        let err = compute_worktree_sha256_sanitized(&dir)
            .err()
            .ok_or("expected corrupt loose ref to fail closed")?;
        assert!(
            err.contains("corrupt ref"),
            "expected corrupt ref error, got: {err}"
        );
        Ok(())
    }
}
