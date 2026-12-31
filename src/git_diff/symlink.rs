//! Symbolic link (`120000`) validation, chain resolution, and ancestor checks for `git_diff`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsStr;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use crate::guards::paths::{RepoPathTier, classify_repo_rel_path};
use crate::policy::PolicyEngine;

use super::Finding;
use super::batch::{CachedBlob, CatFileBatch};
use super::eval::ReportBuckets;
use super::plumbing::{ls_files_stage_entry, ls_tree_entries};

/// Maximum symlink indirection depth before failing closed.
pub(super) const MAX_SYMLINK_DEPTH: usize = 16;

/// Maximum permitted raw symlink target byte length (`4 KiB`, matching Linux `PATH_MAX`).
pub(super) const MAX_SYMLINK_TARGET_BYTES: usize = 4096;

/// Maximum total path-segment resolution steps (including `..`) per symlink evaluation.
pub(super) const MAX_SYMLINK_STEPS: usize = 256;

/// Typed error returned when reading a symlink target from Git or the working tree.
pub(super) enum SymlinkTargetError {
    /// Target violates symlink validity/size constraints (`invalid_symlink`).
    Invalid(String),
    /// Git/filesystem I/O error (`git_error` / `worktree_error` / `symlink_error`).
    Io(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum AncestorSourceKey {
    Commit,
    Index,
    WorkingTree,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrefixProbe {
    Symlink,
    Continue,
    Stop,
}

/// Per-run memoization cache for ancestor symlink probes across `Commit`, `Index`, and `WorkingTree`.
#[derive(Default)]
pub(super) struct SymlinkAncestorCache {
    probes: HashMap<(AncestorSourceKey, String), PrefixProbe>,
}

/// Source tree used to inspect symlink targets and ancestor directories without leaking live disk.
#[derive(Debug, Clone, Copy)]
pub(super) enum TreeSource<'a> {
    Commit(&'a str),
    Index,
    WorkingTree,
}

/// Returns `true` when `mode` is a Git symbolic link (`120000`).
#[must_use]
pub(super) fn is_symlink_mode(mode: &str) -> bool {
    mode == "120000"
}

/// Returns `true` when `mode` is a Git submodule / gitlink (`160000`).
#[must_use]
pub(super) fn is_gitlink_mode(mode: &str) -> bool {
    mode == "160000"
}

/// Validates and classifies a symlink entry (both its own path and its resolved target chain).
pub(super) fn evaluate_symlink(
    repo_root: &Path,
    link_path: &str,
    initial_target_bytes: &[u8],
    source: TreeSource<'_>,
    batch: &mut CatFileBatch,
    engine: &PolicyEngine,
    buckets: &mut ReportBuckets,
) {
    classify_symlink_own_path(link_path, engine, buckets);

    let (hit_l1, hit_quality, hit_governance) = match walk_symlink_chain(
        repo_root,
        link_path,
        initial_target_bytes,
        source,
        batch,
        engine,
    ) {
        Ok(tiers) => tiers,
        Err((rule, msg)) => {
            buckets
                .hard
                .push(Finding::new(Some(link_path.to_owned()), None, rule, msg));
            return;
        }
    };

    if hit_l1 {
        buckets.self_protection.push(Finding::new(
            Some(link_path.to_owned()),
            None,
            "self_protection_symlink",
            format!("symlink '{link_path}' targets or aliases a Level 1 self-protected path"),
        ));
    } else if hit_quality {
        buckets.protected.push(Finding::new(
            Some(link_path.to_owned()),
            None,
            "quality_config_symlink",
            format!("symlink '{link_path}' targets or aliases a quality config path"),
        ));
    } else if hit_governance {
        buckets.protected.push(Finding::new(
            Some(link_path.to_owned()),
            None,
            "governance_file_symlink",
            format!("symlink '{link_path}' targets or aliases a governance file path"),
        ));
    }
}

enum PendingItem {
    Segment(String),
    ExitLink(String),
}

struct SymlinkWalkState {
    resolved: Vec<String>,
    pending: VecDeque<PendingItem>,
    active_links: HashSet<String>,
    depth: usize,
    steps: usize,
    hit_l1: bool,
    hit_quality_config: bool,
    hit_governance_file: bool,
}

impl SymlinkWalkState {
    fn new(link_path: &str, initial_target: &str) -> Self {
        let mut pending = VecDeque::new();
        pending.push_front(PendingItem::ExitLink(link_path.to_owned()));
        prepend_target_segments(&mut pending, initial_target);

        let mut active_links = HashSet::new();
        active_links.insert(link_path.to_owned());

        Self {
            resolved: parent_segments(link_path),
            pending,
            active_links,
            depth: 1,
            steps: 0,
            hit_l1: false,
            hit_quality_config: false,
            hit_governance_file: false,
        }
    }

    fn expand_hop(
        &mut self,
        link_path: &str,
        cur_path: String,
        next_bytes: &[u8],
        engine: &PolicyEngine,
    ) -> Result<(), (&'static str, String)> {
        record_tier(
            &cur_path,
            engine,
            &mut self.hit_l1,
            &mut self.hit_quality_config,
            &mut self.hit_governance_file,
        )?;
        if !self.active_links.insert(cur_path.clone()) {
            return Err((
                "symlink_cycle",
                format!("symlink '{link_path}' forms a cycle via '{cur_path}' (fail-closed)"),
            ));
        }
        self.depth += 1;
        if self.depth > MAX_SYMLINK_DEPTH {
            return Err((
                "symlink_chain_limit",
                format!(
                    "symlink '{link_path}' exceeds maximum indirection depth ({MAX_SYMLINK_DEPTH}) (fail-closed)"
                ),
            ));
        }
        let next_target = validate_raw_symlink_target(&cur_path, next_bytes)
            .map_err(|msg| ("invalid_symlink", msg))?;
        self.resolved.pop();
        self.pending.push_front(PendingItem::ExitLink(cur_path));
        prepend_target_segments(&mut self.pending, next_target);
        Ok(())
    }
}

fn walk_symlink_chain(
    repo_root: &Path,
    link_path: &str,
    initial_target_bytes: &[u8],
    source: TreeSource<'_>,
    batch: &mut CatFileBatch,
    engine: &PolicyEngine,
) -> Result<(bool, bool, bool), (&'static str, String)> {
    let initial_target = validate_raw_symlink_target(link_path, initial_target_bytes)
        .map_err(|msg| ("invalid_symlink", msg))?;
    let mut state = SymlinkWalkState::new(link_path, initial_target);

    while let Some(item) = state.pending.pop_front() {
        let seg = match item {
            PendingItem::ExitLink(done) => {
                state.active_links.remove(&done);
                continue;
            }
            PendingItem::Segment(seg) => seg,
        };
        state.steps += 1;
        if state.steps > MAX_SYMLINK_STEPS {
            return Err((
                "symlink_chain_limit",
                format!(
                    "symlink '{link_path}' exceeds maximum segment resolution steps ({MAX_SYMLINK_STEPS}) (fail-closed)"
                ),
            ));
        }
        if seg == ".." {
            if state.resolved.pop().is_none() {
                return Err((
                    "invalid_symlink",
                    format!("symlink '{link_path}' target escapes repository root (fail-closed)"),
                ));
            }
            continue;
        }

        state.resolved.push(seg);
        let cur_path = state.resolved.join("/");

        if let Some(next_bytes) = lookup_symlink_target(repo_root, &cur_path, source, batch)? {
            state.expand_hop(link_path, cur_path, &next_bytes, engine)?;
        }
    }

    if state
        .resolved
        .iter()
        .any(|s| s.eq_ignore_ascii_case(".git"))
    {
        return Err((
            "invalid_symlink",
            format!("symlink '{link_path}' resolves inside '.git' (fail-closed)"),
        ));
    }

    let final_path = state.resolved.join("/");
    record_tier(
        &final_path,
        engine,
        &mut state.hit_l1,
        &mut state.hit_quality_config,
        &mut state.hit_governance_file,
    )?;
    Ok((
        state.hit_l1,
        state.hit_quality_config,
        state.hit_governance_file,
    ))
}

fn record_tier(
    path: &str,
    engine: &PolicyEngine,
    hit_l1: &mut bool,
    hit_quality_config: &mut bool,
    hit_governance_file: &mut bool,
) -> Result<(), (&'static str, String)> {
    match classify_repo_rel_path(path, true, engine)
        .map_err(|err| ("policy_error", err.to_string()))?
    {
        RepoPathTier::SelfProtection => *hit_l1 = true,
        RepoPathTier::QualityConfig => *hit_quality_config = true,
        RepoPathTier::GovernanceFile => *hit_governance_file = true,
        RepoPathTier::Clean => {}
    }
    Ok(())
}

fn parent_segments(rel_path: &str) -> Vec<String> {
    rel_path
        .rsplit_once('/')
        .map_or("", |(parent, _)| parent)
        .split('/')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn prepend_target_segments(pending: &mut VecDeque<PendingItem>, target: &str) {
    for seg in target.split('/').rev() {
        if seg.is_empty() || seg == "." {
            continue;
        }
        pending.push_front(PendingItem::Segment(seg.to_owned()));
    }
}

/// Returns `true` if any strict parent directory of `rel_path` is a symlink (`120000`)
/// in `source`, reusing per-run probe results in `cache`. Never reads live disk for `Commit`/`Index`.
pub(super) fn has_symlink_ancestor_cached(
    repo_root: &Path,
    rel_path: &str,
    source: TreeSource<'_>,
    cache: &mut SymlinkAncestorCache,
) -> Result<bool, String> {
    let prefixes = ancestor_prefixes(rel_path);
    if prefixes.is_empty() {
        return Ok(false);
    }

    let source_key = match source {
        TreeSource::Commit(_) => AncestorSourceKey::Commit,
        TreeSource::Index => AncestorSourceKey::Index,
        TreeSource::WorkingTree => AncestorSourceKey::WorkingTree,
    };

    for prefix in prefixes {
        let key = (source_key, prefix.clone());
        let probe = if let Some(&cached) = cache.probes.get(&key) {
            cached
        } else {
            let fresh = probe_ancestor_prefix(repo_root, &prefix, source)?;
            cache.probes.insert(key, fresh);
            fresh
        };
        match probe {
            PrefixProbe::Symlink => return Ok(true),
            PrefixProbe::Continue => {}
            PrefixProbe::Stop => return Ok(false),
        }
    }
    Ok(false)
}

fn probe_ancestor_prefix(
    repo_root: &Path,
    prefix: &str,
    source: TreeSource<'_>,
) -> Result<PrefixProbe, String> {
    match source {
        TreeSource::Commit(commit) => {
            let entries = ls_tree_entries(repo_root, commit, &[prefix])?;
            match entries.get(prefix) {
                Some(entry) if is_symlink_mode(&entry.mode) => Ok(PrefixProbe::Symlink),
                Some(entry) if entry.object_type == "tree" => Ok(PrefixProbe::Continue),
                _ => Ok(PrefixProbe::Stop),
            }
        }
        TreeSource::Index => match ls_files_stage_entry(repo_root, prefix)? {
            Some((mode, _)) if is_symlink_mode(&mode) => Ok(PrefixProbe::Symlink),
            Some(_) => Ok(PrefixProbe::Stop),
            None => Ok(PrefixProbe::Continue),
        },
        TreeSource::WorkingTree => {
            let full = repo_root.join(prefix);
            match fs::symlink_metadata(&full) {
                Ok(meta) if meta.file_type().is_symlink() => Ok(PrefixProbe::Symlink),
                Ok(meta) if meta.file_type().is_dir() => Ok(PrefixProbe::Continue),
                Ok(_) => Ok(PrefixProbe::Stop),
                Err(err) if err.kind() == ErrorKind::NotFound => Ok(PrefixProbe::Stop),
                Err(err) => Err(format!(
                    "failed to stat ancestor '{prefix}' in working tree (fail-closed): {err}"
                )),
            }
        }
    }
}

/// Reads a working-tree symlink target as raw bytes without following the link.
pub(super) fn read_link_raw_bytes(
    full_path: &Path,
    rel_path: &str,
) -> Result<Vec<u8>, SymlinkTargetError> {
    let target = fs::read_link(full_path).map_err(|err| {
        SymlinkTargetError::Io(format!(
            "failed to read symlink '{}': {err}",
            full_path.display()
        ))
    })?;
    let bytes = os_str_to_bytes(target.as_os_str());
    if bytes.len() > MAX_SYMLINK_TARGET_BYTES {
        return Err(SymlinkTargetError::Invalid(format!(
            "symlink '{rel_path}' target exceeds maximum allowed length ({MAX_SYMLINK_TARGET_BYTES} bytes) (fail-closed)"
        )));
    }
    Ok(bytes)
}

fn classify_symlink_own_path(path: &str, engine: &PolicyEngine, buckets: &mut ReportBuckets) {
    match classify_repo_rel_path(path, false, engine) {
        Ok(RepoPathTier::Clean) => {}
        Ok(RepoPathTier::SelfProtection) => buckets.self_protection.push(Finding::new(
            Some(path.to_owned()),
            None,
            "self_protection_symlink",
            format!("symlink at Level 1 self-protected path '{path}' requires review"),
        )),
        Ok(RepoPathTier::QualityConfig) => buckets.protected.push(Finding::new(
            Some(path.to_owned()),
            None,
            "quality_config_symlink",
            format!("symlink at quality config path '{path}' requires review"),
        )),
        Ok(RepoPathTier::GovernanceFile) => buckets.protected.push(Finding::new(
            Some(path.to_owned()),
            None,
            "governance_file_symlink",
            format!("symlink at governance file path '{path}' requires review"),
        )),
        Err(err) => buckets.hard.push(Finding::new(
            Some(path.to_owned()),
            None,
            "policy_error",
            err.to_string(),
        )),
    }
}

fn validate_raw_symlink_target<'a>(
    link_path: &str,
    target_bytes: &'a [u8],
) -> Result<&'a str, String> {
    if target_bytes.is_empty() {
        return Err(format!(
            "symlink '{link_path}' has an empty target (fail-closed)"
        ));
    }
    if target_bytes.len() > MAX_SYMLINK_TARGET_BYTES {
        return Err(format!(
            "symlink '{link_path}' target exceeds maximum allowed length ({MAX_SYMLINK_TARGET_BYTES} bytes) (fail-closed)"
        ));
    }
    if target_bytes.contains(&0) {
        return Err(format!(
            "symlink '{link_path}' target contains NUL byte (fail-closed)"
        ));
    }
    let target = std::str::from_utf8(target_bytes)
        .map_err(|_| format!("symlink '{link_path}' target is not valid UTF-8 (fail-closed)"))?;
    if target.contains('\\') {
        return Err(format!(
            "symlink '{link_path}' target contains backslash (fail-closed)"
        ));
    }
    if is_absolute_target(target) {
        return Err(format!(
            "symlink '{link_path}' target '{target}' must not be absolute (fail-closed)"
        ));
    }
    if target
        .split('/')
        .any(|seg| seg.eq_ignore_ascii_case(".git"))
    {
        return Err(format!(
            "symlink '{link_path}' target '{target}' references '.git' (fail-closed)"
        ));
    }
    Ok(target)
}

fn is_absolute_target(target: &str) -> bool {
    if target.starts_with('/') {
        return true;
    }
    let bytes = target.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn lookup_symlink_target(
    repo_root: &Path,
    rel_path: &str,
    source: TreeSource<'_>,
    batch: &mut CatFileBatch,
) -> Result<Option<Vec<u8>>, (&'static str, String)> {
    if rel_path.is_empty() {
        return Ok(None);
    }
    let map_target_err = |err: SymlinkTargetError| match err {
        SymlinkTargetError::Invalid(msg) => ("invalid_symlink", msg),
        SymlinkTargetError::Io(msg) => ("symlink_error", msg),
    };
    match source {
        TreeSource::Commit(commit) => {
            let entries = ls_tree_entries(repo_root, commit, &[rel_path])
                .map_err(|err| ("symlink_error", err))?;
            let Some(entry) = entries.get(rel_path) else {
                return Ok(None);
            };
            if !is_symlink_mode(&entry.mode) {
                return Ok(None);
            }
            read_symlink_blob(&entry.oid, rel_path, batch)
                .map(Some)
                .map_err(map_target_err)
        }
        TreeSource::Index => {
            let Some((mode, oid)) =
                ls_files_stage_entry(repo_root, rel_path).map_err(|err| ("symlink_error", err))?
            else {
                return Ok(None);
            };
            if !is_symlink_mode(&mode) {
                return Ok(None);
            }
            read_symlink_blob(&oid, rel_path, batch)
                .map(Some)
                .map_err(map_target_err)
        }
        TreeSource::WorkingTree => {
            let full = repo_root.join(rel_path);
            let meta = match fs::symlink_metadata(&full) {
                Ok(m) => m,
                Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
                Err(err) => {
                    return Err((
                        "symlink_error",
                        format!(
                            "failed to stat symlink target '{rel_path}' in working tree (fail-closed): {err}"
                        ),
                    ));
                }
            };
            if !meta.file_type().is_symlink() {
                return Ok(None);
            }
            read_link_raw_bytes(&full, rel_path)
                .map(Some)
                .map_err(map_target_err)
        }
    }
}

pub(super) fn read_symlink_blob(
    oid: &str,
    path: &str,
    batch: &mut CatFileBatch,
) -> Result<Vec<u8>, SymlinkTargetError> {
    match batch.get_blob(oid).map_err(SymlinkTargetError::Io)? {
        CachedBlob::Small(bytes) => {
            if bytes.len() > MAX_SYMLINK_TARGET_BYTES {
                return Err(SymlinkTargetError::Invalid(format!(
                    "symlink '{path}' target exceeds maximum allowed length ({MAX_SYMLINK_TARGET_BYTES} bytes) (fail-closed)"
                )));
            }
            Ok(bytes.to_vec())
        }
        CachedBlob::Oversized { .. } => Err(SymlinkTargetError::Invalid(format!(
            "symlink '{path}' target exceeds maximum allowed size (fail-closed)"
        ))),
    }
}

fn ancestor_prefixes(rel_path: &str) -> Vec<String> {
    let mut prefixes = Vec::new();
    let mut current = String::new();
    let mut parts = rel_path.split('/').peekable();
    while let Some(part) = parts.next() {
        if parts.peek().is_none() {
            break;
        }
        if part.is_empty() {
            continue;
        }
        if !current.is_empty() {
            current.push('/');
        }
        current.push_str(part);
        prefixes.push(current.clone());
    }
    prefixes
}

#[cfg(unix)]
fn os_str_to_bytes(s: &OsStr) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt as _;
    s.as_bytes().to_vec()
}

#[cfg(not(unix))]
fn os_str_to_bytes(s: &OsStr) -> Vec<u8> {
    s.as_encoded_bytes().to_vec()
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static NEXT_ID: AtomicU64 = AtomicU64::new(1);

    struct TestRepo(PathBuf);

    impl TestRepo {
        fn new(label: &str) -> Result<Self, String> {
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "qg-symlink-unit-{label}-{}-{id}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).map_err(|err| format!("create_dir_all failed: {err}"))?;
            run_git(&dir, &["init", "-b", "main"])?;
            run_git(&dir, &["config", "user.name", "Test"])?;
            run_git(&dir, &["config", "user.email", "t@example.com"])?;
            run_git(&dir, &["config", "commit.gpgsign", "false"])?;
            Ok(Self(dir))
        }
    }

    impl Drop for TestRepo {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn run_git(repo: &Path, args: &[&str]) -> Result<String, String> {
        let out = Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(args)
            .output()
            .map_err(|err| format!("git {args:?} failed: {err}"))?;
        if !out.status.success() {
            return Err(format!(
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        String::from_utf8(out.stdout).map_err(|err| err.to_string())
    }

    fn stage_symlink(repo: &Path, path: &str, target: &[u8]) -> Result<(), String> {
        let mut child = Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(["hash-object", "-w", "--stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|err| err.to_string())?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(target).map_err(|err| err.to_string())?;
        }
        let out = child.wait_with_output().map_err(|err| err.to_string())?;
        let oid = String::from_utf8(out.stdout).map_err(|err| err.to_string())?;
        run_git(
            repo,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("120000,{},{path}", oid.trim()),
            ],
        )?;
        Ok(())
    }

    fn has_symlink_ancestor(
        repo_root: &Path,
        rel_path: &str,
        source: TreeSource<'_>,
    ) -> Result<bool, String> {
        let mut cache = SymlinkAncestorCache::default();
        has_symlink_ancestor_cached(repo_root, rel_path, source, &mut cache)
    }

    #[test]
    fn has_symlink_ancestor_depth3_ignores_sibling_symlinks_and_detects_nested_symlink()
    -> Result<(), String> {
        let repo = TestRepo::new("ancestor-depth3")?;
        let root = &repo.0;

        fs::create_dir_all(root.join("gen/sub/deep")).map_err(|err| err.to_string())?;
        fs::write(root.join("gen/sub/deep/ok.py"), b"x = 1\n").map_err(|err| err.to_string())?;
        run_git(root, &["add", "gen/sub/deep/ok.py"])?;
        stage_symlink(root, "gen/a_link", b"../src/app.py")?;
        stage_symlink(root, "gen/sub/b_link", b"../../src/app.py")?;
        run_git(
            root,
            &["commit", "-m", "depth3 real dirs with sibling symlinks"],
        )?;
        let commit = run_git(root, &["rev-parse", "HEAD"])?.trim().to_owned();

        let mut cache = SymlinkAncestorCache::default();
        assert!(!has_symlink_ancestor_cached(
            root,
            "gen/sub/deep/ok.py",
            TreeSource::Commit(&commit),
            &mut cache
        )?);
        assert!(!has_symlink_ancestor_cached(
            root,
            "gen/sub/deep/ok.py",
            TreeSource::Index,
            &mut cache
        )?);
        assert!(!has_symlink_ancestor_cached(
            root,
            "gen/sub/deep/ok.py",
            TreeSource::WorkingTree,
            &mut cache
        )?);

        // Replace `gen/sub` with a symlink in index & commit -> `Ok(true)`.
        run_git(root, &["rm", "-rf", "--cached", "gen/sub"])?;
        stage_symlink(root, "gen/sub", b"../real_src")?;
        assert!(has_symlink_ancestor(
            root,
            "gen/sub/deep/ok.py",
            TreeSource::Index
        )?);
        run_git(root, &["commit", "-m", "nested symlink gen/sub"])?;
        let sym_commit = run_git(root, &["rev-parse", "HEAD"])?.trim().to_owned();
        assert!(has_symlink_ancestor(
            root,
            "gen/sub/deep/ok.py",
            TreeSource::Commit(&sym_commit)
        )?);
        Ok(())
    }

    #[test]
    fn has_symlink_ancestor_detects_symlink_in_commit_index_and_working_tree() -> Result<(), String>
    {
        let repo = TestRepo::new("ancestor")?;
        let root = &repo.0;

        // 1. Real directory `gen/` with child symlink `gen/a_link` must NOT trigger `Ok(true)`.
        fs::create_dir_all(root.join("gen")).map_err(|err| err.to_string())?;
        fs::write(root.join("gen/ok.py"), b"x = 1\n").map_err(|err| err.to_string())?;
        run_git(root, &["add", "gen/ok.py"])?;
        stage_symlink(root, "gen/a_link", b"../src/app.py")?;
        run_git(root, &["commit", "-m", "real dir with child symlink"])?;
        let real_commit = run_git(root, &["rev-parse", "HEAD"])?.trim().to_owned();

        assert!(!has_symlink_ancestor(
            root,
            "gen/ok.py",
            TreeSource::Commit(&real_commit)
        )?);
        assert!(!has_symlink_ancestor(root, "gen/ok.py", TreeSource::Index)?);
        assert!(!has_symlink_ancestor(
            root,
            "gen/ok.py",
            TreeSource::WorkingTree
        )?);

        // 2. Replace `gen` with symlink `gen -> real_src` in index & commit -> `Ok(true)`.
        run_git(root, &["rm", "-rf", "--cached", "gen"])?;
        stage_symlink(root, "gen", b"real_src")?;
        assert!(has_symlink_ancestor(root, "gen/ok.py", TreeSource::Index)?);

        // 3. Glob-named symlink ancestor `gen[0] -> real_src` in index & commit -> `Ok(true)`.
        stage_symlink(root, "gen[0]", b"real_src")?;
        assert!(has_symlink_ancestor(
            root,
            "gen[0]/ok.py",
            TreeSource::Index
        )?);

        run_git(root, &["commit", "-m", "symlink gen and gen[0]"])?;
        let sym_commit = run_git(root, &["rev-parse", "HEAD"])?.trim().to_owned();
        assert!(has_symlink_ancestor(
            root,
            "gen/ok.py",
            TreeSource::Commit(&sym_commit)
        )?);
        assert!(has_symlink_ancestor(
            root,
            "gen[0]/ok.py",
            TreeSource::Commit(&sym_commit)
        )?);

        #[cfg(unix)]
        {
            fs::remove_dir_all(root.join("gen")).map_err(|err| err.to_string())?;
            std::os::unix::fs::symlink("real_src", root.join("gen"))
                .map_err(|err| err.to_string())?;
            assert!(has_symlink_ancestor(
                root,
                "gen/ok.py",
                TreeSource::WorkingTree
            )?);
        }

        Ok(())
    }
}
