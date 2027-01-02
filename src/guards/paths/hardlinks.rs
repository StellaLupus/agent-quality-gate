//! Unix hardlink alias detection by `(st_dev, st_ino)`.

#[cfg(unix)]
use std::collections::HashSet;
#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::io::ErrorKind;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt as _;
#[cfg(unix)]
use std::path::{Path, PathBuf};

use globset::GlobSet;

use crate::Decision;
#[cfg(unix)]
use crate::DecisionKind;
use crate::policy::{PolicyEngine, PolicyError};

#[cfg(unix)]
use super::ancestors::{dir_protection_signature, is_ancestor_of_any_pattern};
#[cfg(unix)]
use super::resolve::{path_to_normalized_string, resolve_best_effort};
#[cfg(unix)]
use super::{
    MAX_HOME_REGULAR_DIR_VISITS, MAX_HOME_SYMLINK_DIR_VISITS, classify_mixed_manifest,
    extract_home_scan_prefixes, is_unlocked_repo_rel, name_has_literal_backslash, strictest,
};
use super::{PathContext, ResolvedPath};

/// Checks whether an existing target file has Unix hardlink aliases (`nlink > 1`)
/// pointing to any Level 1 self-protected file, global self-protection file,
/// foreign `source_root` file, Level 2 protected config, or mixed manifest.
///
/// # Errors
///
/// Returns [`PolicyError`] on unexpected filesystem errors (anything other than `NotFound`).
#[cfg(unix)]
pub(super) fn check_hardlinks(
    resolved: &ResolvedPath,
    target_repo_rel: Option<&str>,
    ctx: PathContext<'_>,
    git_dirs: &[PathBuf],
    foreign_source_roots: &[PathBuf],
    extra_globs: Option<&GlobSet>,
    engine: &PolicyEngine,
) -> Result<Decision, PolicyError> {
    let targets = collect_target_file_ids(resolved)?;
    check_file_ids_hardlinks(
        &targets,
        target_repo_rel,
        ctx,
        git_dirs,
        foreign_source_roots,
        extra_globs,
        engine,
    )
}

#[cfg(unix)]
pub(super) fn check_file_ids_hardlinks(
    targets: &HashSet<FileId>,
    target_repo_rel: Option<&str>,
    ctx: PathContext<'_>,
    git_dirs: &[PathBuf],
    foreign_source_roots: &[PathBuf],
    extra_globs: Option<&GlobSet>,
    engine: &PolicyEngine,
) -> Result<Decision, PolicyError> {
    if targets.is_empty() {
        return Ok(Decision::allow());
    }

    let global_verdict = check_global_hardlinks(targets, engine)?;
    if global_verdict.kind() == DecisionKind::Deny {
        return Ok(global_verdict);
    }

    let git_verdict = check_git_dirs_hardlinks(targets, git_dirs)?;
    if git_verdict.kind() == DecisionKind::Deny {
        return Ok(git_verdict);
    }

    let src_verdict = check_source_roots_hardlinks(targets, foreign_source_roots)?;
    if src_verdict.kind() == DecisionKind::Deny {
        return Ok(src_verdict);
    }

    let repo_verdict =
        check_repo_hardlinks(targets, target_repo_rel, ctx.repo_root, extra_globs, engine)?;
    Ok(strictest(
        strictest(global_verdict, git_verdict),
        strictest(src_verdict, repo_verdict),
    ))
}

#[cfg(not(unix))]
pub(super) fn check_hardlinks(
    _resolved: &ResolvedPath,
    _target_repo_rel: Option<&str>,
    _ctx: PathContext<'_>,
    _git_dirs: &[std::path::PathBuf],
    _foreign_source_roots: &[std::path::PathBuf],
    _extra_globs: Option<&GlobSet>,
    _engine: &PolicyEngine,
) -> Result<Decision, PolicyError> {
    Ok(Decision::allow())
}

#[cfg(unix)]
type FileId = (u64, u64);

#[cfg(unix)]
type DirProtectionSignature = Vec<(u8, usize, usize)>;

#[cfg(unix)]
const MAX_REPO_SYMLINK_DIR_VISITS: usize = 64;
/// Maximum number of repository entries visited during a repo-local hardlink scan.
#[cfg(unix)]
pub(super) const MAX_REPO_HARDLINK_ENTRIES: usize = 50_000;
/// Maximum directory depth traversed during a repo-local hardlink scan.
#[cfg(unix)]
pub(super) const MAX_REPO_HARDLINK_DEPTH: usize = 32;
#[cfg(unix)]
const REPO_HARDLINK_SKIP_DIRS: &[&str] = &["node_modules", ".venv", "venv"];

#[cfg(unix)]
struct RepoWalkState {
    active_dirs: HashSet<(FileId, DirProtectionSignature)>,
    symlink_dir_visits: usize,
    entries_seen: usize,
    max_entries: usize,
    max_depth: usize,
}

#[cfg(unix)]
struct TreeWalkState {
    visited_dirs: HashSet<(FileId, GitWalkPos)>,
    symlink_dir_visits: usize,
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum GitWalkPos {
    Outside,
    GitDir,
    Modules,
}

#[cfg(unix)]
fn collect_target_file_ids(resolved: &ResolvedPath) -> Result<HashSet<FileId>, PolicyError> {
    let mut ids = HashSet::new();
    for path in [&resolved.canonical, &resolved.lexical] {
        for meta_res in [fs::symlink_metadata(path), fs::metadata(path)] {
            match meta_res {
                Ok(meta) => {
                    if !meta.file_type().is_dir() && meta.nlink() > 1 {
                        ids.insert((meta.dev(), meta.ino()));
                    }
                }
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(PolicyError::new(format!(
                        "failed to inspect hardlink metadata for '{}' (fail-closed): {err}",
                        path.display()
                    )));
                }
            }
        }
    }
    Ok(ids)
}

#[cfg(unix)]
struct HomeHardlinkCtx<'a> {
    targets: &'a HashSet<FileId>,
    home_set: &'a GlobSet,
    home_globs: &'a [String],
}

#[cfg(unix)]
struct HomeHardlinkScanState {
    visited_dirs: HashSet<FileId>,
    regular_dir_visits: usize,
    symlink_dir_visits: usize,
}

#[cfg(unix)]
fn check_global_hardlinks(
    targets: &HashSet<FileId>,
    engine: &PolicyEngine,
) -> Result<Decision, PolicyError> {
    let env = engine.env();

    for abs in engine.active_global_absolute_paths() {
        if path_matches_file_id(Path::new(&abs), targets)? {
            return Ok(Decision::deny(format!(
                "hardlink alias to Level 1 global protected path '{abs}'"
            )));
        }
    }
    if let Some(exe) = &env.current_exe
        && path_matches_file_id(exe, targets)?
    {
        return Ok(Decision::deny(
            "hardlink alias to quality-guard executable (Level 1)",
        ));
    }

    let home_set = engine.active_home_globs_set();
    let home_globs_owned = engine.active_home_globs();
    let home_globs = &home_globs_owned;
    let prefixes = extract_home_scan_prefixes(home_globs);
    let scan_ctx = HomeHardlinkCtx {
        targets,
        home_set,
        home_globs,
    };

    for home in &env.home_dirs {
        let scan_home = resolve_best_effort(home)?;
        let mut state = HomeHardlinkScanState {
            visited_dirs: HashSet::new(),
            regular_dir_visits: 0,
            symlink_dir_visits: 0,
        };
        for prefix in &prefixes {
            let candidate = scan_home.join(prefix);
            let verdict = scan_home_prefix(&scan_ctx, &candidate, prefix, &mut state)?;
            if verdict.kind() == DecisionKind::Deny {
                return Ok(verdict);
            }
        }
    }
    Ok(Decision::allow())
}

#[cfg(unix)]
fn scan_home_prefix(
    scan_ctx: &HomeHardlinkCtx<'_>,
    candidate: &Path,
    virtual_rel: &str,
    state: &mut HomeHardlinkScanState,
) -> Result<Decision, PolicyError> {
    let link_meta = match fs::symlink_metadata(candidate) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Decision::allow()),
        Err(err) => {
            return Err(PolicyError::new(format!(
                "failed to stat home path '{}' during hardlink check (fail-closed): {err}",
                candidate.display()
            )));
        }
    };

    if link_meta.file_type().is_symlink() {
        let link_verdict = check_home_file_match(virtual_rel, &link_meta, scan_ctx);
        if link_verdict.kind() == DecisionKind::Deny {
            return Ok(link_verdict);
        }
        let target_meta = match fs::metadata(candidate) {
            Ok(m) => m,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Decision::allow()),
            Err(err) => {
                return Err(PolicyError::new(format!(
                    "failed to follow home symlink '{}' during hardlink check (fail-closed): {err}",
                    candidate.display()
                )));
            }
        };
        if !target_meta.file_type().is_dir() {
            return Ok(check_home_file_match(virtual_rel, &target_meta, scan_ctx));
        }
        return scan_home_directory(scan_ctx, candidate, virtual_rel, &target_meta, true, state);
    }

    if !link_meta.file_type().is_dir() {
        return Ok(check_home_file_match(virtual_rel, &link_meta, scan_ctx));
    }

    scan_home_directory(scan_ctx, candidate, virtual_rel, &link_meta, false, state)
}

#[cfg(unix)]
fn scan_home_directory(
    scan_ctx: &HomeHardlinkCtx<'_>,
    dir: &Path,
    virtual_rel: &str,
    dir_meta: &fs::Metadata,
    is_symlink: bool,
    state: &mut HomeHardlinkScanState,
) -> Result<Decision, PolicyError> {
    if !state.visited_dirs.insert((dir_meta.dev(), dir_meta.ino())) {
        return Ok(Decision::allow());
    }
    if is_symlink {
        state.symlink_dir_visits = state.symlink_dir_visits.saturating_add(1);
        if state.symlink_dir_visits > MAX_HOME_SYMLINK_DIR_VISITS {
            return Err(PolicyError::new(format!(
                "home symlink directory traversal limit exceeded at '{}' during hardlink check (fail-closed)",
                dir.display()
            )));
        }
    } else {
        state.regular_dir_visits = state.regular_dir_visits.saturating_add(1);
        if state.regular_dir_visits > MAX_HOME_REGULAR_DIR_VISITS {
            return Err(PolicyError::new(format!(
                "home directory traversal limit exceeded at '{}' during hardlink check (fail-closed)",
                dir.display()
            )));
        }
    }

    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Decision::allow()),
        Err(err) => {
            return Err(PolicyError::new(format!(
                "failed to read home directory '{}' during hardlink check (fail-closed): {err}",
                dir.display()
            )));
        }
    };
    for entry_res in entries {
        let entry = entry_res.map_err(|err| {
            PolicyError::new(format!(
                "failed to iterate home directory '{}' during hardlink check (fail-closed): {err}",
                dir.display()
            ))
        })?;
        let name = path_to_normalized_string(Path::new(&entry.file_name()));
        let child_rel = format!("{virtual_rel}/{name}");
        let in_scope = scan_ctx.home_set.is_match(&child_rel)
            || is_ancestor_of_any_pattern(&child_rel, scan_ctx.home_globs);
        if !in_scope {
            continue;
        }
        let verdict = scan_home_prefix(scan_ctx, &entry.path(), &child_rel, state)?;
        if verdict.kind() == DecisionKind::Deny {
            return Ok(verdict);
        }
    }
    Ok(Decision::allow())
}

#[cfg(unix)]
fn check_home_file_match(
    virtual_rel: &str,
    meta: &fs::Metadata,
    scan_ctx: &HomeHardlinkCtx<'_>,
) -> Decision {
    if meta.nlink() > 1
        && scan_ctx.targets.contains(&(meta.dev(), meta.ino()))
        && scan_ctx.home_set.is_match(virtual_rel)
    {
        return Decision::deny(format!(
            "hardlink alias to Level 1 global protected file '~/{virtual_rel}'"
        ));
    }
    Decision::allow()
}

#[cfg(unix)]
fn check_git_dirs_hardlinks(
    targets: &HashSet<FileId>,
    git_dirs: &[PathBuf],
) -> Result<Decision, PolicyError> {
    check_roots_hardlinks(
        git_dirs,
        targets,
        true,
        "git metadata directory",
        "hardlink alias to Level 1 git metadata under",
    )
}

#[cfg(unix)]
fn check_source_roots_hardlinks(
    targets: &HashSet<FileId>,
    foreign_source_roots: &[PathBuf],
) -> Result<Decision, PolicyError> {
    check_roots_hardlinks(
        foreign_source_roots,
        targets,
        false,
        "source root",
        "hardlink alias to Level 1 agent-quality-gate source root",
    )
}

#[cfg(unix)]
fn check_roots_hardlinks(
    roots: &[PathBuf],
    targets: &HashSet<FileId>,
    is_git_root: bool,
    label: &str,
    deny_prefix: &str,
) -> Result<Decision, PolicyError> {
    let mut visited_roots = HashSet::new();
    for root in roots {
        let meta = match fs::metadata(root) {
            Ok(m) => m,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(PolicyError::new(format!(
                    "failed to inspect {label} '{}' during hardlink check (fail-closed): {err}",
                    root.display()
                )));
            }
        };
        let root_id = (meta.dev(), meta.ino());
        if !visited_roots.insert(root_id) {
            continue;
        }
        let initial_pos = if is_git_root {
            GitWalkPos::GitDir
        } else {
            GitWalkPos::Outside
        };
        let mut state = TreeWalkState {
            visited_dirs: HashSet::from([(root_id, initial_pos)]),
            symlink_dir_visits: 0,
        };
        if walk_tree_for_any_match(root, targets, initial_pos, &mut state)? {
            return Ok(Decision::deny(format!(
                "{deny_prefix} '{}'",
                root.display()
            )));
        }
    }
    Ok(Decision::allow())
}

#[cfg(unix)]
struct RepoWalkEnv<'a> {
    targets: &'a HashSet<FileId>,
    target_repo_rel: Option<&'a str>,
    extra_globs: Option<&'a GlobSet>,
    engine: &'a PolicyEngine,
    active_project_globs: Vec<String>,
}

#[cfg(unix)]
fn check_repo_hardlinks(
    targets: &HashSet<FileId>,
    target_repo_rel: Option<&str>,
    repo_root: &Path,
    extra_globs: Option<&GlobSet>,
    engine: &PolicyEngine,
) -> Result<Decision, PolicyError> {
    let scan_root = resolve_best_effort(repo_root)?;
    let root_meta = match fs::metadata(&scan_root) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Decision::allow()),
        Err(err) => {
            return Err(PolicyError::new(format!(
                "failed to inspect repository root '{}' during hardlink check (fail-closed): {err}",
                scan_root.display()
            )));
        }
    };
    let active_project_globs = engine.active_project_globs();
    let root_sig = dir_protection_signature("", engine, &active_project_globs);
    let mut state = RepoWalkState {
        active_dirs: HashSet::from([((root_meta.dev(), root_meta.ino()), root_sig)]),
        symlink_dir_visits: 0,
        entries_seen: 0,
        max_entries: MAX_REPO_HARDLINK_ENTRIES,
        max_depth: MAX_REPO_HARDLINK_DEPTH,
    };
    let env = RepoWalkEnv {
        targets,
        target_repo_rel,
        extra_globs,
        engine,
        active_project_globs,
    };
    walk_repo_for_hardlinks(&scan_root, "", 0, false, &env, &mut state)
}

#[cfg(unix)]
fn should_skip_repo_hardlink_dir(
    path: &Path,
    rel_dir: &str,
    name: &str,
    env: &RepoWalkEnv<'_>,
) -> bool {
    if !REPO_HARDLINK_SKIP_DIRS.contains(&name) && name != "target" {
        return false;
    }
    let inside_git = rel_dir
        .split('/')
        .any(|segment| segment.eq_ignore_ascii_case(".git"));
    let protected = is_protected_or_ancestor_repo_dir(
        rel_dir,
        env.extra_globs,
        env.engine,
        &env.active_project_globs,
    );
    if inside_git || protected {
        return false;
    }
    if REPO_HARDLINK_SKIP_DIRS.contains(&name) {
        return true;
    }
    if is_regular_file_no_follow(&path.join("CACHEDIR.TAG")) {
        return true;
    }
    path.parent()
        .is_some_and(|parent| is_regular_file_no_follow(&parent.join("Cargo.toml")))
}

#[cfg(unix)]
fn is_regular_file_no_follow(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_file())
}

#[cfg(unix)]
fn walk_repo_for_hardlinks(
    dir: &Path,
    rel_prefix: &str,
    depth: usize,
    literal_backslash: bool,
    env: &RepoWalkEnv<'_>,
    state: &mut RepoWalkState,
) -> Result<Decision, PolicyError> {
    if depth > state.max_depth {
        return Ok(Decision::deny(format!(
            "repository hardlink scan depth limit exceeded at '{}' (fail-closed)",
            dir.display()
        )));
    }
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Decision::allow()),
        Err(err) => {
            return Err(PolicyError::new(format!(
                "failed to read repository directory '{}' during hardlink check (fail-closed): {err}",
                dir.display()
            )));
        }
    };

    let mut verdict = Decision::allow();
    for entry_res in entries {
        state.entries_seen = state.entries_seen.saturating_add(1);
        if state.entries_seen > state.max_entries {
            return Ok(Decision::deny(
                "repository hardlink scan entry budget exceeded (fail-closed)",
            ));
        }
        let entry = entry_res.map_err(|err| {
            PolicyError::new(format!(
                "failed to iterate repository directory '{}' during hardlink check (fail-closed): {err}",
                dir.display()
            ))
        })?;
        let raw_name = entry.file_name();
        let name = path_to_normalized_string(Path::new(&raw_name));
        let child_literal = literal_backslash || name_has_literal_backslash(&raw_name);
        let child_rel = if rel_prefix.is_empty() {
            name.clone()
        } else {
            format!("{rel_prefix}/{name}")
        };
        if !child_literal && (child_rel == ".git/objects" || child_rel.ends_with("/.git/objects")) {
            continue;
        }
        let child_verdict = walk_repo_entry(
            &entry.path(),
            &child_rel,
            &name,
            depth,
            child_literal,
            env,
            state,
        )?;
        verdict = strictest(verdict, child_verdict);
        if verdict.kind() == DecisionKind::Deny {
            return Ok(verdict);
        }
    }
    Ok(verdict)
}

#[cfg(unix)]
fn walk_repo_entry(
    child_path: &Path,
    child_rel: &str,
    name: &str,
    depth: usize,
    literal_backslash: bool,
    env: &RepoWalkEnv<'_>,
    state: &mut RepoWalkState,
) -> Result<Decision, PolicyError> {
    let meta = match fs::symlink_metadata(child_path) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Decision::allow()),
        Err(err) => {
            return Err(PolicyError::new(format!(
                "failed to stat '{}' during hardlink check (fail-closed): {err}",
                child_path.display()
            )));
        }
    };
    if meta.file_type().is_symlink() {
        return check_repo_symlink_entry(
            child_path,
            child_rel,
            depth,
            literal_backslash,
            &meta,
            env,
            state,
        );
    }
    if meta.file_type().is_dir() {
        if should_skip_repo_hardlink_dir(child_path, child_rel, name, env) {
            return Ok(Decision::allow());
        }
        return descend_repo_hardlink_dir(
            child_path,
            child_rel,
            depth,
            literal_backslash,
            &meta,
            env,
            state,
        );
    }
    if meta.nlink() > 1 && env.targets.contains(&(meta.dev(), meta.ino())) {
        return Ok(classify_hardlink_repo_file(
            child_rel,
            env.target_repo_rel,
            env.extra_globs,
            literal_backslash,
            env.engine,
        ));
    }
    Ok(Decision::allow())
}

#[cfg(unix)]
fn descend_repo_hardlink_dir(
    child_path: &Path,
    child_rel: &str,
    depth: usize,
    literal_backslash: bool,
    meta: &fs::Metadata,
    env: &RepoWalkEnv<'_>,
    state: &mut RepoWalkState,
) -> Result<Decision, PolicyError> {
    let key = (
        (meta.dev(), meta.ino()),
        dir_protection_signature(child_rel, env.engine, &env.active_project_globs),
    );
    if !state.active_dirs.insert(key.clone()) {
        return Ok(Decision::allow());
    }
    let res = walk_repo_for_hardlinks(
        child_path,
        child_rel,
        depth.saturating_add(1),
        literal_backslash,
        env,
        state,
    );
    state.active_dirs.remove(&key);
    res
}

#[cfg(unix)]
fn check_repo_symlink_entry(
    child_path: &Path,
    child_rel: &str,
    depth: usize,
    literal_backslash: bool,
    link_meta: &fs::Metadata,
    env: &RepoWalkEnv<'_>,
    state: &mut RepoWalkState,
) -> Result<Decision, PolicyError> {
    let mut verdict =
        if link_meta.nlink() > 1 && env.targets.contains(&(link_meta.dev(), link_meta.ino())) {
            classify_hardlink_repo_file(
                child_rel,
                env.target_repo_rel,
                env.extra_globs,
                literal_backslash,
                env.engine,
            )
        } else {
            Decision::allow()
        };
    if verdict.kind() == DecisionKind::Deny {
        return Ok(verdict);
    }

    let target_meta = match fs::metadata(child_path) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(verdict),
        Err(err) => {
            return Err(PolicyError::new(format!(
                "failed to follow symlink '{}' during hardlink check (fail-closed): {err}",
                child_path.display()
            )));
        }
    };

    if target_meta.file_type().is_dir() {
        if is_protected_or_ancestor_repo_dir(
            child_rel,
            env.extra_globs,
            env.engine,
            &env.active_project_globs,
        ) {
            let key = (
                (target_meta.dev(), target_meta.ino()),
                dir_protection_signature(child_rel, env.engine, &env.active_project_globs),
            );
            if state.active_dirs.insert(key.clone()) {
                state.symlink_dir_visits = state.symlink_dir_visits.saturating_add(1);
                if state.symlink_dir_visits > MAX_REPO_SYMLINK_DIR_VISITS {
                    state.active_dirs.remove(&key);
                    return Err(PolicyError::new(format!(
                        "symlink directory traversal limit exceeded at '{}' (fail-closed)",
                        child_path.display()
                    )));
                }
                let res = walk_repo_for_hardlinks(
                    child_path,
                    child_rel,
                    depth.saturating_add(1),
                    literal_backslash,
                    env,
                    state,
                );
                state.active_dirs.remove(&key);
                verdict = strictest(verdict, res?);
            }
        }
    } else if target_meta.nlink() > 1
        && env
            .targets
            .contains(&(target_meta.dev(), target_meta.ino()))
    {
        let file_verdict = classify_hardlink_repo_file(
            child_rel,
            env.target_repo_rel,
            env.extra_globs,
            literal_backslash,
            env.engine,
        );
        verdict = strictest(verdict, file_verdict);
    }

    Ok(verdict)
}

/// Returns `true` when `rel_dir` is itself protected or an ancestor of a protected glob.
///
/// Intentionally does not traverse arbitrary unprotected symlinked directories (e.g.
/// `sub -> /outside/dir`) to avoid scanning unbounded external trees.
#[cfg(unix)]
fn is_protected_or_ancestor_repo_dir(
    rel_dir: &str,
    extra_globs: Option<&GlobSet>,
    engine: &PolicyEngine,
    active_project_globs: &[String],
) -> bool {
    let embedded = engine.embedded();
    if engine
        .active_project_self_protection_set()
        .is_match(rel_dir)
        || is_ancestor_of_any_pattern(rel_dir, active_project_globs)
    {
        return true;
    }
    if !engine.is_level2_active() {
        return false;
    }
    if embedded.quality_configs_set().is_match(rel_dir)
        || embedded.governance_files_set().is_match(rel_dir)
        || is_ancestor_of_any_pattern(rel_dir, &embedded.protected_globs.quality_configs)
        || is_ancestor_of_any_pattern(rel_dir, &embedded.protected_globs.governance_files)
        || extra_globs.is_some_and(|set| set.is_match(rel_dir))
    {
        return true;
    }
    engine
        .project()
        .is_some_and(|project| is_ancestor_of_any_pattern(rel_dir, &project.protect.extra_globs))
}

#[cfg(unix)]
fn classify_hardlink_repo_file(
    rel_path: &str,
    target_repo_rel: Option<&str>,
    extra_globs: Option<&GlobSet>,
    literal_backslash: bool,
    engine: &PolicyEngine,
) -> Decision {
    let embedded = engine.embedded();
    if engine
        .active_project_self_protection_set()
        .is_match(rel_path)
    {
        return Decision::deny(format!(
            "hardlink alias to active self-protected file '{rel_path}'{}",
            engine.format_unlock_deny_suffix(Some(rel_path), true)
        ));
    }
    if !engine.is_level2_active() {
        return Decision::allow();
    }
    let self_match = target_repo_rel
        .is_some_and(|target| super::resolve::paths_equal(Path::new(target), Path::new(rel_path)));
    if self_match && !literal_backslash && is_unlocked_repo_rel(rel_path, engine) {
        return Decision::allow();
    }
    if embedded.quality_configs_set().is_match(rel_path)
        || extra_globs.is_some_and(|set| set.is_match(rel_path))
    {
        return engine.quality_config_decision(format!(
            "hardlink alias to quality config '{rel_path}' is denied"
        ));
    }
    if classify_mixed_manifest(rel_path).is_some() {
        return engine.quality_config_decision(format!(
            "hardlink alias to protected mixed manifest '{rel_path}' is denied"
        ));
    }
    if embedded.governance_files_set().is_match(rel_path) {
        return engine.governance_decision(format!(
            "hardlink alias to governance file '{rel_path}' is denied in strict mode"
        ));
    }
    Decision::allow()
}

#[cfg(unix)]
fn next_git_walk_pos(
    pos: GitWalkPos,
    name: &std::ffi::OsStr,
    target_is_dot_git: bool,
) -> GitWalkPos {
    if name == ".git" || target_is_dot_git {
        GitWalkPos::GitDir
    } else if pos == GitWalkPos::GitDir && name == "modules" {
        GitWalkPos::Modules
    } else if pos == GitWalkPos::Modules {
        GitWalkPos::GitDir
    } else {
        GitWalkPos::Outside
    }
}

#[cfg(unix)]
fn walk_tree_for_any_match(
    dir: &Path,
    targets: &HashSet<FileId>,
    git_pos: GitWalkPos,
    state: &mut TreeWalkState,
) -> Result<bool, PolicyError> {
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(PolicyError::new(format!(
                "failed to read directory '{}' during hardlink scan (fail-closed): {err}",
                dir.display()
            )));
        }
    };
    for entry_res in entries {
        let entry = entry_res.map_err(|err| {
            PolicyError::new(format!(
                "failed to iterate directory '{}' during hardlink scan (fail-closed): {err}",
                dir.display()
            ))
        })?;
        let name = entry.file_name();
        if git_pos == GitWalkPos::GitDir && name == "objects" {
            continue;
        }
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(PolicyError::new(format!(
                    "failed to stat '{}' during hardlink scan (fail-closed): {err}",
                    path.display()
                )));
            }
        };
        if meta.file_type().is_symlink() {
            if check_tree_symlink_entry(&path, &name, &meta, targets, git_pos, state)? {
                return Ok(true);
            }
        } else if meta.file_type().is_dir() {
            if git_pos == GitWalkPos::Outside
                && name == "target"
                && is_regular_file_no_follow(&path.join("CACHEDIR.TAG"))
            {
                continue;
            }
            let child_pos = next_git_walk_pos(git_pos, &name, false);
            if state
                .visited_dirs
                .insert(((meta.dev(), meta.ino()), child_pos))
                && walk_tree_for_any_match(&path, targets, child_pos, state)?
            {
                return Ok(true);
            }
        } else if meta.nlink() > 1 && targets.contains(&(meta.dev(), meta.ino())) {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(unix)]
fn check_tree_symlink_entry(
    path: &Path,
    name: &std::ffi::OsStr,
    link_meta: &fs::Metadata,
    targets: &HashSet<FileId>,
    git_pos: GitWalkPos,
    state: &mut TreeWalkState,
) -> Result<bool, PolicyError> {
    if link_meta.nlink() > 1 && targets.contains(&(link_meta.dev(), link_meta.ino())) {
        return Ok(true);
    }
    let target_meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(PolicyError::new(format!(
                "failed to follow symlink '{}' during hardlink scan (fail-closed): {err}",
                path.display()
            )));
        }
    };
    if target_meta.file_type().is_dir() {
        if git_pos == GitWalkPos::Outside
            && name == "target"
            && is_regular_file_no_follow(&path.join("CACHEDIR.TAG"))
        {
            return Ok(false);
        }
        let target_is_dot_git = resolve_best_effort(path)?
            .file_name()
            .is_some_and(|n| n == ".git");
        let child_pos = next_git_walk_pos(git_pos, name, target_is_dot_git);
        if state
            .visited_dirs
            .insert(((target_meta.dev(), target_meta.ino()), child_pos))
        {
            state.symlink_dir_visits = state.symlink_dir_visits.saturating_add(1);
            if state.symlink_dir_visits > MAX_REPO_SYMLINK_DIR_VISITS {
                return Err(PolicyError::new(format!(
                    "symlink directory traversal limit exceeded at '{}' during hardlink scan (fail-closed)",
                    path.display()
                )));
            }
            return walk_tree_for_any_match(path, targets, child_pos, state);
        }
        return Ok(false);
    }
    Ok(target_meta.nlink() > 1 && targets.contains(&(target_meta.dev(), target_meta.ino())))
}

#[cfg(unix)]
fn path_matches_file_id(path: &Path, targets: &HashSet<FileId>) -> Result<bool, PolicyError> {
    for meta_res in [fs::symlink_metadata(path), fs::metadata(path)] {
        match meta_res {
            Ok(meta) => {
                if !meta.file_type().is_dir()
                    && meta.nlink() > 1
                    && targets.contains(&(meta.dev(), meta.ino()))
                {
                    return Ok(true);
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => {
                return Err(PolicyError::new(format!(
                    "failed to inspect global path '{}' during hardlink check (fail-closed): {err}",
                    path.display()
                )));
            }
        }
    }
    Ok(false)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    struct TestDir(PathBuf);

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn walk_tree_revisits_dir_under_distinct_git_walk_pos() -> Result<(), String> {
        let base = TestDir(std::env::temp_dir().join(format!(
            "qg-hardlinks-unit-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|err| err.to_string())?
                .as_nanos()
        )));
        let ext_gitdir = base.0.join("ext_gitdir");
        let hooks_dir = ext_gitdir.join("hooks");
        let hooks_objects = hooks_dir.join("objects");
        fs::create_dir_all(&hooks_objects).map_err(|err| err.to_string())?;

        let payload = hooks_objects.join("payload");
        let alias = base.0.join("alias_payload");
        fs::write(&payload, "secret\n").map_err(|err| err.to_string())?;
        fs::hard_link(&payload, &alias).map_err(|err| err.to_string())?;

        let hooks_meta = fs::metadata(&hooks_dir).map_err(|err| err.to_string())?;
        let hooks_id = (hooks_meta.dev(), hooks_meta.ino());
        let payload_meta = fs::metadata(&payload).map_err(|err| err.to_string())?;
        let targets = HashSet::from([(payload_meta.dev(), payload_meta.ino())]);

        // Simulate `modules/sub -> ../hooks` having already visited `hooks` as `GitWalkPos::GitDir`.
        let mut state = TreeWalkState {
            visited_dirs: HashSet::from([(hooks_id, GitWalkPos::GitDir)]),
            symlink_dir_visits: 0,
        };
        let found = walk_tree_for_any_match(&ext_gitdir, &targets, GitWalkPos::GitDir, &mut state)
            .map_err(|err| err.to_string())?;
        assert!(
            found,
            "hooks/objects/payload must still be scanned under GitWalkPos::Outside even if hooks was previously visited under GitWalkPos::GitDir"
        );
        Ok(())
    }

    #[test]
    fn repo_hardlink_walk_fails_closed_on_entry_and_depth_budgets() -> Result<(), String> {
        let base = TestDir(std::env::temp_dir().join(format!(
            "qg-hardlinks-budget-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|err| err.to_string())?
                .as_nanos()
        )));
        let root = base.0.join("repo");
        fs::create_dir_all(root.join("nested")).map_err(|err| err.to_string())?;
        fs::write(root.join("a.txt"), "a\n").map_err(|err| err.to_string())?;
        fs::write(root.join("nested/b.txt"), "b\n").map_err(|err| err.to_string())?;
        let engine = PolicyEngine::baseline(&crate::policy::GuardEnv::default())
            .map_err(|e| e.to_string())?;
        let targets = HashSet::new();
        let env = RepoWalkEnv {
            targets: &targets,
            target_repo_rel: None,
            extra_globs: None,
            engine: &engine,
            active_project_globs: engine.active_project_globs(),
        };
        let mut entries = RepoWalkState {
            active_dirs: HashSet::new(),
            symlink_dir_visits: 0,
            entries_seen: 0,
            max_entries: 1,
            max_depth: MAX_REPO_HARDLINK_DEPTH,
        };
        let entry_verdict = walk_repo_for_hardlinks(&root, "", 0, false, &env, &mut entries)
            .map_err(|err| err.to_string())?;
        assert_eq!(entry_verdict.kind(), DecisionKind::Deny);

        let mut depth = RepoWalkState {
            active_dirs: HashSet::new(),
            symlink_dir_visits: 0,
            entries_seen: 0,
            max_entries: MAX_REPO_HARDLINK_ENTRIES,
            max_depth: 0,
        };
        let depth_verdict = walk_repo_for_hardlinks(&root, "", 0, false, &env, &mut depth)
            .map_err(|err| err.to_string())?;
        assert_eq!(depth_verdict.kind(), DecisionKind::Deny);
        Ok(())
    }
}
