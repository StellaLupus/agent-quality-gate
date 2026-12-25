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
use super::resolve::{normalize_separators, path_to_normalized_string, resolve_best_effort};
use super::{PathContext, ResolvedPath};
#[cfg(unix)]
use super::{classify_mixed_manifest, strictest};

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
    ctx: PathContext<'_>,
    git_dirs: &[PathBuf],
    foreign_source_roots: &[PathBuf],
    extra_globs: Option<&GlobSet>,
    engine: &PolicyEngine,
) -> Result<Decision, PolicyError> {
    let targets = collect_target_file_ids(resolved)?;
    if targets.is_empty() {
        return Ok(Decision::allow());
    }

    let global_verdict = check_global_hardlinks(&targets, engine)?;
    if global_verdict.kind() == DecisionKind::Deny {
        return Ok(global_verdict);
    }

    let git_verdict = check_git_dirs_hardlinks(&targets, git_dirs)?;
    if git_verdict.kind() == DecisionKind::Deny {
        return Ok(git_verdict);
    }

    let src_verdict = check_source_roots_hardlinks(&targets, foreign_source_roots)?;
    if src_verdict.kind() == DecisionKind::Deny {
        return Ok(src_verdict);
    }

    let repo_verdict = check_repo_hardlinks(&targets, ctx.repo_root, extra_globs, engine)?;
    Ok(strictest(
        strictest(global_verdict, git_verdict),
        strictest(src_verdict, repo_verdict),
    ))
}

#[cfg(not(unix))]
pub(super) fn check_hardlinks(
    _resolved: &ResolvedPath,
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
fn check_global_hardlinks(
    targets: &HashSet<FileId>,
    engine: &PolicyEngine,
) -> Result<Decision, PolicyError> {
    let embedded = engine.embedded();
    let env = engine.env();

    for abs in &embedded.hard_invariants.global_absolute_paths {
        if path_matches_file_id(Path::new(abs), targets)? {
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

    let prefixes = extract_home_scan_prefixes(&embedded.hard_invariants.global_home_globs);
    for home in &env.home_dirs {
        let scan_home = resolve_best_effort(home)?;
        let mut visited_dirs = HashSet::new();
        for prefix in &prefixes {
            let candidate = scan_home.join(prefix);
            let verdict =
                scan_home_prefix(&scan_home, &candidate, targets, engine, &mut visited_dirs)?;
            if verdict.kind() == DecisionKind::Deny {
                return Ok(verdict);
            }
        }
    }
    Ok(Decision::allow())
}

#[cfg(unix)]
fn extract_home_scan_prefixes(globs: &[String]) -> Vec<String> {
    let mut prefixes = Vec::new();
    for raw in globs {
        let norm = normalize_separators(raw);
        let mut static_parts = Vec::new();
        for seg in norm.split('/') {
            if seg.is_empty() || seg.contains(['*', '?', '[', '{']) {
                break;
            }
            static_parts.push(seg);
        }
        if !static_parts.is_empty() {
            let joined = static_parts.join("/");
            if !prefixes.contains(&joined) {
                prefixes.push(joined);
            }
        }
    }
    prefixes
}

#[cfg(unix)]
fn scan_home_prefix(
    home: &Path,
    candidate: &Path,
    targets: &HashSet<FileId>,
    engine: &PolicyEngine,
    visited_dirs: &mut HashSet<FileId>,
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
        let link_verdict = check_home_file_match(home, candidate, &link_meta, targets, engine);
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
            return Ok(check_home_file_match(
                home,
                candidate,
                &target_meta,
                targets,
                engine,
            ));
        }
        return scan_home_directory(home, candidate, &target_meta, targets, engine, visited_dirs);
    }

    if !link_meta.file_type().is_dir() {
        return Ok(check_home_file_match(
            home, candidate, &link_meta, targets, engine,
        ));
    }

    scan_home_directory(home, candidate, &link_meta, targets, engine, visited_dirs)
}

#[cfg(unix)]
fn scan_home_directory(
    home: &Path,
    dir: &Path,
    dir_meta: &fs::Metadata,
    targets: &HashSet<FileId>,
    engine: &PolicyEngine,
    visited_dirs: &mut HashSet<FileId>,
) -> Result<Decision, PolicyError> {
    if !visited_dirs.insert((dir_meta.dev(), dir_meta.ino())) {
        return Ok(Decision::allow());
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
        let verdict = scan_home_prefix(home, &entry.path(), targets, engine, visited_dirs)?;
        if verdict.kind() == DecisionKind::Deny {
            return Ok(verdict);
        }
    }
    Ok(Decision::allow())
}

#[cfg(unix)]
fn check_home_file_match(
    home: &Path,
    candidate: &Path,
    meta: &fs::Metadata,
    targets: &HashSet<FileId>,
    engine: &PolicyEngine,
) -> Decision {
    if meta.nlink() > 1
        && targets.contains(&(meta.dev(), meta.ino()))
        && let Ok(rel) = candidate.strip_prefix(home)
    {
        let rel_str = path_to_normalized_string(rel);
        if engine.embedded().global_home_globs_set().is_match(&rel_str) {
            return Decision::deny(format!(
                "hardlink alias to Level 1 global protected file '~/{rel_str}'"
            ));
        }
    }
    Decision::allow()
}

#[cfg(unix)]
fn check_git_dirs_hardlinks(
    targets: &HashSet<FileId>,
    git_dirs: &[PathBuf],
) -> Result<Decision, PolicyError> {
    for git_dir in git_dirs {
        if walk_tree_for_any_match(git_dir, targets, true, false)? {
            return Ok(Decision::deny(format!(
                "hardlink alias to Level 1 git metadata under '{}'",
                git_dir.display()
            )));
        }
    }
    Ok(Decision::allow())
}

#[cfg(unix)]
fn check_source_roots_hardlinks(
    targets: &HashSet<FileId>,
    foreign_source_roots: &[PathBuf],
) -> Result<Decision, PolicyError> {
    for root in foreign_source_roots {
        if !same_device_as_any(root, targets)? {
            continue;
        }
        if walk_tree_for_any_match(root, targets, false, false)? {
            return Ok(Decision::deny(format!(
                "hardlink alias to Level 1 agent-quality-gate source root '{}'",
                root.display()
            )));
        }
    }
    Ok(Decision::allow())
}

#[cfg(unix)]
fn check_repo_hardlinks(
    targets: &HashSet<FileId>,
    repo_root: &Path,
    extra_globs: Option<&GlobSet>,
    engine: &PolicyEngine,
) -> Result<Decision, PolicyError> {
    let scan_root = resolve_best_effort(repo_root)?;
    walk_repo_for_hardlinks(&scan_root, "", targets, extra_globs, engine)
}

#[cfg(unix)]
fn walk_repo_for_hardlinks(
    dir: &Path,
    rel_prefix: &str,
    targets: &HashSet<FileId>,
    extra_globs: Option<&GlobSet>,
    engine: &PolicyEngine,
) -> Result<Decision, PolicyError> {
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
        let entry = entry_res.map_err(|err| {
            PolicyError::new(format!(
                "failed to iterate repository directory '{}' during hardlink check (fail-closed): {err}",
                dir.display()
            ))
        })?;
        let name = path_to_normalized_string(Path::new(&entry.file_name()));
        let child_rel = if rel_prefix.is_empty() {
            name.clone()
        } else {
            format!("{rel_prefix}/{name}")
        };
        if child_rel == ".git/objects" || child_rel.ends_with("/.git/objects") {
            continue;
        }

        let child_path = entry.path();
        let meta = match fs::symlink_metadata(&child_path) {
            Ok(m) => m,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(PolicyError::new(format!(
                    "failed to stat '{}' during hardlink check (fail-closed): {err}",
                    child_path.display()
                )));
            }
        };

        if meta.file_type().is_dir() {
            let sub =
                walk_repo_for_hardlinks(&child_path, &child_rel, targets, extra_globs, engine)?;
            verdict = strictest(verdict, sub);
        } else if meta.nlink() > 1 && targets.contains(&(meta.dev(), meta.ino())) {
            let file_verdict = classify_hardlink_repo_file(&child_rel, extra_globs, engine);
            verdict = strictest(verdict, file_verdict);
        }

        if verdict.kind() == DecisionKind::Deny {
            return Ok(verdict);
        }
    }
    Ok(verdict)
}

#[cfg(unix)]
fn classify_hardlink_repo_file(
    rel_path: &str,
    extra_globs: Option<&GlobSet>,
    engine: &PolicyEngine,
) -> Decision {
    let embedded = engine.embedded();
    if embedded.project_self_protection_set().is_match(rel_path) {
        return Decision::deny(format!(
            "hardlink alias to Level 1 self-protected file '{rel_path}'"
        ));
    }
    if !engine.is_level2_active() {
        return Decision::allow();
    }
    if embedded.protected_globs_set().is_match(rel_path)
        || extra_globs.is_some_and(|set| set.is_match(rel_path))
    {
        return engine.level2_decision(format!(
            "hardlink alias to Level 2 protected file '{rel_path}'"
        ));
    }
    if classify_mixed_manifest(rel_path).is_some() {
        return engine.level2_decision(format!(
            "hardlink alias to protected mixed manifest '{rel_path}'"
        ));
    }
    Decision::allow()
}

#[cfg(unix)]
fn walk_tree_for_any_match(
    dir: &Path,
    targets: &HashSet<FileId>,
    is_git_root: bool,
    inside_dot_git: bool,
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
        if (is_git_root || inside_dot_git) && name == "objects" {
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
        if meta.file_type().is_dir() {
            if name == "target" && path.join("CACHEDIR.TAG").exists() {
                continue;
            }
            let next_inside_git = name == ".git";
            if walk_tree_for_any_match(&path, targets, false, next_inside_git)? {
                return Ok(true);
            }
        } else if meta.nlink() > 1 && targets.contains(&(meta.dev(), meta.ino())) {
            return Ok(true);
        }
    }
    Ok(false)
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

#[cfg(unix)]
fn same_device_as_any(path: &Path, targets: &HashSet<FileId>) -> Result<bool, PolicyError> {
    match fs::metadata(path) {
        Ok(meta) => Ok(targets.iter().any(|(dev, _)| *dev == meta.dev())),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(PolicyError::new(format!(
            "failed to inspect source root '{}' during hardlink check (fail-closed): {err}",
            path.display()
        ))),
    }
}
