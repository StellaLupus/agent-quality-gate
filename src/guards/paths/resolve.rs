//! Path resolution, symlink-aware canonicalization, and separator normalization.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use crate::policy::PolicyError;

use super::PathContext;

const MAX_SYMLINK_HOPS: usize = 40;

/// Resolved lexical and canonical representations of a target path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPath {
    /// Lexically normalized absolute path.
    pub lexical: PathBuf,
    /// Canonicalized path obtained by resolving symlinks from the raw path BEFORE
    /// collapsing `..`, then lexically normalizing any non-existent tail.
    pub canonical: PathBuf,
    /// Repo-relative normalized path derived from `lexical`, if inside `repo_root`.
    pub repo_rel_lexical: Option<String>,
    /// Repo-relative normalized path derived from `canonical`, if inside `repo_root`.
    pub repo_rel_canonical: Option<String>,
}

/// Normalizes path separators (`\` -> `/`) for cross-platform glob matching.
#[must_use]
pub fn normalize_separators(path: &str) -> String {
    path.replace('\\', "/")
}

/// Resolves `target` relative to `ctx.effective_cwd()` into lexical and canonical forms,
/// stripping both raw and canonical `repo_root` prefixes.
///
/// # Errors
///
/// Returns [`PolicyError`] on empty paths, cyclic symlinks (`ELOOP`), or unexpected
/// filesystem errors.
pub fn resolve_path(target: &Path, ctx: PathContext<'_>) -> Result<ResolvedPath, PolicyError> {
    let normalized_target = normalize_target_path(target);
    resolve_path_with_target(&normalized_target, ctx)
}

/// Resolves `target` without rewriting `\` to `/`, preserving literal Unix filenames
/// containing backslashes for symlink and hardlink checks.
///
/// # Errors
///
/// Returns [`PolicyError`] on empty paths, cyclic symlinks (`ELOOP`), or unexpected
/// filesystem errors.
#[cfg(unix)]
pub(super) fn resolve_path_literal(
    target: &Path,
    ctx: PathContext<'_>,
) -> Result<ResolvedPath, PolicyError> {
    resolve_path_with_target(target, ctx)
}

fn resolve_path_with_target(
    target: &Path,
    ctx: PathContext<'_>,
) -> Result<ResolvedPath, PolicyError> {
    if target.as_os_str().is_empty() {
        return Err(PolicyError::new("empty target path (fail-closed)"));
    }

    let effective_cwd = ctx.effective_cwd();
    if effective_cwd.as_os_str().is_empty() || !effective_cwd.is_absolute() {
        return Err(PolicyError::new(format!(
            "effective cwd '{}' must be an absolute path (fail-closed)",
            effective_cwd.display()
        )));
    }
    if ctx.repo_root.as_os_str().is_empty() || !ctx.repo_root.is_absolute() {
        return Err(PolicyError::new(format!(
            "repo_root '{}' must be an absolute path (fail-closed)",
            ctx.repo_root.display()
        )));
    }

    let raw_abs = if target.is_absolute() {
        target.to_path_buf()
    } else {
        effective_cwd.join(target)
    };

    let lexical = lexical_normalize(&raw_abs);
    let canonical = resolve_symlinks_raw(&raw_abs)?;

    let repo_lexical = lexical_normalize(ctx.repo_root);
    let repo_canonical = resolve_symlinks_raw(ctx.repo_root)?;

    let repo_rel_lexical = strip_any_prefix(&lexical, &[&repo_lexical, &repo_canonical]);
    let repo_rel_canonical = strip_any_prefix(&canonical, &[&repo_canonical, &repo_lexical]);

    Ok(ResolvedPath {
        lexical,
        canonical,
        repo_rel_lexical,
        repo_rel_canonical,
    })
}

/// Resolves symlinks along `raw_abs` component by component BEFORE collapsing `..`,
/// supporting non-existent tails and dangling symlinks while failing closed on `ELOOP`
/// or unexpected filesystem errors.
///
/// # Errors
///
/// Returns [`PolicyError`] on symlink loops or any filesystem error other than `NotFound`.
pub(super) fn resolve_symlinks_raw(raw_abs: &Path) -> Result<PathBuf, PolicyError> {
    let mut queue = components_to_queue(raw_abs);
    let mut current = PathBuf::new();
    let mut symlink_hops: usize = 0;

    while let Some(step) = queue.pop_front() {
        match step {
            PathStep::Prefix(p) => current.push(p),
            PathStep::RootDir => current.push(Component::RootDir.as_os_str()),
            PathStep::CurDir => {}
            PathStep::ParentDir => {
                let _ = current.pop();
            }
            PathStep::Normal(seg) => {
                current.push(&seg);
                match fs::symlink_metadata(&current) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        symlink_hops = symlink_hops.saturating_add(1);
                        if symlink_hops > MAX_SYMLINK_HOPS {
                            return Err(PolicyError::new(format!(
                                "symlink loop detected while resolving '{}' (fail-closed)",
                                raw_abs.display()
                            )));
                        }
                        let link_target = fs::read_link(&current).map_err(|err| {
                            PolicyError::new(format!(
                                "failed to read symlink '{}' (fail-closed): {err}",
                                current.display()
                            ))
                        })?;
                        if link_target.is_absolute() {
                            current.clear();
                        } else {
                            let _ = current.pop();
                        }
                        prepend_components(&mut queue, &link_target);
                    }
                    Ok(_) => {}
                    Err(err) if err.kind() == ErrorKind::NotFound => {}
                    Err(err) => {
                        return Err(PolicyError::new(format!(
                            "filesystem metadata error at '{}' (fail-closed): {err}",
                            current.display()
                        )));
                    }
                }
            }
        }
    }

    Ok(current)
}

/// Lexically normalizes `.` and `..` components without touching the filesystem.
#[must_use]
pub(super) fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = out.pop();
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    out
}

/// Attempts to canonicalize `path` if it exists; falls back to lexical normalization on `NotFound`.
///
/// # Errors
///
/// Returns [`PolicyError`] on symlink loops or unexpected I/O errors.
pub(super) fn resolve_best_effort(path: &Path) -> Result<PathBuf, PolicyError> {
    resolve_symlinks_raw(path)
}

/// Strips the first matching prefix from `path` and returns a `/`-normalized relative string.
pub(super) fn strip_any_prefix(path: &Path, prefixes: &[&Path]) -> Option<String> {
    for prefix in prefixes {
        if let Ok(rel) = path.strip_prefix(prefix) {
            return Some(path_to_normalized_string(rel));
        }
    }
    None
}

/// Converts a `Path` to a `/`-normalized UTF-8 string (lossy only for display/matching fallback).
#[must_use]
pub(super) fn path_to_normalized_string(path: &Path) -> String {
    normalize_separators(&path.to_string_lossy())
}

fn normalize_target_path(target: &Path) -> PathBuf {
    match target.to_str() {
        Some(s) if s.contains('\\') => PathBuf::from(s.replace('\\', "/")),
        _ => target.to_path_buf(),
    }
}

#[derive(Debug)]
enum PathStep {
    Prefix(OsString),
    RootDir,
    CurDir,
    ParentDir,
    Normal(OsString),
}

fn components_to_queue(path: &Path) -> VecDeque<PathStep> {
    path.components().map(component_to_step).collect()
}

fn prepend_components(queue: &mut VecDeque<PathStep>, path: &Path) {
    let steps: Vec<PathStep> = path.components().map(component_to_step).collect();
    for step in steps.into_iter().rev() {
        queue.push_front(step);
    }
}

fn component_to_step(comp: Component<'_>) -> PathStep {
    match comp {
        Component::Prefix(p) => PathStep::Prefix(p.as_os_str().to_os_string()),
        Component::RootDir => PathStep::RootDir,
        Component::CurDir => PathStep::CurDir,
        Component::ParentDir => PathStep::ParentDir,
        Component::Normal(s) => PathStep::Normal(s.to_os_string()),
    }
}
