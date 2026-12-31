//! Parent directory protection (`PathOp::DestructiveOrMove`) via static pattern
//! prefixes and dynamic directory descendant scanning.

#[cfg(unix)]
use std::collections::HashSet;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use globset::{GlobBuilder, GlobSet};

use crate::policy::{PolicyEngine, PolicyError};
use crate::{Decision, DecisionKind};

#[cfg(unix)]
use super::hardlinks::check_file_ids_hardlinks;
use super::resolve::{
    lexical_normalize, normalize_separators, path_starts_with, path_to_normalized_string,
    resolve_best_effort,
};
use super::{PathContext, ResolvedPath, classify_mixed_manifest, strictest};

/// Evaluates whether a `DestructiveOrMove` operation on `resolved` affects any
/// protected descendant statically (by pattern prefixes) or dynamically (on disk).
///
/// # Errors
///
/// Returns [`PolicyError`] if resolving `repo_root` fails with a filesystem error.
pub(super) fn check_destructive_ancestors(
    resolved: &ResolvedPath,
    ctx: PathContext<'_>,
    git_dirs: &[PathBuf],
    foreign_source_roots: &[PathBuf],
    extra_globs: Option<&GlobSet>,
    engine: &PolicyEngine,
) -> Result<Decision, PolicyError> {
    let repo_root = ctx.repo_root;
    let repo_lex = lexical_normalize(repo_root);
    let repo_canon = resolve_best_effort(repo_root)?;

    for candidate in [&resolved.lexical, &resolved.canonical] {
        if path_starts_with(&repo_lex, candidate) || path_starts_with(&repo_canon, candidate) {
            return Ok(Decision::deny(
                "destructive/move operation on repository root or its ancestor is denied (Level 1)",
            ));
        }
    }

    let mut verdict = Decision::allow();
    let project_globs = engine.active_project_globs();
    for (candidate, rel_opt) in [
        (&resolved.lexical, resolved.repo_rel_lexical.as_deref()),
        (&resolved.canonical, resolved.repo_rel_canonical.as_deref()),
    ] {
        let step_verdict = match rel_opt {
            Some("") => {
                return Ok(Decision::deny(
                    "destructive/move operation on repository root is denied (Level 1)",
                ));
            }
            Some(rel) => check_static_repo_ancestors(rel, engine),
            None => check_external_level1_ancestor(candidate, &project_globs),
        };
        verdict = strictest(verdict, step_verdict);
        if verdict.kind() == DecisionKind::Deny {
            return Ok(verdict);
        }
    }

    if let Some(base_rel) = resolved.repo_rel_canonical.as_deref() {
        let dyn_verdict = scan_existing_directory_descendants(
            &resolved.canonical,
            base_rel,
            ctx,
            git_dirs,
            foreign_source_roots,
            extra_globs,
            engine,
        )?;
        verdict = strictest(verdict, dyn_verdict);
    }

    Ok(verdict)
}

fn check_external_level1_ancestor(candidate: &Path, project_globs: &[String]) -> Decision {
    let norm = path_to_normalized_string(candidate);
    let trimmed = norm.trim_start_matches('/');
    if !trimmed.is_empty() && is_ancestor_of_any_pattern(trimmed, project_globs) {
        return Decision::deny(format!(
            "destructive/move operation on Level 1 protected ancestor '{}' is denied",
            candidate.display()
        ));
    }
    Decision::allow()
}

/// Checks whether a relative directory is a strict ancestor of any glob pattern.
#[must_use]
pub(super) fn is_ancestor_of_any_pattern(rel_dir: &str, patterns: &[String]) -> bool {
    let normalized_dir = normalize_separators(rel_dir);
    let dir_segs: Vec<&str> = normalized_dir
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    if dir_segs.is_empty() {
        return true;
    }

    patterns
        .iter()
        .any(|pat| pattern_has_ancestor(&dir_segs, pat))
}

fn check_static_repo_ancestors(rel_dir: &str, engine: &PolicyEngine) -> Decision {
    let embedded = engine.embedded();
    let active_project_globs = engine.active_project_globs();
    if is_ancestor_of_any_pattern(rel_dir, &active_project_globs) {
        return Decision::deny(format!(
            "directory '{rel_dir}' is an ancestor of Level 1 self-protected paths"
        ));
    }

    if !engine.is_level2_active() {
        return Decision::allow();
    }

    if let Some(project) = engine.project()
        && is_ancestor_of_any_pattern(rel_dir, &project.protect.extra_globs)
    {
        return engine.quality_config_decision(format!(
            "directory '{rel_dir}' is an ancestor of protect.extra_globs"
        ));
    }
    if is_ancestor_of_any_pattern(rel_dir, &embedded.protected_globs.quality_configs) {
        return engine.quality_config_decision(format!(
            "directory '{rel_dir}' is an ancestor of quality configs"
        ));
    }
    if is_ancestor_of_any_pattern(rel_dir, &embedded.protected_globs.governance_files) {
        return engine.governance_decision(format!(
            "directory '{rel_dir}' is an ancestor of governance files"
        ));
    }

    Decision::allow()
}

/// Computes a canonical signature of all active prefix-match states for `rel_dir`
/// across `project_globs`, and (when Level 2 is active) `protected_globs` and `extra_globs`.
#[cfg(unix)]
#[must_use]
pub(super) fn dir_protection_signature(
    rel_dir: &str,
    engine: &PolicyEngine,
    active_project_globs: &[String],
) -> Vec<(u8, usize, usize)> {
    let normalized = normalize_separators(rel_dir);
    let dir_segs: Vec<&str> = normalized.split('/').filter(|s| !s.is_empty()).collect();

    let mut sig = Vec::new();
    let embedded = engine.embedded();
    append_pattern_states(&dir_segs, active_project_globs, 0, &mut sig);
    if engine.is_level2_active() {
        append_pattern_states(
            &dir_segs,
            &embedded.protected_globs.quality_configs,
            1,
            &mut sig,
        );
        append_pattern_states(
            &dir_segs,
            &embedded.protected_globs.governance_files,
            2,
            &mut sig,
        );
        if let Some(project) = engine.project() {
            append_pattern_states(&dir_segs, &project.protect.extra_globs, 3, &mut sig);
        }
    }
    sig
}

#[cfg(unix)]
fn append_pattern_states(
    dir_segs: &[&str],
    patterns: &[String],
    tier: u8,
    out: &mut Vec<(u8, usize, usize)>,
) {
    for (pat_idx, pat) in patterns.iter().enumerate() {
        for state in pattern_prefix_states(dir_segs, pat) {
            out.push((tier, pat_idx, state));
        }
    }
}

fn pattern_has_ancestor(dir_segs: &[&str], raw_pattern: &str) -> bool {
    !pattern_prefix_states(dir_segs, raw_pattern).is_empty()
}

fn pattern_prefix_states(dir_segs: &[&str], raw_pattern: &str) -> Vec<usize> {
    let normalized = normalize_separators(raw_pattern);
    if let Some(tail) = normalized.strip_prefix("**/") {
        let pat_segs: Vec<&str> = tail.split('/').filter(|s| !s.is_empty()).collect();
        if pat_segs.len() < 2 {
            return Vec::new();
        }
        let mut states = Vec::new();
        for start in 0..dir_segs.len() {
            for state in strict_prefix_states(&dir_segs[start..], &pat_segs) {
                if !states.contains(&state) {
                    states.push(state);
                }
            }
        }
        states.sort_unstable();
        states
    } else {
        let pat_segs: Vec<&str> = normalized.split('/').filter(|s| !s.is_empty()).collect();
        strict_prefix_states(dir_segs, &pat_segs)
    }
}

/// Returns all strict-prefix NFA positions `j in 0..pat_segs.len()` reachable after
/// consuming `dir_segs`, supporting `**` at any position in `pat_segs`.
fn strict_prefix_states(dir_segs: &[&str], pat_segs: &[&str]) -> Vec<usize> {
    let n = dir_segs.len();
    let m = pat_segs.len();
    let mut reachable = vec![vec![false; m + 1]; n + 1];
    reachable[0][0] = true;

    for i in 0..=n {
        for j in 0..m {
            if !reachable[i][j] {
                continue;
            }
            if pat_segs[j] == "**" {
                reachable[i][j + 1] = true;
                if i < n {
                    reachable[i + 1][j] = true;
                }
            } else if i < n && segment_matches(dir_segs[i], pat_segs[j]) {
                reachable[i + 1][j + 1] = true;
            }
        }
    }

    (0..m).filter(|&j| reachable[n][j]).collect()
}

fn segment_matches(segment: &str, pattern: &str) -> bool {
    if pattern == "**" || pattern == "*" {
        return true;
    }
    if !pattern.contains(['*', '?', '[', '{']) {
        return segment.eq_ignore_ascii_case(pattern);
    }
    GlobBuilder::new(pattern)
        .literal_separator(true)
        .case_insensitive(true)
        .build()
        .is_ok_and(|g| g.compile_matcher().is_match(segment))
}

fn scan_existing_directory_descendants(
    dir_path: &Path,
    base_rel: &str,
    ctx: PathContext<'_>,
    git_dirs: &[PathBuf],
    foreign_source_roots: &[PathBuf],
    extra_globs: Option<&GlobSet>,
    engine: &PolicyEngine,
) -> Result<Decision, PolicyError> {
    let meta = match fs::symlink_metadata(dir_path) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Decision::allow()),
        Err(err) => {
            return Ok(Decision::deny(format!(
                "cannot inspect directory '{}' for destructive check (fail-closed): {err}",
                dir_path.display()
            )));
        }
    };
    if !meta.file_type().is_dir() {
        return Ok(Decision::allow());
    }

    #[cfg(unix)]
    let mut hardlink_ids: HashSet<(u64, u64)> = HashSet::new();
    #[cfg(unix)]
    let mut verdict =
        walk_dir_for_protected(dir_path, base_rel, extra_globs, engine, &mut hardlink_ids);
    #[cfg(not(unix))]
    let verdict = walk_dir_for_protected(dir_path, base_rel, extra_globs, engine);
    #[cfg(not(unix))]
    let _ = (ctx, git_dirs, foreign_source_roots);

    #[cfg(unix)]
    if verdict.kind() != DecisionKind::Deny && !hardlink_ids.is_empty() {
        let hl = check_file_ids_hardlinks(
            &hardlink_ids,
            ctx,
            git_dirs,
            foreign_source_roots,
            extra_globs,
            engine,
        )?;
        verdict = strictest(verdict, hl);
    }
    Ok(verdict)
}

fn walk_dir_for_protected(
    dir_path: &Path,
    rel_prefix: &str,
    extra_globs: Option<&GlobSet>,
    engine: &PolicyEngine,
    #[cfg(unix)] hardlink_ids: &mut HashSet<(u64, u64)>,
) -> Decision {
    let entries = match fs::read_dir(dir_path) {
        Ok(rd) => rd,
        Err(err) => {
            return Decision::deny(format!(
                "failed to read directory '{}' during destructive check (fail-closed): {err}",
                dir_path.display()
            ));
        }
    };

    let mut verdict = Decision::allow();
    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                return Decision::deny(format!(
                    "failed to iterate directory '{}' (fail-closed): {err}",
                    dir_path.display()
                ));
            }
        };
        let child_path = entry.path();
        let child_name = path_to_normalized_string(Path::new(&entry.file_name()));
        let child_rel = if rel_prefix.is_empty() {
            child_name
        } else {
            format!("{rel_prefix}/{child_name}")
        };

        let child_verdict = classify_descendant(&child_rel, extra_globs, engine);
        verdict = strictest(verdict, child_verdict);
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }

        let child_meta = match fs::symlink_metadata(&child_path) {
            Ok(m) => m,
            Err(err) => {
                return Decision::deny(format!(
                    "failed to stat descendant '{}' (fail-closed): {err}",
                    child_path.display()
                ));
            }
        };
        if child_meta.file_type().is_dir() {
            let sub = walk_dir_for_protected(
                &child_path,
                &child_rel,
                extra_globs,
                engine,
                #[cfg(unix)]
                hardlink_ids,
            );
            verdict = strictest(verdict, sub);
            if verdict.kind() == DecisionKind::Deny {
                return verdict;
            }
        }
        #[cfg(unix)]
        if child_meta.file_type().is_file() {
            use std::os::unix::fs::MetadataExt as _;
            if child_meta.nlink() > 1 {
                hardlink_ids.insert((child_meta.dev(), child_meta.ino()));
            }
        }
    }
    verdict
}

fn classify_descendant(
    rel_path: &str,
    extra_globs: Option<&GlobSet>,
    engine: &PolicyEngine,
) -> Decision {
    let embedded = engine.embedded();
    if engine
        .active_project_self_protection_set()
        .is_match(rel_path)
    {
        return Decision::deny(format!(
            "directory contains Level 1 self-protected path '{rel_path}'"
        ));
    }
    if !engine.is_level2_active() {
        return Decision::allow();
    }
    if embedded.quality_configs_set().is_match(rel_path)
        || extra_globs.is_some_and(|set| set.is_match(rel_path))
    {
        return engine
            .quality_config_decision(format!("directory contains quality config '{rel_path}'"));
    }
    if classify_mixed_manifest(rel_path).is_some() {
        return engine.quality_config_decision(format!(
            "directory contains protected mixed manifest '{rel_path}'"
        ));
    }
    if embedded.governance_files_set().is_match(rel_path) {
        return engine
            .governance_decision(format!("directory contains governance file '{rel_path}'"));
    }
    Decision::allow()
}
