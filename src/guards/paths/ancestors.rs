//! Parent directory protection (`PathOp::DestructiveOrMove`) via static pattern
//! prefixes and dynamic directory descendant scanning.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use globset::{GlobBuilder, GlobSet};

use crate::policy::{PolicyEngine, PolicyError};
use crate::{Decision, DecisionKind};

use super::resolve::{
    lexical_normalize, normalize_separators, path_to_normalized_string, resolve_best_effort,
};
use super::{ResolvedPath, strictest};

/// Evaluates whether a `DestructiveOrMove` operation on `resolved` affects any
/// protected descendant statically (by pattern prefixes) or dynamically (on disk).
///
/// # Errors
///
/// Returns [`PolicyError`] if resolving `repo_root` fails with a filesystem error.
pub(super) fn check_destructive_ancestors(
    resolved: &ResolvedPath,
    repo_root: &Path,
    extra_globs: Option<&GlobSet>,
    engine: &PolicyEngine,
) -> Result<Decision, PolicyError> {
    let repo_lex = lexical_normalize(repo_root);
    let repo_canon = resolve_best_effort(repo_root)?;

    for candidate in [&resolved.lexical, &resolved.canonical] {
        if repo_lex.starts_with(candidate) || repo_canon.starts_with(candidate) {
            return Ok(Decision::deny(
                "destructive/move operation on repository root or its ancestor is denied (Level 1)",
            ));
        }
    }

    let mut verdict = Decision::allow();
    let project_globs = &engine.embedded().hard_invariants.project_globs;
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
            None => check_external_level1_ancestor(candidate, project_globs),
        };
        verdict = strictest(verdict, step_verdict);
        if verdict.kind() == DecisionKind::Deny {
            return Ok(verdict);
        }
    }

    if let Some(base_rel) = resolved.repo_rel_canonical.as_deref() {
        let dyn_verdict =
            scan_existing_directory_descendants(&resolved.canonical, base_rel, extra_globs, engine);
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
    if is_ancestor_of_any_pattern(rel_dir, &embedded.hard_invariants.project_globs) {
        return Decision::deny(format!(
            "directory '{rel_dir}' is an ancestor of Level 1 self-protected paths"
        ));
    }

    if !engine.is_level2_active() {
        return Decision::allow();
    }

    if is_ancestor_of_any_pattern(rel_dir, &embedded.protected_globs.globs) {
        return engine.level2_decision(format!(
            "directory '{rel_dir}' is an ancestor of Level 2 protected configs"
        ));
    }

    if let Some(project) = engine.project()
        && is_ancestor_of_any_pattern(rel_dir, &project.protect.extra_globs)
    {
        return engine.level2_decision(format!(
            "directory '{rel_dir}' is an ancestor of protect.extra_globs"
        ));
    }

    Decision::allow()
}

fn pattern_has_ancestor(dir_segs: &[&str], raw_pattern: &str) -> bool {
    let normalized = normalize_separators(raw_pattern);
    if let Some(tail) = normalized.strip_prefix("**/") {
        let pat_segs: Vec<&str> = tail.split('/').filter(|s| !s.is_empty()).collect();
        if pat_segs.len() < 2 {
            return false;
        }
        for start in 0..dir_segs.len() {
            if is_strict_prefix_match(&dir_segs[start..], &pat_segs) {
                return true;
            }
        }
        false
    } else {
        let pat_segs: Vec<&str> = normalized.split('/').filter(|s| !s.is_empty()).collect();
        is_strict_prefix_match(dir_segs, &pat_segs)
    }
}

/// Returns `true` iff `dir_segs` can match a strict prefix of `pat_segs`
/// (leaving at least one segment still matchable in `pat_segs`), supporting `**`
/// at any position in `pat_segs`.
fn is_strict_prefix_match(dir_segs: &[&str], pat_segs: &[&str]) -> bool {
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

    (0..m).any(|j| reachable[n][j])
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
    extra_globs: Option<&GlobSet>,
    engine: &PolicyEngine,
) -> Decision {
    let meta = match fs::symlink_metadata(dir_path) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Decision::allow(),
        Err(err) => {
            return Decision::deny(format!(
                "cannot inspect directory '{}' for destructive check (fail-closed): {err}",
                dir_path.display()
            ));
        }
    };
    if !meta.file_type().is_dir() {
        return Decision::allow();
    }

    walk_dir_for_protected(dir_path, Some(base_rel), extra_globs, engine)
}

fn walk_dir_for_protected(
    dir_path: &Path,
    rel_prefix: Option<&str>,
    extra_globs: Option<&GlobSet>,
    engine: &PolicyEngine,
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
        let child_rel = match rel_prefix {
            Some(prefix) if !prefix.is_empty() => Some(format!("{prefix}/{child_name}")),
            Some(_) => Some(child_name),
            None => None,
        };

        let child_verdict = classify_descendant(child_rel.as_deref(), extra_globs, engine);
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
            let sub =
                walk_dir_for_protected(&child_path, child_rel.as_deref(), extra_globs, engine);
            verdict = strictest(verdict, sub);
            if verdict.kind() == DecisionKind::Deny {
                return verdict;
            }
        }
    }
    verdict
}

fn classify_descendant(
    rel: Option<&str>,
    extra_globs: Option<&GlobSet>,
    engine: &PolicyEngine,
) -> Decision {
    let Some(rel_path) = rel else {
        return Decision::allow();
    };
    let embedded = engine.embedded();
    if embedded.project_self_protection_set().is_match(rel_path) {
        return Decision::deny(format!(
            "directory contains Level 1 self-protected path '{rel_path}'"
        ));
    }
    if !engine.is_level2_active() {
        return Decision::allow();
    }
    if embedded.protected_globs_set().is_match(rel_path)
        || extra_globs.is_some_and(|set| set.is_match(rel_path))
    {
        return engine.level2_decision(format!(
            "directory contains Level 2 protected file '{rel_path}'"
        ));
    }
    Decision::allow()
}
