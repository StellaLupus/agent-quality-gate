//! Shell path target checking with glob/brace expansion and mixed-manifest escalation.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use globset::{GlobBuilder, GlobMatcher};

use crate::guards::paths::{
    PathContext, PathOp, check_path, classify_mixed_manifest, normalize_separators, resolve_path,
    strictest,
};
use crate::policy::PolicyEngine;
use crate::{Decision, DecisionKind};

const MAX_BRACE_EXPANSIONS: usize = 64;
const MAX_GLOB_FS_VISITS: usize = 1024;

/// Checks a shell path argument (including brace expansions and globs) against `guards::paths`
/// and mixed manifests.
///
/// When `hardlink` is `true`, any match against a protected path or mixed manifest is escalated
/// to an unconditional Level 1 `Deny`.
pub(super) fn check_shell_path_target(
    raw_target: &str,
    op: PathOp,
    hardlink: bool,
    cwd: &Path,
    cwd_unknown: bool,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> Decision {
    if raw_target.is_empty() || raw_target == "-" || raw_target == "/dev/null" {
        return Decision::allow();
    }

    let expanded = match expand_braces(raw_target) {
        Ok(items) => items,
        Err(decision) => return decision,
    };

    let mut verdict = Decision::allow();
    for item in expanded {
        let current = if contains_glob_meta(&item) {
            check_glob_target(&item, op, hardlink, cwd, cwd_unknown, ctx, engine)
        } else {
            check_concrete_target(&item, op, hardlink, cwd, cwd_unknown, ctx, engine)
        };
        verdict = strictest(verdict, current);
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    }
    verdict
}

fn check_concrete_target(
    target: &str,
    op: PathOp,
    hardlink: bool,
    cwd: &Path,
    cwd_unknown: bool,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let target_path = Path::new(target);
    if cwd_unknown && !target_path.is_absolute() {
        return Decision::deny(format!(
            "relative path mutation '{target}' after dynamic directory change is denied (fail-closed)"
        ));
    }

    let eff_ctx = PathContext::new(ctx.repo_root, Some(cwd));
    let mut verdict = check_path(target_path, op, eff_ctx, engine);

    let is_mixed = is_mixed_manifest_target(target, target_path, eff_ctx);
    if is_mixed {
        let mixed_decision = if hardlink {
            Decision::deny(format!(
                "hardlink operation on mixed manifest '{target}' is denied (Level 1)"
            ))
        } else if engine.is_level2_active() {
            engine.level2_decision(format!(
                "shell mutation of mixed manifest '{target}' requires approval"
            ))
        } else {
            Decision::allow()
        };
        verdict = strictest(verdict, mixed_decision);
    }

    if hardlink && verdict.kind() != DecisionKind::Allow {
        return Decision::deny(format!(
            "hardlink operation on protected path '{target}' is denied (Level 1)"
        ));
    }
    verdict
}

fn is_mixed_manifest_target(target: &str, target_path: &Path, eff_ctx: PathContext<'_>) -> bool {
    if classify_mixed_manifest(target).is_some() {
        return true;
    }
    if let Ok(resolved) = resolve_path(target_path, eff_ctx) {
        if let Some(rel) = resolved.repo_rel_canonical.as_deref()
            && classify_mixed_manifest(rel).is_some()
        {
            return true;
        }
        if let Some(name) = resolved.canonical.file_name().and_then(|n| n.to_str())
            && classify_mixed_manifest(name).is_some()
        {
            return true;
        }
    }
    false
}

fn check_glob_target(
    pattern: &str,
    op: PathOp,
    hardlink: bool,
    cwd: &Path,
    cwd_unknown: bool,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> Decision {
    if cwd_unknown && !Path::new(pattern).is_absolute() {
        return Decision::deny(format!(
            "relative glob mutation '{pattern}' after dynamic directory change is denied (fail-closed)"
        ));
    }

    let raw_norm = normalize_separators(pattern);
    let norm = strip_leading_dot_slash(&raw_norm);
    let mut verdict = check_glob_static_prefix(norm, op, hardlink, cwd, ctx, engine);
    if verdict.kind() == DecisionKind::Deny {
        return verdict;
    }

    let Ok(matcher) = compile_shell_glob(norm) else {
        return Decision::deny(format!(
            "invalid shell glob pattern '{pattern}' (fail-closed)"
        ));
    };

    verdict = strictest(
        verdict,
        match_glob_against_policies(&matcher, norm, pattern, hardlink, engine),
    );
    if verdict.kind() == DecisionKind::Deny {
        return verdict;
    }

    let fs_verdict = match_glob_against_fs(norm, op, hardlink, cwd, ctx, engine);
    strictest(verdict, fs_verdict)
}

fn check_glob_static_prefix(
    norm: &str,
    op: PathOp,
    hardlink: bool,
    cwd: &Path,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut prefix_parts = Vec::new();
    for seg in norm.split('/') {
        if contains_glob_meta(seg) {
            break;
        }
        prefix_parts.push(seg);
    }
    if prefix_parts.is_empty() {
        return Decision::allow();
    }
    let prefix = prefix_parts.join("/");
    if prefix.is_empty() || prefix == "." || prefix == "/" {
        return Decision::allow();
    }
    check_concrete_target(&prefix, op, hardlink, cwd, false, ctx, engine)
}

fn match_glob_against_policies(
    matcher: &GlobMatcher,
    norm_pattern: &str,
    raw_pattern: &str,
    hardlink: bool,
    engine: &PolicyEngine,
) -> Decision {
    for pat in &engine.embedded().hard_invariants.project_globs {
        if glob_overlaps_policy_pattern(matcher, norm_pattern, pat) {
            return Decision::deny(format!(
                "shell glob '{raw_pattern}' may match Level 1 protected path '{pat}'"
            ));
        }
    }

    if engine.is_level2_active() {
        for pat in &engine.embedded().protected_globs.globs {
            if glob_overlaps_policy_pattern(matcher, norm_pattern, pat) {
                return if hardlink {
                    Decision::deny(format!(
                        "hardlink glob '{raw_pattern}' may match protected path '{pat}' (Level 1)"
                    ))
                } else {
                    engine.level2_decision(format!(
                        "shell glob '{raw_pattern}' may match Level 2 protected path '{pat}'"
                    ))
                };
            }
        }
        for manifest in ["Cargo.toml", "pyproject.toml", "package.json"] {
            if glob_overlaps_policy_pattern(matcher, norm_pattern, &format!("**/{manifest}")) {
                return if hardlink {
                    Decision::deny(format!(
                        "hardlink glob '{raw_pattern}' may match mixed manifest '{manifest}' (Level 1)"
                    ))
                } else {
                    engine.level2_decision(format!(
                        "shell glob '{raw_pattern}' may match mixed manifest '{manifest}'"
                    ))
                };
            }
        }
    }
    Decision::allow()
}

/// Conservatively checks whether a shell glob overlaps with a policy glob pattern
/// (including `*/.quality-gate.json`, `.agent*/hooks.json`, `.claud?/settings.json`,
/// `.git/hook*/pre-commit`, `.github/workflo*/*.yml`, `*/Cargo.toml`).
fn glob_overlaps_policy_pattern(
    shell_matcher: &GlobMatcher,
    shell_norm: &str,
    policy_pat: &str,
) -> bool {
    let policy_any_depth = policy_pat.starts_with("**/");
    let stripped = policy_pat.strip_prefix("**/").unwrap_or(policy_pat);
    if shell_matcher.is_match(stripped) {
        return true;
    }

    let is_subtree = stripped.ends_with("/**");
    let policy_core = stripped.strip_suffix("/**").unwrap_or(stripped);
    let sample = policy_core.replace(['*', '?'], "x");
    if shell_matcher.is_match(&sample) || shell_matcher.is_match(format!("sub/{sample}")) {
        return true;
    }

    let shell_segs: Vec<&str> = shell_norm.split('/').filter(|s| !s.is_empty()).collect();
    let policy_segs: Vec<&str> = policy_core.split('/').filter(|s| !s.is_empty()).collect();
    segments_overlap(&shell_segs, &policy_segs, policy_any_depth, is_subtree)
}

fn segments_overlap(
    shell_segs: &[&str],
    policy_segs: &[&str],
    policy_any_depth: bool,
    policy_is_subtree: bool,
) -> bool {
    if shell_segs.is_empty() || policy_segs.is_empty() || shell_segs.len() < policy_segs.len() {
        return false;
    }
    if policy_is_subtree {
        // Policy `dir/**` matches any path whose prefix (or nested slice when `**/dir/**`) matches `dir`.
        if policy_any_depth {
            for start in 0..=shell_segs.len() - policy_segs.len() {
                if slice_segments_overlap(
                    &shell_segs[start..start + policy_segs.len()],
                    policy_segs,
                ) {
                    return true;
                }
            }
            return false;
        }
        return slice_segments_overlap(&shell_segs[..policy_segs.len()], policy_segs);
    }
    if policy_any_depth && shell_segs.len() > policy_segs.len() {
        let tail = &shell_segs[shell_segs.len() - policy_segs.len()..];
        return slice_segments_overlap(tail, policy_segs);
    }
    shell_segs.len() == policy_segs.len() && slice_segments_overlap(shell_segs, policy_segs)
}

fn slice_segments_overlap(shell_segs: &[&str], policy_segs: &[&str]) -> bool {
    shell_segs
        .iter()
        .zip(policy_segs.iter())
        .all(|(s, p)| single_seg_overlaps(s, p))
}

fn single_seg_overlaps(shell_seg: &str, policy_seg: &str) -> bool {
    if policy_seg.starts_with('.') && !shell_seg.starts_with('.') {
        return false;
    }
    let policy_sample = policy_seg.replace(['*', '?'], "x");
    let policy_sample_json = policy_seg.replace('*', ".json").replace('?', "x");
    let shell_sample = shell_seg.replace(['*', '?'], "x");
    compile_shell_glob(shell_seg)
        .is_ok_and(|m| m.is_match(&policy_sample) || m.is_match(&policy_sample_json))
        || compile_shell_glob(policy_seg).is_ok_and(|m| m.is_match(&shell_sample))
}

fn match_glob_against_fs(
    norm: &str,
    op: PathOp,
    hardlink: bool,
    cwd: &Path,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let is_abs = norm.starts_with('/');
    let segments: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        return Decision::allow();
    }
    let start_dir = if is_abs { Path::new("/") } else { cwd };
    let mut visits = 0usize;
    walk_glob_segments(
        start_dir,
        "",
        is_abs,
        &segments,
        op,
        hardlink,
        cwd,
        ctx,
        engine,
        &mut visits,
    )
}

#[allow(clippy::too_many_arguments)]
fn walk_glob_segments(
    dir: &Path,
    rel_prefix: &str,
    is_abs: bool,
    segments: &[&str],
    op: PathOp,
    hardlink: bool,
    cwd: &Path,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
    visits: &mut usize,
) -> Decision {
    let Some((&seg, rest)) = segments.split_first() else {
        return Decision::allow();
    };
    *visits = visits.saturating_add(1);
    if *visits > MAX_GLOB_FS_VISITS {
        return Decision::deny("shell glob directory traversal limit exceeded (fail-closed)");
    }

    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) if matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            return Decision::allow();
        }
        Err(err) => {
            return Decision::deny(format!(
                "failed to inspect directory '{}' for shell glob (fail-closed): {err}",
                dir.display()
            ));
        }
    };

    let Ok(seg_matcher) = compile_shell_glob(seg) else {
        return Decision::deny(format!("invalid shell glob segment '{seg}' (fail-closed)"));
    };

    let mut verdict = Decision::allow();
    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                return Decision::deny(format!(
                    "failed to iterate directory '{}' for shell glob (fail-closed): {err}",
                    dir.display()
                ));
            }
        };
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !seg_matcher.is_match(name_str) {
            continue;
        }
        let next_rel = join_rel(rel_prefix, name_str, is_abs);
        let d = if rest.is_empty() {
            check_concrete_target(&next_rel, op, hardlink, cwd, false, ctx, engine)
        } else {
            walk_glob_segments(
                &entry.path(),
                &next_rel,
                is_abs,
                rest,
                op,
                hardlink,
                cwd,
                ctx,
                engine,
                visits,
            )
        };
        verdict = strictest(verdict, d);
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    }
    verdict
}

fn join_rel(prefix: &str, name: &str, is_abs: bool) -> String {
    if prefix.is_empty() {
        if is_abs {
            format!("/{name}")
        } else {
            name.to_owned()
        }
    } else {
        format!("{prefix}/{name}")
    }
}

fn compile_shell_glob(pattern: &str) -> Result<GlobMatcher, globset::Error> {
    GlobBuilder::new(pattern)
        .literal_separator(true)
        .case_insensitive(true)
        .build()
        .map(|g| g.compile_matcher())
}

fn strip_leading_dot_slash(s: &str) -> &str {
    let mut cur = s;
    while let Some(rest) = cur.strip_prefix("./") {
        cur = rest;
    }
    cur
}

pub(super) fn contains_glob_meta(s: &str) -> bool {
    s.contains(['*', '?', '['])
}

/// Iteratively expands balanced `{a,b}` brace groups (bounded to `MAX_BRACE_EXPANSIONS`).
fn expand_braces(input: &str) -> Result<Vec<String>, Decision> {
    let mut worklist = vec![input.to_owned()];
    let mut results = Vec::new();

    while let Some(current) = worklist.pop() {
        let Some((open, close)) = find_balanced_brace_group(&current) else {
            results.push(current);
            if results.len() > MAX_BRACE_EXPANSIONS {
                return Err(Decision::deny(
                    "shell brace expansion exceeds safe limit (fail-closed)",
                ));
            }
            continue;
        };

        let prefix = &current[..open];
        let body = &current[open + 1..close];
        let suffix = &current[close + 1..];
        let parts = split_top_level_commas(body);

        for part in parts.into_iter().rev() {
            worklist.push(format!("{prefix}{part}{suffix}"));
            if worklist.len() + results.len() > MAX_BRACE_EXPANSIONS {
                return Err(Decision::deny(
                    "shell brace expansion exceeds safe limit (fail-closed)",
                ));
            }
        }
    }
    Ok(results)
}

fn find_balanced_brace_group(s: &str) -> Option<(usize, usize)> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            let mut depth = 0usize;
            let mut has_top_comma = false;
            let mut j = i;
            while j < bytes.len() {
                match bytes[j] {
                    b'{' => depth += 1,
                    b'}' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            if has_top_comma {
                                return Some((i, j));
                            }
                            break;
                        }
                    }
                    b',' if depth == 1 => has_top_comma = true,
                    _ => {}
                }
                j += 1;
            }
        }
        i += 1;
    }
    None
}

fn split_top_level_commas(body: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, ch) in body.char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(&body[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(&body[start..]);
    parts
}
