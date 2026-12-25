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
const MAX_GLOB_DP_CELLS: usize = 16_384;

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
    if contains_extglob(raw_target) {
        return Decision::deny(format!(
            "shell extglob pattern '{raw_target}' is denied (fail-closed)"
        ));
    }

    let expanded = match expand_braces(raw_target) {
        Ok(items) => items,
        Err(decision) => return decision,
    };

    let mut verdict = Decision::allow();
    for item in expanded {
        let current = if contains_extglob(&item) {
            Decision::deny(format!(
                "shell extglob pattern '{item}' is denied (fail-closed)"
            ))
        } else if contains_glob_meta(&item) {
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
    if target.starts_with('~') {
        return check_unexpanded_tilde_target(target, op, hardlink, cwd, ctx, engine);
    }

    let target_path = Path::new(target);
    if cwd_unknown && !target_path.is_absolute() {
        return Decision::deny(format!(
            "relative path mutation '{target}' after dynamic directory change is denied (fail-closed)"
        ));
    }

    let eff_ctx = PathContext::new(ctx.repo_root, Some(cwd));
    let mut verdict = check_path(target_path, op, eff_ctx, engine);
    verdict = apply_mixed_manifest_check(verdict, target, target_path, hardlink, eff_ctx, engine);

    if hardlink && verdict.kind() != DecisionKind::Allow {
        return Decision::deny(format!(
            "hardlink operation on protected path '{target}' is denied (Level 1)"
        ));
    }
    verdict
}

fn apply_mixed_manifest_check(
    verdict: Decision,
    display_target: &str,
    target_path: &Path,
    hardlink: bool,
    eff_ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> Decision {
    if engine.is_level2_active() && is_mixed_manifest_target(display_target, target_path, eff_ctx) {
        let mixed_decision = if hardlink {
            Decision::deny(format!(
                "hardlink operation on mixed manifest '{display_target}' is denied (Level 1)"
            ))
        } else {
            engine.level2_decision(format!(
                "shell mutation of mixed manifest '{display_target}' requires approval"
            ))
        };
        return strictest(verdict, mixed_decision);
    }
    verdict
}

fn check_unexpanded_tilde_target(
    target: &str,
    op: PathOp,
    hardlink: bool,
    cwd: &Path,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let norm = normalize_separators(target);
    let after_tilde = &norm[1..];
    let (prefix, rest) = match after_tilde.split_once('/') {
        Some((p, r)) => (p, Some(r)),
        None => (after_tilde, None),
    };

    if prefix.is_empty()
        || prefix.starts_with('+')
        || prefix.starts_with('-')
        || prefix.bytes().all(|b| b.is_ascii_digit())
    {
        return Decision::deny(format!(
            "unexpanded tilde path mutation '{target}' is denied (fail-closed)"
        ));
    }

    let Some(raw_rel) = rest else {
        return Decision::deny(format!(
            "unexpanded user home path mutation '{target}' is denied (fail-closed)"
        ));
    };

    let rel = normalize_glob_path(raw_rel);
    if raw_rel.split('/').any(|seg| seg == "..") || rel.is_empty() {
        return Decision::deny(format!(
            "unexpanded tilde path '{target}' with parent traversal is denied (fail-closed)"
        ));
    }

    if let Ok(rel_matcher) = compile_shell_glob(&rel) {
        for pat in &engine.embedded().hard_invariants.global_home_globs {
            if glob_overlaps_policy_pattern(&rel_matcher, &rel, pat, op) {
                return Decision::deny(format!(
                    "unexpanded tilde path '{target}' matches Level 1 global home path '~/{pat}'"
                ));
            }
        }
    } else {
        return Decision::deny(format!(
            "invalid unexpanded tilde path '{target}' (fail-closed)"
        ));
    }

    if engine.env().home_dirs.is_empty() {
        return Decision::deny(
            "cannot determine user home directory for unexpanded tilde path (fail-closed)",
        );
    }

    let eff_ctx = PathContext::new(ctx.repo_root, Some(cwd));
    let mut verdict = Decision::allow();
    for home in &engine.env().home_dirs {
        let candidate = home.join(&rel);
        let d = check_path(&candidate, op, eff_ctx, engine);
        let d = apply_mixed_manifest_check(d, target, &candidate, hardlink, eff_ctx, engine);
        verdict = strictest(verdict, d);
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    }
    if hardlink && verdict.kind() != DecisionKind::Allow {
        return Decision::deny(format!(
            "hardlink operation on unexpanded tilde path '{target}' is denied (Level 1)"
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
    if raw_norm.split('/').any(|seg| seg == "..") {
        return Decision::deny(format!(
            "shell glob '{pattern}' containing '..' segment is denied (fail-closed)"
        ));
    }

    let norm = normalize_glob_path(&raw_norm);
    let mut verdict = check_glob_static_prefix(&norm, op, hardlink, cwd, ctx, engine);
    if verdict.kind() == DecisionKind::Deny {
        return verdict;
    }

    let Ok(matcher) = compile_shell_glob(&norm) else {
        return Decision::deny(format!(
            "invalid shell glob pattern '{pattern}' (fail-closed)"
        ));
    };

    let spec = GlobMatchSpec {
        matcher: &matcher,
        norm_pattern: &norm,
        raw_pattern: pattern,
        op,
        hardlink,
    };
    verdict = strictest(
        verdict,
        match_glob_against_policies(&spec, cwd, ctx, engine),
    );
    if verdict.kind() == DecisionKind::Deny {
        return verdict;
    }

    let fs_verdict = match_glob_against_fs(&norm, op, hardlink, cwd, ctx, engine);
    strictest(verdict, fs_verdict)
}

fn normalize_glob_path(raw: &str) -> String {
    let is_abs = raw.starts_with('/');
    let parts: Vec<&str> = raw
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect();
    if is_abs {
        format!("/{}", parts.join("/"))
    } else {
        parts.join("/")
    }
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

struct GlobMatchSpec<'a> {
    matcher: &'a GlobMatcher,
    norm_pattern: &'a str,
    raw_pattern: &'a str,
    op: PathOp,
    hardlink: bool,
}

fn match_glob_against_policies(
    spec: &GlobMatchSpec<'_>,
    cwd: &Path,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let repo_candidates = collect_repo_relative_globs(spec.norm_pattern, cwd, ctx);
    for candidate in &repo_candidates {
        let compiled;
        let cand_matcher = if candidate == spec.norm_pattern {
            spec.matcher
        } else {
            let Ok(m) = compile_shell_glob(candidate) else {
                return Decision::deny(format!(
                    "invalid repo-relative shell glob '{}' (fail-closed)",
                    spec.raw_pattern
                ));
            };
            compiled = m;
            &compiled
        };
        for pat in &engine.embedded().hard_invariants.project_globs {
            if glob_overlaps_policy_pattern(cand_matcher, candidate, pat, spec.op) {
                return Decision::deny(format!(
                    "shell glob '{}' may match Level 1 protected path '{pat}'",
                    spec.raw_pattern
                ));
            }
        }
    }

    let home_verdict = match_glob_against_home_policies(
        spec.matcher,
        spec.norm_pattern,
        spec.raw_pattern,
        spec.op,
        cwd,
        engine,
    );
    if home_verdict.kind() == DecisionKind::Deny {
        return home_verdict;
    }

    if spec.norm_pattern.starts_with('/') {
        for abs_raw in &engine.embedded().hard_invariants.global_absolute_paths {
            let abs_norm = normalize_separators(abs_raw);
            if glob_overlaps_policy_pattern(spec.matcher, spec.norm_pattern, &abs_norm, spec.op) {
                return Decision::deny(format!(
                    "shell glob '{}' may match Level 1 global protected path '{abs_raw}'",
                    spec.raw_pattern
                ));
            }
        }
    }

    if engine.is_level2_active() {
        return match_glob_against_level2(spec, &repo_candidates, engine);
    }
    Decision::allow()
}

fn collect_repo_relative_globs(
    norm_pattern: &str,
    cwd: &Path,
    ctx: PathContext<'_>,
) -> Vec<String> {
    let mut candidates = vec![norm_pattern.to_owned()];
    let mut repo_bases = Vec::new();
    let root_lex = lexical_normalize_str(&normalize_separators(&ctx.repo_root.to_string_lossy()));
    let root_trimmed = root_lex.trim_end_matches('/').to_owned();
    if !root_trimmed.is_empty() {
        repo_bases.push(root_trimmed);
    }
    if let Ok(canon) = fs::canonicalize(ctx.repo_root) {
        let canon_norm = normalize_separators(&canon.to_string_lossy());
        let canon_trimmed = canon_norm.trim_end_matches('/').to_owned();
        if !canon_trimmed.is_empty() && !repo_bases.contains(&canon_trimmed) {
            repo_bases.push(canon_trimmed);
        }
    }

    if norm_pattern.starts_with('/') {
        for base in &repo_bases {
            if let Some(rest) = norm_pattern
                .strip_prefix(base.as_str())
                .and_then(|r| r.strip_prefix('/'))
                && !candidates.iter().any(|c| c == rest)
            {
                candidates.push(rest.to_owned());
            }
        }
        return candidates;
    }

    if norm_pattern.starts_with('~') {
        return candidates;
    }

    let mut cwd_variants = vec![
        lexical_normalize_str(&normalize_separators(&cwd.to_string_lossy()))
            .trim_end_matches('/')
            .to_owned(),
    ];
    if let Ok(canon_cwd) = fs::canonicalize(cwd) {
        let canon_str = normalize_separators(&canon_cwd.to_string_lossy())
            .trim_end_matches('/')
            .to_owned();
        if !cwd_variants.contains(&canon_str) {
            cwd_variants.push(canon_str);
        }
    }

    for cwd_var in &cwd_variants {
        for base in &repo_bases {
            if let Some(cwd_rel) = strip_dir_prefix(cwd_var, base) {
                let joined = if cwd_rel.is_empty() {
                    norm_pattern.to_owned()
                } else {
                    format!("{cwd_rel}/{norm_pattern}")
                };
                if !candidates.contains(&joined) {
                    candidates.push(joined);
                }
            }
        }
    }
    candidates
}

fn match_glob_against_home_policies(
    matcher: &GlobMatcher,
    norm_pattern: &str,
    raw_pattern: &str,
    op: PathOp,
    cwd: &Path,
    engine: &PolicyEngine,
) -> Decision {
    if norm_pattern == "~" && op == PathOp::DestructiveOrMove {
        return Decision::deny("destructive shell glob on home directory '~' is denied (Level 1)");
    }
    if norm_pattern.starts_with('/') {
        for base in collect_home_bases(engine) {
            for pat in &engine.embedded().hard_invariants.global_home_globs {
                let full_pat = format!("{base}/{pat}");
                if glob_overlaps_policy_pattern(matcher, norm_pattern, &full_pat, op) {
                    return Decision::deny(format!(
                        "shell glob '{raw_pattern}' may match Level 1 global home path '~/{pat}'"
                    ));
                }
            }
        }
    }
    let home_rels = collect_home_relative_globs(norm_pattern, cwd, engine);
    for home_rel in home_rels {
        let Ok(home_matcher) = compile_shell_glob(&home_rel) else {
            return Decision::deny(format!(
                "invalid home-relative shell glob '{raw_pattern}' (fail-closed)"
            ));
        };
        for pat in &engine.embedded().hard_invariants.global_home_globs {
            if glob_overlaps_policy_pattern(&home_matcher, &home_rel, pat, op) {
                return Decision::deny(format!(
                    "shell glob '{raw_pattern}' may match Level 1 global home path '~/{pat}'"
                ));
            }
        }
    }
    Decision::allow()
}

fn collect_home_bases(engine: &PolicyEngine) -> Vec<String> {
    let mut bases = Vec::new();
    for home in &engine.env().home_dirs {
        let raw = normalize_separators(&home.to_string_lossy());
        let trimmed = raw.trim_end_matches('/').to_owned();
        if !trimmed.is_empty() && !bases.contains(&trimmed) {
            bases.push(trimmed);
        }
        if let Ok(canon) = fs::canonicalize(home) {
            let canon_norm = normalize_separators(&canon.to_string_lossy());
            let canon_trimmed = canon_norm.trim_end_matches('/').to_owned();
            if !canon_trimmed.is_empty() && !bases.contains(&canon_trimmed) {
                bases.push(canon_trimmed);
            }
        }
    }
    bases
}

fn collect_home_relative_globs(
    norm_pattern: &str,
    cwd: &Path,
    engine: &PolicyEngine,
) -> Vec<String> {
    let mut rels = Vec::new();
    if let Some(after_tilde) = norm_pattern.strip_prefix('~') {
        if let Some((_, rel)) = after_tilde.split_once('/')
            && !rel.is_empty()
        {
            rels.push(rel.to_owned());
        }
        return rels;
    }
    let cwd_lex = lexical_normalize_str(&normalize_separators(&cwd.to_string_lossy()));
    let cwd_trimmed = cwd_lex.trim_end_matches('/');

    for prefix in collect_home_bases(engine) {
        if let Some(rest) = norm_pattern
            .strip_prefix(prefix.as_str())
            .and_then(|r| r.strip_prefix('/'))
        {
            if !rels.iter().any(|existing| existing == rest) {
                rels.push(rest.to_owned());
            }
        } else if !norm_pattern.starts_with('/')
            && let Some(cwd_rel) = strip_dir_prefix(cwd_trimmed, &prefix)
        {
            let joined = if cwd_rel.is_empty() {
                norm_pattern.to_owned()
            } else {
                format!("{cwd_rel}/{norm_pattern}")
            };
            if !rels.contains(&joined) {
                rels.push(joined);
            }
        }
    }
    rels
}

fn lexical_normalize_str(path: &str) -> String {
    let is_abs = path.starts_with('/');
    let mut stack: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if !stack.is_empty() && stack.last() != Some(&"..") {
                    stack.pop();
                } else if !is_abs {
                    stack.push("..");
                }
            }
            other => stack.push(other),
        }
    }
    if is_abs {
        format!("/{}", stack.join("/"))
    } else {
        stack.join("/")
    }
}

fn strip_dir_prefix<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
    if path == prefix {
        Some("")
    } else {
        path.strip_prefix(prefix).and_then(|r| r.strip_prefix('/'))
    }
}

fn match_glob_against_level2(
    spec: &GlobMatchSpec<'_>,
    repo_candidates: &[String],
    engine: &PolicyEngine,
) -> Decision {
    for candidate in repo_candidates {
        let compiled;
        let cand_matcher = if candidate == spec.norm_pattern {
            spec.matcher
        } else {
            let Ok(m) = compile_shell_glob(candidate) else {
                return Decision::deny(format!(
                    "invalid repo-relative shell glob '{}' (fail-closed)",
                    spec.raw_pattern
                ));
            };
            compiled = m;
            &compiled
        };
        let d = match_single_glob_against_level2(
            cand_matcher,
            candidate,
            spec.raw_pattern,
            spec.op,
            spec.hardlink,
            engine,
        );
        if d.kind() != DecisionKind::Allow {
            return d;
        }
    }
    Decision::allow()
}

fn match_single_glob_against_level2(
    matcher: &GlobMatcher,
    norm_pattern: &str,
    raw_pattern: &str,
    op: PathOp,
    hardlink: bool,
    engine: &PolicyEngine,
) -> Decision {
    for pat in &engine.embedded().protected_globs.globs {
        if glob_overlaps_policy_pattern(matcher, norm_pattern, pat, op) {
            return level2_or_hardlink_deny(
                raw_pattern,
                pat,
                "Level 2 protected path",
                hardlink,
                engine,
            );
        }
    }
    if let Some(project) = engine.project() {
        for pat in &project.protect.extra_globs {
            if glob_overlaps_policy_pattern(matcher, norm_pattern, pat, op) {
                return level2_or_hardlink_deny(
                    raw_pattern,
                    pat,
                    "protect.extra_globs path",
                    hardlink,
                    engine,
                );
            }
        }
    }
    for manifest in ["Cargo.toml", "pyproject.toml", "package.json"] {
        if glob_overlaps_policy_pattern(matcher, norm_pattern, &format!("**/{manifest}"), op) {
            return level2_or_hardlink_deny(
                raw_pattern,
                manifest,
                "mixed manifest",
                hardlink,
                engine,
            );
        }
    }
    Decision::allow()
}

fn level2_or_hardlink_deny(
    raw_pattern: &str,
    target_label: &str,
    category: &str,
    hardlink: bool,
    engine: &PolicyEngine,
) -> Decision {
    if hardlink {
        Decision::deny(format!(
            "hardlink glob '{raw_pattern}' may match {category} '{target_label}' (Level 1)"
        ))
    } else {
        engine.level2_decision(format!(
            "shell glob '{raw_pattern}' may match {category} '{target_label}'"
        ))
    }
}

/// Conservatively checks whether a shell glob overlaps with a policy glob pattern.
fn glob_overlaps_policy_pattern(
    shell_matcher: &GlobMatcher,
    shell_norm: &str,
    policy_pat: &str,
    op: PathOp,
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
    segments_overlap(&shell_segs, &policy_segs, policy_any_depth, is_subtree, op)
}

fn segments_overlap(
    shell_segs: &[&str],
    policy_segs: &[&str],
    policy_any_depth: bool,
    policy_is_subtree: bool,
    op: PathOp,
) -> bool {
    if shell_segs.is_empty() || policy_segs.is_empty() {
        return false;
    }
    if shell_segs.contains(&"**") {
        return segments_overlap_with_globstar(
            shell_segs,
            policy_segs,
            policy_any_depth,
            policy_is_subtree,
            op,
        );
    }
    if op == PathOp::DestructiveOrMove && shell_segs.len() < policy_segs.len() {
        if !policy_any_depth {
            return slice_segments_overlap(shell_segs, &policy_segs[..shell_segs.len()]);
        }
        for k in 1..=shell_segs.len() {
            if slice_segments_overlap(&shell_segs[shell_segs.len() - k..], &policy_segs[..k]) {
                return true;
            }
        }
        return false;
    }
    if shell_segs.len() < policy_segs.len() {
        return false;
    }
    if policy_is_subtree {
        if policy_any_depth {
            for start in 0..=shell_segs.len() - policy_segs.len() {
                if slice_segments_overlap(
                    &shell_segs[start..start + policy_segs.len()],
                    policy_segs,
                ) {
                    return true;
                }
            }
            if op == PathOp::DestructiveOrMove && policy_segs.len() > 1 {
                for k in 1..policy_segs.len().min(shell_segs.len() + 1) {
                    if slice_segments_overlap(
                        &shell_segs[shell_segs.len() - k..],
                        &policy_segs[..k],
                    ) {
                        return true;
                    }
                }
            }
            return false;
        }
        return slice_segments_overlap(&shell_segs[..policy_segs.len()], policy_segs);
    }
    if policy_any_depth && shell_segs.len() > policy_segs.len() {
        let tail = &shell_segs[shell_segs.len() - policy_segs.len()..];
        if slice_segments_overlap(tail, policy_segs) {
            return true;
        }
        if op == PathOp::DestructiveOrMove && policy_segs.len() > 1 {
            for k in 1..policy_segs.len() {
                if slice_segments_overlap(&shell_segs[shell_segs.len() - k..], &policy_segs[..k]) {
                    return true;
                }
            }
        }
        return false;
    }
    shell_segs.len() == policy_segs.len() && slice_segments_overlap(shell_segs, policy_segs)
}

/// Segment-level DP supporting `**` (0 or more segments) on the shell glob side.
fn segments_overlap_with_globstar(
    shell_segs: &[&str],
    policy_segs: &[&str],
    policy_any_depth: bool,
    policy_is_subtree: bool,
    op: PathOp,
) -> bool {
    let mut pol: Vec<&str> = Vec::with_capacity(policy_segs.len() + 2);
    if policy_any_depth {
        pol.push("**");
    }
    pol.extend_from_slice(policy_segs);
    if policy_is_subtree {
        pol.push("**");
    }
    let m = shell_segs.len();
    let n = pol.len();
    if m.saturating_mul(n) > MAX_GLOB_DP_CELLS {
        return true;
    }
    let stride = n + 1;
    let mut dp = vec![false; (m + 1) * stride];
    dp[m * stride + n] = true;
    if op == PathOp::DestructiveOrMove {
        // Shell pattern matching a non-empty prefix of the real policy segments is destructive.
        let first_real = usize::from(policy_any_depth);
        for j in (first_real + 1)..=n {
            dp[m * stride + j] = true;
        }
    }
    for i in (0..m).rev() {
        dp[i * stride + n] = shell_segs[i] == "**" && dp[(i + 1) * stride + n];
    }
    for j in (0..n).rev() {
        if pol[j] == "**" && dp[m * stride + j + 1] {
            dp[m * stride + j] = true;
        }
    }
    for i in (0..m).rev() {
        for j in (0..n).rev() {
            dp[i * stride + j] = if shell_segs[i] == "**" {
                dp[(i + 1) * stride + j] || (!pol[j].starts_with('.') && dp[i * stride + j + 1])
            } else if pol[j] == "**" {
                dp[i * stride + j + 1] || dp[(i + 1) * stride + j]
            } else {
                single_seg_overlaps(shell_segs[i], pol[j]) && dp[(i + 1) * stride + j + 1]
            };
        }
    }
    dp[0]
}

fn slice_segments_overlap(shell_segs: &[&str], policy_segs: &[&str]) -> bool {
    shell_segs
        .iter()
        .zip(policy_segs.iter())
        .all(|(s, p)| single_seg_overlaps(s, p))
}

#[derive(Debug, Clone)]
enum GlobAtom {
    Star,
    NonDotStar,
    AnyChar,
    Literal(char),
    CharClass {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
}

/// Exact DP intersection of two single-segment glob patterns (`*`, `?`, `[...]`, case-insensitive).
fn single_seg_overlaps(shell_seg: &str, policy_seg: &str) -> bool {
    if policy_seg.starts_with('.') && !shell_seg.starts_with('.') && !shell_seg.starts_with('[') {
        return false;
    }

    let use_non_dot_star = is_pure_ext_filter(shell_seg);
    let atoms_a = parse_glob_segment(shell_seg, false);
    let atoms_b = parse_glob_segment(policy_seg, use_non_dot_star);
    atoms_overlap(&atoms_a, &atoms_b)
}

fn glob_seg_matches_literal_name(seg: &str, seg_atoms: &[GlobAtom], name: &str) -> bool {
    if name.starts_with('.') && !seg.starts_with('.') && !seg.starts_with('[') {
        return false;
    }
    let lit_atoms: Vec<GlobAtom> = name
        .chars()
        .map(|c| GlobAtom::Literal(c.to_ascii_lowercase()))
        .collect();
    atoms_overlap(seg_atoms, &lit_atoms)
}

fn atoms_overlap(atoms_a: &[GlobAtom], atoms_b: &[GlobAtom]) -> bool {
    let m = atoms_a.len();
    let n = atoms_b.len();
    if m.saturating_mul(n) > MAX_GLOB_DP_CELLS {
        return true;
    }

    let stride = n + 1;
    let mut dp = vec![false; (m + 1) * stride];
    dp[m * stride + n] = true;

    for i in (0..m).rev() {
        dp[i * stride + n] = matches!(atoms_a[i], GlobAtom::Star) && dp[(i + 1) * stride + n];
    }
    for j in (0..n).rev() {
        dp[m * stride + j] =
            matches!(atoms_b[j], GlobAtom::Star | GlobAtom::NonDotStar) && dp[m * stride + j + 1];
    }

    for i in (0..m).rev() {
        for j in (0..n).rev() {
            dp[i * stride + j] = match (&atoms_a[i], &atoms_b[j]) {
                (GlobAtom::Star, b) => {
                    dp[(i + 1) * stride + j] || (atom_satisfiable(b) && dp[i * stride + j + 1])
                }
                (a, GlobAtom::Star) => {
                    dp[i * stride + j + 1] || (atom_satisfiable(a) && dp[(i + 1) * stride + j])
                }
                (a, GlobAtom::NonDotStar) => {
                    dp[i * stride + j + 1] || (atom_allows_non_dot(a) && dp[(i + 1) * stride + j])
                }
                (GlobAtom::NonDotStar, b) => {
                    dp[(i + 1) * stride + j] || (atom_allows_non_dot(b) && dp[i * stride + j + 1])
                }
                (a, b) => atoms_intersect(a, b) && dp[(i + 1) * stride + j + 1],
            };
        }
    }
    dp[0]
}

fn parse_glob_segment(seg: &str, is_policy: bool) -> Vec<GlobAtom> {
    let chars: Vec<char> = seg.chars().collect();
    let mut atoms = Vec::with_capacity(chars.len());
    let mut i = 0;

    while i < chars.len() {
        match chars[i] {
            '*' => {
                if !matches!(atoms.last(), Some(GlobAtom::Star)) {
                    atoms.push(GlobAtom::Star);
                }
                i += 1;
            }
            '?' => {
                atoms.push(GlobAtom::AnyChar);
                i += 1;
            }
            '\\' => {
                if let Some(&next) = chars.get(i + 1) {
                    atoms.push(GlobAtom::Literal(next.to_ascii_lowercase()));
                    i += 2;
                } else {
                    atoms.push(GlobAtom::Literal('\\'));
                    i += 1;
                }
            }
            '[' => {
                if let Some((atom, next_i)) = parse_char_class(&chars, i) {
                    atoms.push(atom);
                    i = next_i;
                } else {
                    atoms.push(GlobAtom::Literal('['));
                    i += 1;
                }
            }
            ch => {
                atoms.push(GlobAtom::Literal(ch.to_ascii_lowercase()));
                i += 1;
            }
        }
    }
    if is_policy
        && policy_trailing_star_is_ext_suffix(seg)
        && let Some(last) = atoms.last_mut()
    {
        *last = GlobAtom::NonDotStar;
    }
    atoms
}

/// Returns `true` when `shell_seg` is a pure literal extension filter like `*.yml` or `*.rs`
/// (no prefix before `*`, no second dot, and no glob metacharacters in the extension).
fn is_pure_ext_filter(shell_seg: &str) -> bool {
    shell_seg
        .strip_prefix("*.")
        .is_some_and(|ext| !ext.is_empty() && !ext.contains('.') && !contains_glob_meta(ext))
}

/// Returns `true` for policy segments like `opencode.json*` that already end with a non-empty
/// extension before a trailing `*`, preventing false overlaps with unrelated `*.yml`/`*.rs` globs.
fn policy_trailing_star_is_ext_suffix(seg: &str) -> bool {
    let Some(prefix) = seg.strip_suffix('*') else {
        return false;
    };
    if let Some(dot_idx) = prefix.rfind('.') {
        dot_idx > 0 && dot_idx + 1 < prefix.len()
    } else {
        false
    }
}

fn parse_char_class(chars: &[char], open_idx: usize) -> Option<(GlobAtom, usize)> {
    let mut i = open_idx + 1;
    if i >= chars.len() {
        return None;
    }
    let negated = matches!(chars[i], '!' | '^');
    if negated {
        i += 1;
    }
    let mut ranges = Vec::new();
    let mut first = true;
    while i < chars.len() {
        if chars[i] == ']' && !first {
            return Some((GlobAtom::CharClass { negated, ranges }, i + 1));
        }
        first = false;
        if chars[i] == '['
            && let Some(next_i) = try_parse_posix_bracket_elem(chars, i, negated, &mut ranges)
        {
            i = next_i;
            continue;
        }
        let (ch, next_i) = read_class_char(chars, i);
        if chars.get(next_i) == Some(&'-') && next_i + 1 < chars.len() && chars[next_i + 1] != ']' {
            let (hi_raw, after_hi) = read_class_char(chars, next_i + 1);
            if ch <= hi_raw {
                if negated {
                    push_negated_case_folded_range(&mut ranges, ch, hi_raw);
                } else {
                    push_case_folded_range(&mut ranges, ch, hi_raw);
                }
            }
            i = after_hi;
            continue;
        }
        if !negated || !ch.is_ascii_alphabetic() {
            let low = ch.to_ascii_lowercase();
            ranges.push((low, low));
        }
        i = next_i;
    }
    None
}

fn try_parse_posix_bracket_elem(
    chars: &[char],
    start: usize,
    negated: bool,
    ranges: &mut Vec<(char, char)>,
) -> Option<usize> {
    let kind = *chars.get(start + 1)?;
    if !matches!(kind, ':' | '=' | '.') {
        return None;
    }
    let mut j = start + 2;
    while j + 1 < chars.len() {
        if chars[j] == kind && chars[j + 1] == ']' {
            let name: String = chars[start + 2..j].iter().collect();
            if kind == ':' {
                push_posix_class_ranges(&name, negated, ranges);
            } else if !negated {
                // Conservatively over-approximate equivalence `[=x=]` / collating `[.x.]` elements.
                ranges.push(('\0', char::MAX));
            }
            return Some(j + 2);
        }
        j += 1;
    }
    None
}

fn push_posix_class_ranges(name: &str, negated: bool, ranges: &mut Vec<(char, char)>) {
    match name {
        "lower" | "upper" => {
            // Under case-folded matching, excluding `lower` or `upper` would drop opposite-case
            // letters that bash still matches; leave negated ranges empty to over-approximate.
            if !negated {
                ranges.push(('a', 'z'));
            }
        }
        "alpha" => ranges.push(('a', 'z')),
        "digit" => ranges.push(('0', '9')),
        "alnum" => {
            ranges.push(('0', '9'));
            ranges.push(('a', 'z'));
        }
        "xdigit" => {
            ranges.push(('0', '9'));
            ranges.push(('a', 'f'));
        }
        "word" => {
            ranges.push(('0', '9'));
            ranges.push(('a', 'z'));
            ranges.push(('_', '_'));
        }
        "blank" => {
            ranges.push((' ', ' '));
            ranges.push(('\t', '\t'));
        }
        "space" => {
            ranges.push(('\t', '\r'));
            ranges.push((' ', ' '));
        }
        "cntrl" => {
            ranges.push(('\0', '\x1f'));
            ranges.push(('\x7f', '\x7f'));
        }
        "punct" => {
            ranges.push(('!', '/'));
            ranges.push((':', '@'));
            ranges.push(('[', '`'));
            ranges.push(('{', '~'));
        }
        "graph" => ranges.push(('!', '~')),
        "print" => ranges.push((' ', '~')),
        "ascii" => ranges.push(('\0', '\x7f')),
        _ => {
            if !negated {
                ranges.push(('\0', char::MAX));
            }
        }
    }
}

fn read_class_char(chars: &[char], idx: usize) -> (char, usize) {
    if chars[idx] == '\\'
        && let Some(&escaped) = chars.get(idx + 1)
    {
        (escaped, idx + 2)
    } else {
        (chars[idx], idx + 1)
    }
}

/// Splits an inclusive `[start..=end]` char range around ASCII uppercase `'A'..='Z'` so
/// cross-case ranges like `[Z-o]` or `[Z-z]` preserve all matched characters under case folding.
fn push_case_folded_range(ranges: &mut Vec<(char, char)>, start: char, end: char) {
    if start < 'A' {
        ranges.push((start, end.min('@')));
    }
    if start <= 'Z' && end >= 'A' {
        let lo = start.max('A').to_ascii_lowercase();
        let hi = end.min('Z').to_ascii_lowercase();
        ranges.push((lo, hi));
    }
    if end > 'Z' {
        ranges.push((start.max('['), end));
    }
}

/// For negated classes `[^start-end]`, only exclude non-ASCII-letter characters and ASCII letters
/// whose upper and lower case forms are BOTH covered by `[start..=end]`.
fn push_negated_case_folded_range(ranges: &mut Vec<(char, char)>, start: char, end: char) {
    if start < 'A' {
        ranges.push((start, end.min('@')));
    }
    if start <= '`' && end >= '[' {
        ranges.push((start.max('['), end.min('`')));
    }
    if end > 'z' {
        ranges.push((start.max('{'), end));
    }
    if start <= 'Z' && end >= 'A' && start <= 'z' && end >= 'a' {
        let upper_lo = start.max('A').to_ascii_lowercase();
        let upper_hi = end.min('Z').to_ascii_lowercase();
        let both_lo = upper_lo.max(start.max('a'));
        let both_hi = upper_hi.min(end.min('z'));
        if both_lo <= both_hi {
            ranges.push((both_lo, both_hi));
        }
    }
}

fn atom_satisfiable(atom: &GlobAtom) -> bool {
    match atom {
        GlobAtom::Star | GlobAtom::NonDotStar | GlobAtom::AnyChar | GlobAtom::Literal(_) => true,
        GlobAtom::CharClass { negated, ranges } => *negated || !ranges.is_empty(),
    }
}

fn atom_allows_non_dot(atom: &GlobAtom) -> bool {
    match atom {
        GlobAtom::Star | GlobAtom::NonDotStar | GlobAtom::AnyChar => true,
        GlobAtom::Literal(c) => *c != '.',
        GlobAtom::CharClass { negated, ranges } => {
            char_classes_intersect(*negated, ranges, true, &[('.', '.')])
        }
    }
}

fn atoms_intersect(a: &GlobAtom, b: &GlobAtom) -> bool {
    match (a, b) {
        (GlobAtom::AnyChar, other) | (other, GlobAtom::AnyChar) => atom_satisfiable(other),
        (GlobAtom::Literal(x), GlobAtom::Literal(y)) => x == y,
        (GlobAtom::Literal(c), GlobAtom::CharClass { negated, ranges })
        | (GlobAtom::CharClass { negated, ranges }, GlobAtom::Literal(c)) => {
            class_contains(*negated, ranges, *c)
        }
        (
            GlobAtom::CharClass {
                negated: neg_a,
                ranges: r_a,
            },
            GlobAtom::CharClass {
                negated: neg_b,
                ranges: r_b,
            },
        ) => char_classes_intersect(*neg_a, r_a, *neg_b, r_b),
        (GlobAtom::Star | GlobAtom::NonDotStar, _) | (_, GlobAtom::Star | GlobAtom::NonDotStar) => {
            true
        }
    }
}

fn class_contains(negated: bool, ranges: &[(char, char)], ch: char) -> bool {
    let in_ranges = ranges.iter().any(|&(lo, hi)| lo <= ch && ch <= hi);
    if negated { !in_ranges } else { in_ranges }
}

fn char_classes_intersect(
    neg_a: bool,
    r_a: &[(char, char)],
    neg_b: bool,
    r_b: &[(char, char)],
) -> bool {
    match (neg_a, neg_b) {
        (true, true) => true,
        (false, false) => r_a
            .iter()
            .any(|&(a1, b1)| r_b.iter().any(|&(a2, b2)| a1 <= b2 && a2 <= b1)),
        (false, true) => positive_has_uncovered_char(r_a, r_b),
        (true, false) => positive_has_uncovered_char(r_b, r_a),
    }
}

/// Returns `true` if any range in `pos` contains at least one character not covered by `neg`.
fn positive_has_uncovered_char(pos: &[(char, char)], neg: &[(char, char)]) -> bool {
    if pos.is_empty() {
        return false;
    }
    if neg.is_empty() {
        return true;
    }
    let mut sorted_neg = neg.to_vec();
    sorted_neg.sort_unstable();

    for &(lo, hi) in pos {
        let mut cursor = u32::from(lo);
        let end = u32::from(hi);
        for &(n_lo, n_hi) in &sorted_neg {
            let nl = u32::from(n_lo);
            let nh = u32::from(n_hi);
            if nh < cursor {
                continue;
            }
            if nl > cursor {
                return true;
            }
            if nh >= end {
                cursor = end.saturating_add(1);
                break;
            }
            cursor = nh.saturating_add(1);
        }
        if cursor <= end {
            return true;
        }
    }
    false
}

struct FsWalkCtx<'a> {
    is_abs: bool,
    op: PathOp,
    hardlink: bool,
    cwd: &'a Path,
    ctx: PathContext<'a>,
    engine: &'a PolicyEngine,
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
    let wctx = FsWalkCtx {
        is_abs,
        op,
        hardlink,
        cwd,
        ctx,
        engine,
    };
    let mut visits = 0usize;
    walk_glob_segments(start_dir, "", &segments, &wctx, &mut visits)
}

fn walk_glob_segments(
    dir: &Path,
    rel_prefix: &str,
    segments: &[&str],
    wctx: &FsWalkCtx<'_>,
    visits: &mut usize,
) -> Decision {
    let Some((&seg, rest)) = segments.split_first() else {
        return Decision::allow();
    };
    *visits = visits.saturating_add(1);
    if *visits > MAX_GLOB_FS_VISITS {
        return Decision::deny("shell glob directory traversal limit exceeded (fail-closed)");
    }

    if seg == "**" {
        return walk_double_star(dir, rel_prefix, segments, rest, wctx, visits);
    }

    let entries = match read_dir_or_allow(dir) {
        Ok(Some(rd)) => rd,
        Ok(None) => return Decision::allow(),
        Err(deny) => return deny,
    };

    let Ok(ci_matcher) = compile_shell_glob(seg) else {
        return Decision::deny(format!("invalid shell glob segment '{seg}' (fail-closed)"));
    };
    let Ok(exact_matcher) = compile_shell_glob_case_sensitive(seg) else {
        return Decision::deny(format!("invalid shell glob segment '{seg}' (fail-closed)"));
    };
    let seg_atoms = parse_glob_segment(seg, false);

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
        let matched = ci_matcher.is_match(name_str)
            || exact_matcher.is_match(name_str)
            || glob_seg_matches_literal_name(seg, &seg_atoms, name_str);
        if !matched {
            continue;
        }
        let next_rel = join_rel(rel_prefix, name_str, wctx.is_abs);
        let d = if rest.is_empty() {
            check_concrete_target(
                &next_rel,
                wctx.op,
                wctx.hardlink,
                wctx.cwd,
                false,
                wctx.ctx,
                wctx.engine,
            )
        } else {
            walk_glob_segments(&entry.path(), &next_rel, rest, wctx, visits)
        };
        verdict = strictest(verdict, d);
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    }
    verdict
}

fn walk_double_star(
    dir: &Path,
    rel_prefix: &str,
    segments: &[&str],
    rest: &[&str],
    wctx: &FsWalkCtx<'_>,
    visits: &mut usize,
) -> Decision {
    // 1) Zero-depth match: consume `**` and try `rest` in the current directory.
    let mut verdict = if rest.is_empty() {
        if rel_prefix.is_empty() {
            Decision::allow()
        } else {
            check_concrete_target(
                rel_prefix,
                wctx.op,
                wctx.hardlink,
                wctx.cwd,
                false,
                wctx.ctx,
                wctx.engine,
            )
        }
    } else {
        walk_glob_segments(dir, rel_prefix, rest, wctx, visits)
    };
    if verdict.kind() == DecisionKind::Deny {
        return verdict;
    }

    // 2) One-or-more-depth match: descend into subdirectories keeping `**` at the head.
    let entries = match read_dir_or_allow(dir) {
        Ok(Some(rd)) => rd,
        Ok(None) => return verdict,
        Err(deny) => return deny,
    };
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
        let next_rel = join_rel(rel_prefix, name_str, wctx.is_abs);
        if rest.is_empty() {
            let d = check_concrete_target(
                &next_rel,
                wctx.op,
                wctx.hardlink,
                wctx.cwd,
                false,
                wctx.ctx,
                wctx.engine,
            );
            verdict = strictest(verdict, d);
            if verdict.kind() == DecisionKind::Deny {
                return verdict;
            }
        }
        if entry.file_type().is_ok_and(|ft| ft.is_dir()) {
            let d = walk_glob_segments(&entry.path(), &next_rel, segments, wctx, visits);
            verdict = strictest(verdict, d);
            if verdict.kind() == DecisionKind::Deny {
                return verdict;
            }
        }
    }
    verdict
}

fn read_dir_or_allow(dir: &Path) -> Result<Option<fs::ReadDir>, Decision> {
    match fs::read_dir(dir) {
        Ok(rd) => Ok(Some(rd)),
        Err(err) if matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            Ok(None)
        }
        Err(err) => Err(Decision::deny(format!(
            "failed to inspect directory '{}' for shell glob (fail-closed): {err}",
            dir.display()
        ))),
    }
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

fn compile_shell_glob_case_sensitive(pattern: &str) -> Result<GlobMatcher, globset::Error> {
    GlobBuilder::new(pattern)
        .literal_separator(true)
        .case_insensitive(false)
        .build()
        .map(|g| g.compile_matcher())
}

fn contains_extglob(s: &str) -> bool {
    s.contains("@(") || s.contains("+(") || s.contains("!(") || s.contains("?(") || s.contains("*(")
}

pub(super) fn contains_glob_meta(s: &str) -> bool {
    s.contains(['*', '?', '[']) || contains_extglob(s)
}

/// Iteratively expands balanced `{a,b}` and `{start..end[..step]}` brace groups
/// (bounded to `MAX_BRACE_EXPANSIONS`).
fn expand_braces(input: &str) -> Result<Vec<String>, Decision> {
    let mut worklist = vec![input.to_owned()];
    let mut results = Vec::new();

    while let Some(current) = worklist.pop() {
        let Some((open, close, is_comma)) = find_balanced_brace_group(&current) else {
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
        let parts: Vec<String> = if is_comma {
            split_top_level_commas(body)
                .into_iter()
                .map(str::to_owned)
                .collect()
        } else {
            expand_brace_range(body)?
        };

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

/// Returns `(open_idx, close_idx, has_top_level_comma)` for the first expandable `{...}` group.
fn find_balanced_brace_group(s: &str) -> Option<(usize, usize, bool)> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            let mut depth = 0usize;
            let mut has_top_comma = false;
            let mut has_top_range = false;
            let mut j = i;
            while j < bytes.len() {
                match bytes[j] {
                    b'{' => depth += 1,
                    b'}' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            if has_top_comma || has_top_range {
                                return Some((i, j, has_top_comma));
                            }
                            break;
                        }
                    }
                    b',' if depth == 1 => has_top_comma = true,
                    b'.' if depth == 1 && bytes.get(j + 1) == Some(&b'.') => {
                        has_top_range = true;
                    }
                    _ => {}
                }
                j += 1;
            }
        }
        i += 1;
    }
    None
}

fn expand_brace_range(body: &str) -> Result<Vec<String>, Decision> {
    let parts: Vec<&str> = body.split("..").collect();
    if parts.len() != 2 && parts.len() != 3 {
        return Err(Decision::deny(format!(
            "malformed shell brace range '{{{body}}}' (fail-closed)"
        )));
    }
    let start = parts[0];
    let end = parts[1];
    let step: u64 = if let Some(&step_str) = parts.get(2) {
        let Ok(parsed) = step_str.parse::<i64>() else {
            return Err(Decision::deny(format!(
                "invalid shell brace range step '{{{body}}}' (fail-closed)"
            )));
        };
        if parsed == 0 {
            return Err(Decision::deny(format!(
                "zero step in shell brace range '{{{body}}}' (fail-closed)"
            )));
        }
        parsed.unsigned_abs()
    } else {
        1
    };

    if let (Ok(s_num), Ok(e_num)) = (start.parse::<i64>(), end.parse::<i64>()) {
        return expand_int_range(start, end, s_num, e_num, step);
    }
    if start.len() == 1 && end.len() == 1 {
        let sb = start.as_bytes()[0];
        let eb = end.as_bytes()[0];
        if sb.is_ascii_graphic() && eb.is_ascii_graphic() {
            return expand_char_range(sb, eb, step);
        }
    }
    Err(Decision::deny(format!(
        "unsupported shell brace range '{{{body}}}' (fail-closed)"
    )))
}

fn expand_int_range(
    start_str: &str,
    end_str: &str,
    s_num: i64,
    e_num: i64,
    step: u64,
) -> Result<Vec<String>, Decision> {
    let padded = has_zero_pad(start_str) || has_zero_pad(end_str);
    let width = if padded {
        start_str.len().max(end_str.len())
    } else {
        0
    };
    let span = s_num.abs_diff(e_num);
    if span / step >= MAX_BRACE_EXPANSIONS as u64 {
        return Err(Decision::deny(
            "shell brace range expansion exceeds safe limit (fail-closed)",
        ));
    }

    let mut out = Vec::new();
    let step_i128 = i128::from(step);
    let mut cur = i128::from(s_num);
    let target = i128::from(e_num);
    let forward = cur <= target;

    loop {
        if width > 0 {
            out.push(format!("{cur:0width$}"));
        } else {
            out.push(cur.to_string());
        }
        if forward {
            cur += step_i128;
            if cur > target {
                break;
            }
        } else {
            cur -= step_i128;
            if cur < target {
                break;
            }
        }
    }
    Ok(out)
}

fn has_zero_pad(s: &str) -> bool {
    let digits = s
        .strip_prefix('-')
        .or_else(|| s.strip_prefix('+'))
        .unwrap_or(s);
    digits.len() > 1 && digits.starts_with('0')
}

fn expand_char_range(sb: u8, eb: u8, step: u64) -> Result<Vec<String>, Decision> {
    let span = u64::from(sb.abs_diff(eb));
    if span / step >= MAX_BRACE_EXPANSIONS as u64 {
        return Err(Decision::deny(
            "shell brace range expansion exceeds safe limit (fail-closed)",
        ));
    }
    let step_u8 = u8::try_from(step).unwrap_or(u8::MAX);
    let mut out = Vec::new();
    let mut cur = sb;
    let forward = sb <= eb;
    loop {
        out.push(char::from(cur).to_string());
        if forward {
            let Some(next) = cur.checked_add(step_u8) else {
                break;
            };
            if next > eb {
                break;
            }
            cur = next;
        } else {
            let Some(next) = cur.checked_sub(step_u8) else {
                break;
            };
            if next < eb {
                break;
            }
            cur = next;
        }
    }
    Ok(out)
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
