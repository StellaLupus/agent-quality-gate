//! Shell path target checking with glob/brace expansion and mixed-manifest escalation.

use std::borrow::Cow;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use globset::{GlobBuilder, GlobMatcher};

use crate::guards::paths::{
    PathContext, PathOp, check_mixed_manifest_path, check_path, normalize_separators, resolve_path,
    strictest,
};
use crate::policy::PolicyEngine;
use crate::policy::glob_overlap::{
    GlobOverlapOpts, glob_overlaps_policy_pattern, glob_seg_matches_literal_name,
    parse_glob_segment,
};
use crate::{Decision, DecisionKind};

const MAX_BRACE_EXPANSIONS: usize = 64;
const MAX_GLOB_FS_VISITS: usize = 1024;

/// Controls glob matching semantics between POSIX shell commands and Git pathspecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PathTargetMode {
    PosixShell,
    GitLiteral,
    GitGlob,
    GitDefault,
}

fn overlap_opts(op: PathOp, mode: PathTargetMode) -> GlobOverlapOpts {
    GlobOverlapOpts {
        match_policy_ancestors: op == PathOp::DestructiveOrMove,
        wildcard_matches_leading_dot: matches!(
            mode,
            PathTargetMode::GitGlob | PathTargetMode::GitDefault
        ),
        cross_slash_wildcards: mode == PathTargetMode::GitDefault,
    }
}

/// Parameters controlling path-target check semantics.
#[derive(Debug, Clone, Copy)]
pub(super) struct PathTargetOpts {
    pub op: PathOp,
    pub hardlink: bool,
    pub mode: PathTargetMode,
}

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
    check_shell_path_target_with_mode(
        raw_target,
        PathTargetOpts {
            op,
            hardlink,
            mode: PathTargetMode::PosixShell,
        },
        cwd,
        cwd_unknown,
        ctx,
        engine,
    )
}

pub(super) fn check_shell_path_target_with_mode(
    raw_target: &str,
    opts: PathTargetOpts,
    cwd: &Path,
    cwd_unknown: bool,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> Decision {
    if raw_target.is_empty() || raw_target == "-" || raw_target == "/dev/null" {
        return Decision::allow();
    }
    if opts.mode == PathTargetMode::GitLiteral {
        return check_concrete_target(
            raw_target,
            opts.op,
            opts.hardlink,
            cwd,
            cwd_unknown,
            ctx,
            engine,
        );
    }
    if opts.mode == PathTargetMode::PosixShell && contains_extglob(raw_target) {
        return Decision::deny(format!(
            "shell extglob pattern '{raw_target}' is denied (fail-closed)"
        ));
    }

    let expanded = if opts.mode == PathTargetMode::PosixShell {
        match expand_braces(raw_target) {
            Ok(items) => items,
            Err(decision) => return decision,
        }
    } else {
        vec![raw_target.to_owned()]
    };

    let mut verdict = Decision::allow();
    for item in expanded {
        let current = if opts.mode == PathTargetMode::PosixShell && contains_extglob(&item) {
            Decision::deny(format!(
                "shell extglob pattern '{item}' is denied (fail-closed)"
            ))
        } else if contains_glob_meta_for_mode(&item, opts.mode) {
            check_glob_target(&item, opts, cwd, cwd_unknown, ctx, engine)
        } else {
            check_concrete_target(&item, opts.op, opts.hardlink, cwd, cwd_unknown, ctx, engine)
        };
        verdict = strictest(verdict, current);
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    }
    verdict
}

fn contains_glob_meta_for_mode(s: &str, mode: PathTargetMode) -> bool {
    match mode {
        PathTargetMode::PosixShell => contains_glob_meta(s),
        PathTargetMode::GitLiteral => false,
        PathTargetMode::GitGlob | PathTargetMode::GitDefault => s.contains(['*', '?', '[']),
    }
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
    let eff_engine: Cow<'_, PolicyEngine> = if hardlink {
        Cow::Owned(engine.without_session_unlocks())
    } else {
        Cow::Borrowed(engine)
    };
    let mut verdict = check_path(target_path, op, eff_ctx, eff_engine.as_ref());
    if hardlink && verdict.kind() != DecisionKind::Allow {
        return Decision::deny(format!(
            "hardlink operation on protected path '{target}' is denied (Level 1)"
        ));
    }
    verdict = apply_mixed_manifest_check(
        verdict,
        target,
        target_path,
        hardlink,
        eff_ctx,
        eff_engine.as_ref(),
    );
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
    let mixed = check_mixed_manifest_path(
        target_path,
        eff_ctx,
        engine,
        "shell mutation of mixed manifest",
    );
    let mixed_denied = mixed.kind() != DecisionKind::Allow;
    let combined = strictest(verdict, mixed);
    if hardlink && mixed_denied {
        return Decision::deny(format!(
            "hardlink operation on mixed manifest '{display_target}' is denied (Level 1)"
        ));
    }
    combined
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
        let opts = overlap_opts(op, PathTargetMode::PosixShell);
        for pat in engine.active_home_globs() {
            if glob_overlaps_policy_pattern(&rel_matcher, &rel, &pat, opts) {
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
    let eff_engine: Cow<'_, PolicyEngine> = if hardlink {
        Cow::Owned(engine.without_session_unlocks())
    } else {
        Cow::Borrowed(engine)
    };
    let mut verdict = Decision::allow();
    for home in &engine.env().home_dirs {
        let candidate = home.join(&rel);
        let d = check_path(&candidate, op, eff_ctx, eff_engine.as_ref());
        let d = apply_mixed_manifest_check(
            d,
            target,
            &candidate,
            hardlink,
            eff_ctx,
            eff_engine.as_ref(),
        );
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

fn check_glob_target(
    pattern: &str,
    opts: PathTargetOpts,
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
    let mut verdict = check_glob_static_prefix(&norm, opts.op, opts.hardlink, cwd, ctx, engine);
    if verdict.kind() == DecisionKind::Deny {
        return verdict;
    }

    let Ok(matcher) = compile_glob_for_mode(&norm, opts.mode) else {
        return Decision::deny(format!(
            "invalid shell glob pattern '{pattern}' (fail-closed)"
        ));
    };

    let spec = GlobMatchSpec {
        matcher: &matcher,
        norm_pattern: &norm,
        raw_pattern: pattern,
        op: opts.op,
        hardlink: opts.hardlink,
        mode: opts.mode,
    };
    verdict = strictest(
        verdict,
        match_glob_against_policies(&spec, cwd, ctx, engine),
    );
    if verdict.kind() == DecisionKind::Deny {
        return verdict;
    }

    let fs_verdict = match_glob_against_fs(&norm, opts, cwd, ctx, engine);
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
    mode: PathTargetMode,
}

fn match_glob_against_policies(
    spec: &GlobMatchSpec<'_>,
    cwd: &Path,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let opts = overlap_opts(spec.op, spec.mode);
    let repo_candidates = collect_repo_relative_globs(spec.norm_pattern, cwd, ctx);
    let active_project_globs = engine.active_project_globs();
    for candidate in &repo_candidates {
        let compiled;
        let cand_matcher = if candidate == spec.norm_pattern {
            spec.matcher
        } else {
            let Ok(m) = compile_glob_for_mode(candidate, spec.mode) else {
                return Decision::deny(format!(
                    "invalid repo-relative shell glob '{}' (fail-closed)",
                    spec.raw_pattern
                ));
            };
            compiled = m;
            &compiled
        };
        for pat in &active_project_globs {
            if glob_overlaps_policy_pattern(cand_matcher, candidate, pat, opts) {
                return Decision::deny(format!(
                    "shell glob '{}' may match Level 1 protected path '{pat}'",
                    spec.raw_pattern
                ));
            }
        }
    }

    let home_verdict = match_glob_against_home_policies(spec, cwd, engine);
    if home_verdict.kind() == DecisionKind::Deny {
        return home_verdict;
    }

    if spec.norm_pattern.starts_with('/') {
        for abs_raw in engine.active_global_absolute_paths() {
            let abs_norm = normalize_separators(&abs_raw);
            if glob_overlaps_policy_pattern(spec.matcher, spec.norm_pattern, &abs_norm, opts) {
                return Decision::deny(format!(
                    "shell glob '{}' may match Level 1 global protected path '{abs_raw}'",
                    spec.raw_pattern
                ));
            }
        }
    }

    if engine.is_level2_active() {
        return match_glob_against_level2(spec, &repo_candidates, cwd, ctx, engine);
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
    spec: &GlobMatchSpec<'_>,
    cwd: &Path,
    engine: &PolicyEngine,
) -> Decision {
    let opts = overlap_opts(spec.op, spec.mode);
    if spec.norm_pattern == "~" && spec.op == PathOp::DestructiveOrMove {
        return Decision::deny("destructive shell glob on home directory '~' is denied (Level 1)");
    }
    let active_home_globs = engine.active_home_globs();
    if spec.norm_pattern.starts_with('/') {
        for base in collect_home_bases(engine) {
            for pat in &active_home_globs {
                let full_pat = format!("{base}/{pat}");
                if glob_overlaps_policy_pattern(spec.matcher, spec.norm_pattern, &full_pat, opts) {
                    return Decision::deny(format!(
                        "shell glob '{}' may match Level 1 global home path '~/{pat}'",
                        spec.raw_pattern
                    ));
                }
            }
        }
    }
    let home_rels = collect_home_relative_globs(spec.norm_pattern, cwd, engine);
    for home_rel in home_rels {
        let Ok(home_matcher) = compile_glob_for_mode(&home_rel, spec.mode) else {
            return Decision::deny(format!(
                "invalid home-relative shell glob '{}' (fail-closed)",
                spec.raw_pattern
            ));
        };
        for pat in &active_home_globs {
            if glob_overlaps_policy_pattern(&home_matcher, &home_rel, pat, opts) {
                return Decision::deny(format!(
                    "shell glob '{}' may match Level 1 global home path '~/{pat}'",
                    spec.raw_pattern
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
    cwd: &Path,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> Decision {
    if is_glob_prefix_subtree_unlocked(spec, cwd, ctx, engine) {
        return Decision::allow();
    }
    for candidate in repo_candidates {
        let compiled;
        let cand_matcher = if candidate == spec.norm_pattern {
            spec.matcher
        } else {
            let Ok(m) = compile_glob_for_mode(candidate, spec.mode) else {
                return Decision::deny(format!(
                    "invalid repo-relative shell glob '{}' (fail-closed)",
                    spec.raw_pattern
                ));
            };
            compiled = m;
            &compiled
        };
        let d = match_single_glob_against_level2(cand_matcher, candidate, spec, engine);
        if d.kind() != DecisionKind::Allow {
            return d;
        }
    }
    Decision::allow()
}

fn is_glob_prefix_subtree_unlocked(
    spec: &GlobMatchSpec<'_>,
    cwd: &Path,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> bool {
    if spec.hardlink
        || spec.mode != PathTargetMode::PosixShell
        || spec.norm_pattern.starts_with('~')
    {
        return false;
    }
    #[cfg(unix)]
    if spec.raw_pattern.contains('\\') {
        return false;
    }
    let is_abs = spec.norm_pattern.starts_with('/');
    let mut segs: Vec<&str> = Vec::new();
    for seg in spec.norm_pattern.trim_start_matches('/').split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg.contains(['*', '?', '[', '{']) {
            break;
        }
        segs.push(seg);
    }
    let prefix = if is_abs {
        if segs.is_empty() {
            return false;
        }
        format!("/{}", segs.join("/"))
    } else if segs.is_empty() {
        ".".to_owned()
    } else {
        segs.join("/")
    };
    let Ok(resolved) = resolve_path(
        Path::new(&prefix),
        PathContext::new(ctx.repo_root, Some(cwd)),
    ) else {
        return false;
    };
    let (Some(lex), Some(canon)) = (
        resolved.repo_rel_lexical.as_deref(),
        resolved.repo_rel_canonical.as_deref(),
    ) else {
        return false;
    };
    lex == canon && engine.is_level2_subtree_unlocked(lex)
}

fn match_single_glob_against_level2(
    matcher: &GlobMatcher,
    norm_pattern: &str,
    spec: &GlobMatchSpec<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let opts = overlap_opts(spec.op, spec.mode);
    let embedded = engine.embedded();
    for pat in &embedded.protected_globs.quality_configs {
        if glob_overlaps_policy_pattern(matcher, norm_pattern, pat, opts) {
            return level2_or_hardlink_deny(
                spec.raw_pattern,
                pat,
                "quality config path",
                spec.hardlink,
                engine,
                true,
            );
        }
    }
    if let Some(project) = engine.project() {
        for pat in &project.protect.extra_globs {
            if glob_overlaps_policy_pattern(matcher, norm_pattern, pat, opts) {
                return level2_or_hardlink_deny(
                    spec.raw_pattern,
                    pat,
                    "protect.extra_globs path",
                    spec.hardlink,
                    engine,
                    true,
                );
            }
        }
    }
    for &pat in MIXED_MANIFEST_GLOB_PATTERNS {
        if glob_overlaps_policy_pattern(matcher, norm_pattern, pat, opts) {
            return level2_or_hardlink_deny(
                spec.raw_pattern,
                pat,
                "mixed manifest",
                spec.hardlink,
                engine,
                true,
            );
        }
    }
    for pat in &embedded.protected_globs.governance_files {
        if glob_overlaps_policy_pattern(matcher, norm_pattern, pat, opts) {
            return level2_or_hardlink_deny(
                spec.raw_pattern,
                pat,
                "governance file path",
                spec.hardlink,
                engine,
                false,
            );
        }
    }
    Decision::allow()
}

const MIXED_MANIFEST_GLOB_PATTERNS: &[&str] = &[
    "**/Cargo.toml",
    "**/pyproject.toml",
    "**/package.json",
    "**/*.csproj",
    "**/*.fsproj",
    "**/*.vbproj",
    "**/pom.xml",
];

fn level2_or_hardlink_deny(
    raw_pattern: &str,
    target_label: &str,
    category: &str,
    hardlink: bool,
    engine: &PolicyEngine,
    is_quality_config: bool,
) -> Decision {
    if hardlink
        && (is_quality_config || engine.effective_mode() == crate::policy::GuardMode::Strict)
    {
        Decision::deny(format!(
            "hardlink glob '{raw_pattern}' may match {category} '{target_label}' (Level 1)"
        ))
    } else if is_quality_config {
        engine.quality_config_decision(format!(
            "shell glob '{raw_pattern}' may match {category} '{target_label}'"
        ))
    } else {
        engine.governance_decision(format!(
            "shell glob '{raw_pattern}' may match {category} '{target_label}'"
        ))
    }
}

struct FsWalkCtx<'a> {
    is_abs: bool,
    op: PathOp,
    hardlink: bool,
    mode: PathTargetMode,
    cwd: &'a Path,
    ctx: PathContext<'a>,
    engine: &'a PolicyEngine,
}

fn match_glob_against_fs(
    norm: &str,
    opts: PathTargetOpts,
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
        op: opts.op,
        hardlink: opts.hardlink,
        mode: opts.mode,
        cwd,
        ctx,
        engine,
    };
    let mut visits = 0usize;
    if opts.mode == PathTargetMode::GitDefault {
        return walk_git_default_fs(start_dir, norm, &segments, &wctx, &mut visits);
    }
    walk_glob_segments(start_dir, "", &segments, &wctx, &mut visits)
}

fn walk_git_default_fs(
    start_dir: &Path,
    norm: &str,
    segments: &[&str],
    wctx: &FsWalkCtx<'_>,
    visits: &mut usize,
) -> Decision {
    let Ok(matcher) = compile_glob_for_mode(norm, PathTargetMode::GitDefault) else {
        return Decision::deny(format!("invalid git pathspec '{norm}' (fail-closed)"));
    };
    let mut walk_dir = start_dir.to_path_buf();
    let mut rel_prefix = String::new();
    for &seg in segments {
        if seg.contains(['*', '?', '[']) {
            break;
        }
        walk_dir = walk_dir.join(seg);
        rel_prefix = join_rel(&rel_prefix, seg, wctx.is_abs);
    }
    walk_git_default_dir(&walk_dir, &rel_prefix, &matcher, wctx, visits)
}

fn walk_git_default_dir(
    dir: &Path,
    rel_prefix: &str,
    matcher: &GlobMatcher,
    wctx: &FsWalkCtx<'_>,
    visits: &mut usize,
) -> Decision {
    *visits = visits.saturating_add(1);
    if *visits > MAX_GLOB_FS_VISITS {
        return Decision::deny("git pathspec directory traversal limit exceeded (fail-closed)");
    }
    let entries = match read_dir_or_allow(dir) {
        Ok(Some(rd)) => rd,
        Ok(None) => return Decision::allow(),
        Err(deny) => return deny,
    };
    let mut verdict = Decision::allow();
    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                return Decision::deny(format!(
                    "failed to iterate directory '{}' for git pathspec (fail-closed): {err}",
                    dir.display()
                ));
            }
        };
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let next_rel = join_rel(rel_prefix, name_str, wctx.is_abs);
        if next_rel == ".git/objects" || next_rel.ends_with("/.git/objects") {
            continue;
        }
        if matcher.is_match(&next_rel) {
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
            let d = walk_git_default_dir(&entry.path(), &next_rel, matcher, wctx, visits);
            verdict = strictest(verdict, d);
            if verdict.kind() == DecisionKind::Deny {
                return verdict;
            }
        }
    }
    verdict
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
        let allow_leading_dot = matches!(
            wctx.mode,
            PathTargetMode::GitGlob | PathTargetMode::GitDefault
        );
        let matched = ci_matcher.is_match(name_str)
            || exact_matcher.is_match(name_str)
            || glob_seg_matches_literal_name(seg, &seg_atoms, name_str, allow_leading_dot);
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

fn compile_glob_for_mode(
    pattern: &str,
    mode: PathTargetMode,
) -> Result<GlobMatcher, globset::Error> {
    GlobBuilder::new(pattern)
        .literal_separator(mode != PathTargetMode::GitDefault)
        .case_insensitive(true)
        .build()
        .map(|g| g.compile_matcher())
}

fn compile_shell_glob(pattern: &str) -> Result<GlobMatcher, globset::Error> {
    compile_glob_for_mode(pattern, PathTargetMode::PosixShell)
}

fn compile_shell_glob_case_sensitive(pattern: &str) -> Result<GlobMatcher, globset::Error> {
    GlobBuilder::new(pattern)
        .literal_separator(true)
        .case_insensitive(false)
        .build()
        .map(|g| g.compile_matcher())
}

pub(super) fn contains_extglob(s: &str) -> bool {
    s.contains("@(") || s.contains("+(") || s.contains("!(") || s.contains("?(") || s.contains("*(")
}

pub(super) fn contains_glob_meta(s: &str) -> bool {
    s.contains(['*', '?', '[']) || contains_extglob(s)
}

/// Iteratively expands balanced `{a,b}` and `{start..end[..step]}` brace groups
/// (bounded to `MAX_BRACE_EXPANSIONS`).
pub(super) fn expand_braces(input: &str) -> Result<Vec<String>, Decision> {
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
