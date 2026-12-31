//! Inline suppression guard (Level 1 bare/file/security + Level 2 scoped suppressions).

mod comments;
mod js_scan;
mod justification;
pub(crate) mod lexer;
mod ratchet;
mod rust_attrs;

use std::collections::HashMap;
use std::path::Path;

#[cfg(unix)]
use crate::guards::paths::resolve_path_literal;
use crate::guards::paths::{PathContext, resolve_path};
use crate::policy::{PolicyEngine, SuppressionRules, build_glob_set};
use crate::{Decision, DecisionKind};

pub(crate) use js_scan::{is_jsx_open_context_multiline, skip_jsx_trivia_multiline};
pub use ratchet::{
    ScopedSuppressionFinding, SuppressionFinding, SuppressionRatchetReport,
    scan_suppression_ratchet,
};
pub(crate) use rust_attrs::{collect_multiline_rust_attrs_with_lines, rust_attr_head_name};

/// A single classified suppression directive found on an added line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Directive {
    /// Unconditional Level 1 bare, file-level, or globally-forbidden suppression.
    Level1Bare(String),
    /// Level 1 security suppression paired with per-region candidate justification texts.
    Level1Security {
        marker: String,
        justification_candidates: Vec<String>,
    },
    /// Level 2 scoped non-security suppression with one or more `(tool, rule)` pairs.
    Scoped(Vec<(String, String)>),
}

/// Computes full-line additions from `before` to `after` using a multiset of line counts.
///
/// Each line in `after.lines()` whose multiplicity exceeds its count in `before.lines()`
/// is returned in order. This catches both 2-step split-token edits (`# noq` -> `# noqa`)
/// and duplicated marker lines while returning no additions for deleted or unchanged lines.
#[must_use]
pub fn extract_added_lines<'a>(before: &str, after: &'a str) -> Vec<&'a str> {
    let mut before_counts: HashMap<&str, usize> = HashMap::new();
    for line in before.lines() {
        *before_counts.entry(line).or_insert(0) += 1;
    }

    let mut added = Vec::new();
    for line in after.lines() {
        if let Some(count) = before_counts.get_mut(line)
            && *count > 0
        {
            *count -= 1;
            continue;
        }
        added.push(line);
    }
    added
}

/// Returns `true` for pure prose, structured data, and lockfile paths that are skipped
/// by inline suppression and test-tampering guards (ASCII case-insensitive).
#[must_use]
pub fn is_prose_data_or_lock_path(path: &Path) -> bool {
    if let Some(name) = path.file_name().and_then(|n| n.to_str())
        && (name.eq_ignore_ascii_case("pnpm-lock.yaml") || name.eq_ignore_ascii_case("go.sum"))
    {
        return true;
    }
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "md" | "markdown"
            | "rst"
            | "adoc"
            | "txt"
            | "json"
            | "jsonc"
            | "json5"
            | "csv"
            | "tsv"
            | "svg"
            | "lock"
    )
}

/// Evaluates file-level suppression changes in an edit against Level 1 (bare/file/security)
/// and Level 2 (scoped allowlist, per-pair budget, canonical `ignore_suppression_paths`) rules.
#[must_use]
pub fn check_suppressions(
    path: &Path,
    before: Option<&str>,
    after: &str,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> Decision {
    check_suppressions_with_lexer_path(path, path, before, after, ctx, engine)
}

/// Evaluates file-level suppression changes using `ignore_path` for
/// `protect.ignore_suppression_paths` matching and `lexer_path` for language/ratchet scanning.
#[must_use]
pub fn check_suppressions_with_lexer_path(
    ignore_path: &Path,
    lexer_path: &Path,
    before: Option<&str>,
    after: &str,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let report = scan_suppression_ratchet(lexer_path, before, after, engine);

    if let Some(first) = report.bare_violations.first() {
        return Decision::deny(format!(
            "Level 1 bare/file suppression '{}' is unconditionally denied",
            first.marker
        ));
    }

    if let Some(first) = report.unjustified_security.first() {
        let min_chars = engine
            .embedded()
            .suppressions
            .min_justification_non_ws_chars;
        return Decision::deny(format!(
            "Level 1 security suppression '{}' requires a substantive comment justification (reason:/justification: >= {min_chars} non-whitespace chars)",
            first.marker
        ));
    }

    let security_verdict =
        report
            .justified_security
            .first()
            .map_or_else(Decision::allow, |first| {
                engine.governance_decision(format!(
                    "Level 1 security suppression '{}' is denied in strict mode",
                    first.marker
                ))
            });

    let level2_verdict = evaluate_level2_scoped(ignore_path, &report.scoped_excess, ctx, engine);
    strictest(security_verdict, level2_verdict)
}

fn evaluate_level2_scoped(
    path: &Path,
    scoped_excess: &[ScopedSuppressionFinding],
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> Decision {
    if scoped_excess.is_empty() || !engine.is_level2_active() {
        return Decision::allow();
    }
    let Some(project) = engine.project() else {
        return Decision::allow();
    };

    if !project.protect.ignore_suppression_paths.is_empty() {
        match path_matches_ignore_globs(
            path,
            &project.protect.ignore_suppression_paths,
            ctx,
            engine,
        ) {
            Ok(true) => return Decision::allow(),
            Ok(false) => {}
            Err(decision) => return decision,
        }
    }

    if scoped_excess.len() > project.protect.max_new_suppressions {
        let disallowed_rules: Vec<String> = scoped_excess
            .iter()
            .map(|f| format!("{}:{}", f.tool, f.rule))
            .collect();
        return Decision::deny(format!(
            "new scoped suppression(s) [{}] exceed protect.max_new_suppressions ({})",
            disallowed_rules.join(", "),
            project.protect.max_new_suppressions
        ));
    }

    Decision::allow()
}

fn path_matches_ignore_globs(
    path: &Path,
    patterns: &[String],
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> Result<bool, Decision> {
    let resolved = resolve_path(path, ctx).map_err(|err| err.to_decision())?;
    let glob_set = build_glob_set(patterns).map_err(|err| err.to_decision())?;
    let self_set = engine.embedded().project_self_protection_set();
    let normalized_matched = resolved
        .repo_rel_canonical
        .as_deref()
        .is_some_and(|rel| !self_set.is_match(rel) && glob_set.is_match(rel));

    #[cfg(unix)]
    if path.as_os_str().as_encoded_bytes().contains(&b'\\') {
        let literal = resolve_path_literal(path, ctx).map_err(|err| err.to_decision())?;
        let literal_matched = literal
            .repo_rel_canonical
            .as_deref()
            .is_some_and(|rel| !self_set.is_match(rel) && glob_set.is_match(rel));
        return Ok(normalized_matched && literal_matched);
    }

    Ok(normalized_matched)
}

pub(super) fn is_allowed_suppression(tool: &str, rule: &str, allowed: &[String]) -> bool {
    let norm_rule = normalize_tool_rule(tool, rule);
    allowed.iter().any(|entry| {
        let Some((entry_tool, entry_rule)) = entry.split_once(':') else {
            return false;
        };
        entry_tool.eq_ignore_ascii_case(tool)
            && normalize_tool_rule(entry_tool, entry_rule).eq_ignore_ascii_case(norm_rule)
    })
}

pub(super) fn normalize_tool_rule<'a>(tool: &str, rule: &'a str) -> &'a str {
    if tool.eq_ignore_ascii_case("clippy") {
        strip_ascii_prefix(rule, "clippy::").unwrap_or(rule)
    } else {
        rule
    }
}

pub(super) fn strip_ascii_prefix<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    if text.len() < prefix.len() {
        return None;
    }
    let head = text.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        text.get(prefix.len()..)
    } else {
        None
    }
}

pub(super) fn is_global_forbidden(rule: &str, rules: &SuppressionRules) -> bool {
    rules
        .global_forbidden_rules
        .iter()
        .any(|forbidden| forbidden.eq_ignore_ascii_case(rule))
}

pub(super) fn is_forbidden_exact_for_tool(
    tool: &str,
    rule: &str,
    rules: &SuppressionRules,
) -> bool {
    rules
        .forbidden_exact_rules_by_tool
        .get(tool)
        .is_some_and(|list| {
            list.iter()
                .any(|forbidden| forbidden.eq_ignore_ascii_case(rule))
        })
}

pub(super) fn is_security_rule_for_tool(tool: &str, rule: &str, rules: &SuppressionRules) -> bool {
    let rule_lower = rule.to_ascii_lowercase();
    if crate::policy::config::is_qualified_js_eval_rule(tool, &rule_lower) {
        return true;
    }
    let Some(prefixes) = rules.security_rule_prefixes_by_tool.get(tool) else {
        return false;
    };
    for prefix in prefixes {
        let prefix_lower = prefix.to_ascii_lowercase();
        if tool == "ruff" && prefix_lower == "s" {
            if let Some(rest) = rule_lower.strip_prefix('s')
                && (rest.is_empty() || rest.bytes().all(|b| b.is_ascii_digit()))
            {
                return true;
            }
            continue;
        }
        if rule_lower == prefix_lower || rule_lower.starts_with(&prefix_lower) {
            return true;
        }
    }
    false
}

fn strictest(left: Decision, right: Decision) -> Decision {
    if severity(right.kind()) > severity(left.kind()) {
        right
    } else {
        left
    }
}

const fn severity(kind: DecisionKind) -> u8 {
    match kind {
        DecisionKind::Allow => 0,
        DecisionKind::Ask => 1,
        DecisionKind::ForceAsk => 2,
        DecisionKind::Deny => 3,
    }
}
