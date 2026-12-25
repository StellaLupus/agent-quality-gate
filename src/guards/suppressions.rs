//! Inline suppression guard (Level 1 bare/file/security + Level 2 scoped suppressions).

mod comments;
mod js_scan;
mod justification;
pub(crate) mod lexer;
mod rust_attrs;

use std::collections::HashMap;
use std::path::Path;

#[cfg(unix)]
use crate::guards::paths::resolve_path_literal;
use crate::guards::paths::{PathContext, resolve_path};
use crate::policy::{PolicyEngine, SuppressionRules, build_glob_set};
use crate::{Decision, DecisionKind};

use comments::scan_comment_directives;
use justification::has_substantive_justification;
use lexer::{LexerMode, lexer_mode_for_path};
pub(crate) use rust_attrs::{extract_added_multiline_rust_attrs, rust_attr_head_name};
use rust_attrs::{scan_multiline_rust_attribute, scan_rust_attributes};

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

/// Evaluates added lines in an edit against Level 1 (bare/file/security) and Level 2
/// (scoped allowlist, budget, canonical `ignore_suppression_paths`) suppression rules.
#[must_use]
pub fn check_suppressions(
    path: &Path,
    before: Option<&str>,
    after: &str,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let before_text = before.unwrap_or("");
    let added_lines = extract_added_lines(before_text, after);

    let rules = &engine.embedded().suppressions;
    let lexer_mode = lexer_mode_for_path(path);
    let mut security_verdict = Decision::allow();
    let mut scoped_directives: Vec<Vec<(String, String)>> = Vec::new();

    for line in added_lines {
        let mut directives = scan_comment_directives(line, lexer_mode, rules);
        directives.extend(scan_rust_attributes(line, rules));
        if let Some(deny) = apply_directives(
            directives,
            rules,
            engine,
            &mut security_verdict,
            &mut scoped_directives,
        ) {
            return deny;
        }
    }

    if matches!(lexer_mode, LexerMode::Rust | LexerMode::Generic) {
        for multiline_attr in extract_added_multiline_rust_attrs(before_text, after) {
            let directives = scan_multiline_rust_attribute(&multiline_attr, rules);
            if let Some(deny) = apply_directives(
                directives,
                rules,
                engine,
                &mut security_verdict,
                &mut scoped_directives,
            ) {
                return deny;
            }
        }
    }

    let level2_verdict = evaluate_level2_scoped(path, &scoped_directives, ctx, engine);
    strictest(security_verdict, level2_verdict)
}

fn apply_directives(
    directives: Vec<Directive>,
    rules: &SuppressionRules,
    engine: &PolicyEngine,
    security_verdict: &mut Decision,
    scoped_directives: &mut Vec<Vec<(String, String)>>,
) -> Option<Decision> {
    for directive in directives {
        match directive {
            Directive::Level1Bare(label) => {
                return Some(Decision::deny(format!(
                    "Level 1 bare/file suppression '{label}' is unconditionally denied"
                )));
            }
            Directive::Level1Security {
                marker,
                justification_candidates,
            } => {
                let decision =
                    eval_security_directive(&marker, &justification_candidates, rules, engine);
                if decision.kind() == DecisionKind::Deny {
                    return Some(decision);
                }
                *security_verdict = strictest(security_verdict.clone(), decision);
            }
            Directive::Scoped(codes) => {
                scoped_directives.push(codes);
            }
        }
    }
    None
}

fn eval_security_directive(
    marker: &str,
    justification_candidates: &[String],
    rules: &SuppressionRules,
    engine: &PolicyEngine,
) -> Decision {
    if justification_candidates
        .iter()
        .any(|candidate| has_substantive_justification(marker, candidate, rules))
    {
        engine.level2_decision(format!(
            "Level 1 security suppression '{marker}' requires explicit approval"
        ))
    } else {
        Decision::deny(format!(
            "Level 1 security suppression '{marker}' requires a substantive comment justification (reason:/justification: >= {} non-whitespace chars)",
            rules.min_justification_non_ws_chars
        ))
    }
}

fn evaluate_level2_scoped(
    path: &Path,
    scoped_directives: &[Vec<(String, String)>],
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> Decision {
    if scoped_directives.is_empty() || !engine.is_level2_active() {
        return Decision::allow();
    }
    let Some(project) = engine.project() else {
        return Decision::allow();
    };

    if !project.protect.ignore_suppression_paths.is_empty() {
        match path_matches_ignore_globs(path, &project.protect.ignore_suppression_paths, ctx) {
            Ok(true) => return Decision::allow(),
            Ok(false) => {}
            Err(decision) => return decision,
        }
    }

    let mut unallowed_count: usize = 0;
    let mut disallowed_rules: Vec<String> = Vec::new();
    for directive_codes in scoped_directives {
        let mut directive_disallowed = Vec::new();
        for (tool, rule) in directive_codes {
            if !is_allowed_suppression(tool, rule, &project.protect.allowed_suppressions) {
                directive_disallowed.push(format!("{tool}:{rule}"));
            }
        }
        if !directive_disallowed.is_empty() {
            unallowed_count += 1;
            disallowed_rules.extend(directive_disallowed);
        }
    }

    if unallowed_count > project.protect.max_new_suppressions {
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
) -> Result<bool, Decision> {
    let resolved = resolve_path(path, ctx).map_err(|err| err.to_decision())?;
    let glob_set = build_glob_set(patterns).map_err(|err| err.to_decision())?;
    let normalized_matched = resolved
        .repo_rel_canonical
        .as_deref()
        .is_some_and(|rel| glob_set.is_match(rel));

    #[cfg(unix)]
    if path.as_os_str().as_encoded_bytes().contains(&b'\\') {
        let literal = resolve_path_literal(path, ctx).map_err(|err| err.to_decision())?;
        let literal_matched = literal
            .repo_rel_canonical
            .as_deref()
            .is_some_and(|rel| glob_set.is_match(rel));
        return Ok(normalized_matched && literal_matched);
    }

    Ok(normalized_matched)
}

fn is_allowed_suppression(tool: &str, rule: &str, allowed: &[String]) -> bool {
    let norm_rule = normalize_tool_rule(tool, rule);
    allowed.iter().any(|entry| {
        let Some((entry_tool, entry_rule)) = entry.split_once(':') else {
            return false;
        };
        entry_tool.eq_ignore_ascii_case(tool)
            && normalize_tool_rule(entry_tool, entry_rule).eq_ignore_ascii_case(norm_rule)
    })
}

fn normalize_tool_rule<'a>(tool: &str, rule: &'a str) -> &'a str {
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
