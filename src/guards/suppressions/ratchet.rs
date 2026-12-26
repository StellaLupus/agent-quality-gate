//! File-level multiset ratchet for suppression directives (`after - before`).

use std::collections::HashMap;
use std::path::Path;

use crate::policy::{PolicyEngine, SuppressionRules};

use super::comments::scan_comment_directives;
use super::justification::has_substantive_justification;
use super::lexer::{LexerMode, lexer_mode_for_path};
use super::rust_attrs::{
    collect_multiline_rust_attrs_with_lines, scan_multiline_rust_attribute, scan_rust_attributes,
};
use super::{Directive, is_allowed_suppression, is_prose_data_or_lock_path, normalize_tool_rule};

/// A single suppression finding with its `1-based` line number in `after`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuppressionFinding {
    pub line: u32,
    pub marker: String,
}

/// A single unallowed scoped suppression `(tool, rule)` excess with its `1-based` line number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedSuppressionFinding {
    pub line: u32,
    pub tool: String,
    pub rule: String,
}

/// Structured file-level multiset ratchet report (`after - before`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SuppressionRatchetReport {
    pub bare_violations: Vec<SuppressionFinding>,
    pub unjustified_security: Vec<SuppressionFinding>,
    pub justified_security: Vec<SuppressionFinding>,
    pub scoped_excess: Vec<ScopedSuppressionFinding>,
}

#[derive(Default)]
struct FileDirectiveBag {
    bare: Vec<(u32, String)>,
    security: Vec<(u32, String, bool)>,
    scoped: Vec<(u32, String, String)>,
}

/// Pure file-level suppression ratchet comparing canonicalized directive multisets
/// between `before` and `after` without touching the filesystem.
#[must_use]
pub fn scan_suppression_ratchet(
    path: &Path,
    before: Option<&str>,
    after: &str,
    engine: &PolicyEngine,
) -> SuppressionRatchetReport {
    if is_prose_data_or_lock_path(path) {
        return SuppressionRatchetReport::default();
    }

    let rules = &engine.embedded().suppressions;
    let lexer_mode = lexer_mode_for_path(path);
    let allowed: &[String] = engine
        .project()
        .map_or(&[], |p| p.protect.allowed_suppressions.as_slice());

    let before_bag = collect_file_bag(before.unwrap_or(""), lexer_mode, rules, allowed);
    let after_bag = collect_file_bag(after, lexer_mode, rules, allowed);

    let bare_violations = diff_bare(&before_bag.bare, &after_bag.bare);
    let (unjustified_security, justified_security) =
        diff_security(&before_bag.security, &after_bag.security);
    let scoped_excess = diff_scoped(&before_bag.scoped, &after_bag.scoped);

    SuppressionRatchetReport {
        bare_violations,
        unjustified_security,
        justified_security,
        scoped_excess,
    }
}

fn collect_file_bag(
    text: &str,
    lexer_mode: LexerMode,
    rules: &SuppressionRules,
    allowed: &[String],
) -> FileDirectiveBag {
    let mut bag = FileDirectiveBag::default();
    for (idx, line) in text.lines().enumerate() {
        let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        let mut directives = scan_comment_directives(line, lexer_mode, rules);
        directives.extend(scan_rust_attributes(line, rules));
        push_directives(&mut bag, line_no, directives, rules, allowed);
    }

    if matches!(lexer_mode, LexerMode::Rust | LexerMode::Generic) {
        for (line_no, attr) in collect_multiline_rust_attrs_with_lines(text) {
            let directives = scan_multiline_rust_attribute(&attr, rules);
            push_directives(&mut bag, line_no, directives, rules, allowed);
        }
    }

    bag
}

fn push_directives(
    bag: &mut FileDirectiveBag,
    line: u32,
    directives: Vec<Directive>,
    rules: &SuppressionRules,
    allowed: &[String],
) {
    for directive in directives {
        match directive {
            Directive::Level1Bare(label) => bag.bare.push((line, label)),
            Directive::Level1Security {
                marker,
                justification_candidates,
            } => {
                let justified = justification_candidates
                    .iter()
                    .any(|cand| has_substantive_justification(&marker, cand, rules));
                bag.security.push((line, marker, justified));
            }
            Directive::Scoped(pairs) => {
                for (tool, rule) in pairs {
                    if !is_allowed_suppression(&tool, &rule, allowed) {
                        let tool_lower = tool.to_ascii_lowercase();
                        let rule_lower =
                            normalize_tool_rule(&tool_lower, &rule).to_ascii_lowercase();
                        bag.scoped.push((line, tool_lower, rule_lower));
                    }
                }
            }
        }
    }
}

fn diff_bare(before: &[(u32, String)], after: &[(u32, String)]) -> Vec<SuppressionFinding> {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for (_, label) in before {
        *counts.entry(label.to_ascii_lowercase()).or_insert(0) += 1;
    }

    let mut excess = Vec::new();
    for (line, label) in after {
        let key = label.to_ascii_lowercase();
        if let Some(count) = counts.get_mut(&key)
            && *count > 0
        {
            *count -= 1;
            continue;
        }
        excess.push(SuppressionFinding {
            line: *line,
            marker: label.clone(),
        });
    }
    excess
}

fn diff_security(
    before: &[(u32, String, bool)],
    after: &[(u32, String, bool)],
) -> (Vec<SuppressionFinding>, Vec<SuppressionFinding>) {
    let mut before_total: HashMap<&str, usize> = HashMap::new();
    let mut before_unjustified: HashMap<&str, usize> = HashMap::new();
    for (_, marker, justified) in before {
        *before_total.entry(marker.as_str()).or_insert(0) += 1;
        if !justified {
            *before_unjustified.entry(marker.as_str()).or_insert(0) += 1;
        }
    }

    let mut after_total: HashMap<&str, usize> = HashMap::new();
    let mut after_unjustified: HashMap<&str, Vec<u32>> = HashMap::new();
    let mut after_justified: HashMap<&str, Vec<u32>> = HashMap::new();
    let mut marker_order: Vec<&str> = Vec::new();

    for (line, marker, justified) in after {
        let key = marker.as_str();
        if !after_total.contains_key(key) {
            marker_order.push(key);
        }
        *after_total.entry(key).or_insert(0) += 1;
        if *justified {
            after_justified.entry(key).or_default().push(*line);
        } else {
            after_unjustified.entry(key).or_default().push(*line);
        }
    }

    let mut unjustified_out = Vec::new();
    let mut justified_out = Vec::new();
    for key in marker_order {
        let b_tot = before_total.get(key).copied().unwrap_or(0);
        let b_unj = before_unjustified.get(key).copied().unwrap_or(0);
        let a_tot = after_total.get(key).copied().unwrap_or(0);
        let a_unj_lines = after_unjustified.get(key).map_or(&[][..], Vec::as_slice);
        let unj_excess = a_unj_lines.len().saturating_sub(b_unj);
        for &line in a_unj_lines.iter().skip(b_unj) {
            unjustified_out.push(SuppressionFinding {
                line,
                marker: key.to_owned(),
            });
        }

        let just_excess = a_tot.saturating_sub(b_tot).saturating_sub(unj_excess);
        if just_excess > 0
            && let Some(a_just_lines) = after_justified.get(key)
        {
            let skip = a_just_lines.len().saturating_sub(just_excess);
            for &line in a_just_lines.iter().skip(skip) {
                justified_out.push(SuppressionFinding {
                    line,
                    marker: key.to_owned(),
                });
            }
        }
    }

    unjustified_out.sort_by_key(|f| f.line);
    justified_out.sort_by_key(|f| f.line);
    (unjustified_out, justified_out)
}

fn diff_scoped(
    before: &[(u32, String, String)],
    after: &[(u32, String, String)],
) -> Vec<ScopedSuppressionFinding> {
    let mut counts: HashMap<(&str, &str), usize> = HashMap::new();
    for (_, tool, rule) in before {
        *counts.entry((tool.as_str(), rule.as_str())).or_insert(0) += 1;
    }

    let mut excess = Vec::new();
    for (line, tool, rule) in after {
        if let Some(count) = counts.get_mut(&(tool.as_str(), rule.as_str()))
            && *count > 0
        {
            *count -= 1;
            continue;
        }
        excess.push(ScopedSuppressionFinding {
            line: *line,
            tool: tool.clone(),
            rule: rule.clone(),
        });
    }
    excess
}
