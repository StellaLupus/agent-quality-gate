//! Substantive justification validation for Level 1 security suppressions.

use crate::policy::SuppressionRules;

/// Directive heads that introduce a following rule list or option list.
const RULE_LIST_HEADS: &[&str] = &[
    "noqa",
    "ruff",
    "flake8",
    "nolint",
    "pylint",
    "mypy",
    "pyright",
    "hadolint",
    "eslint-disable",
    "eslint-disable-line",
    "eslint-disable-next-line",
    "oxlint-disable",
    "oxlint-disable-line",
    "oxlint-disable-next-line",
    "biome-ignore",
    "biome-ignore-all",
    "biome-ignore-start",
];

/// Directive heads that only introduce a rule/modifier list when carrying `:`.
const COLON_ONLY_RULE_HEADS: &[&str] = &["type", "pragma", "lint", "fmt"];

/// Standalone suppression tokens that are stripped by themselves without swallowing
/// following prose words.
const STANDALONE_SUPPRESSION_TOKENS: &[&str] = &[
    "nosec",
    "gosec",
    "nosemgrep",
    "gitleaks",
    "checkov",
    "trivy",
    "rustfmt",
    "ts-ignore",
    "ts-nocheck",
    "ts-expect-error",
    "prettier-ignore",
    "prettier-ignore-start",
    "prettier-ignore-end",
];

const SUPPRESSION_KEY_PREFIXES: &[&str] = &[
    "ignore=",
    "skip=",
    "disable=",
    "disable-error-code=",
    "trivy:ignore:",
    "checkov:skip=",
    "gitleaks:allow",
    "lint:ignore",
    "lint:file-ignore",
];

const EXTRA_SUPPRESSION_PHRASES: &[&str] = &[
    "hadolint global ignore=",
    "lint:file-ignore",
    "lint:ignore",
    "pragma: allowlist secret",
    "pragma: no cover",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokenHeadState {
    None,
    RuleList { consumed_plain: bool },
    BracketIgnore,
    CoverageIgnore,
}

/// Returns `true` when `comment_text` contains a `justification:` or `reason:` clause
/// meeting the minimum alphanumeric length and non-placeholder rules without counting
/// suppression markers or bleeding past a `*/` / `-->` comment closer.
pub(super) fn has_substantive_justification(
    marker: &str,
    comment_text: &str,
    rules: &SuppressionRules,
) -> bool {
    let lower = comment_text.to_ascii_lowercase();
    for keyword in &rules.justification_keywords {
        let kw_lower = keyword.to_ascii_lowercase();
        let mut search_from = 0;
        while let Some(rel_idx) = lower[search_from..].find(&kw_lower) {
            let idx = search_from + rel_idx;
            let after_idx = idx + kw_lower.len();
            if has_keyword_boundary(comment_text, idx) {
                let bounded = truncate_at_comment_closer(&comment_text[after_idx..]);
                if is_valid_justification_body(marker, bounded, rules) {
                    return true;
                }
            }
            search_from = after_idx;
        }
    }
    false
}

fn has_keyword_boundary(text: &str, idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    text[..idx]
        .chars()
        .next_back()
        .is_none_or(|ch| !ch.is_alphanumeric() && ch != '_')
}

fn truncate_at_comment_closer(raw: &str) -> &str {
    let end_block = raw.find("*/").unwrap_or(raw.len());
    let end_html = raw.find("-->").unwrap_or(raw.len());
    &raw[..end_block.min(end_html)]
}

fn is_valid_justification_body(marker: &str, raw: &str, rules: &SuppressionRules) -> bool {
    let without_attrs = strip_rust_suppression_attr_spans(raw.trim());
    let without_tokens = strip_suppression_tokens(&without_attrs, marker, rules);
    let filtered = strip_known_suppression_phrases(&without_tokens, marker, rules);
    let trimmed = filtered.trim();
    let alnum_count = trimmed.chars().filter(|ch| ch.is_alphanumeric()).count();
    if alnum_count < rules.min_justification_non_ws_chars {
        return false;
    }

    let trimmed_lower = trimmed.to_ascii_lowercase();
    if is_stop_word(&trimmed_lower, &rules.placeholder_stop_words) {
        return false;
    }

    for token in trimmed.split_whitespace() {
        let cleaned = token
            .trim_matches(|ch: char| !ch.is_alphanumeric() && ch != '/')
            .to_ascii_lowercase();
        if cleaned.is_empty() || is_stop_word(&cleaned, &rules.placeholder_stop_words) {
            continue;
        }
        let without_compound = strip_compound_stop_words(&cleaned, &rules.placeholder_stop_words);
        for sub in without_compound.split(|ch: char| !ch.is_alphanumeric()) {
            if !sub.is_empty() && !is_stop_word(sub, &rules.placeholder_stop_words) {
                return true;
            }
        }
    }
    false
}

fn strip_rust_suppression_attr_spans(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if let Some(next_idx) = try_skip_rust_suppression_attr(text, i) {
            out.push(' ');
            i = next_idx;
            continue;
        }
        let ch = text[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn try_skip_rust_suppression_attr(text: &str, start: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    if bytes.get(start) != Some(&b'#') {
        return None;
    }
    let open_idx = if bytes.get(start + 1) == Some(&b'[') {
        start + 1
    } else if bytes.get(start + 1) == Some(&b'!') && bytes.get(start + 2) == Some(&b'[') {
        start + 2
    } else {
        return None;
    };
    let rel_end = text[open_idx..].find(']')?;
    let inner = text[open_idx + 1..open_idx + rel_end].trim();
    if is_rust_suppression_attr_inner(inner) {
        Some(open_idx + rel_end + 1)
    } else {
        None
    }
}

fn is_rust_suppression_attr_inner(inner: &str) -> bool {
    let lower = inner.to_ascii_lowercase();
    if lower == "rustfmt::skip" {
        return true;
    }
    for prefix in ["allow", "expect", "cfg_attr"] {
        if let Some(rest) = lower.strip_prefix(prefix)
            && rest
                .chars()
                .next()
                .is_some_and(|ch| ch == '(' || ch.is_ascii_whitespace())
        {
            return true;
        }
    }
    false
}

fn strip_known_suppression_phrases(text: &str, marker: &str, rules: &SuppressionRules) -> String {
    let mut phrases: Vec<String> = Vec::new();
    push_clean_phrase(&mut phrases, marker);
    for &extra in EXTRA_SUPPRESSION_PHRASES {
        push_clean_phrase(&mut phrases, extra);
    }
    for entry in rules
        .bare_and_file_markers
        .iter()
        .chain(rules.security_markers.iter())
    {
        push_clean_phrase(&mut phrases, entry);
    }
    phrases.sort_by_key(|a| std::cmp::Reverse(a.len()));
    phrases.dedup();

    let mut out = text.to_owned();
    for phrase in &phrases {
        out = strip_phrase_ci(&out, phrase);
    }
    out
}

fn push_clean_phrase(phrases: &mut Vec<String>, raw: &str) {
    let stripped = raw
        .trim()
        .trim_start_matches("/*")
        .trim_end_matches("*/")
        .trim()
        .trim_start_matches("//")
        .trim_start_matches('#')
        .trim()
        .to_ascii_lowercase();
    if stripped.len() >= 4 {
        phrases.push(stripped);
    }
}

fn strip_phrase_ci(text: &str, phrase_lower: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let extends_value =
        phrase_lower.ends_with('=') || phrase_lower.ends_with(':') || phrase_lower.ends_with('/');
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    while let Some(rel) = lower[cursor..].find(phrase_lower) {
        let start = cursor + rel;
        let mut end = start + phrase_lower.len();
        if extends_value {
            while end < text.len() && !text.as_bytes()[end].is_ascii_whitespace() {
                end += 1;
            }
        }
        let before_ok = start == 0
            || text[..start]
                .chars()
                .next_back()
                .is_none_or(|ch| !ch.is_alphanumeric() && ch != '_' && ch != '-');
        let after_ok = extends_value
            || end == text.len()
            || text[end..]
                .chars()
                .next()
                .is_none_or(|ch| !ch.is_alphanumeric() && ch != '_' && ch != '-');
        if before_ok && after_ok {
            out.push_str(&text[cursor..start]);
            out.push(' ');
            cursor = end;
        } else {
            out.push_str(&text[cursor..end]);
            cursor = end;
        }
    }
    out.push_str(&text[cursor..]);
    out
}

fn strip_suppression_tokens(text: &str, marker: &str, rules: &SuppressionRules) -> String {
    let marker_tokens = build_marker_tokens(marker);
    let raw_tokens: Vec<&str> = text.split_whitespace().collect();
    let mut kept = Vec::new();
    let mut state = TokenHeadState::None;
    let mut idx = 0;

    while idx < raw_tokens.len() {
        let raw_tok = raw_tokens[idx];
        let ends_with_comma = raw_tok.trim_end().ends_with(',');
        let norm = normalize_suppression_token(raw_tok);
        if norm.is_empty() {
            state = TokenHeadState::None;
            idx += 1;
            continue;
        }
        if state == TokenHeadState::BracketIgnore {
            state = if norm.ends_with(']') {
                TokenHeadState::RuleList {
                    consumed_plain: false,
                }
            } else {
                TokenHeadState::BracketIgnore
            };
            idx += 1;
            continue;
        }
        if matches!(norm.as_str(), "c8" | "v8" | "istanbul")
            && raw_tokens
                .get(idx + 1)
                .is_some_and(|next| normalize_suppression_token(next) == "ignore")
        {
            state = TokenHeadState::CoverageIgnore;
            idx += 2;
            continue;
        }
        if is_rule_list_head(&norm) {
            state = TokenHeadState::RuleList {
                consumed_plain: false,
            };
            idx += 1;
            continue;
        }
        if is_standalone_suppression_token(&norm, &marker_tokens) {
            state = match state {
                TokenHeadState::RuleList { .. } if ends_with_comma => TokenHeadState::RuleList {
                    consumed_plain: false,
                },
                TokenHeadState::RuleList { consumed_plain }
                    if is_suppression_rule_list(&norm, rules) =>
                {
                    TokenHeadState::RuleList { consumed_plain }
                }
                _ => TokenHeadState::None,
            };
            idx += 1;
            continue;
        }
        if let Some(next_state) = consume_state_tail(state, &norm, ends_with_comma, rules) {
            state = next_state;
            idx += 1;
            continue;
        }
        state = TokenHeadState::None;
        kept.push(raw_tok);
        idx += 1;
    }
    kept.join(" ")
}

fn consume_state_tail(
    state: TokenHeadState,
    norm: &str,
    ends_with_comma: bool,
    rules: &SuppressionRules,
) -> Option<TokenHeadState> {
    match state {
        TokenHeadState::None => None,
        TokenHeadState::CoverageIgnore => {
            if matches!(
                norm,
                "next" | "line" | "start" | "stop" | "if" | "else" | "file"
            ) {
                Some(TokenHeadState::CoverageIgnore)
            } else {
                None
            }
        }
        TokenHeadState::BracketIgnore => {
            if norm.ends_with(']') {
                Some(TokenHeadState::RuleList {
                    consumed_plain: false,
                })
            } else {
                Some(TokenHeadState::BracketIgnore)
            }
        }
        TokenHeadState::RuleList { consumed_plain } => {
            if norm.starts_with("ignore[") {
                if norm.ends_with(']') {
                    Some(TokenHeadState::RuleList { consumed_plain })
                } else {
                    Some(TokenHeadState::BracketIgnore)
                }
            } else if is_suppression_rule_list(norm, rules) {
                Some(TokenHeadState::RuleList { consumed_plain })
            } else if !consumed_plain && is_plain_rule_list(norm) {
                Some(TokenHeadState::RuleList {
                    consumed_plain: !ends_with_comma,
                })
            } else {
                None
            }
        }
    }
}

fn build_marker_tokens(marker: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    for word in marker.split_whitespace() {
        let full = normalize_suppression_token(word);
        if !full.is_empty() && !tokens.contains(&full) {
            tokens.push(full.clone());
        }
        for sub in full.split([':', '=']) {
            let clean = sub.trim_start_matches(['@', '#', '/']);
            if !clean.is_empty() && !tokens.iter().any(|t| t == clean) {
                tokens.push(clean.to_owned());
            }
        }
    }
    tokens
}

fn normalize_suppression_token(raw: &str) -> String {
    raw.trim_matches(|ch: char| {
        !ch.is_alphanumeric() && !matches!(ch, ':' | '=' | '-' | '/' | '_' | '[' | ']')
    })
    .trim_start_matches(['@', '#', '/'])
    .trim_end_matches(',')
    .to_ascii_lowercase()
}

fn is_rule_list_head(norm: &str) -> bool {
    let has_colon = norm.contains(':');
    let parts: Vec<&str> = norm
        .split([':', '='])
        .filter(|part| !part.is_empty())
        .collect();
    let Some(&head) = parts.first() else {
        return false;
    };
    RULE_LIST_HEADS.contains(&head) || (has_colon && COLON_ONLY_RULE_HEADS.contains(&head))
}

fn is_standalone_suppression_token(norm: &str, marker_tokens: &[String]) -> bool {
    if SUPPRESSION_KEY_PREFIXES
        .iter()
        .any(|prefix| norm.starts_with(prefix))
    {
        return true;
    }
    if marker_tokens.iter().any(|m| m == norm) {
        return true;
    }
    let parts: Vec<&str> = norm
        .split([':', '='])
        .filter(|part| !part.is_empty())
        .collect();
    let Some(&head) = parts.first() else {
        return false;
    };
    STANDALONE_SUPPRESSION_TOKENS.contains(&head)
        || (parts.len() > 1
            && parts.iter().all(|p| {
                marker_tokens.iter().any(|m| m == p)
                    || STANDALONE_SUPPRESSION_TOKENS.contains(p)
                    || RULE_LIST_HEADS.contains(p)
            }))
}

fn is_suppression_rule_list(norm: &str, rules: &SuppressionRules) -> bool {
    let parts: Vec<&str> = norm.split(',').filter(|p| !p.is_empty()).collect();
    !parts.is_empty()
        && parts
            .iter()
            .all(|part| is_suppression_rule_item(part, rules))
}

fn is_suppression_rule_item(part: &str, rules: &SuppressionRules) -> bool {
    let clean = part.trim_start_matches('@');
    if matches!(
        clean,
        "all"
            | "global"
            | "off"
            | "skip"
            | "ignore"
            | "disable"
            | "disable-all"
            | "disable-next"
            | "file-ignore"
            | "next"
            | "start"
            | "stop"
            | "allowlist"
            | "secret"
            | "cover"
    ) || clean.contains('/')
        || (clean.starts_with("ignore[") && clean.ends_with(']'))
        || SUPPRESSION_KEY_PREFIXES
            .iter()
            .any(|prefix| clean.starts_with(prefix))
    {
        return true;
    }
    if rules
        .forbidden_exact_rules_by_tool
        .values()
        .flatten()
        .any(|rule| rule.eq_ignore_ascii_case(clean))
    {
        return true;
    }
    let bytes = clean.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
        i += 1;
    }
    i > 0 && i < bytes.len() && bytes[i..].iter().all(u8::is_ascii_digit)
}

fn is_plain_rule_list(norm: &str) -> bool {
    let parts: Vec<&str> = norm.split(',').filter(|p| !p.is_empty()).collect();
    !parts.is_empty()
        && parts.iter().all(|part| {
            part.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
        })
}

fn strip_compound_stop_words(cleaned: &str, stop_words: &[String]) -> String {
    let mut result = cleaned.to_owned();
    for stop in stop_words {
        if stop.chars().all(char::is_alphanumeric) || stop.len() < 2 {
            continue;
        }
        let stop_lower = stop.to_ascii_lowercase();
        let mut out = String::with_capacity(result.len());
        let mut cursor = 0;
        while let Some(rel) = result[cursor..].find(&stop_lower) {
            let start = cursor + rel;
            let end = start + stop_lower.len();
            let before_ok = start == 0
                || result[..start]
                    .chars()
                    .next_back()
                    .is_none_or(|ch| !ch.is_alphanumeric());
            let after_ok = end == result.len()
                || result[end..]
                    .chars()
                    .next()
                    .is_none_or(|ch| !ch.is_alphanumeric());
            if before_ok && after_ok {
                out.push_str(&result[cursor..start]);
                out.push(' ');
                cursor = end;
            } else {
                out.push_str(&result[cursor..end]);
                cursor = end;
            }
        }
        out.push_str(&result[cursor..]);
        result = out;
    }
    result
}

fn is_stop_word(word_lower: &str, stop_words: &[String]) -> bool {
    stop_words
        .iter()
        .any(|stop| stop.eq_ignore_ascii_case(word_lower))
}
