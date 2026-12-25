//! Multi-language comment scanner for inline suppression directives (Python, JS/TS, Go, `IaC`).

use crate::policy::SuppressionRules;

use super::lexer::{
    LexerMode, skip_ws_and_block_comments, try_skip_block_comment_for_mode, try_skip_literal,
};
use super::{
    Directive, is_forbidden_exact_for_tool, is_global_forbidden, is_security_rule_for_tool,
    strip_ascii_prefix,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommentKind {
    Hash,
    SlashSlash,
    Block,
    Html,
}

#[derive(Debug, Clone, Copy)]
struct CommentRegion<'a> {
    kind: CommentKind,
    raw: &'a str,
    start: usize,
    end: usize,
}

/// Scans a single added line for all comment-based suppression directives.
pub(super) fn scan_comment_directives(
    line: &str,
    mode: LexerMode,
    rules: &SuppressionRules,
) -> Vec<Directive> {
    let regions = extract_comment_regions(line, mode);
    let mut directives = Vec::new();

    for (idx, region) in regions.iter().enumerate() {
        let justification_scope = build_justification_scope(line, &regions, idx);
        let body = strip_comment_delimiters(region.raw, region.kind);
        let segments = split_comment_segments(body, region.kind);

        for segment in segments {
            let trimmed = segment.trim();
            if trimmed.is_empty() {
                continue;
            }
            scan_segment(
                trimmed,
                region.kind,
                &justification_scope,
                rules,
                &mut directives,
            );
        }
    }

    directives
}

fn extract_comment_regions(line: &str, mode: LexerMode) -> Vec<CommentRegion<'_>> {
    if mode != LexerMode::Generic {
        return extract_comment_regions_with_mode(line, mode);
    }

    let mut combined = Vec::new();
    for candidate_mode in [
        LexerMode::Rust,
        LexerMode::Python,
        LexerMode::JsTs,
        LexerMode::Go,
        LexerMode::CSharp,
    ] {
        for region in extract_comment_regions_with_mode(line, candidate_mode) {
            if !combined.iter().any(|existing: &CommentRegion<'_>| {
                existing.start == region.start
                    && existing.end == region.end
                    && existing.kind == region.kind
            }) {
                combined.push(region);
            }
        }
    }
    combined.sort_by_key(|r| (r.start, r.end));
    combined
}

fn extract_comment_regions_with_mode(line: &str, mode: LexerMode) -> Vec<CommentRegion<'_>> {
    let mut regions = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            regions.push(CommentRegion {
                kind: CommentKind::SlashSlash,
                raw: &line[i..],
                start: i,
                end: line.len(),
            });
            break;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let end = try_skip_block_comment_for_mode(bytes, i, mode).unwrap_or(line.len());
            regions.push(CommentRegion {
                kind: CommentKind::Block,
                raw: &line[i..end],
                start: i,
                end,
            });
            i = end;
            continue;
        }
        if bytes[i..].starts_with(b"<!--") {
            let end = line[i + 4..]
                .find("-->")
                .map_or(line.len(), |rel| i + 4 + rel + 3);
            regions.push(CommentRegion {
                kind: CommentKind::Html,
                raw: &line[i..end],
                start: i,
                end,
            });
            i = end;
            continue;
        }
        if b == b'#' && !(mode == LexerMode::Rust && is_rust_attr_start(bytes, i)) {
            regions.push(CommentRegion {
                kind: CommentKind::Hash,
                raw: &line[i..],
                start: i,
                end: line.len(),
            });
            break;
        }
        if let Some(next) = try_skip_literal(bytes, i, mode) {
            i = next;
            continue;
        }
        i += 1;
    }

    regions
}

fn is_rust_attr_start(bytes: &[u8], hash_idx: usize) -> bool {
    let mut i = skip_ws_and_block_comments(bytes, hash_idx + 1, LexerMode::Rust);
    if bytes.get(i) == Some(&b'!') {
        i = skip_ws_and_block_comments(bytes, i + 1, LexerMode::Rust);
    }
    bytes.get(i) == Some(&b'[')
}

fn build_justification_scope(
    line: &str,
    regions: &[CommentRegion<'_>],
    start_idx: usize,
) -> String {
    let mut scope = String::new();
    let mut prev_end = regions[start_idx].end;
    scope.push_str(regions[start_idx].raw);

    for region in &regions[start_idx + 1..] {
        if region.start < prev_end {
            continue;
        }
        if line[prev_end..region.start].trim().is_empty() {
            scope.push(' ');
            scope.push_str(region.raw);
            prev_end = region.end;
        } else {
            break;
        }
    }
    scope
}

fn strip_comment_delimiters(raw: &str, kind: CommentKind) -> &str {
    match kind {
        CommentKind::Hash => raw.strip_prefix('#').unwrap_or(raw),
        CommentKind::SlashSlash => raw.strip_prefix("//").unwrap_or(raw),
        CommentKind::Block => {
            let s = raw.strip_prefix("/*").unwrap_or(raw);
            s.strip_suffix("*/").unwrap_or(s)
        }
        CommentKind::Html => {
            let s = raw.strip_prefix("<!--").unwrap_or(raw);
            s.strip_suffix("-->").unwrap_or(s)
        }
    }
}

fn split_comment_segments(body: &str, kind: CommentKind) -> Vec<&str> {
    match kind {
        CommentKind::Hash => body.split('#').collect(),
        CommentKind::SlashSlash => body
            .split("//")
            .flat_map(|part| part.split("/*"))
            .map(|part| part.trim().trim_end_matches("*/"))
            .collect(),
        CommentKind::Block | CommentKind::Html => vec![body],
    }
}

fn scan_segment(
    seg: &str,
    kind: CommentKind,
    justification_scope: &str,
    rules: &SuppressionRules,
    out: &mut Vec<Directive>,
) {
    scan_universal_security_markers(seg, justification_scope, out);

    match kind {
        CommentKind::Hash => scan_python_segment(seg, justification_scope, rules, out),
        CommentKind::SlashSlash | CommentKind::Block => {
            scan_js_and_go_segment(seg, justification_scope, rules, out);
        }
        CommentKind::Html => {}
    }
}

fn scan_universal_security_markers(seg: &str, justification_scope: &str, out: &mut Vec<Directive>) {
    let cleaned = seg.strip_prefix('#').unwrap_or(seg).trim_start();
    if contains_word_ci(cleaned, "nosec") {
        out.push(sec_dir("# nosec", justification_scope));
    }
    if contains_word_ci(cleaned, "nosemgrep") {
        out.push(sec_dir("nosemgrep", justification_scope));
    }
    if contains_token_ci(cleaned, "gitleaks:allow") {
        out.push(sec_dir("gitleaks:allow", justification_scope));
    }
    if contains_pragma_phrase(cleaned, &["allowlist", "secret"]) {
        out.push(sec_dir("pragma: allowlist secret", justification_scope));
    }
    if contains_token_ci(cleaned, "checkov:skip=") {
        out.push(sec_dir("checkov:skip=", justification_scope));
    }
    if contains_token_ci(cleaned, "trivy:ignore:") {
        out.push(sec_dir("trivy:ignore:", justification_scope));
    }
    if contains_phrase_ci(cleaned, &["hadolint", "ignore="])
        || contains_token_ci(cleaned, "hadolint ignore=")
    {
        out.push(sec_dir("hadolint ignore=", justification_scope));
    }
}

fn scan_python_segment(
    seg: &str,
    justification_scope: &str,
    rules: &SuppressionRules,
    out: &mut Vec<Directive>,
) {
    let seg = if let Some(rest) = seg.strip_prefix('[')
        && let Some(close_idx) = rest.find(']')
    {
        rest[close_idx + 1..].trim_start()
    } else {
        seg
    };
    if let Some(rest) = strip_keyword_ci(seg, "noqa") {
        parse_noqa_directive("# noqa", rest, justification_scope, rules, out);
        return;
    }
    if let Some(rest) = strip_colon_keyword_ci(seg, "ruff", "noqa") {
        parse_noqa_directive("# ruff: noqa", rest, justification_scope, rules, out);
        return;
    }
    if strip_colon_keyword_ci(seg, "flake8", "noqa").is_some() {
        out.push(Directive::Level1Bare("# flake8: noqa".to_owned()));
        return;
    }
    if let Some(rest) = strip_colon_keyword_ci(seg, "type", "ignore") {
        parse_bracket_ignore("# type: ignore", "mypy", rest, rules, out);
        return;
    }
    if let Some(rest) = strip_colon_keyword_ci(seg, "pyright", "ignore") {
        parse_bracket_ignore("# pyright: ignore", "pyright", rest, rules, out);
        return;
    }
    if strip_colon_keyword_ci(seg, "pyright", "off").is_some() {
        out.push(Directive::Level1Bare("# pyright: off".to_owned()));
        return;
    }
    if strip_colon_keyword_ci(seg, "mypy", "ignore-errors").is_some()
        || strip_colon_keyword_ci(seg, "mypy", "disable-error-code").is_some()
    {
        out.push(Directive::Level1Bare("# mypy: disable/ignore".to_owned()));
        return;
    }
    if strip_colon_keyword_ci(seg, "fmt", "off").is_some()
        || strip_colon_keyword_ci(seg, "fmt", "skip").is_some()
    {
        out.push(Directive::Level1Bare("# fmt: off/skip".to_owned()));
        return;
    }
    if contains_pragma_phrase(seg, &["no", "cover"]) {
        out.push(Directive::Level1Bare("# pragma: no cover".to_owned()));
        return;
    }
    if let Some(rest) = strip_colon_keyword_ci(seg, "pylint", "disable") {
        parse_pylint_disable(rest, rules, out);
    }
}

fn scan_js_and_go_segment(
    seg: &str,
    justification_scope: &str,
    rules: &SuppressionRules,
    out: &mut Vec<Directive>,
) {
    for ts_marker in ["@ts-ignore", "@ts-nocheck", "@ts-expect-error"] {
        if contains_token_ci(seg, ts_marker) {
            out.push(Directive::Level1Bare(ts_marker.to_owned()));
        }
    }
    if contains_word_ci(seg, "prettier-ignore")
        || contains_phrase_ci(seg, &["istanbul", "ignore"])
        || contains_phrase_ci(seg, &["c8", "ignore"])
        || contains_phrase_ci(seg, &["v8", "ignore"])
    {
        out.push(Directive::Level1Bare(seg.to_owned()));
    }

    for kw in [
        "eslint-disable-next-line",
        "eslint-disable-line",
        "eslint-disable",
    ] {
        if let Some(rest) = strip_keyword_ci(seg, kw) {
            parse_js_linter_disable("eslint", kw, rest, justification_scope, rules, out);
            return;
        }
    }
    for kw in [
        "oxlint-disable-next-line",
        "oxlint-disable-line",
        "oxlint-disable",
    ] {
        if let Some(rest) = strip_keyword_ci(seg, kw) {
            parse_js_linter_disable("oxlint", kw, rest, justification_scope, rules, out);
            return;
        }
    }
    for kw in ["biome-ignore-all", "biome-ignore-start", "biome-ignore"] {
        if let Some(rest) = strip_keyword_ci(seg, kw) {
            parse_biome_ignore(kw, rest, justification_scope, rules, out);
            return;
        }
    }

    if let Some(rest) = strip_keyword_ci(seg, "nolint") {
        parse_nolint(rest, justification_scope, rules, out);
        return;
    }
    if strip_colon_keyword_ci(seg, "lint", "ignore").is_some() {
        out.push(Directive::Level1Bare("//lint:ignore".to_owned()));
        return;
    }
    if strip_colon_keyword_ci(seg, "gosec", "disable").is_some() {
        out.push(sec_dir("//gosec:disable", justification_scope));
    }
}

fn parse_noqa_directive(
    label: &str,
    rest: &str,
    justification_scope: &str,
    rules: &SuppressionRules,
    out: &mut Vec<Directive>,
) {
    let trimmed = rest.trim_start();
    let Some(after_colon) = trimmed.strip_prefix(':') else {
        out.push(Directive::Level1Bare(label.to_owned()));
        return;
    };
    let codes = parse_code_list(after_colon);
    if codes.is_empty() {
        out.push(Directive::Level1Bare(format!("{label}:")));
        return;
    }

    let mut scoped = Vec::new();
    for code in codes {
        if is_global_forbidden(code, rules) || is_forbidden_exact_for_tool("ruff", code, rules) {
            out.push(Directive::Level1Bare(format!("{label}: {code}")));
        } else if is_security_rule_for_tool("ruff", code, rules) {
            out.push(sec_dir(&format!("{label}: {code}"), justification_scope));
        } else {
            scoped.push(("ruff".to_owned(), code.to_owned()));
        }
    }
    if !scoped.is_empty() {
        out.push(Directive::Scoped(scoped));
    }
}

fn parse_bracket_ignore(
    label: &str,
    tool: &str,
    rest: &str,
    rules: &SuppressionRules,
    out: &mut Vec<Directive>,
) {
    let trimmed = rest.trim_start();
    let Some(after_open) = trimmed.strip_prefix('[') else {
        out.push(Directive::Level1Bare(label.to_owned()));
        return;
    };
    let Some(close_idx) = after_open.find(']') else {
        out.push(Directive::Level1Bare(label.to_owned()));
        return;
    };
    let codes = parse_code_list(&after_open[..close_idx]);
    if codes.is_empty() {
        out.push(Directive::Level1Bare(format!("{label}[]")));
        return;
    }

    let mut scoped = Vec::new();
    for code in codes {
        if is_global_forbidden(code, rules) || is_forbidden_exact_for_tool(tool, code, rules) {
            out.push(Directive::Level1Bare(format!("{label}[{code}]")));
        } else {
            scoped.push((tool.to_owned(), code.to_owned()));
        }
    }
    if !scoped.is_empty() {
        out.push(Directive::Scoped(scoped));
    }
}

fn parse_pylint_disable(rest: &str, rules: &SuppressionRules, out: &mut Vec<Directive>) {
    let trimmed = rest.trim_start();
    let Some(after_eq) = trimmed.strip_prefix('=') else {
        out.push(Directive::Level1Bare("# pylint: disable".to_owned()));
        return;
    };
    let codes = parse_code_list(after_eq);
    if codes.is_empty() {
        out.push(Directive::Level1Bare("# pylint: disable=".to_owned()));
        return;
    }

    let mut scoped = Vec::new();
    for code in codes {
        if is_global_forbidden(code, rules) || is_forbidden_exact_for_tool("pylint", code, rules) {
            out.push(Directive::Level1Bare(format!("# pylint: disable={code}")));
        } else {
            scoped.push(("pylint".to_owned(), code.to_owned()));
        }
    }
    if !scoped.is_empty() {
        out.push(Directive::Scoped(scoped));
    }
}

fn parse_js_linter_disable(
    tool: &str,
    kw: &str,
    rest: &str,
    justification_scope: &str,
    rules: &SuppressionRules,
    out: &mut Vec<Directive>,
) {
    let before_desc = rest.split("--").next().unwrap_or(rest);
    let codes = parse_code_list(before_desc);
    if codes.is_empty() {
        out.push(Directive::Level1Bare(kw.to_owned()));
        return;
    }

    let mut scoped = Vec::new();
    for code in codes {
        if is_global_forbidden(code, rules) {
            out.push(Directive::Level1Bare(format!("{kw} {code}")));
        } else if is_forbidden_exact_for_tool(tool, code, rules)
            || is_security_rule_for_tool(tool, code, rules)
        {
            out.push(sec_dir(&format!("{kw} {code}"), justification_scope));
        } else {
            scoped.push((tool.to_owned(), code.to_owned()));
        }
    }
    if !scoped.is_empty() {
        out.push(Directive::Scoped(scoped));
    }
}

fn parse_biome_ignore(
    kw: &str,
    rest: &str,
    justification_scope: &str,
    rules: &SuppressionRules,
    out: &mut Vec<Directive>,
) {
    let trimmed = rest.trim_start();
    if trimmed.is_empty() || trimmed.starts_with(':') {
        out.push(Directive::Level1Bare(kw.to_owned()));
        return;
    }
    let raw_token = trimmed.split_whitespace().next().unwrap_or("");
    let rule = raw_token.trim_end_matches(':');
    if rule.is_empty()
        || is_global_forbidden(rule, rules)
        || rule.eq_ignore_ascii_case("lint")
        || !rule.contains('/')
    {
        out.push(Directive::Level1Bare(format!("{kw} {rule}")));
        return;
    }
    if is_security_rule_for_tool("biome", rule, rules) {
        out.push(sec_dir(&format!("{kw} {rule}"), justification_scope));
    } else {
        out.push(Directive::Scoped(vec![(
            "biome".to_owned(),
            rule.to_owned(),
        )]));
    }
}

fn parse_nolint(
    rest: &str,
    justification_scope: &str,
    rules: &SuppressionRules,
    out: &mut Vec<Directive>,
) {
    let trimmed = rest.trim_start();
    let Some(after_colon) = trimmed.strip_prefix(':') else {
        out.push(Directive::Level1Bare("//nolint".to_owned()));
        return;
    };
    let codes = parse_code_list(after_colon);
    if codes.is_empty() {
        out.push(Directive::Level1Bare("//nolint:".to_owned()));
        return;
    }

    let mut scoped = Vec::new();
    for code in codes {
        if is_global_forbidden(code, rules) {
            out.push(Directive::Level1Bare(format!("//nolint:{code}")));
        } else if is_security_rule_for_tool("nolint", code, rules) {
            out.push(sec_dir(&format!("//nolint:{code}"), justification_scope));
        } else {
            scoped.push(("nolint".to_owned(), code.to_owned()));
        }
    }
    if !scoped.is_empty() {
        out.push(Directive::Scoped(scoped));
    }
}

fn parse_code_list(raw: &str) -> Vec<&str> {
    let mut codes = Vec::new();
    let mut rest = raw.trim_start();
    while !rest.is_empty() {
        if let Some(after_comma) = rest.strip_prefix(',') {
            rest = after_comma.trim_start();
            continue;
        }
        let len = rest
            .find(|ch: char| {
                !ch.is_ascii_alphanumeric() && !matches!(ch, '_' | '-' | '/' | '@' | '.')
            })
            .unwrap_or(rest.len());
        if len == 0 {
            break;
        }
        let token = &rest[..len];
        codes.push(token);
        rest = rest[len..].trim_start();
        if let Some(after_comma) = rest.strip_prefix(',') {
            rest = after_comma.trim_start();
        } else {
            break;
        }
    }
    codes
}

fn strip_keyword_ci<'a>(text: &'a str, kw: &str) -> Option<&'a str> {
    let rest = strip_ascii_prefix(text, kw)?;
    if rest
        .chars()
        .next()
        .is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
    {
        return None;
    }
    Some(rest)
}

fn strip_colon_keyword_ci<'a>(text: &'a str, head: &str, sub: &str) -> Option<&'a str> {
    let after_head = strip_ascii_prefix(text, head)?;
    let after_colon = after_head.trim_start().strip_prefix(':')?;
    let after_ws = after_colon.trim_start();
    strip_keyword_ci(after_ws, sub)
}

fn contains_word_ci(text: &str, word: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let needle = word.to_ascii_lowercase();
    let mut from = 0;
    while let Some(rel) = lower[from..].find(&needle) {
        let start = from + rel;
        let end = start + needle.len();
        let before_ok = start == 0
            || text[..start]
                .chars()
                .next_back()
                .is_none_or(|ch| !ch.is_ascii_alphanumeric() && ch != '_');
        let after_ok = end == text.len()
            || text[end..]
                .chars()
                .next()
                .is_none_or(|ch| !ch.is_ascii_alphanumeric() && ch != '_');
        if before_ok && after_ok {
            return true;
        }
        from = end;
    }
    false
}

fn contains_token_ci(text: &str, token: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let needle = token.to_ascii_lowercase();
    let mut from = 0;
    while let Some(rel) = lower[from..].find(&needle) {
        let start = from + rel;
        let end = start + needle.len();
        let before_ok = start == 0
            || text[..start]
                .chars()
                .next_back()
                .is_none_or(|ch| !ch.is_ascii_alphanumeric() && ch != '_');
        let trailing_ident = needle
            .chars()
            .next_back()
            .is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '_');
        let after_ok = !trailing_ident
            || end == text.len()
            || text[end..]
                .chars()
                .next()
                .is_none_or(|ch| !ch.is_ascii_alphanumeric() && ch != '_' && ch != '-');
        if before_ok && after_ok {
            return true;
        }
        from = end;
    }
    false
}

fn contains_pragma_phrase(text: &str, words: &[&str]) -> bool {
    let lower = text.to_ascii_lowercase();
    let needle = "pragma:";
    let mut from = 0;
    while let Some(rel) = lower[from..].find(needle) {
        let start = from + rel;
        let before_ok = start == 0
            || text[..start]
                .chars()
                .next_back()
                .is_none_or(|ch| !ch.is_ascii_alphanumeric() && ch != '_');
        let after_idx = start + needle.len();
        if before_ok && starts_with_phrase_ci(&text[after_idx..], words) {
            return true;
        }
        from = after_idx;
    }
    false
}

fn starts_with_phrase_ci(text: &str, words: &[&str]) -> bool {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    if tokens.len() < words.len() {
        return false;
    }
    tokens.iter().zip(words.iter()).all(|(actual, expected)| {
        let trimmed = actual.trim_end_matches(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_');
        trimmed.eq_ignore_ascii_case(expected)
    })
}

fn contains_phrase_ci(text: &str, words: &[&str]) -> bool {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    if tokens.len() < words.len() {
        return false;
    }
    tokens.windows(words.len()).any(|win| {
        win.iter()
            .zip(words.iter())
            .enumerate()
            .all(|(idx, (actual, expected))| {
                if idx + 1 == words.len() && expected.ends_with('=') {
                    strip_ascii_prefix(actual, expected).is_some()
                } else {
                    actual.eq_ignore_ascii_case(expected)
                }
            })
    })
}

fn sec_dir(marker: &str, justification_scope: &str) -> Directive {
    Directive::Level1Security {
        marker: marker.to_owned(),
        comment_text: justification_scope.to_owned(),
    }
}
