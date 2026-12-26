//! Multi-language comment scanner for inline suppression directives (Python, JS/TS, Go, `IaC`).

use crate::policy::SuppressionRules;

use super::js_scan::extract_js_comment_regions;
use super::lexer::{LexerMode, try_skip_block_comment_for_mode, try_skip_literal};
use super::{
    Directive, is_forbidden_exact_for_tool, is_global_forbidden, is_security_rule_for_tool,
    strip_ascii_prefix,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum CommentKind {
    Hash,
    SlashSlash,
    Block,
    Html,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct CommentRegion<'a> {
    pub(super) kind: CommentKind,
    pub(super) raw: &'a str,
    pub(super) start: usize,
    pub(super) end: usize,
}

struct JustificationCtx<'a> {
    body: &'a str,
    seg_start: usize,
    following_bodies: &'a [&'a str],
}

impl JustificationCtx<'_> {
    fn build_candidates(&self, marker_start: usize, marker_end: usize) -> Vec<String> {
        let abs_start = (self.seg_start + marker_start).min(self.body.len());
        let abs_end = (self.seg_start + marker_end).min(self.body.len());
        let mut candidates = Vec::with_capacity(3 + self.following_bodies.len());
        let before = self.body[..abs_start]
            .trim_end_matches(|c: char| c.is_ascii_whitespace() || c == '#' || c == '/');
        if !before.is_empty() {
            candidates.push(before.to_owned());
        }
        let after = &self.body[abs_end..];
        if !after.is_empty() {
            candidates.push(after.to_owned());
        }
        // Only excise the marker inside its own segment (never gluing across `#` / `//` / `/*` boundaries)
        // so `reason: nosec verified safe` stays intact while `reason: ok # nosec padded`,
        // `reason: ok // nosec padded`, and `reason: ok /* nosec padded */` are denied.
        let prefix = &self.body[self.seg_start..abs_start];
        if marker_start > 0 && !prefix.contains("//") && !prefix.contains("/*") {
            let mut in_seg = String::with_capacity(self.body.len().saturating_sub(self.seg_start));
            in_seg.push_str(&self.body[self.seg_start..abs_start]);
            in_seg.push(' ');
            in_seg.push_str(&self.body[abs_end..]);
            if !in_seg.trim().is_empty() {
                candidates.push(in_seg);
            }
        }
        for &following in self.following_bodies {
            candidates.push(following.to_owned());
        }
        candidates
    }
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
        let following_bodies = collect_following_comment_bodies(line, &regions, idx);
        let body = strip_comment_delimiters(region.raw, region.kind);
        let segments = split_comment_segments(body, region.kind);

        for (seg_start, seg) in segments {
            let trimmed = seg.trim();
            if trimmed.is_empty() {
                continue;
            }
            let leading_ws = seg.len() - seg.trim_start().len();
            let jctx = JustificationCtx {
                body,
                seg_start: seg_start + leading_ws,
                following_bodies: &following_bodies,
            };
            scan_segment(trimmed, region.kind, &jctx, rules, &mut directives);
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
        LexerMode::JsxTsx,
        LexerMode::Go,
        LexerMode::CSharp,
    ] {
        combined.extend(extract_comment_regions_with_mode(line, candidate_mode));
    }
    combined.extend(extract_html_comment_regions(line));
    sort_and_dedup_regions(&mut combined);
    combined
}

pub(super) fn sort_and_dedup_regions(regions: &mut Vec<CommentRegion<'_>>) {
    regions.sort_by_key(|r| (r.start, r.end, r.kind));
    regions.dedup_by(|a, b| a.start == b.start && a.end == b.end && a.kind == b.kind);
}

fn extract_comment_regions_with_mode(line: &str, mode: LexerMode) -> Vec<CommentRegion<'_>> {
    match mode {
        LexerMode::Python => extract_python_comment_regions(line),
        LexerMode::JsTs => extract_js_comment_regions(line, false),
        LexerMode::JsxTsx => extract_js_comment_regions(line, true),
        LexerMode::Rust | LexerMode::Go | LexerMode::CSharp => {
            extract_c_style_comment_regions(line, mode)
        }
        LexerMode::Generic => Vec::new(),
    }
}

fn extract_python_comment_regions(line: &str) -> Vec<CommentRegion<'_>> {
    let mut regions = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'#' {
            regions.push(CommentRegion {
                kind: CommentKind::Hash,
                raw: &line[i..],
                start: i,
                end: line.len(),
            });
            break;
        }
        if let Some(next) = try_skip_literal(bytes, i, LexerMode::Python) {
            i = next;
            continue;
        }
        i += 1;
    }

    regions
}

fn extract_c_style_comment_regions(line: &str, mode: LexerMode) -> Vec<CommentRegion<'_>> {
    let mut regions = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            regions.push(CommentRegion {
                kind: CommentKind::SlashSlash,
                raw: &line[i..],
                start: i,
                end: line.len(),
            });
            break;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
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
        if let Some(next) = try_skip_literal(bytes, i, mode) {
            i = next;
            continue;
        }
        i += 1;
    }

    regions
}

fn extract_html_comment_regions(line: &str) -> Vec<CommentRegion<'_>> {
    let mut regions = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0;

    while i + 3 < bytes.len() {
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
        i += 1;
    }

    regions
}

fn collect_following_comment_bodies<'a>(
    line: &'a str,
    regions: &[CommentRegion<'a>],
    start_idx: usize,
) -> Vec<&'a str> {
    let mut bodies = Vec::new();
    let mut prev_end = regions[start_idx].end;

    for region in &regions[start_idx + 1..] {
        if region.start < prev_end {
            continue;
        }
        if line[prev_end..region.start].trim().is_empty() {
            bodies.push(strip_comment_delimiters(region.raw, region.kind));
            prev_end = region.end;
        } else {
            break;
        }
    }
    bodies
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

fn split_comment_segments(body: &str, kind: CommentKind) -> Vec<(usize, &str)> {
    match kind {
        CommentKind::Hash => split_hash_segments(body),
        CommentKind::SlashSlash => split_slash_slash_segments(body),
        CommentKind::Block | CommentKind::Html => vec![(0, body)],
    }
}

fn split_hash_segments(body: &str) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    let mut start = 0;
    for (idx, b) in body.bytes().enumerate() {
        if b == b'#' {
            out.push((start, &body[start..idx]));
            start = idx + 1;
        }
    }
    out.push((start, &body[start..]));
    out
}

fn split_slash_slash_segments(body: &str) -> Vec<(usize, &str)> {
    let mut out = vec![(0, body)];
    let bytes = body.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] == b'/' && (bytes[i + 1] == b'/' || bytes[i + 1] == b'*') {
            let seg_start = i + 2;
            let raw_tail = &body[seg_start..];
            let trimmed_tail = if bytes[i + 1] == b'*' {
                raw_tail.split("*/").next().unwrap_or(raw_tail).trim_end()
            } else {
                raw_tail.trim_end().trim_end_matches("*/")
            };
            if starts_with_anchored_slash_directive(trimmed_tail.trim_start()) {
                out.push((seg_start, trimmed_tail));
            }
            i += 2;
            continue;
        }
        i += 1;
    }
    out
}

fn starts_with_anchored_slash_directive(text: &str) -> bool {
    const PREFIXES: &[&str] = &["eslint-disable", "oxlint-disable", "biome-ignore", "nolint"];
    PREFIXES
        .iter()
        .any(|prefix| strip_ascii_prefix(text, prefix).is_some())
        || strip_colon_prefix_ci(text, "lint").is_some()
        || strip_colon_prefix_ci(text, "gosec").is_some()
}

fn scan_segment(
    seg: &str,
    kind: CommentKind,
    jctx: &JustificationCtx<'_>,
    rules: &SuppressionRules,
    out: &mut Vec<Directive>,
) {
    scan_universal_security_markers(seg, jctx, out);

    match kind {
        CommentKind::Hash => scan_python_segment(seg, jctx, rules, out),
        CommentKind::SlashSlash | CommentKind::Block => {
            scan_js_and_go_segment(seg, jctx, rules, out);
        }
        CommentKind::Html => scan_html_segment(seg, jctx, rules, out),
    }
}

fn scan_universal_security_markers(
    seg: &str,
    jctx: &JustificationCtx<'_>,
    out: &mut Vec<Directive>,
) {
    let cleaned = seg.strip_prefix('#').unwrap_or(seg).trim_start();
    let offset = seg.len() - cleaned.len();

    if let Some((s, e)) = find_word_span_ci(cleaned, "nosec") {
        out.push(sec_dir("# nosec", jctx, offset + s, offset + e));
    }
    if let Some((s, e)) = find_word_span_ci(cleaned, "nosemgrep") {
        out.push(sec_dir("nosemgrep", jctx, offset + s, offset + e));
    }
    if let Some((s, e)) = find_token_span_ci(cleaned, "gitleaks:allow") {
        out.push(sec_dir("gitleaks:allow", jctx, offset + s, offset + e));
    }
    if let Some((s, e)) = find_pragma_phrase_span(cleaned, &["allowlist", "secret"]) {
        out.push(sec_dir(
            "pragma: allowlist secret",
            jctx,
            offset + s,
            offset + e,
        ));
    }
    if let Some((s, e)) = find_token_with_value_span_ci(cleaned, "checkov:skip=") {
        out.push(sec_dir("checkov:skip=", jctx, offset + s, offset + e));
    }
    if let Some((s, e)) = find_token_with_value_span_ci(cleaned, "trivy:ignore:") {
        out.push(sec_dir("trivy:ignore:", jctx, offset + s, offset + e));
    }
    if let Some((s, e)) = find_phrase_span_ci(cleaned, &["hadolint", "global", "ignore="]) {
        out.push(sec_dir(
            "hadolint global ignore=",
            jctx,
            offset + s,
            offset + e,
        ));
    } else if let Some((s, e)) = find_phrase_span_ci(cleaned, &["hadolint", "ignore="]) {
        out.push(sec_dir("hadolint ignore=", jctx, offset + s, offset + e));
    }
}

fn scan_python_segment(
    seg: &str,
    jctx: &JustificationCtx<'_>,
    rules: &SuppressionRules,
    out: &mut Vec<Directive>,
) {
    let (prefix_offset, seg) = if let Some(rest) = seg.strip_prefix('[')
        && let Some(close_idx) = rest.find(']')
    {
        let after = rest[close_idx + 1..].trim_start();
        (seg.len() - after.len(), after)
    } else {
        (0, seg)
    };

    if let Some(rest) = strip_keyword_ci(seg, "noqa") {
        parse_noqa_directive("# noqa", rest, prefix_offset, seg.len(), jctx, rules, out);
    }
    if let Some(rest) = strip_colon_keyword_ci(seg, "ruff", "noqa") {
        parse_noqa_directive(
            "# ruff: noqa",
            rest,
            prefix_offset,
            seg.len(),
            jctx,
            rules,
            out,
        );
    }
    if strip_colon_keyword_ci(seg, "flake8", "noqa").is_some() {
        out.push(Directive::Level1Bare("# flake8: noqa".to_owned()));
    }
    if let Some(rest) = strip_colon_keyword_ci(seg, "type", "ignore") {
        parse_bracket_ignore("# type: ignore", "mypy", rest, rules, out);
    }
    if let Some(rest) = strip_colon_keyword_ci(seg, "pyright", "ignore") {
        parse_bracket_ignore("# pyright: ignore", "pyright", rest, rules, out);
    }
    if strip_colon_keyword_ci(seg, "pyright", "off").is_some() {
        out.push(Directive::Level1Bare("# pyright: off".to_owned()));
    }
    if let Some(after_mypy) = strip_colon_prefix_ci(seg, "mypy") {
        scan_mypy_options(after_mypy, out);
    }
    if strip_colon_keyword_ci(seg, "fmt", "off").is_some()
        || strip_colon_keyword_ci(seg, "fmt", "skip").is_some()
    {
        out.push(Directive::Level1Bare("# fmt: off/skip".to_owned()));
    }
    if find_pragma_phrase_span(seg, &["no", "cover"]).is_some() {
        out.push(Directive::Level1Bare("# pragma: no cover".to_owned()));
    }
    scan_pylint_directives(seg, rules, out);
}

fn scan_mypy_options(after_mypy: &str, out: &mut Vec<Directive>) {
    for opt in after_mypy.split(',') {
        let opt = opt.trim();
        if strip_keyword_ci(opt, "ignore-errors").is_some()
            || strip_keyword_ci(opt, "disable-error-code").is_some()
        {
            out.push(Directive::Level1Bare("# mypy: disable/ignore".to_owned()));
            return;
        }
    }
}

fn scan_pylint_directives(seg: &str, rules: &SuppressionRules, out: &mut Vec<Directive>) {
    let lower = seg.to_ascii_lowercase();
    let needle = "pylint";
    let mut from = 0;
    while let Some(rel) = lower[from..].find(needle) {
        let start = from + rel;
        let end = start + needle.len();
        let before_ok = start == 0
            || seg[..start]
                .chars()
                .next_back()
                .is_none_or(|ch| !ch.is_ascii_alphanumeric() && ch != '_');
        if before_ok && let Some(after_colon) = seg[end..].trim_start().strip_prefix(':') {
            let after_ws = after_colon.trim_start();
            if strip_keyword_ci(after_ws, "disable-all").is_some() {
                out.push(Directive::Level1Bare("# pylint: disable-all".to_owned()));
            } else if let Some(rest) = strip_keyword_ci(after_ws, "disable-next") {
                parse_pylint_disable(rest, rules, out);
            } else if let Some(rest) = strip_keyword_ci(after_ws, "disable") {
                parse_pylint_disable(rest, rules, out);
            }
        }
        from = end;
    }
}

fn scan_html_segment(
    seg: &str,
    jctx: &JustificationCtx<'_>,
    rules: &SuppressionRules,
    out: &mut Vec<Directive>,
) {
    if find_word_span_ci(seg, "prettier-ignore").is_some() {
        out.push(Directive::Level1Bare("prettier-ignore".to_owned()));
    }
    scan_js_linter_directives(seg, jctx, rules, out);
}

fn scan_js_and_go_segment(
    seg: &str,
    jctx: &JustificationCtx<'_>,
    rules: &SuppressionRules,
    out: &mut Vec<Directive>,
) {
    for ts_marker in ["@ts-ignore", "@ts-nocheck", "@ts-expect-error"] {
        if find_token_span_ci(seg, ts_marker).is_some() {
            out.push(Directive::Level1Bare(ts_marker.to_owned()));
        }
    }
    if find_word_span_ci(seg, "prettier-ignore").is_some() {
        out.push(Directive::Level1Bare("prettier-ignore".to_owned()));
    }
    if find_phrase_span_ci(seg, &["istanbul", "ignore"]).is_some() {
        out.push(Directive::Level1Bare("istanbul ignore".to_owned()));
    }
    if find_phrase_span_ci(seg, &["c8", "ignore"]).is_some() {
        out.push(Directive::Level1Bare("c8 ignore".to_owned()));
    }
    if find_phrase_span_ci(seg, &["v8", "ignore"]).is_some() {
        out.push(Directive::Level1Bare("v8 ignore".to_owned()));
    }

    if scan_js_linter_directives(seg, jctx, rules, out) {
        return;
    }

    if let Some(rest) = strip_keyword_ci(seg, "nolint") {
        parse_nolint(rest, seg.len(), jctx, rules, out);
        return;
    }
    if strip_colon_keyword_ci(seg, "lint", "file-ignore").is_some() {
        out.push(Directive::Level1Bare("//lint:file-ignore".to_owned()));
        return;
    }
    if strip_colon_keyword_ci(seg, "lint", "ignore").is_some() {
        out.push(Directive::Level1Bare("//lint:ignore".to_owned()));
        return;
    }
    if let Some(rest) = strip_colon_keyword_ci(seg, "gosec", "disable") {
        let marker_end = seg.len() - rest.len();
        out.push(sec_dir("//gosec:disable", jctx, 0, marker_end));
    }
}

fn scan_js_linter_directives(
    seg: &str,
    jctx: &JustificationCtx<'_>,
    rules: &SuppressionRules,
    out: &mut Vec<Directive>,
) -> bool {
    for kw in [
        "eslint-disable-next-line",
        "eslint-disable-line",
        "eslint-disable",
    ] {
        if let Some(rest) = strip_keyword_ci(seg, kw) {
            parse_js_linter_disable("eslint", kw, rest, seg.len(), jctx, rules, out);
            return true;
        }
    }
    for kw in [
        "oxlint-disable-next-line",
        "oxlint-disable-line",
        "oxlint-disable",
    ] {
        if let Some(rest) = strip_keyword_ci(seg, kw) {
            parse_js_linter_disable("oxlint", kw, rest, seg.len(), jctx, rules, out);
            return true;
        }
    }
    for kw in ["biome-ignore-all", "biome-ignore-start", "biome-ignore"] {
        if let Some(rest) = strip_keyword_ci(seg, kw) {
            parse_biome_ignore(kw, rest, seg.len(), jctx, rules, out);
            return true;
        }
    }
    false
}

fn parse_noqa_directive(
    label: &str,
    rest: &str,
    prefix_offset: usize,
    seg_len: usize,
    jctx: &JustificationCtx<'_>,
    rules: &SuppressionRules,
    out: &mut Vec<Directive>,
) {
    let trimmed = rest.trim_start();
    let Some(after_colon) = trimmed.strip_prefix(':') else {
        out.push(Directive::Level1Bare(label.to_owned()));
        return;
    };
    let (codes, consumed) = parse_noqa_code_list(after_colon);
    if codes.is_empty() {
        out.push(Directive::Level1Bare(format!("{label}:")));
        return;
    }

    let colon_offset = seg_len - after_colon.len();
    let marker_end = prefix_offset + colon_offset + consumed;

    let mut scoped = Vec::new();
    for code in codes {
        if is_global_forbidden(code, rules) || is_forbidden_exact_for_tool("ruff", code, rules) {
            out.push(Directive::Level1Bare(format!("{label}: {code}")));
        } else if is_security_rule_for_tool("ruff", code, rules) {
            out.push(sec_dir(
                &format!("{label}: {code}"),
                jctx,
                prefix_offset,
                marker_end,
            ));
        } else {
            scoped.push(("ruff".to_owned(), code.to_owned()));
        }
    }
    if !scoped.is_empty() {
        out.push(Directive::Scoped(scoped));
    }
}

fn parse_noqa_code_list(raw: &str) -> (Vec<&str>, usize) {
    let mut codes = Vec::new();
    let mut rest = raw.trim_start();
    let mut last_end = raw.len() - rest.len();
    while !rest.is_empty() {
        if let Some(after_comma) = rest.strip_prefix(',') {
            rest = after_comma.trim_start();
            last_end = raw.len() - rest.len();
            continue;
        }
        let len = code_token_len(rest);
        if len == 0 {
            break;
        }
        codes.push(&rest[..len]);
        rest = &rest[len..];
        last_end = raw.len() - rest.len();
        rest = rest.trim_start();
        if let Some(after_comma) = rest.strip_prefix(',') {
            rest = after_comma.trim_start();
            continue;
        }
        let next_len = code_token_len(rest);
        if next_len > 0 && is_ruff_code_token(&rest[..next_len]) {
            continue;
        }
        break;
    }
    (codes, last_end)
}

fn is_ruff_code_token(token: &str) -> bool {
    if token.eq_ignore_ascii_case("all") || token.eq_ignore_ascii_case("s") {
        return true;
    }
    let bytes = token.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
        i += 1;
    }
    if i == 0 || i == bytes.len() {
        return false;
    }
    bytes[i..].iter().all(u8::is_ascii_digit)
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
    let (codes, _) = parse_code_list(&after_open[..close_idx]);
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
    let (codes, _) = parse_code_list(after_eq);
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
    seg_len: usize,
    jctx: &JustificationCtx<'_>,
    rules: &SuppressionRules,
    out: &mut Vec<Directive>,
) {
    let before_desc = strip_js_linter_description(rest);
    let codes: Vec<&str> = before_desc
        .split(',')
        .filter_map(|part| part.split_whitespace().next())
        .map(clean_rule_token)
        .collect();
    if codes.is_empty() {
        out.push(Directive::Level1Bare(kw.to_owned()));
        return;
    }

    let rest_offset = seg_len - rest.len();
    let marker_end = rest_offset + before_desc.len();

    let mut scoped = Vec::new();
    for code in codes {
        if !code.bytes().any(|b| b.is_ascii_alphanumeric()) || is_global_forbidden(code, rules) {
            out.push(Directive::Level1Bare(format!("{kw} {code}")));
        } else if is_forbidden_exact_for_tool(tool, code, rules)
            || is_security_rule_for_tool(tool, code, rules)
        {
            out.push(sec_dir(&format!("{kw} {code}"), jctx, 0, marker_end));
        } else {
            scoped.push((tool.to_owned(), code.to_owned()));
        }
    }
    if !scoped.is_empty() {
        out.push(Directive::Scoped(scoped));
    }
}

fn strip_js_linter_description(rest: &str) -> &str {
    let bytes = rest.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] == b'-'
            && bytes[i + 1] == b'-'
            && (i == 0 || bytes[i - 1].is_ascii_whitespace())
        {
            return &rest[..i];
        }
        i += 1;
    }
    rest
}

fn parse_biome_ignore(
    kw: &str,
    rest: &str,
    seg_len: usize,
    jctx: &JustificationCtx<'_>,
    rules: &SuppressionRules,
    out: &mut Vec<Directive>,
) {
    let trimmed = rest.trim_start();
    if trimmed.is_empty() || trimmed.starts_with(':') {
        out.push(Directive::Level1Bare(kw.to_owned()));
        return;
    }
    let raw_token = trimmed.split_whitespace().next().unwrap_or("");
    let rule = clean_rule_token(raw_token).trim_end_matches(':');
    if rule.is_empty()
        || is_global_forbidden(rule, rules)
        || rule.eq_ignore_ascii_case("lint")
        || !rule.contains('/')
    {
        out.push(Directive::Level1Bare(format!("{kw} {rule}")));
        return;
    }
    let marker_end = seg_len - trimmed.len() + raw_token.len();
    if is_security_rule_for_tool("biome", rule, rules) {
        out.push(sec_dir(&format!("{kw} {rule}"), jctx, 0, marker_end));
    } else {
        out.push(Directive::Scoped(vec![(
            "biome".to_owned(),
            rule.to_owned(),
        )]));
    }
}

fn parse_nolint(
    rest: &str,
    seg_len: usize,
    jctx: &JustificationCtx<'_>,
    rules: &SuppressionRules,
    out: &mut Vec<Directive>,
) {
    let trimmed = rest.trim_start();
    let Some(after_colon) = trimmed.strip_prefix(':') else {
        out.push(Directive::Level1Bare("//nolint".to_owned()));
        return;
    };
    let (codes, consumed) = parse_code_list(after_colon);
    if codes.is_empty() {
        out.push(Directive::Level1Bare("//nolint:".to_owned()));
        return;
    }

    let marker_end = seg_len - after_colon.len() + consumed;

    let mut scoped = Vec::new();
    for raw_code in codes {
        let code = clean_rule_token(raw_code);
        if is_global_forbidden(code, rules) {
            out.push(Directive::Level1Bare(format!("//nolint:{code}")));
        } else if is_security_rule_for_tool("nolint", code, rules) {
            out.push(sec_dir(&format!("//nolint:{code}"), jctx, 0, marker_end));
        } else {
            scoped.push(("nolint".to_owned(), code.to_owned()));
        }
    }
    if !scoped.is_empty() {
        out.push(Directive::Scoped(scoped));
    }
}

fn parse_code_list(raw: &str) -> (Vec<&str>, usize) {
    let mut codes = Vec::new();
    let mut rest = raw.trim_start();
    let mut last_end = raw.len() - rest.len();
    while !rest.is_empty() {
        if let Some(after_comma) = rest.strip_prefix(',') {
            rest = after_comma.trim_start();
            last_end = raw.len() - rest.len();
            continue;
        }
        let len = code_token_len(rest);
        if len == 0 {
            break;
        }
        codes.push(&rest[..len]);
        rest = &rest[len..];
        last_end = raw.len() - rest.len();
        rest = rest.trim_start();
        if let Some(after_comma) = rest.strip_prefix(',') {
            rest = after_comma.trim_start();
        } else {
            break;
        }
    }
    (codes, last_end)
}

fn code_token_len(rest: &str) -> usize {
    rest.find(|ch: char| !ch.is_ascii_alphanumeric() && !matches!(ch, '_' | '-' | '/' | '@' | '.'))
        .unwrap_or(rest.len())
}

/// Strips trailing inline comment markers (`//`, `/*`, `*/`) and stray trailing slashes from a
/// parsed rule token while preserving single `/` inside qualified names (`security/detect-...`)
/// and preserving standalone non-alphanumeric malformed tokens (`//`, `/*`).
fn clean_rule_token(raw: &str) -> &str {
    let bytes = raw.as_bytes();
    let mut cut = raw.len();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if (bytes[i] == b'/' && (bytes[i + 1] == b'/' || bytes[i + 1] == b'*'))
            || (bytes[i] == b'*' && bytes[i + 1] == b'/')
        {
            cut = i;
            break;
        }
        i += 1;
    }
    let cleaned = raw[..cut].trim_end_matches('/');
    if cleaned.is_empty() { raw } else { cleaned }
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

fn strip_colon_prefix_ci<'a>(text: &'a str, head: &str) -> Option<&'a str> {
    let after_head = strip_ascii_prefix(text, head)?;
    let after_colon = after_head.trim_start().strip_prefix(':')?;
    Some(after_colon.trim_start())
}

fn strip_colon_keyword_ci<'a>(text: &'a str, head: &str, sub: &str) -> Option<&'a str> {
    let after_ws = strip_colon_prefix_ci(text, head)?;
    strip_keyword_ci(after_ws, sub)
}

fn find_word_span_ci(text: &str, word: &str) -> Option<(usize, usize)> {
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
            return Some((start, end));
        }
        from = end;
    }
    None
}

fn find_token_span_ci(text: &str, token: &str) -> Option<(usize, usize)> {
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
            return Some((start, end));
        }
        from = end;
    }
    None
}

fn find_token_with_value_span_ci(text: &str, token: &str) -> Option<(usize, usize)> {
    let (start, mut end) = find_token_span_ci(text, token)?;
    while end < text.len() && !text.as_bytes()[end].is_ascii_whitespace() {
        end += 1;
    }
    Some((start, end))
}

fn find_pragma_phrase_span(text: &str, words: &[&str]) -> Option<(usize, usize)> {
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
        if before_ok && let Some(rel_end) = starts_with_phrase_end_ci(&text[after_idx..], words) {
            return Some((start, after_idx + rel_end));
        }
        from = after_idx;
    }
    None
}

fn starts_with_phrase_end_ci(text: &str, words: &[&str]) -> Option<usize> {
    let spans = whitespace_token_spans(text);
    if spans.len() < words.len() {
        return None;
    }
    let matched = spans.iter().zip(words.iter()).all(|((s, e), expected)| {
        let trimmed =
            text[*s..*e].trim_end_matches(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_');
        trimmed.eq_ignore_ascii_case(expected)
    });
    if matched {
        Some(spans[words.len() - 1].1)
    } else {
        None
    }
}

fn find_phrase_span_ci(text: &str, words: &[&str]) -> Option<(usize, usize)> {
    let spans = whitespace_token_spans(text);
    if spans.len() < words.len() {
        return None;
    }
    for win in spans.windows(words.len()) {
        let matched = win
            .iter()
            .zip(words.iter())
            .enumerate()
            .all(|(idx, ((s, e), expected))| {
                let actual = &text[*s..*e];
                if idx + 1 == words.len() && expected.ends_with('=') {
                    strip_ascii_prefix(actual, expected).is_some()
                } else {
                    actual.eq_ignore_ascii_case(expected)
                }
            });
        if matched {
            return Some((win[0].0, win[words.len() - 1].1));
        }
    }
    None
}

fn whitespace_token_spans(text: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        spans.push((start, i));
    }
    spans
}

fn sec_dir(
    marker: &str,
    jctx: &JustificationCtx<'_>,
    marker_start: usize,
    marker_end: usize,
) -> Directive {
    Directive::Level1Security {
        marker: marker.to_ascii_lowercase(),
        justification_candidates: jctx.build_candidates(marker_start, marker_end),
    }
}
