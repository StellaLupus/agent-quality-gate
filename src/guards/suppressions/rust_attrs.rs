//! Rust attribute scanner (`#[allow(...)]`, `#![expect(...)]`, `#[cfg_attr(...)]`, `#[rustfmt::skip]`).

use std::collections::{HashMap, HashSet};

use crate::policy::SuppressionRules;

use super::lexer::{
    LexerMode, extract_paren_body, extract_rust_bracket, skip_ws_and_block_comments,
    split_top_level_args, strip_ws_and_block_comments, try_skip_block_comment_for_mode,
    try_skip_literal,
};
use super::{
    Directive, extract_added_lines, is_forbidden_exact_for_tool, is_global_forbidden,
    strip_ascii_prefix,
};

const MAX_CFG_ATTR_DEPTH: usize = 16;
const MAX_MULTILINE_RUST_ATTR_LINES: usize = 32;

/// Scans a single added line for all Rust suppression attributes.
pub(super) fn scan_rust_attributes(line: &str, rules: &SuppressionRules) -> Vec<Directive> {
    let mut directives = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if let Some(next) = try_skip_block_comment_for_mode(bytes, i, LexerMode::Rust) {
            i = next;
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            break;
        }
        if let Some(next) = try_skip_literal(bytes, i, LexerMode::Rust) {
            i = next;
            continue;
        }
        if bytes[i] == b'#'
            && let Some((inner, next_pos)) = extract_rust_bracket(line, i)
        {
            parse_rust_attr_inner(inner, rules, &mut directives);
            i = next_pos;
            continue;
        }
        i += 1;
    }

    directives
}

fn parse_rust_attr_inner(inner: &str, rules: &SuppressionRules, out: &mut Vec<Directive>) {
    let trimmed = inner.trim();
    if compact_path(trimmed).eq_ignore_ascii_case("rustfmt::skip") {
        out.push(Directive::Level1Bare("#[rustfmt::skip]".to_owned()));
        return;
    }

    if let Some((name, body, closed)) = split_attr_call(trimmed) {
        let name_compact = compact_path(name);
        if name_compact.eq_ignore_ascii_case("allow") || name_compact.eq_ignore_ascii_case("expect")
        {
            let args_opt = closed.then_some(body);
            handle_allow_or_expect(&name_compact, args_opt, rules, out);
        } else if name_compact.eq_ignore_ascii_case("cfg_attr") {
            handle_cfg_attr(body, rules, 0, out);
        }
    }
}

fn handle_allow_or_expect(
    directive_name: &str,
    args_opt: Option<&str>,
    rules: &SuppressionRules,
    out: &mut Vec<Directive>,
) {
    let Some(args) = args_opt else {
        out.push(Directive::Level1Bare(format!("#[{directive_name}(...)]")));
        return;
    };

    let items = split_top_level_args(args, LexerMode::Rust);
    let mut scoped_codes = Vec::new();
    for raw_item in items {
        let item = raw_item.trim();
        if item.is_empty() || is_reason_meta_item(item) {
            continue;
        }
        let compact = compact_path(item);
        if compact.is_empty() {
            continue;
        }
        let (tool, normalized_rule) = if let Some(rest) = strip_ascii_prefix(&compact, "clippy::") {
            ("clippy", rest)
        } else {
            ("rust", compact.as_str())
        };

        if normalized_rule.is_empty()
            || is_global_forbidden(&compact, rules)
            || is_global_forbidden(normalized_rule, rules)
            || is_forbidden_exact_for_tool("rust", normalized_rule, rules)
            || is_forbidden_exact_for_tool("clippy", normalized_rule, rules)
        {
            out.push(Directive::Level1Bare(format!(
                "#[{directive_name}({compact})]"
            )));
            return;
        }
        scoped_codes.push((tool.to_owned(), normalized_rule.to_owned()));
    }

    if scoped_codes.is_empty() {
        out.push(Directive::Level1Bare(format!("#[{directive_name}()]")));
    } else {
        out.push(Directive::Scoped(scoped_codes));
    }
}

fn handle_cfg_attr(args: &str, rules: &SuppressionRules, depth: usize, out: &mut Vec<Directive>) {
    if depth >= MAX_CFG_ATTR_DEPTH {
        out.push(Directive::Level1Bare("#[cfg_attr(...)]".to_owned()));
        return;
    }

    let items = split_top_level_args(args, LexerMode::Rust);
    for attr in items.into_iter().skip(1) {
        let trimmed = attr.trim();
        if compact_path(trimmed).eq_ignore_ascii_case("rustfmt::skip") {
            out.push(Directive::Level1Bare(
                "#[cfg_attr(..., rustfmt::skip)]".to_owned(),
            ));
            return;
        }
        let Some((name, nested_body, _closed)) = split_attr_call(trimmed) else {
            continue;
        };
        let name_compact = compact_path(name);
        if rules
            .cfg_attr_directives
            .iter()
            .any(|dir| dir.eq_ignore_ascii_case(&name_compact))
        {
            out.push(Directive::Level1Bare(format!(
                "#[cfg_attr(..., {name_compact}(...))]"
            )));
            return;
        }
        if name_compact.eq_ignore_ascii_case("cfg_attr") {
            handle_cfg_attr(nested_body, rules, depth + 1, out);
        }
    }
}

fn split_attr_call(text: &str) -> Option<(&str, &str, bool)> {
    let bytes = text.as_bytes();
    let mut idx = 0;
    let mut open_idx = None;
    while idx < bytes.len() {
        if let Some(next) = try_skip_block_comment_for_mode(bytes, idx, LexerMode::Rust) {
            idx = next;
            continue;
        }
        if bytes[idx] == b'(' {
            open_idx = Some(idx);
            break;
        }
        idx += 1;
    }
    let open_idx = open_idx?;
    let name = text[..open_idx].trim();
    if name.is_empty() {
        return None;
    }
    let (body, _, closed) = extract_paren_body(&text[open_idx + 1..], LexerMode::Rust);
    Some((name, body, closed))
}

/// Reconstructs newly added or modified multi-line Rust attributes (`#[...]` / `#![...]`).
///
/// Bounded to [`MAX_MULTILINE_RUST_ATTR_LINES`] per attribute, only considers attributes spanning
/// more than one line that touch at least one added line from the multiset diff, and skips
/// attributes whose full reconstructed text already occurred in `before` with matching
/// multiplicity.
pub(crate) fn extract_added_multiline_rust_attrs(before: &str, after: &str) -> Vec<String> {
    let added_lines = extract_added_lines(before, after);
    if added_lines.is_empty() {
        return Vec::new();
    }
    let added_set: HashSet<&str> = added_lines.into_iter().collect();

    let mut before_counts: HashMap<String, usize> = HashMap::new();
    for (attr, _, _) in collect_multiline_rust_attrs(before) {
        *before_counts.entry(attr).or_insert(0) += 1;
    }

    let after_lines: Vec<&str> = after.lines().collect();
    let mut added_attrs = Vec::new();
    for (attr, start_line, end_line) in collect_multiline_rust_attrs(after) {
        if let Some(count) = before_counts.get_mut(&attr)
            && *count > 0
        {
            *count -= 1;
            continue;
        }
        let touches_added = after_lines
            .get(start_line..=end_line)
            .is_some_and(|slice| slice.iter().any(|line| added_set.contains(line)));
        if touches_added {
            added_attrs.push(attr);
        }
    }
    added_attrs
}

fn collect_multiline_rust_attrs(text: &str) -> Vec<(String, usize, usize)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();

    for (start_line, line) in lines.iter().enumerate() {
        let bytes = line.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if let Some(next) = try_skip_block_comment_for_mode(bytes, i, LexerMode::Rust) {
                i = next;
                continue;
            }
            if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
                break;
            }
            if let Some(next) = try_skip_literal(bytes, i, LexerMode::Rust) {
                i = next;
                continue;
            }
            if bytes[i] == b'#'
                && let Some((open_col, is_inner)) = rust_attr_open_bracket(bytes, i)
            {
                if let Some((attr, end_line)) =
                    reconstruct_multiline_attr(&lines, start_line, open_col + 1, is_inner)
                {
                    out.push((attr, start_line, end_line));
                    break;
                }
                i = open_col + 1;
                continue;
            }
            i += 1;
        }
    }
    out
}

fn rust_attr_open_bracket(bytes: &[u8], hash_idx: usize) -> Option<(usize, bool)> {
    let mut j = skip_ws_and_block_comments(bytes, hash_idx + 1, LexerMode::Rust);
    let is_inner = bytes.get(j) == Some(&b'!');
    if is_inner {
        j = skip_ws_and_block_comments(bytes, j + 1, LexerMode::Rust);
    }
    (bytes.get(j) == Some(&b'[')).then_some((j, is_inner))
}

fn reconstruct_multiline_attr(
    lines: &[&str],
    start_line: usize,
    start_col: usize,
    is_inner: bool,
) -> Option<(String, usize)> {
    let mut out = String::from(if is_inner { "#![" } else { "#[" });
    let mut bracket_depth: usize = 1;
    let mut block_comment_depth: usize = 0;
    let max_end = (start_line + MAX_MULTILINE_RUST_ATTR_LINES).min(lines.len());
    let mut last_line = start_line;

    for (offset, line) in lines[start_line..max_end].iter().enumerate() {
        let line_idx = start_line + offset;
        last_line = line_idx;
        if offset > 0 {
            out.push(' ');
        }
        let col_start = if offset == 0 { start_col } else { 0 };
        scan_attr_line_segment(
            line,
            col_start,
            &mut bracket_depth,
            &mut block_comment_depth,
            &mut out,
        );
        if bracket_depth == 0 {
            return (line_idx > start_line).then_some((out, line_idx));
        }
    }
    (last_line > start_line).then_some((out, last_line))
}

fn scan_attr_line_segment(
    line: &str,
    start_col: usize,
    bracket_depth: &mut usize,
    block_comment_depth: &mut usize,
    out: &mut String,
) {
    let bytes = line.as_bytes();
    let mut i = start_col;
    while i < bytes.len() && *bracket_depth > 0 {
        if *block_comment_depth > 0 {
            i = advance_nested_block_comment(bytes, i, block_comment_depth);
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            break;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            *block_comment_depth = 1;
            i += 2;
            continue;
        }
        if let Some(next) = try_skip_literal(bytes, i, LexerMode::Rust) {
            if let Some(slice) = line.get(i..next) {
                out.push_str(slice);
            }
            i = next;
            continue;
        }
        i = consume_attr_char(line, bytes, i, bracket_depth, out);
    }
}

fn advance_nested_block_comment(bytes: &[u8], i: usize, depth: &mut usize) -> usize {
    if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
        *depth += 1;
        i + 2
    } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
        *depth -= 1;
        i + 2
    } else {
        i + 1
    }
}

fn consume_attr_char(
    line: &str,
    bytes: &[u8],
    i: usize,
    bracket_depth: &mut usize,
    out: &mut String,
) -> usize {
    if bytes[i] == b'[' {
        *bracket_depth += 1;
        out.push('[');
        return i + 1;
    }
    if bytes[i] == b']' {
        *bracket_depth -= 1;
        out.push(']');
        return i + 1;
    }
    let Some(ch) = line.get(i..).and_then(|s| s.chars().next()) else {
        return bytes.len();
    };
    out.push(ch);
    i + ch.len_utf8()
}

fn is_reason_meta_item(item: &str) -> bool {
    let compact = compact_path(item);
    let Some(rest) = strip_ascii_prefix(&compact, "reason") else {
        return false;
    };
    rest.starts_with('=')
}

fn compact_path(text: &str) -> String {
    strip_ws_and_block_comments(text, LexerMode::Rust)
}
