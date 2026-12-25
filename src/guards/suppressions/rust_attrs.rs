//! Rust attribute scanner (`#[allow(...)]`, `#![expect(...)]`, `#[cfg_attr(...)]`, `#[rustfmt::skip]`).

use std::collections::HashMap;

use crate::policy::SuppressionRules;

use super::lexer::{
    LexerMode, extract_paren_body, extract_rust_bracket, rust_raw_string_open,
    split_top_level_args, strip_ws_and_block_comments, try_skip_block_comment_for_mode,
    try_skip_literal,
};
use super::{Directive, is_forbidden_exact_for_tool, is_global_forbidden, strip_ascii_prefix};

const MAX_CFG_ATTR_DEPTH: usize = 16;
const MAX_MULTILINE_RUST_ATTR_LINES: usize = 32;

/// A reconstructed multi-line Rust attribute (`#[...]` / `#![...]`) with truncation metadata.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct MultilineRustAttr {
    pub(crate) text: String,
    pub(crate) truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RustStringState {
    None,
    Quoted,
    Raw { hashes: usize },
}

/// Scans a reconstructed multi-line Rust attribute, failing closed on truncated suppression attrs.
pub(super) fn scan_multiline_rust_attribute(
    attr: &MultilineRustAttr,
    rules: &SuppressionRules,
) -> Vec<Directive> {
    let mut directives = scan_rust_attributes(&attr.text, rules);
    if attr.truncated && directives.is_empty() && is_truncated_suppression_attr(&attr.text) {
        directives.push(Directive::Level1Bare(
            "truncated multiline Rust attribute".to_owned(),
        ));
    }
    directives
}

fn is_truncated_suppression_attr(attr_text: &str) -> bool {
    match rust_attr_head_name(attr_text) {
        None => true,
        Some(name) => {
            name.eq_ignore_ascii_case("allow")
                || name.eq_ignore_ascii_case("expect")
                || name.eq_ignore_ascii_case("cfg_attr")
                || name.eq_ignore_ascii_case("rustfmt::skip")
        }
    }
}

/// Extracts the leading attribute path name before `(`, `=`, or `]` in a reconstructed `#[...]` / `#![...]`.
/// Returns `None` if no attribute name delimiter was reached before truncation.
pub(crate) fn rust_attr_head_name(attr_text: &str) -> Option<String> {
    let inner = attr_text
        .strip_prefix("#![")
        .or_else(|| attr_text.strip_prefix("#["))?;
    let bytes = inner.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if let Some(next) = try_skip_block_comment_for_mode(bytes, i, LexerMode::Rust) {
            i = next;
            continue;
        }
        if matches!(bytes[i], b'(' | b'=' | b']') {
            let head = compact_path(&inner[..i]);
            return (!head.is_empty()).then_some(head);
        }
        i += 1;
    }
    None
}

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
/// Bounded to [`MAX_MULTILINE_RUST_ATTR_LINES`] per attribute and relies purely on multiset
/// diff against `before` so deletion-only edits that transform an attribute are still caught.
pub(crate) fn extract_added_multiline_rust_attrs(
    before: &str,
    after: &str,
) -> Vec<MultilineRustAttr> {
    let mut before_counts: HashMap<MultilineRustAttr, usize> = HashMap::new();
    for attr in collect_multiline_rust_attrs(before) {
        *before_counts.entry(attr).or_insert(0) += 1;
    }

    let mut added_attrs = Vec::new();
    for attr in collect_multiline_rust_attrs(after) {
        if let Some(count) = before_counts.get_mut(&attr)
            && *count > 0
        {
            *count -= 1;
            continue;
        }
        added_attrs.push(attr);
    }
    added_attrs
}

fn collect_multiline_rust_attrs(text: &str) -> Vec<MultilineRustAttr> {
    let lines: Vec<&str> = text.lines().collect();
    let last_open_bracket_line = lines.iter().rposition(|l| l.contains('['));
    let last_block_close_line = lines.iter().rposition(|l| l.contains("*/"));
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
            if bytes[i] == b'#' {
                match find_multiline_attr_open(
                    &lines,
                    start_line,
                    i,
                    last_open_bracket_line,
                    last_block_close_line,
                ) {
                    AttrOpen::Found {
                        line: open_line,
                        col: open_col,
                        is_inner,
                    } => {
                        if let Some(attr) = reconstruct_multiline_attr(
                            &lines,
                            start_line,
                            open_line,
                            open_col + 1,
                            is_inner,
                        ) {
                            out.push(attr);
                            break;
                        }
                        i = if open_line == start_line {
                            open_col + 1
                        } else {
                            bytes.len()
                        };
                        continue;
                    }
                    AttrOpen::Truncated { is_inner } => {
                        out.push(MultilineRustAttr {
                            text: if is_inner { "#!" } else { "#" }.to_owned(),
                            truncated: true,
                        });
                        break;
                    }
                    AttrOpen::None => {}
                }
            }
            i += 1;
        }
    }
    out
}

enum AttrOpen {
    None,
    Found {
        line: usize,
        col: usize,
        is_inner: bool,
    },
    Truncated {
        is_inner: bool,
    },
}

fn find_multiline_attr_open(
    lines: &[&str],
    start_line: usize,
    hash_col: usize,
    last_open_bracket_line: Option<usize>,
    last_block_close_line: Option<usize>,
) -> AttrOpen {
    let max_end = (start_line + MAX_MULTILINE_RUST_ATTR_LINES).min(lines.len());
    let mut block_comment_depth: usize = 0;
    let mut is_inner = false;

    for (offset, line) in lines[start_line..max_end].iter().enumerate() {
        let bytes = line.as_bytes();
        let mut i = if offset == 0 { hash_col + 1 } else { 0 };
        while i < bytes.len() {
            if block_comment_depth > 0 {
                i = advance_nested_block_comment(bytes, i, &mut block_comment_depth);
                continue;
            }
            if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
                break;
            }
            if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                block_comment_depth = 1;
                i += 2;
                continue;
            }
            if bytes[i].is_ascii_whitespace() {
                i += 1;
                continue;
            }
            if !is_inner && bytes[i] == b'!' {
                is_inner = true;
                i += 1;
                continue;
            }
            if bytes[i] == b'[' {
                return AttrOpen::Found {
                    line: start_line + offset,
                    col: i,
                    is_inner,
                };
            }
            return AttrOpen::None;
        }
    }
    let has_later_bracket = last_open_bracket_line.is_some_and(|l| l >= max_end);
    let can_close_block_comment =
        block_comment_depth == 0 || last_block_close_line.is_some_and(|l| l >= max_end);
    if max_end < lines.len() && has_later_bracket && can_close_block_comment {
        AttrOpen::Truncated { is_inner }
    } else {
        AttrOpen::None
    }
}

fn reconstruct_multiline_attr(
    lines: &[&str],
    start_line: usize,
    open_line: usize,
    open_col_after: usize,
    is_inner: bool,
) -> Option<MultilineRustAttr> {
    let mut out = String::from(if is_inner { "#![" } else { "#[" });
    let mut bracket_depth: usize = 1;
    let mut block_comment_depth: usize = 0;
    let mut string_state = RustStringState::None;
    let max_end = (start_line + MAX_MULTILINE_RUST_ATTR_LINES).min(lines.len());
    let mut last_line = open_line;

    for (offset, line) in lines[open_line..max_end].iter().enumerate() {
        let line_idx = open_line + offset;
        last_line = line_idx;
        if offset > 0 {
            out.push(' ');
        }
        let col_start = if offset == 0 { open_col_after } else { 0 };
        scan_attr_line_segment(
            line,
            col_start,
            &mut bracket_depth,
            &mut block_comment_depth,
            &mut string_state,
            &mut out,
        );
        if bracket_depth == 0 {
            return (line_idx > start_line).then_some(MultilineRustAttr {
                text: out,
                truncated: false,
            });
        }
    }
    let truncated =
        bracket_depth > 0 || block_comment_depth > 0 || string_state != RustStringState::None;
    (last_line > start_line).then_some(MultilineRustAttr {
        text: out,
        truncated,
    })
}

fn scan_attr_line_segment(
    line: &str,
    start_col: usize,
    bracket_depth: &mut usize,
    block_comment_depth: &mut usize,
    string_state: &mut RustStringState,
    out: &mut String,
) {
    let bytes = line.as_bytes();
    let mut i = start_col;
    while i < bytes.len() && *bracket_depth > 0 {
        if *string_state != RustStringState::None {
            i = advance_rust_string_state(line, bytes, i, string_state, out);
            continue;
        }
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
        if bytes[i] == b'"' {
            out.push('"');
            *string_state = RustStringState::Quoted;
            i += 1;
            continue;
        }
        if let Some((after_open, hashes)) = rust_raw_string_open(bytes, i) {
            if let Some(slice) = line.get(i..after_open) {
                out.push_str(slice);
            }
            *string_state = RustStringState::Raw { hashes };
            i = after_open;
            continue;
        }
        if bytes[i] == b'\''
            && let Some(next) = try_skip_literal(bytes, i, LexerMode::Rust)
        {
            if let Some(slice) = line.get(i..next) {
                out.push_str(slice);
            }
            i = next;
            continue;
        }
        i = consume_attr_char(line, bytes, i, bracket_depth, out);
    }
}

fn advance_rust_string_state(
    line: &str,
    bytes: &[u8],
    i: usize,
    state: &mut RustStringState,
    out: &mut String,
) -> usize {
    match *state {
        RustStringState::None => i,
        RustStringState::Quoted => {
            if bytes[i] == b'\\' {
                out.push('\\');
                if let Some(ch) = line.get(i + 1..).and_then(|s| s.chars().next()) {
                    out.push(ch);
                    return i + 1 + ch.len_utf8();
                }
                return i + 1;
            }
            if bytes[i] == b'"' {
                out.push('"');
                *state = RustStringState::None;
                return i + 1;
            }
            push_utf8_char(line, bytes, i, out)
        }
        RustStringState::Raw { hashes } => {
            if bytes[i] == b'"'
                && (0..hashes).all(|offset| bytes.get(i + 1 + offset) == Some(&b'#'))
            {
                let end = i + 1 + hashes;
                if let Some(slice) = line.get(i..end) {
                    out.push_str(slice);
                }
                *state = RustStringState::None;
                return end;
            }
            push_utf8_char(line, bytes, i, out)
        }
    }
}

fn push_utf8_char(line: &str, bytes: &[u8], i: usize, out: &mut String) -> usize {
    let Some(ch) = line.get(i..).and_then(|s| s.chars().next()) else {
        return bytes.len();
    };
    out.push(ch);
    i + ch.len_utf8()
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
