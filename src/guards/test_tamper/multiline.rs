//! Bounded multi-line attribute/annotation collectors for C# (`[Fact(...)]` / `[Theory(...)]`)
//! and Java (`@Test(...)`, `@\nDisabled`, `@\nIgnore`).

use crate::guards::suppressions::lexer::{
    LexerMode, try_skip_block_comment_for_mode, try_skip_literal,
};

const MAX_MULTILINE_ATTR_LINES: u32 = 32;

pub(super) struct MultilineAttr {
    pub(super) text: String,
    pub(super) start_line: u32,
    pub(super) end_line: u32,
    pub(super) truncated: bool,
}

/// Collects multi-line C# `[...]` attributes spanning `> 1` line (bounded to 32 lines).
pub(super) fn collect_multiline_csharp_attrs(
    text: &str,
    unclosed_from_line: Option<u32>,
) -> Vec<MultilineAttr> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    let mut line_no: u32 = 1;

    while i < bytes.len() {
        let skip = unclosed_from_line.is_none_or(|start| line_no < start);
        if skip && let Some((next, nl)) = try_skip_trivia_or_literal(bytes, i, LexerMode::CSharp) {
            line_no = line_no.saturating_add(nl);
            i = next;
            continue;
        }
        if bytes[i] == b'[' {
            let (attr, next_idx, nl) = scan_csharp_bracket(text, i, line_no);
            if attr.end_line > attr.start_line {
                let advance_full = skip && !attr.truncated;
                out.push(attr);
                if advance_full {
                    line_no = line_no.saturating_add(nl);
                    i = next_idx;
                    continue;
                }
            }
        }
        if bytes[i] == b'\n' {
            line_no = line_no.saturating_add(1);
        }
        i += 1;
    }
    out
}

fn scan_csharp_bracket(
    text: &str,
    open_idx: usize,
    start_line: u32,
) -> (MultilineAttr, usize, u32) {
    let bytes = text.as_bytes();
    let mut i = open_idx + 1;
    let mut depth: usize = 1;
    let mut nl: u32 = 0;
    let mut truncated = false;

    while i < bytes.len() && depth > 0 {
        if nl >= MAX_MULTILINE_ATTR_LINES {
            truncated = true;
            break;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if let Some(next) = try_skip_block_comment_for_mode(bytes, i, LexerMode::CSharp) {
            nl = nl.saturating_add(count_newlines(&bytes[i..next]));
            i = next;
            continue;
        }
        if let Some(next) = try_skip_literal(bytes, i, LexerMode::CSharp) {
            nl = nl.saturating_add(count_newlines(&bytes[i..next]));
            i = next;
            continue;
        }
        match bytes[i] {
            b'[' => depth += 1,
            b']' => depth -= 1,
            b'\n' => nl = nl.saturating_add(1),
            _ => {}
        }
        i += 1;
    }
    if depth > 0 {
        truncated = true;
    }
    let flat = flatten_slice(text.get(open_idx..i).unwrap_or(""));
    let attr = MultilineAttr {
        text: flat,
        start_line,
        end_line: start_line.saturating_add(nl),
        truncated,
    };
    (attr, i, nl)
}

/// Collects multi-line Java `@Test(...)` / `@\nDisabled` / `@\nIgnore` annotations spanning `> 1` line.
pub(super) fn collect_multiline_java_annotations(
    text: &str,
    unclosed_from_line: Option<u32>,
) -> Vec<MultilineAttr> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    let mut line_no: u32 = 1;

    while i < bytes.len() {
        let skip = unclosed_from_line.is_none_or(|start| line_no < start);
        if skip && let Some((next, nl)) = try_skip_trivia_or_literal(bytes, i, LexerMode::Generic) {
            line_no = line_no.saturating_add(nl);
            i = next;
            continue;
        }
        if bytes[i] == b'@'
            && has_leading_ident_boundary(text, i)
            && let Some((attr, next_idx, nl)) = scan_java_annotation(text, i, line_no)
        {
            let advance_full = skip && !attr.truncated;
            out.push(attr);
            if advance_full {
                line_no = line_no.saturating_add(nl);
                i = next_idx;
                continue;
            }
        }
        if bytes[i] == b'\n' {
            line_no = line_no.saturating_add(1);
        }
        i += 1;
    }
    out
}

fn scan_java_annotation(
    text: &str,
    at_idx: usize,
    start_line: u32,
) -> Option<(MultilineAttr, usize, u32)> {
    let bytes = text.as_bytes();
    let (mut i, mut nl) = skip_ws_and_comments_multiline(bytes, at_idx + 1, 0);

    let last_seg = loop {
        if nl >= MAX_MULTILINE_ATTR_LINES {
            return None;
        }
        let seg_end = scan_java_ident_end(text, i);
        if seg_end == i {
            return None;
        }
        let seg = text.get(i..seg_end)?;
        let (after_seg, next_nl) = skip_ws_and_comments_multiline(bytes, seg_end, nl);
        if bytes.get(after_seg) == Some(&b'.') {
            let (next_i, dot_nl) = skip_ws_and_comments_multiline(bytes, after_seg + 1, next_nl);
            i = next_i;
            nl = dot_nl;
        } else {
            i = seg_end;
            break seg;
        }
    };

    if !has_trailing_ident_boundary(text, i) {
        return None;
    }

    if matches!(last_seg, "Disabled" | "Ignore") {
        if nl == 0 {
            return None;
        }
        return Some((
            MultilineAttr {
                text: format!("@{last_seg}"),
                start_line,
                end_line: start_line.saturating_add(nl),
                truncated: false,
            },
            i,
            nl,
        ));
    }

    if last_seg != "Test" {
        return None;
    }

    let (paren_idx, paren_nl) = skip_ws_and_comments_multiline(bytes, i, nl);
    if bytes.get(paren_idx) != Some(&b'(') {
        return None;
    }
    let (end_idx, total_nl, truncated) = scan_java_paren_body(bytes, paren_idx + 1, paren_nl);
    if total_nl == 0 {
        return None;
    }
    let flat_args = flatten_slice(text.get(paren_idx..end_idx).unwrap_or(""));
    let attr = MultilineAttr {
        text: format!("@Test{flat_args}"),
        start_line,
        end_line: start_line.saturating_add(total_nl),
        truncated,
    };
    Some((attr, end_idx, total_nl))
}

fn scan_java_paren_body(bytes: &[u8], start: usize, initial_nl: u32) -> (usize, u32, bool) {
    let mut i = start;
    let mut depth: usize = 1;
    let mut nl = initial_nl;
    let mut truncated = false;

    while i < bytes.len() && depth > 0 {
        if nl >= MAX_MULTILINE_ATTR_LINES {
            truncated = true;
            break;
        }
        if let Some((next, skipped_nl)) = try_skip_trivia_or_literal(bytes, i, LexerMode::Generic) {
            nl = nl.saturating_add(skipped_nl);
            i = next;
            continue;
        }
        match bytes[i] {
            b'(' => depth += 1,
            b')' => depth -= 1,
            b'\n' => nl = nl.saturating_add(1),
            _ => {}
        }
        i += 1;
    }
    if depth > 0 {
        truncated = true;
    }
    (i, nl, truncated)
}

fn try_skip_trivia_or_literal(bytes: &[u8], i: usize, mode: LexerMode) -> Option<(usize, u32)> {
    if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
        let mut end = i + 2;
        while end < bytes.len() && bytes[end] != b'\n' {
            end += 1;
        }
        return Some((end, 0));
    }
    if let Some(next) = try_skip_block_comment_for_mode(bytes, i, mode) {
        return Some((next, count_newlines(&bytes[i..next])));
    }
    if let Some(next) = try_skip_literal(bytes, i, mode) {
        return Some((next, count_newlines(&bytes[i..next])));
    }
    None
}

fn skip_ws_and_comments_multiline(bytes: &[u8], mut i: usize, mut nl: u32) -> (usize, u32) {
    while i < bytes.len() && nl < MAX_MULTILINE_ATTR_LINES {
        if bytes[i] == b'\n' {
            nl = nl.saturating_add(1);
            i += 1;
            continue;
        }
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if let Some(next) = try_skip_block_comment_for_mode(bytes, i, LexerMode::Generic) {
            nl = nl.saturating_add(count_newlines(&bytes[i..next]));
            i = next;
            continue;
        }
        break;
    }
    (i, nl)
}

fn flatten_slice(slice: &str) -> String {
    let mut out = String::with_capacity(slice.len());
    let mut prev_line_comment = false;
    let bytes = slice.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if !prev_line_comment && bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            prev_line_comment = true;
            i += 2;
            continue;
        }
        if bytes[i] == b'\n' || bytes[i] == b'\r' {
            prev_line_comment = false;
            out.push(' ');
            i += 1;
            continue;
        }
        if prev_line_comment {
            i += 1;
            continue;
        }
        let Some(ch) = slice.get(i..).and_then(|s| s.chars().next()) else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn count_newlines(slice: &[u8]) -> u32 {
    let mut count: u32 = 0;
    for &b in slice {
        if b == b'\n' {
            count = count.saturating_add(1);
        }
    }
    count
}

fn scan_java_ident_end(text: &str, start: usize) -> usize {
    let mut end = start;
    if let Some(slice) = text.get(start..) {
        for ch in slice.chars() {
            if ch.is_alphanumeric() || ch == '_' || ch == '$' {
                end += ch.len_utf8();
            } else {
                break;
            }
        }
    }
    end
}

fn has_leading_ident_boundary(text: &str, idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    text.get(..idx)
        .and_then(|s| s.chars().next_back())
        .is_none_or(|ch| !ch.is_alphanumeric() && ch != '_')
}

fn has_trailing_ident_boundary(text: &str, idx: usize) -> bool {
    if idx >= text.len() {
        return true;
    }
    text.get(idx..)
        .and_then(|s| s.chars().next())
        .is_none_or(|ch| !ch.is_alphanumeric() && ch != '_')
}
