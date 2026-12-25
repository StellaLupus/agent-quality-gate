//! Lightweight line-local, language-aware lexer helpers for skipping literals and comments.

use std::path::Path;

const MAX_TEMPLATE_DEPTH: usize = 16;

/// Language-specific literal/quoting rules for line-local scanning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LexerMode {
    Rust,
    Python,
    JsTs,
    Go,
    CSharp,
    Generic,
}

/// Infers [`LexerMode`] from a file path's extension (case-insensitive).
#[must_use]
pub(crate) fn lexer_mode_for_path(path: &Path) -> LexerMode {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return LexerMode::Generic;
    };
    match ext.to_ascii_lowercase().as_str() {
        "rs" => LexerMode::Rust,
        "py" | "pyi" => LexerMode::Python,
        "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts" => LexerMode::JsTs,
        "go" => LexerMode::Go,
        "cs" => LexerMode::CSharp,
        _ => LexerMode::Generic,
    }
}

/// If `bytes[idx..]` begins a string, char, regex, or raw literal valid in `mode` that closes
/// before the end of the line, returns the byte index immediately after the closing delimiter.
/// Never swallows the remainder of the line on an unclosed literal (fail-closed).
pub(crate) fn try_skip_literal(bytes: &[u8], idx: usize, mode: LexerMode) -> Option<usize> {
    let b = *bytes.get(idx)?;
    match mode {
        LexerMode::Rust => skip_rust_literal(bytes, idx, b),
        LexerMode::Python => skip_python_literal(bytes, idx, b),
        LexerMode::JsTs => skip_js_literal(bytes, idx, b),
        LexerMode::Go => skip_go_literal(bytes, idx, b),
        LexerMode::CSharp => skip_csharp_literal(bytes, idx, b),
        LexerMode::Generic => skip_generic_literal(bytes, idx, b),
    }
}

/// Skips a `/* ... */` block comment starting at `idx`. Supports nested `/* /* */ */` comments
/// when `mode == LexerMode::Rust`. If unclosed on the line, returns `None` (fail-closed).
pub(crate) fn try_skip_block_comment_for_mode(
    bytes: &[u8],
    idx: usize,
    mode: LexerMode,
) -> Option<usize> {
    if bytes.get(idx) != Some(&b'/') || bytes.get(idx + 1) != Some(&b'*') {
        return None;
    }
    if mode == LexerMode::Rust {
        let mut depth: usize = 1;
        let mut i = idx + 2;
        while i + 1 < bytes.len() {
            if bytes[i] == b'/' && bytes[i + 1] == b'*' {
                depth += 1;
                i += 2;
            } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                depth -= 1;
                i += 2;
                if depth == 0 {
                    return Some(i);
                }
            } else {
                i += 1;
            }
        }
        return None;
    }

    let mut i = idx + 2;
    while i + 1 < bytes.len() {
        if bytes[i] == b'*' && bytes[i + 1] == b'/' {
            return Some(i + 2);
        }
        i += 1;
    }
    None
}

/// Advances `idx` past any ASCII whitespace and closed `/* ... */` block comments for `mode`.
pub(crate) fn skip_ws_and_block_comments(bytes: &[u8], mut idx: usize, mode: LexerMode) -> usize {
    while idx < bytes.len() {
        if bytes[idx].is_ascii_whitespace() {
            idx += 1;
        } else if let Some(next) = try_skip_block_comment_for_mode(bytes, idx, mode) {
            idx = next;
        } else {
            break;
        }
    }
    idx
}

/// Removes ASCII whitespace and `/* ... */` block comments outside literals.
pub(crate) fn strip_ws_and_block_comments(text: &str, mode: LexerMode) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;

    while i < bytes.len() {
        if let Some(next) = try_skip_block_comment_for_mode(bytes, i, mode) {
            i = next;
            continue;
        }
        if let Some(next) = try_skip_literal(bytes, i, mode) {
            if let Some(slice) = text.get(i..next) {
                out.push_str(slice);
            }
            i = next;
            continue;
        }
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        let width = utf8_char_width(bytes[i]);
        let end = (i + width).min(bytes.len());
        if let Some(slice) = text.get(i..end) {
            out.push_str(slice);
        }
        i = end;
    }
    out
}

/// Extracts the inner content of a Rust attribute `#[...]` or `#![...]` starting at `hash_idx`.
/// Returns `(inner_text, next_index)`. If `[` is unclosed on the line, returns the remainder
/// of the line as `inner_text` (fail-closed).
pub(crate) fn extract_rust_bracket(line: &str, hash_idx: usize) -> Option<(&str, usize)> {
    let bytes = line.as_bytes();
    let mut i = skip_ws_and_block_comments(bytes, hash_idx + 1, LexerMode::Rust);
    if bytes.get(i) == Some(&b'!') {
        i = skip_ws_and_block_comments(bytes, i + 1, LexerMode::Rust);
    }
    if bytes.get(i) != Some(&b'[') {
        return None;
    }
    Some(extract_bracket_body(line, i, LexerMode::Rust))
}

/// Extracts the content inside `[...]` starting at `open_idx` (which points to `[`).
/// Returns `(inner_text, next_index)` with fail-closed remainder if unclosed.
pub(crate) fn extract_bracket_body(line: &str, open_idx: usize, mode: LexerMode) -> (&str, usize) {
    let bytes = line.as_bytes();
    let inner_start = open_idx + 1;
    let mut depth: usize = 1;
    let mut i = inner_start;

    while i < bytes.len() {
        if let Some(next) = try_skip_block_comment_for_mode(bytes, i, mode) {
            i = next;
            continue;
        }
        if let Some(next) = try_skip_literal(bytes, i, mode) {
            i = next;
            continue;
        }
        match bytes[i] {
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    return (&line[inner_start..i], i + 1);
                }
            }
            _ => {}
        }
        i += 1;
    }
    (&line[inner_start..], bytes.len())
}

/// Extracts the content inside `(...)` starting right after `(`.
/// Returns `(inner_text, consumed_bytes, closed)`.
pub(crate) fn extract_paren_body(rest: &str, mode: LexerMode) -> (&str, usize, bool) {
    let bytes = rest.as_bytes();
    let mut depth: usize = 1;
    let mut idx = 0;

    while idx < bytes.len() {
        if let Some(next) = try_skip_block_comment_for_mode(bytes, idx, mode) {
            idx = next;
            continue;
        }
        if let Some(next) = try_skip_literal(bytes, idx, mode) {
            idx = next;
            continue;
        }
        match bytes[idx] {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return (&rest[..idx], idx + 1, true);
                }
            }
            _ => {}
        }
        idx += 1;
    }
    (rest, bytes.len(), false)
}

/// Splits top-level comma-separated arguments respecting nested `(...)`/`[...]`, literals,
/// and block comments for `mode`.
pub(crate) fn split_top_level_args(args: &str, mode: LexerMode) -> Vec<&str> {
    let mut parts = Vec::new();
    let bytes = args.as_bytes();
    let mut start = 0;
    let mut paren_depth: usize = 0;
    let mut bracket_depth: usize = 0;
    let mut idx = 0;

    while idx < bytes.len() {
        if let Some(next) = try_skip_block_comment_for_mode(bytes, idx, mode) {
            idx = next;
            continue;
        }
        if let Some(next) = try_skip_literal(bytes, idx, mode) {
            idx = next;
            continue;
        }
        match bytes[idx] {
            b'(' => paren_depth += 1,
            b')' => paren_depth = paren_depth.saturating_sub(1),
            b'[' => bracket_depth += 1,
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            b',' if paren_depth == 0 && bracket_depth == 0 => {
                parts.push(&args[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
        idx += 1;
    }
    parts.push(&args[start..]);
    parts
}

fn skip_rust_literal(bytes: &[u8], idx: usize, b: u8) -> Option<usize> {
    if b == b'"' {
        return skip_quoted_escaped(bytes, idx, b'"');
    }
    if b == b'\'' {
        return skip_char_literal(bytes, idx);
    }
    if is_rust_raw_string_prefix(bytes, idx) {
        return skip_rust_raw_string(bytes, idx);
    }
    None
}

fn skip_python_literal(bytes: &[u8], idx: usize, b: u8) -> Option<usize> {
    if b == b'"' || b == b'\'' {
        if bytes.get(idx + 1) == Some(&b) && bytes.get(idx + 2) == Some(&b) {
            return Some(skip_triple_quoted(bytes, idx, b));
        }
        return skip_quoted_escaped(bytes, idx, b);
    }
    None
}

fn skip_js_literal(bytes: &[u8], idx: usize, b: u8) -> Option<usize> {
    if b == b'`' {
        return skip_js_template_literal(bytes, idx, 0);
    }
    skip_js_non_template_literal(bytes, idx, b)
}

fn skip_js_non_template_literal(bytes: &[u8], idx: usize, b: u8) -> Option<usize> {
    if b == b'"' {
        return skip_quoted_escaped(bytes, idx, b'"');
    }
    if b == b'\'' {
        if is_jsx_apostrophe(bytes, idx) {
            return None;
        }
        return skip_quoted_escaped(bytes, idx, b'\'');
    }
    if b == b'/'
        && !matches!(bytes.get(idx + 1), Some(b'/' | b'*'))
        && is_js_regex_start(bytes, idx)
    {
        return skip_js_regex_literal(bytes, idx);
    }
    None
}

fn is_jsx_apostrophe(bytes: &[u8], idx: usize) -> bool {
    let Some(prev_ch) = prev_utf8_char(bytes, idx) else {
        return false;
    };
    if !prev_ch.is_alphanumeric() && prev_ch != '_' {
        return false;
    }
    if prev_ch.is_ascii() && is_preceding_js_expr_keyword(bytes, idx) {
        return false;
    }
    true
}

fn prev_utf8_char(bytes: &[u8], idx: usize) -> Option<char> {
    if idx == 0 {
        return None;
    }
    let min_start = idx.saturating_sub(4);
    let mut start = idx - 1;
    while start > min_start && (bytes[start] & 0b1100_0000) == 0b1000_0000 {
        start -= 1;
    }
    std::str::from_utf8(&bytes[start..idx])
        .ok()
        .and_then(|s| s.chars().next_back())
}

fn skip_js_template_literal(bytes: &[u8], start: usize, depth: usize) -> Option<usize> {
    if depth > MAX_TEMPLATE_DEPTH {
        return None;
    }
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'`' {
            return Some(i + 1);
        }
        if bytes[i] == b'$' && bytes.get(i + 1) == Some(&b'{') {
            i = skip_js_template_expr(bytes, i + 2, depth + 1)?;
            continue;
        }
        i += 1;
    }
    None
}

fn skip_js_template_expr(bytes: &[u8], start: usize, depth: usize) -> Option<usize> {
    if depth > MAX_TEMPLATE_DEPTH {
        return None;
    }
    let mut brace_depth: usize = 1;
    let mut i = start;
    while i < bytes.len() {
        if let Some(next) = try_skip_block_comment_for_mode(bytes, i, LexerMode::JsTs) {
            i = next;
            continue;
        }
        if bytes[i] == b'`' {
            i = skip_js_template_literal(bytes, i, depth)?;
            continue;
        }
        if let Some(next) = skip_js_non_template_literal(bytes, i, bytes[i]) {
            i = next;
            continue;
        }
        match bytes[i] {
            b'{' => brace_depth += 1,
            b'}' => {
                brace_depth -= 1;
                if brace_depth == 0 {
                    return Some(i + 1);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn is_js_regex_start(bytes: &[u8], idx: usize) -> bool {
    let mut j = idx;
    while j > 0 && bytes[j - 1].is_ascii_whitespace() {
        j -= 1;
    }
    if j == 0 {
        return true;
    }
    let prev = bytes[j - 1];
    if prev == b'<' && j == idx {
        return false;
    }
    if matches!(prev, b'+' | b'-') && j >= 2 && bytes[j - 2] == prev {
        return false;
    }
    if prev == b'>' {
        return j >= 2 && bytes[j - 2] == b'=';
    }
    if matches!(
        prev,
        b'=' | b'('
            | b'['
            | b'{'
            | b','
            | b';'
            | b':'
            | b'!'
            | b'&'
            | b'|'
            | b'?'
            | b'+'
            | b'-'
            | b'*'
            | b'%'
            | b'^'
            | b'~'
            | b'<'
    ) {
        return true;
    }
    is_preceding_js_expr_keyword(bytes, j)
}

fn is_preceding_js_expr_keyword(bytes: &[u8], end: usize) -> bool {
    if end == 0 {
        return false;
    }
    let prev = bytes[end - 1];
    if !prev.is_ascii_alphabetic() && prev != b'_' {
        return false;
    }
    let mut word_start = end - 1;
    while word_start > 0
        && (bytes[word_start - 1].is_ascii_alphanumeric() || bytes[word_start - 1] == b'_')
    {
        word_start -= 1;
    }
    let mut before_word = word_start;
    while before_word > 0 && bytes[before_word - 1].is_ascii_whitespace() {
        before_word -= 1;
    }
    if before_word > 0 && bytes[before_word - 1] == b'.' {
        return false;
    }
    matches!(
        &bytes[word_start..end],
        b"return"
            | b"case"
            | b"typeof"
            | b"void"
            | b"delete"
            | b"in"
            | b"of"
            | b"instanceof"
            | b"new"
            | b"throw"
            | b"yield"
            | b"await"
            | b"else"
            | b"do"
    )
}

fn skip_js_regex_literal(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start + 1;
    let mut in_class = false;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        match bytes[i] {
            b'[' if !in_class => in_class = true,
            b']' if in_class => in_class = false,
            b'/' if !in_class => {
                i += 1;
                while bytes.get(i).is_some_and(u8::is_ascii_alphabetic) {
                    i += 1;
                }
                return Some(i);
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn skip_go_literal(bytes: &[u8], idx: usize, b: u8) -> Option<usize> {
    if b == b'"' {
        return skip_quoted_escaped(bytes, idx, b'"');
    }
    if b == b'\'' {
        return skip_char_literal(bytes, idx);
    }
    if b == b'`' {
        return skip_until_byte(bytes, idx + 1, b'`');
    }
    None
}

fn skip_csharp_literal(bytes: &[u8], idx: usize, b: u8) -> Option<usize> {
    if let Some(end) = try_skip_csharp_raw_string(bytes, idx) {
        return Some(end);
    }
    if let Some(end) = try_skip_csharp_verbatim(bytes, idx) {
        return Some(end);
    }
    if b == b'"' {
        return skip_quoted_escaped(bytes, idx, b'"');
    }
    if b == b'\'' {
        return skip_char_literal(bytes, idx);
    }
    None
}

fn skip_generic_literal(bytes: &[u8], idx: usize, b: u8) -> Option<usize> {
    if b == b'"' {
        return skip_quoted_escaped(bytes, idx, b'"');
    }
    if b == b'\'' {
        return skip_char_literal(bytes, idx);
    }
    None
}

fn try_skip_csharp_raw_string(bytes: &[u8], idx: usize) -> Option<usize> {
    let mut i = idx;
    while bytes.get(i) == Some(&b'$') {
        i += 1;
    }
    let quote_start = i;
    while bytes.get(i) == Some(&b'"') {
        i += 1;
    }
    let quote_count = i - quote_start;
    if quote_count < 3 {
        return None;
    }
    let after_open = i;

    while i < bytes.len() {
        if bytes[i] == b'"' {
            let run_start = i;
            while bytes.get(i) == Some(&b'"') {
                i += 1;
            }
            if i - run_start >= quote_count {
                return Some(i);
            }
            continue;
        }
        i += 1;
    }
    // Unclosed raw string header: advance past opening quotes so trailing tokens stay visible.
    Some(after_open)
}

fn try_skip_csharp_verbatim(bytes: &[u8], idx: usize) -> Option<usize> {
    let quote_idx = if bytes[idx..].starts_with(b"@\"") {
        idx + 1
    } else if bytes[idx..].starts_with(b"$@\"") || bytes[idx..].starts_with(b"@$\"") {
        idx + 2
    } else {
        return None;
    };

    let mut i = quote_idx + 1;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            if bytes.get(i + 1) == Some(&b'"') {
                i += 2;
                continue;
            }
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

fn skip_triple_quoted(bytes: &[u8], start: usize, quote: u8) -> usize {
    let mut i = start + 3;
    while i + 2 < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == quote && bytes[i + 1] == quote && bytes[i + 2] == quote {
            return i + 3;
        }
        i += 1;
    }
    // Unclosed triple-quoted header: advance past opening delimiter so trailing tokens stay visible.
    start + 3
}

fn skip_quoted_escaped(bytes: &[u8], start: usize, quote: u8) -> Option<usize> {
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == quote {
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

fn skip_until_byte(bytes: &[u8], mut i: usize, target: u8) -> Option<usize> {
    while i < bytes.len() {
        if bytes[i] == target {
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

fn skip_char_literal(bytes: &[u8], start: usize) -> Option<usize> {
    let next = *bytes.get(start + 1)?;
    if next == b'\\' {
        let max_end = bytes.len().min(start + 14);
        let mut i = start + 3;
        while i < max_end {
            if bytes[i] == b'\'' {
                return Some(i + 1);
            }
            if bytes[i].is_ascii_whitespace() {
                return None;
            }
            i += 1;
        }
        return None;
    }
    if next == b'\'' {
        return None;
    }
    let char_len = utf8_char_width(next);
    let close_idx = start + 1 + char_len;
    if bytes.get(close_idx) == Some(&b'\'') {
        Some(close_idx + 1)
    } else {
        None
    }
}

fn is_rust_raw_string_prefix(bytes: &[u8], idx: usize) -> bool {
    if !matches!(bytes[idx], b'r' | b'b' | b'c') {
        return false;
    }
    if idx > 0 {
        let prev = bytes[idx - 1];
        if prev.is_ascii_alphanumeric() || prev == b'_' {
            return false;
        }
    }
    true
}

fn skip_rust_raw_string(bytes: &[u8], idx: usize) -> Option<usize> {
    let mut i = idx;
    if matches!(bytes[i], b'b' | b'c') {
        if bytes.get(i + 1) != Some(&b'r') {
            return None;
        }
        i += 2;
    } else if bytes[i] == b'r' {
        i += 1;
    } else {
        return None;
    }

    let mut hashes: usize = 0;
    while bytes.get(i) == Some(&b'#') {
        hashes += 1;
        i += 1;
    }
    if bytes.get(i) != Some(&b'"') {
        return None;
    }
    i += 1;

    while i < bytes.len() {
        if bytes[i] == b'"' {
            let mut matched = 0;
            while matched < hashes && bytes.get(i + 1 + matched) == Some(&b'#') {
                matched += 1;
            }
            if matched == hashes {
                return Some(i + 1 + hashes);
            }
        }
        i += 1;
    }
    None
}

const fn utf8_char_width(first_byte: u8) -> usize {
    if first_byte < 0x80 {
        1
    } else if first_byte < 0xE0 {
        2
    } else if first_byte < 0xF0 {
        3
    } else {
        4
    }
}
