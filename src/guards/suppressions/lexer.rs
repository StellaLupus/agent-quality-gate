//! Lightweight line-local, language-aware lexer helpers for skipping literals and comments.

use std::path::Path;

pub(crate) use super::js_scan::{
    JsxOpenCtx, is_jsx_open_ident_start, jsx_tag_names_match, scan_jsx_close_ident,
};

pub(crate) const MAX_TEMPLATE_DEPTH: usize = 16;

/// Language-specific literal/quoting rules for line-local scanning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LexerMode {
    Rust,
    Python,
    JsTs,
    JsxTsx,
    Go,
    CSharp,
    Generic,
}

/// Classification of a `{ ... }` brace pair for `/` disambiguation after `}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BraceKind {
    Block,
    Object,
    Ambiguous,
}

/// Classification of `!` in JS/TS (logical NOT prefix vs TS non-null assertion postfix).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BangKind {
    Prefix,
    Postfix,
    Ambiguous,
}

/// Tracks JS/TS control parentheses, brace kinds, `++`/`--`, dot-qualified identifiers,
/// and last significant token end for forward-accurate regex-start disambiguation.
#[derive(Debug, Default, Clone)]
pub(crate) struct JsParenTracker {
    paren_stack: Vec<bool>,
    brace_stack: Vec<BraceKind>,
    last_control_paren_close: Option<usize>,
    last_close_brace: Option<(usize, BraceKind)>,
    last_inc_dec_end: Option<usize>,
    last_bang_kind: Option<(usize, BangKind)>,
    last_div_slash: Option<usize>,
    last_sig_end: Option<usize>,
    current_word_after_dot: bool,
    saw_line_term: bool,
}

impl JsParenTracker {
    pub(crate) fn observe_byte(&mut self, bytes: &[u8], idx: usize) {
        let Some(&b) = bytes.get(idx) else {
            return;
        };
        if is_js_ascii_whitespace(b) {
            if matches!(b, b'\n' | b'\r') {
                self.saw_line_term = true;
            }
            return;
        }
        let prev_end = self.last_sig_end.unwrap_or(0);
        if b >= 0x80 {
            if b >= 0xC0 {
                let end = (idx + utf8_char_width(b)).min(bytes.len());
                if let Some(ch) = std::str::from_utf8(&bytes[idx..end])
                    .ok()
                    .and_then(|s| s.chars().next())
                {
                    if matches!(ch, '\u{2028}' | '\u{2029}') {
                        self.saw_line_term = true;
                        return;
                    }
                    if is_js_ws_char(ch) {
                        return;
                    }
                }
                self.observe_ident_byte(bytes, idx, prev_end);
            } else if self.last_sig_end == Some(idx) {
                self.last_sig_end = Some(idx + 1);
            }
            return;
        }
        if is_js_ident_byte(b) {
            self.observe_ident_byte(bytes, idx, prev_end);
            return;
        }
        let prev_after_dot = self.current_word_after_dot;
        match b {
            b'(' => self
                .paren_stack
                .push(!prev_after_dot && is_preceding_js_control_keyword(bytes, prev_end)),
            b')' if self.paren_stack.pop() == Some(true) => {
                self.last_control_paren_close = Some(idx);
            }
            b'{' => {
                let kind = classify_js_brace_open(bytes, prev_end, prev_after_dot, self);
                self.brace_stack.push(kind);
            }
            b'}' => {
                let kind = self.brace_stack.pop().unwrap_or(BraceKind::Ambiguous);
                self.last_close_brace = Some((idx, kind));
            }
            b'!' => {
                let kind = classify_bang_at(bytes, prev_end, prev_after_dot, self);
                self.last_bang_kind = Some((idx, kind));
            }
            _ => {}
        }
        self.last_div_slash = (b == b'/').then_some(idx);
        self.current_word_after_dot = false;
        self.saw_line_term = false;
        self.last_sig_end = Some(idx + 1);
    }

    fn observe_ident_byte(&mut self, bytes: &[u8], idx: usize, prev_end: usize) {
        let continuing_ident = prev_end == idx
            && idx > 0
            && (is_js_ident_byte(bytes[idx - 1]) || bytes[idx - 1] >= 0x80);
        if !continuing_ident {
            self.current_word_after_dot = prev_end > 0 && bytes[prev_end - 1] == b'.';
        }
        self.last_div_slash = None;
        self.saw_line_term = false;
        self.last_sig_end = Some(idx + 1);
    }

    pub(crate) fn push_jsx_expr_brace(&mut self, open_idx: usize) {
        self.brace_stack.push(BraceKind::Object);
        self.last_div_slash = None;
        self.current_word_after_dot = false;
        self.saw_line_term = false;
        self.last_sig_end = Some(open_idx + 1);
    }

    pub(crate) fn observe_inc_dec(&mut self, end_idx: usize) {
        self.last_inc_dec_end = Some(end_idx);
        self.last_div_slash = None;
        self.current_word_after_dot = false;
        self.saw_line_term = false;
        self.last_sig_end = Some(end_idx);
    }

    pub(crate) fn observe_token_end(&mut self, end_idx: usize) {
        self.last_div_slash = None;
        self.current_word_after_dot = false;
        self.saw_line_term = false;
        self.last_sig_end = Some(end_idx);
    }

    pub(super) const fn saw_line_term(&self) -> bool {
        self.saw_line_term
    }

    pub(crate) fn mark_line_term(&mut self) {
        self.saw_line_term = true;
    }

    pub(super) fn last_sig_end(&self) -> usize {
        self.last_sig_end.unwrap_or(0)
    }

    pub(super) fn word_after_dot(&self) -> bool {
        self.current_word_after_dot
    }

    pub(super) fn is_control_paren_close(&self, idx: usize) -> bool {
        self.last_control_paren_close == Some(idx)
    }

    pub(super) fn is_inc_dec_end(&self, idx: usize) -> bool {
        self.last_inc_dec_end == Some(idx)
    }

    pub(super) fn bang_kind(&self, idx: usize) -> Option<BangKind> {
        self.last_bang_kind
            .and_then(|(bang_idx, kind)| (bang_idx == idx).then_some(kind))
    }

    pub(super) fn close_brace_kind(&self, idx: usize) -> Option<BraceKind> {
        self.last_close_brace
            .and_then(|(b_idx, kind)| (b_idx == idx).then_some(kind))
    }

    pub(super) fn is_div_slash(&self, pos: usize) -> bool {
        self.last_div_slash == Some(pos)
    }
}

/// Result of attempting to skip a non-template JS/TS/JSX literal at an index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JsLiteralSkip {
    Skipped { next: usize, after_brace: bool },
    JsxApostrophe,
    None,
}

/// Options controlling JS/TS/JSX literal scanning behavior.
#[derive(Debug, Clone, Copy)]
pub(crate) struct JsLiteralOpts {
    pub(crate) allow_jsx: bool,
    pub(crate) regex_after_brace: bool,
}

/// Infers [`LexerMode`] from a file path's extension (case-insensitive).
#[must_use]
pub(crate) fn lexer_mode_for_path(path: &Path) -> LexerMode {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return LexerMode::Generic;
    };
    match ext.to_ascii_lowercase().as_str() {
        "rs" => LexerMode::Rust,
        "py" | "pyi" | "pyw" => LexerMode::Python,
        "js" | "mjs" | "cjs" | "ts" | "mts" | "cts" => LexerMode::JsTs,
        "jsx" | "tsx" => LexerMode::JsxTsx,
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
        LexerMode::Python => skip_python_literal_with_depth(bytes, idx, b, 0),
        LexerMode::JsTs => skip_js_literal(bytes, idx, b, false),
        LexerMode::JsxTsx => skip_js_literal(bytes, idx, b, true),
        LexerMode::Go => skip_go_literal(bytes, idx, b),
        LexerMode::CSharp => skip_csharp_literal_with_depth(bytes, idx, b, 0),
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

/// Returns `true` for ASCII whitespace bytes including ECMAScript `<VT>` (`0x0B`).
pub(crate) const fn is_js_ascii_whitespace(b: u8) -> bool {
    b.is_ascii_whitespace() || b == 0x0B
}

/// Returns `true` for ECMAScript whitespace characters (Unicode whitespace or BOM `\u{FEFF}`).
pub(crate) fn is_js_ws_char(ch: char) -> bool {
    ch.is_whitespace() || ch == '\u{FEFF}'
}

/// Advances `idx` past JS/TS whitespace (ASCII, `<VT>`, Unicode whitespace, `\u{FEFF}`)
/// and closed `/* ... */` block comments.
pub(super) fn skip_js_ws_and_block_comments(bytes: &[u8], mut idx: usize) -> usize {
    while idx < bytes.len() {
        let b = bytes[idx];
        if is_js_ascii_whitespace(b) {
            idx += 1;
        } else if b >= 0xC0 {
            let end = (idx + utf8_char_width(b)).min(bytes.len());
            if std::str::from_utf8(&bytes[idx..end])
                .ok()
                .and_then(|s| s.chars().next())
                .is_some_and(is_js_ws_char)
            {
                idx = end;
            } else {
                break;
            }
        } else if let Some(next) = try_skip_block_comment_for_mode(bytes, idx, LexerMode::JsTs) {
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
    if let Some((content_start, hashes)) = rust_raw_string_open(bytes, idx) {
        return skip_rust_raw_string_body(bytes, content_start, hashes);
    }
    None
}

fn skip_python_literal_with_depth(bytes: &[u8], idx: usize, b: u8, depth: usize) -> Option<usize> {
    if b != b'"' && b != b'\'' {
        return None;
    }
    let triple = bytes.get(idx + 1) == Some(&b) && bytes.get(idx + 2) == Some(&b);
    if let Some(is_raw) = python_fstring_prefix(bytes, idx) {
        return skip_python_fstring(bytes, idx, b, triple, is_raw, depth);
    }
    if triple {
        return Some(skip_triple_quoted(bytes, idx, b));
    }
    skip_quoted_escaped(bytes, idx, b)
}

fn python_fstring_prefix(bytes: &[u8], quote_idx: usize) -> Option<bool> {
    let mut start = quote_idx;
    let min_start = quote_idx.saturating_sub(2);
    let mut has_f = false;
    let mut has_r = false;
    while start > min_start {
        let ch = bytes[start - 1];
        if matches!(ch, b'f' | b'F' | b't' | b'T') {
            has_f = true;
            start -= 1;
        } else if matches!(ch, b'r' | b'R') {
            has_r = true;
            start -= 1;
        } else if matches!(ch, b'u' | b'U' | b'b' | b'B') {
            start -= 1;
        } else {
            break;
        }
    }
    if !has_f {
        return None;
    }
    if start == 0 || (!bytes[start - 1].is_ascii_alphanumeric() && bytes[start - 1] != b'_') {
        Some(has_r)
    } else {
        None
    }
}

fn skip_python_fstring(
    bytes: &[u8],
    start: usize,
    quote: u8,
    triple: bool,
    is_raw: bool,
    depth: usize,
) -> Option<usize> {
    if depth > MAX_TEMPLATE_DEPTH {
        return None;
    }
    let open_len = if triple { 3 } else { 1 };
    let mut i = start + open_len;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && bytes.get(i + 1).is_some_and(|&next| {
                if is_raw {
                    next == b'\\' || next == quote
                } else {
                    !matches!(next, b'{' | b'}')
                }
            })
        {
            i += 2;
            continue;
        }
        if triple {
            if i + 2 < bytes.len()
                && bytes[i] == quote
                && bytes[i + 1] == quote
                && bytes[i + 2] == quote
            {
                return Some(i + 3);
            }
        } else if bytes[i] == quote {
            return Some(i + 1);
        }
        if bytes[i] == b'{' {
            if bytes.get(i + 1) == Some(&b'{') {
                i += 2;
                continue;
            }
            i = skip_python_fstring_expr(bytes, i + 1, depth + 1)?;
            continue;
        }
        if bytes[i] == b'}' && bytes.get(i + 1) == Some(&b'}') {
            i += 2;
            continue;
        }
        i += 1;
    }
    if triple { Some(start + 3) } else { None }
}

fn skip_python_fstring_expr(bytes: &[u8], start: usize, depth: usize) -> Option<usize> {
    if depth > MAX_TEMPLATE_DEPTH {
        return None;
    }
    let mut brace_depth: usize = 1;
    let mut paren_depth: usize = 0;
    let mut bracket_depth: usize = 0;
    let mut in_format_spec = false;
    let mut i = start;
    while i < bytes.len() {
        if in_format_spec {
            match bytes[i] {
                b'{' => {
                    i = skip_python_fstring_expr(bytes, i + 1, depth + 1)?;
                    continue;
                }
                b'}' => return Some(i + 1),
                _ => {
                    i += 1;
                    continue;
                }
            }
        }
        if let Some(next) = skip_python_literal_with_depth(bytes, i, bytes[i], depth) {
            i = next;
            continue;
        }
        match bytes[i] {
            b'(' => paren_depth += 1,
            b')' => paren_depth = paren_depth.saturating_sub(1),
            b'[' => bracket_depth += 1,
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            b'{' => brace_depth += 1,
            b'}' => {
                brace_depth -= 1;
                if brace_depth == 0 {
                    return Some(i + 1);
                }
            }
            b':' if brace_depth == 1 && paren_depth == 0 && bracket_depth == 0 => {
                in_format_spec = true;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn skip_js_literal(bytes: &[u8], idx: usize, b: u8, allow_jsx: bool) -> Option<usize> {
    if b == b'`' {
        return super::js_scan::skip_js_template_literal(bytes, idx);
    }
    let opts = JsLiteralOpts {
        allow_jsx,
        regex_after_brace: true,
    };
    match skip_js_non_template_literal_with_state(bytes, idx, b, None, opts) {
        JsLiteralSkip::Skipped { next, .. } => Some(next),
        JsLiteralSkip::JsxApostrophe | JsLiteralSkip::None => None,
    }
}

/// Returns `true` if `bytes[i..]` begins an ECMAScript line terminator
/// (`\n`, `\r`, `\u{2028}`, or `\u{2029}`).
pub(crate) fn is_js_line_term_at(bytes: &[u8], i: usize) -> bool {
    let Some(&b) = bytes.get(i) else {
        return false;
    };
    if matches!(b, b'\n' | b'\r') {
        return true;
    }
    b == 0xE2 && bytes.get(i + 1) == Some(&0x80) && matches!(bytes.get(i + 2), Some(0xA8 | 0xA9))
}

/// Returns `true` if `bytes` contains an ECMAScript line terminator
/// (`\n`, `\r`, `\u{2028}`, or `\u{2029}`).
pub(crate) fn bytes_have_js_line_term(bytes: &[u8]) -> bool {
    (0..bytes.len()).any(|i| is_js_line_term_at(bytes, i))
}

/// Observes a JS/TS `++` or `--` operator at `i` and returns the next byte index.
pub(crate) fn try_observe_inc_dec(
    bytes: &[u8],
    i: usize,
    tracker: &mut JsParenTracker,
) -> Option<usize> {
    let b = bytes[i];
    if matches!(b, b'+' | b'-') && bytes.get(i + 1) == Some(&b) {
        tracker.observe_inc_dec(i + 2);
        Some(i + 2)
    } else {
        None
    }
}

/// Skips a JS string or regex literal at `idx`.
pub(crate) fn skip_js_non_template_literal_with_state(
    bytes: &[u8],
    idx: usize,
    b: u8,
    state: Option<&JsParenTracker>,
    opts: JsLiteralOpts,
) -> JsLiteralSkip {
    if b == b'"' {
        return skip_quoted_escaped(bytes, idx, b'"').map_or(JsLiteralSkip::None, |next| {
            JsLiteralSkip::Skipped {
                next,
                after_brace: false,
            }
        });
    }
    if b == b'\'' {
        if opts.allow_jsx && is_jsx_apostrophe(bytes, idx) {
            return JsLiteralSkip::JsxApostrophe;
        }
        return skip_quoted_escaped(bytes, idx, b'\'').map_or(JsLiteralSkip::None, |next| {
            JsLiteralSkip::Skipped {
                next,
                after_brace: false,
            }
        });
    }
    if b == b'/' && !matches!(bytes.get(idx + 1), Some(b'/' | b'*')) {
        let (is_regex, after_brace) = classify_js_regex_start(bytes, idx, state, opts);
        if is_regex {
            return skip_js_regex_literal(bytes, idx).map_or(JsLiteralSkip::None, |next| {
                JsLiteralSkip::Skipped { next, after_brace }
            });
        }
    }
    JsLiteralSkip::None
}

fn is_jsx_apostrophe(bytes: &[u8], idx: usize) -> bool {
    let Some(prev_ch) = prev_utf8_char(bytes, idx) else {
        return false;
    };
    if !prev_ch.is_alphanumeric() && prev_ch != '_' {
        return false;
    }
    if prev_ch.is_ascii()
        && (is_preceding_js_expr_keyword(bytes, idx)
            || matches!(
                preceding_js_word(bytes, idx),
                Some(
                    b"from"
                        | b"of"
                        | b"import"
                        | b"as"
                        | b"extends"
                        | b"satisfies"
                        | b"module"
                        | b"is"
                        | b"keyof"
                        | b"get"
                        | b"set"
                        | b"async"
                        | b"static"
                        | b"public"
                        | b"private"
                        | b"protected"
                        | b"readonly"
                        | b"override"
                        | b"abstract"
                        | b"declare"
                        | b"accessor"
                )
            ))
    {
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

fn skip_ws_back(bytes: &[u8], mut j: usize) -> usize {
    while j > 0 {
        if is_js_ascii_whitespace(bytes[j - 1]) {
            j -= 1;
        } else if bytes[j - 1] >= 0x80
            && let Some(ch) = prev_utf8_char(bytes, j)
            && is_js_ws_char(ch)
        {
            j -= ch.len_utf8();
        } else {
            break;
        }
    }
    j
}

fn classify_js_brace_open(
    bytes: &[u8],
    prev_end: usize,
    prev_after_dot: bool,
    tracker: &JsParenTracker,
) -> BraceKind {
    if prev_end == 0 || tracker.saw_line_term() {
        return BraceKind::Ambiguous;
    }
    match bytes[prev_end - 1] {
        b'{' if matches!(tracker.brace_stack.last(), Some(BraceKind::Block)) => BraceKind::Block,
        b';' if tracker.paren_stack.is_empty() => BraceKind::Block,
        b')' if tracker.is_control_paren_close(prev_end - 1) => BraceKind::Block,
        b'/' if tracker.is_div_slash(prev_end - 1) => BraceKind::Object,
        b'!' if tracker.bang_kind(prev_end - 1) == Some(BangKind::Prefix) => BraceKind::Object,
        b'+' | b'-' if !tracker.is_inc_dec_end(prev_end) => BraceKind::Object,
        b'{' | b';' | b')' | b'}' | b'>' | b':' | b'/' | b'!' | b'+' | b'-' => BraceKind::Ambiguous,
        b'=' | b'(' | b'[' | b',' | b'?' | b'*' | b'%' | b'&' | b'|' | b'^' | b'~' | b'<' => {
            BraceKind::Object
        }
        _ => classify_js_brace_after_word(bytes, prev_end, prev_after_dot),
    }
}

fn classify_js_brace_after_word(bytes: &[u8], prev_end: usize, prev_after_dot: bool) -> BraceKind {
    if !prev_after_dot && let Some(word) = preceding_js_word(bytes, prev_end) {
        if matches!(word, b"else" | b"do" | b"try" | b"finally") {
            return BraceKind::Block;
        }
        if matches!(
            word,
            b"case" | b"typeof" | b"void" | b"delete" | b"in" | b"instanceof" | b"new" | b"throw"
        ) {
            return BraceKind::Object;
        }
    }
    BraceKind::Ambiguous
}

fn classify_js_regex_start(
    bytes: &[u8],
    idx: usize,
    state: Option<&JsParenTracker>,
    opts: JsLiteralOpts,
) -> (bool, bool) {
    let j = state.map_or_else(|| skip_ws_back(bytes, idx), JsParenTracker::last_sig_end);
    if j == 0 {
        return (true, false);
    }
    if state.is_some_and(JsParenTracker::saw_line_term) {
        return (opts.regex_after_brace, opts.regex_after_brace);
    }
    let prev = bytes[j - 1];
    if prev == b'<' && j == idx && (j < 2 || bytes[j - 2] != b'<') {
        return (opts.regex_after_brace, opts.regex_after_brace);
    }
    if matches!(prev, b'+' | b'-') {
        let is_postfix_inc_dec =
            state.map_or_else(|| is_even_sign_run(bytes, j, prev), |s| s.is_inc_dec_end(j));
        return (!is_postfix_inc_dec, false);
    }
    if prev == b'>' {
        return if j >= 2 && bytes[j - 2] == b'=' {
            (true, false)
        } else {
            (opts.regex_after_brace, opts.regex_after_brace)
        };
    }
    if prev == b'!' {
        return match state.and_then(|s| s.bang_kind(j - 1)) {
            Some(BangKind::Prefix) => (true, false),
            Some(BangKind::Postfix) => (false, false),
            Some(BangKind::Ambiguous) => (opts.regex_after_brace, opts.regex_after_brace),
            None => (
                is_prefix_bang_at(bytes, skip_ws_back(bytes, j - 1), false),
                false,
            ),
        };
    }
    if prev == b')' {
        return (
            state.is_some_and(|s| s.is_control_paren_close(j - 1)),
            false,
        );
    }
    if prev == b'}' {
        return match state.and_then(|s| s.close_brace_kind(j - 1)) {
            Some(BraceKind::Block) => (true, false),
            Some(BraceKind::Object) => (false, false),
            Some(BraceKind::Ambiguous) | None => (opts.regex_after_brace, opts.regex_after_brace),
        };
    }
    if prev == b'/' {
        return (state.is_some_and(|s| s.is_div_slash(j - 1)), false);
    }
    if matches!(
        prev,
        b'=' | b'('
            | b'['
            | b'{'
            | b','
            | b';'
            | b':'
            | b'&'
            | b'|'
            | b'?'
            | b'*'
            | b'%'
            | b'^'
            | b'~'
            | b'<'
    ) {
        return (true, false);
    }
    if state.is_some_and(JsParenTracker::word_after_dot) {
        return (false, false);
    }
    (is_preceding_js_expr_keyword(bytes, j), false)
}

fn is_even_sign_run(bytes: &[u8], end: usize, sign: u8) -> bool {
    let mut k = end;
    while k > 0 && bytes[k - 1] == sign {
        k -= 1;
    }
    let run_len = end - k;
    run_len >= 2 && run_len.is_multiple_of(2)
}

fn classify_bang_at(
    bytes: &[u8],
    prev_end: usize,
    prev_after_dot: bool,
    tracker: &JsParenTracker,
) -> BangKind {
    if tracker.saw_line_term() {
        return BangKind::Ambiguous;
    }
    if prev_end > 0 {
        match bytes[prev_end - 1] {
            b'}' => {
                return match tracker.close_brace_kind(prev_end - 1) {
                    Some(BraceKind::Block) => BangKind::Prefix,
                    Some(BraceKind::Object) => BangKind::Postfix,
                    Some(BraceKind::Ambiguous) | None => BangKind::Ambiguous,
                };
            }
            b'!' => {
                return tracker
                    .bang_kind(prev_end - 1)
                    .unwrap_or(BangKind::Ambiguous);
            }
            b')' => {
                return if tracker.is_control_paren_close(prev_end - 1) {
                    BangKind::Prefix
                } else {
                    BangKind::Postfix
                };
            }
            b'/' => {
                return if tracker.is_div_slash(prev_end - 1) {
                    BangKind::Prefix
                } else {
                    BangKind::Postfix
                };
            }
            b'>' => {
                return if prev_end >= 2 && bytes[prev_end - 2] == b'=' {
                    BangKind::Prefix
                } else {
                    BangKind::Ambiguous
                };
            }
            b'+' | b'-' if tracker.is_inc_dec_end(prev_end) => return BangKind::Ambiguous,
            _ => {}
        }
    }
    if is_prefix_bang_at(bytes, prev_end, prev_after_dot) {
        BangKind::Prefix
    } else {
        BangKind::Postfix
    }
}

fn is_prefix_bang_at(bytes: &[u8], prev_end: usize, prev_after_dot: bool) -> bool {
    if prev_end == 0 {
        return true;
    }
    let prev = bytes[prev_end - 1];
    if matches!(prev, b')' | b']' | b'"' | b'\'' | b'`') || prev.is_ascii_digit() {
        return false;
    }
    if matches!(prev, b'+' | b'-') && is_even_sign_run(bytes, prev_end, prev) {
        return false;
    }
    if let Some(prev_ch) = prev_utf8_char(bytes, prev_end)
        && (prev_ch.is_alphanumeric()
            || matches!(prev_ch, '_' | '$')
            || (!prev_ch.is_ascii() && !is_js_ws_char(prev_ch)))
    {
        return !prev_after_dot
            && prev_ch.is_ascii()
            && is_preceding_js_expr_keyword(bytes, prev_end);
    }
    true
}

fn is_preceding_js_control_keyword(bytes: &[u8], prev_end: usize) -> bool {
    if prev_end == 0 {
        return false;
    }
    let Some(word) = preceding_js_word(bytes, prev_end) else {
        return false;
    };
    matches!(
        word,
        b"if" | b"while" | b"for" | b"switch" | b"with" | b"catch"
    )
}

const fn is_js_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$')
}

fn preceding_js_word(bytes: &[u8], end: usize) -> Option<&[u8]> {
    let prev = *bytes.get(end.checked_sub(1)?)?;
    if !prev.is_ascii_alphabetic() && !matches!(prev, b'_' | b'$') {
        return None;
    }
    let mut word_start = end - 1;
    while word_start > 0 && is_js_ident_byte(bytes[word_start - 1]) {
        word_start -= 1;
    }
    if prev_utf8_char(bytes, word_start).is_some_and(|ch| !ch.is_ascii() && !is_js_ws_char(ch)) {
        return None;
    }
    let before_word = skip_ws_back(bytes, word_start);
    if before_word > 0 && bytes[before_word - 1] == b'.' {
        return None;
    }
    Some(&bytes[word_start..end])
}

pub(super) fn is_preceding_js_expr_keyword(bytes: &[u8], end: usize) -> bool {
    let Some(word) = preceding_js_word(bytes, end) else {
        return false;
    };
    matches!(
        word,
        b"return"
            | b"case"
            | b"typeof"
            | b"void"
            | b"delete"
            | b"in"
            | b"instanceof"
            | b"new"
            | b"throw"
            | b"yield"
            | b"await"
            | b"else"
            | b"do"
            | b"default"
    )
}

fn skip_js_regex_literal(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start + 1;
    let mut in_class = false;
    while i < bytes.len() {
        if is_js_line_term_at(bytes, i) {
            return None;
        }
        if bytes[i] == b'\\' {
            if is_js_line_term_at(bytes, i + 1) {
                return None;
            }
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

fn skip_csharp_literal_with_depth(bytes: &[u8], idx: usize, b: u8, depth: usize) -> Option<usize> {
    if let Some(end) = try_skip_csharp_raw_string(bytes, idx, depth) {
        return Some(end);
    }
    if let Some(end) = try_skip_csharp_verbatim(bytes, idx, depth) {
        return Some(end);
    }
    if bytes[idx..].starts_with(b"$\"") {
        return skip_csharp_interpolated(bytes, idx + 2, depth);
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

fn try_skip_csharp_raw_string(bytes: &[u8], idx: usize, depth: usize) -> Option<usize> {
    if depth > MAX_TEMPLATE_DEPTH {
        return None;
    }
    let mut i = idx;
    while bytes.get(i) == Some(&b'$') {
        i += 1;
    }
    let dollar_count = i - idx;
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
        if dollar_count > 0 && bytes[i] == b'{' {
            let run_start = i;
            while bytes.get(i) == Some(&b'{') {
                i += 1;
            }
            let run_len = i - run_start;
            if dollar_count == 1 && run_len == 2 {
                continue;
            }
            if run_len >= dollar_count {
                let Some(after_expr) = skip_csharp_interp_expr(bytes, i, dollar_count, depth + 1)
                else {
                    return Some(after_open);
                };
                i = after_expr;
                continue;
            }
            continue;
        }
        i += 1;
    }
    // Unclosed raw string header: advance past opening quotes so trailing tokens stay visible.
    Some(after_open)
}

fn try_skip_csharp_verbatim(bytes: &[u8], idx: usize, depth: usize) -> Option<usize> {
    if depth > MAX_TEMPLATE_DEPTH {
        return None;
    }
    let (quote_idx, interpolated) = if bytes[idx..].starts_with(b"@\"") {
        (idx + 1, false)
    } else if bytes[idx..].starts_with(b"$@\"") || bytes[idx..].starts_with(b"@$\"") {
        (idx + 2, true)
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
        if interpolated && bytes[i] == b'{' {
            if bytes.get(i + 1) == Some(&b'{') {
                i += 2;
                continue;
            }
            i = skip_csharp_interp_expr(bytes, i + 1, 1, depth + 1)?;
            continue;
        }
        if interpolated && bytes[i] == b'}' && bytes.get(i + 1) == Some(&b'}') {
            i += 2;
            continue;
        }
        i += 1;
    }
    None
}

fn skip_csharp_interpolated(bytes: &[u8], start: usize, depth: usize) -> Option<usize> {
    if depth > MAX_TEMPLATE_DEPTH {
        return None;
    }
    let mut i = start;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            return Some(i + 1);
        }
        if bytes[i] == b'{' {
            if bytes.get(i + 1) == Some(&b'{') {
                i += 2;
                continue;
            }
            i = skip_csharp_interp_expr(bytes, i + 1, 1, depth + 1)?;
            continue;
        }
        if bytes[i] == b'}' && bytes.get(i + 1) == Some(&b'}') {
            i += 2;
            continue;
        }
        i += 1;
    }
    None
}

fn skip_csharp_interp_expr(
    bytes: &[u8],
    start: usize,
    close_braces: usize,
    depth: usize,
) -> Option<usize> {
    if depth > MAX_TEMPLATE_DEPTH {
        return None;
    }
    let mut inner_brace_depth: usize = 0;
    let mut i = start;
    while i < bytes.len() {
        if let Some(next) = try_skip_block_comment_for_mode(bytes, i, LexerMode::CSharp) {
            i = next;
            continue;
        }
        if let Some(next) = skip_csharp_literal_with_depth(bytes, i, bytes[i], depth) {
            i = next;
            continue;
        }
        if bytes[i] == b'{' {
            inner_brace_depth += 1;
            i += 1;
        } else if bytes[i] == b'}' {
            if inner_brace_depth > 0 {
                inner_brace_depth -= 1;
                i += 1;
            } else if has_n_bytes(bytes, i, b'}', close_braces) {
                return Some(i + close_braces);
            } else {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    None
}

fn has_n_bytes(bytes: &[u8], start: usize, target: u8, count: usize) -> bool {
    (0..count).all(|offset| bytes.get(start + offset) == Some(&target))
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

pub(super) fn skip_quoted_escaped(bytes: &[u8], start: usize, quote: u8) -> Option<usize> {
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

pub(crate) fn skip_until_byte(bytes: &[u8], mut i: usize, target: u8) -> Option<usize> {
    while i < bytes.len() {
        if bytes[i] == target {
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

pub(crate) fn skip_char_literal(bytes: &[u8], start: usize) -> Option<usize> {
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

/// Parses the opening delimiter of a Rust raw string (`r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`).
/// Returns `(index_after_open_quote, hash_count)` when valid.
pub(crate) fn rust_raw_string_open(bytes: &[u8], idx: usize) -> Option<(usize, usize)> {
    if !matches!(bytes.get(idx), Some(b'r' | b'b' | b'c')) {
        return None;
    }
    if idx > 0 && (bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_') {
        return None;
    }
    let mut i = idx;
    if matches!(bytes[i], b'b' | b'c') {
        if bytes.get(i + 1) != Some(&b'r') {
            return None;
        }
        i += 2;
    } else {
        i += 1;
    }

    let mut hashes: usize = 0;
    while bytes.get(i) == Some(&b'#') {
        hashes += 1;
        i += 1;
    }
    (bytes.get(i) == Some(&b'"')).then_some((i + 1, hashes))
}

pub(crate) fn skip_rust_raw_string_body(
    bytes: &[u8],
    content_start: usize,
    hashes: usize,
) -> Option<usize> {
    let mut i = content_start;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let mut matched = 0;
            while matched < hashes && bytes.get(i + 1 + matched) == Some(&b'#') {
                matched += 1;
            }
            if matched == hashes {
                return Some(i + 1 + hashes);
            }
            i += 1 + matched;
            continue;
        }
        i += 1;
    }
    None
}

/// Strips Rust `r#` raw-identifier prefixes outside literals while preserving raw string
/// openers (`r#"..."#`) and non-boundary occurrences (`ar#foo`).
pub(crate) fn strip_rust_raw_idents(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        if let Some(next) = try_skip_literal(bytes, i, LexerMode::Rust) {
            if let Some(slice) = text.get(i..next) {
                out.push_str(slice);
            }
            i = next;
            continue;
        }
        let prev_is_ident =
            prev_utf8_char(bytes, i).is_some_and(|c| c.is_alphanumeric() || c == '_');
        let next_is_ident_start = text
            .get(i + 2..)
            .and_then(|s| s.chars().next())
            .is_some_and(|c| c.is_alphabetic() || c == '_');
        if bytes[i] == b'r'
            && bytes.get(i + 1) == Some(&b'#')
            && !prev_is_ident
            && next_is_ident_start
        {
            i += 2;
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

/// Removes ASCII whitespace, nested Rust block comments, and `r#` raw-identifier prefixes
/// outside literals. Callers inspecting `cfg` boolean literals (`true`/`false`) MUST use
/// [`strip_ws_and_block_comments`] directly so `r#true` is not collapsed to `true`.
pub(crate) fn strip_ws_comments_and_raw_idents(text: &str) -> String {
    strip_rust_raw_idents(&strip_ws_and_block_comments(text, LexerMode::Rust))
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
