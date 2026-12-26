//! Single-pass fail-closed literal and comment masker for `test_tamper`.
//!
//! Replaces closed string literals (excluding executable interpolation expressions) and
//! closed comments with ASCII spaces while preserving `\n` (keeping `1-based` line numbers
//! exact). Any unclosed literal, interpolation, or block comment reaching EOF is left
//! unmasked (fail-closed).

mod csharp;
mod generic;
mod js;
mod python;
mod rust;

use std::path::Path;

use crate::guards::suppressions::lexer::{LexerMode, is_js_line_term_at};

pub(crate) use generic::is_java_path;

/// Result of masking closed literals and comments in a source file.
pub(super) struct MaskedSource {
    pub(super) text: String,
    /// `1-based` line where an unclosed/unsupported literal, interpolation, or block comment stopped
    /// masking, or `1` when masking is disabled (non-Java `Generic` files).
    pub(super) unclosed_from_line: Option<u32>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SingleLineQuoteMode {
    /// Go, C#, Generic, Python raw: stops on `\n`/`\r`, no backslash line continuation.
    Strict,
    /// Python non-raw: stops on `\n`/`\r`, allows `\` + `\n`/`\r`/`\r\n` continuation.
    Python,
    /// JS/TS/JSX/TSX: stops on `\n`/`\r`/`U+2028`/`U+2029`, allows `\` + line terminator.
    Js,
}

/// Masks closed string/char/regex literals (except executable interpolation expressions)
/// and closed comments in `text` according to `mode` and `path`, preserving `\n` bytes.
pub(super) fn mask_literals_and_comments(text: &str, path: &Path, mode: LexerMode) -> MaskedSource {
    let bytes = text.as_bytes();
    let mut out = bytes.to_vec();
    let unclosed_from_line = match mode {
        LexerMode::Rust => rust::mask_rust(bytes, &mut out),
        LexerMode::Python => python::mask_python(bytes, &mut out),
        LexerMode::JsTs => js::mask_js(text, false, &mut out),
        LexerMode::JsxTsx => js::mask_js(text, true, &mut out),
        LexerMode::Go => rust::mask_go(bytes, &mut out),
        LexerMode::CSharp => csharp::mask_csharp(bytes, &mut out),
        LexerMode::Generic => generic::mask_generic(bytes, path, &mut out),
    };
    MaskedSource {
        text: String::from_utf8(out).unwrap_or_else(|_| text.to_owned()),
        unclosed_from_line,
    }
}

pub(super) fn line_number_at(bytes: &[u8], idx: usize) -> u32 {
    let mut line: u32 = 1;
    for &b in &bytes[..idx] {
        if b == b'\n' {
            line = line.saturating_add(1);
        }
    }
    line
}

pub(super) fn mask_range(out: &mut [u8], start: usize, end: usize) {
    if let Some(slice) = out.get_mut(start..end) {
        for byte in slice {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
    }
}

pub(super) fn apply_masks(out: &mut [u8], masks: &[(usize, usize)]) {
    for &(start, end) in masks {
        mask_range(out, start, end);
    }
}

pub(super) fn line_end(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while i < bytes.len() && !matches!(bytes[i], b'\n' | b'\r') {
        i += 1;
    }
    i
}

pub(super) fn find_multiline_escaped_quote_end(
    bytes: &[u8],
    start: usize,
    quote: u8,
) -> Option<usize> {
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

pub(super) fn find_single_line_escaped_quote_end(
    bytes: &[u8],
    start: usize,
    quote: u8,
    mode: SingleLineQuoteMode,
) -> Option<usize> {
    let mut i = start + 1;
    while i < bytes.len() {
        let is_term = match mode {
            SingleLineQuoteMode::Js => is_js_line_term_at(bytes, i),
            SingleLineQuoteMode::Strict | SingleLineQuoteMode::Python => {
                matches!(bytes[i], b'\n' | b'\r')
            }
        };
        if is_term {
            return None;
        }
        if bytes[i] == b'\\' {
            let next = *bytes.get(i + 1)?;
            if next == b'\r' && bytes.get(i + 2) == Some(&b'\n') {
                if mode == SingleLineQuoteMode::Strict {
                    return None;
                }
                i += 3;
                continue;
            }
            if matches!(next, b'\n' | b'\r') {
                if mode == SingleLineQuoteMode::Strict {
                    return None;
                }
                i += 2;
                continue;
            }
            if mode == SingleLineQuoteMode::Js && is_js_line_term_at(bytes, i + 1) {
                i += 4;
                continue;
            }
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
