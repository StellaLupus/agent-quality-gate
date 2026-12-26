//! Java-only literal and comment masker for `LexerMode::Generic` in `test_tamper`.
//!
//! All other `Generic` extensions are left completely unmasked (fail-closed conservative
//! intersection) so heuristic mini-lexers cannot introduce fail-open gaps.

use std::path::Path;

use crate::guards::suppressions::lexer::{LexerMode, try_skip_block_comment_for_mode};

use super::{
    SingleLineQuoteMode, find_single_line_escaped_quote_end, line_end, line_number_at, mask_range,
};

pub(crate) fn is_java_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("java"))
}

pub(super) fn mask_generic(bytes: &[u8], path: &Path, out: &mut [u8]) -> Option<u32> {
    if !is_java_path(path) {
        return Some(1);
    }
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            return Some(line_number_at(bytes, i));
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            let end = line_end(bytes, i);
            if has_java_unicode_escape(&bytes[i..end], true) {
                return Some(line_number_at(bytes, i));
            }
            mask_range(out, i, end);
            i = end;
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let Some(end) = try_skip_block_comment_for_mode(bytes, i, LexerMode::Generic) else {
                return Some(line_number_at(bytes, i));
            };
            if has_java_unicode_escape(&bytes[i..end], true) {
                return Some(line_number_at(bytes, i));
            }
            mask_range(out, i, end);
            i = end;
            continue;
        }
        if bytes[i..].starts_with(b"\"\"\"") {
            let Some(end) = find_java_text_block_end(bytes, i) else {
                return Some(line_number_at(bytes, i));
            };
            if has_java_unicode_escape(&bytes[i..end], false) {
                return Some(line_number_at(bytes, i));
            }
            mask_range(out, i, end);
            i = end;
            continue;
        }
        if bytes[i] == b'"' {
            let Some(end) =
                find_single_line_escaped_quote_end(bytes, i, b'"', SingleLineQuoteMode::Strict)
            else {
                return Some(line_number_at(bytes, i));
            };
            if has_java_unicode_escape(&bytes[i..end], false) {
                return Some(line_number_at(bytes, i));
            }
            mask_range(out, i, end);
            i = end;
            continue;
        }
        if bytes[i] == b'\'' {
            let Some(end) = find_java_char_literal_end(bytes, i) else {
                return Some(line_number_at(bytes, i));
            };
            mask_range(out, i, end);
            i = end;
            continue;
        }
        i += 1;
    }
    None
}

fn find_java_text_block_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut j = start + 3;
    while matches!(bytes.get(j), Some(b' ' | b'\t' | 0x0C)) {
        j += 1;
    }
    match bytes.get(j) {
        Some(b'\n') => j += 1,
        Some(b'\r') => {
            j += 1;
            if bytes.get(j) == Some(&b'\n') {
                j += 1;
            }
        }
        _ => return None,
    }
    while j < bytes.len() {
        if bytes[j] == b'\\' {
            if bytes.get(j + 1) == Some(&b'\r') && bytes.get(j + 2) == Some(&b'\n') {
                j += 3;
                continue;
            }
            if j + 1 < bytes.len() {
                j += 2;
                continue;
            }
            return None;
        }
        if bytes[j..].starts_with(b"\"\"\"") {
            if bytes.get(j + 3) == Some(&b'"') {
                return None;
            }
            return Some(j + 3);
        }
        j += 1;
    }
    None
}

/// Strictly matches a JLS §3.10.4 Java character literal (`'a'`, `'\n'`, `'\123'`, `'\u0041'`).
fn find_java_char_literal_end(bytes: &[u8], start: usize) -> Option<usize> {
    let next = *bytes.get(start + 1)?;
    if matches!(next, b'\'' | b'\n' | b'\r') {
        return None;
    }
    if next != b'\\' {
        let rest = std::str::from_utf8(bytes.get(start + 1..)?).ok()?;
        let ch = rest.chars().next()?;
        let close_idx = start + 1 + ch.len_utf8();
        return (bytes.get(close_idx) == Some(&b'\'')).then_some(close_idx + 1);
    }
    let esc = *bytes.get(start + 2)?;
    match esc {
        b'b' | b't' | b'n' | b'f' | b'r' | b's' | b'"' | b'\'' | b'\\' => {
            (bytes.get(start + 3) == Some(&b'\'')).then_some(start + 4)
        }
        b'u' => {
            let mut k = start + 2;
            while bytes.get(k) == Some(&b'u') {
                k += 1;
            }
            let code = parse_hex4(bytes.get(k..k + 4)?)?;
            if matches!(code, 0x000A | 0x000D | 0x0027 | 0x005C) {
                return None;
            }
            (bytes.get(k + 4) == Some(&b'\'')).then_some(k + 5)
        }
        b'0'..=b'7' => {
            let max_digits = if esc <= b'3' { 3 } else { 2 };
            let mut k = start + 3;
            let limit = (start + 2 + max_digits).min(bytes.len());
            while k < limit && matches!(bytes[k], b'0'..=b'7') {
                k += 1;
            }
            (bytes.get(k) == Some(&b'\'')).then_some(k + 1)
        }
        _ => None,
    }
}

/// Detects JLS §3.3 Unicode escapes (`\u+XXXX` preceded by an odd number of `\`) that can alter
/// Java lexical boundaries before tokenization.
fn has_java_unicode_escape(slice: &[u8], fail_on_any: bool) -> bool {
    let mut k = 0;
    while k < slice.len() {
        if slice[k] != b'\\' {
            k += 1;
            continue;
        }
        let run_start = k;
        while k < slice.len() && slice[k] == b'\\' {
            k += 1;
        }
        let run_len = k - run_start;
        if run_len.is_multiple_of(2) || slice.get(k) != Some(&b'u') {
            continue;
        }
        if fail_on_any {
            return true;
        }
        while slice.get(k) == Some(&b'u') {
            k += 1;
        }
        let Some(code) = slice.get(k..k + 4).and_then(parse_hex4) else {
            return true;
        };
        if matches!(
            code,
            0x000A | 0x000D | 0x0022 | 0x0027 | 0x002A | 0x002F | 0x005C
        ) {
            return true;
        }
        k += 4;
    }
    false
}

fn parse_hex4(bytes: &[u8]) -> Option<u16> {
    if bytes.len() != 4 {
        return None;
    }
    let mut val: u16 = 0;
    for &b in bytes {
        let digit = match b {
            b'0'..=b'9' => u16::from(b - b'0'),
            b'a'..=b'f' => u16::from(b - b'a' + 10),
            b'A'..=b'F' => u16::from(b - b'A' + 10),
            _ => return None,
        };
        val = (val << 4) | digit;
    }
    Some(val)
}
