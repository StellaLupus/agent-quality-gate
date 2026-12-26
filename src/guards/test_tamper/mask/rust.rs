//! Rust and Go literal/comment maskers for `test_tamper`.

use crate::guards::suppressions::lexer::{
    LexerMode, rust_raw_string_open, skip_char_literal, try_skip_block_comment_for_mode,
};

use super::{
    SingleLineQuoteMode, find_multiline_escaped_quote_end, find_single_line_escaped_quote_end,
    line_end, line_number_at, mask_range,
};

pub(super) fn mask_rust(bytes: &[u8], out: &mut [u8]) -> Option<u32> {
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            let end = line_end(bytes, i);
            mask_range(out, i, end);
            i = end;
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            if let Some(end) = try_skip_block_comment_for_mode(bytes, i, LexerMode::Rust) {
                mask_range(out, i, end);
                i = end;
            } else {
                return Some(line_number_at(bytes, i));
            }
            continue;
        }
        if let Some((content_start, hashes)) = rust_raw_string_open(bytes, i) {
            if let Some(end) = find_rust_raw_end(bytes, content_start, hashes) {
                mask_range(out, i, end);
                i = end;
            } else {
                i = content_start;
            }
            continue;
        }
        if bytes[i] == b'"' {
            if let Some(end) = find_multiline_escaped_quote_end(bytes, i, b'"') {
                mask_range(out, i, end);
                i = end;
            } else {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'\''
            && let Some(end) = skip_char_literal(bytes, i)
        {
            mask_range(out, i, end);
            i = end;
            continue;
        }
        i += 1;
    }
    None
}

fn find_rust_raw_end(bytes: &[u8], content_start: usize, hashes: usize) -> Option<usize> {
    let mut i = content_start;
    while i < bytes.len() {
        if bytes[i] == b'"' && (0..hashes).all(|offset| bytes.get(i + 1 + offset) == Some(&b'#')) {
            return Some(i + 1 + hashes);
        }
        i += 1;
    }
    None
}

pub(super) fn mask_go(bytes: &[u8], out: &mut [u8]) -> Option<u32> {
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            let end = line_end(bytes, i);
            mask_range(out, i, end);
            i = end;
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            if let Some(end) = try_skip_block_comment_for_mode(bytes, i, LexerMode::Go) {
                mask_range(out, i, end);
                i = end;
            } else {
                return Some(line_number_at(bytes, i));
            }
            continue;
        }
        if bytes[i] == b'`' {
            if let Some(rel) = bytes[i + 1..].iter().position(|&b| b == b'`') {
                let end = i + 1 + rel + 1;
                mask_range(out, i, end);
                i = end;
            } else {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'"' {
            if let Some(end) =
                find_single_line_escaped_quote_end(bytes, i, b'"', SingleLineQuoteMode::Strict)
            {
                mask_range(out, i, end);
                i = end;
            } else {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'\''
            && let Some(end) = skip_char_literal(bytes, i)
        {
            mask_range(out, i, end);
            i = end;
            continue;
        }
        i += 1;
    }
    None
}
