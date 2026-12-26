//! Single-pass fail-closed literal and comment masker for `test_tamper`.
//!
//! Replaces closed string literals (excluding executable interpolation expressions) and
//! closed comments with ASCII spaces while preserving `\n` (keeping `1-based` line numbers
//! exact). Any unclosed literal, interpolation, or block comment reaching EOF is left
//! unmasked (fail-closed).

use crate::guards::suppressions::lexer::{
    JsLiteralOpts, JsLiteralSkip, JsParenTracker, LexerMode, MAX_TEMPLATE_DEPTH,
    bytes_have_js_line_term, rust_raw_string_open, skip_char_literal,
    skip_js_non_template_literal_with_state, try_observe_inc_dec, try_skip_block_comment_for_mode,
};

/// Result of masking closed literals and comments in a source file.
pub(super) struct MaskedSource {
    pub(super) text: String,
    /// `1-based` line where an unclosed `/*` stopped masking, leaving the remainder unmasked.
    pub(super) unclosed_from_line: Option<u32>,
}

/// Masks closed string/char/regex literals (except executable interpolation expressions)
/// and closed comments in `text` according to `mode`, preserving `\n` bytes.
pub(super) fn mask_literals_and_comments(text: &str, mode: LexerMode) -> MaskedSource {
    let bytes = text.as_bytes();
    let mut out = bytes.to_vec();
    let unclosed_from_line = match mode {
        LexerMode::Rust => mask_rust(bytes, &mut out),
        LexerMode::Python => {
            mask_python(bytes, &mut out);
            None
        }
        LexerMode::JsTs => mask_js(bytes, false, &mut out),
        LexerMode::JsxTsx => mask_js(bytes, true, &mut out),
        LexerMode::Go => mask_go(bytes, &mut out),
        LexerMode::CSharp => mask_csharp(bytes, &mut out),
        LexerMode::Generic => mask_generic(bytes, &mut out),
    };
    MaskedSource {
        text: String::from_utf8(out).unwrap_or_else(|_| text.to_owned()),
        unclosed_from_line,
    }
}

fn line_number_at(bytes: &[u8], idx: usize) -> u32 {
    let mut line: u32 = 1;
    for &b in &bytes[..idx] {
        if b == b'\n' {
            line = line.saturating_add(1);
        }
    }
    line
}

fn mask_range(out: &mut [u8], start: usize, end: usize) {
    if let Some(slice) = out.get_mut(start..end) {
        for byte in slice {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
    }
}

fn apply_masks(out: &mut [u8], masks: &[(usize, usize)]) {
    for &(start, end) in masks {
        mask_range(out, start, end);
    }
}

fn line_end(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while i < bytes.len() && bytes[i] != b'\n' {
        i += 1;
    }
    i
}

fn js_line_end(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while i < bytes.len() {
        if matches!(bytes[i], b'\n' | b'\r') {
            break;
        }
        if bytes[i] == 0xE2
            && bytes.get(i + 1) == Some(&0x80)
            && matches!(bytes.get(i + 2), Some(0xA8 | 0xA9))
        {
            break;
        }
        i += 1;
    }
    i
}

fn mask_rust(bytes: &[u8], out: &mut [u8]) -> Option<u32> {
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

fn find_multiline_escaped_quote_end(bytes: &[u8], start: usize, quote: u8) -> Option<usize> {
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

fn find_single_line_escaped_quote_end(bytes: &[u8], start: usize, quote: u8) -> Option<usize> {
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            return None;
        }
        if bytes[i] == b'\\' {
            if i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            return None;
        }
        if bytes[i] == quote {
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

fn mask_python(bytes: &[u8], out: &mut [u8]) {
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'#' {
            let end = line_end(bytes, i);
            mask_range(out, i, end);
            i = end;
            continue;
        }
        if matches!(bytes[i], b'"' | b'\'') {
            let mut masks = Vec::new();
            if let Some(end) = scan_python_string_at(bytes, i, 0, &mut masks) {
                apply_masks(out, &masks);
                i = end;
                continue;
            }
            let triple = bytes.get(i + 1) == Some(&bytes[i]) && bytes.get(i + 2) == Some(&bytes[i]);
            i += if triple { 3 } else { 1 };
            continue;
        }
        i += 1;
    }
}

fn python_string_prefix(bytes: &[u8], quote_idx: usize) -> (bool, bool) {
    let mut start = quote_idx;
    let min_start = quote_idx.saturating_sub(2);
    let mut is_f = false;
    let mut is_raw = false;
    while start > min_start {
        let ch = bytes[start - 1];
        if matches!(ch, b'f' | b'F') {
            is_f = true;
            start -= 1;
        } else if matches!(ch, b'r' | b'R') {
            is_raw = true;
            start -= 1;
        } else if matches!(ch, b'u' | b'U' | b'b' | b'B') {
            start -= 1;
        } else {
            break;
        }
    }
    if start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_') {
        return (false, false);
    }
    (is_f, is_raw)
}

fn scan_python_string_at(
    bytes: &[u8],
    quote_idx: usize,
    depth: usize,
    masks: &mut Vec<(usize, usize)>,
) -> Option<usize> {
    let quote = *bytes.get(quote_idx)?;
    if !matches!(quote, b'"' | b'\'') {
        return None;
    }
    let triple =
        bytes.get(quote_idx + 1) == Some(&quote) && bytes.get(quote_idx + 2) == Some(&quote);
    let (is_f, is_raw) = python_string_prefix(bytes, quote_idx);
    if is_f {
        return scan_python_fstring_mask(bytes, quote_idx, quote, triple, is_raw, depth, masks);
    }
    let end = if triple {
        find_python_triple_end(bytes, quote_idx, quote)?
    } else {
        find_single_line_escaped_quote_end(bytes, quote_idx, quote)?
    };
    masks.push((quote_idx, end));
    Some(end)
}

fn find_python_triple_end(bytes: &[u8], start: usize, quote: u8) -> Option<usize> {
    let mut i = start + 3;
    while i + 2 < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == quote && bytes[i + 1] == quote && bytes[i + 2] == quote {
            return Some(i + 3);
        }
        i += 1;
    }
    None
}

fn scan_python_fstring_mask(
    bytes: &[u8],
    start: usize,
    quote: u8,
    triple: bool,
    is_raw: bool,
    depth: usize,
    masks: &mut Vec<(usize, usize)>,
) -> Option<usize> {
    if depth > MAX_TEMPLATE_DEPTH {
        return None;
    }
    let open_len = if triple { 3 } else { 1 };
    let mut seg_start = start;
    let mut i = start + open_len;

    while i < bytes.len() {
        if !triple && bytes[i] == b'\n' {
            return None;
        }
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
                masks.push((seg_start, i + 3));
                return Some(i + 3);
            }
        } else if bytes[i] == quote {
            masks.push((seg_start, i + 1));
            return Some(i + 1);
        }
        if bytes[i] == b'{' {
            if bytes.get(i + 1) == Some(&b'{') {
                i += 2;
                continue;
            }
            masks.push((seg_start, i + 1));
            let close_idx = scan_python_fstring_expr_mask(bytes, i + 1, triple, depth + 1, masks)?;
            seg_start = close_idx;
            i = close_idx + 1;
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

fn scan_python_fstring_expr_mask(
    bytes: &[u8],
    start: usize,
    triple: bool,
    depth: usize,
    masks: &mut Vec<(usize, usize)>,
) -> Option<usize> {
    if depth > MAX_TEMPLATE_DEPTH {
        return None;
    }
    let mut brace_depth: usize = 1;
    let mut paren_depth: usize = 0;
    let mut bracket_depth: usize = 0;
    let mut in_format_spec = false;
    let mut format_seg_start = start;
    let mut i = start;

    while i < bytes.len() {
        if in_format_spec {
            if !triple && bytes[i] == b'\n' {
                return None;
            }
            match bytes[i] {
                b'{' => {
                    masks.push((format_seg_start, i + 1));
                    let close_idx =
                        scan_python_fstring_expr_mask(bytes, i + 1, triple, depth + 1, masks)?;
                    format_seg_start = close_idx;
                    i = close_idx + 1;
                }
                b'}' => {
                    masks.push((format_seg_start, i));
                    return Some(i);
                }
                _ => i += 1,
            }
            continue;
        }
        if bytes[i] == b'#' {
            let end = line_end(bytes, i);
            masks.push((i, end));
            i = end;
            continue;
        }
        if matches!(bytes[i], b'"' | b'\'') {
            i = scan_python_string_at(bytes, i, depth, masks)?;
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
                    return Some(i);
                }
            }
            b':' if brace_depth == 1 && paren_depth == 0 && bracket_depth == 0 => {
                in_format_spec = true;
                format_seg_start = i;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn mask_js(bytes: &[u8], allow_jsx: bool, out: &mut [u8]) -> Option<u32> {
    let mut tracker = JsParenTracker::default();
    let opts = JsLiteralOpts {
        allow_jsx,
        regex_after_brace: false,
    };
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            let end = js_line_end(bytes, i);
            mask_range(out, i, end);
            i = end;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            if let Some(end) = try_skip_block_comment_for_mode(bytes, i, LexerMode::JsTs) {
                if bytes_have_js_line_term(&bytes[i..end]) {
                    tracker.mark_line_term();
                }
                mask_range(out, i, end);
                i = end;
            } else {
                return Some(line_number_at(bytes, i));
            }
            continue;
        }
        if b == b'`' {
            let mut masks = Vec::new();
            if let Some(end) = scan_js_template_mask(bytes, i, opts, 0, &mut masks) {
                apply_masks(out, &masks);
                tracker.observe_token_end(end);
                i = end;
            } else {
                i += 1;
            }
            continue;
        }
        if let Some(end) = try_mask_js_non_template(bytes, i, b, &mut tracker, opts, out) {
            i = end;
            continue;
        }
        if let Some(next) = try_observe_inc_dec(bytes, i, &mut tracker) {
            i = next;
            continue;
        }
        tracker.observe_byte(bytes, i);
        i += 1;
    }
    None
}

fn try_mask_js_non_template(
    bytes: &[u8],
    i: usize,
    b: u8,
    tracker: &mut JsParenTracker,
    opts: JsLiteralOpts,
    out: &mut [u8],
) -> Option<usize> {
    if matches!(b, b'"' | b'\'') {
        if b == b'\''
            && opts.allow_jsx
            && matches!(
                skip_js_non_template_literal_with_state(bytes, i, b, Some(tracker), opts),
                JsLiteralSkip::JsxApostrophe
            )
        {
            return None;
        }
        if let Some(end) = find_single_line_escaped_quote_end(bytes, i, b) {
            mask_range(out, i, end);
            tracker.observe_token_end(end);
            return Some(end);
        }
        return None;
    }
    if b == b'/'
        && !matches!(bytes.get(i + 1), Some(b'/' | b'*'))
        && let JsLiteralSkip::Skipped { next, .. } =
            skip_js_non_template_literal_with_state(bytes, i, b, Some(tracker), opts)
    {
        mask_range(out, i, next);
        tracker.observe_token_end(next);
        return Some(next);
    }
    None
}

fn scan_js_template_mask(
    bytes: &[u8],
    start: usize,
    opts: JsLiteralOpts,
    depth: usize,
    masks: &mut Vec<(usize, usize)>,
) -> Option<usize> {
    if depth > MAX_TEMPLATE_DEPTH {
        return None;
    }
    let mut seg_start = start;
    let mut i = start + 1;

    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'`' {
            masks.push((seg_start, i + 1));
            return Some(i + 1);
        }
        if bytes[i] == b'$' && bytes.get(i + 1) == Some(&b'{') {
            masks.push((seg_start, i + 2));
            let close_idx = scan_js_template_expr_mask(bytes, i + 2, opts, depth + 1, masks)?;
            seg_start = close_idx;
            i = close_idx + 1;
            continue;
        }
        i += 1;
    }
    None
}

fn scan_js_template_expr_mask(
    bytes: &[u8],
    start: usize,
    opts: JsLiteralOpts,
    depth: usize,
    masks: &mut Vec<(usize, usize)>,
) -> Option<usize> {
    if depth > MAX_TEMPLATE_DEPTH {
        return None;
    }
    let mut tracker = JsParenTracker::default();
    let mut brace_depth: usize = 1;
    let mut i = start;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            let end = js_line_end(bytes, i);
            masks.push((i, end));
            i = end;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let end = try_skip_block_comment_for_mode(bytes, i, LexerMode::JsTs)?;
            if bytes_have_js_line_term(&bytes[i..end]) {
                tracker.mark_line_term();
            }
            masks.push((i, end));
            i = end;
            continue;
        }
        if b == b'`' {
            let end = scan_js_template_mask(bytes, i, opts, depth + 1, masks)?;
            tracker.observe_token_end(end);
            i = end;
            continue;
        }
        if matches!(b, b'"' | b'\'') {
            let end = find_single_line_escaped_quote_end(bytes, i, b)?;
            masks.push((i, end));
            tracker.observe_token_end(end);
            i = end;
            continue;
        }
        if b == b'/'
            && let JsLiteralSkip::Skipped { next, .. } =
                skip_js_non_template_literal_with_state(bytes, i, b, Some(&tracker), opts)
        {
            masks.push((i, next));
            tracker.observe_token_end(next);
            i = next;
            continue;
        }
        if b == b'{' {
            brace_depth += 1;
        } else if b == b'}' {
            brace_depth -= 1;
            if brace_depth == 0 {
                return Some(i);
            }
        }
        if let Some(next) = try_observe_inc_dec(bytes, i, &mut tracker) {
            i = next;
            continue;
        }
        tracker.observe_byte(bytes, i);
        i += 1;
    }
    None
}

fn mask_go(bytes: &[u8], out: &mut [u8]) -> Option<u32> {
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
            if let Some(end) = find_single_line_escaped_quote_end(bytes, i, b'"') {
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

fn mask_csharp(bytes: &[u8], out: &mut [u8]) -> Option<u32> {
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            let end = line_end(bytes, i);
            mask_range(out, i, end);
            i = end;
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            if let Some(end) = try_skip_block_comment_for_mode(bytes, i, LexerMode::CSharp) {
                mask_range(out, i, end);
                i = end;
            } else {
                return Some(line_number_at(bytes, i));
            }
            continue;
        }
        let mut masks = Vec::new();
        match scan_csharp_string_at(bytes, i, 0, &mut masks) {
            CSharpScan::Closed(end) => {
                apply_masks(out, &masks);
                i = end;
                continue;
            }
            CSharpScan::Unclosed(skip_to) => {
                i = skip_to;
                continue;
            }
            CSharpScan::NotString => {}
        }
        i += 1;
    }
    None
}

enum CSharpScan {
    NotString,
    Closed(usize),
    Unclosed(usize),
}

fn scan_csharp_string_at(
    bytes: &[u8],
    idx: usize,
    depth: usize,
    masks: &mut Vec<(usize, usize)>,
) -> CSharpScan {
    if let Some((after_open, dollars, quotes)) = csharp_raw_open(bytes, idx) {
        return match scan_csharp_raw_body(bytes, idx, after_open, dollars, quotes, depth, masks) {
            Some(end) => CSharpScan::Closed(end),
            None => CSharpScan::Unclosed(after_open),
        };
    }
    if let Some((quote_idx, interp)) = csharp_verbatim_open(bytes, idx) {
        return match scan_csharp_verbatim_body(bytes, idx, quote_idx, interp, depth, masks) {
            Some(end) => CSharpScan::Closed(end),
            None => CSharpScan::Unclosed(quote_idx + 1),
        };
    }
    if bytes[idx..].starts_with(b"$\"") {
        return match scan_csharp_interp_single(bytes, idx, depth, masks) {
            Some(end) => CSharpScan::Closed(end),
            None => CSharpScan::Unclosed(idx + 2),
        };
    }
    if bytes[idx] == b'"' {
        return match find_single_line_escaped_quote_end(bytes, idx, b'"') {
            Some(end) => {
                masks.push((idx, end));
                CSharpScan::Closed(end)
            }
            None => CSharpScan::Unclosed(idx + 1),
        };
    }
    if bytes[idx] == b'\''
        && let Some(end) = skip_char_literal(bytes, idx)
    {
        masks.push((idx, end));
        return CSharpScan::Closed(end);
    }
    CSharpScan::NotString
}

fn csharp_raw_open(bytes: &[u8], idx: usize) -> Option<(usize, usize, usize)> {
    let mut i = idx;
    while bytes.get(i) == Some(&b'$') {
        i += 1;
    }
    let dollars = i - idx;
    let q_start = i;
    while bytes.get(i) == Some(&b'"') {
        i += 1;
    }
    let quotes = i - q_start;
    (quotes >= 3).then_some((i, dollars, quotes))
}

fn csharp_verbatim_open(bytes: &[u8], idx: usize) -> Option<(usize, bool)> {
    if bytes[idx..].starts_with(b"@\"") {
        Some((idx + 1, false))
    } else if bytes[idx..].starts_with(b"$@\"") || bytes[idx..].starts_with(b"@$\"") {
        Some((idx + 2, true))
    } else {
        None
    }
}

fn scan_csharp_raw_body(
    bytes: &[u8],
    start: usize,
    after_open: usize,
    dollars: usize,
    quotes: usize,
    depth: usize,
    masks: &mut Vec<(usize, usize)>,
) -> Option<usize> {
    if depth > MAX_TEMPLATE_DEPTH {
        return None;
    }
    let mut seg_start = start;
    let mut i = after_open;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let run_start = i;
            while bytes.get(i) == Some(&b'"') {
                i += 1;
            }
            if i - run_start >= quotes {
                masks.push((seg_start, i));
                return Some(i);
            }
            continue;
        }
        if dollars > 0 && bytes[i] == b'{' {
            let run_start = i;
            while bytes.get(i) == Some(&b'{') {
                i += 1;
            }
            let run_len = i - run_start;
            if dollars == 1 && run_len == 2 {
                continue;
            }
            if run_len >= dollars {
                masks.push((seg_start, i));
                let (close_start, after_close) =
                    scan_csharp_expr_mask(bytes, i, dollars, depth + 1, masks)?;
                seg_start = close_start;
                i = after_close;
            }
            continue;
        }
        i += 1;
    }
    None
}

fn scan_csharp_verbatim_body(
    bytes: &[u8],
    start: usize,
    quote_idx: usize,
    interp: bool,
    depth: usize,
    masks: &mut Vec<(usize, usize)>,
) -> Option<usize> {
    if depth > MAX_TEMPLATE_DEPTH {
        return None;
    }
    let mut seg_start = start;
    let mut i = quote_idx + 1;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            if bytes.get(i + 1) == Some(&b'"') {
                i += 2;
                continue;
            }
            masks.push((seg_start, i + 1));
            return Some(i + 1);
        }
        if interp && bytes[i] == b'{' {
            if bytes.get(i + 1) == Some(&b'{') {
                i += 2;
                continue;
            }
            masks.push((seg_start, i + 1));
            let (close_start, after_close) =
                scan_csharp_expr_mask(bytes, i + 1, 1, depth + 1, masks)?;
            seg_start = close_start;
            i = after_close;
            continue;
        }
        if interp && bytes[i] == b'}' && bytes.get(i + 1) == Some(&b'}') {
            i += 2;
            continue;
        }
        i += 1;
    }
    None
}

fn scan_csharp_interp_single(
    bytes: &[u8],
    start: usize,
    depth: usize,
    masks: &mut Vec<(usize, usize)>,
) -> Option<usize> {
    if depth > MAX_TEMPLATE_DEPTH {
        return None;
    }
    let mut seg_start = start;
    let mut i = start + 2;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            return None;
        }
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            masks.push((seg_start, i + 1));
            return Some(i + 1);
        }
        if bytes[i] == b'{' {
            if bytes.get(i + 1) == Some(&b'{') {
                i += 2;
                continue;
            }
            masks.push((seg_start, i + 1));
            let (close_start, after_close) =
                scan_csharp_expr_mask(bytes, i + 1, 1, depth + 1, masks)?;
            seg_start = close_start;
            i = after_close;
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

fn scan_csharp_expr_mask(
    bytes: &[u8],
    start: usize,
    close_braces: usize,
    depth: usize,
    masks: &mut Vec<(usize, usize)>,
) -> Option<(usize, usize)> {
    if depth > MAX_TEMPLATE_DEPTH {
        return None;
    }
    let mut inner_brace_depth: usize = 0;
    let mut i = start;
    while i < bytes.len() {
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            let end = line_end(bytes, i);
            masks.push((i, end));
            i = end;
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let end = try_skip_block_comment_for_mode(bytes, i, LexerMode::CSharp)?;
            masks.push((i, end));
            i = end;
            continue;
        }
        match scan_csharp_string_at(bytes, i, depth, masks) {
            CSharpScan::Closed(end) => {
                i = end;
                continue;
            }
            CSharpScan::Unclosed(_) => return None,
            CSharpScan::NotString => {}
        }
        if bytes[i] == b'{' {
            inner_brace_depth += 1;
            i += 1;
        } else if bytes[i] == b'}' {
            if inner_brace_depth > 0 {
                inner_brace_depth -= 1;
                i += 1;
            } else if (0..close_braces).all(|off| bytes.get(i + off) == Some(&b'}')) {
                return Some((i, i + close_braces));
            } else {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    None
}

fn mask_generic(bytes: &[u8], out: &mut [u8]) -> Option<u32> {
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            let end = line_end(bytes, i);
            mask_range(out, i, end);
            i = end;
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            if let Some(end) = try_skip_block_comment_for_mode(bytes, i, LexerMode::Generic) {
                mask_range(out, i, end);
                i = end;
            } else {
                return Some(line_number_at(bytes, i));
            }
            continue;
        }
        if bytes[i] == b'#' && !is_generic_rust_attr_hash(bytes, i) {
            let end = line_end(bytes, i);
            mask_range(out, i, end);
            i = end;
            continue;
        }
        if matches!(bytes[i], b'"' | b'\'') {
            if let Some(end) = find_single_line_escaped_quote_end(bytes, i, bytes[i]) {
                mask_range(out, i, end);
                i = end;
            } else {
                i += 1;
            }
            continue;
        }
        i += 1;
    }
    None
}

fn is_generic_rust_attr_hash(bytes: &[u8], hash_idx: usize) -> bool {
    let mut j = skip_inline_ws_and_block_comments(bytes, hash_idx + 1);
    if bytes.get(j) == Some(&b'[') {
        return true;
    }
    if bytes.get(j) == Some(&b'!') {
        j = skip_inline_ws_and_block_comments(bytes, j + 1);
        return bytes.get(j) == Some(&b'[');
    }
    false
}

fn skip_inline_ws_and_block_comments(bytes: &[u8], mut j: usize) -> usize {
    while j < bytes.len() {
        if matches!(bytes[j], b' ' | b'\t') {
            j += 1;
        } else if bytes[j] == b'/'
            && bytes.get(j + 1) == Some(&b'*')
            && let Some(end) = try_skip_block_comment_for_mode(bytes, j, LexerMode::Generic)
            && !bytes[j..end].contains(&b'\n')
        {
            j = end;
        } else {
            break;
        }
    }
    j
}
