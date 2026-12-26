//! Python literal/comment masker (including f-string interpolations) for `test_tamper`.

use crate::guards::suppressions::lexer::MAX_TEMPLATE_DEPTH;

use super::{
    SingleLineQuoteMode, apply_masks, find_single_line_escaped_quote_end, line_end, mask_range,
};

pub(super) fn mask_python(bytes: &[u8], out: &mut [u8]) {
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
    let quote_mode = if is_raw {
        SingleLineQuoteMode::Strict
    } else {
        SingleLineQuoteMode::Python
    };
    let end = if triple {
        find_python_triple_end(bytes, quote_idx, quote)?
    } else {
        find_single_line_escaped_quote_end(bytes, quote_idx, quote, quote_mode)?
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
        if !triple && matches!(bytes[i], b'\n' | b'\r') {
            return None;
        }
        if bytes[i] == b'\\' {
            if !is_raw && bytes.get(i + 1) == Some(&b'\r') && bytes.get(i + 2) == Some(&b'\n') {
                i += 3;
                continue;
            }
            if bytes.get(i + 1).is_some_and(|&next| {
                if is_raw {
                    next == b'\\' || next == quote
                } else {
                    !matches!(next, b'{' | b'}')
                }
            }) {
                i += 2;
                continue;
            }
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
            if !triple && matches!(bytes[i], b'\n' | b'\r') {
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
