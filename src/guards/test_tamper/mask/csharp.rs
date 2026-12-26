//! C# literal/comment masker (raw, verbatim, and interpolated strings) for `test_tamper`.

use crate::guards::suppressions::lexer::{
    LexerMode, MAX_TEMPLATE_DEPTH, skip_char_literal, try_skip_block_comment_for_mode,
};

use super::{
    SingleLineQuoteMode, apply_masks, find_single_line_escaped_quote_end, line_end, line_number_at,
    mask_range,
};

pub(super) fn mask_csharp(bytes: &[u8], out: &mut [u8]) -> Option<u32> {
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
            CSharpScan::Unclosed => return Some(line_number_at(bytes, i)),
            CSharpScan::NotString => {}
        }
        i += 1;
    }
    None
}

enum CSharpScan {
    NotString,
    Closed(usize),
    Unclosed,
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
            None => CSharpScan::Unclosed,
        };
    }
    if let Some((quote_idx, interp)) = csharp_verbatim_open(bytes, idx) {
        return match scan_csharp_verbatim_body(bytes, idx, quote_idx, interp, depth, masks) {
            Some(end) => CSharpScan::Closed(end),
            None => CSharpScan::Unclosed,
        };
    }
    if bytes[idx..].starts_with(b"$\"") {
        return match scan_csharp_interp_single(bytes, idx, depth, masks) {
            Some(end) => CSharpScan::Closed(end),
            None => CSharpScan::Unclosed,
        };
    }
    if bytes[idx] == b'"' {
        return match find_single_line_escaped_quote_end(
            bytes,
            idx,
            b'"',
            SingleLineQuoteMode::Strict,
        ) {
            Some(end) => {
                masks.push((idx, end));
                CSharpScan::Closed(end)
            }
            None => CSharpScan::Unclosed,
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
                let (close_start, after_close) = scan_csharp_expr_mask(
                    bytes,
                    i,
                    dollars,
                    CSharpInterpKind::Raw(quotes),
                    depth + 1,
                    masks,
                )?;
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
            let (close_start, after_close) = scan_csharp_expr_mask(
                bytes,
                i + 1,
                1,
                CSharpInterpKind::Verbatim,
                depth + 1,
                masks,
            )?;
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
        if matches!(bytes[i], b'\n' | b'\r') {
            return None;
        }
        if bytes[i] == b'\\' {
            if bytes
                .get(i + 1)
                .is_some_and(|&b| matches!(b, b'\n' | b'\r'))
            {
                return None;
            }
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
            let (close_start, after_close) = scan_csharp_expr_mask(
                bytes,
                i + 1,
                1,
                CSharpInterpKind::SingleLine,
                depth + 1,
                masks,
            )?;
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum CSharpInterpKind {
    Raw(usize),
    Verbatim,
    SingleLine,
}

impl CSharpInterpKind {
    const fn allow_newline(self) -> bool {
        !matches!(self, Self::SingleLine)
    }

    const fn closing_quote_run(self) -> usize {
        match self {
            Self::Raw(quotes) => quotes,
            Self::Verbatim | Self::SingleLine => 1,
        }
    }
}

fn scan_csharp_expr_mask(
    bytes: &[u8],
    start: usize,
    close_braces: usize,
    kind: CSharpInterpKind,
    depth: usize,
    masks: &mut Vec<(usize, usize)>,
) -> Option<(usize, usize)> {
    if depth > MAX_TEMPLATE_DEPTH {
        return None;
    }
    let mut inner_brace_depth: usize = 0;
    let mut paren_depth: usize = 0;
    let mut bracket_depth: usize = 0;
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
            CSharpScan::Unclosed => return None,
            CSharpScan::NotString => {}
        }
        if bytes[i] == b':' {
            if bytes.get(i + 1) == Some(&b':') {
                i += 2;
                continue;
            }
            if inner_brace_depth == 0 && paren_depth == 0 && bracket_depth == 0 {
                return scan_csharp_format_spec(bytes, i, close_braces, kind, masks);
            }
        }
        match bytes[i] {
            b'(' => paren_depth += 1,
            b')' => paren_depth = paren_depth.saturating_sub(1),
            b'[' => bracket_depth += 1,
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            b'{' => inner_brace_depth += 1,
            b'}' if inner_brace_depth > 0 => inner_brace_depth -= 1,
            b'}' if (0..close_braces).all(|off| bytes.get(i + off) == Some(&b'}')) => {
                return Some((i, i + close_braces));
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn scan_csharp_format_spec(
    bytes: &[u8],
    colon_idx: usize,
    close_braces: usize,
    kind: CSharpInterpKind,
    masks: &mut Vec<(usize, usize)>,
) -> Option<(usize, usize)> {
    let mut i = colon_idx + 1;
    while i < bytes.len() {
        if !kind.allow_newline() && matches!(bytes[i], b'\n' | b'\r') {
            return None;
        }
        if bytes[i] == b'"' {
            let run_start = i;
            while bytes.get(i) == Some(&b'"') {
                i += 1;
            }
            if i - run_start >= kind.closing_quote_run() {
                return None;
            }
            continue;
        }
        if bytes[i] == b'}' && (0..close_braces).all(|off| bytes.get(i + off) == Some(&b'}')) {
            masks.push((colon_idx, i));
            return Some((i, i + close_braces));
        }
        i += 1;
    }
    None
}
