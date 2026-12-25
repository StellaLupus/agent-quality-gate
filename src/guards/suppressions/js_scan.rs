//! JS/TS/JSX comment and template-literal scanner (shared between `comments.rs` and `lexer.rs`).

use super::comments::{CommentKind, CommentRegion, push_unique_region};
use super::lexer::{
    JsParenTracker, LexerMode, MAX_TEMPLATE_DEPTH, is_preceding_js_expr_keyword,
    skip_js_non_template_literal_with_state, skip_ws_and_block_comments,
    try_skip_block_comment_for_mode,
};

#[derive(Debug, Clone, Copy)]
enum JsxFrame<'a> {
    Text(&'a str),
    Expr { brace_depth: usize },
}

struct JsxOpenTag<'a> {
    next_idx: usize,
    enters_text: bool,
    tag_name: &'a str,
    ambiguous_generic: bool,
}

/// Extracts `//` and `/* ... */` comment regions for JS/TS (and optionally JSX/TSX),
/// including comments inside template-literal `${ ... }` expressions and JSX tags.
pub(super) fn extract_js_comment_regions(line: &str, allow_jsx: bool) -> Vec<CommentRegion<'_>> {
    let mut regions = Vec::new();
    let bytes = line.as_bytes();
    let mut paren_tracker = JsParenTracker::default();
    let mut jsx_stack: Vec<JsxFrame<'_>> = Vec::new();
    let mut need_plain_fallback = false;
    let mut i = 0;

    while i < bytes.len() {
        if matches!(jsx_stack.last(), Some(JsxFrame::Text(_))) {
            i = step_jsx_text(
                line,
                i,
                0,
                &mut jsx_stack,
                &mut regions,
                &mut need_plain_fallback,
            );
            continue;
        }
        let b = bytes[i];
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            push_slash_slash(&mut regions, line, i);
            break;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i = push_block_comment(&mut regions, line, i);
            continue;
        }
        if b == b'`' {
            i = scan_js_template_literal(line, i, 0, allow_jsx, Some(&mut regions))
                .unwrap_or(i + 1);
            continue;
        }
        if allow_jsx
            && b == b'<'
            && let Some(tag) = try_scan_jsx_open_tag(line, i, 0, Some(&mut regions))
        {
            if tag.enters_text {
                jsx_stack.push(JsxFrame::Text(tag.tag_name));
            }
            need_plain_fallback |= tag.ambiguous_generic;
            i = tag.next_idx;
            continue;
        }
        if let Some(next) =
            skip_js_non_template_literal_with_state(bytes, i, b, Some(&paren_tracker))
        {
            i = next;
            continue;
        }
        paren_tracker.observe_byte(bytes, i);
        update_jsx_expr_braces(b, &mut jsx_stack);
        i += 1;
    }

    // Fail-closed: if an unclosed JSX tag or ambiguous TS generic `<T>(` was seen,
    // merge plain JS/TS regions so trailing `//` / `/* */` comments are never blinded.
    if allow_jsx
        && (need_plain_fallback || jsx_stack.iter().any(|f| matches!(f, JsxFrame::Text(_))))
    {
        for region in extract_js_comment_regions(line, false) {
            push_unique_region(&mut regions, region);
        }
        regions.sort_by_key(|r| (r.start, r.end));
    }

    regions
}

/// Skips a JS/TS template literal `` `...${...}...` `` without collecting comments.
pub(super) fn skip_js_template_literal(bytes: &[u8], start: usize) -> Option<usize> {
    let text = std::str::from_utf8(bytes).ok()?;
    scan_js_template_literal(text, start, 0, false, None)
}

fn push_slash_slash<'a>(regions: &mut Vec<CommentRegion<'a>>, line: &'a str, start: usize) {
    push_unique_region(
        regions,
        CommentRegion {
            kind: CommentKind::SlashSlash,
            raw: &line[start..],
            start,
            end: line.len(),
        },
    );
}

fn push_block_comment<'a>(
    regions: &mut Vec<CommentRegion<'a>>,
    line: &'a str,
    start: usize,
) -> usize {
    let end = try_skip_block_comment_for_mode(line.as_bytes(), start, LexerMode::JsTs)
        .unwrap_or(line.len());
    push_unique_region(
        regions,
        CommentRegion {
            kind: CommentKind::Block,
            raw: &line[start..end],
            start,
            end,
        },
    );
    end
}

fn step_jsx_text<'a>(
    line: &'a str,
    idx: usize,
    depth: usize,
    jsx_stack: &mut Vec<JsxFrame<'a>>,
    regions: &mut Vec<CommentRegion<'a>>,
    need_plain_fallback: &mut bool,
) -> usize {
    let bytes = line.as_bytes();
    if bytes[idx] == b'{' {
        jsx_stack.push(JsxFrame::Expr { brace_depth: 1 });
        return idx + 1;
    }
    if bytes[idx] == b'<' {
        if bytes.get(idx + 1) == Some(&b'/')
            && let Some((next, close_name)) = try_skip_jsx_close_tag(line, idx)
        {
            if matches!(jsx_stack.last(), Some(JsxFrame::Text(open_name)) if *open_name == close_name)
            {
                jsx_stack.pop();
            }
            return next;
        }
        if depth >= MAX_TEMPLATE_DEPTH {
            *need_plain_fallback = true;
            return idx + 1;
        }
        if let Some(tag) = try_scan_jsx_open_tag(line, idx, depth + 1, Some(regions)) {
            if tag.enters_text {
                jsx_stack.push(JsxFrame::Text(tag.tag_name));
            }
            *need_plain_fallback |= tag.ambiguous_generic;
            return tag.next_idx;
        }
    }
    idx + 1
}

fn update_jsx_expr_braces(b: u8, jsx_stack: &mut Vec<JsxFrame<'_>>) {
    if let Some(JsxFrame::Expr { brace_depth }) = jsx_stack.last_mut() {
        match b {
            b'{' => *brace_depth += 1,
            b'}' => {
                *brace_depth -= 1;
                if *brace_depth == 0 {
                    jsx_stack.pop();
                }
            }
            _ => {}
        }
    }
}

fn try_scan_jsx_open_tag<'a>(
    line: &'a str,
    idx: usize,
    depth: usize,
    mut regions: Option<&mut Vec<CommentRegion<'a>>>,
) -> Option<JsxOpenTag<'a>> {
    if depth > MAX_TEMPLATE_DEPTH {
        return None;
    }
    let bytes = line.as_bytes();
    if bytes.get(idx) != Some(&b'<') || !is_jsx_open_context(bytes, idx) {
        return None;
    }
    if bytes.get(idx + 1) == Some(&b'>') {
        return Some(JsxOpenTag {
            next_idx: idx + 2,
            enters_text: true,
            tag_name: "",
            ambiguous_generic: false,
        });
    }
    let name_start = *bytes.get(idx + 1)?;
    if !name_start.is_ascii_alphabetic() && name_start != b'_' {
        return None;
    }
    let mut i = idx + 2;
    while bytes
        .get(i)
        .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
    {
        i += 1;
    }
    let tag_name = &line[idx + 1..i];

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            if let Some(out) = regions.as_deref_mut() {
                push_slash_slash(out, line, i);
            }
            return Some(JsxOpenTag {
                next_idx: line.len(),
                enters_text: false,
                tag_name,
                ambiguous_generic: false,
            });
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i = match regions.as_deref_mut() {
                Some(out) => push_block_comment(out, line, i),
                None => {
                    try_skip_block_comment_for_mode(bytes, i, LexerMode::JsTs).unwrap_or(line.len())
                }
            };
            continue;
        }
        if b == b'>' {
            return Some(JsxOpenTag {
                next_idx: i + 1,
                enters_text: true,
                tag_name,
                ambiguous_generic: next_non_ws_is_lparen(bytes, i + 1),
            });
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'>') {
            return Some(JsxOpenTag {
                next_idx: i + 2,
                enters_text: false,
                tag_name,
                ambiguous_generic: false,
            });
        }
        if b == b'{' {
            i = scan_js_brace_expr(line, i + 1, depth + 1, true, regions.as_deref_mut())?;
            continue;
        }
        if b == b'"' || b == b'\'' {
            i = skip_js_non_template_literal_with_state(bytes, i, b, None)?;
            continue;
        }
        if matches!(b, b';' | b'<' | b',') {
            return None;
        }
        i += 1;
    }
    None
}

fn next_non_ws_is_lparen(bytes: &[u8], i: usize) -> bool {
    let after = skip_ws_and_block_comments(bytes, i, LexerMode::JsTs);
    bytes.get(after) == Some(&b'(')
        || (bytes.get(after) == Some(&b'/') && bytes.get(after + 1) == Some(&b'*'))
}

fn is_jsx_open_context(bytes: &[u8], idx: usize) -> bool {
    let mut j = idx;
    while j > 0 && bytes[j - 1].is_ascii_whitespace() {
        j -= 1;
    }
    if j == 0 {
        return true;
    }
    let prev = bytes[j - 1];
    if matches!(
        prev,
        b'=' | b'(' | b'[' | b'{' | b',' | b';' | b':' | b'?' | b'!' | b'&' | b'|' | b'>'
    ) {
        return true;
    }
    is_preceding_js_expr_keyword(bytes, j)
}

fn try_skip_jsx_close_tag(line: &str, idx: usize) -> Option<(usize, &str)> {
    let bytes = line.as_bytes();
    if bytes.get(idx) != Some(&b'<') || bytes.get(idx + 1) != Some(&b'/') {
        return None;
    }
    let mut i = idx + 2;
    while i < bytes.len() {
        if bytes[i] == b'>' {
            let name = line[idx + 2..i].trim();
            return Some((i + 1, name));
        }
        if !bytes[i].is_ascii_alphanumeric()
            && !bytes[i].is_ascii_whitespace()
            && !matches!(bytes[i], b'_' | b'-' | b'.' | b':')
        {
            return None;
        }
        i += 1;
    }
    None
}

fn scan_js_template_literal<'a>(
    line: &'a str,
    start: usize,
    depth: usize,
    allow_jsx: bool,
    mut regions: Option<&mut Vec<CommentRegion<'a>>>,
) -> Option<usize> {
    if depth > MAX_TEMPLATE_DEPTH {
        return None;
    }
    let bytes = line.as_bytes();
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
            i = scan_js_brace_expr(line, i + 2, depth + 1, allow_jsx, regions.as_deref_mut())?;
            continue;
        }
        i += 1;
    }
    None
}

fn scan_js_brace_expr<'a>(
    line: &'a str,
    start: usize,
    depth: usize,
    allow_jsx: bool,
    mut regions: Option<&mut Vec<CommentRegion<'a>>>,
) -> Option<usize> {
    if depth > MAX_TEMPLATE_DEPTH {
        return None;
    }
    let bytes = line.as_bytes();
    let mut paren_tracker = JsParenTracker::default();
    let mut jsx_stack: Vec<JsxFrame<'_>> = Vec::new();
    let mut need_plain_fallback = false;
    let mut brace_depth: usize = 1;
    let mut i = start;

    while i < bytes.len() {
        if matches!(jsx_stack.last(), Some(JsxFrame::Text(_))) {
            i = step_jsx_text_opt(
                line,
                i,
                depth,
                &mut jsx_stack,
                regions.as_deref_mut(),
                &mut need_plain_fallback,
            );
            continue;
        }
        let b = bytes[i];
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            if let Some(out) = regions.as_deref_mut() {
                push_slash_slash(out, line, i);
            }
            return Some(line.len());
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i = skip_or_push_block_comment(line, i, regions.as_deref_mut());
            continue;
        }
        if b == b'`' {
            i = scan_js_template_literal(line, i, depth, allow_jsx, regions.as_deref_mut())?;
            continue;
        }
        if allow_jsx
            && b == b'<'
            && let Some(tag) = try_scan_jsx_open_tag(line, i, depth + 1, regions.as_deref_mut())
        {
            if tag.enters_text {
                jsx_stack.push(JsxFrame::Text(tag.tag_name));
            }
            need_plain_fallback |= tag.ambiguous_generic;
            i = tag.next_idx;
            continue;
        }
        if let Some(next) =
            skip_js_non_template_literal_with_state(bytes, i, b, Some(&paren_tracker))
        {
            i = next;
            continue;
        }
        paren_tracker.observe_byte(bytes, i);
        if matches!(jsx_stack.last(), Some(JsxFrame::Expr { .. })) {
            update_jsx_expr_braces(b, &mut jsx_stack);
            i += 1;
            continue;
        }
        match b {
            b'{' => brace_depth += 1,
            b'}' => {
                brace_depth -= 1;
                if brace_depth == 0 {
                    if allow_jsx
                        && (need_plain_fallback || has_open_jsx_text(&jsx_stack))
                        && let Some(out) = regions.as_deref_mut()
                    {
                        let _ = scan_js_brace_expr(line, start, depth + 1, false, Some(out));
                    }
                    return Some(i + 1);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn step_jsx_text_opt<'a>(
    line: &'a str,
    idx: usize,
    depth: usize,
    jsx_stack: &mut Vec<JsxFrame<'a>>,
    regions: Option<&mut Vec<CommentRegion<'a>>>,
    need_plain_fallback: &mut bool,
) -> usize {
    let mut local = Vec::new();
    let next = step_jsx_text(line, idx, depth, jsx_stack, &mut local, need_plain_fallback);
    if let Some(out) = regions {
        for r in local {
            push_unique_region(out, r);
        }
    }
    next
}

fn skip_or_push_block_comment<'a>(
    line: &'a str,
    start: usize,
    regions: Option<&mut Vec<CommentRegion<'a>>>,
) -> usize {
    match regions {
        Some(out) => push_block_comment(out, line, start),
        None => try_skip_block_comment_for_mode(line.as_bytes(), start, LexerMode::JsTs)
            .unwrap_or(line.len()),
    }
}

fn has_open_jsx_text(jsx_stack: &[JsxFrame<'_>]) -> bool {
    jsx_stack.iter().any(|f| matches!(f, JsxFrame::Text(_)))
}
