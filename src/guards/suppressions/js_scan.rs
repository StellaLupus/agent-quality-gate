//! JS/TS/JSX comment and template-literal scanner (shared between `comments.rs` and `lexer.rs`).

use super::comments::{CommentKind, CommentRegion, push_unique_region};
use super::lexer::{
    JsLiteralOpts, JsLiteralSkip, JsParenTracker, LexerMode, MAX_TEMPLATE_DEPTH,
    is_preceding_js_expr_keyword, skip_js_non_template_literal_with_state, skip_until_byte,
    skip_ws_and_block_comments, try_skip_block_comment_for_mode,
};

const MAX_AMBIGUOUS_SLASH_BRANCHES: usize = 8;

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

#[derive(Default, Clone, Copy)]
struct JsFallbackFlags {
    need_plain: bool,
    need_div: bool,
}

#[derive(Default, Clone)]
struct JsScanState<'a> {
    paren_tracker: JsParenTracker,
    jsx_stack: Vec<JsxFrame<'a>>,
    flags: JsFallbackFlags,
}

struct JsScanSink<'a, 'b> {
    branch_budget: &'b mut usize,
    regions: Option<&'b mut Vec<CommentRegion<'a>>>,
}

impl<'a> JsScanSink<'a, '_> {
    fn reborrow(&mut self) -> JsScanSink<'a, '_> {
        JsScanSink {
            branch_budget: self.branch_budget,
            regions: self.regions.as_deref_mut(),
        }
    }
}

/// Extracts `//` and `/* ... */` comment regions for JS/TS (and optionally JSX/TSX),
/// including comments inside template-literal `${ ... }` expressions and JSX tags.
pub(super) fn extract_js_comment_regions(line: &str, allow_jsx: bool) -> Vec<CommentRegion<'_>> {
    extract_js_comment_regions_with_opts(
        line,
        JsLiteralOpts {
            allow_jsx,
            regex_after_brace: true,
        },
    )
}

fn extract_js_comment_regions_with_opts(line: &str, opts: JsLiteralOpts) -> Vec<CommentRegion<'_>> {
    let mut regions = Vec::new();
    let mut st = JsScanState::default();
    let mut branch_budget = MAX_AMBIGUOUS_SLASH_BRANCHES;
    scan_js_comment_regions_from(line, 0, opts, &mut st, &mut branch_budget, &mut regions);
    st.flags.need_plain |= has_open_jsx_text(&st.jsx_stack);
    merge_js_fallback_regions(line, opts, st.flags, &mut regions);
    regions.sort_by_key(|r| (r.start, r.end));
    regions
}

fn scan_js_comment_regions_from<'a>(
    line: &'a str,
    start: usize,
    opts: JsLiteralOpts,
    st: &mut JsScanState<'a>,
    branch_budget: &mut usize,
    regions: &mut Vec<CommentRegion<'a>>,
) {
    let bytes = line.as_bytes();
    let mut i = start;

    while i < bytes.len() {
        if matches!(st.jsx_stack.last(), Some(JsxFrame::Text(_))) {
            i = step_jsx_text(line, i, 0, opts, st, branch_budget, regions);
            continue;
        }
        let b = bytes[i];
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            push_slash_slash(regions, line, i);
            break;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i = push_block_comment(regions, line, i);
            continue;
        }
        if b == b'`' {
            let sink = JsScanSink {
                branch_budget,
                regions: Some(regions),
            };
            i = scan_js_template_literal(line, i, 0, opts, &mut st.flags, sink).unwrap_or(i + 1);
            st.paren_tracker.observe_token_end(i);
            continue;
        }
        if opts.allow_jsx && b == b'<' {
            let sink = JsScanSink {
                branch_budget,
                regions: Some(regions),
            };
            if let Some(next) = try_enter_jsx_open(line, i, 0, opts, st, sink) {
                i = next;
                continue;
            }
        }
        match skip_js_non_template_literal_with_state(bytes, i, b, Some(&st.paren_tracker), opts) {
            JsLiteralSkip::Skipped { next, after_brace } => {
                if after_brace {
                    fork_ambiguous_div_branch(line, i, opts, st, branch_budget, regions);
                }
                i = next;
                st.paren_tracker.observe_token_end(i);
                continue;
            }
            JsLiteralSkip::JsxApostrophe => st.flags.need_plain = true,
            JsLiteralSkip::None => {}
        }
        if let Some(next) = try_observe_inc_dec(bytes, i, &mut st.paren_tracker) {
            i = next;
            continue;
        }
        st.paren_tracker.observe_byte(bytes, i);
        update_jsx_expr_braces(b, &mut st.jsx_stack);
        i += 1;
    }
}

fn fork_ambiguous_div_branch<'a>(
    line: &'a str,
    slash_idx: usize,
    opts: JsLiteralOpts,
    st: &mut JsScanState<'a>,
    branch_budget: &mut usize,
    regions: &mut Vec<CommentRegion<'a>>,
) {
    if *branch_budget == 0 {
        st.flags.need_div = true;
        return;
    }
    *branch_budget -= 1;
    let mut div_st = st.clone();
    div_st
        .paren_tracker
        .observe_byte(line.as_bytes(), slash_idx);
    scan_js_comment_regions_from(
        line,
        slash_idx + 1,
        opts,
        &mut div_st,
        branch_budget,
        regions,
    );
    st.flags.need_plain |= div_st.flags.need_plain || has_open_jsx_text(&div_st.jsx_stack);
    st.flags.need_div |= div_st.flags.need_div;
}

fn merge_js_fallback_regions<'a>(
    line: &'a str,
    opts: JsLiteralOpts,
    flags: JsFallbackFlags,
    regions: &mut Vec<CommentRegion<'a>>,
) {
    let mut merged = false;
    if opts.allow_jsx && flags.need_plain {
        let plain_opts = JsLiteralOpts {
            allow_jsx: false,
            regex_after_brace: opts.regex_after_brace,
        };
        for region in extract_js_comment_regions_with_opts(line, plain_opts) {
            push_unique_region(regions, region);
        }
        merged = true;
    }
    if opts.regex_after_brace && flags.need_div {
        let div_opts = JsLiteralOpts {
            allow_jsx: opts.allow_jsx,
            regex_after_brace: false,
        };
        for region in extract_js_comment_regions_with_opts(line, div_opts) {
            push_unique_region(regions, region);
        }
        merged = true;
    }
    if merged {
        regions.sort_by_key(|r| (r.start, r.end));
    }
}

/// Skips a JS/TS template literal `` `...${...}...` `` without collecting comments.
pub(super) fn skip_js_template_literal(bytes: &[u8], start: usize) -> Option<usize> {
    let text = std::str::from_utf8(bytes).ok()?;
    let opts = JsLiteralOpts {
        allow_jsx: false,
        regex_after_brace: true,
    };
    let mut flags = JsFallbackFlags::default();
    let mut branch_budget = MAX_AMBIGUOUS_SLASH_BRANCHES;
    let sink = JsScanSink {
        branch_budget: &mut branch_budget,
        regions: None,
    };
    scan_js_template_literal(text, start, 0, opts, &mut flags, sink)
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
    opts: JsLiteralOpts,
    st: &mut JsScanState<'a>,
    branch_budget: &mut usize,
    regions: &mut Vec<CommentRegion<'a>>,
) -> usize {
    let bytes = line.as_bytes();
    if bytes[idx] == b'{' {
        st.jsx_stack.push(JsxFrame::Expr { brace_depth: 1 });
        st.paren_tracker.push_jsx_expr_brace(idx);
        return idx + 1;
    }
    if bytes[idx] == b'<' {
        if bytes.get(idx + 1) == Some(&b'/')
            && let Some((next, close_name)) = try_skip_jsx_close_tag(line, idx)
        {
            if matches!(st.jsx_stack.last(), Some(JsxFrame::Text(open_name)) if *open_name == close_name)
            {
                st.jsx_stack.pop();
            }
            st.paren_tracker.observe_token_end(next);
            return next;
        }
        if depth >= MAX_TEMPLATE_DEPTH {
            st.flags.need_plain = true;
            return idx + 1;
        }
        let sink = JsScanSink {
            branch_budget,
            regions: Some(regions),
        };
        if let Some(tag) =
            try_scan_jsx_open_tag(line, idx, depth + 1, None, opts, &mut st.flags, sink)
        {
            if tag.enters_text {
                st.jsx_stack.push(JsxFrame::Text(tag.tag_name));
            }
            st.flags.need_plain |= tag.ambiguous_generic;
            st.paren_tracker.observe_token_end(tag.next_idx);
            return tag.next_idx;
        }
        if parse_jsx_tag_name(line, idx).is_some() {
            st.flags.need_plain = true;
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

fn parse_jsx_tag_name(line: &str, idx: usize) -> Option<(&str, usize)> {
    let bytes = line.as_bytes();
    let name_start = *bytes.get(idx + 1)?;
    if !name_start.is_ascii_alphabetic() && !matches!(name_start, b'_' | b'$') {
        return None;
    }
    let mut i = idx + 2;
    while bytes
        .get(i)
        .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$' | b'-' | b'.' | b':'))
    {
        i += 1;
    }
    Some((&line[idx + 1..i], i))
}

fn try_scan_jsx_open_tag<'a>(
    line: &'a str,
    idx: usize,
    depth: usize,
    open_tracker: Option<&JsParenTracker>,
    opts: JsLiteralOpts,
    flags: &mut JsFallbackFlags,
    mut sink: JsScanSink<'a, '_>,
) -> Option<JsxOpenTag<'a>> {
    if depth > MAX_TEMPLATE_DEPTH {
        return None;
    }
    let bytes = line.as_bytes();
    if bytes.get(idx) != Some(&b'<')
        || open_tracker.is_some_and(|tracker| !is_jsx_open_context(bytes, tracker))
    {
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
    let (tag_name, mut i) = parse_jsx_tag_name(line, idx)?;
    if bytes.get(i) == Some(&b'<') {
        i = skip_tsx_type_args(line, i, depth, flags, sink.reborrow())?;
    }

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            if let Some(out) = sink.regions.as_deref_mut() {
                push_slash_slash(out, line, i);
            }
            return Some(jsx_tag(line.len(), false, tag_name, false));
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i = skip_or_push_block_comment(line, i, sink.regions.as_deref_mut());
            continue;
        }
        if b == b'>' {
            return Some(jsx_tag(
                i + 1,
                true,
                tag_name,
                next_non_ws_is_lparen(bytes, i + 1),
            ));
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'>') {
            return Some(jsx_tag(i + 2, false, tag_name, false));
        }
        if b == b'{' {
            let expr_opts = JsLiteralOpts {
                allow_jsx: true,
                ..opts
            };
            i = scan_js_brace_expr(line, i + 1, depth + 1, expr_opts, flags, sink.reborrow())?;
            continue;
        }
        if b == b'"' || b == b'\'' {
            i = skip_until_byte(bytes, i + 1, b)?;
            continue;
        }
        if matches!(b, b';' | b'<' | b',') {
            return None;
        }
        i += 1;
    }
    None
}

const fn jsx_tag(
    next_idx: usize,
    enters_text: bool,
    tag_name: &str,
    ambiguous_generic: bool,
) -> JsxOpenTag<'_> {
    JsxOpenTag {
        next_idx,
        enters_text,
        tag_name,
        ambiguous_generic,
    }
}

fn skip_tsx_type_args<'a>(
    line: &'a str,
    open_idx: usize,
    depth: usize,
    flags: &mut JsFallbackFlags,
    mut sink: JsScanSink<'a, '_>,
) -> Option<usize> {
    if depth > MAX_TEMPLATE_DEPTH {
        return None;
    }
    let bytes = line.as_bytes();
    let mut angle_depth: usize = 1;
    let mut i = open_idx + 1;
    let str_opts = JsLiteralOpts {
        allow_jsx: false,
        regex_after_brace: false,
    };
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            if let Some(out) = sink.regions.as_deref_mut() {
                push_slash_slash(out, line, i);
            }
            return None;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i = skip_or_push_block_comment(line, i, sink.regions.as_deref_mut());
            continue;
        }
        if b == b'`' {
            i = scan_js_template_literal(line, i, depth + 1, str_opts, flags, sink.reborrow())?;
            continue;
        }
        if b == b'"' || b == b'\'' {
            let JsLiteralSkip::Skipped { next, .. } =
                skip_js_non_template_literal_with_state(bytes, i, b, None, str_opts)
            else {
                return None;
            };
            i = next;
            continue;
        }
        if b == b'<' {
            angle_depth += 1;
        } else if b == b'>' && (i == 0 || bytes[i - 1] != b'=') {
            angle_depth -= 1;
            if angle_depth == 0 {
                return Some(i + 1);
            }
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

fn is_jsx_open_context(bytes: &[u8], tracker: &JsParenTracker) -> bool {
    let j = tracker.last_sig_end();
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
    !tracker.word_after_dot() && is_preceding_js_expr_keyword(bytes, j)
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
            && !matches!(bytes[i], b'_' | b'$' | b'-' | b'.' | b':')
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
    opts: JsLiteralOpts,
    flags: &mut JsFallbackFlags,
    mut sink: JsScanSink<'a, '_>,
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
            i = scan_js_brace_expr(line, i + 2, depth + 1, opts, flags, sink.reborrow())?;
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
    opts: JsLiteralOpts,
    outer_flags: &mut JsFallbackFlags,
    mut sink: JsScanSink<'a, '_>,
) -> Option<usize> {
    if depth > MAX_TEMPLATE_DEPTH {
        return None;
    }
    let mut st = JsScanState::default();
    let result = scan_js_brace_expr_from(line, start, depth, opts, &mut st, 1, &mut sink);
    outer_flags.need_plain |= st.flags.need_plain || has_open_jsx_text(&st.jsx_stack);
    outer_flags.need_div |= st.flags.need_div;
    result
}

fn scan_js_brace_expr_from<'a>(
    line: &'a str,
    start: usize,
    depth: usize,
    opts: JsLiteralOpts,
    st: &mut JsScanState<'a>,
    mut brace_depth: usize,
    sink: &mut JsScanSink<'a, '_>,
) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut i = start;

    while i < bytes.len() {
        if matches!(st.jsx_stack.last(), Some(JsxFrame::Text(_))) {
            i = step_jsx_text_opt(line, i, depth, opts, st, sink);
            continue;
        }
        let b = bytes[i];
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            if let Some(out) = sink.regions.as_deref_mut() {
                push_slash_slash(out, line, i);
            }
            return Some(line.len());
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i = skip_or_push_block_comment(line, i, sink.regions.as_deref_mut());
            continue;
        }
        if b == b'`' {
            let next =
                scan_js_template_literal(line, i, depth, opts, &mut st.flags, sink.reborrow())?;
            i = next;
            st.paren_tracker.observe_token_end(i);
            continue;
        }
        if opts.allow_jsx
            && b == b'<'
            && let Some(next) = try_enter_jsx_open(line, i, depth + 1, opts, st, sink.reborrow())
        {
            i = next;
            continue;
        }
        match skip_js_non_template_literal_with_state(bytes, i, b, Some(&st.paren_tracker), opts) {
            JsLiteralSkip::Skipped { next, after_brace } => {
                if after_brace {
                    fork_brace_ambiguous_div_branch(line, i, depth, opts, st, brace_depth, sink);
                }
                i = next;
                st.paren_tracker.observe_token_end(i);
                continue;
            }
            JsLiteralSkip::JsxApostrophe => st.flags.need_plain = true,
            JsLiteralSkip::None => {}
        }
        if let Some(next) = try_observe_inc_dec(bytes, i, &mut st.paren_tracker) {
            i = next;
            continue;
        }
        st.paren_tracker.observe_byte(bytes, i);
        if matches!(st.jsx_stack.last(), Some(JsxFrame::Expr { .. })) {
            update_jsx_expr_braces(b, &mut st.jsx_stack);
        } else if b == b'{' {
            brace_depth += 1;
        } else if b == b'}' {
            brace_depth -= 1;
            if brace_depth == 0 {
                return Some(i + 1);
            }
        }
        i += 1;
    }
    None
}

fn fork_brace_ambiguous_div_branch<'a>(
    line: &'a str,
    slash_idx: usize,
    depth: usize,
    opts: JsLiteralOpts,
    st: &mut JsScanState<'a>,
    brace_depth: usize,
    sink: &mut JsScanSink<'a, '_>,
) {
    st.flags.need_div = true;
    if sink.regions.is_none() || *sink.branch_budget == 0 {
        return;
    }
    *sink.branch_budget -= 1;
    let mut div_st = st.clone();
    div_st
        .paren_tracker
        .observe_byte(line.as_bytes(), slash_idx);
    let _ = scan_js_brace_expr_from(
        line,
        slash_idx + 1,
        depth,
        opts,
        &mut div_st,
        brace_depth,
        sink,
    );
    st.flags.need_plain |= div_st.flags.need_plain || has_open_jsx_text(&div_st.jsx_stack);
    st.flags.need_div |= div_st.flags.need_div;
}

fn try_enter_jsx_open<'a>(
    line: &'a str,
    idx: usize,
    depth: usize,
    opts: JsLiteralOpts,
    st: &mut JsScanState<'a>,
    sink: JsScanSink<'a, '_>,
) -> Option<usize> {
    let tag = try_scan_jsx_open_tag(
        line,
        idx,
        depth,
        Some(&st.paren_tracker),
        opts,
        &mut st.flags,
        sink,
    )?;
    if tag.enters_text {
        st.jsx_stack.push(JsxFrame::Text(tag.tag_name));
    }
    st.flags.need_plain |= tag.ambiguous_generic;
    st.paren_tracker.observe_token_end(tag.next_idx);
    Some(tag.next_idx)
}

fn try_observe_inc_dec(bytes: &[u8], i: usize, tracker: &mut JsParenTracker) -> Option<usize> {
    let b = bytes[i];
    if matches!(b, b'+' | b'-') && bytes.get(i + 1) == Some(&b) {
        tracker.observe_inc_dec(i + 2);
        Some(i + 2)
    } else {
        None
    }
}

fn step_jsx_text_opt<'a>(
    line: &'a str,
    idx: usize,
    depth: usize,
    opts: JsLiteralOpts,
    st: &mut JsScanState<'a>,
    sink: &mut JsScanSink<'a, '_>,
) -> usize {
    let mut local = Vec::new();
    let next = step_jsx_text(line, idx, depth, opts, st, sink.branch_budget, &mut local);
    if let Some(out) = sink.regions.as_deref_mut() {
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
