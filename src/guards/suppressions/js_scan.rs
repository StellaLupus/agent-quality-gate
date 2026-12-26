//! JS/TS/JSX comment and template-literal scanner (shared between `comments.rs` and `lexer.rs`).

use super::comments::{CommentKind, CommentRegion, push_unique_region};
use super::lexer::{
    BangKind, BraceKind, JsLiteralOpts, JsLiteralSkip, JsParenTracker, LexerMode,
    MAX_TEMPLATE_DEPTH, bytes_have_js_line_term, is_js_ascii_whitespace, is_js_line_term_at,
    is_js_ws_char, is_preceding_js_expr_keyword, skip_js_non_template_literal_with_state,
    skip_js_ws_and_block_comments, skip_quoted_escaped, skip_until_byte, try_observe_inc_dec,
    try_skip_block_comment_for_mode,
};

const MAX_AMBIGUOUS_SLASH_BRANCHES: usize = 16;

#[derive(Debug, Clone, Copy)]
enum JsxFrame<'a> {
    Text(&'a str),
    Expr { brace_depth: usize },
}

#[derive(Clone, Copy, PartialEq, Eq)]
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
            let next = push_block_comment(regions, line, i);
            if block_comment_has_line_term(&line[i..next]) {
                st.paren_tracker.mark_line_term();
            }
            i = next;
            continue;
        }
        if b == b'`' {
            let sink = JsScanSink {
                branch_budget,
                regions: Some(regions),
            };
            let closes = scan_js_template_literal(line, i, 0, opts, &mut st.flags, sink);
            if let Some(&first) = closes.first() {
                fork_alt_comment_continuations(
                    line,
                    &closes[1..],
                    opts,
                    st,
                    branch_budget,
                    regions,
                );
                i = first;
            } else {
                i += 1;
            }
            st.paren_tracker.observe_token_end(i);
            continue;
        }
        if opts.allow_jsx
            && b == b'<'
            && let Some(next) =
                try_enter_jsx_open_comments(line, i, opts, st, branch_budget, regions)
        {
            i = next;
            continue;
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
            JsLiteralSkip::JsxApostrophe => {
                st.flags.need_plain = true;
                fork_jsx_apostrophe_string_branch(line, i, opts, st, branch_budget, regions);
            }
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
        extract_raw_js_comments_from(line, slash_idx, regions);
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
    merge_scan_flags(st, &div_st);
}

fn fork_jsx_apostrophe_string_branch<'a>(
    line: &'a str,
    quote_idx: usize,
    opts: JsLiteralOpts,
    st: &mut JsScanState<'a>,
    branch_budget: &mut usize,
    regions: &mut Vec<CommentRegion<'a>>,
) {
    let Some(str_end) = skip_quoted_escaped(line.as_bytes(), quote_idx, b'\'') else {
        return;
    };
    if *branch_budget == 0 {
        extract_raw_js_comments_from(line, quote_idx, regions);
        return;
    }
    *branch_budget -= 1;
    let mut str_st = st.clone();
    str_st.paren_tracker.observe_token_end(str_end);
    scan_js_comment_regions_from(line, str_end, opts, &mut str_st, branch_budget, regions);
    merge_scan_flags(st, &str_st);
}

fn fork_alt_comment_continuations<'a>(
    line: &'a str,
    alt_starts: &[usize],
    opts: JsLiteralOpts,
    st: &mut JsScanState<'a>,
    branch_budget: &mut usize,
    regions: &mut Vec<CommentRegion<'a>>,
) {
    let mut sink = JsScanSink {
        branch_budget,
        regions: Some(regions),
    };
    for_each_alt_item(
        line,
        alt_starts,
        |idx| idx,
        &mut sink,
        |alt, s| {
            if let Some(out) = s.regions.as_deref_mut() {
                let mut alt_st = st.clone();
                alt_st.paren_tracker.observe_token_end(alt);
                scan_js_comment_regions_from(line, alt, opts, &mut alt_st, s.branch_budget, out);
                merge_scan_flags(st, &alt_st);
            }
        },
    );
}

fn for_each_alt_item<'a, T: Copy>(
    line: &'a str,
    items: &[T],
    start_of: impl Fn(T) -> usize,
    sink: &mut JsScanSink<'a, '_>,
    mut run: impl FnMut(T, &mut JsScanSink<'a, '_>),
) {
    if sink.regions.is_none() {
        return;
    }
    for (idx, &item) in items.iter().enumerate() {
        if *sink.branch_budget == 0 {
            let min_start = items[idx..]
                .iter()
                .map(|&it| start_of(it))
                .min()
                .unwrap_or_else(|| start_of(item));
            if let Some(out) = sink.regions.as_deref_mut() {
                extract_raw_js_comments_from(line, min_start, out);
            }
            return;
        }
        *sink.branch_budget -= 1;
        run(item, sink);
    }
}

fn merge_scan_flags(dst: &mut JsScanState<'_>, src: &JsScanState<'_>) {
    dst.flags.need_plain |= src.flags.need_plain || has_open_jsx_text(&src.jsx_stack);
    dst.flags.need_div |= src.flags.need_div;
}

fn extract_raw_js_comments_from<'a>(
    line: &'a str,
    start_idx: usize,
    regions: &mut Vec<CommentRegion<'a>>,
) {
    let bytes = line.as_bytes();
    let mut i = start_idx;
    let mut cached_close: Option<usize> = None;
    let mut no_more_close = false;
    while i + 1 < bytes.len() {
        if bytes[i] == b'/' && bytes[i + 1] == b'/' {
            push_slash_slash(regions, line, i);
            i += 2;
        } else if bytes[i] == b'/' && bytes[i + 1] == b'*' {
            if !no_more_close && cached_close.is_none_or(|c| c < i + 4) {
                cached_close = try_skip_block_comment_for_mode(bytes, i, LexerMode::JsTs);
                if cached_close.is_none() {
                    no_more_close = true;
                }
            }
            let end = cached_close.unwrap_or(line.len());
            push_unique_region(
                regions,
                CommentRegion {
                    kind: CommentKind::Block,
                    raw: &line[i..end],
                    start: i,
                    end,
                },
            );
            i += 2;
        } else {
            i += 1;
        }
    }
}

fn push_unique_index(out: &mut Vec<usize>, idx: usize) {
    if !out.contains(&idx) {
        out.push(idx);
    }
}

fn merge_unique_indices(out: &mut Vec<usize>, extra: Vec<usize>) {
    for idx in extra {
        push_unique_index(out, idx);
    }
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
    // Invariant: `regions: None` disables all alt-branch forks in `for_each_alt_item`
    // and brace-fork helpers, so `scan_js_template_literal` yields at most one close index.
    scan_js_template_literal(text, start, 0, opts, &mut flags, sink)
        .into_iter()
        .next()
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
    if let Some(next) = try_step_jsx_text_common(line, idx, depth, st, Some(regions)) {
        return next;
    }
    let mut sink = JsScanSink {
        branch_budget,
        regions: Some(regions),
    };
    let tags = try_scan_jsx_open_tag(
        line,
        idx,
        depth + 1,
        JsxOpenCtx::Yes,
        opts,
        &mut st.flags,
        sink.reborrow(),
    );
    if let Some(&first) = tags.first() {
        fork_alt_jsx_tag_comments(line, &tags[1..], opts, st, &mut sink);
        return apply_jsx_open_tag(first, st);
    }
    if is_failed_jsx_open_after_lt(line, idx) {
        st.flags.need_plain = true;
    }
    idx + 1
}

fn is_failed_jsx_open_after_lt(line: &str, idx: usize) -> bool {
    let JsxTrivia::Continue(i) = skip_jsx_trivia(line, idx + 1, None) else {
        return true;
    };
    is_jsx_open_ident_start(line, i)
}

fn try_step_jsx_text_common<'a>(
    line: &'a str,
    idx: usize,
    depth: usize,
    st: &mut JsScanState<'a>,
    regions: Option<&mut Vec<CommentRegion<'a>>>,
) -> Option<usize> {
    let bytes = line.as_bytes();
    if bytes[idx] == b'{' {
        st.jsx_stack.push(JsxFrame::Expr { brace_depth: 1 });
        st.paren_tracker.push_jsx_expr_brace(idx);
        return Some(idx + 1);
    }
    if bytes[idx] != b'<' {
        return Some(idx + 1);
    }
    if bytes.get(idx + 1) == Some(&b'/') {
        match try_skip_jsx_close_tag(line, idx, regions) {
            JsxCloseTag::Closed(close_name, next) => {
                if matches!(st.jsx_stack.last(), Some(JsxFrame::Text(open_name)) if jsx_tag_names_match(open_name, close_name))
                {
                    st.jsx_stack.pop();
                } else {
                    st.flags.need_plain = true;
                }
                st.paren_tracker.observe_token_end(next);
                return Some(next);
            }
            JsxCloseTag::EolComment => {
                st.flags.need_plain = true;
                return Some(line.len());
            }
            JsxCloseTag::NotClose => {
                st.flags.need_plain = true;
            }
        }
    }
    if depth >= MAX_TEMPLATE_DEPTH {
        st.flags.need_plain = true;
        return Some(idx + 1);
    }
    None
}

fn apply_jsx_open_tag<'a>(tag: JsxOpenTag<'a>, st: &mut JsScanState<'a>) -> usize {
    if tag.enters_text {
        st.jsx_stack.push(JsxFrame::Text(tag.tag_name));
    }
    st.flags.need_plain |= tag.ambiguous_generic;
    st.paren_tracker.observe_token_end(tag.next_idx);
    tag.next_idx
}

fn push_unique_jsx_tag<'a>(out: &mut Vec<JsxOpenTag<'a>>, tag: JsxOpenTag<'a>) {
    if !out.contains(&tag) {
        out.push(tag);
    }
}

fn fork_alt_jsx_tag_comments<'a>(
    line: &'a str,
    alt_tags: &[JsxOpenTag<'a>],
    opts: JsLiteralOpts,
    st: &mut JsScanState<'a>,
    sink: &mut JsScanSink<'a, '_>,
) {
    for_each_alt_item(
        line,
        alt_tags,
        |t| t.next_idx,
        sink,
        |tag, s| {
            if let Some(out) = s.regions.as_deref_mut() {
                let mut alt_st = st.clone();
                let next = apply_jsx_open_tag(tag, &mut alt_st);
                scan_js_comment_regions_from(line, next, opts, &mut alt_st, s.branch_budget, out);
                merge_scan_flags(st, &alt_st);
            }
        },
    );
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

pub(crate) fn is_jsx_open_ident_start(line: &str, i: usize) -> bool {
    let Some(&b) = line.as_bytes().get(i) else {
        return false;
    };
    if b.is_ascii_alphabetic() || matches!(b, b'_' | b'$') {
        return true;
    }
    b >= 0x80
        && line.is_char_boundary(i)
        && line[i..]
            .chars()
            .next()
            .is_some_and(|ch| !is_js_ws_char(ch))
}

fn try_scan_jsx_open_tag<'a>(
    line: &'a str,
    idx: usize,
    depth: usize,
    open_ctx: JsxOpenCtx,
    opts: JsLiteralOpts,
    flags: &mut JsFallbackFlags,
    mut sink: JsScanSink<'a, '_>,
) -> Vec<JsxOpenTag<'a>> {
    if depth > MAX_TEMPLATE_DEPTH || open_ctx == JsxOpenCtx::No {
        return Vec::new();
    }
    let bytes = line.as_bytes();
    if bytes.get(idx) != Some(&b'<') {
        return Vec::new();
    }
    if open_ctx == JsxOpenCtx::Ambiguous {
        flags.need_plain = true;
    }
    let JsxTrivia::Continue(name_start) =
        skip_jsx_trivia(line, idx + 1, sink.regions.as_deref_mut())
    else {
        return vec![jsx_tag(line.len(), false, "", false)];
    };
    if bytes.get(name_start) == Some(&b'>') {
        return vec![jsx_tag(name_start + 1, true, "", false)];
    }
    if !is_jsx_open_ident_start(line, name_start) {
        return Vec::new();
    }
    let (tag_name, mut i) =
        match scan_jsx_member_name(line, name_start, sink.regions.as_deref_mut()) {
            JsxMemberName::Parsed { raw, after_trivia } => (raw, after_trivia),
            JsxMemberName::EolComment => return vec![jsx_tag(line.len(), false, "", false)],
            JsxMemberName::Invalid => return Vec::new(),
        };
    if bytes.get(i) == Some(&b'<') {
        let Some(after_args) = skip_tsx_type_args(line, i, depth, flags, sink.reborrow()) else {
            return Vec::new();
        };
        i = after_args;
    }
    let mut tags = Vec::new();
    let tag_ctx = JsxTagCtx {
        tag_name,
        depth,
        opts,
    };
    scan_jsx_open_tag_from(line, i, tag_ctx, flags, sink, &mut tags);
    tags
}

#[derive(Clone, Copy)]
struct JsxTagCtx<'a> {
    tag_name: &'a str,
    depth: usize,
    opts: JsLiteralOpts,
}

fn scan_jsx_open_tag_from<'a>(
    line: &'a str,
    start_i: usize,
    ctx: JsxTagCtx<'a>,
    flags: &mut JsFallbackFlags,
    mut sink: JsScanSink<'a, '_>,
    tags: &mut Vec<JsxOpenTag<'a>>,
) {
    let bytes = line.as_bytes();
    let mut i = start_i;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            if let Some(out) = sink.regions.as_deref_mut() {
                push_slash_slash(out, line, i);
            }
            push_unique_jsx_tag(tags, jsx_tag(line.len(), false, ctx.tag_name, false));
            return;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i = skip_or_push_block_comment(line, i, sink.regions.as_deref_mut());
            continue;
        }
        if b == b'>' {
            let tag = jsx_tag(
                i + 1,
                true,
                ctx.tag_name,
                next_non_ws_is_lparen(bytes, i + 1),
            );
            push_unique_jsx_tag(tags, tag);
            return;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'>') {
            push_unique_jsx_tag(tags, jsx_tag(i + 2, false, ctx.tag_name, false));
            return;
        }
        if b == b'{' {
            let expr_opts = JsLiteralOpts {
                allow_jsx: true,
                ..ctx.opts
            };
            let closes = scan_js_brace_expr(
                line,
                i + 1,
                ctx.depth + 1,
                expr_opts,
                flags,
                sink.reborrow(),
            );
            let Some(&first) = closes.first() else {
                return;
            };
            for_each_alt_item(
                line,
                &closes[1..],
                |c| c,
                &mut sink,
                |alt, s| {
                    scan_jsx_open_tag_from(line, alt, ctx, flags, s.reborrow(), tags);
                },
            );
            i = first;
            continue;
        }
        if b == b'"' || b == b'\'' {
            let Some(next) = skip_until_byte(bytes, i + 1, b) else {
                return;
            };
            i = next;
            continue;
        }
        if matches!(b, b';' | b'<' | b',') {
            return;
        }
        if b >= 0x80
            && line.is_char_boundary(i)
            && let Some(ch) = line[i..].chars().next()
        {
            i += ch.len_utf8();
            continue;
        }
        i += 1;
    }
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
            // Invariant: `str_opts` (`allow_jsx: false, regex_after_brace: false`) disables
            // both ambiguous-div and JSX-apostrophe branching, so at most one close index is produced.
            i = scan_js_template_literal(line, i, depth + 1, str_opts, flags, sink.reborrow())
                .into_iter()
                .next()?;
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
    let after = skip_js_ws_and_block_comments(bytes, i);
    bytes.get(after) == Some(&b'(')
        || (bytes.get(after) == Some(&b'/') && matches!(bytes.get(after + 1), Some(b'*' | b'/')))
        || (after == bytes.len()
            && bytes
                .get(i..after)
                .is_some_and(|s| s.windows(2).any(|w| w == b"/*")))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum JsxOpenCtx {
    No,
    Yes,
    Ambiguous,
}

fn is_jsx_open_context(bytes: &[u8], idx: usize, tracker: &JsParenTracker) -> JsxOpenCtx {
    let j = tracker.last_sig_end();
    if j == 0 {
        return JsxOpenCtx::Yes;
    }
    if tracker.saw_line_term() {
        return JsxOpenCtx::Ambiguous;
    }
    classify_jsx_open_after_sig(bytes, idx, j, tracker)
}

pub(crate) fn is_jsx_open_context_multiline(
    bytes: &[u8],
    idx: usize,
    tracker: &JsParenTracker,
) -> JsxOpenCtx {
    let j = tracker.last_sig_end();
    if j == 0 {
        return JsxOpenCtx::Yes;
    }
    let ctx = classify_jsx_open_after_sig(bytes, idx, j, tracker);
    if tracker.saw_line_term() {
        if ctx == JsxOpenCtx::Yes {
            JsxOpenCtx::Yes
        } else {
            JsxOpenCtx::Ambiguous
        }
    } else {
        ctx
    }
}

fn classify_jsx_open_after_sig(
    bytes: &[u8],
    idx: usize,
    j: usize,
    tracker: &JsParenTracker,
) -> JsxOpenCtx {
    let prev = bytes[j - 1];
    if prev == b'<' && j == idx && (j < 2 || bytes[j - 2] != b'<') {
        return JsxOpenCtx::No;
    }
    if prev == b'/' {
        return if tracker.is_div_slash(j - 1) {
            JsxOpenCtx::Yes
        } else {
            JsxOpenCtx::No
        };
    }
    if prev == b'!' {
        return match tracker.bang_kind(j - 1) {
            Some(BangKind::Prefix) => JsxOpenCtx::Yes,
            Some(BangKind::Postfix) => JsxOpenCtx::No,
            Some(BangKind::Ambiguous) | None => JsxOpenCtx::Ambiguous,
        };
    }
    if prev == b'}' {
        return match tracker.close_brace_kind(j - 1) {
            Some(BraceKind::Block) => JsxOpenCtx::Yes,
            Some(BraceKind::Object) => JsxOpenCtx::No,
            Some(BraceKind::Ambiguous) | None => JsxOpenCtx::Ambiguous,
        };
    }
    if prev == b'>' {
        return if j >= 2 && bytes[j - 2] == b'=' {
            JsxOpenCtx::Yes
        } else {
            JsxOpenCtx::Ambiguous
        };
    }
    if matches!(
        prev,
        b'=' | b'('
            | b'['
            | b'{'
            | b','
            | b';'
            | b':'
            | b'?'
            | b'&'
            | b'|'
            | b'*'
            | b'%'
            | b'^'
            | b'~'
            | b'<'
    ) {
        return JsxOpenCtx::Yes;
    }
    if prev == b')' && tracker.is_control_paren_close(j - 1) {
        return JsxOpenCtx::Yes;
    }
    if matches!(prev, b'+' | b'-') && !tracker.is_inc_dec_end(j) {
        return JsxOpenCtx::Yes;
    }
    if !tracker.word_after_dot() && is_preceding_js_expr_keyword(bytes, j) {
        JsxOpenCtx::Yes
    } else {
        JsxOpenCtx::No
    }
}

enum JsxTrivia {
    Continue(usize),
    EolComment,
}

enum JsxCloseTag<'a> {
    Closed(&'a str, usize),
    EolComment,
    NotClose,
}

fn skip_jsx_trivia<'a>(
    line: &'a str,
    mut i: usize,
    mut regions: Option<&mut Vec<CommentRegion<'a>>>,
) -> JsxTrivia {
    let bytes = line.as_bytes();
    while i < bytes.len() {
        let b = bytes[i];
        if is_js_ascii_whitespace(b) {
            i += 1;
            continue;
        }
        if b >= 0x80
            && let Some(ch) = line[i..].chars().next()
            && is_js_ws_char(ch)
        {
            i += ch.len_utf8();
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            if let Some(out) = regions.as_deref_mut() {
                push_slash_slash(out, line, i);
            }
            return JsxTrivia::EolComment;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let maybe_end = try_skip_block_comment_for_mode(bytes, i, LexerMode::JsTs);
            let end = maybe_end.unwrap_or(line.len());
            if let Some(out) = regions.as_deref_mut() {
                push_unique_region(
                    out,
                    CommentRegion {
                        kind: CommentKind::Block,
                        raw: &line[i..end],
                        start: i,
                        end,
                    },
                );
            }
            if maybe_end.is_none() {
                return JsxTrivia::EolComment;
            }
            i = end;
            continue;
        }
        break;
    }
    JsxTrivia::Continue(i)
}

pub(crate) fn scan_jsx_close_ident(line: &str, mut i: usize) -> usize {
    let bytes = line.as_bytes();
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$' | b':' | b'-') {
            i += 1;
        } else if b >= 0x80
            && let Some(ch) = line[i..].chars().next()
            && !is_js_ws_char(ch)
        {
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    i
}

enum JsxMemberName<'a> {
    Parsed { raw: &'a str, after_trivia: usize },
    EolComment,
    Invalid,
}

fn scan_jsx_member_name<'a>(
    line: &'a str,
    start: usize,
    mut regions: Option<&mut Vec<CommentRegion<'a>>>,
) -> JsxMemberName<'a> {
    let bytes = line.as_bytes();
    let mut i = scan_jsx_close_ident(line, start);
    if i == start {
        return JsxMemberName::Invalid;
    }
    let mut name_end = i;
    loop {
        let JsxTrivia::Continue(after_ws) = skip_jsx_trivia(line, i, regions.as_deref_mut()) else {
            return JsxMemberName::EolComment;
        };
        if bytes.get(after_ws) != Some(&b'.') {
            return JsxMemberName::Parsed {
                raw: &line[start..name_end],
                after_trivia: after_ws,
            };
        }
        let JsxTrivia::Continue(seg_start) =
            skip_jsx_trivia(line, after_ws + 1, regions.as_deref_mut())
        else {
            return JsxMemberName::EolComment;
        };
        let seg_end = scan_jsx_close_ident(line, seg_start);
        if seg_end == seg_start {
            return JsxMemberName::Invalid;
        }
        name_end = seg_end;
        i = seg_end;
    }
}

enum JsxNameToken<'a> {
    Token(&'a str, usize),
    End,
    Invalid,
}

pub(crate) fn skip_jsx_trivia_multiline(
    raw: &str,
    mut i: usize,
    mut masks: Option<&mut Vec<(usize, usize)>>,
) -> Option<usize> {
    let bytes = raw.as_bytes();
    while i < bytes.len() {
        let b = bytes[i];
        if is_js_ascii_whitespace(b) {
            i += 1;
            continue;
        }
        if b >= 0x80
            && raw.is_char_boundary(i)
            && let Some(ch) = raw[i..].chars().next()
            && is_js_ws_char(ch)
        {
            i += ch.len_utf8();
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            let start = i;
            i += 2;
            while i < bytes.len() && !is_js_line_term_at(bytes, i) {
                i += 1;
            }
            if let Some(out) = masks.as_deref_mut() {
                out.push((start, i));
            }
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let end = try_skip_block_comment_for_mode(bytes, i, LexerMode::JsTs)?;
            if let Some(out) = masks.as_deref_mut() {
                out.push((i, end));
            }
            i = end;
            continue;
        }
        break;
    }
    Some(i)
}

fn next_jsx_name_token(raw: &str, i: usize) -> JsxNameToken<'_> {
    let Some(start) = skip_jsx_trivia_multiline(raw, i, None) else {
        return JsxNameToken::Invalid;
    };
    let bytes = raw.as_bytes();
    if start >= bytes.len() {
        return JsxNameToken::End;
    }
    let end = if bytes[start] == b'.' {
        start + 1
    } else {
        scan_jsx_close_ident(raw, start)
    };
    if end == start {
        return JsxNameToken::Invalid;
    }
    JsxNameToken::Token(&raw[start..end], end)
}

pub(crate) fn jsx_tag_names_match(open_raw: &str, close_raw: &str) -> bool {
    if open_raw == close_raw {
        return true;
    }
    let (mut oi, mut ci) = (0, 0);
    loop {
        match (
            next_jsx_name_token(open_raw, oi),
            next_jsx_name_token(close_raw, ci),
        ) {
            (JsxNameToken::Token(ot, next_o), JsxNameToken::Token(ct, next_c)) if ot == ct => {
                oi = next_o;
                ci = next_c;
            }
            (JsxNameToken::End, JsxNameToken::End) => return true,
            _ => return false,
        }
    }
}

fn try_skip_jsx_close_tag<'a>(
    line: &'a str,
    idx: usize,
    mut regions: Option<&mut Vec<CommentRegion<'a>>>,
) -> JsxCloseTag<'a> {
    let bytes = line.as_bytes();
    if bytes.get(idx) != Some(&b'<') || bytes.get(idx + 1) != Some(&b'/') {
        return JsxCloseTag::NotClose;
    }
    let JsxTrivia::Continue(i) = skip_jsx_trivia(line, idx + 2, regions.as_deref_mut()) else {
        return JsxCloseTag::EolComment;
    };
    if bytes.get(i) == Some(&b'>') {
        return JsxCloseTag::Closed("", i + 1);
    }
    match scan_jsx_member_name(line, i, regions) {
        JsxMemberName::Parsed { raw, after_trivia } if bytes.get(after_trivia) == Some(&b'>') => {
            JsxCloseTag::Closed(raw, after_trivia + 1)
        }
        JsxMemberName::EolComment => JsxCloseTag::EolComment,
        JsxMemberName::Parsed { .. } | JsxMemberName::Invalid => JsxCloseTag::NotClose,
    }
}

fn scan_js_template_literal<'a>(
    line: &'a str,
    start: usize,
    depth: usize,
    opts: JsLiteralOpts,
    flags: &mut JsFallbackFlags,
    sink: JsScanSink<'a, '_>,
) -> Vec<usize> {
    if depth > MAX_TEMPLATE_DEPTH {
        return Vec::new();
    }
    let mut closes = Vec::new();
    scan_js_template_literal_from(line, start + 1, depth, opts, flags, sink, &mut closes);
    closes
}

fn scan_js_template_literal_from<'a>(
    line: &'a str,
    start: usize,
    depth: usize,
    opts: JsLiteralOpts,
    flags: &mut JsFallbackFlags,
    mut sink: JsScanSink<'a, '_>,
    closes: &mut Vec<usize>,
) {
    let bytes = line.as_bytes();
    let mut i = start;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'`' {
            push_unique_index(closes, i + 1);
            return;
        }
        if bytes[i] == b'$' && bytes.get(i + 1) == Some(&b'{') {
            let expr_closes =
                scan_js_brace_expr(line, i + 2, depth + 1, opts, flags, sink.reborrow());
            let Some(&first) = expr_closes.first() else {
                return;
            };
            for_each_alt_item(
                line,
                &expr_closes[1..],
                |c| c,
                &mut sink,
                |alt, s| {
                    scan_js_template_literal_from(
                        line,
                        alt,
                        depth,
                        opts,
                        flags,
                        s.reborrow(),
                        closes,
                    );
                },
            );
            i = first;
            continue;
        }
        i += 1;
    }
}

#[derive(Clone, Copy)]
struct BraceScanCtx {
    depth: usize,
    opts: JsLiteralOpts,
    brace_depth: usize,
}

fn scan_js_brace_expr<'a>(
    line: &'a str,
    start: usize,
    depth: usize,
    opts: JsLiteralOpts,
    outer_flags: &mut JsFallbackFlags,
    mut sink: JsScanSink<'a, '_>,
) -> Vec<usize> {
    if depth > MAX_TEMPLATE_DEPTH {
        return Vec::new();
    }
    let mut st = JsScanState::default();
    let ctx = BraceScanCtx {
        depth,
        opts,
        brace_depth: 1,
    };
    let result = scan_js_brace_expr_from(line, start, ctx, &mut st, &mut sink);
    outer_flags.need_plain |= st.flags.need_plain || has_open_jsx_text(&st.jsx_stack);
    outer_flags.need_div |= st.flags.need_div;
    result
}

fn scan_js_brace_expr_from<'a>(
    line: &'a str,
    start: usize,
    mut ctx: BraceScanCtx,
    st: &mut JsScanState<'a>,
    sink: &mut JsScanSink<'a, '_>,
) -> Vec<usize> {
    let bytes = line.as_bytes();
    let mut i = start;
    let mut closes = Vec::new();

    while i < bytes.len() {
        if matches!(st.jsx_stack.last(), Some(JsxFrame::Text(_))) {
            i = step_jsx_text_brace(line, i, ctx, st, sink, &mut closes);
            continue;
        }
        let b = bytes[i];
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            if let Some(out) = sink.regions.as_deref_mut() {
                push_slash_slash(out, line, i);
            }
            push_unique_index(&mut closes, line.len());
            return closes;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let next = skip_or_push_block_comment(line, i, sink.regions.as_deref_mut());
            if block_comment_has_line_term(&line[i..next]) {
                st.paren_tracker.mark_line_term();
            }
            i = next;
            continue;
        }
        if b == b'`' {
            let Some(next) = step_brace_template_literal(line, i, ctx, st, sink, &mut closes)
            else {
                return closes;
            };
            i = next;
            continue;
        }
        if ctx.opts.allow_jsx
            && b == b'<'
            && let Some(next) = try_enter_jsx_open_brace(line, i, ctx, st, sink, &mut closes)
        {
            i = next;
            continue;
        }
        if let Some(next) = step_brace_non_template_literal(line, i, b, ctx, st, sink, &mut closes)
        {
            i = next;
            continue;
        }
        if let Some(next) = try_observe_inc_dec(bytes, i, &mut st.paren_tracker) {
            i = next;
            continue;
        }
        st.paren_tracker.observe_byte(bytes, i);
        if matches!(st.jsx_stack.last(), Some(JsxFrame::Expr { .. })) {
            update_jsx_expr_braces(b, &mut st.jsx_stack);
        } else if b == b'{' {
            ctx.brace_depth += 1;
        } else if b == b'}' {
            ctx.brace_depth -= 1;
            if ctx.brace_depth == 0 {
                push_unique_index(&mut closes, i + 1);
                return closes;
            }
        }
        i += 1;
    }
    closes
}

fn step_brace_template_literal<'a>(
    line: &'a str,
    idx: usize,
    ctx: BraceScanCtx,
    st: &mut JsScanState<'a>,
    sink: &mut JsScanSink<'a, '_>,
    closes: &mut Vec<usize>,
) -> Option<usize> {
    let tpl_closes = scan_js_template_literal(
        line,
        idx,
        ctx.depth,
        ctx.opts,
        &mut st.flags,
        sink.reborrow(),
    );
    let &first = tpl_closes.first()?;
    fork_alt_brace_continuations(line, &tpl_closes[1..], ctx, st, sink, closes);
    st.paren_tracker.observe_token_end(first);
    Some(first)
}

fn step_brace_non_template_literal<'a>(
    line: &'a str,
    idx: usize,
    b: u8,
    ctx: BraceScanCtx,
    st: &mut JsScanState<'a>,
    sink: &mut JsScanSink<'a, '_>,
    closes: &mut Vec<usize>,
) -> Option<usize> {
    let bytes = line.as_bytes();
    match skip_js_non_template_literal_with_state(bytes, idx, b, Some(&st.paren_tracker), ctx.opts)
    {
        JsLiteralSkip::Skipped { next, after_brace } => {
            if after_brace {
                fork_brace_ambiguous_div_branch(line, idx, ctx, st, sink, closes);
            }
            st.paren_tracker.observe_token_end(next);
            Some(next)
        }
        JsLiteralSkip::JsxApostrophe => {
            st.flags.need_plain = true;
            fork_brace_jsx_apostrophe_string_branch(line, idx, ctx, st, sink, closes);
            None
        }
        JsLiteralSkip::None => None,
    }
}

fn fork_brace_ambiguous_div_branch<'a>(
    line: &'a str,
    slash_idx: usize,
    ctx: BraceScanCtx,
    st: &mut JsScanState<'a>,
    sink: &mut JsScanSink<'a, '_>,
    closes: &mut Vec<usize>,
) {
    if sink.regions.is_none() {
        return;
    }
    if *sink.branch_budget == 0 {
        st.flags.need_div = true;
        if let Some(out) = sink.regions.as_deref_mut() {
            extract_raw_js_comments_from(line, slash_idx, out);
        }
        return;
    }
    *sink.branch_budget -= 1;
    let mut div_st = st.clone();
    div_st
        .paren_tracker
        .observe_byte(line.as_bytes(), slash_idx);
    let sub = scan_js_brace_expr_from(line, slash_idx + 1, ctx, &mut div_st, sink);
    merge_unique_indices(closes, sub);
    merge_scan_flags(st, &div_st);
}

fn fork_brace_jsx_apostrophe_string_branch<'a>(
    line: &'a str,
    quote_idx: usize,
    ctx: BraceScanCtx,
    st: &mut JsScanState<'a>,
    sink: &mut JsScanSink<'a, '_>,
    closes: &mut Vec<usize>,
) {
    if sink.regions.is_none() {
        return;
    }
    let Some(str_end) = skip_quoted_escaped(line.as_bytes(), quote_idx, b'\'') else {
        return;
    };
    if *sink.branch_budget == 0 {
        if let Some(out) = sink.regions.as_deref_mut() {
            extract_raw_js_comments_from(line, quote_idx, out);
        }
        return;
    }
    *sink.branch_budget -= 1;
    let mut str_st = st.clone();
    str_st.paren_tracker.observe_token_end(str_end);
    let sub = scan_js_brace_expr_from(line, str_end, ctx, &mut str_st, sink);
    merge_unique_indices(closes, sub);
    merge_scan_flags(st, &str_st);
}

fn fork_alt_brace_continuations<'a>(
    line: &'a str,
    alt_starts: &[usize],
    ctx: BraceScanCtx,
    st: &mut JsScanState<'a>,
    sink: &mut JsScanSink<'a, '_>,
    closes: &mut Vec<usize>,
) {
    for_each_alt_item(
        line,
        alt_starts,
        |idx| idx,
        sink,
        |alt, s| {
            let mut alt_st = st.clone();
            alt_st.paren_tracker.observe_token_end(alt);
            let sub = scan_js_brace_expr_from(line, alt, ctx, &mut alt_st, s);
            merge_unique_indices(closes, sub);
            merge_scan_flags(st, &alt_st);
        },
    );
}

fn try_enter_jsx_open_comments<'a>(
    line: &'a str,
    idx: usize,
    opts: JsLiteralOpts,
    st: &mut JsScanState<'a>,
    branch_budget: &mut usize,
    regions: &mut Vec<CommentRegion<'a>>,
) -> Option<usize> {
    let open_ctx = match is_jsx_open_context(line.as_bytes(), idx, &st.paren_tracker) {
        JsxOpenCtx::Yes if st.paren_tracker.last_sig_end() == 0 => JsxOpenCtx::Ambiguous,
        other => other,
    };
    if open_ctx == JsxOpenCtx::No {
        return None;
    }
    let mut sink = JsScanSink {
        branch_budget,
        regions: Some(regions),
    };
    let tags = try_scan_jsx_open_tag(line, idx, 0, open_ctx, opts, &mut st.flags, sink.reborrow());
    let &first = tags.first()?;
    if open_ctx == JsxOpenCtx::Ambiguous || tags.iter().any(|t| t.ambiguous_generic) {
        fork_non_jsx_open_comments(line, idx, opts, st, &mut sink);
    }
    fork_alt_jsx_tag_comments(line, &tags[1..], opts, st, &mut sink);
    Some(apply_jsx_open_tag(first, st))
}

fn fork_non_jsx_open_comments<'a>(
    line: &'a str,
    lt_idx: usize,
    opts: JsLiteralOpts,
    st: &mut JsScanState<'a>,
    sink: &mut JsScanSink<'a, '_>,
) {
    let Some(out) = sink.regions.as_deref_mut() else {
        return;
    };
    if *sink.branch_budget == 0 {
        extract_raw_js_comments_from(line, lt_idx, out);
        return;
    }
    *sink.branch_budget -= 1;
    let mut alt_st = st.clone();
    alt_st.paren_tracker.observe_byte(line.as_bytes(), lt_idx);
    scan_js_comment_regions_from(line, lt_idx + 1, opts, &mut alt_st, sink.branch_budget, out);
    merge_scan_flags(st, &alt_st);
}

fn try_enter_jsx_open_brace<'a>(
    line: &'a str,
    idx: usize,
    ctx: BraceScanCtx,
    st: &mut JsScanState<'a>,
    sink: &mut JsScanSink<'a, '_>,
    closes: &mut Vec<usize>,
) -> Option<usize> {
    let open_ctx = is_jsx_open_context(line.as_bytes(), idx, &st.paren_tracker);
    if open_ctx == JsxOpenCtx::No {
        return None;
    }
    let tags = try_scan_jsx_open_tag(
        line,
        idx,
        ctx.depth + 1,
        open_ctx,
        ctx.opts,
        &mut st.flags,
        sink.reborrow(),
    );
    let &first = tags.first()?;
    if open_ctx == JsxOpenCtx::Ambiguous || tags.iter().any(|t| t.ambiguous_generic) {
        fork_non_jsx_open_brace(line, idx, ctx, st, sink, closes);
    }
    fork_alt_jsx_tag_braces(line, &tags[1..], ctx, st, sink, closes);
    Some(apply_jsx_open_tag(first, st))
}

fn fork_non_jsx_open_brace<'a>(
    line: &'a str,
    lt_idx: usize,
    ctx: BraceScanCtx,
    st: &mut JsScanState<'a>,
    sink: &mut JsScanSink<'a, '_>,
    closes: &mut Vec<usize>,
) {
    if sink.regions.is_none() {
        return;
    }
    if *sink.branch_budget == 0 {
        if let Some(out) = sink.regions.as_deref_mut() {
            extract_raw_js_comments_from(line, lt_idx, out);
        }
        return;
    }
    *sink.branch_budget -= 1;
    let mut alt_st = st.clone();
    alt_st.paren_tracker.observe_byte(line.as_bytes(), lt_idx);
    let sub = scan_js_brace_expr_from(line, lt_idx + 1, ctx, &mut alt_st, sink);
    merge_unique_indices(closes, sub);
    merge_scan_flags(st, &alt_st);
}

fn fork_alt_jsx_tag_braces<'a>(
    line: &'a str,
    alt_tags: &[JsxOpenTag<'a>],
    ctx: BraceScanCtx,
    st: &mut JsScanState<'a>,
    sink: &mut JsScanSink<'a, '_>,
    closes: &mut Vec<usize>,
) {
    for_each_alt_item(
        line,
        alt_tags,
        |t| t.next_idx,
        sink,
        |tag, s| {
            let mut alt_st = st.clone();
            let next = apply_jsx_open_tag(tag, &mut alt_st);
            let sub = scan_js_brace_expr_from(line, next, ctx, &mut alt_st, s);
            merge_unique_indices(closes, sub);
            merge_scan_flags(st, &alt_st);
        },
    );
}

fn step_jsx_text_brace<'a>(
    line: &'a str,
    idx: usize,
    ctx: BraceScanCtx,
    st: &mut JsScanState<'a>,
    sink: &mut JsScanSink<'a, '_>,
    closes: &mut Vec<usize>,
) -> usize {
    if let Some(next) =
        try_step_jsx_text_common(line, idx, ctx.depth, st, sink.regions.as_deref_mut())
    {
        return next;
    }
    let tags = try_scan_jsx_open_tag(
        line,
        idx,
        ctx.depth + 1,
        JsxOpenCtx::Yes,
        ctx.opts,
        &mut st.flags,
        sink.reborrow(),
    );
    if let Some(&first) = tags.first() {
        fork_alt_jsx_tag_braces(line, &tags[1..], ctx, st, sink, closes);
        return apply_jsx_open_tag(first, st);
    }
    if is_failed_jsx_open_after_lt(line, idx) {
        st.flags.need_plain = true;
    }
    idx + 1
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

fn block_comment_has_line_term(comment: &str) -> bool {
    bytes_have_js_line_term(comment.as_bytes())
}

fn has_open_jsx_text(jsx_stack: &[JsxFrame<'_>]) -> bool {
    jsx_stack.iter().any(|f| matches!(f, JsxFrame::Text(_)))
}
