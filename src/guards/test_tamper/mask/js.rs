//! JS/TS/JSX/TSX literal and comment masker for `test_tamper`.

use crate::guards::suppressions::lexer::{
    JsLiteralOpts, JsLiteralSkip, JsParenTracker, JsxOpenCtx, LexerMode, MAX_TEMPLATE_DEPTH,
    bytes_have_js_line_term, is_js_line_term_at, is_jsx_open_ident_start, jsx_tag_names_match,
    scan_jsx_close_ident, skip_js_non_template_literal_with_state, try_observe_inc_dec,
    try_skip_block_comment_for_mode,
};
use crate::guards::suppressions::{is_jsx_open_context_multiline, skip_jsx_trivia_multiline};

use super::{
    SingleLineQuoteMode, apply_masks, find_single_line_escaped_quote_end, line_number_at,
    mask_range,
};

#[derive(Debug, Clone, Copy)]
enum JsxFrame<'a> {
    Text(&'a str),
    Expr { brace_depth: usize },
}

#[derive(Clone, Copy)]
struct JsxOpenTagMask<'a> {
    next_idx: usize,
    enters_text: bool,
    tag_name: &'a str,
}

enum JsxTagScan<'a> {
    NotTag,
    FailClosed,
    Matched(JsxOpenTagMask<'a>),
}

enum JsxBodyScan {
    FailClosed,
    Matched(usize, bool),
}

enum TsxTypeArgsScan {
    FailClosed,
    Matched(usize),
}

pub(super) fn js_line_end(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while i < bytes.len() && !is_js_line_term_at(bytes, i) {
        i += 1;
    }
    i
}

struct JsMaskSink<'a> {
    out: &'a mut [u8],
    pending_jsx_masks: Vec<(usize, usize)>,
    jsx_root_open_line: Option<u32>,
}

impl<'a> JsMaskSink<'a> {
    const fn new(out: &'a mut [u8]) -> Self {
        Self {
            out,
            pending_jsx_masks: Vec::new(),
            jsx_root_open_line: None,
        }
    }

    fn push_range(&mut self, start: usize, end: usize, in_jsx: bool) {
        if in_jsx {
            self.pending_jsx_masks.push((start, end));
        } else {
            mask_range(self.out, start, end);
        }
    }

    fn push_masks(&mut self, masks: &[(usize, usize)], in_jsx: bool) {
        if in_jsx {
            self.pending_jsx_masks.extend_from_slice(masks);
        } else {
            apply_masks(self.out, masks);
        }
    }

    fn note_jsx_entered(&mut self, open_line: u32) {
        if self.jsx_root_open_line.is_none() {
            self.jsx_root_open_line = Some(open_line);
        }
    }

    fn flush_if_closed(&mut self, jsx_stack_empty: bool) {
        if jsx_stack_empty && self.jsx_root_open_line.is_some() {
            apply_masks(self.out, &self.pending_jsx_masks);
            self.pending_jsx_masks.clear();
            self.jsx_root_open_line = None;
        }
    }

    fn fail_closed(&mut self, line: u32) -> u32 {
        self.pending_jsx_masks.clear();
        self.jsx_root_open_line.map_or(line, |open| open.min(line))
    }

    fn finish_eof(&mut self, jsx_stack_empty: bool) -> Option<u32> {
        if jsx_stack_empty {
            return None;
        }
        self.pending_jsx_masks.clear();
        if let Some(open_line) = self.jsx_root_open_line {
            return Some(open_line);
        }
        Some(1)
    }
}

pub(super) fn mask_js(text: &str, allow_jsx: bool, out: &mut [u8]) -> Option<u32> {
    let bytes = text.as_bytes();
    let mut tracker = JsParenTracker::default();
    let mut jsx_stack: Vec<JsxFrame<'_>> = Vec::new();
    let mut sink = JsMaskSink::new(out);
    let opts = JsLiteralOpts {
        allow_jsx,
        regex_after_brace: false,
    };
    let mut i = 0;

    while i < bytes.len() {
        if matches!(jsx_stack.last(), Some(JsxFrame::Text(_))) {
            let mut masks = Vec::new();
            let Some(next) =
                step_jsx_text_mask(text, i, 0, opts, &mut tracker, &mut jsx_stack, &mut masks)
            else {
                return Some(sink.fail_closed(line_number_at(bytes, i)));
            };
            sink.push_masks(&masks, true);
            sink.flush_if_closed(jsx_stack.is_empty());
            i = next;
            continue;
        }
        let b = bytes[i];
        let in_jsx = !jsx_stack.is_empty();
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            let end = js_line_end(bytes, i);
            sink.push_range(i, end, in_jsx);
            i = end;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let Some(end) = try_skip_block_comment_for_mode(bytes, i, LexerMode::JsTs) else {
                return Some(sink.fail_closed(line_number_at(bytes, i)));
            };
            if bytes_have_js_line_term(&bytes[i..end]) {
                tracker.mark_line_term();
            }
            sink.push_range(i, end, in_jsx);
            i = end;
            continue;
        }
        if b == b'`' {
            let mut masks = Vec::new();
            let Some(end) = scan_js_template_mask(text, i, opts, 0, &mut masks) else {
                return Some(sink.fail_closed(line_number_at(bytes, i)));
            };
            sink.push_masks(&masks, in_jsx);
            tracker.observe_token_end(end);
            i = end;
            continue;
        }
        if opts.allow_jsx && b == b'<' {
            match try_enter_jsx_open_top(text, i, opts, &mut tracker, &mut jsx_stack, &mut sink) {
                TopJsxOpen::Entered(next) => {
                    i = next;
                    continue;
                }
                TopJsxOpen::FailClosed => return Some(sink.fail_closed(line_number_at(bytes, i))),
                TopJsxOpen::NotTag => {}
            }
        }
        if let Some(end) =
            try_mask_js_non_template(bytes, i, b, &mut tracker, opts, &mut sink, in_jsx)
        {
            i = end;
            continue;
        }
        if let Some(next) = try_observe_inc_dec(bytes, i, &mut tracker) {
            i = next;
            continue;
        }
        tracker.observe_byte(bytes, i);
        update_jsx_expr_braces(b, &mut jsx_stack);
        i += 1;
    }
    sink.finish_eof(jsx_stack.is_empty())
}

enum TopJsxOpen {
    NotTag,
    FailClosed,
    Entered(usize),
}

fn can_start_jsx_tag_or_fail_closed(text: &str, idx: usize) -> bool {
    let Some(next) = skip_jsx_trivia_multiline(text, idx + 1, None) else {
        return true;
    };
    text.as_bytes().get(next) == Some(&b'>') || is_jsx_open_ident_start(text, next)
}

fn try_enter_jsx_open_top<'a>(
    text: &'a str,
    idx: usize,
    opts: JsLiteralOpts,
    tracker: &mut JsParenTracker,
    jsx_stack: &mut Vec<JsxFrame<'a>>,
    sink: &mut JsMaskSink<'_>,
) -> TopJsxOpen {
    match is_jsx_open_context_multiline(text.as_bytes(), idx, tracker) {
        JsxOpenCtx::No => return TopJsxOpen::NotTag,
        JsxOpenCtx::Ambiguous => {
            return if can_start_jsx_tag_or_fail_closed(text, idx) {
                TopJsxOpen::FailClosed
            } else {
                TopJsxOpen::NotTag
            };
        }
        JsxOpenCtx::Yes => {}
    }
    let mut masks = Vec::new();
    match try_scan_jsx_open_tag_mask(text, idx, 0, opts, &mut masks) {
        JsxTagScan::Matched(tag) => {
            if tag.enters_text {
                if jsx_stack.is_empty() {
                    sink.note_jsx_entered(line_number_at(text.as_bytes(), idx));
                }
                jsx_stack.push(JsxFrame::Text(tag.tag_name));
            }
            sink.push_masks(&masks, !jsx_stack.is_empty());
            tracker.observe_token_end(tag.next_idx);
            TopJsxOpen::Entered(tag.next_idx)
        }
        JsxTagScan::FailClosed => TopJsxOpen::FailClosed,
        JsxTagScan::NotTag => TopJsxOpen::NotTag,
    }
}

fn try_mask_js_non_template(
    bytes: &[u8],
    i: usize,
    b: u8,
    tracker: &mut JsParenTracker,
    opts: JsLiteralOpts,
    sink: &mut JsMaskSink<'_>,
    in_jsx: bool,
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
        if let Some(end) = find_single_line_escaped_quote_end(bytes, i, b, SingleLineQuoteMode::Js)
        {
            sink.push_range(i, end, in_jsx);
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
        sink.push_range(i, next, in_jsx);
        tracker.observe_token_end(next);
        return Some(next);
    }
    None
}

fn scan_js_template_mask(
    text: &str,
    start: usize,
    opts: JsLiteralOpts,
    depth: usize,
    masks: &mut Vec<(usize, usize)>,
) -> Option<usize> {
    if depth > MAX_TEMPLATE_DEPTH {
        return None;
    }
    let bytes = text.as_bytes();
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
            let close_idx = scan_js_brace_expr_mask(text, i + 2, opts, depth + 1, masks)?;
            seg_start = close_idx;
            i = close_idx + 1;
            continue;
        }
        i += 1;
    }
    None
}

fn scan_js_brace_expr_mask(
    text: &str,
    start: usize,
    opts: JsLiteralOpts,
    depth: usize,
    masks: &mut Vec<(usize, usize)>,
) -> Option<usize> {
    if depth > MAX_TEMPLATE_DEPTH {
        return None;
    }
    let bytes = text.as_bytes();
    let mut tracker = JsParenTracker::default();
    let mut jsx_stack: Vec<JsxFrame<'_>> = Vec::new();
    let mut brace_depth: usize = 1;
    let mut i = start;

    while i < bytes.len() {
        if matches!(jsx_stack.last(), Some(JsxFrame::Text(_))) {
            i = step_jsx_text_mask(text, i, depth, opts, &mut tracker, &mut jsx_stack, masks)?;
            continue;
        }
        match step_js_brace_token(text, i, depth, opts, &mut tracker, &mut jsx_stack, masks)? {
            BraceStep::Advance(next) => {
                i = next;
                continue;
            }
            BraceStep::Plain => {}
        }
        let b = bytes[i];
        tracker.observe_byte(bytes, i);
        if matches!(jsx_stack.last(), Some(JsxFrame::Expr { .. })) {
            update_jsx_expr_braces(b, &mut jsx_stack);
        } else if b == b'{' {
            brace_depth += 1;
        } else if b == b'}' {
            brace_depth -= 1;
            if brace_depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

enum BraceStep {
    Advance(usize),
    Plain,
}

fn step_js_brace_token<'a>(
    text: &'a str,
    i: usize,
    depth: usize,
    opts: JsLiteralOpts,
    tracker: &mut JsParenTracker,
    jsx_stack: &mut Vec<JsxFrame<'a>>,
    masks: &mut Vec<(usize, usize)>,
) -> Option<BraceStep> {
    let bytes = text.as_bytes();
    let b = bytes[i];
    if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
        let end = js_line_end(bytes, i);
        masks.push((i, end));
        return Some(BraceStep::Advance(end));
    }
    if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
        let end = try_skip_block_comment_for_mode(bytes, i, LexerMode::JsTs)?;
        if bytes_have_js_line_term(&bytes[i..end]) {
            tracker.mark_line_term();
        }
        masks.push((i, end));
        return Some(BraceStep::Advance(end));
    }
    if b == b'`' {
        let end = scan_js_template_mask(text, i, opts, depth + 1, masks)?;
        tracker.observe_token_end(end);
        return Some(BraceStep::Advance(end));
    }
    if opts.allow_jsx && b == b'<' {
        match is_jsx_open_context_multiline(bytes, i, tracker) {
            JsxOpenCtx::No => {}
            JsxOpenCtx::Ambiguous => {
                if can_start_jsx_tag_or_fail_closed(text, i) {
                    return None;
                }
            }
            JsxOpenCtx::Yes => match try_scan_jsx_open_tag_mask(text, i, depth + 1, opts, masks) {
                JsxTagScan::Matched(tag) => {
                    if tag.enters_text {
                        jsx_stack.push(JsxFrame::Text(tag.tag_name));
                    }
                    tracker.observe_token_end(tag.next_idx);
                    return Some(BraceStep::Advance(tag.next_idx));
                }
                JsxTagScan::FailClosed => return None,
                JsxTagScan::NotTag => {}
            },
        }
    }
    if matches!(b, b'"' | b'\'') {
        let end = find_single_line_escaped_quote_end(bytes, i, b, SingleLineQuoteMode::Js)?;
        masks.push((i, end));
        tracker.observe_token_end(end);
        return Some(BraceStep::Advance(end));
    }
    if b == b'/'
        && let JsLiteralSkip::Skipped { next, .. } =
            skip_js_non_template_literal_with_state(bytes, i, b, Some(tracker), opts)
    {
        masks.push((i, next));
        tracker.observe_token_end(next);
        return Some(BraceStep::Advance(next));
    }
    if let Some(next) = try_observe_inc_dec(bytes, i, tracker) {
        return Some(BraceStep::Advance(next));
    }
    Some(BraceStep::Plain)
}

fn step_jsx_text_mask<'a>(
    text: &'a str,
    idx: usize,
    depth: usize,
    opts: JsLiteralOpts,
    tracker: &mut JsParenTracker,
    jsx_stack: &mut Vec<JsxFrame<'a>>,
    masks: &mut Vec<(usize, usize)>,
) -> Option<usize> {
    let bytes = text.as_bytes();
    if bytes[idx] == b'{' {
        jsx_stack.push(JsxFrame::Expr { brace_depth: 1 });
        tracker.push_jsx_expr_brace(idx);
        return Some(idx + 1);
    }
    if bytes[idx] != b'<' {
        return Some(idx + 1);
    }
    if bytes.get(idx + 1) == Some(&b'/') {
        let mut close_masks = Vec::new();
        if let Some((close_name, next)) = try_skip_jsx_close_tag_mask(text, idx, &mut close_masks)
            && matches!(jsx_stack.last(), Some(JsxFrame::Text(open_name)) if jsx_tag_names_match(open_name, close_name))
        {
            masks.extend(close_masks);
            jsx_stack.pop();
            tracker.observe_token_end(next);
            return Some(next);
        }
        return Some(idx + 1);
    }
    match try_scan_jsx_open_tag_mask(text, idx, depth + 1, opts, masks) {
        JsxTagScan::Matched(tag) => {
            if tag.enters_text {
                jsx_stack.push(JsxFrame::Text(tag.tag_name));
            }
            tracker.observe_token_end(tag.next_idx);
            Some(tag.next_idx)
        }
        JsxTagScan::FailClosed | JsxTagScan::NotTag => None,
    }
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

fn scan_jsx_member_name_mask<'a>(
    text: &'a str,
    start: usize,
    masks: &mut Vec<(usize, usize)>,
) -> Option<(&'a str, usize)> {
    let bytes = text.as_bytes();
    let mut i = scan_jsx_close_ident(text, start);
    if i == start {
        return None;
    }
    let mut name_end = i;
    loop {
        let after_ws = skip_jsx_trivia_multiline(text, i, Some(masks))?;
        if bytes.get(after_ws) != Some(&b'.') {
            return Some((&text[start..name_end], after_ws));
        }
        let seg_start = skip_jsx_trivia_multiline(text, after_ws + 1, Some(masks))?;
        let seg_end = scan_jsx_close_ident(text, seg_start);
        if seg_end == seg_start {
            return None;
        }
        name_end = seg_end;
        i = seg_end;
    }
}

fn try_skip_jsx_close_tag_mask<'a>(
    text: &'a str,
    idx: usize,
    masks: &mut Vec<(usize, usize)>,
) -> Option<(&'a str, usize)> {
    let bytes = text.as_bytes();
    if bytes.get(idx) != Some(&b'<') || bytes.get(idx + 1) != Some(&b'/') {
        return None;
    }
    let i = skip_jsx_trivia_multiline(text, idx + 2, Some(masks))?;
    if bytes.get(i) == Some(&b'>') {
        return Some(("", i + 1));
    }
    let (raw, after_trivia) = scan_jsx_member_name_mask(text, i, masks)?;
    (bytes.get(after_trivia) == Some(&b'>')).then_some((raw, after_trivia + 1))
}

fn try_scan_jsx_open_tag_mask<'a>(
    text: &'a str,
    idx: usize,
    depth: usize,
    opts: JsLiteralOpts,
    masks: &mut Vec<(usize, usize)>,
) -> JsxTagScan<'a> {
    if depth > MAX_TEMPLATE_DEPTH {
        return JsxTagScan::FailClosed;
    }
    let bytes = text.as_bytes();
    if bytes.get(idx) != Some(&b'<') {
        return JsxTagScan::NotTag;
    }
    let mut local_masks = Vec::new();
    let Some(name_start) = skip_jsx_trivia_multiline(text, idx + 1, Some(&mut local_masks)) else {
        return JsxTagScan::FailClosed;
    };
    if bytes.get(name_start) == Some(&b'>') {
        masks.extend(local_masks);
        return JsxTagScan::Matched(JsxOpenTagMask {
            next_idx: name_start + 1,
            enters_text: true,
            tag_name: "",
        });
    }
    if !is_jsx_open_ident_start(text, name_start) {
        return JsxTagScan::NotTag;
    }
    let Some((tag_name, mut i)) = scan_jsx_member_name_mask(text, name_start, &mut local_masks)
    else {
        return JsxTagScan::FailClosed;
    };
    if bytes.get(i) == Some(&b'<') {
        match skip_tsx_type_args_mask(text, i, depth) {
            TsxTypeArgsScan::Matched(next) => i = next,
            TsxTypeArgsScan::FailClosed => return JsxTagScan::FailClosed,
        }
    }
    match scan_jsx_open_tag_body_mask(text, i, depth, opts, &mut local_masks) {
        JsxBodyScan::Matched(next_idx, enters_text) => {
            if enters_text && next_non_trivia_is_lparen(text, next_idx) != Some(false) {
                return JsxTagScan::FailClosed;
            }
            masks.extend(local_masks);
            JsxTagScan::Matched(JsxOpenTagMask {
                next_idx,
                enters_text,
                tag_name,
            })
        }
        JsxBodyScan::FailClosed => JsxTagScan::FailClosed,
    }
}

fn next_non_trivia_is_lparen(text: &str, idx: usize) -> Option<bool> {
    let after = skip_jsx_trivia_multiline(text, idx, None)?;
    Some(text.as_bytes().get(after) == Some(&b'('))
}

fn scan_jsx_open_tag_body_mask(
    text: &str,
    mut i: usize,
    depth: usize,
    opts: JsLiteralOpts,
    masks: &mut Vec<(usize, usize)>,
) -> JsxBodyScan {
    let bytes = text.as_bytes();
    loop {
        let Some(next) = skip_jsx_trivia_multiline(text, i, Some(masks)) else {
            return JsxBodyScan::FailClosed;
        };
        i = next;
        let Some(&b) = bytes.get(i) else {
            return JsxBodyScan::FailClosed;
        };
        if b == b'>' {
            return JsxBodyScan::Matched(i + 1, true);
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'>') {
            return JsxBodyScan::Matched(i + 2, false);
        }
        if b == b'{' {
            match scan_jsx_attr_brace_mask(text, i + 1, depth, opts, masks) {
                JsxBodyScan::Matched(after_brace, _) => {
                    i = after_brace;
                    continue;
                }
                JsxBodyScan::FailClosed => return JsxBodyScan::FailClosed,
            }
        }
        if !is_jsx_open_ident_start(text, i) {
            return JsxBodyScan::FailClosed;
        }
        let attr_end = scan_jsx_close_ident(text, i);
        if attr_end == i {
            return JsxBodyScan::FailClosed;
        }
        let Some(after_name) = skip_jsx_trivia_multiline(text, attr_end, Some(masks)) else {
            return JsxBodyScan::FailClosed;
        };
        if bytes.get(after_name) != Some(&b'=') {
            i = after_name;
            continue;
        }
        match scan_jsx_attr_value_mask(text, after_name + 1, depth, opts, masks) {
            JsxBodyScan::Matched(after_val, _) => i = after_val,
            JsxBodyScan::FailClosed => return JsxBodyScan::FailClosed,
        }
    }
}

fn scan_jsx_attr_brace_mask(
    text: &str,
    start: usize,
    depth: usize,
    opts: JsLiteralOpts,
    masks: &mut Vec<(usize, usize)>,
) -> JsxBodyScan {
    if depth >= MAX_TEMPLATE_DEPTH {
        return JsxBodyScan::FailClosed;
    }
    let Some(close_idx) = scan_js_brace_expr_mask(text, start, opts, depth + 1, masks) else {
        return JsxBodyScan::FailClosed;
    };
    JsxBodyScan::Matched(close_idx + 1, false)
}

fn scan_jsx_attr_value_mask(
    text: &str,
    start: usize,
    depth: usize,
    opts: JsLiteralOpts,
    masks: &mut Vec<(usize, usize)>,
) -> JsxBodyScan {
    let bytes = text.as_bytes();
    let Some(val_start) = skip_jsx_trivia_multiline(text, start, Some(masks)) else {
        return JsxBodyScan::FailClosed;
    };
    match bytes.get(val_start) {
        Some(&q @ (b'"' | b'\'')) => {
            let Some(next) = scan_jsx_attr_string_end(bytes, val_start, q) else {
                return JsxBodyScan::FailClosed;
            };
            masks.push((val_start, next));
            JsxBodyScan::Matched(next, false)
        }
        Some(&b'{') => scan_jsx_attr_brace_mask(text, val_start + 1, depth, opts, masks),
        // Fail closed on unbraced nested JSX elements (`<...>`) or unexpected attribute tokens.
        _ => JsxBodyScan::FailClosed,
    }
}

fn scan_jsx_attr_string_end(bytes: &[u8], start: usize, quote: u8) -> Option<usize> {
    let mut j = start + 1;
    while j < bytes.len() {
        if is_js_line_term_at(bytes, j) {
            return None;
        }
        if bytes[j] == quote {
            let mut backslashes = 0usize;
            let mut k = j;
            while k > start + 1 && bytes[k - 1] == b'\\' {
                backslashes += 1;
                k -= 1;
            }
            return backslashes.is_multiple_of(2).then_some(j + 1);
        }
        j += 1;
    }
    None
}

fn skip_tsx_type_args_mask(text: &str, open_idx: usize, depth: usize) -> TsxTypeArgsScan {
    if depth > MAX_TEMPLATE_DEPTH {
        return TsxTypeArgsScan::FailClosed;
    }
    let bytes = text.as_bytes();
    let mut angle_depth: usize = 1;
    let mut i = open_idx + 1;
    let str_opts = JsLiteralOpts {
        allow_jsx: false,
        regex_after_brace: false,
    };
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'/' {
            if bytes.get(i + 1) == Some(&b'/') {
                i = js_line_end(bytes, i);
                continue;
            }
            if bytes.get(i + 1) == Some(&b'*') {
                let Some(end) = try_skip_block_comment_for_mode(bytes, i, LexerMode::JsTs) else {
                    return TsxTypeArgsScan::FailClosed;
                };
                i = end;
                continue;
            }
            return TsxTypeArgsScan::FailClosed;
        }
        if b == b'`' {
            if depth >= MAX_TEMPLATE_DEPTH {
                return TsxTypeArgsScan::FailClosed;
            }
            let mut ignored_masks = Vec::new();
            let Some(next) =
                scan_js_template_mask(text, i, str_opts, depth + 1, &mut ignored_masks)
            else {
                return TsxTypeArgsScan::FailClosed;
            };
            i = next;
            continue;
        }
        if b == b'"' || b == b'\'' {
            let Some(end) =
                find_single_line_escaped_quote_end(bytes, i, b, SingleLineQuoteMode::Js)
            else {
                return TsxTypeArgsScan::FailClosed;
            };
            i = end;
            continue;
        }
        if is_disallowed_tsx_type_arg_op(bytes, i) {
            return TsxTypeArgsScan::FailClosed;
        }
        if b == b'=' && bytes.get(i + 1) == Some(&b'>') {
            i += 2;
            continue;
        }
        if b == b'<' {
            angle_depth += 1;
        } else if b == b'>' {
            angle_depth -= 1;
            if angle_depth == 0 {
                return TsxTypeArgsScan::Matched(i + 1);
            }
        }
        i += 1;
    }
    TsxTypeArgsScan::FailClosed
}

/// Rejects expression operators inside speculative `<...>` TSX type arguments.
/// `-` and `+` are intentionally rejected (fail-closed) even though TS permits them
/// in negative numeric literal types and mapped-type modifiers.
fn is_disallowed_tsx_type_arg_op(bytes: &[u8], i: usize) -> bool {
    let b = bytes[i];
    if matches!(b, b';' | b'!' | b'+' | b'-' | b'*' | b'%' | b'^' | b'~') {
        return true;
    }
    if b == b'=' {
        return bytes.get(i + 1) != Some(&b'>');
    }
    (b == b'&' && bytes.get(i + 1) == Some(&b'&')) || (b == b'|' && bytes.get(i + 1) == Some(&b'|'))
}
