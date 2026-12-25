//! Pre-parse size and nesting depth checks to prevent parser stack overflows.

use crate::Decision;

/// Maximum accepted shell command length in bytes (256 KiB).
pub const MAX_SHELL_CMD_BYTES: usize = 256 * 1024;

/// Maximum allowed AST / grouping nesting depth.
pub const MAX_AST_DEPTH: usize = 64;

/// Maximum allowed nested shell evaluation depth (`sh -c`, `eval`, `$(...)`, backticks).
pub const MAX_SHELL_NESTING: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Frame {
    SingleQuote,
    AnsiCQuote,
    DoubleQuote,
    CmdSubst,
    ProcSubst,
    NoforkSubst,
    Backtick,
    ParamBrace {
        paren_depth: usize,
        bracket_depth: usize,
        in_double_quote: bool,
    },
    Paren {
        can_be_func_parens: bool,
    },
    AmbiguousArithParen,
    Brace,
    Bracket,
    Arith,
    LegacyArith,
    If,
    Loop,
    Coproc {
        saw_name: bool,
    },
    Time {
        allow_flags: bool,
    },
    ExtendedTest {
        expr_depth: usize,
    },
    CaseBody {
        in_pattern: bool,
    },
}

#[derive(Debug, Clone)]
struct PendingHeredoc {
    delimiter: Vec<u8>,
    strip_tabs: bool,
    quoted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum WordKind {
    #[default]
    Plain,
    NonKeyword,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum BraceExpect {
    #[default]
    None,
    FuncName,
    FuncParens,
    OptFuncParens,
    Body,
}

impl BraceExpect {
    const fn is_body_ready(self) -> bool {
        matches!(self, Self::Body | Self::OptFuncParens)
    }
}

#[derive(Default)]
struct ScanState {
    stack: Vec<Frame>,
    at_word_start: bool,
    at_cmd_pos: bool,
    word_kind: WordKind,
    brace_expect: BraceExpect,
    word_buf: Vec<u8>,
    word_has_eq: bool,
    saw_case_depths: Vec<usize>,
    pending_heredocs: Vec<PendingHeredoc>,
}

impl ScanState {
    fn clear_word(&mut self) {
        self.word_buf.clear();
        self.word_has_eq = false;
    }
}

/// Performs a linear-time stack-based pre-parse check for byte length and grouping depth
/// (`(`, `{`, `[`, `` ` ``, `$(`, `${`, `$((`, `$[`, `[[`, `if`/`while`/`for`/`coproc`/`case`,
/// heredocs, quotes, `#` comments) before invoking `brush-parser`.
pub(super) fn check_preparse_limits(cmd: &str) -> Result<(), Decision> {
    if cmd.len() > MAX_SHELL_CMD_BYTES {
        return Err(Decision::deny(format!(
            "shell command exceeds maximum size of {MAX_SHELL_CMD_BYTES} bytes (fail-closed)"
        )));
    }

    let bytes = cmd.as_bytes();
    let mut st = ScanState {
        stack: Vec::with_capacity(16),
        at_word_start: true,
        at_cmd_pos: true,
        ..ScanState::default()
    };
    let mut i = 0;

    while i < bytes.len() {
        i = step_shell(bytes, i, &mut st, true)?;
    }
    finish_word(&mut st)?;

    if !st.pending_heredocs.is_empty() {
        return Err(Decision::deny("unterminated shell heredoc (fail-closed)"));
    }

    Ok(())
}

fn step_shell(
    bytes: &[u8],
    i: usize,
    st: &mut ScanState,
    allow_heredocs: bool,
) -> Result<usize, Decision> {
    let b = bytes[i];
    let top = st.stack.last().copied();

    if top == Some(Frame::SingleQuote) {
        if b == b'\'' {
            st.stack.pop();
        }
        st.at_word_start = false;
        return Ok(i + 1);
    }

    if top == Some(Frame::AnsiCQuote) {
        st.at_word_start = false;
        if b == b'\\' {
            return Ok(i + 2);
        }
        if b == b'\'' {
            st.stack.pop();
        }
        return Ok(i + 1);
    }

    if top == Some(Frame::Backtick) {
        st.clear_word();
        st.at_word_start = false;
        if b == b'\\' {
            return Ok(i + 2);
        }
        if b == b'`' {
            st.stack.pop();
        }
        return Ok(i + 1);
    }

    if b == b'\\' {
        if bytes.get(i + 1) == Some(&b'\n') {
            return Ok(i + 2);
        }
        if let Some(Frame::Paren { can_be_func_parens }) = st.stack.last_mut() {
            *can_be_func_parens = false;
        }
        st.clear_word();
        st.word_kind = WordKind::NonKeyword;
        st.brace_expect = BraceExpect::None;
        st.at_word_start = false;
        return Ok(i + 2);
    }

    if top == Some(Frame::DoubleQuote) {
        return step_in_double_quote(bytes, i, st);
    }

    step_unquoted(bytes, i, st, allow_heredocs)
}

fn step_in_double_quote(bytes: &[u8], i: usize, st: &mut ScanState) -> Result<usize, Decision> {
    match bytes[i] {
        b'"' => {
            st.stack.pop();
            st.at_word_start = false;
            Ok(i + 1)
        }
        b'$' => step_dollar_in_double_quote(bytes, i, st),
        b'`' => {
            push_frame(&mut st.stack, Frame::Backtick)?;
            st.at_word_start = false;
            Ok(i + 1)
        }
        _ => {
            st.at_word_start = false;
            Ok(i + 1)
        }
    }
}

fn step_dollar_in_double_quote(
    bytes: &[u8],
    i: usize,
    st: &mut ScanState,
) -> Result<usize, Decision> {
    let j = skip_line_cont(bytes, i + 1);
    match bytes.get(j) {
        Some(&b'$') => {
            st.at_word_start = false;
            Ok(j + 1)
        }
        Some(&b'(') => {
            let k = skip_line_cont(bytes, j + 1);
            if bytes.get(k) == Some(&b'(') {
                push_frame(&mut st.stack, Frame::Arith)?;
                st.at_word_start = false;
                Ok(k + 1)
            } else {
                push_frame(&mut st.stack, Frame::CmdSubst)?;
                st.word_kind = WordKind::Plain;
                st.at_word_start = true;
                st.at_cmd_pos = true;
                Ok(j + 1)
            }
        }
        Some(&b'{') => push_dollar_brace(bytes, j, true, st),
        Some(&b'[') => {
            push_frame(&mut st.stack, Frame::LegacyArith)?;
            st.at_word_start = false;
            Ok(j + 1)
        }
        _ => {
            st.at_word_start = false;
            Ok(i + 1)
        }
    }
}

fn step_unquoted(
    bytes: &[u8],
    i: usize,
    st: &mut ScanState,
    allow_heredocs: bool,
) -> Result<usize, Decision> {
    let top = st.stack.last().copied();
    let b = bytes[i];

    if b == b'#'
        && st.at_word_start
        && !matches!(
            top,
            Some(Frame::ParamBrace { .. } | Frame::Arith | Frame::LegacyArith)
        )
    {
        return Ok(skip_comment(bytes, i));
    }

    if is_word_delimiter(b) {
        finish_word(st)?;
    }

    if b == b'\n' {
        let non_cmd = in_extended_test(&st.stack) || is_in_non_heredoc_context(&st.stack);
        if !non_cmd {
            pop_coprocs(&mut st.stack);
        }
        if st.brace_expect == BraceExpect::FuncParens {
            st.brace_expect = BraceExpect::None;
        }
        st.at_word_start = true;
        st.at_cmd_pos = !non_cmd && !in_case_pattern(&st.stack);
        if allow_heredocs && !st.pending_heredocs.is_empty() {
            return consume_pending_heredocs(bytes, i + 1, st);
        }
        return Ok(i + 1);
    }

    if !matches!(b, b' ' | b'\t' | b'\r' | b')')
        && let Some(Frame::Paren { can_be_func_parens }) = st.stack.last_mut()
    {
        *can_be_func_parens = false;
    }

    if let Some(next_i) = try_step_heredoc_or_multi_op(bytes, i, st, allow_heredocs)? {
        return Ok(next_i);
    }

    step_unquoted_token(bytes, i, st)
}

fn try_step_heredoc_or_multi_op(
    bytes: &[u8],
    i: usize,
    st: &mut ScanState,
    allow_heredocs: bool,
) -> Result<Option<usize>, Decision> {
    let b = bytes[i];
    if matches!(b, b'<' | b'>')
        && !in_extended_test(&st.stack)
        && !is_in_non_heredoc_context(&st.stack)
    {
        let j = skip_line_cont(bytes, i + 1);
        if b == b'<' && allow_heredocs && bytes.get(j) == Some(&b'<') {
            st.brace_expect = BraceExpect::None;
            st.at_word_start = false;
            let k = skip_line_cont(bytes, j + 1);
            if bytes.get(k) == Some(&b'<') {
                return Ok(Some(k + 1));
            }
            if in_ambiguous_arith_paren(&st.stack) {
                return Err(Decision::deny(
                    "ambiguous '<<' inside '((...))' (fail-closed)",
                ));
            }
            return Ok(Some(parse_heredoc_header(bytes, k, st)));
        }
        if bytes.get(j) == Some(&b'(') {
            push_frame(&mut st.stack, Frame::ProcSubst)?;
            st.clear_word();
            st.word_kind = WordKind::Plain;
            st.brace_expect = BraceExpect::None;
            st.at_word_start = true;
            st.at_cmd_pos = true;
            return Ok(Some(j + 1));
        }
    }

    if b == b';' {
        let j = skip_line_cont(bytes, i + 1);
        if matches!(bytes.get(j), Some(&b';' | &b'&')) {
            let non_cmd = in_extended_test(&st.stack) || is_in_non_heredoc_context(&st.stack);
            if !non_cmd {
                pop_coprocs(&mut st.stack);
                if let Some(Frame::CaseBody { in_pattern }) = st.stack.last_mut() {
                    *in_pattern = true;
                }
            }
            st.brace_expect = BraceExpect::None;
            st.at_word_start = true;
            st.at_cmd_pos = !non_cmd && !in_case_pattern(&st.stack);
            let next = if bytes.get(j) == Some(&b';') {
                let k = skip_line_cont(bytes, j + 1);
                if bytes.get(k) == Some(&b'&') {
                    k + 1
                } else {
                    j + 1
                }
            } else {
                j + 1
            };
            return Ok(Some(next));
        }
    }

    if matches!(b, b'&' | b'|') {
        let j = skip_line_cont(bytes, i + 1);
        if bytes.get(j) == Some(&b) {
            let base = st.stack.len();
            if let Some(expr_depth) = in_extended_test_mut(&mut st.stack) {
                *expr_depth = expr_depth.saturating_add(1);
                check_depth(base.saturating_add(*expr_depth))?;
            } else if is_in_non_heredoc_context(&st.stack) {
                st.at_cmd_pos = false;
            } else {
                pop_coprocs(&mut st.stack);
                clear_stale_case_depth(st);
                st.at_cmd_pos = !in_case_pattern(&st.stack);
            }
            st.brace_expect = BraceExpect::None;
            st.at_word_start = true;
            return Ok(Some(j + 1));
        }
    }

    Ok(None)
}

fn step_unquoted_token(bytes: &[u8], i: usize, st: &mut ScanState) -> Result<usize, Decision> {
    if bytes[i] == b'$' {
        return step_dollar_token(bytes, i, st);
    }
    let top = st.stack.last().copied();
    match bytes[i] {
        b' ' | b'\t' | b'\r' => {
            st.at_word_start = true;
            Ok(i + 1)
        }
        b';' | b'&' | b'|' => {
            let non_cmd = in_extended_test(&st.stack) || is_in_non_heredoc_context(&st.stack);
            if !non_cmd {
                pop_coprocs(&mut st.stack);
                clear_stale_case_depth(st);
            }
            st.brace_expect = BraceExpect::None;
            st.at_word_start = true;
            st.at_cmd_pos = !non_cmd && !in_case_pattern(&st.stack);
            Ok(i + 1)
        }
        b'\'' | b'"' | b'`' => step_quote_or_backtick(bytes[i], i, st),
        b'(' | b')' | b'{' | b'}' | b'[' | b']' => step_delimiters(bytes, i, st, top),
        other => {
            if other == b'=' {
                st.word_has_eq = true;
            }
            if st.word_buf.len() < 16 {
                st.word_buf.push(other);
            }
            st.at_word_start = false;
            Ok(i + 1)
        }
    }
}

fn step_quote_or_backtick(b: u8, i: usize, st: &mut ScanState) -> Result<usize, Decision> {
    if b == b'\''
        && matches!(
            st.stack.last(),
            Some(Frame::ParamBrace {
                in_double_quote: true,
                ..
            })
        )
    {
        st.at_word_start = false;
        return Ok(i + 1);
    }
    st.clear_word();
    st.word_kind = WordKind::NonKeyword;
    st.brace_expect = BraceExpect::None;
    let frame = match b {
        b'\'' => Frame::SingleQuote,
        b'"' => Frame::DoubleQuote,
        _ => Frame::Backtick,
    };
    push_frame(&mut st.stack, frame)?;
    st.at_word_start = false;
    Ok(i + 1)
}

fn step_delimiters(
    bytes: &[u8],
    i: usize,
    st: &mut ScanState,
    top: Option<Frame>,
) -> Result<usize, Decision> {
    if matches!(top, Some(Frame::ParamBrace { .. })) {
        return step_param_brace_delim(bytes[i], i, st);
    }

    match bytes[i] {
        b'(' => step_open_paren(bytes, i, st),
        b'{' => {
            if in_extended_test(&st.stack) {
                st.at_word_start = false;
                st.brace_expect = BraceExpect::None;
                return Ok(i + 1);
            }
            let next_is_ws = bytes
                .get(skip_line_cont(bytes, i + 1))
                .is_none_or(|&c| matches!(c, b' ' | b'\t' | b'\n' | b'\r'));
            let body_ready = st.brace_expect.is_body_ready();
            let can_open_brace = (st.at_cmd_pos && st.at_word_start)
                || (body_ready && st.word_buf.is_empty() && st.word_kind == WordKind::Plain);
            st.brace_expect = BraceExpect::None;
            if next_is_ws && can_open_brace {
                push_frame(&mut st.stack, Frame::Brace)?;
                st.at_word_start = true;
                st.at_cmd_pos = true;
            } else {
                st.at_word_start = false;
            }
            Ok(i + 1)
        }
        b'[' => step_open_bracket(bytes, i, st),
        b')' => Ok(step_close_paren(bytes, i, st, top)),
        b'}' => {
            st.brace_expect = BraceExpect::None;
            if in_extended_test(&st.stack) {
                st.at_word_start = false;
                return Ok(i + 1);
            }
            if st.at_cmd_pos && st.at_word_start {
                let next_is_delim = bytes
                    .get(skip_line_cont(bytes, i + 1))
                    .is_none_or(|&c| is_shell_metachar_or_ws(c));
                let can_close = match st
                    .stack
                    .iter()
                    .rev()
                    .find(|f| !matches!(f, Frame::Coproc { .. } | Frame::Time { .. }))
                {
                    Some(Frame::NoforkSubst) => true,
                    Some(Frame::Brace) => next_is_delim,
                    _ => false,
                };
                if can_close {
                    pop_coprocs(&mut st.stack);
                    st.stack.pop();
                    prune_deeper_case_depths(st);
                }
            }
            st.at_word_start = false;
            st.at_cmd_pos = false;
            Ok(i + 1)
        }
        b']' => Ok(step_close_bracket(bytes, i, st)),
        _ => Ok(i + 1),
    }
}

fn step_param_brace_delim(b: u8, i: usize, st: &mut ScanState) -> Result<usize, Decision> {
    st.at_word_start = false;
    let base = st.stack.len();
    if let Some(Frame::ParamBrace {
        paren_depth,
        bracket_depth,
        ..
    }) = st.stack.last_mut()
    {
        match b {
            b'(' => {
                *paren_depth = paren_depth.saturating_add(1);
                check_depth(
                    base.saturating_add(*paren_depth)
                        .saturating_add(*bracket_depth),
                )?;
            }
            b')' => {
                *paren_depth = paren_depth.saturating_sub(1);
            }
            b'[' => {
                *bracket_depth = bracket_depth.saturating_add(1);
                check_depth(
                    base.saturating_add(*paren_depth)
                        .saturating_add(*bracket_depth),
                )?;
            }
            b']' => {
                *bracket_depth = bracket_depth.saturating_sub(1);
            }
            b'}' => {
                st.stack.pop();
            }
            _ => {}
        }
    }
    Ok(i + 1)
}

fn step_open_paren(bytes: &[u8], i: usize, st: &mut ScanState) -> Result<usize, Decision> {
    if st.at_word_start && in_case_pattern(&st.stack) {
        return Ok(i + 1);
    }
    let prev_brace_expect = st.brace_expect;
    let body_ready = prev_brace_expect.is_body_ready();
    st.brace_expect = BraceExpect::None;
    let in_ext_test = in_extended_test(&st.stack);
    let j = skip_line_cont(bytes, i + 1);
    let can_open_arith = (st.at_cmd_pos && st.at_word_start)
        || (body_ready && st.word_buf.is_empty() && st.word_kind == WordKind::Plain);
    if can_open_arith && !in_ext_test && !in_arith_context(&st.stack) && bytes.get(j) == Some(&b'(')
    {
        push_frame(&mut st.stack, Frame::Arith)?;
        st.at_word_start = false;
        st.at_cmd_pos = false;
        return Ok(j + 1);
    }
    let can_be_func_parens = matches!(
        prev_brace_expect,
        BraceExpect::FuncParens | BraceExpect::OptFuncParens
    ) && !in_ext_test
        && !in_arith_context(&st.stack)
        && !matches!(st.stack.last(), Some(Frame::Bracket));
    push_frame(&mut st.stack, Frame::Paren { can_be_func_parens })?;
    st.at_word_start = true;
    st.at_cmd_pos = !in_ext_test && !in_arith_context(&st.stack);
    Ok(i + 1)
}

fn step_close_paren(bytes: &[u8], i: usize, st: &mut ScanState, top: Option<Frame>) -> usize {
    if top == Some(Frame::Arith) {
        let j = skip_line_cont(bytes, i + 1);
        st.brace_expect = BraceExpect::None;
        if bytes.get(j) == Some(&b')') {
            st.stack.pop();
            prune_deeper_case_depths(st);
            st.at_word_start = false;
            st.at_cmd_pos = false;
            return j + 1;
        }
        // Single `)` directly closing `Frame::Arith` means `((` opened nested subshells,
        // not an arithmetic command (e.g. `((a) && (b))`).
        if let Some(last) = st.stack.last_mut() {
            *last = Frame::AmbiguousArithParen;
        }
        st.at_word_start = false;
        st.at_cmd_pos = false;
        return i + 1;
    }
    pop_coprocs(&mut st.stack);
    match st.stack.last_mut() {
        Some(Frame::CaseBody { in_pattern }) if *in_pattern => {
            *in_pattern = false;
            st.brace_expect = BraceExpect::None;
            st.at_word_start = true;
            st.at_cmd_pos = true;
        }
        Some(
            Frame::CmdSubst | Frame::ProcSubst | Frame::Paren { .. } | Frame::AmbiguousArithParen,
        ) => {
            let popped = st.stack.pop();
            prune_deeper_case_depths(st);
            st.brace_expect = if popped
                == Some(Frame::Paren {
                    can_be_func_parens: true,
                })
                && !in_arith_context(&st.stack)
                && !in_extended_test(&st.stack)
                && !matches!(st.stack.last(), Some(Frame::Bracket))
            {
                BraceExpect::Body
            } else {
                BraceExpect::None
            };
            st.at_word_start = false;
            st.at_cmd_pos = false;
        }
        _ => {
            st.brace_expect = BraceExpect::None;
            st.at_word_start = false;
            st.at_cmd_pos = false;
        }
    }
    i + 1
}

fn step_open_bracket(bytes: &[u8], i: usize, st: &mut ScanState) -> Result<usize, Decision> {
    let body_ready = st.brace_expect.is_body_ready();
    st.brace_expect = BraceExpect::None;
    let can_open_test = (st.at_cmd_pos && st.at_word_start)
        || (body_ready && st.word_buf.is_empty() && st.word_kind == WordKind::Plain);
    if can_open_test {
        let j = skip_line_cont(bytes, i + 1);
        if bytes.get(j) == Some(&b'[') {
            let k = skip_line_cont(bytes, j + 1);
            if bytes
                .get(k)
                .is_none_or(|&c| matches!(c, b' ' | b'\t' | b'\n' | b'\r'))
            {
                push_frame(&mut st.stack, Frame::ExtendedTest { expr_depth: 0 })?;
                st.at_word_start = true;
                st.at_cmd_pos = false;
                return Ok(j + 1);
            }
        }
    }
    st.clear_word();
    st.word_kind = WordKind::NonKeyword;
    push_frame(&mut st.stack, Frame::Bracket)?;
    st.at_word_start = false;
    Ok(i + 1)
}

fn step_close_bracket(bytes: &[u8], i: usize, st: &mut ScanState) -> usize {
    st.brace_expect = BraceExpect::None;
    if st.at_word_start && in_extended_test(&st.stack) {
        let j = skip_line_cont(bytes, i + 1);
        let next_is_meta = bytes
            .get(skip_line_cont(bytes, j + 1))
            .is_none_or(|&c| is_shell_metachar_or_ws(c));
        if bytes.get(j) == Some(&b']') && next_is_meta {
            while let Some(frame) = st.stack.pop() {
                if matches!(frame, Frame::ExtendedTest { .. }) {
                    break;
                }
            }
            st.at_word_start = false;
            st.at_cmd_pos = false;
            return j + 1;
        }
    }
    if matches!(st.stack.last(), Some(Frame::Bracket | Frame::LegacyArith)) {
        st.stack.pop();
        prune_deeper_case_depths(st);
    }
    st.at_word_start = false;
    i + 1
}

fn step_dollar_token(bytes: &[u8], i: usize, st: &mut ScanState) -> Result<usize, Decision> {
    st.clear_word();
    st.word_kind = WordKind::NonKeyword;
    st.brace_expect = BraceExpect::None;
    let j = skip_line_cont(bytes, i + 1);
    match bytes.get(j) {
        Some(&b'$') => {
            st.at_word_start = false;
            Ok(j + 1)
        }
        Some(&b'\'') => {
            if !matches!(
                st.stack.last(),
                Some(Frame::ParamBrace {
                    in_double_quote: true,
                    ..
                })
            ) {
                push_frame(&mut st.stack, Frame::AnsiCQuote)?;
            }
            st.at_word_start = false;
            Ok(j + 1)
        }
        Some(&b'(') => {
            let k = skip_line_cont(bytes, j + 1);
            if bytes.get(k) == Some(&b'(') {
                push_frame(&mut st.stack, Frame::Arith)?;
                st.at_word_start = false;
                Ok(k + 1)
            } else {
                push_frame(&mut st.stack, Frame::CmdSubst)?;
                st.word_kind = WordKind::Plain;
                st.at_word_start = true;
                st.at_cmd_pos = true;
                Ok(j + 1)
            }
        }
        Some(&b'{') => {
            let in_dq = matches!(
                st.stack.last(),
                Some(Frame::ParamBrace {
                    in_double_quote: true,
                    ..
                })
            );
            push_dollar_brace(bytes, j, in_dq, st)
        }
        Some(&b'[') => {
            push_frame(&mut st.stack, Frame::LegacyArith)?;
            st.at_word_start = false;
            Ok(j + 1)
        }
        _ => {
            st.at_word_start = false;
            Ok(i + 1)
        }
    }
}

fn finish_word(st: &mut ScanState) -> Result<(), Decision> {
    if st.word_buf.is_empty() {
        if st.word_kind == WordKind::NonKeyword {
            st.word_kind = WordKind::Plain;
            st.brace_expect = if st.brace_expect == BraceExpect::FuncName {
                BraceExpect::OptFuncParens
            } else {
                BraceExpect::None
            };
            st.at_cmd_pos = false;
        }
        return Ok(());
    }

    let is_plain = st.word_kind == WordKind::Plain;
    st.word_kind = WordKind::Plain;
    let prev_brace_expect = st.brace_expect;
    st.brace_expect = BraceExpect::None;
    let word_has_eq = st.word_has_eq;
    st.word_has_eq = false;
    let word = std::mem::take(&mut st.word_buf);
    let is_compound_opener = matches!(
        word.as_slice(),
        b"if" | b"while" | b"until" | b"for" | b"case" | b"coproc" | b"time"
    );
    let cmd_pos =
        is_plain && (st.at_cmd_pos || (prev_brace_expect.is_body_ready() && is_compound_opener));

    if prev_brace_expect == BraceExpect::FuncName {
        st.brace_expect = BraceExpect::OptFuncParens;
        st.at_cmd_pos = false;
        return Ok(());
    }

    if is_plain && word.as_slice() == b"!" {
        let base = st.stack.len();
        if let Some(expr_depth) = in_extended_test_mut(&mut st.stack) {
            *expr_depth = expr_depth.saturating_add(1);
            return check_depth(base.saturating_add(*expr_depth));
        }
        st.at_cmd_pos = cmd_pos;
        return Ok(());
    }

    if is_plain && word.as_slice() == b"in" && st.saw_case_depths.last() == Some(&st.stack.len()) {
        st.saw_case_depths.pop();
        push_frame(&mut st.stack, Frame::CaseBody { in_pattern: true })?;
        st.at_word_start = true;
        st.at_cmd_pos = false;
        return Ok(());
    }

    if is_plain && word.as_slice() == b"esac" && (cmd_pos || in_case_pattern(&st.stack)) {
        pop_coprocs(&mut st.stack);
        clear_stale_case_depth(st);
        if matches!(st.stack.last(), Some(Frame::CaseBody { .. })) {
            st.stack.pop();
        }
        prune_deeper_case_depths(st);
        st.at_cmd_pos = false;
        return Ok(());
    }

    if !cmd_pos || in_case_pattern(&st.stack) {
        st.at_cmd_pos =
            is_plain && word.as_slice() == b"do" && st.stack.last() == Some(&Frame::Loop);
        return Ok(());
    }

    finish_cmd_keyword(word.as_slice(), word_has_eq, st)
}

fn finish_cmd_keyword(word: &[u8], word_has_eq: bool, st: &mut ScanState) -> Result<(), Decision> {
    match word {
        b"case" => {
            let depth = st.stack.len();
            if st.saw_case_depths.last() != Some(&depth) {
                st.saw_case_depths.push(depth);
            }
            st.at_cmd_pos = false;
        }
        b"if" => {
            push_frame(&mut st.stack, Frame::If)?;
            st.at_cmd_pos = true;
        }
        b"fi" => {
            pop_coprocs(&mut st.stack);
            if st.stack.last() == Some(&Frame::If) {
                st.stack.pop();
            }
            st.at_cmd_pos = false;
        }
        b"while" | b"until" | b"for" => {
            push_frame(&mut st.stack, Frame::Loop)?;
            st.at_cmd_pos = true;
        }
        b"done" => {
            pop_coprocs(&mut st.stack);
            if st.stack.last() == Some(&Frame::Loop) {
                st.stack.pop();
            }
            st.at_cmd_pos = false;
        }
        b"then" | b"do" | b"elif" | b"else" => {
            pop_coprocs(&mut st.stack);
            st.at_cmd_pos = true;
        }
        b"function" => {
            st.brace_expect = BraceExpect::FuncName;
            st.at_cmd_pos = false;
        }
        b"coproc" => {
            push_frame(&mut st.stack, Frame::Coproc { saw_name: false })?;
            st.at_cmd_pos = true;
        }
        b"time" => {
            push_frame(&mut st.stack, Frame::Time { allow_flags: true })?;
            st.at_cmd_pos = true;
        }
        b"-p" if matches!(st.stack.last(), Some(Frame::Time { allow_flags: true })) => {
            st.at_cmd_pos = true;
        }
        b"--" if matches!(st.stack.last(), Some(Frame::Time { allow_flags: true })) => {
            if let Some(Frame::Time { allow_flags }) = st.stack.last_mut() {
                *allow_flags = false;
            }
            st.at_cmd_pos = true;
        }
        _ => {
            if let Some(Frame::Coproc { saw_name }) = st.stack.last_mut()
                && !*saw_name
            {
                *saw_name = true;
                if !word_has_eq {
                    st.brace_expect = BraceExpect::Body;
                }
            } else if !word_has_eq {
                st.brace_expect = BraceExpect::FuncParens;
            }
            st.at_cmd_pos = false;
        }
    }
    Ok(())
}

fn parse_heredoc_header(bytes: &[u8], mut i: usize, st: &mut ScanState) -> usize {
    i = skip_line_cont(bytes, i);
    let strip_tabs = if bytes.get(i) == Some(&b'-') {
        i += 1;
        true
    } else {
        false
    };
    loop {
        i = skip_line_cont(bytes, i);
        if i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        } else {
            break;
        }
    }

    let mut delimiter: Vec<u8> = Vec::new();
    let mut quoted = false;
    let mut saw_token = false;
    while i < bytes.len() {
        let b = bytes[i];
        if matches!(
            b,
            b' ' | b'\t' | b'\n' | b'\r' | b';' | b'&' | b'|' | b'(' | b')' | b'<' | b'>'
        ) {
            break;
        }
        if b == b'\\' && bytes.get(i + 1) == Some(&b'\n') {
            i += 2;
            continue;
        }
        saw_token = true;
        i = consume_heredoc_delim_unit(bytes, i, &mut delimiter, &mut quoted);
    }

    if saw_token {
        st.pending_heredocs.push(PendingHeredoc {
            delimiter,
            strip_tabs,
            quoted,
        });
    }
    i
}

fn consume_heredoc_delim_unit(
    bytes: &[u8],
    mut i: usize,
    delimiter: &mut Vec<u8>,
    quoted: &mut bool,
) -> usize {
    match bytes[i] {
        b'\'' => {
            *quoted = true;
            i += 1;
            while i < bytes.len() && bytes[i] != b'\'' {
                delimiter.push(bytes[i]);
                i += 1;
            }
            if i < bytes.len() { i + 1 } else { i }
        }
        b'"' => {
            *quoted = true;
            i += 1;
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' && bytes.get(i + 1) == Some(&b'\n') {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                }
                delimiter.push(bytes[i]);
                i += 1;
            }
            if i < bytes.len() { i + 1 } else { i }
        }
        b'\\' => {
            *quoted = true;
            if i + 1 < bytes.len() {
                delimiter.push(bytes[i + 1]);
                i + 2
            } else {
                i + 1
            }
        }
        other => {
            delimiter.push(other);
            i + 1
        }
    }
}

fn consume_pending_heredocs(
    bytes: &[u8],
    mut i: usize,
    st: &mut ScanState,
) -> Result<usize, Decision> {
    let docs = std::mem::take(&mut st.pending_heredocs);
    for doc in docs {
        let base_len = st.stack.len();
        let mut heredoc_st = ScanState {
            stack: st.stack.clone(),
            at_word_start: true,
            at_cmd_pos: true,
            ..ScanState::default()
        };
        let mut found = false;
        let mut body: Vec<u8> = Vec::new();
        while i <= bytes.len() {
            let line_start = i;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            let line_end = i;
            if i < bytes.len() && bytes[i] == b'\n' {
                i += 1;
            }
            let raw_line = &bytes[line_start..line_end];
            let trimmed = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
            let candidate = if doc.strip_tabs {
                trim_leading_tabs(trimmed)
            } else {
                trimmed
            };
            if candidate == doc.delimiter.as_slice() {
                found = true;
                break;
            }
            if !doc.quoted {
                body.extend_from_slice(candidate);
                body.push(b'\n');
            }
            if line_end == bytes.len() {
                break;
            }
        }
        if !found {
            return Err(Decision::deny("unterminated shell heredoc (fail-closed)"));
        }
        if !doc.quoted && !body.is_empty() {
            scan_unquoted_heredoc(&body, base_len, &mut heredoc_st)?;
        }
    }
    Ok(i)
}

/// Scans an unquoted heredoc body in a single linear pass with preserved `\n` boundaries.
/// At heredoc top level (`stack.len() == base_len`), `'` and `"` are literal characters;
/// inside any opened `$(...)`, `${...}`, `$((...))`, `$[...]`, or backtick, full shell rules apply.
fn scan_unquoted_heredoc(body: &[u8], base_len: usize, st: &mut ScanState) -> Result<(), Decision> {
    let mut j = 0;
    while j < body.len() {
        if st.stack.len() > base_len {
            j = step_shell(body, j, st, false)?;
            continue;
        }
        match body[j] {
            b'\\' => j += 2,
            b'$' => {
                j = step_heredoc_dollar(body, j, st)?;
            }
            b'`' => {
                push_frame(&mut st.stack, Frame::Backtick)?;
                st.at_word_start = false;
                j += 1;
            }
            _ => j += 1,
        }
    }
    Ok(())
}

fn step_heredoc_dollar(body: &[u8], j: usize, st: &mut ScanState) -> Result<usize, Decision> {
    let k = skip_line_cont(body, j + 1);
    match body.get(k) {
        Some(&b'$') => Ok(k + 1),
        Some(&b'(') => {
            let m = skip_line_cont(body, k + 1);
            if body.get(m) == Some(&b'(') {
                push_frame(&mut st.stack, Frame::Arith)?;
                st.at_word_start = false;
                Ok(m + 1)
            } else {
                push_frame(&mut st.stack, Frame::CmdSubst)?;
                st.word_kind = WordKind::Plain;
                st.at_word_start = true;
                st.at_cmd_pos = true;
                Ok(k + 1)
            }
        }
        Some(&b'{') => push_dollar_brace(body, k, true, st),
        Some(&b'[') => {
            push_frame(&mut st.stack, Frame::LegacyArith)?;
            st.at_word_start = false;
            Ok(k + 1)
        }
        _ => Ok(j + 1),
    }
}

fn is_shell_metachar_or_ws(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'\t' | b'\n' | b'\r' | b';' | b'&' | b'|' | b'(' | b')' | b'<' | b'>'
    )
}

fn is_word_delimiter(b: u8) -> bool {
    is_shell_metachar_or_ws(b) || matches!(b, b'{' | b'}')
}

fn clear_stale_case_depth(st: &mut ScanState) {
    while st
        .saw_case_depths
        .last()
        .is_some_and(|&d| d >= st.stack.len())
    {
        st.saw_case_depths.pop();
    }
}

fn prune_deeper_case_depths(st: &mut ScanState) {
    while st
        .saw_case_depths
        .last()
        .is_some_and(|&d| d > st.stack.len())
    {
        st.saw_case_depths.pop();
    }
}

fn skip_line_cont(bytes: &[u8], mut i: usize) -> usize {
    while bytes.get(i) == Some(&b'\\') && bytes.get(i + 1) == Some(&b'\n') {
        i += 2;
    }
    i
}

fn push_dollar_brace(
    bytes: &[u8],
    brace_idx: usize,
    in_double_quote: bool,
    st: &mut ScanState,
) -> Result<usize, Decision> {
    let k = skip_line_cont(bytes, brace_idx + 1);
    if matches!(bytes.get(k), None | Some(b' ' | b'\t' | b'\n' | b'|')) {
        push_frame(&mut st.stack, Frame::NoforkSubst)?;
        st.word_kind = WordKind::Plain;
        st.at_word_start = true;
        st.at_cmd_pos = true;
        Ok(if bytes.get(k) == Some(&b'|') {
            k + 1
        } else {
            brace_idx + 1
        })
    } else {
        push_frame(
            &mut st.stack,
            Frame::ParamBrace {
                paren_depth: 0,
                bracket_depth: 0,
                in_double_quote,
            },
        )?;
        st.at_word_start = false;
        Ok(brace_idx + 1)
    }
}

fn pop_coprocs(stack: &mut Vec<Frame>) {
    while matches!(
        stack.last(),
        Some(Frame::Coproc { .. } | Frame::Time { .. })
    ) {
        stack.pop();
    }
}

fn in_arith_context(stack: &[Frame]) -> bool {
    for frame in stack.iter().rev() {
        match frame {
            Frame::Arith | Frame::LegacyArith => return true,
            Frame::CmdSubst | Frame::ProcSubst | Frame::NoforkSubst | Frame::Backtick => {
                return false;
            }
            _ => {}
        }
    }
    false
}

fn in_case_pattern(stack: &[Frame]) -> bool {
    matches!(stack.last(), Some(Frame::CaseBody { in_pattern: true }))
}

fn in_ambiguous_arith_paren(stack: &[Frame]) -> bool {
    for frame in stack.iter().rev() {
        match frame {
            Frame::AmbiguousArithParen => return true,
            Frame::CmdSubst | Frame::ProcSubst | Frame::NoforkSubst | Frame::Backtick => {
                return false;
            }
            _ => {}
        }
    }
    false
}

fn in_extended_test(stack: &[Frame]) -> bool {
    for frame in stack.iter().rev() {
        match frame {
            Frame::ExtendedTest { .. } => return true,
            Frame::Paren { .. } | Frame::AmbiguousArithParen | Frame::Bracket => {}
            _ => return false,
        }
    }
    false
}

fn in_extended_test_mut(stack: &mut [Frame]) -> Option<&mut usize> {
    for frame in stack.iter_mut().rev() {
        match frame {
            Frame::ExtendedTest { expr_depth } => return Some(expr_depth),
            Frame::Paren { .. } | Frame::AmbiguousArithParen | Frame::Bracket => {}
            _ => return None,
        }
    }
    None
}

fn is_in_non_heredoc_context(stack: &[Frame]) -> bool {
    for frame in stack.iter().rev() {
        match frame {
            Frame::Arith | Frame::LegacyArith | Frame::ParamBrace { .. } => return true,
            Frame::CmdSubst | Frame::ProcSubst | Frame::NoforkSubst | Frame::Backtick => {
                return false;
            }
            _ => {}
        }
    }
    false
}

fn trim_leading_tabs(mut line: &[u8]) -> &[u8] {
    while let Some(rest) = line.strip_prefix(b"\t") {
        line = rest;
    }
    line
}

fn skip_comment(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i] != b'\n' {
        i += 1;
    }
    i
}

fn push_frame(stack: &mut Vec<Frame>, frame: Frame) -> Result<(), Decision> {
    stack.push(frame);
    check_depth(stack.len())
}

fn check_depth(depth: usize) -> Result<(), Decision> {
    if depth > MAX_AST_DEPTH {
        Err(Decision::deny(format!(
            "shell command nesting depth exceeds maximum limit of {MAX_AST_DEPTH} (fail-closed)"
        )))
    } else {
        Ok(())
    }
}
