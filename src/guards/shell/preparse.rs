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
    Backtick,
    ParamBrace,
    Paren,
    Brace,
    Arith,
    CaseBody { in_pattern: bool },
}

#[derive(Debug, Clone)]
struct PendingHeredoc {
    delimiter: Vec<u8>,
    strip_tabs: bool,
    quoted: bool,
}

#[derive(Default)]
struct ScanState {
    stack: Vec<Frame>,
    at_word_start: bool,
    word_buf: Vec<u8>,
    saw_case_keyword: bool,
    pending_heredocs: Vec<PendingHeredoc>,
}

/// Performs a linear-time stack-based pre-parse check for byte length and grouping depth
/// (`(`, `{`, `` ` ``, `$(`, `${`, `$((`, `case ... in`, heredocs, quotes, `#` comments) before
/// invoking `brush-parser`.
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
        ..ScanState::default()
    };
    let mut i = 0;

    while i < bytes.len() {
        i = step_shell(bytes, i, &mut st, true)?;
    }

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

    if b == b'\\' {
        st.word_buf.clear();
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
        b'$' if bytes.get(i + 1) == Some(&b'(') && bytes.get(i + 2) == Some(&b'(') => {
            push_frame(&mut st.stack, Frame::Arith)?;
            st.at_word_start = false;
            Ok(i + 3)
        }
        b'$' if bytes.get(i + 1) == Some(&b'(') => {
            push_frame(&mut st.stack, Frame::CmdSubst)?;
            st.at_word_start = true;
            Ok(i + 2)
        }
        b'$' if bytes.get(i + 1) == Some(&b'{') => {
            push_frame(&mut st.stack, Frame::ParamBrace)?;
            st.at_word_start = false;
            Ok(i + 2)
        }
        b'`' => {
            push_frame(&mut st.stack, Frame::Backtick)?;
            st.at_word_start = true;
            Ok(i + 1)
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

    if b == b'#' && st.at_word_start && !matches!(top, Some(Frame::ParamBrace | Frame::Arith)) {
        return Ok(skip_comment(bytes, i));
    }

    if matches!(
        b,
        b' ' | b'\t' | b'\n' | b'\r' | b';' | b'&' | b'|' | b'(' | b')' | b'{' | b'}' | b'<'
    ) {
        finish_word(st)?;
    }

    if b == b'\n' {
        st.at_word_start = true;
        if allow_heredocs && !st.pending_heredocs.is_empty() {
            return consume_pending_heredocs(bytes, i + 1, st);
        }
        return Ok(i + 1);
    }

    if allow_heredocs
        && b == b'<'
        && bytes.get(i + 1) == Some(&b'<')
        && !is_in_non_heredoc_context(&st.stack)
    {
        st.at_word_start = false;
        if bytes.get(i + 2) == Some(&b'<') {
            return Ok(i + 3);
        }
        return Ok(parse_heredoc_header(bytes, i + 2, st));
    }

    if b == b';' && bytes.get(i + 1) == Some(&b';') {
        if let Some(Frame::CaseBody { in_pattern }) = st.stack.last_mut() {
            *in_pattern = true;
        }
        st.at_word_start = true;
        return Ok(i + 2);
    }

    step_unquoted_token(bytes, i, st, top)
}

fn step_unquoted_token(
    bytes: &[u8],
    i: usize,
    st: &mut ScanState,
    top: Option<Frame>,
) -> Result<usize, Decision> {
    if bytes[i] == b'$' {
        return step_dollar_token(bytes, i, st);
    }
    match bytes[i] {
        b' ' | b'\t' | b'\r' | b';' | b'&' | b'|' => {
            st.at_word_start = true;
            Ok(i + 1)
        }
        b'\'' => {
            st.word_buf.clear();
            push_frame(&mut st.stack, Frame::SingleQuote)?;
            st.at_word_start = false;
            Ok(i + 1)
        }
        b'"' => {
            st.word_buf.clear();
            push_frame(&mut st.stack, Frame::DoubleQuote)?;
            st.at_word_start = false;
            Ok(i + 1)
        }
        b'`' => {
            st.word_buf.clear();
            if top == Some(Frame::Backtick) {
                st.stack.pop();
                st.at_word_start = false;
            } else {
                push_frame(&mut st.stack, Frame::Backtick)?;
                st.at_word_start = true;
            }
            Ok(i + 1)
        }
        b'(' | b'{' | b')' if top == Some(Frame::ParamBrace) => {
            st.at_word_start = false;
            Ok(i + 1)
        }
        b'(' if st.at_word_start && bytes.get(i + 1) == Some(&b'(') => {
            push_frame(&mut st.stack, Frame::Arith)?;
            st.at_word_start = false;
            Ok(i + 2)
        }
        b'(' => {
            push_frame(&mut st.stack, Frame::Paren)?;
            st.at_word_start = true;
            Ok(i + 1)
        }
        b'{' => {
            push_frame(&mut st.stack, Frame::Brace)?;
            st.at_word_start = true;
            Ok(i + 1)
        }
        b')' if top == Some(Frame::Arith) && bytes.get(i + 1) == Some(&b')') => {
            st.stack.pop();
            st.at_word_start = false;
            Ok(i + 2)
        }
        b')' => {
            handle_close_paren(st);
            Ok(i + 1)
        }
        b'}' => {
            if matches!(top, Some(Frame::ParamBrace | Frame::Brace)) {
                st.stack.pop();
            }
            st.at_word_start = false;
            Ok(i + 1)
        }
        other => {
            if st.word_buf.len() < 16 {
                st.word_buf.push(other);
            }
            st.at_word_start = false;
            Ok(i + 1)
        }
    }
}

fn step_dollar_token(bytes: &[u8], i: usize, st: &mut ScanState) -> Result<usize, Decision> {
    st.word_buf.clear();
    match bytes.get(i + 1) {
        Some(&b'\'') => {
            push_frame(&mut st.stack, Frame::AnsiCQuote)?;
            st.at_word_start = false;
            Ok(i + 2)
        }
        Some(&b'(') if bytes.get(i + 2) == Some(&b'(') => {
            push_frame(&mut st.stack, Frame::Arith)?;
            st.at_word_start = false;
            Ok(i + 3)
        }
        Some(&b'(') => {
            push_frame(&mut st.stack, Frame::CmdSubst)?;
            st.at_word_start = true;
            Ok(i + 2)
        }
        Some(&b'{') => {
            push_frame(&mut st.stack, Frame::ParamBrace)?;
            st.at_word_start = false;
            Ok(i + 2)
        }
        _ => {
            st.at_word_start = false;
            Ok(i + 1)
        }
    }
}

fn handle_close_paren(st: &mut ScanState) {
    match st.stack.last_mut() {
        Some(Frame::CaseBody { in_pattern }) if *in_pattern => {
            *in_pattern = false;
            st.at_word_start = true;
        }
        Some(Frame::CmdSubst | Frame::Paren) => {
            st.stack.pop();
            st.at_word_start = false;
        }
        _ => {
            st.at_word_start = false;
        }
    }
}

fn finish_word(st: &mut ScanState) -> Result<(), Decision> {
    if st.word_buf.is_empty() {
        return Ok(());
    }
    match st.word_buf.as_slice() {
        b"case" => st.saw_case_keyword = true,
        b"in" if st.saw_case_keyword => {
            st.saw_case_keyword = false;
            push_frame(&mut st.stack, Frame::CaseBody { in_pattern: true })?;
        }
        b"esac" => {
            st.saw_case_keyword = false;
            if matches!(st.stack.last(), Some(Frame::CaseBody { .. })) {
                st.stack.pop();
            }
        }
        _ => {}
    }
    st.word_buf.clear();
    Ok(())
}

fn parse_heredoc_header(bytes: &[u8], mut i: usize, st: &mut ScanState) -> usize {
    let strip_tabs = if bytes.get(i) == Some(&b'-') {
        i += 1;
        true
    } else {
        false
    };
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
        i += 1;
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
        saw_token = true;
        match b {
            b'\'' => {
                quoted = true;
                i += 1;
                while i < bytes.len() && bytes[i] != b'\'' {
                    delimiter.push(bytes[i]);
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
            }
            b'"' => {
                quoted = true;
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 1;
                    }
                    delimiter.push(bytes[i]);
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
            }
            b'\\' => {
                quoted = true;
                if i + 1 < bytes.len() {
                    delimiter.push(bytes[i + 1]);
                    i += 2;
                } else {
                    i += 1;
                }
            }
            _ => {
                delimiter.push(b);
                i += 1;
            }
        }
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
            ..ScanState::default()
        };
        let mut found = false;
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
                scan_unquoted_heredoc_line(trimmed, base_len, &mut heredoc_st)?;
                let line_continued = heredoc_st.stack.last() != Some(&Frame::SingleQuote)
                    && has_odd_trailing_backslashes(trimmed);
                if heredoc_st.stack.len() > base_len && !line_continued {
                    step_shell(b"\n", 0, &mut heredoc_st, false)?;
                }
            }
            if line_end == bytes.len() {
                break;
            }
        }
        if !found {
            return Err(Decision::deny("unterminated shell heredoc (fail-closed)"));
        }
    }
    Ok(i)
}

/// Scans an unquoted heredoc line using persistent stack state across lines.
/// At heredoc top level (`stack.len() == base_len`), `'` and `"` are literal characters;
/// inside any opened `$(...)`, `${...}`, `$((...))`, or backtick, full shell rules apply.
fn scan_unquoted_heredoc_line(
    line: &[u8],
    base_len: usize,
    st: &mut ScanState,
) -> Result<(), Decision> {
    let mut j = 0;
    while j < line.len() {
        if st.stack.len() > base_len {
            j = step_shell(line, j, st, false)?;
            continue;
        }
        match line[j] {
            b'\\' => j += 2,
            b'$' if line.get(j + 1) == Some(&b'(') && line.get(j + 2) == Some(&b'(') => {
                push_frame(&mut st.stack, Frame::Arith)?;
                st.at_word_start = false;
                j += 3;
            }
            b'$' if line.get(j + 1) == Some(&b'(') => {
                push_frame(&mut st.stack, Frame::CmdSubst)?;
                st.at_word_start = true;
                j += 2;
            }
            b'$' if line.get(j + 1) == Some(&b'{') => {
                push_frame(&mut st.stack, Frame::ParamBrace)?;
                st.at_word_start = false;
                j += 2;
            }
            b'`' => {
                push_frame(&mut st.stack, Frame::Backtick)?;
                st.at_word_start = true;
                j += 1;
            }
            _ => j += 1,
        }
    }
    Ok(())
}

fn is_in_non_heredoc_context(stack: &[Frame]) -> bool {
    for frame in stack.iter().rev() {
        match frame {
            Frame::Arith | Frame::ParamBrace => return true,
            Frame::CmdSubst | Frame::Backtick => return false,
            _ => {}
        }
    }
    false
}

fn has_odd_trailing_backslashes(line: &[u8]) -> bool {
    line.iter().rev().take_while(|&&b| b == b'\\').count() % 2 == 1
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
    if stack.len() > MAX_AST_DEPTH {
        Err(Decision::deny(format!(
            "shell command nesting depth exceeds maximum limit of {MAX_AST_DEPTH} (fail-closed)"
        )))
    } else {
        Ok(())
    }
}
