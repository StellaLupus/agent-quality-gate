//! JavaScript lexical scanner used to reject dynamic property access and reflection helpers.

pub(super) fn has_js_link_indicator(code: &str) -> bool {
    let mut budget = JS_BRANCH_BUDGET;
    scan_js_from_state(code, 0, 0, false, JsScanState::new(), &mut budget).0
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum JsDelim {
    Brace,
    Bracket,
    Paren,
    ControlParen,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum JsPrev {
    Other,
    ExprEnd,
    Value,
    RegexPrefixKw,
    ControlKw,
    JumpKw,
    Dot,
    OpenBrace,
    CommaInBrace,
    AmbiguousSlash,
}

#[derive(Clone)]
struct JsScanState {
    prev: JsPrev,
    delims: Vec<JsDelim>,
    at_line_start: bool,
    saw_line_term: bool,
}

impl JsScanState {
    fn new() -> Self {
        Self {
            prev: JsPrev::Other,
            delims: Vec::new(),
            at_line_start: true,
            saw_line_term: false,
        }
    }

    fn set_token(&mut self, prev: JsPrev) {
        self.prev = prev;
        self.at_line_start = false;
        self.saw_line_term = false;
    }
}

enum JsStep {
    Continue(usize),
    Done(bool, usize),
}

enum JsComment {
    None,
    Consumed(usize, bool),
    Unterminated,
}

const JS_BRANCH_BUDGET: u8 = 8;

fn scan_js_from_state(
    code: &str,
    start: usize,
    depth: u8,
    stop_at_closing_brace: bool,
    mut state: JsScanState,
    budget: &mut u8,
) -> (bool, usize) {
    if depth > 32 {
        return (true, code.len());
    }
    let mut i = start;
    while let Some(ch) = code[i..].chars().next() {
        if ch == '/'
            && !is_js_comment_start(code, i)
            && (state.prev == JsPrev::AmbiguousSlash
                || (state.saw_line_term && !can_start_js_regex(state.prev)))
        {
            return branch_js_ambiguous_slash(
                code,
                i,
                depth,
                stop_at_closing_brace,
                &state,
                budget,
            );
        }
        match step_js_char(
            code,
            i,
            ch,
            depth,
            stop_at_closing_brace,
            &mut state,
            budget,
        ) {
            JsStep::Continue(next) => i = next,
            JsStep::Done(found, next) => return (found, next),
        }
    }
    (stop_at_closing_brace || !state.delims.is_empty(), i)
}

fn is_js_comment_start(code: &str, i: usize) -> bool {
    let rest = &code[i + 1..];
    rest.starts_with('/') || rest.starts_with('*')
}

fn branch_js_ambiguous_slash(
    code: &str,
    i: usize,
    depth: u8,
    stop_at_closing_brace: bool,
    state: &JsScanState,
    budget: &mut u8,
) -> (bool, usize) {
    if *budget == 0 {
        return (true, code.len());
    }
    *budget -= 1;
    let regex_result = match skip_js_regex(code, i) {
        None => (true, code.len()),
        Some(next) => {
            let mut regex_state = state.clone();
            regex_state.set_token(JsPrev::ExprEnd);
            scan_js_from_state(
                code,
                next,
                depth,
                stop_at_closing_brace,
                regex_state,
                budget,
            )
        }
    };
    if regex_result.0 {
        return (true, code.len());
    }
    let mut div_state = state.clone();
    div_state.set_token(JsPrev::Other);
    let div_result =
        scan_js_from_state(code, i + 1, depth, stop_at_closing_brace, div_state, budget);
    if div_result.0 || (stop_at_closing_brace && regex_result.1 != div_result.1) {
        return (true, code.len());
    }
    (false, regex_result.1.min(div_result.1))
}

fn step_js_char(
    code: &str,
    i: usize,
    ch: char,
    depth: u8,
    stop_at_closing_brace: bool,
    state: &mut JsScanState,
    budget: &mut u8,
) -> JsStep {
    if is_js_whitespace(ch) {
        if is_js_line_terminator(ch) {
            state.at_line_start = true;
            state.saw_line_term = true;
        }
        return JsStep::Continue(i + ch.len_utf8());
    }
    if let Some(step) = step_js_lexical(code, i, ch, depth, state, budget) {
        return step;
    }
    if is_js_ident_char(ch) {
        return scan_js_word(code, i, state);
    }
    step_js_punct(code, i, ch, stop_at_closing_brace, state)
}

fn step_js_lexical(
    code: &str,
    i: usize,
    ch: char,
    depth: u8,
    state: &mut JsScanState,
    budget: &mut u8,
) -> Option<JsStep> {
    match skip_js_comment_at(code, i, depth, state.at_line_start) {
        JsComment::Consumed(next, saw_lt) => {
            if saw_lt {
                state.at_line_start = true;
                state.saw_line_term = true;
            }
            return Some(JsStep::Continue(next));
        }
        JsComment::Unterminated => return Some(JsStep::Done(true, code.len())),
        JsComment::None => {}
    }
    if ch == '/' && can_start_js_regex(state.prev) {
        let Some(next) = skip_js_regex(code, i) else {
            return Some(JsStep::Done(true, code.len()));
        };
        state.set_token(JsPrev::ExprEnd);
        return Some(JsStep::Continue(next));
    }
    if matches!(ch, '\'' | '"') {
        let Some(next) = skip_js_string(code, i, ch) else {
            return Some(JsStep::Done(true, code.len()));
        };
        state.set_token(JsPrev::ExprEnd);
        return Some(JsStep::Continue(next));
    }
    if ch == '`' {
        let (found, next) = scan_js_template(code, i + 1, depth, budget);
        if found {
            return Some(JsStep::Done(true, code.len()));
        }
        state.set_token(JsPrev::ExprEnd);
        return Some(JsStep::Continue(next));
    }
    None
}

fn step_js_punct(
    code: &str,
    i: usize,
    ch: char,
    stop_at_closing_brace: bool,
    state: &mut JsScanState,
) -> JsStep {
    match ch {
        '[' => return step_js_open_bracket(code, i, state),
        ']' => {
            if state.delims.pop() != Some(JsDelim::Bracket) {
                return JsStep::Done(true, code.len());
            }
            state.set_token(JsPrev::ExprEnd);
        }
        '{' => {
            state.delims.push(JsDelim::Brace);
            state.set_token(JsPrev::OpenBrace);
        }
        '}' => {
            if stop_at_closing_brace && state.delims.is_empty() {
                return JsStep::Done(false, i + 1);
            }
            if state.delims.pop() != Some(JsDelim::Brace) {
                return JsStep::Done(true, code.len());
            }
            state.set_token(JsPrev::AmbiguousSlash);
        }
        '(' => {
            let delim = if state.prev == JsPrev::ControlKw {
                JsDelim::ControlParen
            } else {
                JsDelim::Paren
            };
            state.delims.push(delim);
            state.set_token(JsPrev::Other);
        }
        ')' => match state.delims.pop() {
            Some(JsDelim::ControlParen) => state.set_token(JsPrev::RegexPrefixKw),
            Some(JsDelim::Paren) => state.set_token(JsPrev::ExprEnd),
            _ => return JsStep::Done(true, code.len()),
        },
        ',' => {
            let prev = if state.delims.last() == Some(&JsDelim::Brace) {
                JsPrev::CommaInBrace
            } else {
                JsPrev::Other
            };
            state.set_token(prev);
        }
        '.' | '#' => state.set_token(JsPrev::Dot),
        '\\' => return JsStep::Done(true, code.len()),
        '+' | '-' => {
            if code[i + ch.len_utf8()..].starts_with(ch) {
                state.set_token(JsPrev::Value);
                return JsStep::Continue(i + 2);
            }
            state.set_token(JsPrev::Other);
        }
        _ => state.set_token(JsPrev::Other),
    }
    JsStep::Continue(i + ch.len_utf8())
}

fn step_js_open_bracket(code: &str, i: usize, state: &mut JsScanState) -> JsStep {
    if is_computed_bracket_prefix(state.prev) {
        let Some(close) = scan_numeric_js_index(code, i + 1) else {
            return JsStep::Done(true, code.len());
        };
        state.set_token(JsPrev::ExprEnd);
        return JsStep::Continue(close + 1);
    }
    state.delims.push(JsDelim::Bracket);
    state.set_token(JsPrev::Other);
    JsStep::Continue(i + 1)
}

fn scan_js_word(code: &str, start: usize, state: &mut JsScanState) -> JsStep {
    let end = skip_js_ident_tail(code, start);
    let word = &code[start..end];
    if is_js_danger_word(word) {
        return JsStep::Done(true, code.len());
    }
    let prev = if state.prev != JsPrev::Dot && matches!(word, "const" | "var") {
        JsPrev::Other
    } else if state.prev == JsPrev::Dot {
        JsPrev::Value
    } else if state.prev == JsPrev::JumpKw && !state.saw_line_term {
        JsPrev::RegexPrefixKw
    } else if (state.prev == JsPrev::ControlKw && word == "await")
        || matches!(word, "if" | "while" | "for" | "with")
    {
        JsPrev::ControlKw
    } else if matches!(word, "break" | "continue") {
        JsPrev::JumpKw
    } else if matches!(word, "of" | "await" | "yield") {
        JsPrev::AmbiguousSlash
    } else if is_js_regex_prefix_keyword(word) {
        JsPrev::RegexPrefixKw
    } else {
        JsPrev::ExprEnd
    };
    state.set_token(prev);
    JsStep::Continue(end)
}

fn is_js_danger_word(word: &str) -> bool {
    if matches!(word, "Function" | "Object") {
        return true;
    }
    matches!(
        word.to_ascii_lowercase().as_str(),
        "eval"
            | "exec"
            | "compile"
            | "chr"
            | "constructor"
            | "reflect"
            | "proxy"
            | "entries"
            | "values"
            | "getownpropertydescriptors"
            | "getownpropertynames"
            | "getownpropertysymbols"
            | "getprototypeof"
            | "setprototypeof"
            | "defineproperty"
    )
}

fn skip_js_comment_at(code: &str, i: usize, depth: u8, at_line_start: bool) -> JsComment {
    let rest = &code[i..];
    if rest.starts_with("/*") {
        return match skip_js_block_comment(code, i + 2) {
            Some((next, saw_lt)) => JsComment::Consumed(next, saw_lt),
            None => JsComment::Unterminated,
        };
    }
    if rest.starts_with("//")
        || rest.starts_with("<!--")
        || (at_line_start && rest.starts_with("-->"))
        || (i == 0 && depth == 0 && rest.starts_with("#!"))
    {
        return JsComment::Consumed(skip_js_line_comment(code, i + 2), false);
    }
    JsComment::None
}

fn skip_js_line_comment(code: &str, start: usize) -> usize {
    for (rel, ch) in code[start..].char_indices() {
        if is_js_line_terminator(ch) {
            return start + rel;
        }
    }
    code.len()
}

fn skip_js_block_comment(code: &str, start: usize) -> Option<(usize, bool)> {
    let mut saw_lt = false;
    let rest = &code[start..];
    for (rel, ch) in rest.char_indices() {
        if is_js_line_terminator(ch) {
            saw_lt = true;
        }
        if ch == '*' && rest[rel + 1..].starts_with('/') {
            return Some((start + rel + 2, saw_lt));
        }
    }
    None
}

fn skip_js_regex(code: &str, start: usize) -> Option<usize> {
    let mut in_class = false;
    let mut chars = code[start + 1..].char_indices();
    while let Some((rel, ch)) = chars.next() {
        if is_js_line_terminator(ch) {
            return None;
        }
        if ch == '\\' {
            let (_, esc) = chars.next()?;
            if is_js_line_terminator(esc) {
                return None;
            }
            continue;
        }
        if in_class {
            if ch == ']' {
                in_class = false;
            }
            continue;
        }
        match ch {
            '[' => in_class = true,
            '/' => return Some(skip_js_ident_tail(code, start + 1 + rel + 1)),
            _ => {}
        }
    }
    None
}

fn skip_js_string(code: &str, start: usize, quote: char) -> Option<usize> {
    let mut chars = code[start + 1..].char_indices();
    while let Some((rel, ch)) = chars.next() {
        if ch == '\\' {
            let (_, esc) = chars.next()?;
            if esc == '\r' && chars.as_str().starts_with('\n') {
                let _ = chars.next();
            }
            continue;
        }
        if matches!(ch, '\n' | '\r') {
            return None;
        }
        if ch == quote {
            return Some(start + 1 + rel + 1);
        }
    }
    None
}

fn scan_js_template(code: &str, start: usize, depth: u8, budget: &mut u8) -> (bool, usize) {
    let mut i = start;
    while let Some(ch) = code[i..].chars().next() {
        if ch == '\\' {
            i += 1;
            let Some(esc) = code[i..].chars().next() else {
                return (true, code.len());
            };
            i += esc.len_utf8();
            continue;
        }
        if ch == '`' {
            return (false, i + 1);
        }
        if ch == '$' && code[i + 1..].starts_with('{') {
            let (found, next) =
                scan_js_from_state(code, i + 2, depth + 1, true, JsScanState::new(), budget);
            if found {
                return (true, next);
            }
            i = next;
            continue;
        }
        i += ch.len_utf8();
    }
    (true, i)
}

fn scan_numeric_js_index(code: &str, start: usize) -> Option<usize> {
    let mut saw_digit = false;
    let mut saw_trailing_ws = false;
    for (rel, ch) in code[start..].char_indices() {
        if is_js_whitespace(ch) {
            if saw_digit {
                saw_trailing_ws = true;
            }
            continue;
        }
        if ch == ']' {
            return saw_digit.then_some(start + rel);
        }
        if !ch.is_ascii_digit() || saw_trailing_ws {
            return None;
        }
        saw_digit = true;
    }
    None
}

fn is_js_line_terminator(ch: char) -> bool {
    matches!(ch, '\n' | '\r' | '\u{2028}' | '\u{2029}')
}

fn is_js_whitespace(ch: char) -> bool {
    ch.is_whitespace() || ch == '\u{FEFF}'
}

fn is_js_ident_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric()
        || matches!(ch, '_' | '$')
        || (!ch.is_ascii() && !is_js_whitespace(ch))
}

fn skip_js_ident_tail(code: &str, start: usize) -> usize {
    for (rel, ch) in code[start..].char_indices() {
        if !is_js_ident_char(ch) {
            return start + rel;
        }
    }
    code.len()
}

fn is_computed_bracket_prefix(prev: JsPrev) -> bool {
    prev != JsPrev::Other
}

fn can_start_js_regex(prev: JsPrev) -> bool {
    matches!(
        prev,
        JsPrev::Other
            | JsPrev::OpenBrace
            | JsPrev::CommaInBrace
            | JsPrev::RegexPrefixKw
            | JsPrev::JumpKw
    )
}

fn is_js_regex_prefix_keyword(word: &str) -> bool {
    matches!(
        word,
        "return"
            | "case"
            | "throw"
            | "in"
            | "instanceof"
            | "typeof"
            | "void"
            | "delete"
            | "new"
            | "else"
            | "do"
            | "default"
            | "debugger"
    )
}
