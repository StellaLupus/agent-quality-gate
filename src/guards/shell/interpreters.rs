//! Nested shells, `eval`, and scripting interpreters (`python*`, `node`, `bun`, `deno`, `perl`, `ruby`).

use crate::guards::paths::{PathOp, strictest};
use crate::policy::PolicyEngine;
use crate::{Decision, DecisionKind};

use super::globs::check_shell_path_target;
use super::mutators::{check_path_slice, cmd_basename};
use super::words::EvaluatedWord;
use super::{EvalState, HeredocInput, PipeInput, eval_nested_shell, eval_nested_shell_mut};

/// Extracted stdin payload from an upstream pipeline command.
#[derive(Debug, Clone)]
pub(super) enum PipedPayload {
    None,
    Static(String),
    Opaque,
}

/// Extracts a static stdin payload from simple `echo`/`printf` pipeline producers, or classifies
/// any other piped input (`cat`, multi-stage pipes, compound commands, dynamic args, escapes) as `Opaque`.
pub(super) fn extract_piped_payload(pipe: &PipeInput) -> PipedPayload {
    if !pipe.has_stdin {
        return PipedPayload::None;
    }
    let Some(first) = pipe.prev_words.first() else {
        return PipedPayload::Opaque;
    };
    let producer = cmd_basename(&first.literal);
    let args = pipe.prev_words.get(1..).unwrap_or(&[]);
    match producer {
        "echo" => extract_echo_payload(args),
        "printf" => extract_printf_payload(args),
        _ => PipedPayload::Opaque,
    }
}

fn extract_echo_payload(args: &[EvaluatedWord]) -> PipedPayload {
    let mut idx = 0;
    let mut saw_escape_flag = false;
    while idx < args.len() {
        let s = args[idx].literal.as_str();
        if s.starts_with('-')
            && s.len() > 1
            && s[1..].bytes().all(|b| matches!(b, b'n' | b'e' | b'E'))
        {
            if s[1..].contains('e') {
                saw_escape_flag = true;
            }
            idx += 1;
        } else {
            break;
        }
    }
    let rest = args.get(idx..).unwrap_or(&[]);
    if saw_escape_flag
        || rest
            .iter()
            .any(|w| w.has_dynamic || w.literal.contains('\\'))
    {
        return PipedPayload::Opaque;
    }
    let joined = rest
        .iter()
        .map(|w| w.literal.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    PipedPayload::Static(joined)
}

fn extract_printf_payload(args: &[EvaluatedWord]) -> PipedPayload {
    let mut idx = 0;
    if args.get(idx).is_some_and(|w| w.literal == "--") {
        idx += 1;
    }
    if args.get(idx).is_some_and(|w| w.literal == "-v") {
        return PipedPayload::Opaque;
    }
    let rest = args.get(idx..).unwrap_or(&[]);
    if rest.is_empty() || rest.iter().any(|w| w.has_dynamic) {
        return PipedPayload::Opaque;
    }
    let fmt = &rest[0].literal;
    let fmt_args = rest.get(1..).unwrap_or(&[]);
    match parse_printf_strict(fmt, fmt_args) {
        Some(text) => PipedPayload::Static(text),
        None => PipedPayload::Opaque,
    }
}

/// Strictly evaluates a `printf` format string supporting only `%%`, `%s`, `\n`, `\t`, `\\`.
/// Returns `None` (`Opaque`) on any other escape sequence, format specifier, or extra arguments.
fn parse_printf_strict(fmt: &str, args: &[EvaluatedWord]) -> Option<String> {
    let mut out = String::new();
    let mut arg_idx = 0;
    let mut chars = fmt.chars();

    while let Some(ch) = chars.next() {
        match ch {
            '\\' => match chars.next()? {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                '\\' => out.push('\\'),
                _ => return None,
            },
            '%' => match chars.next()? {
                '%' => out.push('%'),
                's' => {
                    if let Some(a) = args.get(arg_idx) {
                        out.push_str(&a.literal);
                        arg_idx += 1;
                    }
                }
                _ => return None,
            },
            other => out.push(other),
        }
    }

    if arg_idx < args.len() {
        return None;
    }
    Some(out)
}

/// Evaluates nested POSIX/Bash shells (`sh`, `bash`, `dash`, `ash`, `ksh`, `zsh`, `fish`).
pub(super) fn check_nested_shell(
    args: &[EvaluatedWord],
    heredocs: &[HeredocInput],
    pipe: &PipeInput,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut saw_c = false;
    let mut saw_s = false;
    let mut positional: Option<&str> = None;
    let mut after_dash = false;
    let mut idx = 0;

    while idx < args.len() {
        let s = args[idx].literal.as_str();
        if !after_dash {
            if s == "--" {
                after_dash = true;
                idx += 1;
                continue;
            }
            if matches!(s, "--rcfile" | "--init-file") {
                idx += 2;
                continue;
            }
            if s.starts_with("--") {
                idx += 1;
                continue;
            }
            if (s.starts_with('-') || s.starts_with('+')) && s.len() > 1 {
                let extra_args = parse_shell_short_flags(s, &mut saw_c, &mut saw_s);
                idx += 1 + extra_args;
                continue;
            }
        }
        positional = Some(s);
        break;
    }

    let mut verdict = Decision::allow();
    if saw_c && let Some(script) = positional {
        verdict = strictest(verdict, eval_nested_shell(script, state, engine));
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    }
    for doc in heredocs {
        verdict = strictest(verdict, eval_nested_shell(&doc.literal, state, engine));
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    }

    let reads_stdin = !saw_c && (saw_s || positional.is_none() || positional == Some("-"));
    if reads_stdin {
        verdict = strictest(verdict, eval_piped_shell_stdin(pipe, state, engine));
    }
    verdict
}

fn parse_shell_short_flags(flag: &str, saw_c: &mut bool, saw_s: &mut bool) -> usize {
    let is_minus = flag.starts_with('-');
    let cluster = &flag[1..];
    let mut separate_args = 0usize;

    for (pos, ch) in cluster.char_indices() {
        let rest = &cluster[pos + ch.len_utf8()..];
        match ch {
            'c' if is_minus => *saw_c = true,
            's' if is_minus => *saw_s = true,
            'o' | 'O' => {
                if rest.is_empty() || rest.chars().all(|c| matches!(c, 'o' | 'O')) {
                    separate_args += 1;
                } else {
                    // Attached option name like `-oerrexit` or `-coerrexit`.
                    break;
                }
            }
            _ => {}
        }
    }
    separate_args
}

fn eval_piped_shell_stdin(
    pipe: &PipeInput,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    match extract_piped_payload(pipe) {
        PipedPayload::None => Decision::allow(),
        PipedPayload::Static(code) => eval_nested_shell(&code, state, engine),
        PipedPayload::Opaque => Decision::deny(
            "opaque piped stdin to shell interpreter cannot be verified statically (fail-closed)",
        ),
    }
}

pub(super) fn check_eval(
    args: &[EvaluatedWord],
    state: &mut EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let has_dynamic = args.iter().any(|w| w.has_dynamic);
    let joined = args
        .iter()
        .map(|w| w.literal.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    if joined.trim().is_empty() {
        if has_dynamic {
            state.cwd_unknown = true;
        }
        return Decision::allow();
    }
    let verdict = eval_nested_shell_mut(&joined, state, engine);
    if has_dynamic {
        state.cwd_unknown = true;
    }
    verdict
}

pub(super) fn check_python(
    args: &[EvaluatedWord],
    heredocs: &[HeredocInput],
    pipe: &PipeInput,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut verdict = Decision::allow();
    let mut has_code_or_module = false;
    let mut positional: Option<&str> = None;
    let mut idx = 0;

    while idx < args.len() {
        let s = args[idx].literal.as_str();
        if s == "--" {
            positional = args.get(idx + 1).map(|w| w.literal.as_str());
            break;
        }
        if s.starts_with('-') && !s.starts_with("--") && s.len() > 1 {
            if let Some(code) = extract_python_inline_code(args, &mut idx, &mut has_code_or_module)
            {
                verdict = strictest(verdict, scan_code_for_paths(code, state, engine));
                break;
            }
            idx += 1;
            continue;
        }
        if s == "--check-hash-based-pycs" {
            idx += 2;
            continue;
        }
        if s.starts_with("--") {
            idx += 1;
            continue;
        }
        positional = Some(s);
        break;
    }

    let reads_code_from_stdin =
        !has_code_or_module && (positional.is_none() || positional == Some("-"));
    check_interpreter_stdin(
        verdict,
        heredocs,
        pipe,
        reads_code_from_stdin,
        state,
        engine,
    )
}

fn extract_python_inline_code<'a>(
    args: &'a [EvaluatedWord],
    idx: &mut usize,
    has_code_or_module: &mut bool,
) -> Option<&'a str> {
    let cluster = &args[*idx].literal[1..];
    for (pos, ch) in cluster.char_indices() {
        let rest = &cluster[pos + ch.len_utf8()..];
        match ch {
            'c' => {
                *has_code_or_module = true;
                return if rest.is_empty() {
                    *idx += 1;
                    args.get(*idx).map(|w| w.literal.as_str())
                } else {
                    Some(rest)
                };
            }
            'm' => {
                *has_code_or_module = true;
                if rest.is_empty() {
                    *idx += 1;
                }
                return None;
            }
            'W' | 'X' => {
                if rest.is_empty() {
                    *idx += 1;
                }
                return None;
            }
            _ => {}
        }
    }
    None
}

pub(super) fn check_js_interpreter(
    cmd: &str,
    args: &[EvaluatedWord],
    heredocs: &[HeredocInput],
    pipe: &PipeInput,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut verdict = Decision::allow();
    let mut has_inline = false;
    let mut positional: Option<&str> = None;
    let mut idx = 0;

    while idx < args.len() {
        let s = args[idx].literal.as_str();
        if s == "--" {
            positional = args.get(idx + 1).map(|w| w.literal.as_str());
            break;
        }
        if let Some(code) = extract_js_inline_code(cmd, args, &mut idx, &mut has_inline) {
            verdict = strictest(verdict, scan_code_for_paths(code, state, engine));
            break;
        }
        if matches!(
            s,
            "-r" | "-C"
                | "--require"
                | "--import"
                | "--loader"
                | "--experimental-loader"
                | "--input-type"
                | "--env-file"
                | "--env-file-if-exists"
                | "--conditions"
                | "--redirect-warnings"
                | "--diagnostic-dir"
                | "--openssl-config"
                | "--test-name-pattern"
                | "--test-reporter"
                | "--test-reporter-destination"
                | "--watch-path"
        ) {
            idx += 2;
            continue;
        }
        if s.starts_with('-') {
            idx += 1;
            continue;
        }
        positional = Some(s);
        break;
    }

    let reads_code_from_stdin = !has_inline && (positional.is_none() || positional == Some("-"));
    check_interpreter_stdin(
        verdict,
        heredocs,
        pipe,
        reads_code_from_stdin,
        state,
        engine,
    )
}

fn extract_js_inline_code<'a>(
    cmd: &str,
    args: &'a [EvaluatedWord],
    idx: &mut usize,
    has_inline: &mut bool,
) -> Option<&'a str> {
    let s = args[*idx].literal.as_str();
    if matches!(s, "-e" | "-p" | "-pe" | "-ep" | "--eval" | "--print")
        || (cmd == "deno" && s == "eval")
    {
        *has_inline = true;
        *idx += 1;
        return args.get(*idx).map(|w| w.literal.as_str());
    }
    if let Some(code) = s
        .strip_prefix("--eval=")
        .or_else(|| s.strip_prefix("--print="))
        .or_else(|| s.strip_prefix("-pe"))
        .or_else(|| s.strip_prefix("-ep"))
        .or_else(|| s.strip_prefix("-e"))
        .or_else(|| s.strip_prefix("-p"))
        && !code.is_empty()
    {
        *has_inline = true;
        return Some(code);
    }
    None
}

pub(super) fn check_perl_or_ruby(
    args: &[EvaluatedWord],
    heredocs: &[HeredocInput],
    pipe: &PipeInput,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut verdict = Decision::allow();
    let mut in_place = false;
    let mut has_inline = false;
    let mut files = Vec::new();
    let mut idx = 0;

    while idx < args.len() {
        let s = args[idx].literal.as_str();
        if s == "--" {
            files.extend(
                args.get(idx + 1..)
                    .unwrap_or(&[])
                    .iter()
                    .map(|w| w.literal.as_str()),
            );
            break;
        }
        if s.starts_with('-') && !s.starts_with("--") && s.len() > 1 {
            if let Some(code) =
                parse_perl_ruby_short_flags(args, &mut idx, &mut in_place, &mut has_inline)
            {
                verdict = strictest(verdict, scan_code_for_paths(code, state, engine));
            }
            idx += 1;
            continue;
        }
        if s.starts_with("--") {
            idx += 1;
            continue;
        }
        files.push(s);
        idx += 1;
    }

    if in_place {
        verdict = strictest(
            verdict,
            check_path_slice(&files, PathOp::Write, false, state, engine),
        );
    }
    let reads_code_from_stdin = !has_inline && (files.is_empty() || files.first() == Some(&"-"));
    check_interpreter_stdin(
        verdict,
        heredocs,
        pipe,
        reads_code_from_stdin,
        state,
        engine,
    )
}

fn parse_perl_ruby_short_flags<'a>(
    args: &'a [EvaluatedWord],
    idx: &mut usize,
    in_place: &mut bool,
    has_inline: &mut bool,
) -> Option<&'a str> {
    let cluster = &args[*idx].literal[1..];
    for (pos, ch) in cluster.char_indices() {
        let rest = &cluster[pos + ch.len_utf8()..];
        match ch {
            'i' => *in_place = true,
            'e' | 'E' => {
                *has_inline = true;
                return if rest.is_empty() {
                    *idx += 1;
                    args.get(*idx).map(|w| w.literal.as_str())
                } else {
                    Some(rest)
                };
            }
            _ => {}
        }
    }
    None
}

fn check_interpreter_stdin(
    mut verdict: Decision,
    heredocs: &[HeredocInput],
    pipe: &PipeInput,
    reads_code_from_stdin: bool,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    if verdict.kind() == DecisionKind::Deny {
        return verdict;
    }
    for doc in heredocs {
        verdict = strictest(verdict, scan_code_for_paths(&doc.literal, state, engine));
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    }
    if reads_code_from_stdin {
        match extract_piped_payload(pipe) {
            PipedPayload::None => {}
            PipedPayload::Static(code) => {
                verdict = strictest(verdict, scan_code_for_paths(&code, state, engine));
            }
            PipedPayload::Opaque => {
                return Decision::deny(
                    "opaque piped stdin to scripting interpreter cannot be verified statically (fail-closed)",
                );
            }
        }
    }
    verdict
}

fn scan_code_for_paths(code: &str, state: &EvalState<'_>, engine: &PolicyEngine) -> Decision {
    let mut verdict = Decision::allow();
    for raw_token in code.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '\'' | '"' | '`' | '(' | ')' | ',' | ';' | '[' | ']' | '{' | '}' | '>' | '<'
            )
    }) {
        if raw_token.is_empty() || raw_token.len() > 512 {
            continue;
        }
        if !looks_like_path_token(raw_token) {
            continue;
        }
        let d = check_shell_path_target(
            raw_token,
            PathOp::Write,
            false,
            &state.cwd,
            state.cwd_unknown,
            state.ctx,
            engine,
        );
        verdict = strictest(verdict, d);
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    }
    verdict
}

fn looks_like_path_token(tok: &str) -> bool {
    tok.contains('/') || tok.contains('\\') || tok.contains('.')
}
