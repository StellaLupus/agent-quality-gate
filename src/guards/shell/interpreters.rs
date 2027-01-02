//! Nested shells, `eval`, and scripting interpreters (`python*`, `node`, `bun`, `deno`, `perl`, `ruby`).

use std::borrow::Cow;

use crate::guards::paths::{PathOp, strictest};
use crate::policy::PolicyEngine;
use crate::{Decision, DecisionKind};

use super::globs::check_shell_path_target;
use super::mutators::{check_path_slice, cmd_basename, reject_dynamic_flag};
use super::self_exec::{check_inline_self_exec_token, check_script_target, is_pure_syntax_check};
use super::words::EvaluatedWord;
use super::wrappers::apply_local_chdir;
use super::{
    EvalState, HeredocInput, PipeInput, eval_nested_shell, eval_nested_shell_mut,
    eval_nested_shell_with_args,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ScanMode {
    ReadOnlyL2,
    Js,
    Full,
}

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
    cmd: &str,
    args: &[EvaluatedWord],
    heredocs: &[HeredocInput],
    pipe: &PipeInput,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    if cmd == "fish" {
        return check_fish_shell(args, heredocs, pipe, state, engine);
    }

    let prefer_attached = cmd == "zsh";
    let (verdict, saw_attached_o) =
        eval_posix_shell_pass(cmd, args, heredocs, pipe, prefer_attached, state, engine);
    if verdict.kind() == DecisionKind::Deny || !saw_attached_o || cmd == "zsh" {
        return verdict;
    }
    let (alt_verdict, _) =
        eval_posix_shell_pass(cmd, args, heredocs, pipe, !prefer_attached, state, engine);
    strictest(verdict, alt_verdict)
}

fn reject_dynamic_interp_opt_or_empty(
    word: &EvaluatedWord,
    cmd: &str,
    allow_plus: bool,
) -> Result<(), Decision> {
    let s = word.literal.as_str();
    let is_flag = s.starts_with('-') || (allow_plus && s.starts_with('+'));
    if is_flag {
        if !s.contains('=') {
            return reject_dynamic_flag(word, cmd);
        }
        let flag_glob = word.glob_pattern.split_once('=').map_or("", |(lhs, _)| lhs);
        if flag_glob.contains('*') {
            return reject_dynamic_flag(word, cmd);
        }
    } else if s.is_empty() && word.has_dynamic {
        return Err(Decision::deny(format!(
            "dynamic empty argument before {cmd} command/script is denied (fail-closed)"
        )));
    }
    Ok(())
}

fn eval_posix_shell_pass(
    cmd: &str,
    args: &[EvaluatedWord],
    heredocs: &[HeredocInput],
    pipe: &PipeInput,
    attached_o: bool,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> (Decision, bool) {
    let mut saw_c = false;
    let mut saw_s = false;
    let mut saw_attached_o = false;
    let mut positional: Option<&EvaluatedWord> = None;
    let mut rc_verdict = Decision::allow();
    let mut after_dash = false;
    let mut idx = 0;

    while idx < args.len() {
        let s = args[idx].literal.as_str();
        if !after_dash {
            if let Err(deny) = reject_dynamic_interp_opt_or_empty(&args[idx], cmd, true) {
                return (deny, saw_attached_o);
            }
            if s == "--" || s == "-" {
                after_dash = true;
                idx += 1;
                continue;
            }
            if matches!(s, "--rcfile" | "--init-file") {
                if let Some(rc_word) = args.get(idx + 1) {
                    rc_verdict = strictest(rc_verdict, check_script_target(rc_word, state));
                }
                idx += 2;
                continue;
            }
            if let Some(rc_val) = s
                .strip_prefix("--rcfile=")
                .or_else(|| s.strip_prefix("--init-file="))
            {
                let rc_word = slice_flag_value_word(&args[idx], rc_val);
                rc_verdict = strictest(rc_verdict, check_script_target(&rc_word, state));
                idx += 1;
                continue;
            }
            if s.starts_with("--") {
                idx += 1;
                continue;
            }
            if (s.starts_with('-') || s.starts_with('+')) && s.len() > 1 {
                let (extra_args, has_attached) =
                    parse_shell_short_flags(s, attached_o, &mut saw_c, &mut saw_s);
                saw_attached_o |= has_attached;
                idx += 1 + extra_args;
                continue;
            }
        }
        positional = Some(&args[idx]);
        break;
    }

    let mut verdict = rc_verdict;
    if verdict.kind() == DecisionKind::Deny {
        return (verdict, saw_attached_o);
    }
    let body = PosixShellBody {
        cmd,
        args,
        pos_idx: idx,
        saw_c,
        saw_s,
        positional,
        heredocs,
        pipe,
    };
    verdict = strictest(verdict, eval_posix_shell_body(&body, state, engine));
    (verdict, saw_attached_o)
}

struct PosixShellBody<'a> {
    cmd: &'a str,
    args: &'a [EvaluatedWord],
    pos_idx: usize,
    saw_c: bool,
    saw_s: bool,
    positional: Option<&'a EvaluatedWord>,
    heredocs: &'a [HeredocInput],
    pipe: &'a PipeInput,
}

fn eval_posix_shell_body(
    body: &PosixShellBody<'_>,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut verdict = Decision::allow();
    if body.saw_c
        && let Some(script) = body.positional
    {
        let trailing = body.args.get(body.pos_idx + 1..).unwrap_or(&[]).to_vec();
        verdict = strictest(
            verdict,
            eval_nested_shell_with_args(&script.literal, trailing, state, engine),
        );
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    } else if !body.saw_c
        && let Some(script_word) = body.positional
    {
        verdict = strictest(
            verdict,
            check_shell_positional_script(
                body.cmd,
                body.args,
                script_word,
                body.heredocs,
                body.pipe,
                state,
            ),
        );
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    }
    for doc in body.heredocs {
        verdict = strictest(verdict, eval_nested_shell(&doc.literal, state, engine));
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    }
    let reads_stdin =
        !body.saw_c && (body.saw_s || body.positional.is_none_or(|w| w.literal == "-"));
    if reads_stdin {
        verdict = strictest(verdict, eval_piped_shell_stdin(body.pipe, state, engine));
    }
    verdict
}

fn check_fish_shell(
    args: &[EvaluatedWord],
    heredocs: &[HeredocInput],
    pipe: &PipeInput,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut verdict = Decision::allow();
    let mut saw_c = false;
    let mut positional: Option<&EvaluatedWord> = None;
    let mut after_dash = false;
    let mut idx = 0;

    while idx < args.len() {
        let s = args[idx].literal.as_str();
        if !after_dash {
            if let Err(deny) = reject_dynamic_interp_opt_or_empty(&args[idx], "fish", false) {
                return deny;
            }
            if s == "--" {
                after_dash = true;
                idx += 1;
                continue;
            }
            match parse_fish_flag(args, &mut idx, &mut saw_c) {
                FishFlag::Inline(Some(code)) => {
                    verdict = strictest(verdict, eval_nested_shell(code, state, engine));
                    if verdict.kind() == DecisionKind::Deny {
                        return verdict;
                    }
                    idx += 1;
                    continue;
                }
                FishFlag::Inline(None) | FishFlag::Consumed => {
                    idx += 1;
                    continue;
                }
                FishFlag::NotFlag => {}
            }
        }
        if positional.is_none() {
            positional = Some(&args[idx]);
        }
        idx += 1;
    }

    if !saw_c && let Some(script_word) = positional {
        verdict = strictest(
            verdict,
            check_shell_positional_script("fish", args, script_word, heredocs, pipe, state),
        );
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
    let reads_stdin = !saw_c && positional.is_none_or(|w| w.literal == "-");
    if reads_stdin {
        verdict = strictest(verdict, eval_piped_shell_stdin(pipe, state, engine));
    }
    verdict
}

enum FishFlag<'a> {
    Inline(Option<&'a str>),
    Consumed,
    NotFlag,
}

fn parse_fish_flag<'a>(
    args: &'a [EvaluatedWord],
    idx: &mut usize,
    saw_c: &mut bool,
) -> FishFlag<'a> {
    let s = args[*idx].literal.as_str();
    if let Some(code) = s.strip_prefix("--command=") {
        *saw_c = true;
        return FishFlag::Inline(Some(code));
    }
    if let Some(code) = s.strip_prefix("--init-command=") {
        return FishFlag::Inline(Some(code));
    }
    if s == "--command" {
        *saw_c = true;
        *idx += 1;
        return FishFlag::Inline(args.get(*idx).map(|w| w.literal.as_str()));
    }
    if s == "--init-command" {
        *idx += 1;
        return FishFlag::Inline(args.get(*idx).map(|w| w.literal.as_str()));
    }
    if matches!(
        s,
        "--debug"
            | "--debug-output"
            | "--debug-stack-frames"
            | "--features"
            | "--profile"
            | "--profile-startup"
    ) {
        *idx += 1;
        return FishFlag::Consumed;
    }
    if s.starts_with("--") {
        return FishFlag::Consumed;
    }
    if !s.starts_with('-') || s.len() <= 1 {
        return FishFlag::NotFlag;
    }
    parse_fish_short_cluster(args, idx, saw_c)
}

fn parse_fish_short_cluster<'a>(
    args: &'a [EvaluatedWord],
    idx: &mut usize,
    saw_c: &mut bool,
) -> FishFlag<'a> {
    let cluster = &args[*idx].literal[1..];
    for (pos, ch) in cluster.char_indices() {
        let rest = &cluster[pos + ch.len_utf8()..];
        match ch {
            'd' | 'D' | 'o' | 'p' | 'f' => {
                if rest.is_empty() {
                    *idx += 1;
                }
                return FishFlag::Consumed;
            }
            'c' | 'C' => {
                if ch == 'c' {
                    *saw_c = true;
                }
                let code = if rest.is_empty() {
                    *idx += 1;
                    args.get(*idx).map(|w| w.literal.as_str())
                } else {
                    Some(rest)
                };
                return FishFlag::Inline(code);
            }
            _ => {}
        }
    }
    FishFlag::Consumed
}

fn parse_shell_short_flags(
    flag: &str,
    attached_o: bool,
    saw_c: &mut bool,
    saw_s: &mut bool,
) -> (usize, bool) {
    let is_minus = flag.starts_with('-');
    let cluster = &flag[1..];
    let mut separate_args = 0usize;
    let mut saw_attached_o = false;

    for (pos, ch) in cluster.char_indices() {
        let rest = &cluster[pos + ch.len_utf8()..];
        match ch {
            'c' if is_minus => *saw_c = true,
            's' if is_minus => *saw_s = true,
            'o' | 'O' => {
                if !rest.is_empty() && !rest.chars().all(|c| matches!(c, 'o' | 'O')) {
                    saw_attached_o = true;
                    if attached_o {
                        break;
                    }
                }
                separate_args += 1;
            }
            _ => {}
        }
    }
    (separate_args, saw_attached_o)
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
    let effective = if args.first().is_some_and(|w| w.literal == "--") {
        args.get(1..).unwrap_or(&[])
    } else {
        args
    };
    let has_dynamic = effective.iter().any(|w| w.has_dynamic);
    let joined = effective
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
    let mut saw_interactive = false;
    let mut positional: Option<&str> = None;
    let mut idx = 0;

    while idx < args.len() {
        let s = args[idx].literal.as_str();
        if let Err(deny) = reject_dynamic_interp_opt_or_empty(&args[idx], "python", false) {
            return deny;
        }
        if s == "--" {
            positional = args.get(idx + 1).map(|w| w.literal.as_str());
            break;
        }
        if s.starts_with('-') && !s.starts_with("--") && s.len() > 1 {
            if let Some(code) = extract_python_inline_code(
                args,
                &mut idx,
                &mut has_code_or_module,
                &mut saw_interactive,
            ) {
                verdict = strictest(
                    verdict,
                    scan_code_for_paths(code, state, engine, ScanMode::ReadOnlyL2),
                );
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

    let reads_code_from_stdin = saw_interactive
        || (!has_code_or_module && (positional.is_none() || positional == Some("-")));
    check_interpreter_stdin(
        verdict,
        heredocs,
        pipe,
        reads_code_from_stdin,
        state,
        engine,
        ScanMode::ReadOnlyL2,
    )
}

fn extract_python_inline_code<'a>(
    args: &'a [EvaluatedWord],
    idx: &mut usize,
    has_code_or_module: &mut bool,
    saw_interactive: &mut bool,
) -> Option<&'a str> {
    let cluster = &args[*idx].literal[1..];
    for (pos, ch) in cluster.char_indices() {
        let rest = &cluster[pos + ch.len_utf8()..];
        match ch {
            'i' => *saw_interactive = true,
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
    let mut local_state = state.clone();
    let mut verdict = Decision::allow();
    let mut has_inline = false;
    let mut saw_interactive = false;
    let mut saw_unknown_long_flag = false;
    let mut positional: Option<&str> = None;
    let mut idx = 0;

    while idx < args.len() {
        let s = args[idx].literal.as_str();
        if let Err(deny) = reject_dynamic_interp_opt_or_empty(&args[idx], cmd, false) {
            return deny;
        }
        if s == "--" {
            positional = args.get(idx + 1).map(|w| w.literal.as_str());
            break;
        }
        if cmd == "deno" && s == "eval" {
            let d = check_deno_eval(
                args.get(idx + 1..).unwrap_or(&[]),
                &mut has_inline,
                &mut saw_unknown_long_flag,
                &local_state,
                engine,
            );
            verdict = strictest(verdict, d);
            break;
        }
        if cmd == "node" && matches!(s, "-i" | "--interactive") {
            saw_interactive = true;
            idx += 1;
            continue;
        }
        if (cmd == "bun" && handle_bun_cwd_flag(args, &mut idx, &mut local_state))
            || is_print_eval_pair(args, idx)
        {
            idx += 1;
            continue;
        }
        if let Some(code) = extract_js_inline_code(args, &mut idx, &mut has_inline) {
            verdict = strictest(
                verdict,
                scan_code_for_paths(code, &local_state, engine, ScanMode::Js),
            );
            if verdict.kind() == DecisionKind::Deny {
                return verdict;
            }
            idx += 1;
            continue;
        }
        if is_js_value_flag(cmd, s) {
            idx += 2;
            continue;
        }
        if s.starts_with('-') {
            if s.starts_with("--") && !s.contains('=') && !is_known_js_bool_flag(s) {
                saw_unknown_long_flag = true;
            }
            idx += 1;
            continue;
        }
        positional = positional.or(Some(s));
        if saw_unknown_long_flag {
            idx += 1;
            continue;
        }
        break;
    }

    let reads_code_from_stdin = saw_interactive
        || (!has_inline
            && (saw_unknown_long_flag || positional.is_none() || positional == Some("-")));
    check_interpreter_stdin(
        verdict,
        heredocs,
        pipe,
        reads_code_from_stdin,
        &local_state,
        engine,
        ScanMode::Js,
    )
}

fn check_deno_eval(
    args: &[EvaluatedWord],
    has_inline: &mut bool,
    saw_unknown_long_flag: &mut bool,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut idx = 0;
    let mut after_dash = false;
    let mut verdict = Decision::allow();
    while idx < args.len() {
        let s = args[idx].literal.as_str();
        if !after_dash {
            if let Err(deny) = reject_dynamic_interp_opt_or_empty(&args[idx], "deno", false) {
                return deny;
            }
            if s == "--" {
                after_dash = true;
                idx += 1;
                continue;
            }
            if is_deno_eval_value_flag(s) {
                idx += 2;
                continue;
            }
            if s.starts_with('-') && s.len() > 1 {
                if s.starts_with("--") && !s.contains('=') && !is_known_deno_eval_bool_flag(s) {
                    *saw_unknown_long_flag = true;
                }
                idx += 1;
                continue;
            }
        }
        if s == "-" {
            if !*saw_unknown_long_flag {
                break;
            }
            idx += 1;
            continue;
        }
        verdict = strictest(verdict, scan_code_for_paths(s, state, engine, ScanMode::Js));
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
        if !*saw_unknown_long_flag {
            *has_inline = true;
            break;
        }
        idx += 1;
    }
    verdict
}

fn is_deno_eval_value_flag(s: &str) -> bool {
    matches!(
        s,
        "--ext"
            | "--import-map"
            | "--config"
            | "-c"
            | "--lock"
            | "--cert"
            | "--location"
            | "--seed"
            | "--log-level"
            | "-L"
            | "--preload"
            | "--conditions"
    )
}

fn is_known_deno_eval_bool_flag(s: &str) -> bool {
    matches!(
        s,
        "--print"
            | "--quiet"
            | "--no-check"
            | "--check"
            | "--allow-all"
            | "--no-lock"
            | "--no-config"
            | "--no-remote"
            | "--no-npm"
            | "--cached-only"
            | "--reload"
            | "--unstable"
            | "--help"
            | "--version"
    )
}

fn handle_bun_cwd_flag(args: &[EvaluatedWord], idx: &mut usize, state: &mut EvalState<'_>) -> bool {
    let s = args[*idx].literal.as_str();
    if s == "--cwd" {
        *idx += 1;
        if let Some(dir) = args.get(*idx) {
            apply_local_chdir(&dir.literal, dir.has_dynamic, state);
        }
        return true;
    }
    if let Some(dir) = s.strip_prefix("--cwd=") {
        apply_local_chdir(dir, args[*idx].has_dynamic, state);
        return true;
    }
    false
}

fn is_print_eval_pair(args: &[EvaluatedWord], idx: usize) -> bool {
    matches!(args[idx].literal.as_str(), "-p" | "--print")
        && args
            .get(idx + 1)
            .is_some_and(|w| is_js_eval_flag(&w.literal))
}

fn is_js_eval_flag(s: &str) -> bool {
    s == "-e" || s == "--eval" || s.starts_with("--eval=") || (s.starts_with("-e") && s.len() > 2)
}

fn is_js_value_flag(cmd: &str, s: &str) -> bool {
    let common = matches!(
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
            | "--title"
            | "--dns-result-order"
            | "--unhandled-rejections"
            | "--icu-data-dir"
            | "--inspect-port"
            | "--max-http-header-size"
            | "--report-dir"
            | "--report-directory"
            | "--report-filename"
            | "--report-signal"
            | "--cpu-prof-dir"
            | "--cpu-prof-name"
            | "--heap-prof-dir"
            | "--heap-prof-name"
            | "--tls-cipher-list"
            | "--v8-pool-size"
    );
    common
        || (cmd == "bun"
            && matches!(
                s,
                "--preload"
                    | "-c"
                    | "--config"
                    | "--tsconfig-override"
                    | "--main-fields"
                    | "--extension-order"
                    | "--port"
                    | "--define"
                    | "-d"
                    | "-l"
            ))
}

fn is_known_js_bool_flag(s: &str) -> bool {
    matches!(
        s,
        "--check"
            | "--watch"
            | "--test"
            | "--version"
            | "--help"
            | "--no-warnings"
            | "--no-deprecation"
            | "--trace-warnings"
            | "--experimental-strip-types"
            | "--experimental-vm-modules"
            | "--enable-source-maps"
            | "--expose-gc"
            | "--inspect"
            | "--inspect-brk"
            | "--smol"
            | "--hot"
    )
}

fn extract_js_inline_code<'a>(
    args: &'a [EvaluatedWord],
    idx: &mut usize,
    has_inline: &mut bool,
) -> Option<&'a str> {
    let s = args[*idx].literal.as_str();
    if matches!(s, "-e" | "-p" | "-pe" | "-ep" | "--eval" | "--print") {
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
    cmd: &str,
    args: &[EvaluatedWord],
    heredocs: &[HeredocInput],
    pipe: &PipeInput,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut local_state = state.clone();
    let mut verdict = Decision::allow();
    let mut in_place = false;
    let mut has_inline = false;
    let mut files = Vec::new();
    let mut idx = 0;

    while idx < args.len() {
        let s = args[idx].literal.as_str();
        if let Err(deny) = reject_dynamic_interp_opt_or_empty(&args[idx], cmd, false) {
            return deny;
        }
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
            if let Some(code) = parse_perl_ruby_short_flags(
                cmd,
                args,
                &mut idx,
                &mut in_place,
                &mut has_inline,
                &mut local_state,
            ) {
                verdict = strictest(
                    verdict,
                    scan_code_for_paths(code, &local_state, engine, ScanMode::Full),
                );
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
            check_path_slice(&files, PathOp::Write, false, &local_state, engine),
        );
    }
    let reads_code_from_stdin = !has_inline && (files.is_empty() || files.first() == Some(&"-"));
    check_interpreter_stdin(
        verdict,
        heredocs,
        pipe,
        reads_code_from_stdin,
        &local_state,
        engine,
        ScanMode::Full,
    )
}

fn parse_perl_ruby_short_flags<'a>(
    cmd: &str,
    args: &'a [EvaluatedWord],
    idx: &mut usize,
    in_place: &mut bool,
    has_inline: &mut bool,
    state: &mut EvalState<'_>,
) -> Option<&'a str> {
    let cluster = &args[*idx].literal[1..];
    let cluster_dyn = args[*idx].has_dynamic;
    for (pos, ch) in cluster.char_indices() {
        let rest = &cluster[pos + ch.len_utf8()..];
        match ch {
            'i' => {
                *in_place = true;
                return None;
            }
            'I' | 'r' | 'F' => {
                if rest.is_empty() {
                    *idx += 1;
                }
                return None;
            }
            'C' => {
                if cmd == "ruby" {
                    if rest.is_empty() {
                        *idx += 1;
                        if let Some(dir) = args.get(*idx) {
                            apply_local_chdir(&dir.literal, dir.has_dynamic, state);
                        }
                    } else {
                        apply_local_chdir(rest, cluster_dyn, state);
                    }
                }
                return None;
            }
            'M' | 'm' | 'x' => return None,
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
    mode: ScanMode,
) -> Decision {
    if verdict.kind() == DecisionKind::Deny {
        return verdict;
    }
    for doc in heredocs {
        verdict = strictest(
            verdict,
            scan_code_for_paths(&doc.literal, state, engine, mode),
        );
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    }
    if reads_code_from_stdin {
        match extract_piped_payload(pipe) {
            PipedPayload::None => {}
            PipedPayload::Static(code) => {
                verdict = strictest(verdict, scan_code_for_paths(&code, state, engine, mode));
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

fn check_shell_positional_script(
    cmd: &str,
    args: &[EvaluatedWord],
    script_word: &EvaluatedWord,
    heredocs: &[HeredocInput],
    pipe: &PipeInput,
    state: &EvalState<'_>,
) -> Decision {
    if !is_pure_syntax_check(cmd, args, heredocs, pipe) {
        let d = check_script_target(script_word, state);
        if d.kind() == DecisionKind::Deny {
            return d;
        }
    }
    if script_word.has_dynamic {
        return Decision::deny(format!(
            "dynamic script path passed to {cmd} interpreter cannot be verified statically (fail-closed)"
        ));
    }
    Decision::allow()
}

fn slice_flag_value_word(flag_word: &EvaluatedWord, val: &str) -> EvaluatedWord {
    let glob_val = flag_word
        .glob_pattern
        .split_once('=')
        .map_or(val, |(_, rhs)| rhs);
    EvaluatedWord {
        literal: val.to_owned(),
        glob_pattern: glob_val.to_owned(),
        has_dynamic: flag_word.has_dynamic,
        basename_has_dynamic: flag_word.basename_has_dynamic,
        glob_flags: flag_word.glob_flags,
        embedded_commands: Vec::new(),
        path_mutated: flag_word.path_mutated,
    }
}

pub(super) fn scan_code_for_paths(
    code: &str,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
    mode: ScanMode,
) -> Decision {
    let is_link = has_link_indicator(code, mode);
    let relax = matches!(mode, ScanMode::ReadOnlyL2 | ScanMode::Js);
    let scan_engine: Cow<'_, PolicyEngine> =
        if relax && !is_link && !has_write_or_exec_indicator(code, mode == ScanMode::Js) {
            Cow::Owned(engine.tier1_only())
        } else {
            Cow::Borrowed(engine)
        };
    let mut verdict = Decision::allow();
    for raw_token in code.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '\'' | '"'
                    | '`'
                    | '('
                    | ')'
                    | ','
                    | ';'
                    | '['
                    | ']'
                    | '{'
                    | '}'
                    | '>'
                    | '<'
                    | '&'
                    | '|'
                    | '='
                    | ':'
            )
    }) {
        if raw_token.is_empty() {
            continue;
        }
        if let Some(deny) = check_inline_self_exec_token(raw_token) {
            return deny;
        }
        if !looks_like_path_token(raw_token) {
            continue;
        }
        if raw_token.len() > 4096 {
            return Decision::deny(
                "oversized path-like token in interpreter code cannot be verified statically (fail-closed)",
            );
        }
        let d = check_shell_path_target(
            raw_token,
            PathOp::DestructiveOrMove,
            is_link,
            &state.cwd,
            state.cwd_unknown,
            state.ctx,
            scan_engine.as_ref(),
        );
        verdict = strictest(verdict, d);
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    }
    verdict
}

fn looks_like_path_token(tok: &str) -> bool {
    tok.contains('/')
        || tok.contains('\\')
        || tok.contains('.')
        || is_protected_extensionless_name(tok)
}

fn is_protected_extensionless_name(tok: &str) -> bool {
    [
        "Makefile",
        "GNUmakefile",
        "justfile",
        "CODEOWNERS",
        "pylintrc",
    ]
    .iter()
    .any(|name| tok.eq_ignore_ascii_case(name))
}

const WRITE_OR_EXEC_INDICATORS: &[&str] = &[
    "\"w\"",
    "'w'",
    "\"a\"",
    "'a'",
    "\"x\"",
    "'x'",
    "\"r+\"",
    "'r+'",
    "\"w+\"",
    "'w+'",
    "\"a+\"",
    "'a+'",
    "\"x+\"",
    "'x+'",
    "\"wb\"",
    "'wb'",
    "\"ab\"",
    "'ab'",
    "\"xb\"",
    "'xb'",
    "file=",
    "fileinput",
    "inplace",
    "shutil",
    "os.open",
    "opensync",
    "o_wronly",
    "o_rdwr",
    "o_append",
    "o_trunc",
    "o_creat",
    "append",
    "copy",
    "cpsync",
    "write",
    "truncate",
    "unlink",
    "remove",
    "rmdir",
    "rmtree",
    "rmsync",
    "rm_",
    "rename",
    "replace",
    "chmod",
    "chown",
    "delete",
    "touch",
    "mknod",
    "utime",
    "move",
    "fileutils",
    "wronly",
    "rdwr",
    "trunc",
    "creat",
    "\\x",
    "\\u",
    "\\n{",
    "bytes(",
    "bytearray",
    "fromhex",
    "__dict__",
    "__getattribute__",
    "['open']",
    "[\"open\"]",
    "fs.open",
    "fs').open",
    "fs\").open",
    "fs/promises",
    "fileio",
    "symlink",
    "hardlink",
    "linksync",
    "deno.command",
    "sys.stdout",
    "sys.stderr",
    "mkdir",
    "system",
    "popen",
    "subprocess",
    "child_process",
    "spawn",
    "exec",
    "eval",
    "compile",
    "getattr",
    "setattr",
    "__import__",
    "importlib",
    "builtins",
    "chr",
    "fromcharcode",
    "function",
    "ctypes",
];

const FULL_LINK_INDICATORS: &[&str] = &[
    "ln",
    "fileutils",
    "send",
    "public_send",
    "__send__",
    "exec",
    "eval",
    "method",
    "public_method",
    "singleton_method",
    "instance_eval",
    "class_eval",
    "module_eval",
];

fn has_link_indicator(code: &str, mode: ScanMode) -> bool {
    let lower = code.to_ascii_lowercase();
    let link_api = [
        "link",
        "symlink",
        "linksync",
        "symlinksync",
        "link_to",
        "symlink_to",
        "ln_s",
        "ln_sf",
    ];
    let call_tokens = ["exec", "eval", "compile", "function", "chr"];
    let spawn_or_reflect = [
        "getattr",
        "vars",
        "globals",
        "locals",
        "ctypes",
        "importlib",
        "builtins",
        "__builtins__",
        "syscall",
        "system",
        "popen",
        "subprocess",
        "child_process",
        "spawn",
        "spawnsync",
        "execsync",
        "execfile",
        "execfilesync",
        "execv",
        "execvp",
        "execve",
        "execvpe",
        "execl",
        "execlp",
        "execle",
        "execlpe",
        "posix_spawn",
        "posix_spawnp",
        "spawnl",
        "spawnle",
        "spawnlp",
        "spawnlpe",
        "spawnv",
        "spawnve",
        "spawnvp",
        "spawnvpe",
    ];
    let substrings = [
        "hardlink",
        "__getattribute__",
        "__dict__",
        "__import__",
        "attrgetter",
        "methodcaller",
        "getownpropertydescriptor",
        "fromcharcode",
        "fromhex",
    ];
    link_api.iter().any(|name| has_word_token(&lower, name))
        || call_tokens
            .iter()
            .any(|name| has_call_token(&lower, name, mode))
        || (mode == ScanMode::Full
            && FULL_LINK_INDICATORS
                .iter()
                .any(|name| has_word_token(&lower, name)))
        || spawn_or_reflect
            .iter()
            .any(|name| has_word_token(&lower, name))
        || (mode == ScanMode::Js
            && (has_word_token(&lower, "reflect") || has_js_computed_property_access(code)))
        || substrings.iter().any(|needle| lower.contains(needle))
}

fn has_write_or_exec_indicator(code: &str, js_mode: bool) -> bool {
    if code.contains('>') {
        return true;
    }
    let lower = code.to_ascii_lowercase();
    let js_indicator = js_mode
        && (has_word_token(&lower, "open")
            || has_word_token(&lower, "object")
            || has_word_token(&lower, "constructor")
            || lower.contains("reflect")
            || lower.contains("/*")
            || lower.contains("getownpropertydescriptor")
            || lower.contains("defineproperty")
            || lower.contains("setprototypeof")
            || has_dynamic_bracket_access(&lower));
    js_indicator
        || ["rm", "cp", "mv", "link"]
            .iter()
            .any(|name| has_word_token(&lower, name))
        || has_python_reflection_token(&lower)
        || (!js_mode && has_python_module_indicator(&lower))
        || (!js_mode && has_python_non_readonly_open(&lower))
        || has_ws_file_kwarg(&lower)
        || has_mode_literal(&lower)
        || WRITE_OR_EXEC_INDICATORS
            .iter()
            .any(|needle| lower.contains(needle))
        || has_octal_escape(code)
        || has_ws_dotted_open(&lower)
}

fn has_ws_file_kwarg(lower: &str) -> bool {
    lower.match_indices("file").any(|(idx, _)| {
        let before_ok = lower[..idx]
            .chars()
            .next_back()
            .is_none_or(|ch| !(ch.is_ascii_alphanumeric() || ch == '_'));
        if !before_ok {
            return false;
        }
        let after = lower[idx + 4..].trim_start();
        after.starts_with('=') && !after.starts_with("==")
    })
}

fn has_python_non_readonly_open(lower: &str) -> bool {
    lower.match_indices("open").any(|(idx, _)| {
        let before_ok = lower[..idx]
            .chars()
            .next_back()
            .is_none_or(|ch| !(ch.is_ascii_alphanumeric() || ch == '_'));
        if !before_ok {
            return false;
        }
        let after = lower[idx + 4..].trim_start();
        let Some(inside) = after.strip_prefix('(') else {
            return false;
        };
        let Some(args) = split_top_level_call_args(inside) else {
            return true;
        };
        for (arg_idx, raw_arg) in args.iter().enumerate() {
            let trimmed = raw_arg.trim();
            if let Some(after_mode) = trimmed.strip_prefix("mode") {
                let after_ws = after_mode.trim_start();
                if let Some(val) = after_ws.strip_prefix('=') {
                    if !is_static_readonly_mode_literal(val.trim()) {
                        return true;
                    }
                    continue;
                }
            }
            if arg_idx == 1 && !trimmed.contains('=') && !is_static_readonly_mode_literal(trimmed) {
                return true;
            }
        }
        false
    })
}

fn is_static_readonly_mode_literal(expr: &str) -> bool {
    matches!(
        expr,
        "'r'" | "'rb'" | "'rt'" | "\"r\"" | "\"rb\"" | "\"rt\""
    )
}

fn split_top_level_call_args(inside: &str) -> Option<Vec<&str>> {
    let bytes = inside.as_bytes();
    let mut args = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' | b'"' => quote = Some(b),
            b'(' | b'[' | b'{' => depth += 1,
            b')' if depth == 0 => {
                args.push(&inside[start..i]);
                return Some(args);
            }
            b']' | b'}' | b')' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                args.push(&inside[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn has_python_reflection_token(lower: &str) -> bool {
    ["vars", "globals", "locals"]
        .iter()
        .any(|needle| has_word_token(lower, needle))
}

fn has_word_token(haystack: &str, needle: &str) -> bool {
    haystack.match_indices(needle).any(|(idx, _)| {
        let before_ok = haystack[..idx]
            .chars()
            .next_back()
            .is_none_or(|ch| !(ch.is_ascii_alphanumeric() || ch == '_'));
        let after = &haystack[idx + needle.len()..];
        let after_ok = after
            .chars()
            .next()
            .is_none_or(|ch| !(ch.is_ascii_alphanumeric() || ch == '_'));
        before_ok && after_ok
    })
}

fn has_call_token(lower: &str, name: &str, mode: ScanMode) -> bool {
    let allow_tagged_template = mode == ScanMode::Js && name == "function";
    lower.match_indices(name).any(|(idx, _)| {
        let before_ok = lower[..idx]
            .chars()
            .next_back()
            .is_none_or(|ch| !(ch.is_ascii_alphanumeric() || ch == '_'));
        before_ok && has_call_paren_after(&lower[idx + name.len()..], mode, allow_tagged_template)
    })
}

fn has_call_paren_after(mut rest: &str, mode: ScanMode, allow_tagged_template: bool) -> bool {
    let mut at_line_start = false;
    loop {
        let (trimmed, saw_lt) = trim_leading_ws(rest);
        rest = trimmed;
        at_line_start |= saw_lt;
        if mode == ScanMode::Js {
            match skip_js_comment_at(rest, 0, 1, at_line_start) {
                JsComment::Consumed(next, comment_lt) => {
                    at_line_start |= comment_lt;
                    rest = &rest[next..];
                    continue;
                }
                JsComment::Unterminated => return true,
                JsComment::None => {}
            }
            if let Some(after) = rest.strip_prefix("?.") {
                rest = after;
                at_line_start = false;
                continue;
            }
        } else if let Some(after) = strip_non_js_call_trivia(rest) {
            rest = after;
            continue;
        }
        return rest.starts_with('(') || (allow_tagged_template && rest.starts_with('`'));
    }
}

fn strip_non_js_call_trivia(rest: &str) -> Option<&str> {
    if rest.starts_with('#') {
        let end = rest.find(['\n', '\r']).unwrap_or(rest.len());
        return Some(&rest[end..]);
    }
    let after = rest.strip_prefix('\\')?;
    after
        .strip_prefix('\n')
        .or_else(|| after.strip_prefix("\r\n"))
        .or_else(|| after.strip_prefix('\r'))
}

fn trim_leading_ws(s: &str) -> (&str, bool) {
    let mut saw_lt = false;
    for (idx, ch) in s.char_indices() {
        if is_js_whitespace(ch) {
            saw_lt |= is_js_line_terminator(ch);
            continue;
        }
        return (&s[idx..], saw_lt);
    }
    ("", saw_lt)
}

fn has_js_computed_property_access(code: &str) -> bool {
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
        if ch == '/' && state.prev == JsPrev::AmbiguousSlash && !is_js_comment_start(code, i) {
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
        return JsStep::Continue(scan_js_word(code, i, state));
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

fn scan_js_word(code: &str, start: usize, state: &mut JsScanState) -> usize {
    let end = skip_js_ident_tail(code, start);
    let word = &code[start..end];
    let prev = if state.prev == JsPrev::Dot {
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
    end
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

fn has_python_module_indicator(lower: &str) -> bool {
    ["posix", "nt"]
        .iter()
        .any(|needle| has_word_token(lower, needle))
        || (has_word_token(lower, "from") && has_word_token(lower, "os"))
}

fn has_ws_dotted_open(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut next_reaches_open = false;
    let mut line_end_reaches_open = false;
    for idx in (0..bytes.len()).rev() {
        let b = bytes[idx];
        if b == b'.' && next_reaches_open {
            return true;
        }
        if matches!(b, b'\n' | b'\r') {
            line_end_reaches_open = next_reaches_open;
        } else if b == b'#' {
            next_reaches_open = line_end_reaches_open;
        } else if b == b'\\' {
            if !matches!(bytes.get(idx + 1), Some(b'\n' | b'\r')) {
                next_reaches_open = false;
            }
        } else if !b.is_ascii_whitespace() {
            next_reaches_open = bytes[idx..].starts_with(b"open");
        }
    }
    false
}

fn has_dynamic_bracket_access(code: &str) -> bool {
    let mut rest = code;
    while let Some(open) = rest.find('[') {
        let after = &rest[open + 1..];
        let Some(close) = after.find(']') else {
            return true;
        };
        let inner = after[..close].trim();
        if inner.is_empty() || !inner.bytes().all(|b| b.is_ascii_digit()) {
            return true;
        }
        rest = &after[close + 1..];
    }
    false
}

fn has_octal_escape(code: &str) -> bool {
    code.as_bytes()
        .windows(2)
        .any(|pair| pair[0] == b'\\' && matches!(pair[1], b'0'..=b'7'))
}

fn has_mode_literal(lower: &str) -> bool {
    for quote in ['\'', '"'] {
        let mut search_from = 0;
        while let Some(rel) = lower[search_from..].find(quote) {
            let open = search_from + rel;
            let content_start = open + quote.len_utf8();
            let Some(close_rel) = lower[content_start..].find(quote) else {
                break;
            };
            let mode = &lower[content_start..content_start + close_rel];
            if is_write_mode_literal(mode) {
                return true;
            }
            search_from = content_start;
        }
    }
    false
}

fn is_write_mode_literal(mode: &str) -> bool {
    !mode.is_empty()
        && mode.len() <= 5
        && mode
            .bytes()
            .all(|b| matches!(b, b'r' | b'w' | b'a' | b'x' | b'b' | b't' | b'u' | b'+'))
        && (mode.bytes().any(|b| matches!(b, b'w' | b'a' | b'x')) || mode.contains('+'))
}
