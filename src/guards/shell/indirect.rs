//! Indirect mutators (`xargs`, `find`, `patch`).

use std::path::Path;

use crate::guards::paths::{PathOp, strictest};
use crate::policy::PolicyEngine;
use crate::{Decision, DecisionKind};

use super::env_vars::check_env_var_name;
use super::git::{check_patch_heredocs, check_patch_texts};
use super::globs::check_shell_path_target;
use super::interpreters::{PipedPayload, extract_piped_payload};
use super::mutators::{
    check_command_invocation, check_path_slice, cmd_basename, cp_has_hardlink_flag,
    is_mutator_or_shell, matches_long_flag, reject_dynamic_flag, split_long_flag_eq,
};
use super::preparse::MAX_SHELL_CMD_BYTES;
use super::self_exec;
use super::words::EvaluatedWord;
use super::wrappers::{apply_local_chdir, unwrap_wrappers};
use super::{EvalState, HeredocInput, PipeInput, eval_nested_shell};

const MAX_XARGS_RECORDS: usize = 4096;

const XARGS_KNOWN_BOOL_LONG_FLAGS: &[(&str, &str)] = &[
    ("--no-run-if-empty", "--no-r"),
    ("--exit", "--ex"),
    ("--interactive", "--in"),
    ("--verbose", "--verb"),
    ("--open-tty", "--op"),
    ("--show-limits", "--sh"),
    ("--max-lines", "--max-l"),
    ("--eof", "--eo"),
    ("--help", "--he"),
    ("--version", "--vers"),
];

struct XargsFlags<'a> {
    inner: &'a [EvaluatedWord],
    replace_str: Option<String>,
    delimiter: Option<char>,
    has_arg_file: bool,
}

pub(super) fn check_xargs(
    args: &[EvaluatedWord],
    heredocs: &[HeredocInput],
    pipe: &PipeInput,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let flags = match parse_xargs_flags(args, engine) {
        Ok(f) => f,
        Err(deny) => return deny,
    };
    if flags.inner.is_empty() {
        return Decision::allow();
    }
    if xargs_inner_contains_replace(&flags) {
        return Decision::deny("xargs replacement string in inner arguments is denied (Level 1)");
    }

    let piped = extract_piped_payload(pipe);
    let mut static_texts: Vec<&str> = heredocs.iter().map(|d| d.literal.as_str()).collect();
    if let PipedPayload::Static(ref text) = piped {
        static_texts.push(text.as_str());
    }
    let verdict = check_xargs_static_texts(&flags, &static_texts, state, engine);
    if verdict.kind() == DecisionKind::Deny {
        return verdict;
    }
    check_xargs_inner_state(
        &flags,
        heredocs,
        &piped,
        &static_texts,
        state,
        engine,
        verdict,
    )
}

fn check_xargs_static_texts(
    flags: &XargsFlags<'_>,
    static_texts: &[&str],
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut verdict = Decision::allow();
    for text in static_texts {
        let static_d = check_xargs_with_static_stdin(flags, text, state, engine);
        verdict = strictest(verdict, static_d);
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    }
    verdict
}

fn check_xargs_inner_state(
    flags: &XargsFlags<'_>,
    heredocs: &[HeredocInput],
    piped: &PipedPayload,
    static_texts: &[&str],
    state: &EvalState<'_>,
    engine: &PolicyEngine,
    mut verdict: Decision,
) -> Decision {
    let mut local_state = state.clone();
    let no_pipe = PipeInput::default();
    let (unwrapped, wrap_d, _) =
        unwrap_wrappers(flags.inner, &[], &no_pipe, &mut local_state, engine);
    verdict = strictest(verdict, wrap_d);
    if verdict.kind() == DecisionKind::Deny {
        return verdict;
    }

    let has_dyn_heredoc = heredocs.iter().any(|d| d.has_dynamic);
    let has_unverified_stdin = flags.has_arg_file
        || has_dyn_heredoc
        || matches!(piped, PipedPayload::Opaque)
        || static_texts.is_empty();
    if let Some(deny) = check_xargs_dynamic_cmd(unwrapped, has_dyn_heredoc, &local_state) {
        return deny;
    }

    let Some(first) = unwrapped.first() else {
        return check_xargs_opaque_wrapper(
            flags.inner,
            static_texts,
            flags.delimiter,
            has_unverified_stdin,
            &local_state,
            verdict,
            engine,
        );
    };
    let inner_cmd = cmd_basename(&first.literal);
    if is_xargs_tier_1a_target(inner_cmd, first, &local_state) {
        return Decision::deny(format!(
            "indirect xargs target '{inner_cmd}' is denied (Level 1)"
        ));
    }
    if !is_xargs_mutator_or_shell(inner_cmd) {
        return verdict;
    }
    if has_unverified_stdin {
        return Decision::deny(format!(
            "xargs with unverified stdin targeting '{inner_cmd}' is denied (Level 1)"
        ));
    }

    strictest(
        verdict,
        check_xargs_mutator_target(
            flags,
            inner_cmd,
            unwrapped,
            static_texts,
            state,
            &local_state,
            engine,
        ),
    )
}

fn xargs_inner_contains_replace(flags: &XargsFlags<'_>) -> bool {
    flags
        .replace_str
        .as_deref()
        .is_some_and(|repl| flags.inner.iter().any(|w| w.literal.contains(repl)))
}

fn is_xargs_tier_1a_target(
    inner_cmd: &str,
    first: &EvaluatedWord,
    local_state: &EvalState<'_>,
) -> bool {
    is_xargs_shell_or_interpreter(inner_cmd) || self_exec::is_self_exec_target(first, local_state)
}

fn is_xargs_shell_or_interpreter(cmd: &str) -> bool {
    is_shell_cmd(cmd)
        || matches!(
            cmd,
            "python" | "python3" | "perl" | "ruby" | "node" | "bun" | "deno"
        )
        || cmd
            .strip_prefix("python3.")
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}

fn is_xargs_mutator_or_shell(cmd: &str) -> bool {
    is_mutator_or_shell(cmd) || cmd == "touch"
}

fn check_xargs_dynamic_cmd(
    unwrapped: &[EvaluatedWord],
    has_dyn_heredoc: bool,
    local_state: &EvalState<'_>,
) -> Option<Decision> {
    let Some(first) = unwrapped.first() else {
        return has_dyn_heredoc.then(|| {
            Decision::deny("xargs with dynamic heredoc/here-string is denied (fail-closed)")
        });
    };
    if first.has_dynamic {
        return Some(Decision::deny(
            "dynamic command in xargs is denied (fail-closed)",
        ));
    }
    let inner_cmd = cmd_basename(&first.literal);
    if has_dyn_heredoc && is_xargs_dynamic_target(inner_cmd, first, local_state) {
        return Some(Decision::deny(
            "xargs with dynamic heredoc/here-string is denied (fail-closed)",
        ));
    }
    None
}

fn check_xargs_mutator_target(
    flags: &XargsFlags<'_>,
    inner_cmd: &str,
    unwrapped: &[EvaluatedWord],
    static_texts: &[&str],
    state: &EvalState<'_>,
    local_state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let no_pipe = PipeInput::default();
    let mut inv_state = state.clone();
    let mut verdict = check_command_invocation(flags.inner, &[], &no_pipe, &mut inv_state, engine);
    if verdict.kind() == DecisionKind::Deny {
        return verdict;
    }

    let op = xargs_path_op(inner_cmd);
    let hardlink = inner_cmd == "ln"
        || (inner_cmd == "cp" && cp_has_hardlink_flag(unwrapped.get(1..).unwrap_or(&[])));
    verdict = strictest(
        verdict,
        check_xargs_static_target_paths(
            static_texts,
            flags.delimiter,
            op,
            hardlink,
            local_state,
            engine,
        ),
    );
    if verdict.kind() == DecisionKind::Deny {
        return verdict;
    }

    strictest(
        verdict,
        engine.perimeter_1b_decision(format!(
            "indirect mutator 'xargs {inner_cmd}' requires approval"
        )),
    )
}

fn is_xargs_dynamic_target(
    inner_cmd: &str,
    first: &EvaluatedWord,
    local_state: &EvalState<'_>,
) -> bool {
    is_xargs_mutator_or_shell(inner_cmd) || self_exec::is_self_exec_target(first, local_state)
}

fn check_xargs_static_target_paths(
    static_texts: &[&str],
    delimiter: Option<char>,
    op: PathOp,
    hardlink: bool,
    local_state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut verdict = Decision::allow();
    for text in static_texts {
        for tok in split_xargs_tokens(text, delimiter) {
            let d = check_shell_path_target(
                &tok,
                op,
                hardlink,
                &local_state.cwd,
                local_state.cwd_unknown,
                local_state.ctx,
                engine,
            );
            verdict = strictest(verdict, d);
            if verdict.kind() == DecisionKind::Deny {
                return verdict;
            }
        }
    }
    verdict
}

/// Evaluates `inner` combined with static stdin (either via per-record `-I`/`-i` substitution or
/// appended argv), always starting from the original pre-unwrap `state` to avoid double `cwd` updates.
fn check_xargs_with_static_stdin(
    flags: &XargsFlags<'_>,
    text: &str,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let inner = flags.inner;
    let mut verdict = Decision::allow();
    let no_pipe = PipeInput::default();

    let mut local_state = state.clone();
    let (unwrapped, wrap_d, _) = unwrap_wrappers(inner, &[], &no_pipe, &mut local_state, engine);
    verdict = strictest(verdict, wrap_d);
    if verdict.kind() == DecisionKind::Deny {
        return verdict;
    }

    // F7: if post-unwrap inner command is a shell, also evaluate the static stdin as nested shell.
    if let Some(first) = unwrapped.first()
        && is_shell_cmd(cmd_basename(&first.literal))
    {
        verdict = strictest(verdict, eval_nested_shell(text, &local_state, engine));
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    }

    if let Some(ref repl) = flags.replace_str {
        verdict = strictest(
            verdict,
            check_xargs_replace_records(inner, repl, flags.delimiter, text, state, engine),
        );
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    } else {
        verdict = strictest(
            verdict,
            check_xargs_appended_stdin(inner, flags.delimiter, text, state, engine),
        );
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    }

    // F11: only guard `KEY=VAL` tokens from stdin when `env` is in the leading wrapper chain.
    let prefix_len = inner.len().saturating_sub(unwrapped.len());
    let has_leading_env = inner
        .get(..prefix_len)
        .unwrap_or(&[])
        .iter()
        .any(|w| cmd_basename(&w.literal) == "env");
    if has_leading_env {
        for tok in split_xargs_tokens(text, flags.delimiter) {
            if let Some((lhs, _)) = tok.split_once('=') {
                verdict = strictest(verdict, check_env_var_name(lhs, engine));
                if verdict.kind() == DecisionKind::Deny {
                    return verdict;
                }
            }
        }
    }
    verdict
}

fn check_xargs_replace_records(
    inner: &[EvaluatedWord],
    repl: &str,
    delimiter: Option<char>,
    text: &str,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let delim = delimiter.unwrap_or('\n');
    let mut records: Vec<&str> = text.split(delim).take(MAX_XARGS_RECORDS + 2).collect();
    if text.ends_with(delim) && records.len() <= MAX_XARGS_RECORDS + 1 {
        records.pop();
    }
    if records.len() > MAX_XARGS_RECORDS {
        return Decision::deny(format!(
            "xargs input exceeds maximum record limit of {MAX_XARGS_RECORDS} (fail-closed)"
        ));
    }
    if delimiter.is_none() {
        for raw_rec in &records {
            if let Err(deny) = parse_xargs_replace_record(raw_rec) {
                return deny;
            }
        }
    }
    eval_xargs_replace_candidate(inner, repl, "", state, engine)
}

fn eval_xargs_replace_candidate(
    inner: &[EvaluatedWord],
    repl: &str,
    rec: &str,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    if let Err(deny) = check_xargs_subst_size(inner, repl, rec) {
        return deny;
    }
    let substituted: Vec<EvaluatedWord> =
        inner.iter().map(|w| w.replace_literal(repl, rec)).collect();
    let no_pipe = PipeInput::default();
    let mut st = state.clone();
    check_command_invocation(&substituted, &[], &no_pipe, &mut st, engine)
}

fn parse_xargs_replace_record(raw: &str) -> Result<String, Decision> {
    let trimmed = raw
        .strip_suffix('\r')
        .unwrap_or(raw)
        .trim_start_matches([' ', '\t']);
    let mut out = String::with_capacity(trimmed.len());
    let mut chars = trimmed.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\'' => {
                let mut closed = false;
                for c in chars.by_ref() {
                    if c == '\'' {
                        closed = true;
                        break;
                    }
                    out.push(c);
                }
                if !closed {
                    return Err(Decision::deny(
                        "unterminated single quote in xargs -I record (fail-closed)",
                    ));
                }
            }
            '"' => {
                let mut closed = false;
                for c in chars.by_ref() {
                    if c == '"' {
                        closed = true;
                        break;
                    }
                    out.push(c);
                }
                if !closed {
                    return Err(Decision::deny(
                        "unterminated double quote in xargs -I record (fail-closed)",
                    ));
                }
            }
            '\\' => {
                if let Some(escaped) = chars.next() {
                    out.push(escaped);
                }
            }
            other => out.push(other),
        }
    }
    Ok(out)
}

fn check_xargs_subst_size(inner: &[EvaluatedWord], repl: &str, rec: &str) -> Result<(), Decision> {
    let mut total: usize = 0;
    for w in inner {
        let count = w.literal.matches(repl).count();
        let removed = count
            .checked_mul(repl.len())
            .ok_or_else(|| Decision::deny("xargs substitution size overflow (fail-closed)"))?;
        let added = count
            .checked_mul(rec.len())
            .ok_or_else(|| Decision::deny("xargs substitution size overflow (fail-closed)"))?;
        let new_len = w
            .literal
            .len()
            .saturating_sub(removed)
            .checked_add(added)
            .ok_or_else(|| Decision::deny("xargs substitution size overflow (fail-closed)"))?;
        total = total
            .checked_add(new_len)
            .ok_or_else(|| Decision::deny("xargs substitution size overflow (fail-closed)"))?;
        if total > MAX_SHELL_CMD_BYTES {
            return Err(Decision::deny(format!(
                "xargs substitution exceeds maximum size of {MAX_SHELL_CMD_BYTES} bytes (fail-closed)"
            )));
        }
    }
    Ok(())
}

fn check_xargs_appended_stdin(
    inner: &[EvaluatedWord],
    delimiter: Option<char>,
    text: &str,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let no_pipe = PipeInput::default();
    let trimmed = text.trim_end_matches(['\n', '\r']);
    let mut verdict = Decision::allow();

    // 1) Whole stdin string as single final arg (handles `-c`, `-e`, `-m` with spaces).
    let mut whole = inner.to_vec();
    whole.push(EvaluatedWord::from_static_literal(trimmed.to_owned()));
    let mut st_whole = state.clone();
    verdict = strictest(
        verdict,
        check_command_invocation(&whole, &[], &no_pipe, &mut st_whole, engine),
    );
    if verdict.kind() == DecisionKind::Deny {
        return verdict;
    }

    // 2) Tokenized stdin appended to `inner` (handles `xargs git`, `xargs env`, etc.).
    let tokens = split_xargs_tokens(text, delimiter);
    if !tokens.is_empty() {
        let mut split_argv = inner.to_vec();
        for tok in &tokens {
            split_argv.push(EvaluatedWord::from_static_literal(tok.clone()));
        }
        let mut st_split = state.clone();
        verdict = strictest(
            verdict,
            check_command_invocation(&split_argv, &[], &no_pipe, &mut st_split, engine),
        );
    }
    verdict
}

fn split_xargs_tokens(text: &str, delimiter: Option<char>) -> Vec<String> {
    if let Some(delim) = delimiter {
        let mut items: Vec<String> = text.split(delim).map(ToOwned::to_owned).collect();
        if text.ends_with(delim) {
            items.pop();
        }
        return items;
    }
    split_xargs_words(text)
}

fn split_xargs_words(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut chars = text.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '\'' => {
                in_token = true;
                for c in chars.by_ref() {
                    if c == '\'' {
                        break;
                    }
                    current.push(c);
                }
            }
            '"' => {
                in_token = true;
                // F10: in GNU/POSIX xargs, backslash does NOT escape inside double quotes.
                for c in chars.by_ref() {
                    if c == '"' {
                        break;
                    }
                    current.push(c);
                }
            }
            '\\' => {
                in_token = true;
                if let Some(escaped) = chars.next() {
                    current.push(escaped);
                }
            }
            c if c.is_whitespace() => {
                if in_token {
                    words.push(std::mem::take(&mut current));
                    in_token = false;
                }
            }
            other => {
                in_token = true;
                current.push(other);
            }
        }
    }
    if in_token {
        words.push(current);
    }
    words
}

fn parse_xargs_delimiter(val: &str, has_dynamic: bool) -> Result<char, Decision> {
    if has_dynamic {
        return Err(Decision::deny(
            "dynamic xargs delimiter is denied (fail-closed)",
        ));
    }
    match val {
        "\\n" => Ok('\n'),
        "\\t" => Ok('\t'),
        "\\r" => Ok('\r'),
        "\\0" | "\\000" => Ok('\0'),
        "\\\\" => Ok('\\'),
        _ => {
            let mut chars = val.chars();
            if let (Some(ch), None) = (chars.next(), chars.next()) {
                Ok(ch)
            } else {
                Err(Decision::deny(format!(
                    "unsupported xargs delimiter '{val}' is denied (fail-closed)"
                )))
            }
        }
    }
}

fn parse_xargs_flags<'a>(
    args: &'a [EvaluatedWord],
    engine: &PolicyEngine,
) -> Result<XargsFlags<'a>, Decision> {
    let mut idx = 0;
    let mut replace_str: Option<String> = None;
    let mut delimiter: Option<char> = None;
    let mut has_arg_file = false;

    while idx < args.len() {
        let s = args[idx].literal.as_str();
        if matches!(s, "-" | "--") {
            reject_dynamic_flag(&args[idx], "xargs")?;
        }
        if s == "--" {
            return Ok(XargsFlags {
                inner: args.get(idx + 1..).unwrap_or(&[]),
                replace_str,
                delimiter,
                has_arg_file,
            });
        }
        if !s.starts_with('-') || s == "-" {
            break;
        }
        if s.starts_with("--") {
            parse_xargs_long_flag(
                args,
                &mut idx,
                &mut replace_str,
                &mut delimiter,
                &mut has_arg_file,
                engine,
            )?;
            idx += 1;
            continue;
        }
        let extra = parse_xargs_short_flags(
            args,
            idx,
            &mut replace_str,
            &mut delimiter,
            &mut has_arg_file,
        )?;
        idx += 1 + extra;
    }

    Ok(XargsFlags {
        inner: args.get(idx..).unwrap_or(&[]),
        replace_str,
        delimiter,
        has_arg_file,
    })
}

fn parse_xargs_long_flag(
    args: &[EvaluatedWord],
    idx: &mut usize,
    replace_str: &mut Option<String>,
    delimiter: &mut Option<char>,
    has_arg_file: &mut bool,
    engine: &PolicyEngine,
) -> Result<(), Decision> {
    let s = args[*idx].literal.as_str();
    if let Some(val) = split_long_flag_eq(s, "--replace", "--rep") {
        reject_dynamic_flag(&args[*idx], "xargs")?;
        if val.is_empty() {
            return Err(Decision::deny(
                "empty xargs '--replace=' string is denied (fail-closed)",
            ));
        }
        *replace_str = Some(val.to_owned());
        return Ok(());
    }
    if !s.contains('=') && matches_long_flag(s, "--replace", "--rep") {
        reject_dynamic_flag(&args[*idx], "xargs")?;
        *replace_str = Some("{}".to_owned());
        return Ok(());
    }
    if matches_long_flag(s, "--null", "--nu") {
        reject_dynamic_flag(&args[*idx], "xargs")?;
        *delimiter = Some('\0');
        return Ok(());
    }
    if let Some(val) = split_long_flag_eq(s, "--delimiter", "--del") {
        *delimiter = Some(parse_xargs_delimiter(val, args[*idx].has_dynamic)?);
        return Ok(());
    }
    if !s.contains('=') && matches_long_flag(s, "--delimiter", "--del") {
        reject_dynamic_flag(&args[*idx], "xargs")?;
        *idx += 1;
        let next = args
            .get(*idx)
            .ok_or_else(|| Decision::deny("missing xargs '--delimiter' value (fail-closed)"))?;
        *delimiter = Some(parse_xargs_delimiter(&next.literal, next.has_dynamic)?);
        return Ok(());
    }
    if let Some(var) = split_long_flag_eq(s, "--process-slot-var", "--proc") {
        return check_xargs_slot_var(var, args[*idx].has_dynamic, engine);
    }
    if !s.contains('=') && matches_long_flag(s, "--process-slot-var", "--proc") {
        reject_dynamic_flag(&args[*idx], "xargs")?;
        *idx += 1;
        let next = args.get(*idx).ok_or_else(|| {
            Decision::deny("missing xargs '--process-slot-var' value (fail-closed)")
        })?;
        return check_xargs_slot_var(&next.literal, next.has_dynamic, engine);
    }
    if matches_long_flag(s, "--arg-file", "--arg") {
        *has_arg_file = true;
        if !s.contains('=') {
            reject_dynamic_flag(&args[*idx], "xargs")?;
            *idx += 1;
        }
        return Ok(());
    }
    if matches_long_flag(s, "--max-args", "--max-a")
        || matches_long_flag(s, "--max-procs", "--max-p")
        || matches_long_flag(s, "--max-chars", "--max-c")
    {
        if !s.contains('=') {
            reject_dynamic_flag(&args[*idx], "xargs")?;
            *idx += 1;
        }
        return Ok(());
    }
    if XARGS_KNOWN_BOOL_LONG_FLAGS
        .iter()
        .any(|(full, min_p)| matches_long_flag(s, full, min_p))
    {
        reject_dynamic_flag(&args[*idx], "xargs")?;
        return Ok(());
    }
    Err(Decision::deny(format!(
        "unknown xargs option '{s}' is denied (fail-closed)"
    )))
}

fn check_xargs_slot_var(
    var: &str,
    has_dynamic: bool,
    engine: &PolicyEngine,
) -> Result<(), Decision> {
    if has_dynamic {
        return Err(Decision::deny(
            "dynamic xargs '--process-slot-var' is denied (fail-closed)",
        ));
    }
    let d = check_env_var_name(var, engine);
    if d.kind() == DecisionKind::Deny {
        Err(d)
    } else {
        Ok(())
    }
}

fn parse_xargs_short_flags(
    args: &[EvaluatedWord],
    idx: usize,
    replace_str: &mut Option<String>,
    delimiter: &mut Option<char>,
    has_arg_file: &mut bool,
) -> Result<usize, Decision> {
    reject_dynamic_flag(&args[idx], "xargs")?;
    let cluster = &args[idx].literal[1..];
    for (pos, ch) in cluster.char_indices() {
        let rest = &cluster[pos + ch.len_utf8()..];
        match ch {
            'I' => {
                let (val, extra) = if rest.is_empty() {
                    let next = args.get(idx + 1).ok_or_else(|| {
                        Decision::deny("missing xargs '-I' replace string (fail-closed)")
                    })?;
                    reject_dynamic_flag(next, "xargs")?;
                    (next.literal.as_str(), 1)
                } else {
                    (rest, 0)
                };
                if val.is_empty() {
                    return Err(Decision::deny(
                        "empty xargs '-I' replace string is denied (fail-closed)",
                    ));
                }
                *replace_str = Some(val.to_owned());
                return Ok(extra);
            }
            'i' => {
                *replace_str = Some(if rest.is_empty() {
                    "{}".to_owned()
                } else {
                    rest.to_owned()
                });
                return Ok(0);
            }
            '0' => *delimiter = Some('\0'),
            'd' => {
                if rest.is_empty() {
                    let next = args.get(idx + 1).ok_or_else(|| {
                        Decision::deny("missing xargs '-d' delimiter (fail-closed)")
                    })?;
                    *delimiter = Some(parse_xargs_delimiter(&next.literal, next.has_dynamic)?);
                    return Ok(1);
                }
                *delimiter = Some(parse_xargs_delimiter(rest, false)?);
                return Ok(0);
            }
            'a' => {
                *has_arg_file = true;
                return Ok(usize::from(rest.is_empty()));
            }
            'L' | 'n' | 'P' | 'E' | 's' => {
                return Ok(usize::from(rest.is_empty()));
            }
            'e' => return Ok(0),
            _ => {}
        }
    }
    Ok(0)
}

fn check_xargs_opaque_wrapper(
    inner: &[EvaluatedWord],
    static_texts: &[&str],
    delimiter: Option<char>,
    has_unverified_stdin: bool,
    local_state: &EvalState<'_>,
    mut verdict: Decision,
    engine: &PolicyEngine,
) -> Decision {
    if has_env_split_string(inner) {
        return Decision::deny("opaque 'env -S' wrapper inside xargs is denied (fail-closed)");
    }
    for text in static_texts {
        for tok in split_xargs_tokens(text, delimiter) {
            let d = check_shell_path_target(
                &tok,
                PathOp::DestructiveOrMove,
                true,
                &local_state.cwd,
                local_state.cwd_unknown,
                local_state.ctx,
                engine,
            );
            verdict = strictest(verdict, d);
            if verdict.kind() == DecisionKind::Deny {
                return verdict;
            }
        }
    }
    let wrapper_decision = if has_unverified_stdin {
        Decision::deny("xargs opaque wrapper with unverified stdin is denied (Level 1)")
    } else {
        engine
            .perimeter_1b_decision("indirect mutator 'xargs' with opaque wrapper requires approval")
    };
    strictest(verdict, wrapper_decision)
}

fn has_env_split_string(words: &[EvaluatedWord]) -> bool {
    words.iter().any(|w| {
        let s = w.literal.as_str();
        s == "--split-string"
            || s.starts_with("--split-string=")
            || (s.starts_with('-') && !s.starts_with("--") && s[1..].contains('S'))
    })
}

fn is_shell_cmd(cmd: &str) -> bool {
    matches!(cmd, "sh" | "bash" | "dash" | "ash" | "ksh" | "zsh" | "fish")
}

fn xargs_path_op(inner_cmd: &str) -> PathOp {
    if matches!(
        inner_cmd,
        "rm" | "unlink"
            | "shred"
            | "mv"
            | "chmod"
            | "chown"
            | "find"
            | "xargs"
            | "sh"
            | "bash"
            | "dash"
            | "ash"
            | "ksh"
            | "zsh"
            | "fish"
    ) {
        PathOp::DestructiveOrMove
    } else {
        PathOp::Write
    }
}

pub(super) fn check_find(
    args: &[EvaluatedWord],
    heredocs: &[HeredocInput],
    pipe: &PipeInput,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut idx = match skip_find_leading_options(args) {
        Ok(i) => i,
        Err(deny) => return deny,
    };
    let mut search_roots = Vec::new();
    while idx < args.len() {
        let s = args[idx].literal.as_str();
        if s.starts_with('-') || s == "!" || s == "(" {
            break;
        }
        search_roots.push(s);
        idx += 1;
    }
    if search_roots.is_empty() {
        search_roots.push(".");
    }

    let mut files0_from: Option<(&str, bool)> = None;
    let mut has_mutating_action = false;
    let mut verdict = check_find_predicates(
        args,
        idx,
        &search_roots,
        &mut files0_from,
        &mut has_mutating_action,
        state,
        engine,
    );
    if verdict.kind() == DecisionKind::Deny {
        return verdict;
    }
    if has_mutating_action && let Some((src, is_dyn)) = files0_from {
        verdict = strictest(
            verdict,
            check_find_files0_from(src, is_dyn, heredocs, pipe, state, engine),
        );
    }
    verdict
}

fn check_find_predicates<'a>(
    args: &'a [EvaluatedWord],
    mut idx: usize,
    search_roots: &[&str],
    files0_from: &mut Option<(&'a str, bool)>,
    has_mutating_action: &mut bool,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut verdict = Decision::allow();
    while idx < args.len() {
        let s = args[idx].literal.as_str();
        if s.starts_with('-')
            && let Err(deny) = reject_dynamic_flag(&args[idx], "find")
        {
            return deny;
        }
        match s {
            "-files0-from" => {
                idx += 1;
                *files0_from = args.get(idx).map(|w| (w.literal.as_str(), w.has_dynamic));
            }
            "-fls" | "-fprint" | "-fprint0" | "-fprintf" => {
                idx += 1;
                if let Some(target) = args.get(idx) {
                    verdict = strictest(
                        verdict,
                        check_shell_path_target(
                            &target.literal,
                            PathOp::Write,
                            false,
                            &state.cwd,
                            state.cwd_unknown,
                            state.ctx,
                            engine,
                        ),
                    );
                }
                if s == "-fprintf" {
                    idx += 1;
                }
            }
            "-delete" => {
                *has_mutating_action = true;
                verdict = strictest(
                    verdict,
                    check_path_slice(
                        search_roots,
                        PathOp::DestructiveOrMove,
                        false,
                        state,
                        engine,
                    ),
                );
            }
            "-exec" | "-execdir" | "-ok" | "-okdir" => {
                let start = idx + 1;
                let end = find_exec_end(args, s, start);
                let exec_words = args.get(start..end).unwrap_or(&[]);
                let is_execdir = matches!(s, "-execdir" | "-okdir");
                verdict = strictest(
                    verdict,
                    check_find_exec(
                        exec_words,
                        search_roots,
                        is_execdir,
                        has_mutating_action,
                        state,
                        engine,
                    ),
                );
                idx = end;
            }
            _ => {}
        }
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
        idx += 1;
    }
    verdict
}

fn skip_find_leading_options(args: &[EvaluatedWord]) -> Result<usize, Decision> {
    let mut idx = 0;
    while idx < args.len() {
        let s = args[idx].literal.as_str();
        if s.starts_with('-') {
            reject_dynamic_flag(&args[idx], "find")?;
        }
        if matches!(s, "-H" | "-L" | "-P") || s.starts_with("-O") {
            idx += 1;
        } else if s == "-D" {
            idx += 2;
        } else if s == "--" {
            return Ok(idx + 1);
        } else {
            break;
        }
    }
    Ok(idx)
}

fn find_exec_end(args: &[EvaluatedWord], action: &str, start: usize) -> usize {
    let mut end = start;
    while end < args.len() {
        let s = args[end].literal.as_str();
        if s == ";" {
            break;
        }
        if s == "+"
            && matches!(action, "-exec" | "-execdir")
            && end > start
            && args[end - 1].literal == "{}"
        {
            break;
        }
        end += 1;
    }
    end
}

fn check_find_files0_from(
    src: &str,
    has_dynamic: bool,
    heredocs: &[HeredocInput],
    pipe: &PipeInput,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    if has_dynamic || src != "-" {
        return Decision::deny(format!(
            "find '-files0-from {src}' with mutating action is denied (fail-closed)"
        ));
    }
    let piped = extract_piped_payload(pipe);
    let mut static_texts: Vec<&str> = heredocs.iter().map(|d| d.literal.as_str()).collect();
    if let PipedPayload::Static(ref text) = piped {
        static_texts.push(text.as_str());
    }
    if static_texts.is_empty()
        || heredocs.iter().any(|d| d.has_dynamic)
        || matches!(piped, PipedPayload::Opaque)
    {
        return Decision::deny(
            "find '-files0-from -' with opaque stdin and mutating action is denied (fail-closed)",
        );
    }
    let mut verdict = Decision::allow();
    for text in static_texts {
        for entry in text.split('\0').filter(|p| !p.is_empty()) {
            let d = check_shell_path_target(
                entry,
                PathOp::DestructiveOrMove,
                true,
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
    }
    verdict
}

fn has_parent_traversal(s: &str) -> bool {
    s == ".." || s.starts_with("../") || s.ends_with("/..") || s.contains("/../")
}

fn check_find_exec(
    exec_words: &[EvaluatedWord],
    search_roots: &[&str],
    is_execdir: bool,
    has_mutating_action: &mut bool,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    if exec_words.is_empty() {
        return Decision::allow();
    }
    let no_pipe = PipeInput::default();
    let mut inv_state = state.clone();
    if is_execdir
        && exec_words
            .iter()
            .any(|w| w.literal != "{}" && has_parent_traversal(&w.literal))
    {
        inv_state.cwd_unknown = true;
    }
    let mut verdict = check_command_invocation(exec_words, &[], &no_pipe, &mut inv_state, engine);
    if verdict.kind() == DecisionKind::Deny {
        return verdict;
    }

    if is_execdir {
        verdict = strictest(
            verdict,
            check_find_execdir_roots(exec_words, search_roots, state, engine),
        );
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    }

    let mut unwrap_state = state.clone();
    let (unwrapped, wrap_d, _) =
        unwrap_wrappers(exec_words, &[], &no_pipe, &mut unwrap_state, engine);
    verdict = strictest(verdict, wrap_d);
    if verdict.kind() == DecisionKind::Deny {
        return verdict;
    }
    let prefix_len = exec_words.len().saturating_sub(unwrapped.len());
    if exec_words
        .get(..prefix_len)
        .unwrap_or(&[])
        .iter()
        .any(|w| w.literal.contains("{}"))
    {
        *has_mutating_action = true;
        return Decision::deny(
            "dynamic wrapper argument '{}' in find -exec is denied (fail-closed)",
        );
    }
    if let Some(first) = unwrapped.first() {
        if first.literal.contains("{}") || first.has_dynamic {
            *has_mutating_action = true;
            return Decision::deny("dynamic command in find -exec is denied (fail-closed)");
        }
        let inner_cmd = cmd_basename(&first.literal);
        if is_mutator_or_shell(inner_cmd) || self_exec::is_self_exec_target(first, &unwrap_state) {
            *has_mutating_action = true;
            let hardlink = inner_cmd == "ln"
                || (inner_cmd == "cp" && cp_has_hardlink_flag(unwrapped.get(1..).unwrap_or(&[])));
            verdict = strictest(
                verdict,
                check_path_slice(
                    search_roots,
                    PathOp::DestructiveOrMove,
                    hardlink,
                    state,
                    engine,
                ),
            );
        }
    } else {
        *has_mutating_action = true;
        if has_env_split_string(exec_words) {
            return Decision::deny(
                "opaque 'env -S' wrapper inside find -exec is denied (fail-closed)",
            );
        }
        verdict = strictest(
            verdict,
            check_path_slice(search_roots, PathOp::DestructiveOrMove, true, state, engine),
        );
    }
    verdict
}

fn check_find_execdir_roots(
    exec_words: &[EvaluatedWord],
    search_roots: &[&str],
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let no_pipe = PipeInput::default();
    let mut verdict = Decision::allow();
    for root in search_roots {
        let mut root_state = state.clone();
        apply_local_chdir(root, false, &mut root_state);
        verdict = strictest(
            verdict,
            check_command_invocation(exec_words, &[], &no_pipe, &mut root_state, engine),
        );
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
        if let Some(parent) = Path::new(root).parent()
            && !parent.as_os_str().is_empty()
            && let Some(parent_str) = parent.to_str()
        {
            let mut parent_state = state.clone();
            apply_local_chdir(parent_str, false, &mut parent_state);
            verdict = strictest(
                verdict,
                check_command_invocation(exec_words, &[], &no_pipe, &mut parent_state, engine),
            );
            if verdict.kind() == DecisionKind::Deny {
                return verdict;
            }
        }
    }
    verdict
}

struct PatchFlags<'a> {
    output_files: Vec<&'a str>,
    strip_p: Option<usize>,
}

pub(super) fn check_patch(
    args: &[EvaluatedWord],
    heredocs: &[HeredocInput],
    pipe: &PipeInput,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut eff_state = state.clone();
    let mut flags = PatchFlags {
        output_files: Vec::new(),
        strip_p: None,
    };
    let mut positionals: Vec<&str> = Vec::new();
    let mut after_dash = false;
    let mut idx = 0;

    while idx < args.len() {
        let s = args[idx].literal.as_str();
        if !after_dash {
            if matches!(s, "-" | "--")
                && let Err(deny) = reject_dynamic_flag(&args[idx], "patch")
            {
                return deny;
            }
            if s == "--" {
                after_dash = true;
                idx += 1;
                continue;
            }
            if s.starts_with("--") {
                if let Err(deny) = parse_patch_long_flag(args, &mut idx, &mut eff_state, &mut flags)
                {
                    return deny;
                }
                idx += 1;
                continue;
            }
            if s.starts_with('-') && s.len() > 1 {
                if let Err(deny) =
                    parse_patch_short_flags(args, &mut idx, &mut eff_state, &mut flags)
                {
                    return deny;
                }
                idx += 1;
                continue;
            }
        }
        positionals.push(s);
        idx += 1;
    }

    if let Some(&origfile) = positionals.first() {
        flags.output_files.push(origfile);
    }

    let mut verdict = check_path_slice(
        &flags.output_files,
        PathOp::Write,
        false,
        &eff_state,
        engine,
    );
    if verdict.kind() == DecisionKind::Deny {
        return verdict;
    }

    let piped_static = match extract_piped_payload(pipe) {
        PipedPayload::Static(text) => Some(text),
        PipedPayload::None | PipedPayload::Opaque => None,
    };
    verdict = strictest(
        verdict,
        check_patch_payloads(
            heredocs,
            piped_static.as_deref(),
            flags.strip_p,
            &eff_state,
            engine,
        ),
    );
    if verdict.kind() == DecisionKind::Deny {
        return verdict;
    }
    strictest(
        verdict,
        engine.perimeter_1b_decision("indirect mutator 'patch' requires approval"),
    )
}

fn check_patch_payloads(
    heredocs: &[HeredocInput],
    piped_static: Option<&str>,
    strip_p: Option<usize>,
    eff_state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    if strip_p.is_none() {
        let mut verdict = check_patch_heredocs(
            heredocs,
            &eff_state.cwd,
            eff_state.cwd_unknown,
            eff_state,
            engine,
        );
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
        if let Some(text) = piped_static {
            verdict = strictest(
                verdict,
                check_patch_texts(
                    &[text],
                    None,
                    &eff_state.cwd,
                    eff_state.cwd_unknown,
                    eff_state,
                    engine,
                ),
            );
        }
        return verdict;
    }
    let mut texts: Vec<&str> = heredocs.iter().map(|d| d.literal.as_str()).collect();
    if let Some(text) = piped_static {
        texts.push(text);
    }
    check_patch_texts(
        &texts,
        strip_p,
        &eff_state.cwd,
        eff_state.cwd_unknown,
        eff_state,
        engine,
    )
}

const PATCH_KNOWN_BOOL_LONG_FLAGS: &[&str] = &[
    "--backup",
    "--backup-if-mismatch",
    "--no-backup-if-mismatch",
    "--batch",
    "--binary",
    "--context",
    "--dry-run",
    "--ed",
    "--force",
    "--forward",
    "--ignore-whitespace",
    "--merge",
    "--normal",
    "--posix",
    "--quiet",
    "--remove-empty-files",
    "--reverse",
    "--set-time",
    "--set-utc",
    "--silent",
    "--unified",
    "--verbose",
    "--help",
    "--version",
];

fn parse_patch_strip_count(raw: &str, has_dynamic: bool) -> Result<usize, Decision> {
    if has_dynamic {
        return Err(Decision::deny(
            "dynamic patch strip count (-p/--strip) is denied (fail-closed)",
        ));
    }
    raw.parse::<usize>().map_err(|_| {
        Decision::deny(format!(
            "invalid patch strip count '{raw}' is denied (fail-closed)"
        ))
    })
}

fn parse_patch_long_flag<'a>(
    args: &'a [EvaluatedWord],
    idx: &mut usize,
    eff_state: &mut EvalState<'_>,
    flags: &mut PatchFlags<'a>,
) -> Result<(), Decision> {
    let s = args[*idx].literal.as_str();
    if let Some(dir) = split_long_flag_eq(s, "--directory", "--di") {
        apply_local_chdir(dir, args[*idx].has_dynamic, eff_state);
        return Ok(());
    }
    if !s.contains('=') && matches_long_flag(s, "--directory", "--di") {
        reject_dynamic_flag(&args[*idx], "patch")?;
        *idx += 1;
        if let Some(dir) = args.get(*idx) {
            apply_local_chdir(&dir.literal, dir.has_dynamic, eff_state);
        }
        return Ok(());
    }
    if let Some(out) = split_long_flag_eq(s, "--output", "--o") {
        reject_dynamic_flag(&args[*idx], "patch")?;
        flags.output_files.push(out);
        return Ok(());
    }
    if !s.contains('=') && matches_long_flag(s, "--output", "--o") {
        reject_dynamic_flag(&args[*idx], "patch")?;
        *idx += 1;
        if let Some(out) = args.get(*idx) {
            flags.output_files.push(&out.literal);
        }
        return Ok(());
    }
    if matches_long_flag(s, "--reject-format", "--reject-fo") {
        if !s.contains('=') {
            reject_dynamic_flag(&args[*idx], "patch")?;
            *idx += 1;
        }
        return Ok(());
    }
    if let Some(rej) = split_long_flag_eq(s, "--reject-file", "--rej") {
        reject_dynamic_flag(&args[*idx], "patch")?;
        flags.output_files.push(rej);
        return Ok(());
    }
    if !s.contains('=') && matches_long_flag(s, "--reject-file", "--rej") {
        reject_dynamic_flag(&args[*idx], "patch")?;
        *idx += 1;
        if let Some(rej) = args.get(*idx) {
            flags.output_files.push(&rej.literal);
        }
        return Ok(());
    }
    if let Some(num) = split_long_flag_eq(s, "--strip", "--st") {
        flags.strip_p = Some(parse_patch_strip_count(num, args[*idx].has_dynamic)?);
        return Ok(());
    }
    if !s.contains('=') && matches_long_flag(s, "--strip", "--st") {
        let flag_dyn = args[*idx].has_dynamic;
        *idx += 1;
        let next = args
            .get(*idx)
            .ok_or_else(|| Decision::deny("missing patch '--strip' value (fail-closed)"))?;
        flags.strip_p = Some(parse_patch_strip_count(
            &next.literal,
            flag_dyn || next.has_dynamic,
        )?);
        return Ok(());
    }
    if is_patch_long_value_flag(s) {
        if !s.contains('=') {
            reject_dynamic_flag(&args[*idx], "patch")?;
            *idx += 1;
        }
        return Ok(());
    }
    let flag_name = s.split_once('=').map_or(s, |(f, _)| f);
    if PATCH_KNOWN_BOOL_LONG_FLAGS.contains(&flag_name) {
        reject_dynamic_flag(&args[*idx], "patch")?;
        return Ok(());
    }
    Err(Decision::deny(format!(
        "unknown patch option '{s}' is denied (fail-closed)"
    )))
}

fn parse_patch_short_flags<'a>(
    args: &'a [EvaluatedWord],
    idx: &mut usize,
    eff_state: &mut EvalState<'_>,
    flags: &mut PatchFlags<'a>,
) -> Result<(), Decision> {
    reject_dynamic_flag(&args[*idx], "patch")?;
    let cluster = &args[*idx].literal[1..];
    for (pos, ch) in cluster.char_indices() {
        let rest = &cluster[pos + ch.len_utf8()..];
        match ch {
            'd' => {
                if rest.is_empty() {
                    *idx += 1;
                    if let Some(dir) = args.get(*idx) {
                        apply_local_chdir(&dir.literal, dir.has_dynamic, eff_state);
                    }
                } else {
                    apply_local_chdir(rest, false, eff_state);
                }
                return Ok(());
            }
            'o' | 'r' => {
                if rest.is_empty() {
                    *idx += 1;
                    if let Some(out) = args.get(*idx) {
                        flags.output_files.push(&out.literal);
                    }
                } else {
                    flags.output_files.push(rest);
                }
                return Ok(());
            }
            'p' => {
                let (raw, is_dyn) = if rest.is_empty() {
                    *idx += 1;
                    let next = args
                        .get(*idx)
                        .ok_or_else(|| Decision::deny("missing patch '-p' value (fail-closed)"))?;
                    (next.literal.as_str(), next.has_dynamic)
                } else {
                    (rest, false)
                };
                flags.strip_p = Some(parse_patch_strip_count(raw, is_dyn)?);
                return Ok(());
            }
            'i' | 'B' | 'Y' | 'z' | 'F' | 'V' | 'D' | 'g' => {
                if rest.is_empty() {
                    *idx += 1;
                }
                return Ok(());
            }
            _ => {}
        }
    }
    Ok(())
}

fn is_patch_long_value_flag(s: &str) -> bool {
    let flag = s.split_once('=').map_or(s, |(f, _)| f);
    matches!(
        flag,
        "--input"
            | "--prefix"
            | "--basename-prefix"
            | "--suffix"
            | "--fuzz"
            | "--version-control"
            | "--ifdef"
            | "--get"
    ) || matches_long_flag(s, "--quoting-style", "--quo")
        || matches_long_flag(s, "--read-only", "--rea")
}
