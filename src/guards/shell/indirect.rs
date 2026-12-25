//! Indirect mutators (`xargs`, `find`, `patch`).

use crate::guards::paths::{PathOp, strictest};
use crate::policy::PolicyEngine;
use crate::{Decision, DecisionKind};

use super::env_vars::check_env_var_name;
use super::git::check_patch_heredocs;
use super::globs::check_shell_path_target;
use super::interpreters::{PipedPayload, extract_piped_payload};
use super::mutators::{
    check_command_invocation, check_path_slice, cmd_basename, cp_has_hardlink_flag,
    is_mutator_or_shell,
};
use super::words::EvaluatedWord;
use super::wrappers::{apply_local_chdir, unwrap_wrappers};
use super::{EvalState, HeredocInput, PipeInput};

const XARGS_LONG_VALUE_FLAGS: &[&str] = &[
    "--max-args",
    "--max-procs",
    "--delimiter",
    "--max-chars",
    "--arg-file",
    "--process-slot-var",
];

pub(super) fn check_xargs(
    args: &[EvaluatedWord],
    pipe: &PipeInput,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let (inner, replace_str) = parse_xargs_flags(args);
    if inner.is_empty() {
        return Decision::allow();
    }

    let piped = extract_piped_payload(pipe);
    let mut verdict = Decision::allow();

    if let PipedPayload::Static(ref text) = piped {
        let static_d =
            check_xargs_with_static_stdin(inner, replace_str.as_deref(), text, state, engine);
        verdict = strictest(verdict, static_d);
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    }

    let mut local_state = state.clone();
    let no_pipe = PipeInput::default();
    let (unwrapped, wrap_d, _) = unwrap_wrappers(inner, &[], &no_pipe, &mut local_state, engine);
    verdict = strictest(verdict, wrap_d);
    if verdict.kind() == DecisionKind::Deny {
        return verdict;
    }

    let Some(first) = unwrapped.first() else {
        return check_xargs_opaque_wrapper(inner, &piped, &local_state, verdict, engine);
    };
    let inner_cmd = cmd_basename(&first.literal);
    if !is_mutator_or_shell(inner_cmd) {
        return verdict;
    }

    let mut inv_state = state.clone();
    let no_pipe = PipeInput::default();
    verdict = strictest(
        verdict,
        check_command_invocation(inner, &[], &no_pipe, &mut inv_state, engine),
    );
    if verdict.kind() == DecisionKind::Deny {
        return verdict;
    }

    let op = xargs_path_op(inner_cmd);
    let hardlink = inner_cmd == "ln"
        || (inner_cmd == "cp" && cp_has_hardlink_flag(unwrapped.get(1..).unwrap_or(&[])));
    if let PipedPayload::Static(ref text) = piped {
        for tok in split_xargs_words(text) {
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

    strictest(
        verdict,
        engine.level2_decision(format!(
            "indirect mutator 'xargs {inner_cmd}' requires approval"
        )),
    )
}

/// Evaluates `inner` combined with static piped stdin (either via `-I <repl>` substitution or
/// appended argv), always starting from the original pre-unwrap `state` to avoid double `cwd` updates.
fn check_xargs_with_static_stdin(
    inner: &[EvaluatedWord],
    replace_str: Option<&str>,
    text: &str,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut verdict = Decision::allow();
    let no_pipe = PipeInput::default();
    let trimmed = text.trim_end_matches(['\n', '\r']);

    if let Some(repl) = replace_str {
        let substituted: Vec<EvaluatedWord> = inner
            .iter()
            .map(|w| EvaluatedWord {
                literal: w.literal.replace(repl, trimmed),
                has_dynamic: w.has_dynamic,
                embedded_commands: Vec::new(),
            })
            .collect();
        let mut st = state.clone();
        verdict = strictest(
            verdict,
            check_command_invocation(&substituted, &[], &no_pipe, &mut st, engine),
        );
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    } else {
        // 1) Whole stdin string as single final arg (handles `-c`, `-e`, `-m` with spaces).
        let mut whole = inner.to_vec();
        whole.push(EvaluatedWord {
            literal: trimmed.to_owned(),
            has_dynamic: false,
            embedded_commands: Vec::new(),
        });
        let mut st_whole = state.clone();
        verdict = strictest(
            verdict,
            check_command_invocation(&whole, &[], &no_pipe, &mut st_whole, engine),
        );
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }

        // 2) Quote-aware tokenized stdin appended to `inner` (handles `xargs git`, `xargs env`, etc.).
        let tokens = split_xargs_words(text);
        if !tokens.is_empty() {
            let mut split_argv = inner.to_vec();
            for tok in &tokens {
                split_argv.push(EvaluatedWord {
                    literal: tok.clone(),
                    has_dynamic: false,
                    embedded_commands: Vec::new(),
                });
            }
            let mut st_split = state.clone();
            verdict = strictest(
                verdict,
                check_command_invocation(&split_argv, &[], &no_pipe, &mut st_split, engine),
            );
            if verdict.kind() == DecisionKind::Deny {
                return verdict;
            }
        }
    }

    // If any wrapper in `inner` is `env`, also guard `KEY=VAL` tokens passed via stdin.
    if inner.iter().any(|w| cmd_basename(&w.literal) == "env") {
        for tok in split_xargs_words(text) {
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
                while let Some(c) = chars.next() {
                    if c == '"' {
                        break;
                    }
                    if c == '\\'
                        && let Some(escaped) = chars.next()
                    {
                        current.push(escaped);
                        continue;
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

fn parse_xargs_flags(args: &[EvaluatedWord]) -> (&[EvaluatedWord], Option<String>) {
    let mut idx = 0;
    let mut replace_str: Option<String> = None;

    while idx < args.len() {
        let s = args[idx].literal.as_str();
        if s == "--" {
            return (args.get(idx + 1..).unwrap_or(&[]), replace_str);
        }
        if !s.starts_with('-') || s == "-" {
            break;
        }
        if s == "--replace" {
            replace_str = Some("{}".to_owned());
            idx += 1;
            continue;
        }
        if let Some(val) = s.strip_prefix("--replace=") {
            replace_str = Some(if val.is_empty() {
                "{}".to_owned()
            } else {
                val.to_owned()
            });
            idx += 1;
            continue;
        }
        if XARGS_LONG_VALUE_FLAGS.contains(&s) {
            idx += 2;
            continue;
        }
        if s.starts_with("--") {
            idx += 1;
            continue;
        }
        let extra = parse_xargs_short_flags(args, idx, &mut replace_str);
        idx += 1 + extra;
    }
    (args.get(idx..).unwrap_or(&[]), replace_str)
}

fn parse_xargs_short_flags(
    args: &[EvaluatedWord],
    idx: usize,
    replace_str: &mut Option<String>,
) -> usize {
    let cluster = &args[idx].literal[1..];
    for (pos, ch) in cluster.char_indices() {
        let rest = &cluster[pos + ch.len_utf8()..];
        if ch == 'I' {
            if rest.is_empty() {
                if let Some(val) = args.get(idx + 1) {
                    *replace_str = Some(val.literal.clone());
                }
                return 1;
            }
            *replace_str = Some(rest.to_owned());
            return 0;
        }
        if matches!(ch, 'L' | 'n' | 'P' | 'd' | 'E' | 's' | 'a') {
            return usize::from(rest.is_empty());
        }
    }
    0
}

fn check_xargs_opaque_wrapper(
    inner: &[EvaluatedWord],
    piped: &PipedPayload,
    local_state: &EvalState<'_>,
    mut verdict: Decision,
    engine: &PolicyEngine,
) -> Decision {
    if has_env_split_string(inner) {
        return Decision::deny("opaque 'env -S' wrapper inside xargs is denied (fail-closed)");
    }
    if let PipedPayload::Static(text) = piped {
        for tok in split_xargs_words(text) {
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
    strictest(
        verdict,
        engine.level2_decision("indirect mutator 'xargs' with opaque wrapper requires approval"),
    )
}

fn has_env_split_string(words: &[EvaluatedWord]) -> bool {
    words.iter().any(|w| {
        let s = w.literal.as_str();
        s == "--split-string"
            || s.starts_with("--split-string=")
            || (s.starts_with('-') && !s.starts_with("--") && s[1..].contains('S'))
    })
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
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut search_roots = Vec::new();
    let mut idx = 0;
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

    let mut verdict = Decision::allow();
    while idx < args.len() {
        let s = args[idx].literal.as_str();
        if s == "-delete" {
            verdict = strictest(
                verdict,
                check_path_slice(
                    &search_roots,
                    PathOp::DestructiveOrMove,
                    false,
                    state,
                    engine,
                ),
            );
        } else if matches!(s, "-exec" | "-execdir" | "-ok" | "-okdir") {
            let start = idx + 1;
            let mut end = start;
            while end < args.len() && !matches!(args[end].literal.as_str(), ";" | "+") {
                end += 1;
            }
            let exec_words = args.get(start..end).unwrap_or(&[]);
            verdict = strictest(
                verdict,
                check_find_exec(exec_words, &search_roots, state, engine),
            );
            idx = end;
        }
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
        idx += 1;
    }
    verdict
}

fn check_find_exec(
    exec_words: &[EvaluatedWord],
    search_roots: &[&str],
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    if exec_words.is_empty() {
        return Decision::allow();
    }
    let mut inv_state = state.clone();
    let no_pipe = PipeInput::default();
    let mut verdict = check_command_invocation(exec_words, &[], &no_pipe, &mut inv_state, engine);
    if verdict.kind() == DecisionKind::Deny {
        return verdict;
    }
    let mut unwrap_state = state.clone();
    let (unwrapped, wrap_d, _) =
        unwrap_wrappers(exec_words, &[], &no_pipe, &mut unwrap_state, engine);
    verdict = strictest(verdict, wrap_d);
    if verdict.kind() == DecisionKind::Deny {
        return verdict;
    }
    if let Some(first) = unwrapped.first() {
        let inner_cmd = cmd_basename(&first.literal);
        if is_mutator_or_shell(inner_cmd) {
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

pub(super) fn check_patch(
    args: &[EvaluatedWord],
    heredocs: &[HeredocInput],
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut eff_state = state.clone();
    let mut output_files: Vec<&str> = Vec::new();
    let mut positionals: Vec<&str> = Vec::new();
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
            if s == "--directory" {
                idx += 1;
                if let Some(dir) = args.get(idx) {
                    apply_local_chdir(&dir.literal, dir.has_dynamic, &mut eff_state);
                }
                idx += 1;
                continue;
            }
            if let Some(dir) = s.strip_prefix("--directory=") {
                apply_local_chdir(dir, args[idx].has_dynamic, &mut eff_state);
                idx += 1;
                continue;
            }
            if s == "--output" {
                idx += 1;
                if let Some(out) = args.get(idx) {
                    output_files.push(&out.literal);
                }
                idx += 1;
                continue;
            }
            if let Some(out) = s.strip_prefix("--output=") {
                output_files.push(out);
                idx += 1;
                continue;
            }
            if is_patch_long_value_flag(s) {
                idx += 2;
                continue;
            }
            if s.starts_with("--") {
                idx += 1;
                continue;
            }
            if s.starts_with('-') && s.len() > 1 {
                parse_patch_short_flags(args, &mut idx, &mut eff_state, &mut output_files);
                idx += 1;
                continue;
            }
        }
        positionals.push(s);
        idx += 1;
    }

    if let Some(&origfile) = positionals.first() {
        output_files.push(origfile);
    }

    let mut verdict = check_path_slice(&output_files, PathOp::Write, false, &eff_state, engine);
    if verdict.kind() == DecisionKind::Deny {
        return verdict;
    }
    verdict = strictest(
        verdict,
        check_patch_heredocs(
            heredocs,
            &eff_state.cwd,
            eff_state.cwd_unknown,
            &eff_state,
            engine,
        ),
    );
    if verdict.kind() == DecisionKind::Deny {
        return verdict;
    }
    strictest(
        verdict,
        engine.level2_decision("indirect mutator 'patch' requires approval"),
    )
}

fn parse_patch_short_flags<'a>(
    args: &'a [EvaluatedWord],
    idx: &mut usize,
    eff_state: &mut EvalState<'_>,
    output_files: &mut Vec<&'a str>,
) {
    let cluster = &args[*idx].literal[1..];
    let cluster_dyn = args[*idx].has_dynamic;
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
                    apply_local_chdir(rest, cluster_dyn, eff_state);
                }
                return;
            }
            'o' => {
                if rest.is_empty() {
                    *idx += 1;
                    if let Some(out) = args.get(*idx) {
                        output_files.push(&out.literal);
                    }
                } else {
                    output_files.push(rest);
                }
                return;
            }
            'i' | 'p' | 'r' | 'B' | 'Y' | 'z' | 'F' | 'V' | 'D' | 'g' => {
                if rest.is_empty() {
                    *idx += 1;
                }
                return;
            }
            _ => {}
        }
    }
}

fn is_patch_long_value_flag(s: &str) -> bool {
    matches!(
        s,
        "--input"
            | "--strip"
            | "--reject-file"
            | "--prefix"
            | "--basename-prefix"
            | "--suffix"
            | "--fuzz"
            | "--version-control"
            | "--ifdef"
            | "--get"
    )
}
