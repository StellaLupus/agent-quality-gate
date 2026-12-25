//! Wrapper command unwrapping (`command`, `builtin`, `exec`, `env`, `sudo`, `timeout`, etc.).

use std::fmt::Write as _;
use std::path::PathBuf;

use crate::guards::paths::strictest;
use crate::policy::PolicyEngine;
use crate::{Decision, DecisionKind};

use super::env_vars::check_env_var_name;
use super::globs::contains_glob_meta;
use super::mutators::cmd_basename;
use super::words::EvaluatedWord;
use super::{EvalState, eval_nested_shell};

const MAX_WRAPPER_DEPTH: usize = 16;

/// Unwraps leading wrapper commands, checking wrapper-level env overrides and directory changes.
pub(super) fn unwrap_wrappers<'a>(
    mut words: &'a [EvaluatedWord],
    state: &mut EvalState<'_>,
    engine: &PolicyEngine,
) -> (&'a [EvaluatedWord], Decision, bool) {
    let mut verdict = Decision::allow();
    let mut mutates_parent_shell = true;

    for _ in 0..MAX_WRAPPER_DEPTH {
        let Some(first) = words.first() else {
            return (words, verdict, mutates_parent_shell);
        };
        let cmd = cmd_basename(&first.literal);
        let rest_words = words.get(1..).unwrap_or(&[]);
        match cmd {
            "command" | "builtin" => words = skip_simple_flags(rest_words, &[]),
            "exec" => {
                mutates_parent_shell = false;
                words = skip_simple_flags(rest_words, &["-a"]);
            }
            "nohup" | "setsid" | "time" => {
                mutates_parent_shell = false;
                words = skip_simple_flags(rest_words, &[]);
            }
            "nice" => {
                mutates_parent_shell = false;
                words = skip_simple_flags(rest_words, &["-n", "--adjustment"]);
            }
            "timeout" => {
                mutates_parent_shell = false;
                let after =
                    skip_simple_flags(rest_words, &["-k", "-s", "--signal", "--kill-after"]);
                words = after.get(1..).unwrap_or(&[]);
            }
            "sudo" => {
                mutates_parent_shell = false;
                let (rest, d) = unwrap_sudo(rest_words, state, engine);
                verdict = strictest(verdict, d);
                if verdict.kind() == DecisionKind::Deny {
                    return (&[], verdict, false);
                }
                words = rest;
            }
            "env" => {
                mutates_parent_shell = false;
                let (rest, d) = unwrap_env(rest_words, state, engine);
                verdict = strictest(verdict, d);
                if verdict.kind() == DecisionKind::Deny {
                    return (&[], verdict, false);
                }
                words = rest;
            }
            _ => return (words, verdict, mutates_parent_shell),
        }
    }

    if words
        .first()
        .is_some_and(|w| is_wrapper_cmd(cmd_basename(&w.literal)))
    {
        return (
            &[],
            Decision::deny("shell wrapper nesting limit exceeded (fail-closed)"),
            false,
        );
    }
    (words, verdict, mutates_parent_shell)
}

fn is_wrapper_cmd(cmd: &str) -> bool {
    matches!(
        cmd,
        "command"
            | "builtin"
            | "exec"
            | "nohup"
            | "setsid"
            | "time"
            | "nice"
            | "timeout"
            | "sudo"
            | "env"
    )
}

fn unwrap_sudo<'a>(
    args: &'a [EvaluatedWord],
    state: &mut EvalState<'_>,
    engine: &PolicyEngine,
) -> (&'a [EvaluatedWord], Decision) {
    let mut idx = 0;
    let mut verdict = Decision::allow();

    while idx < args.len() {
        let s = args[idx].literal.as_str();
        if s == "--" {
            idx += 1;
            break;
        }
        if s == "--chdir" {
            idx += 1;
            if let Some(dir) = args.get(idx) {
                apply_local_chdir(&dir.literal, dir.has_dynamic, state);
            }
            idx += 1;
            continue;
        }
        if let Some(dir) = s.strip_prefix("--chdir=") {
            apply_local_chdir(dir, args[idx].has_dynamic, state);
            idx += 1;
            continue;
        }
        if is_sudo_long_value_flag(s) {
            idx += 2;
            continue;
        }
        if s.starts_with("--") {
            idx += 1;
            continue;
        }
        if s.starts_with('-') && s.len() > 1 {
            parse_sudo_short_flags(args, &mut idx, state);
            idx += 1;
            continue;
        }
        if let Some((lhs, _)) = s.split_once('=')
            && is_env_var_identifier(lhs)
        {
            verdict = strictest(verdict, check_env_var_name(lhs, engine));
            if verdict.kind() == DecisionKind::Deny {
                return (&[], verdict);
            }
            idx += 1;
            continue;
        }
        break;
    }
    (args.get(idx..).unwrap_or(&[]), verdict)
}

fn is_sudo_long_value_flag(s: &str) -> bool {
    matches!(
        s,
        "--user"
            | "--group"
            | "--host"
            | "--role"
            | "--type"
            | "--other-user"
            | "--close-from"
            | "--prompt"
            | "--command-timeout"
            | "--chroot"
    )
}

fn parse_sudo_short_flags(args: &[EvaluatedWord], idx: &mut usize, state: &mut EvalState<'_>) {
    let cluster = &args[*idx].literal[1..];
    let cluster_dyn = args[*idx].has_dynamic;
    for (pos, ch) in cluster.char_indices() {
        let rest = &cluster[pos + ch.len_utf8()..];
        match ch {
            'D' => {
                if rest.is_empty() {
                    *idx += 1;
                    if let Some(dir) = args.get(*idx) {
                        apply_local_chdir(&dir.literal, dir.has_dynamic, state);
                    }
                } else {
                    apply_local_chdir(rest, cluster_dyn, state);
                }
                return;
            }
            'u' | 'g' | 'C' | 'p' | 'h' | 'r' | 'R' | 't' | 'T' | 'U' => {
                if rest.is_empty() {
                    *idx += 1;
                }
                return;
            }
            _ => {}
        }
    }
}

fn unwrap_env<'a>(
    args: &'a [EvaluatedWord],
    state: &mut EvalState<'_>,
    engine: &PolicyEngine,
) -> (&'a [EvaluatedWord], Decision) {
    let mut idx = 0;
    let mut verdict = Decision::allow();

    while idx < args.len() {
        let s = args[idx].literal.as_str();
        if s == "--" {
            idx += 1;
            break;
        }
        if s == "-" || s == "--ignore-environment" {
            return (
                &[],
                Decision::deny("env -i clears protected environment variables (Level 1)"),
            );
        }
        if let Some(var) = s.strip_prefix("--unset=") {
            verdict = strictest(verdict, check_env_var_name(var, engine));
        } else if s == "--unset" {
            idx += 1;
            if let Some(var) = args.get(idx) {
                verdict = strictest(verdict, check_env_var_name(&var.literal, engine));
            }
        } else if let Some(script) = s.strip_prefix("--split-string=") {
            let tail = args.get(idx + 1..).unwrap_or(&[]);
            let d = eval_env_split_string(script, args[idx].has_dynamic, tail, state, engine);
            return (&[], strictest(verdict, d));
        } else if s == "--split-string" {
            idx += 1;
            let Some(script_word) = args.get(idx) else {
                return (&[], verdict);
            };
            let tail = args.get(idx + 1..).unwrap_or(&[]);
            let d = eval_env_split_string(
                &script_word.literal,
                script_word.has_dynamic,
                tail,
                state,
                engine,
            );
            return (&[], strictest(verdict, d));
        } else if s == "--argv0" {
            idx += 1;
        } else if is_known_env_noarg_long_flag(s) {
            // Known GNU env long flags without separate value argument.
        } else if let Some(dir) = s.strip_prefix("--chdir=") {
            apply_local_chdir(dir, args[idx].has_dynamic, state);
        } else if s == "--chdir" {
            idx += 1;
            if let Some(dir) = args.get(idx) {
                apply_local_chdir(&dir.literal, dir.has_dynamic, state);
            }
        } else if s.starts_with("--") {
            return (
                &[],
                Decision::deny(format!("unknown env flag '{s}' is denied (fail-closed)")),
            );
        } else if s.starts_with('-') && !s.starts_with("--") {
            let (short_d, consumed_tail) = parse_env_short_flags(args, &mut idx, state, engine);
            verdict = strictest(verdict, short_d);
            if consumed_tail {
                return (&[], verdict);
            }
        } else if let Some((lhs, _)) = s.split_once('=') {
            verdict = strictest(verdict, check_env_var_name(lhs, engine));
        } else {
            break;
        }
        if verdict.kind() == DecisionKind::Deny {
            return (&[], verdict);
        }
        idx += 1;
    }
    (args.get(idx..).unwrap_or(&[]), verdict)
}

fn is_known_env_noarg_long_flag(s: &str) -> bool {
    matches!(
        s,
        "--debug"
            | "--null"
            | "--list-signal-handling"
            | "--default-signal"
            | "--ignore-signal"
            | "--block-signal"
    ) || s.starts_with("--argv0=")
        || s.starts_with("--default-signal=")
        || s.starts_with("--ignore-signal=")
        || s.starts_with("--block-signal=")
}

fn eval_env_split_string(
    script: &str,
    has_dynamic: bool,
    tail: &[EvaluatedWord],
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    if has_dynamic || tail.iter().any(|w| w.has_dynamic) {
        return Decision::deny("dynamic argument to env -S/--split-string is denied (fail-closed)");
    }
    if script.contains(['\n', '\r']) {
        return Decision::deny("newline in env -S/--split-string is denied (fail-closed)");
    }
    let decoded = match decode_gnu_env_split_escapes(script) {
        Ok(s) => s,
        Err(d) => return d,
    };
    if decoded.contains('$') {
        return Decision::deny(
            "variable expansion in env -S/--split-string is denied (fail-closed)",
        );
    }
    if decoded.trim().is_empty() && tail.is_empty() {
        return Decision::allow();
    }
    let mut wrapped = format!("env {decoded}");
    for arg in tail {
        let escaped = arg.literal.replace('\'', "'\\''");
        let _ = write!(wrapped, " '{escaped}'");
    }
    eval_nested_shell(&wrapped, state, engine)
}

/// Decodes GNU `env -S` whitespace escapes (`\_`, `\f`, `\v` -> space, `\t` -> tab).
/// Fails closed on `\n`, `\r`, `\'`, `\"`, `\\`, `\c`, `\$`, `\#`, or any other escape.
fn decode_gnu_env_split_escapes(raw: &str) -> Result<String, Decision> {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        let Some(next) = chars.next() else {
            return Err(Decision::deny(
                "trailing backslash in env -S string (fail-closed)",
            ));
        };
        match next {
            '_' | 'f' | 'v' => out.push(' '),
            't' => out.push('\t'),
            _ => {
                return Err(Decision::deny(format!(
                    "unsupported GNU env -S escape '\\{next}' (fail-closed)"
                )));
            }
        }
    }
    Ok(out)
}

fn parse_env_short_flags(
    args: &[EvaluatedWord],
    idx: &mut usize,
    state: &mut EvalState<'_>,
    engine: &PolicyEngine,
) -> (Decision, bool) {
    let cluster = &args[*idx].literal[1..];
    let cluster_dyn = args[*idx].has_dynamic;
    for (pos, ch) in cluster.char_indices() {
        let rest = &cluster[pos + ch.len_utf8()..];
        match ch {
            'i' => {
                return (
                    Decision::deny("env -i clears protected environment variables (Level 1)"),
                    true,
                );
            }
            'u' => {
                let var = if rest.is_empty() {
                    *idx += 1;
                    args.get(*idx).map_or("", |w| w.literal.as_str())
                } else {
                    rest
                };
                return (check_env_var_name(var, engine), false);
            }
            'S' => {
                let (script, is_dyn) = if rest.is_empty() {
                    *idx += 1;
                    let Some(word) = args.get(*idx) else {
                        return (Decision::allow(), true);
                    };
                    (word.literal.as_str(), word.has_dynamic)
                } else {
                    (rest, cluster_dyn)
                };
                let tail = args.get(*idx + 1..).unwrap_or(&[]);
                return (
                    eval_env_split_string(script, is_dyn, tail, state, engine),
                    true,
                );
            }
            'a' => {
                if rest.is_empty() {
                    *idx += 1;
                }
                return (Decision::allow(), false);
            }
            'C' => {
                if rest.is_empty() {
                    *idx += 1;
                    if let Some(dir) = args.get(*idx) {
                        apply_local_chdir(&dir.literal, dir.has_dynamic, state);
                    }
                } else {
                    apply_local_chdir(rest, cluster_dyn, state);
                }
                return (Decision::allow(), false);
            }
            _ => {}
        }
    }
    (Decision::allow(), false)
}

pub(super) fn apply_local_chdir(dir: &str, has_dynamic: bool, state: &mut EvalState<'_>) {
    if has_dynamic || contains_glob_meta(dir) || dir.contains('{') {
        state.cwd_unknown = true;
    } else {
        let next = PathBuf::from(dir);
        if next.is_absolute() {
            state.cwd = next;
            state.cwd_unknown = false;
        } else if !state.cwd_unknown {
            state.cwd = state.cwd.join(next);
        }
    }
}

fn is_env_var_identifier(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub(super) fn skip_simple_flags<'a>(
    args: &'a [EvaluatedWord],
    value_flags: &[&str],
) -> &'a [EvaluatedWord] {
    let mut idx = 0;
    while idx < args.len() {
        let s = args[idx].literal.as_str();
        if s == "--" {
            return args.get(idx + 1..).unwrap_or(&[]);
        }
        if !s.starts_with('-') {
            break;
        }
        if value_flags.contains(&s) {
            idx += 2;
        } else {
            idx += 1;
        }
    }
    args.get(idx..).unwrap_or(&[])
}
