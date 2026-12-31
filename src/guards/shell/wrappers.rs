//! Wrapper command unwrapping (`command`, `builtin`, `exec`, `env`, `sudo`, `timeout`, etc.).

use std::fmt::Write as _;
use std::path::PathBuf;

use crate::guards::paths::{PathOp, strictest};
use crate::policy::PolicyEngine;
use crate::{Decision, DecisionKind};

use super::env_vars::{
    check_env_assignment, check_env_var_name, has_dynamic_assignment_lhs, is_monotonic_env_var,
    mark_path_env_var,
};
use super::globs::{check_shell_path_target, contains_glob_meta};
use super::interpreters::check_nested_shell;
use super::mutators::{cmd_basename, reject_dynamic_flag};
use super::words::EvaluatedWord;
use super::{EvalState, HeredocInput, PipeInput, eval_nested_shell_mut};

const MAX_WRAPPER_DEPTH: usize = 16;

#[derive(Clone, Copy)]
struct WrapperIo<'a> {
    heredocs: &'a [HeredocInput],
    pipe: &'a PipeInput,
}

/// Unwraps leading wrapper commands, checking wrapper-level env overrides and directory changes.
pub(super) fn unwrap_wrappers<'a>(
    mut words: &'a [EvaluatedWord],
    heredocs: &[HeredocInput],
    pipe: &PipeInput,
    state: &mut EvalState<'_>,
    engine: &PolicyEngine,
) -> (&'a [EvaluatedWord], Decision, bool) {
    let mut verdict = Decision::allow();
    let mut mutates_parent_shell = true;

    let io = WrapperIo { heredocs, pipe };
    for _ in 0..MAX_WRAPPER_DEPTH {
        let Some(first) = words.first() else {
            return (words, verdict, mutates_parent_shell);
        };
        let cmd = cmd_basename(&first.literal);
        let rest_words = words.get(1..).unwrap_or(&[]);
        let (next_words, step_decision, step_mutates) = match cmd {
            "command" => unwrap_command_builtin(true, rest_words),
            "builtin" => unwrap_command_builtin(false, rest_words),
            "nohup" | "setsid" => {
                let (rest, d) = unwrap_simple_wrapper(cmd, rest_words);
                (rest, d, false)
            }
            "time" => {
                let (rest, d) = unwrap_time(rest_words, state, engine);
                (rest, d, false)
            }
            "exec" => {
                let (rest, d) = unwrap_exec(rest_words);
                (rest, d, false)
            }
            "nice" => {
                let (rest, d) = unwrap_nice(rest_words);
                (rest, d, false)
            }
            "timeout" => {
                let (rest, d) = unwrap_timeout(rest_words);
                (rest, d, false)
            }
            "sudo" => {
                let (rest, d) = unwrap_sudo(rest_words, io, state, engine);
                (rest, d, false)
            }
            "env" => {
                let (rest, d) = unwrap_env(rest_words, io, state, engine);
                (rest, d, false)
            }
            _ => return (words, verdict, mutates_parent_shell),
        };
        if !step_mutates {
            mutates_parent_shell = false;
        }
        verdict = strictest(verdict, step_decision);
        if verdict.kind() == DecisionKind::Deny {
            return (&[], verdict, false);
        }
        if next_words
            .first()
            .is_some_and(|w| w.has_dynamic && w.literal.is_empty())
        {
            return (
                &[],
                Decision::deny(format!(
                    "dynamic empty command token after {cmd} is denied (fail-closed)"
                )),
                false,
            );
        }
        words = next_words;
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

fn unwrap_command_builtin(
    is_command: bool,
    args: &[EvaluatedWord],
) -> (&[EvaluatedWord], Decision, bool) {
    let ctx = if is_command { "command" } else { "builtin" };
    let mut idx = 0;
    let mut is_lookup = false;

    while idx < args.len() {
        if let Err(deny) = reject_dynamic_flag(&args[idx], ctx) {
            return (&[], deny, false);
        }
        let s = args[idx].literal.as_str();
        if !s.starts_with('-') {
            break;
        }
        if s == "--" {
            if is_lookup {
                return (&[], Decision::allow(), false);
            }
            return (args.get(idx + 1..).unwrap_or(&[]), Decision::allow(), true);
        }
        if s == "-" {
            break;
        }
        if !is_command || s.starts_with("--") {
            return (
                &[],
                Decision::deny(format!("unknown {ctx} flag '{s}' is denied (fail-closed)")),
                false,
            );
        }
        for ch in s[1..].chars() {
            match ch {
                'p' => {}
                'v' | 'V' => is_lookup = true,
                _ => {
                    return (
                        &[],
                        Decision::deny(format!(
                            "unknown command flag '-{ch}' is denied (fail-closed)"
                        )),
                        false,
                    );
                }
            }
        }
        idx += 1;
    }

    if is_lookup {
        return (&[], Decision::allow(), false);
    }
    (args.get(idx..).unwrap_or(&[]), Decision::allow(), true)
}

fn unwrap_time<'a>(
    args: &'a [EvaluatedWord],
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> (&'a [EvaluatedWord], Decision) {
    let mut idx = 0;
    let mut verdict = Decision::allow();

    while idx < args.len() {
        let s = args[idx].literal.as_str();
        if matches!(s, "-" | "--")
            && let Err(deny) = reject_dynamic_flag(&args[idx], "time")
        {
            return (&[], deny);
        }
        if s == "--" {
            return (args.get(idx + 1..).unwrap_or(&[]), verdict);
        }
        if !s.starts_with('-') || s == "-" {
            break;
        }
        let step = if s.starts_with("--") {
            parse_time_long_flag(args, &mut idx, state, engine)
        } else {
            parse_time_short_flags(args, &mut idx, state, engine)
        };
        verdict = strictest(verdict, step);
        if verdict.kind() == DecisionKind::Deny {
            return (&[], verdict);
        }
        idx += 1;
    }
    (args.get(idx..).unwrap_or(&[]), verdict)
}

fn check_time_output_target(
    path: Option<&str>,
    is_dynamic: bool,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    if is_dynamic {
        return Decision::deny("dynamic time '-o/--output' path is denied (fail-closed)");
    }
    let Some(target) = path.filter(|p| !p.is_empty()) else {
        return Decision::deny("missing or empty time '-o/--output' path is denied (fail-closed)");
    };
    check_shell_path_target(
        target,
        PathOp::Write,
        false,
        &state.cwd,
        state.cwd_unknown,
        state.ctx,
        engine,
    )
}

fn parse_time_long_flag(
    args: &[EvaluatedWord],
    idx: &mut usize,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let s = args[*idx].literal.as_str();
    if let Err(deny) = reject_dynamic_flag(&args[*idx], "time") {
        return deny;
    }
    if s == "--format" {
        *idx += 1;
        return Decision::allow();
    }
    if s.starts_with("--format=")
        || matches!(
            s,
            "--append" | "--portability" | "--verbose" | "--quiet" | "--help" | "--version"
        )
    {
        return Decision::allow();
    }
    if s == "--output" {
        *idx += 1;
        let next = args.get(*idx);
        return check_time_output_target(
            next.map(|w| w.literal.as_str()),
            next.is_some_and(|w| w.has_dynamic),
            state,
            engine,
        );
    }
    if let Some(out) = s.strip_prefix("--output=") {
        return check_time_output_target(Some(out), args[*idx].has_dynamic, state, engine);
    }
    Decision::deny(format!("unknown time flag '{s}' is denied (fail-closed)"))
}

fn parse_time_short_flags(
    args: &[EvaluatedWord],
    idx: &mut usize,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    if let Err(deny) = reject_dynamic_flag(&args[*idx], "time") {
        return deny;
    }
    let cluster = &args[*idx].literal[1..];
    for (pos, ch) in cluster.char_indices() {
        let rest = &cluster[pos + ch.len_utf8()..];
        match ch {
            'f' => {
                if rest.is_empty() {
                    *idx += 1;
                }
                return Decision::allow();
            }
            'o' => {
                if rest.is_empty() {
                    *idx += 1;
                    let next = args.get(*idx);
                    return check_time_output_target(
                        next.map(|w| w.literal.as_str()),
                        next.is_some_and(|w| w.has_dynamic),
                        state,
                        engine,
                    );
                }
                return check_time_output_target(Some(rest), false, state, engine);
            }
            'a' | 'p' | 'v' | 'q' => {}
            _ => {
                return Decision::deny(format!(
                    "unknown time flag '-{ch}' is denied (fail-closed)"
                ));
            }
        }
    }
    Decision::allow()
}

fn unwrap_simple_wrapper<'a>(
    cmd: &str,
    args: &'a [EvaluatedWord],
) -> (&'a [EvaluatedWord], Decision) {
    let mut idx = 0;
    while idx < args.len() {
        let s = args[idx].literal.as_str();
        if s.starts_with('-') {
            if let Err(deny) = reject_dynamic_flag(&args[idx], cmd) {
                return (&[], deny);
            }
            if s == "--" {
                return (args.get(idx + 1..).unwrap_or(&[]), Decision::allow());
            }
            idx += 1;
            continue;
        }
        break;
    }
    (args.get(idx..).unwrap_or(&[]), Decision::allow())
}

fn unwrap_exec(args: &[EvaluatedWord]) -> (&[EvaluatedWord], Decision) {
    let mut idx = 0;
    while idx < args.len() {
        let s = args[idx].literal.as_str();
        if s.starts_with('-') {
            if let Err(deny) = reject_dynamic_flag(&args[idx], "exec") {
                return (&[], deny);
            }
            if s == "--" {
                return (args.get(idx + 1..).unwrap_or(&[]), Decision::allow());
            }
            if s == "-" {
                break;
            }
        } else {
            break;
        }
        if s.starts_with("--") {
            return (
                &[],
                Decision::deny(format!("unknown exec flag '{s}' is denied (fail-closed)")),
            );
        }
        let cluster = &s[1..];
        for (pos, ch) in cluster.char_indices() {
            let rest = &cluster[pos + ch.len_utf8()..];
            match ch {
                'c' => {
                    return (
                        &[],
                        Decision::deny("exec -c clears protected environment variables (Level 1)"),
                    );
                }
                'a' => {
                    if rest.is_empty() {
                        idx += 1;
                    }
                    break;
                }
                'l' => {}
                _ => {
                    return (
                        &[],
                        Decision::deny(format!(
                            "unknown exec flag '-{ch}' is denied (fail-closed)"
                        )),
                    );
                }
            }
        }
        idx += 1;
    }
    (args.get(idx..).unwrap_or(&[]), Decision::allow())
}

fn unwrap_nice(args: &[EvaluatedWord]) -> (&[EvaluatedWord], Decision) {
    let mut idx = 0;
    while idx < args.len() {
        let s = args[idx].literal.as_str();
        if s.starts_with('-') {
            if !s.starts_with("--adjustment=")
                && let Err(deny) = reject_dynamic_flag(&args[idx], "nice")
            {
                return (&[], deny);
            }
            if s == "--" {
                return (args.get(idx + 1..).unwrap_or(&[]), Decision::allow());
            }
            if s == "-" {
                break;
            }
        } else {
            break;
        }
        if s == "--adjustment" {
            idx += 2;
            continue;
        }
        if s.starts_with("--adjustment=") || matches!(s, "--help" | "--version") {
            idx += 1;
            continue;
        }
        if s.starts_with("--") {
            return (
                &[],
                Decision::deny(format!("unknown nice flag '{s}' is denied (fail-closed)")),
            );
        }
        let cluster = &s[1..];
        if cluster
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_digit() || b == b'+' || b == b'-')
        {
            idx += 1;
            continue;
        }
        if let Err(d) = parse_short_value_cluster(cluster, &mut idx, &['n'], &[], "nice") {
            return (&[], d);
        }
        idx += 1;
    }
    (args.get(idx..).unwrap_or(&[]), Decision::allow())
}

fn unwrap_timeout(args: &[EvaluatedWord]) -> (&[EvaluatedWord], Decision) {
    let mut idx = 0;
    while idx < args.len() {
        let s = args[idx].literal.as_str();
        if s.starts_with('-') {
            let allow_eq_val = s.starts_with("--kill-after=") || s.starts_with("--signal=");
            if !allow_eq_val && let Err(deny) = reject_dynamic_flag(&args[idx], "timeout") {
                return (&[], deny);
            }
            if s == "--" {
                idx += 1;
                break;
            }
            if s == "-" {
                break;
            }
        } else {
            break;
        }
        if matches!(s, "--kill-after" | "--signal") {
            idx += 2;
            continue;
        }
        if s.starts_with("--kill-after=")
            || s.starts_with("--signal=")
            || matches!(
                s,
                "--preserve-status" | "--foreground" | "--verbose" | "--help" | "--version"
            )
        {
            idx += 1;
            continue;
        }
        if s.starts_with("--") {
            return (
                &[],
                Decision::deny(format!(
                    "unknown timeout flag '{s}' is denied (fail-closed)"
                )),
            );
        }
        if let Err(d) = parse_short_value_cluster(&s[1..], &mut idx, &['k', 's'], &['v'], "timeout")
        {
            return (&[], d);
        }
        idx += 1;
    }
    // Skip the required DURATION positional argument.
    let after = args.get(idx..).unwrap_or(&[]);
    (after.get(1..).unwrap_or(&[]), Decision::allow())
}

fn parse_short_value_cluster(
    cluster: &str,
    idx: &mut usize,
    value_flags: &[char],
    bool_flags: &[char],
    cmd: &str,
) -> Result<(), Decision> {
    for (pos, ch) in cluster.char_indices() {
        let rest = &cluster[pos + ch.len_utf8()..];
        if value_flags.contains(&ch) {
            if rest.is_empty() {
                *idx += 1;
            }
            return Ok(());
        }
        if !bool_flags.contains(&ch) {
            return Err(Decision::deny(format!(
                "unknown {cmd} flag '-{ch}' is denied (fail-closed)"
            )));
        }
    }
    Ok(())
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
    io: WrapperIo<'_>,
    state: &mut EvalState<'_>,
    engine: &PolicyEngine,
) -> (&'a [EvaluatedWord], Decision) {
    let mut idx = 0;
    let mut verdict = Decision::allow();
    let mut is_edit = false;
    let mut is_shell = false;

    while idx < args.len() {
        let s = args[idx].literal.as_str();
        if s.starts_with('-')
            && !s.contains('=')
            && let Err(deny) = reject_dynamic_flag(&args[idx], "sudo")
        {
            return (&[], deny);
        }
        if s == "--" {
            idx += 1;
            break;
        }
        if s == "--chroot" || s.starts_with("--chroot=") {
            return (
                &[],
                Decision::deny("sudo -R/--chroot changes root directory (fail-closed)"),
            );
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
            if let Err(d) = handle_sudo_long_flag(s, &mut is_edit, &mut is_shell) {
                return (&[], d);
            }
            idx += 1;
            continue;
        }
        if s.starts_with('-') && s.len() > 1 {
            let d = parse_sudo_short_flags(args, &mut idx, &mut is_edit, &mut is_shell, state);
            if d.kind() == DecisionKind::Deny {
                return (&[], d);
            }
            idx += 1;
            continue;
        }
        if let Some(d) = check_sudo_env_assignment(&args[idx], state, engine) {
            verdict = strictest(verdict, d);
            if verdict.kind() == DecisionKind::Deny {
                return (&[], verdict);
            }
            idx += 1;
            continue;
        }
        break;
    }

    let rest = args.get(idx..).unwrap_or(&[]);
    finalize_sudo(rest, is_edit, is_shell, io, state, engine, verdict)
}

fn check_sudo_env_assignment(
    word: &EvaluatedWord,
    state: &mut EvalState<'_>,
    engine: &PolicyEngine,
) -> Option<Decision> {
    let (lhs, rhs) = word.literal.split_once('=')?;
    if has_dynamic_assignment_lhs(word) {
        state.path_mutated = true;
        return Some(Decision::deny(
            "dynamic sudo environment variable name is denied (fail-closed)",
        ));
    }
    let name = split_append_suffix(lhs).0;
    if !is_env_var_identifier(name) {
        return None;
    }
    mark_path_env_var(name, state);
    Some(check_wrapper_env_assignment(
        lhs,
        rhs,
        word.has_dynamic,
        engine,
    ))
}

fn finalize_sudo<'a>(
    rest: &'a [EvaluatedWord],
    is_edit: bool,
    is_shell: bool,
    io: WrapperIo<'_>,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
    mut verdict: Decision,
) -> (&'a [EvaluatedWord], Decision) {
    if is_edit {
        for word in rest {
            let d = check_shell_path_target(
                &word.literal,
                PathOp::Write,
                false,
                &state.cwd,
                state.cwd_unknown,
                state.ctx,
                engine,
            );
            verdict = strictest(verdict, d);
            if verdict.kind() == DecisionKind::Deny {
                return (&[], verdict);
            }
        }
        return (&[], verdict);
    }
    if is_shell {
        if rest.is_empty() {
            let d = check_nested_shell("sh", &[], io.heredocs, io.pipe, state, engine);
            return (&[], strictest(verdict, d));
        }
        let joined = rest
            .iter()
            .map(|w| w.literal.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        let mut child = state.clone();
        child.inherited_heredocs = io.heredocs.to_vec();
        child.inherited_pipe = io.pipe.clone();
        let d = eval_nested_shell_mut(&joined, &mut child, engine);
        verdict = strictest(verdict, d);
        if verdict.kind() == DecisionKind::Deny {
            return (&[], verdict);
        }
    }
    (rest, verdict)
}

fn handle_sudo_long_flag(s: &str, is_edit: &mut bool, is_shell: &mut bool) -> Result<(), Decision> {
    if s == "--edit" {
        *is_edit = true;
        return Ok(());
    }
    if matches!(s, "--shell" | "--login") {
        *is_shell = true;
        return Ok(());
    }
    if is_sudo_long_bool_or_eq_flag(s) {
        return Ok(());
    }
    Err(Decision::deny(format!(
        "unknown sudo flag '{s}' is denied (fail-closed)"
    )))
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
    )
}

fn is_sudo_long_bool_or_eq_flag(s: &str) -> bool {
    matches!(
        s,
        "--askpass"
            | "--background"
            | "--bell"
            | "--help"
            | "--list"
            | "--non-interactive"
            | "--preserve-env"
            | "--preserve-groups"
            | "--remove-timestamp"
            | "--reset-timestamp"
            | "--set-home"
            | "--stdin"
            | "--validate"
            | "--version"
    ) || s.starts_with("--user=")
        || s.starts_with("--group=")
        || s.starts_with("--host=")
        || s.starts_with("--role=")
        || s.starts_with("--type=")
        || s.starts_with("--other-user=")
        || s.starts_with("--close-from=")
        || s.starts_with("--prompt=")
        || s.starts_with("--command-timeout=")
        || s.starts_with("--preserve-env=")
}

fn parse_sudo_short_flags(
    args: &[EvaluatedWord],
    idx: &mut usize,
    is_edit: &mut bool,
    is_shell: &mut bool,
    state: &mut EvalState<'_>,
) -> Decision {
    let cluster = &args[*idx].literal[1..];
    let cluster_dyn = args[*idx].has_dynamic;
    for (pos, ch) in cluster.char_indices() {
        let rest = &cluster[pos + ch.len_utf8()..];
        match ch {
            'R' => {
                return Decision::deny("sudo -R/--chroot changes root directory (fail-closed)");
            }
            'e' => *is_edit = true,
            's' | 'i' => *is_shell = true,
            'D' => {
                if rest.is_empty() {
                    *idx += 1;
                    if let Some(dir) = args.get(*idx) {
                        apply_local_chdir(&dir.literal, dir.has_dynamic, state);
                    }
                } else {
                    apply_local_chdir(rest, cluster_dyn, state);
                }
                return Decision::allow();
            }
            'u' | 'g' | 'C' | 'p' | 'h' | 'r' | 't' | 'T' | 'U' => {
                if rest.is_empty() {
                    *idx += 1;
                }
                return Decision::allow();
            }
            'A' | 'b' | 'B' | 'E' | 'H' | 'k' | 'K' | 'l' | 'n' | 'N' | 'P' | 'S' | 'v' | 'V' => {}
            _ => {
                return Decision::deny(format!(
                    "unknown sudo flag '-{ch}' is denied (fail-closed)"
                ));
            }
        }
    }
    Decision::allow()
}

fn unwrap_env<'a>(
    args: &'a [EvaluatedWord],
    io: WrapperIo<'_>,
    state: &mut EvalState<'_>,
    engine: &PolicyEngine,
) -> (&'a [EvaluatedWord], Decision) {
    let mut idx = 0;
    let mut verdict = Decision::allow();
    let mut after_dash = false;
    let mut saw_assignment = false;

    while idx < args.len() {
        let s = args[idx].literal.as_str();
        if after_dash {
            if !saw_assignment && s == "-" {
                return (
                    &[],
                    Decision::deny("env -i clears protected environment variables (Level 1)"),
                );
            }
            if let Some((lhs, rhs)) = s.split_once('=') {
                if has_dynamic_assignment_lhs(&args[idx]) {
                    state.path_mutated = true;
                    return (
                        &[],
                        Decision::deny(
                            "dynamic env environment variable name is denied (fail-closed)",
                        ),
                    );
                }
                saw_assignment = true;
                mark_path_env_var(split_append_suffix(lhs).0, state);
                verdict = strictest(
                    verdict,
                    check_wrapper_env_assignment(lhs, rhs, args[idx].has_dynamic, engine),
                );
                if verdict.kind() == DecisionKind::Deny {
                    return (&[], verdict);
                }
                idx += 1;
                continue;
            }
            break;
        }
        if s == "--" {
            if let Err(deny) = reject_dynamic_flag(&args[idx], "env") {
                return (&[], deny);
            }
            after_dash = true;
            idx += 1;
            continue;
        }
        if let Some(early) = handle_env_arg(
            args,
            &mut idx,
            &mut verdict,
            &mut saw_assignment,
            io,
            state,
            engine,
        ) {
            return early;
        }
        if verdict.kind() == DecisionKind::Deny {
            return (&[], verdict);
        }
        idx += 1;
    }
    (args.get(idx..).unwrap_or(&[]), verdict)
}

fn handle_env_arg<'a>(
    args: &'a [EvaluatedWord],
    idx: &mut usize,
    verdict: &mut Decision,
    saw_assignment: &mut bool,
    io: WrapperIo<'_>,
    state: &mut EvalState<'_>,
    engine: &PolicyEngine,
) -> Option<(&'a [EvaluatedWord], Decision)> {
    let s = args[*idx].literal.as_str();
    if s.starts_with('-')
        && !s.starts_with("--chdir=")
        && !s.starts_with("--split-string=")
        && !s.starts_with("--unset=")
        && let Err(deny) = reject_dynamic_flag(&args[*idx], "env")
    {
        return Some((&[], deny));
    }
    if s == "-" || s == "--ignore-environment" {
        return Some((
            &[],
            Decision::deny("env -i clears protected environment variables (Level 1)"),
        ));
    }
    match handle_env_unset(args, idx, verdict, state, engine) {
        EnvUnsetResult::Return(early) => return Some(early),
        EnvUnsetResult::Handled => return None,
        EnvUnsetResult::NotUnset => {}
    }
    if let Some(script) = s.strip_prefix("--split-string=") {
        let tail = args.get(*idx + 1..).unwrap_or(&[]);
        let d = eval_env_split_string(script, args[*idx].has_dynamic, tail, io, state, engine);
        return Some((&[], strictest(verdict.clone(), d)));
    } else if s == "--split-string" {
        *idx += 1;
        let Some(script_word) = args.get(*idx) else {
            return Some((&[], verdict.clone()));
        };
        let tail = args.get(*idx + 1..).unwrap_or(&[]);
        let d = eval_env_split_string(
            &script_word.literal,
            script_word.has_dynamic,
            tail,
            io,
            state,
            engine,
        );
        return Some((&[], strictest(verdict.clone(), d)));
    } else if s == "--argv0" {
        *idx += 1;
    } else if is_known_env_noarg_long_flag(s) {
        // Known GNU env long flags without separate value argument.
    } else if let Some(dir) = s.strip_prefix("--chdir=") {
        apply_local_chdir(dir, args[*idx].has_dynamic, state);
    } else if s == "--chdir" {
        *idx += 1;
        if let Some(dir) = args.get(*idx) {
            apply_local_chdir(&dir.literal, dir.has_dynamic, state);
        }
    } else if s.starts_with("--") {
        return Some((
            &[],
            Decision::deny(format!("unknown env flag '{s}' is denied (fail-closed)")),
        ));
    } else if s.starts_with('-') && !s.starts_with("--") {
        let (short_d, consumed_tail) = parse_env_short_flags(args, idx, io, state, engine);
        *verdict = strictest(verdict.clone(), short_d);
        if consumed_tail {
            return Some((&[], verdict.clone()));
        }
    } else if let Some((lhs, rhs)) = s.split_once('=') {
        if has_dynamic_assignment_lhs(&args[*idx]) {
            state.path_mutated = true;
            return Some((
                &[],
                Decision::deny("dynamic env environment variable name is denied (fail-closed)"),
            ));
        }
        *saw_assignment = true;
        mark_path_env_var(split_append_suffix(lhs).0, state);
        *verdict = strictest(
            verdict.clone(),
            check_wrapper_env_assignment(lhs, rhs, args[*idx].has_dynamic, engine),
        );
    } else {
        return Some((args.get(*idx..).unwrap_or(&[]), verdict.clone()));
    }
    None
}

enum EnvUnsetResult<'a> {
    NotUnset,
    Handled,
    Return((&'a [EvaluatedWord], Decision)),
}

fn handle_env_unset<'a>(
    args: &'a [EvaluatedWord],
    idx: &mut usize,
    verdict: &mut Decision,
    state: &mut EvalState<'_>,
    engine: &PolicyEngine,
) -> EnvUnsetResult<'a> {
    let s = args[*idx].literal.as_str();
    let (var, is_dyn) = if let Some(val) = s.strip_prefix("--unset=") {
        (val, args[*idx].has_dynamic)
    } else if s == "--unset" {
        *idx += 1;
        match args.get(*idx) {
            Some(word) => (word.literal.as_str(), word.has_dynamic),
            None => return EnvUnsetResult::Handled,
        }
    } else {
        return EnvUnsetResult::NotUnset;
    };
    if is_dyn {
        state.path_mutated = true;
        return EnvUnsetResult::Return((
            &[],
            Decision::deny("dynamic env --unset target is denied (fail-closed)"),
        ));
    }
    mark_path_env_var(var, state);
    *verdict = strictest(verdict.clone(), check_env_var_name(var, engine));
    EnvUnsetResult::Handled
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
    io: WrapperIo<'_>,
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
    let effective = strip_unquoted_hash_comment(&decoded);
    if effective.contains('$') {
        return Decision::deny(
            "variable expansion in env -S/--split-string is denied (fail-closed)",
        );
    }
    if effective.trim().is_empty() && tail.is_empty() {
        return Decision::allow();
    }
    let mut wrapped = format!("env {effective}");
    for arg in tail {
        let escaped = arg.literal.replace('\'', "'\\''");
        let _ = write!(wrapped, " '{escaped}'");
    }
    let mut child = state.clone();
    child.inherited_heredocs = io.heredocs.to_vec();
    child.inherited_pipe = io.pipe.clone();
    eval_nested_shell_mut(&wrapped, &mut child, engine)
}

/// Strips a GNU `env -S` unquoted `#...` comment so it cannot comment out appended `tail` args.
fn strip_unquoted_hash_comment(s: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut prev_is_sep = true;
    for (idx, ch) in s.char_indices() {
        match ch {
            '\'' if !in_double => {
                in_single = !in_single;
                prev_is_sep = false;
            }
            '"' if !in_single => {
                in_double = !in_double;
                prev_is_sep = false;
            }
            '#' if !in_single && !in_double && prev_is_sep => return &s[..idx],
            c if c.is_ascii_whitespace() || matches!(c, ';' | '|' | '&' | '(' | ')') => {
                prev_is_sep = true;
            }
            _ => prev_is_sep = false,
        }
    }
    s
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
    io: WrapperIo<'_>,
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
                let (var, is_dyn) = if rest.is_empty() {
                    *idx += 1;
                    args.get(*idx)
                        .map_or(("", false), |w| (w.literal.as_str(), w.has_dynamic))
                } else {
                    (rest, cluster_dyn)
                };
                if is_dyn {
                    state.path_mutated = true;
                    return (
                        Decision::deny("dynamic env -u target is denied (fail-closed)"),
                        true,
                    );
                }
                mark_path_env_var(var, state);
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
                    eval_env_split_string(script, is_dyn, tail, io, state, engine),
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
            '0' | 'v' => {}
            _ => {
                return (
                    Decision::deny(format!("unknown env flag '-{ch}' is denied (fail-closed)")),
                    true,
                );
            }
        }
    }
    (Decision::allow(), false)
}

pub(super) fn apply_dir_change(
    dir: &str,
    has_dynamic: bool,
    cwd: &mut PathBuf,
    cwd_unknown: &mut bool,
) {
    if has_dynamic || contains_glob_meta(dir) || dir.contains('{') {
        *cwd_unknown = true;
    } else {
        let next = PathBuf::from(dir);
        if next.is_absolute() {
            *cwd = next;
            *cwd_unknown = false;
        } else if !*cwd_unknown {
            *cwd = cwd.join(next);
        }
    }
}

pub(super) fn apply_local_chdir(dir: &str, has_dynamic: bool, state: &mut EvalState<'_>) {
    apply_dir_change(dir, has_dynamic, &mut state.cwd, &mut state.cwd_unknown);
}

fn split_append_suffix(raw: &str) -> (&str, bool) {
    match raw.strip_suffix('+') {
        Some(name) => (name, true),
        None => (raw, false),
    }
}

fn check_wrapper_env_assignment(
    raw_lhs: &str,
    rhs: &str,
    has_dynamic: bool,
    engine: &PolicyEngine,
) -> Decision {
    let (name, is_append) = split_append_suffix(raw_lhs);
    if is_monotonic_env_var(name) {
        check_env_assignment(name, Some(rhs), is_append, has_dynamic, engine)
    } else {
        check_env_var_name(name, engine)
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
