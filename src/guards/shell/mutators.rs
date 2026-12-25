//! Direct and indirect filesystem mutators (`rm`, `mv`, `cp`, `ln`, `sed`, `awk`, `xargs`, `find`, `patch`, etc.).

use crate::guards::paths::{PathOp, strictest};
use crate::policy::PolicyEngine;
use crate::{Decision, DecisionKind};

use super::env_vars::check_env_builtin;
use super::git::check_git_command;
use super::globs::check_shell_path_target;
use super::indirect::{check_find, check_patch, check_xargs};
use super::interpreters::{
    check_eval, check_js_interpreter, check_nested_shell, check_perl_or_ruby, check_python,
};
use super::words::EvaluatedWord;
use super::wrappers::unwrap_wrappers;
use super::{EvalState, HeredocInput, PipeInput, update_directory_state};

/// Dispatches an evaluated simple command (after unwrapping wrappers) to the appropriate checker.
pub(super) fn check_command_invocation(
    words: &[EvaluatedWord],
    heredocs: &[HeredocInput],
    pipe: &PipeInput,
    state: &mut EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    if words.is_empty() {
        return Decision::allow();
    }

    let mut local_state = state.clone();
    let (unwrapped, wrapper_decision, mutates_parent_shell) =
        unwrap_wrappers(words, heredocs, pipe, &mut local_state, engine);
    if wrapper_decision.kind() == DecisionKind::Deny {
        return wrapper_decision;
    }
    let Some(cmd_word) = unwrapped.first() else {
        return wrapper_decision;
    };
    let cmd = cmd_basename(&cmd_word.literal);
    let args = &unwrapped[1..];

    if mutates_parent_shell && update_directory_state(cmd, args, state) {
        return wrapper_decision;
    }
    if let Some(builtin_decision) = check_env_builtin(cmd, args, engine) {
        return strictest(wrapper_decision, builtin_decision);
    }

    let inner_decision = if cmd == "eval" {
        if mutates_parent_shell {
            check_eval(args, state, engine)
        } else {
            check_eval(args, &mut local_state, engine)
        }
    } else {
        dispatch_command(cmd, args, heredocs, pipe, &local_state, engine)
    };
    strictest(wrapper_decision, inner_decision)
}

fn dispatch_command(
    cmd: &str,
    args: &[EvaluatedWord],
    heredocs: &[HeredocInput],
    pipe: &PipeInput,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    match cmd {
        "git" => check_git_command(args, heredocs, pipe, state, engine),
        "sh" | "bash" | "dash" | "ash" | "ksh" | "zsh" | "fish" => {
            check_nested_shell(cmd, args, heredocs, pipe, state, engine)
        }
        "xargs" => check_xargs(args, pipe, state, engine),
        "find" => check_find(args, state, engine),
        "rm" | "unlink" | "shred" => {
            check_all_non_flag_paths(args, PathOp::DestructiveOrMove, false, state, engine)
        }
        "mv" => {
            check_target_dir_and_positionals(args, PathOp::DestructiveOrMove, false, state, engine)
        }
        "ln" => check_target_dir_and_positionals(args, PathOp::Write, true, state, engine),
        "chmod" | "chown" => check_chmod_chown(args, state, engine),
        "cp" => check_cp(args, state, engine),
        "sed" => check_sed(args, state, engine),
        "awk" | "gawk" => check_awk(args, state, engine),
        "tee" => check_all_non_flag_paths(args, PathOp::Write, false, state, engine),
        "dd" => check_dd(args, state, engine),
        "install" => check_install(args, state, engine),
        "truncate" => check_truncate(args, state, engine),
        "patch" => check_patch(args, heredocs, state, engine),
        "perl" | "ruby" => check_perl_or_ruby(cmd, args, heredocs, pipe, state, engine),
        "node" | "bun" | "deno" => check_js_interpreter(cmd, args, heredocs, pipe, state, engine),
        _ if is_python_cmd(cmd) => check_python(args, heredocs, pipe, state, engine),
        _ => Decision::allow(),
    }
}

pub(super) fn cp_has_hardlink_flag(args: &[EvaluatedWord]) -> bool {
    for arg in args {
        let s = arg.literal.as_str();
        if s == "--" {
            break;
        }
        if s == "--link" || (s.starts_with('-') && !s.starts_with("--") && s[1..].contains('l')) {
            return true;
        }
    }
    false
}

/// Shared flag parser for `mv` and `ln` (`-t`/`-t<dir>`/`--target-directory` + `-S`/`--suffix`).
fn check_target_dir_and_positionals(
    args: &[EvaluatedWord],
    op: PathOp,
    hardlink: bool,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut paths = Vec::new();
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
            if s == "--target-directory" {
                idx += 1;
                if let Some(dir) = args.get(idx) {
                    paths.push(dir.literal.as_str());
                }
                idx += 1;
                continue;
            }
            if let Some(dir) = s.strip_prefix("--target-directory=") {
                paths.push(dir);
                idx += 1;
                continue;
            }
            if s == "--suffix" {
                idx += 2;
                continue;
            }
            if s.starts_with("--") {
                idx += 1;
                continue;
            }
            if s.starts_with('-') && s.len() > 1 {
                if let Some(dir) = extract_short_target_or_suffix(args, &mut idx) {
                    paths.push(dir);
                }
                idx += 1;
                continue;
            }
        }
        paths.push(s);
        idx += 1;
    }
    check_path_slice(&paths, op, hardlink, state, engine)
}

fn extract_short_target_or_suffix<'a>(
    args: &'a [EvaluatedWord],
    idx: &mut usize,
) -> Option<&'a str> {
    let cluster = &args[*idx].literal[1..];
    for (pos, ch) in cluster.char_indices() {
        let rest = &cluster[pos + ch.len_utf8()..];
        match ch {
            't' => {
                return if rest.is_empty() {
                    *idx += 1;
                    args.get(*idx).map(|w| w.literal.as_str())
                } else {
                    Some(rest)
                };
            }
            'S' => {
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

fn check_chmod_chown(
    args: &[EvaluatedWord],
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut has_reference = false;
    let mut positionals = Vec::new();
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
            if s == "--reference" {
                has_reference = true;
                idx += 2;
                continue;
            }
            if s.starts_with("--reference=") {
                has_reference = true;
                idx += 1;
                continue;
            }
            if s.starts_with('-') {
                idx += 1;
                continue;
            }
        }
        positionals.push(s);
        idx += 1;
    }
    let targets = if has_reference {
        &positionals[..]
    } else {
        positionals.get(1..).unwrap_or(&[])
    };
    check_path_slice(targets, PathOp::DestructiveOrMove, false, state, engine)
}

fn check_cp(args: &[EvaluatedWord], state: &EvalState<'_>, engine: &PolicyEngine) -> Decision {
    let mut is_hardlink = false;
    let mut target_dir: Option<&str> = None;
    let mut positionals = Vec::new();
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
            if s == "--link" {
                is_hardlink = true;
                idx += 1;
                continue;
            }
            if s == "--target-directory" {
                idx += 1;
                target_dir = args.get(idx).map(|w| w.literal.as_str());
                idx += 1;
                continue;
            }
            if let Some(dir) = s.strip_prefix("--target-directory=") {
                target_dir = Some(dir);
                idx += 1;
                continue;
            }
            if s == "--suffix" {
                idx += 2;
                continue;
            }
            if s.starts_with("--") {
                idx += 1;
                continue;
            }
            if s.starts_with('-') && s.len() > 1 {
                if let Some(dir) = parse_cp_short_flags(args, &mut idx, &mut is_hardlink) {
                    target_dir = Some(dir);
                }
                idx += 1;
                continue;
            }
        }
        positionals.push(s);
        idx += 1;
    }

    if is_hardlink {
        let mut all = positionals;
        if let Some(dir) = target_dir {
            all.push(dir);
        }
        return check_path_slice(&all, PathOp::Write, true, state, engine);
    }
    if let Some(dest) = target_dir.or_else(|| positionals.last().copied()) {
        return check_shell_path_target(
            dest,
            PathOp::Write,
            false,
            &state.cwd,
            state.cwd_unknown,
            state.ctx,
            engine,
        );
    }
    Decision::allow()
}

fn parse_cp_short_flags<'a>(
    args: &'a [EvaluatedWord],
    idx: &mut usize,
    is_hardlink: &mut bool,
) -> Option<&'a str> {
    let cluster = &args[*idx].literal[1..];
    for (pos, ch) in cluster.char_indices() {
        let rest = &cluster[pos + ch.len_utf8()..];
        match ch {
            'l' => *is_hardlink = true,
            't' => {
                return if rest.is_empty() {
                    *idx += 1;
                    args.get(*idx).map(|w| w.literal.as_str())
                } else {
                    Some(rest)
                };
            }
            'S' => {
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

fn check_sed(args: &[EvaluatedWord], state: &EvalState<'_>, engine: &PolicyEngine) -> Decision {
    let mut in_place = false;
    let mut has_explicit_script = false;
    let mut positionals = Vec::new();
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
            if matches!(s, "--expression" | "--file") {
                has_explicit_script = true;
                idx += 2;
                continue;
            }
            if s.starts_with("--expression=") || s.starts_with("--file=") {
                has_explicit_script = true;
                idx += 1;
                continue;
            }
            if s == "--in-place" || s.starts_with("--in-place=") {
                in_place = true;
                idx += 1;
                continue;
            }
            if s.starts_with("--") {
                idx += 1;
                continue;
            }
            if s.starts_with('-') && s.len() > 1 {
                parse_sed_short_flags(args, &mut idx, &mut in_place, &mut has_explicit_script);
                idx += 1;
                continue;
            }
        }
        positionals.push(s);
        idx += 1;
    }

    if !in_place {
        return Decision::allow();
    }
    let files = if has_explicit_script {
        &positionals[..]
    } else {
        positionals.get(1..).unwrap_or(&[])
    };
    check_path_slice(files, PathOp::Write, false, state, engine)
}

fn parse_sed_short_flags(
    args: &[EvaluatedWord],
    idx: &mut usize,
    in_place: &mut bool,
    has_explicit_script: &mut bool,
) {
    let cluster = &args[*idx].literal[1..];
    for (pos, ch) in cluster.char_indices() {
        let rest = &cluster[pos + ch.len_utf8()..];
        match ch {
            'e' | 'f' => {
                *has_explicit_script = true;
                if rest.is_empty() {
                    *idx += 1;
                }
                return;
            }
            'i' => {
                *in_place = true;
                return;
            }
            _ => {}
        }
    }
}

fn check_awk(args: &[EvaluatedWord], state: &EvalState<'_>, engine: &PolicyEngine) -> Decision {
    let mut in_place = false;
    let mut has_explicit_script = false;
    let mut positionals = Vec::new();
    let mut idx = 0;

    while idx < args.len() {
        let s = args[idx].literal.as_str();
        if s == "--" {
            positionals.extend(
                args.get(idx + 1..)
                    .unwrap_or(&[])
                    .iter()
                    .map(|w| w.literal.as_str()),
            );
            break;
        }
        if s == "-i" || s == "--include" {
            idx += 1;
            if args.get(idx).is_some_and(|w| w.literal == "inplace") {
                in_place = true;
            }
            idx += 1;
            continue;
        }
        if s == "-iinplace" || s == "--include=inplace" {
            in_place = true;
            idx += 1;
            continue;
        }
        if matches!(s, "-f" | "--file" | "-e" | "--source") {
            has_explicit_script = true;
            idx += 2;
            continue;
        }
        if s.starts_with("-f")
            || s.starts_with("--file=")
            || s.starts_with("-e")
            || s.starts_with("--source=")
        {
            has_explicit_script = true;
            idx += 1;
            continue;
        }
        if matches!(s, "-F" | "-v" | "--assign") {
            idx += 2;
            continue;
        }
        if s.starts_with('-') {
            idx += 1;
            continue;
        }
        positionals.push(s);
        idx += 1;
    }

    if !in_place {
        return Decision::allow();
    }
    let files = if has_explicit_script {
        &positionals[..]
    } else {
        positionals.get(1..).unwrap_or(&[])
    };
    check_path_slice(files, PathOp::Write, false, state, engine)
}

fn check_dd(args: &[EvaluatedWord], state: &EvalState<'_>, engine: &PolicyEngine) -> Decision {
    let mut verdict = Decision::allow();
    for arg in args {
        if let Some(out_file) = arg.literal.strip_prefix("of=") {
            let d = check_shell_path_target(
                out_file,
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
    }
    verdict
}

fn check_install(args: &[EvaluatedWord], state: &EvalState<'_>, engine: &PolicyEngine) -> Decision {
    let mut target_dir: Option<&str> = None;
    let mut positionals = Vec::new();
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
            if s == "--target-directory" {
                idx += 1;
                target_dir = args.get(idx).map(|w| w.literal.as_str());
                idx += 1;
                continue;
            }
            if let Some(dir) = s.strip_prefix("--target-directory=") {
                target_dir = Some(dir);
                idx += 1;
                continue;
            }
            if matches!(s, "--mode" | "--owner" | "--group" | "--suffix") {
                idx += 2;
                continue;
            }
            if s.starts_with("--") {
                idx += 1;
                continue;
            }
            if s.starts_with('-') && s.len() > 1 {
                if let Some(dir) = parse_install_short_flags(args, &mut idx) {
                    target_dir = Some(dir);
                }
                idx += 1;
                continue;
            }
        }
        positionals.push(s);
        idx += 1;
    }

    if let Some(dest) = target_dir.or_else(|| positionals.last().copied()) {
        check_shell_path_target(
            dest,
            PathOp::Write,
            false,
            &state.cwd,
            state.cwd_unknown,
            state.ctx,
            engine,
        )
    } else {
        Decision::allow()
    }
}

fn parse_install_short_flags<'a>(args: &'a [EvaluatedWord], idx: &mut usize) -> Option<&'a str> {
    let cluster = &args[*idx].literal[1..];
    for (pos, ch) in cluster.char_indices() {
        let rest = &cluster[pos + ch.len_utf8()..];
        match ch {
            't' => {
                return if rest.is_empty() {
                    *idx += 1;
                    args.get(*idx).map(|w| w.literal.as_str())
                } else {
                    Some(rest)
                };
            }
            'm' | 'o' | 'g' | 'S' => {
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

fn check_truncate(
    args: &[EvaluatedWord],
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut files = Vec::new();
    let mut idx = 0;
    while idx < args.len() {
        let s = args[idx].literal.as_str();
        if matches!(s, "-s" | "--size" | "-r" | "--reference") {
            idx += 2;
            continue;
        }
        if s.starts_with('-') {
            idx += 1;
            continue;
        }
        files.push(s);
        idx += 1;
    }
    check_path_slice(&files, PathOp::Write, false, state, engine)
}

fn check_all_non_flag_paths(
    args: &[EvaluatedWord],
    op: PathOp,
    hardlink: bool,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut after_dash = false;
    let mut paths = Vec::new();
    for arg in args {
        let s = arg.literal.as_str();
        if !after_dash {
            if s == "--" {
                after_dash = true;
                continue;
            }
            if s.starts_with('-') {
                continue;
            }
        }
        paths.push(s);
    }
    check_path_slice(&paths, op, hardlink, state, engine)
}

pub(super) fn check_path_slice(
    paths: &[&str],
    op: PathOp,
    hardlink: bool,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut verdict = Decision::allow();
    for path in paths {
        let d = check_shell_path_target(
            path,
            op,
            hardlink,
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

pub(super) fn cmd_basename(raw: &str) -> &str {
    raw.rsplit('/').next().unwrap_or(raw)
}

fn is_python_cmd(cmd: &str) -> bool {
    cmd == "python"
        || cmd == "python3"
        || cmd
            .strip_prefix("python3.")
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}

pub(super) fn is_mutator_or_shell(cmd: &str) -> bool {
    matches!(
        cmd,
        "rm" | "unlink"
            | "shred"
            | "mv"
            | "cp"
            | "ln"
            | "chmod"
            | "chown"
            | "sed"
            | "awk"
            | "gawk"
            | "tee"
            | "dd"
            | "install"
            | "truncate"
            | "patch"
            | "find"
            | "xargs"
            | "git"
            | "sh"
            | "bash"
            | "dash"
            | "ash"
            | "ksh"
            | "zsh"
            | "fish"
            | "eval"
            | "perl"
            | "ruby"
            | "node"
            | "bun"
            | "deno"
    ) || is_python_cmd(cmd)
}
