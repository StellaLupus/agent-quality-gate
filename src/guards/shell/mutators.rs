//! Direct and indirect filesystem mutators (`rm`, `mv`, `cp`, `ln`, `sed`, `awk`, `xargs`, `find`, `patch`, etc.).

use std::path::Path;

use crate::guards::paths::{PathOp, strictest};
use crate::policy::PolicyEngine;
use crate::{Decision, DecisionKind};

use super::env_vars::check_env_builtin;
use super::git::check_git_command;
use super::globs::check_shell_path_target;
use super::indirect::{check_find, check_patch, check_xargs};
use super::interpreters::{
    ScanMode, check_eval, check_js_interpreter, check_nested_shell, check_perl_or_ruby,
    check_python, scan_code_for_paths,
};
use super::self_exec::{check_direct_invocation, check_source_builtin};
use super::words::EvaluatedWord;
use super::wrappers::unwrap_wrappers;
use super::{
    EvalState, HeredocInput, PipeInput, eval_nested_shell, eval_nested_shell_with_opaque_pipe,
    update_directory_state,
};

const CHMOD_CHOWN_KNOWN_LONG_FLAGS: &[&str] = &[
    "--changes",
    "--silent",
    "--quiet",
    "--verbose",
    "--no-preserve-root",
    "--preserve-root",
    "--recursive",
    "--dereference",
    "--no-dereference",
    "--help",
    "--version",
];

const MV_LN_KNOWN_LONG_FLAGS: &[&str] = &[
    "--backup",
    "--debug",
    "--directory",
    "--force",
    "--interactive",
    "--logical",
    "--no-clobber",
    "--no-dereference",
    "--no-target-directory",
    "--physical",
    "--relative",
    "--strip-trailing-slashes",
    "--symbolic",
    "--update",
    "--verbose",
    "--context",
    "--help",
    "--version",
];

const CP_KNOWN_LONG_FLAGS: &[&str] = &[
    "--attributes-only",
    "--backup",
    "--copy-contents",
    "--debug",
    "--dereference",
    "--force",
    "--interactive",
    "--no-clobber",
    "--no-dereference",
    "--no-target-directory",
    "--one-file-system",
    "--parents",
    "--preserve",
    "--reflink",
    "--remove-destination",
    "--strip-trailing-slashes",
    "--symbolic-link",
    "--update",
    "--verbose",
    "--context",
    "--help",
    "--version",
];

const INSTALL_KNOWN_LONG_FLAGS: &[&str] = &[
    "--backup",
    "--compare",
    "--context",
    "--debug",
    "--no-target-directory",
    "--preserve-context",
    "--preserve-timestamps",
    "--strip",
    "--verbose",
    "--help",
    "--version",
];

const SED_KNOWN_LONG_FLAGS: &[&str] = &[
    "--debug",
    "--follow-symlinks",
    "--help",
    "--null-data",
    "--posix",
    "--quiet",
    "--regexp-extended",
    "--sandbox",
    "--separate",
    "--silent",
    "--unbuffered",
    "--version",
];

const AWK_KNOWN_LONG_FLAGS: &[&str] = &[
    "--bignum",
    "--characters-as-bytes",
    "--copyright",
    "--csv",
    "--debug",
    "--gen-pot",
    "--help",
    "--lint",
    "--lint-old",
    "--no-optimize",
    "--non-decimal-data",
    "--optimize",
    "--posix",
    "--re-interval",
    "--sandbox",
    "--traditional",
    "--use-lc-numeric",
    "--version",
];

/// Fails closed if a flag token itself contains dynamic shell expansion.
pub(super) fn reject_dynamic_flag(word: &EvaluatedWord, context: &str) -> Result<(), Decision> {
    if word.has_dynamic {
        Err(Decision::deny(format!(
            "dynamic {context} flag '{}' is denied (fail-closed)",
            word.literal
        )))
    } else {
        Ok(())
    }
}

/// Matches a GNU `getopt_long` flag or its `=...` form against `full` down to `min_prefix`.
pub(super) fn matches_long_flag(s: &str, full: &str, min_prefix: &str) -> bool {
    let flag = s.split_once('=').map_or(s, |(f, _)| f);
    flag.starts_with(min_prefix) && full.starts_with(flag)
}

/// Splits a GNU `getopt_long` `--flag=value` argument if the flag matches `full` down to `min_prefix`.
pub(super) fn split_long_flag_eq<'a>(s: &'a str, full: &str, min_prefix: &str) -> Option<&'a str> {
    let (flag, val) = s.split_once('=')?;
    if flag.starts_with(min_prefix) && full.starts_with(flag) {
        Some(val)
    } else {
        None
    }
}

fn is_known_long_flag(s: &str, known: &[&str]) -> bool {
    let flag = s.split_once('=').map_or(s, |(f, _)| f);
    known.contains(&flag)
}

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
    if let Some(builtin_decision) = check_env_builtin(cmd, args, engine, &mut state.path_mutated) {
        return strictest(wrapper_decision, builtin_decision);
    }

    let inner_decision = if cmd == "eval" {
        if mutates_parent_shell {
            check_eval(args, state, engine)
        } else {
            check_eval(args, &mut local_state, engine)
        }
    } else {
        dispatch_command(cmd_word, cmd, args, heredocs, pipe, &local_state, engine)
    };
    strictest(wrapper_decision, inner_decision)
}

fn dispatch_command(
    cmd_word: &EvaluatedWord,
    cmd: &str,
    args: &[EvaluatedWord],
    heredocs: &[HeredocInput],
    pipe: &PipeInput,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let self_exec_decision = check_direct_invocation(cmd_word, args, state, engine);
    if self_exec_decision.kind() == DecisionKind::Deny {
        return self_exec_decision;
    }

    let cmd_decision = match cmd {
        "." | "source" => check_source_builtin(args, state),
        "git" => check_git_command(args, heredocs, pipe, state, engine),
        "sh" | "bash" | "dash" | "ash" | "ksh" | "zsh" | "fish" => {
            check_nested_shell(cmd, args, heredocs, pipe, state, engine)
        }
        "xargs" => check_xargs(args, heredocs, pipe, state, engine),
        "find" => check_find(args, heredocs, pipe, state, engine),
        "rm" | "unlink" | "shred" => {
            check_all_non_flag_paths(args, PathOp::DestructiveOrMove, false, state, engine)
        }
        "mv" => {
            check_target_dir_and_positionals(args, PathOp::DestructiveOrMove, false, state, engine)
        }
        "ln" => check_target_dir_and_positionals(args, PathOp::Write, true, state, engine),
        "chmod" | "chown" => check_chmod_chown(cmd == "chown", args, state, engine),
        "cp" => check_cp(args, state, engine),
        "sed" => check_sed(args, state, engine),
        "awk" | "gawk" => check_awk(args, state, engine),
        "tee" => check_all_non_flag_paths(args, PathOp::Write, false, state, engine),
        "dd" => check_dd(args, state, engine),
        "install" => check_install(args, state, engine),
        "truncate" => check_truncate(args, state, engine),
        "patch" => check_patch(args, heredocs, pipe, state, engine),
        "perl" | "ruby" => check_perl_or_ruby(cmd, args, heredocs, pipe, state, engine),
        "node" | "bun" | "deno" => check_js_interpreter(cmd, args, heredocs, pipe, state, engine),
        _ if is_python_cmd(cmd) => check_python(args, heredocs, pipe, state, engine),
        _ => Decision::allow(),
    };
    strictest(self_exec_decision, cmd_decision)
}

pub(super) fn cp_has_hardlink_flag(args: &[EvaluatedWord]) -> bool {
    for arg in args {
        let s = arg.literal.as_str();
        if s == "--" {
            break;
        }
        if matches_long_flag(s, "--link", "--l")
            || (s.starts_with('-') && !s.starts_with("--") && s[1..].contains('l'))
        {
            return true;
        }
    }
    false
}

fn split_sources_and_dest<'a>(
    positionals: &'a [&'a str],
    target_dir: Option<&'a str>,
) -> (&'a [&'a str], Option<&'a str>) {
    if let Some(dir) = target_dir {
        (positionals, Some(dir))
    } else if let Some((&last, rest)) = positionals.split_last() {
        (rest, Some(last))
    } else {
        (&[], None)
    }
}

fn check_implied_dest_name(
    src: &str,
    dest: &str,
    op: PathOp,
    hardlink: bool,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    if let Some(name) = Path::new(src).file_name().and_then(|n| n.to_str())
        && !name.is_empty()
        && name != "."
        && name != ".."
    {
        let implied = Path::new(dest).join(name);
        let implied_str = implied.to_string_lossy();
        return check_shell_path_target(
            &implied_str,
            op,
            hardlink,
            &state.cwd,
            state.cwd_unknown,
            state.ctx,
            engine,
        );
    }
    Decision::allow()
}

fn check_copy_like_dest(
    sources: &[&str],
    dest: &str,
    op: PathOp,
    hardlink: bool,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut verdict = check_shell_path_target(
        dest,
        op,
        hardlink,
        &state.cwd,
        state.cwd_unknown,
        state.ctx,
        engine,
    );
    if verdict.kind() == DecisionKind::Deny {
        return verdict;
    }
    for src in sources {
        let d = check_implied_dest_name(src, dest, op, hardlink, state, engine);
        verdict = strictest(verdict, d);
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    }
    verdict
}

/// Shared flag parser for `mv` and `ln` (`-t`/`-t<dir>`/`--target-directory` + `-S`/`--suffix`).
fn check_target_dir_and_positionals(
    args: &[EvaluatedWord],
    op: PathOp,
    hardlink: bool,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut target_dir: Option<&str> = None;
    let mut positionals = Vec::new();
    let mut after_dash = false;
    let mut idx = 0;

    while idx < args.len() {
        let s = args[idx].literal.as_str();
        if !after_dash {
            if matches!(s, "-" | "--")
                && let Err(deny) = reject_dynamic_flag(&args[idx], "mv/ln")
            {
                return deny;
            }
            if s == "--" {
                after_dash = true;
                idx += 1;
                continue;
            }
            if s.starts_with("--") {
                if let Err(deny) = parse_mv_ln_long_flag(args, &mut idx, &mut target_dir) {
                    return deny;
                }
                idx += 1;
                continue;
            }
            if s.starts_with('-') && s.len() > 1 {
                match extract_short_target_or_suffix(args, &mut idx) {
                    Ok(Some(dir)) => target_dir = Some(dir),
                    Ok(None) => {}
                    Err(deny) => return deny,
                }
                idx += 1;
                continue;
            }
        }
        positionals.push(s);
        idx += 1;
    }

    let (sources, dest) = split_sources_and_dest(&positionals, target_dir);
    let mut verdict = check_path_slice(sources, op, hardlink, state, engine);
    if verdict.kind() == DecisionKind::Deny {
        return verdict;
    }
    if let Some(d_path) = dest {
        verdict = strictest(
            verdict,
            check_copy_like_dest(sources, d_path, op, hardlink, state, engine),
        );
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
        if hardlink && sources.is_empty() {
            verdict = strictest(
                verdict,
                check_implied_dest_name(d_path, ".", op, hardlink, state, engine),
            );
        }
    }
    verdict
}

fn parse_mv_ln_long_flag<'a>(
    args: &'a [EvaluatedWord],
    idx: &mut usize,
    target_dir: &mut Option<&'a str>,
) -> Result<(), Decision> {
    let s = args[*idx].literal.as_str();
    if let Some(dir) = split_long_flag_eq(s, "--target-directory", "--t") {
        reject_dynamic_flag(&args[*idx], "mv/ln")?;
        *target_dir = Some(dir);
        return Ok(());
    }
    if !s.contains('=') && matches_long_flag(s, "--target-directory", "--t") {
        reject_dynamic_flag(&args[*idx], "mv/ln")?;
        *idx += 1;
        if let Some(dir_w) = args.get(*idx) {
            reject_dynamic_flag(dir_w, "mv/ln")?;
            *target_dir = Some(dir_w.literal.as_str());
        }
        return Ok(());
    }
    if matches_long_flag(s, "--suffix", "--su") {
        if !s.contains('=') {
            reject_dynamic_flag(&args[*idx], "mv/ln")?;
            *idx += 1;
        }
        return Ok(());
    }
    if !is_known_long_flag(s, MV_LN_KNOWN_LONG_FLAGS) {
        return Err(Decision::deny(format!(
            "unknown option '{s}' is denied (fail-closed)"
        )));
    }
    Ok(())
}

fn extract_short_target_or_suffix<'a>(
    args: &'a [EvaluatedWord],
    idx: &mut usize,
) -> Result<Option<&'a str>, Decision> {
    reject_dynamic_flag(&args[*idx], "mv/ln")?;
    let cluster = &args[*idx].literal[1..];
    for (pos, ch) in cluster.char_indices() {
        let rest = &cluster[pos + ch.len_utf8()..];
        match ch {
            't' => {
                return if rest.is_empty() {
                    *idx += 1;
                    if let Some(dir_w) = args.get(*idx) {
                        reject_dynamic_flag(dir_w, "mv/ln")?;
                        Ok(Some(dir_w.literal.as_str()))
                    } else {
                        Ok(None)
                    }
                } else {
                    Ok(Some(rest))
                };
            }
            'S' => {
                if rest.is_empty() {
                    *idx += 1;
                }
                return Ok(None);
            }
            _ => {}
        }
    }
    Ok(None)
}

fn is_chmod_chown_short_flag(s: &str) -> bool {
    s.starts_with('-')
        && !s.starts_with("--")
        && s.len() > 1
        && s[1..]
            .chars()
            .all(|c| matches!(c, 'R' | 'f' | 'v' | 'c' | 'h' | 'H' | 'L' | 'P'))
}

fn is_chmod_symbolic_mode(s: &str) -> bool {
    s.starts_with('-')
        && !s.starts_with("--")
        && s.len() > 1
        && s[1..].chars().any(|c| {
            matches!(
                c,
                'r' | 'w' | 'x' | 'X' | 's' | 't' | 'u' | 'g' | 'o' | '=' | '+' | ','
            )
        })
}

fn check_chmod_chown(
    is_chown: bool,
    args: &[EvaluatedWord],
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut has_mode_or_ref = false;
    let mut positionals = Vec::new();
    let mut after_dash = false;
    let mut idx = 0;

    while idx < args.len() {
        let s = args[idx].literal.as_str();
        if !after_dash {
            if s == "--" {
                if let Err(deny) = reject_dynamic_flag(&args[idx], "chmod/chown") {
                    return deny;
                }
                after_dash = true;
                idx += 1;
                continue;
            }
            if matches_long_flag(s, "--reference", "--ref") {
                if let Err(deny) = reject_dynamic_flag(&args[idx], "chmod/chown") {
                    return deny;
                }
                has_mode_or_ref = true;
                idx += if s.contains('=') { 1 } else { 2 };
                continue;
            }
            if is_chown && matches_long_flag(s, "--from", "--fr") {
                if !s.contains('=')
                    && let Err(deny) = reject_dynamic_flag(&args[idx], "chown")
                {
                    return deny;
                }
                idx += if s.contains('=') { 1 } else { 2 };
                continue;
            }
            if s.starts_with("--") {
                if !is_known_long_flag(s, CHMOD_CHOWN_KNOWN_LONG_FLAGS) {
                    return Decision::deny(format!(
                        "unknown chmod/chown option '{s}' is denied (fail-closed)"
                    ));
                }
                idx += 1;
                continue;
            }
            if s.starts_with('-') && !s.starts_with("--") {
                if let Err(deny) = reject_dynamic_flag(&args[idx], "chmod/chown") {
                    return deny;
                }
                if is_chmod_chown_short_flag(s) {
                    idx += 1;
                    continue;
                }
                if is_chmod_symbolic_mode(s) {
                    has_mode_or_ref = true;
                    idx += 1;
                    continue;
                }
                idx += 1;
                continue;
            }
        }
        positionals.push(s);
        idx += 1;
    }

    let targets = if has_mode_or_ref {
        &positionals[..]
    } else {
        positionals.get(1..).unwrap_or(&[])
    };
    check_path_slice(targets, PathOp::DestructiveOrMove, false, state, engine)
}

#[derive(Default)]
struct CpFlags<'a> {
    is_hardlink: bool,
    is_recursive: bool,
    target_dir: Option<&'a str>,
}

fn parse_cp_long_flag<'a>(
    args: &'a [EvaluatedWord],
    idx: &mut usize,
    flags: &mut CpFlags<'a>,
) -> Result<(), Decision> {
    let s = args[*idx].literal.as_str();
    if matches_long_flag(s, "--link", "--l") {
        reject_dynamic_flag(&args[*idx], "cp")?;
        flags.is_hardlink = true;
        return Ok(());
    }
    if matches_long_flag(s, "--recursive", "--rec") || matches_long_flag(s, "--archive", "--ar") {
        reject_dynamic_flag(&args[*idx], "cp")?;
        flags.is_recursive = true;
        return Ok(());
    }
    if let Some(dir) = split_long_flag_eq(s, "--target-directory", "--t") {
        reject_dynamic_flag(&args[*idx], "cp")?;
        flags.target_dir = Some(dir);
        return Ok(());
    }
    if !s.contains('=') && matches_long_flag(s, "--target-directory", "--t") {
        reject_dynamic_flag(&args[*idx], "cp")?;
        *idx += 1;
        if let Some(dir_w) = args.get(*idx) {
            reject_dynamic_flag(dir_w, "cp")?;
            flags.target_dir = Some(dir_w.literal.as_str());
        }
        return Ok(());
    }
    if matches_long_flag(s, "--suffix", "--su")
        || matches_long_flag(s, "--sparse", "--sp")
        || matches_long_flag(s, "--no-preserve", "--no-p")
    {
        if !s.contains('=') {
            reject_dynamic_flag(&args[*idx], "cp")?;
            *idx += 1;
        }
        return Ok(());
    }
    if !is_known_long_flag(s, CP_KNOWN_LONG_FLAGS) {
        return Err(Decision::deny(format!(
            "unknown cp option '{s}' is denied (fail-closed)"
        )));
    }
    Ok(())
}

fn check_cp(args: &[EvaluatedWord], state: &EvalState<'_>, engine: &PolicyEngine) -> Decision {
    let mut flags = CpFlags::default();
    let mut positionals = Vec::new();
    let mut after_dash = false;
    let mut idx = 0;

    while idx < args.len() {
        let s = args[idx].literal.as_str();
        if !after_dash {
            if matches!(s, "-" | "--")
                && let Err(deny) = reject_dynamic_flag(&args[idx], "cp")
            {
                return deny;
            }
            if s == "--" {
                after_dash = true;
                idx += 1;
                continue;
            }
            if s.starts_with("--") {
                if let Err(deny) = parse_cp_long_flag(args, &mut idx, &mut flags) {
                    return deny;
                }
                idx += 1;
                continue;
            }
            if s.starts_with('-') && s.len() > 1 {
                match parse_cp_short_flags(args, &mut idx, &mut flags) {
                    Ok(Some(dir)) => flags.target_dir = Some(dir),
                    Ok(None) => {}
                    Err(deny) => return deny,
                }
                idx += 1;
                continue;
            }
        }
        positionals.push(s);
        idx += 1;
    }

    eval_cp_targets(&positionals, &flags, state, engine)
}

fn eval_cp_targets(
    positionals: &[&str],
    flags: &CpFlags<'_>,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let (sources, dest) = split_sources_and_dest(positionals, flags.target_dir);
    let mut verdict = Decision::allow();

    if flags.is_hardlink {
        let src_op = if flags.is_recursive {
            PathOp::DestructiveOrMove
        } else {
            PathOp::Write
        };
        verdict = strictest(
            verdict,
            check_path_slice(sources, src_op, true, state, engine),
        );
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    }

    if let Some(d_path) = dest {
        verdict = strictest(
            verdict,
            check_copy_like_dest(
                sources,
                d_path,
                PathOp::Write,
                flags.is_hardlink,
                state,
                engine,
            ),
        );
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
        if flags.is_recursive {
            verdict = strictest(
                verdict,
                check_shell_path_target(
                    d_path,
                    PathOp::DestructiveOrMove,
                    flags.is_hardlink,
                    &state.cwd,
                    state.cwd_unknown,
                    state.ctx,
                    engine,
                ),
            );
        }
    }
    verdict
}

fn parse_cp_short_flags<'a>(
    args: &'a [EvaluatedWord],
    idx: &mut usize,
    flags: &mut CpFlags<'a>,
) -> Result<Option<&'a str>, Decision> {
    reject_dynamic_flag(&args[*idx], "cp")?;
    let cluster = &args[*idx].literal[1..];
    for (pos, ch) in cluster.char_indices() {
        let rest = &cluster[pos + ch.len_utf8()..];
        match ch {
            'l' => flags.is_hardlink = true,
            'r' | 'R' | 'a' => flags.is_recursive = true,
            't' => {
                return if rest.is_empty() {
                    *idx += 1;
                    if let Some(dir_w) = args.get(*idx) {
                        reject_dynamic_flag(dir_w, "cp")?;
                        Ok(Some(dir_w.literal.as_str()))
                    } else {
                        Ok(None)
                    }
                } else {
                    Ok(Some(rest))
                };
            }
            'S' => {
                if rest.is_empty() {
                    *idx += 1;
                }
                return Ok(None);
            }
            _ => {}
        }
    }
    Ok(None)
}

#[derive(Default)]
struct SedState<'a> {
    in_place: bool,
    has_explicit_script: bool,
    has_external_script_file: bool,
    scripts: Vec<&'a str>,
}

fn check_sed(args: &[EvaluatedWord], state: &EvalState<'_>, engine: &PolicyEngine) -> Decision {
    let mut sed = SedState::default();
    let mut positionals = Vec::new();
    let mut after_dash = false;
    let mut idx = 0;

    while idx < args.len() {
        let s = args[idx].literal.as_str();
        if !after_dash {
            if matches!(s, "-" | "--")
                && let Err(deny) = reject_dynamic_flag(&args[idx], "sed")
            {
                return deny;
            }
            if s == "--" {
                after_dash = true;
                idx += 1;
                continue;
            }
            if s.starts_with("--") {
                if let Err(deny) = parse_sed_long_flag(args, &mut idx, &mut sed) {
                    return deny;
                }
                idx += 1;
                continue;
            }
            if s.starts_with('-') && s.len() > 1 {
                if let Err(deny) = parse_sed_short_flags(args, &mut idx, &mut sed) {
                    return deny;
                }
                idx += 1;
                continue;
            }
        }
        positionals.push(s);
        idx += 1;
    }

    if !sed.has_explicit_script
        && let Some(&first_script) = positionals.first()
    {
        sed.scripts.push(first_script);
        if sed.in_place
            && let Some(&second) = positionals.get(1)
            && (first_script.is_empty()
                || (positionals.len() >= 3 && looks_like_bsd_sed_backup_suffix(first_script)))
        {
            sed.scripts.push(second);
        }
    }

    let mut verdict = Decision::allow();
    for script in &sed.scripts {
        verdict = strictest(verdict, check_sed_script(script, state, engine));
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    }

    if sed.has_external_script_file {
        verdict = strictest(
            verdict,
            engine.perimeter_1b_decision("sed external script file (-f/--file) requires approval"),
        );
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    }

    if sed.in_place {
        let files = if sed.has_explicit_script {
            &positionals[..]
        } else {
            positionals.get(1..).unwrap_or(&[])
        };
        verdict = strictest(
            verdict,
            check_path_slice(files, PathOp::Write, false, state, engine),
        );
    }
    verdict
}

fn parse_sed_long_flag<'a>(
    args: &'a [EvaluatedWord],
    idx: &mut usize,
    sed: &mut SedState<'a>,
) -> Result<(), Decision> {
    let s = args[*idx].literal.as_str();
    if matches_long_flag(s, "--in-place", "--i") {
        reject_dynamic_flag(&args[*idx], "sed")?;
        sed.in_place = true;
        return Ok(());
    }
    if let Some(expr) = split_long_flag_eq(s, "--expression", "--e") {
        sed.has_explicit_script = true;
        sed.scripts.push(expr);
        return Ok(());
    }
    if !s.contains('=') && matches_long_flag(s, "--expression", "--e") {
        reject_dynamic_flag(&args[*idx], "sed")?;
        sed.has_explicit_script = true;
        *idx += 1;
        if let Some(expr) = args.get(*idx) {
            sed.scripts.push(expr.literal.as_str());
        }
        return Ok(());
    }
    if matches_long_flag(s, "--file", "--fi") {
        sed.has_explicit_script = true;
        sed.has_external_script_file = true;
        let flag_dyn = args[*idx].has_dynamic;
        if let Some((_, val)) = s.split_once('=') {
            if flag_dyn || val.is_empty() {
                return Err(Decision::deny(
                    "dynamic or empty sed '--file' script path is denied (fail-closed)",
                ));
            }
        } else {
            *idx += 1;
            if flag_dyn || args.get(*idx).is_none_or(|w| w.has_dynamic) {
                return Err(Decision::deny(
                    "dynamic or missing sed '--file' script path is denied (fail-closed)",
                ));
            }
        }
        return Ok(());
    }
    if matches_long_flag(s, "--line-length", "--l") {
        if !s.contains('=') {
            reject_dynamic_flag(&args[*idx], "sed")?;
            *idx += 1;
        }
        return Ok(());
    }
    if !is_known_long_flag(s, SED_KNOWN_LONG_FLAGS) {
        return Err(Decision::deny(format!(
            "unknown sed option '{s}' is denied (fail-closed)"
        )));
    }
    Ok(())
}

fn looks_like_bsd_sed_backup_suffix(s: &str) -> bool {
    s.is_empty()
        || (!s.contains('/')
            && !s.contains(';')
            && !s.contains(char::is_whitespace)
            && (s.starts_with('.')
                || s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')))
}

fn parse_sed_short_flags<'a>(
    args: &'a [EvaluatedWord],
    idx: &mut usize,
    sed: &mut SedState<'a>,
) -> Result<(), Decision> {
    reject_dynamic_flag(&args[*idx], "sed")?;
    let cluster = &args[*idx].literal[1..];
    for (pos, ch) in cluster.char_indices() {
        let rest = &cluster[pos + ch.len_utf8()..];
        match ch {
            'e' => {
                sed.has_explicit_script = true;
                if rest.is_empty() {
                    *idx += 1;
                    if let Some(expr) = args.get(*idx) {
                        sed.scripts.push(expr.literal.as_str());
                    }
                } else {
                    sed.scripts.push(rest);
                }
                return Ok(());
            }
            'f' => {
                sed.has_explicit_script = true;
                sed.has_external_script_file = true;
                if rest.is_empty() {
                    *idx += 1;
                    if args.get(*idx).is_none_or(|w| w.has_dynamic) {
                        return Err(Decision::deny(
                            "dynamic or missing sed '-f' script path is denied (fail-closed)",
                        ));
                    }
                }
                return Ok(());
            }
            'i' => {
                sed.in_place = true;
                return Ok(());
            }
            'l' => {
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

/// Scans a `sed` script for file-writing (`w`/`W`/`s///w`) and shell-execution (`e`/`s///e`) commands.
fn check_sed_script(script: &str, state: &EvalState<'_>, engine: &PolicyEngine) -> Decision {
    let bytes = script.as_bytes();
    let mut i = 0;
    let mut verdict = Decision::allow();

    while i < bytes.len() {
        skip_sed_separators(bytes, &mut i);
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'#' {
            skip_to_newline(bytes, &mut i);
            continue;
        }
        skip_sed_addresses(bytes, &mut i);
        if i >= bytes.len() {
            break;
        }
        let step = eval_sed_command(script, bytes, &mut i, state, engine);
        verdict = strictest(verdict, step);
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    }
    verdict
}

fn eval_sed_command(
    script: &str,
    bytes: &[u8],
    i: &mut usize,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let cmd = bytes[*i];
    *i += 1;
    match cmd {
        b'w' | b'W' => {
            let path = take_rest_of_line(script, bytes, i).trim();
            if path.is_empty() {
                Decision::allow()
            } else {
                check_shell_path_target(
                    path,
                    PathOp::Write,
                    false,
                    &state.cwd,
                    state.cwd_unknown,
                    state.ctx,
                    engine,
                )
            }
        }
        b'e' => {
            let cmd_text = take_rest_of_line(script, bytes, i).trim();
            if cmd_text.is_empty() {
                Decision::deny("bare 'sed e' executes pattern space in shell (fail-closed)")
            } else {
                eval_nested_shell(cmd_text, state, engine)
            }
        }
        b's' => check_sed_substitute(script, bytes, i, state, engine),
        b'y' => {
            if let Some(&delim) = bytes.get(*i)
                && delim != b'\n'
            {
                *i += 1;
                skip_sed_delimited(bytes, i, delim, false);
                skip_sed_delimited(bytes, i, delim, false);
            }
            Decision::allow()
        }
        b'a' | b'i' | b'c' => {
            skip_to_newline(bytes, i);
            Decision::allow()
        }
        b':' | b'b' | b't' | b'T' | b'r' | b'R' => {
            while *i < bytes.len() && bytes[*i] != b'\n' && bytes[*i] != b';' {
                *i += 1;
            }
            Decision::allow()
        }
        _ => Decision::allow(),
    }
}

fn check_sed_substitute(
    script: &str,
    bytes: &[u8],
    i: &mut usize,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let Some(&delim) = bytes.get(*i) else {
        return Decision::allow();
    };
    if delim == b'\n' {
        return Decision::allow();
    }
    *i += 1;
    skip_sed_delimited(bytes, i, delim, true);
    skip_sed_delimited(bytes, i, delim, false);

    while *i < bytes.len() {
        match bytes[*i] {
            b'\n' | b';' | b'}' => break,
            b'e' => {
                *i += 1;
                return Decision::deny(
                    "sed 's///e' executes replacement output in shell (fail-closed)",
                );
            }
            b'w' | b'W' => {
                *i += 1;
                let path = take_rest_of_line(script, bytes, i).trim();
                if !path.is_empty() {
                    return check_shell_path_target(
                        path,
                        PathOp::Write,
                        false,
                        &state.cwd,
                        state.cwd_unknown,
                        state.ctx,
                        engine,
                    );
                }
                break;
            }
            _ => *i += 1,
        }
    }
    Decision::allow()
}

fn skip_sed_separators(bytes: &[u8], i: &mut usize) {
    while *i < bytes.len() && matches!(bytes[*i], b' ' | b'\t' | b'\r' | b'\n' | b';' | b'{' | b'}')
    {
        *i += 1;
    }
}

fn skip_sed_addresses(bytes: &[u8], i: &mut usize) {
    loop {
        while *i < bytes.len() && matches!(bytes[*i], b' ' | b'\t') {
            *i += 1;
        }
        let Some(&b) = bytes.get(*i) else {
            return;
        };
        if b.is_ascii_digit() || matches!(b, b'$' | b',' | b'+' | b'~' | b'!') {
            *i += 1;
        } else if b == b'/' {
            *i += 1;
            skip_sed_delimited(bytes, i, b'/', true);
        } else if b == b'\\' {
            *i += 1;
            if let Some(&delim) = bytes.get(*i) {
                *i += 1;
                skip_sed_delimited(bytes, i, delim, true);
            }
        } else {
            return;
        }
    }
}

fn skip_sed_delimited(bytes: &[u8], i: &mut usize, delim: u8, allow_char_class: bool) {
    while *i < bytes.len() {
        let b = bytes[*i];
        if b == b'\\' {
            *i = (*i + 2).min(bytes.len());
            continue;
        }
        if b == delim || b == b'\n' {
            *i += 1;
            break;
        }
        if allow_char_class && b == b'[' {
            skip_sed_char_class(bytes, i);
            continue;
        }
        *i += 1;
    }
}

fn skip_sed_char_class(bytes: &[u8], i: &mut usize) {
    *i += 1;
    if bytes.get(*i) == Some(&b'^') {
        *i += 1;
    }
    if bytes.get(*i) == Some(&b']') {
        *i += 1;
    }
    while *i < bytes.len() {
        let b = bytes[*i];
        if b == b'\n' {
            break;
        }
        if b == b'['
            && let Some(&kind @ (b':' | b'.' | b'=')) = bytes.get(*i + 1)
        {
            *i += 2;
            while *i + 1 < bytes.len() && bytes[*i] != b'\n' {
                if bytes[*i] == kind && bytes[*i + 1] == b']' {
                    *i += 2;
                    break;
                }
                *i += 1;
            }
            continue;
        }
        *i += 1;
        if b == b']' {
            break;
        }
    }
}

fn skip_to_newline(bytes: &[u8], i: &mut usize) {
    while *i < bytes.len() && bytes[*i] != b'\n' {
        *i += 1;
    }
}

fn take_rest_of_line<'a>(script: &'a str, bytes: &[u8], i: &mut usize) -> &'a str {
    let start = *i;
    skip_to_newline(bytes, i);
    script.get(start..*i).unwrap_or("")
}

fn is_awk_inplace_value(val: &str) -> bool {
    let base = cmd_basename(val);
    base.eq_ignore_ascii_case("inplace") || base.eq_ignore_ascii_case("inplace.awk")
}

#[derive(Default)]
struct AwkState<'a> {
    in_place: bool,
    has_explicit_script: bool,
    has_external_script_file: bool,
    scripts: Vec<&'a str>,
    assign_values: Vec<&'a str>,
}

fn check_awk(args: &[EvaluatedWord], state: &EvalState<'_>, engine: &PolicyEngine) -> Decision {
    let mut awk = AwkState::default();
    let mut positionals = Vec::new();
    let mut idx = 0;

    while idx < args.len() {
        let s = args[idx].literal.as_str();
        if matches!(s, "-" | "--")
            && let Err(deny) = reject_dynamic_flag(&args[idx], "awk")
        {
            return deny;
        }
        if s == "--" {
            positionals.extend(
                args.get(idx + 1..)
                    .unwrap_or(&[])
                    .iter()
                    .map(|w| w.literal.as_str()),
            );
            break;
        }
        if s.starts_with("--") {
            if let Err(deny) = parse_awk_long_flag(args, &mut idx, &mut awk) {
                return deny;
            }
            idx += 1;
            continue;
        }
        if s.starts_with('-') && s.len() > 1 {
            if let Err(deny) = parse_awk_short_flags(args, &mut idx, &mut awk) {
                return deny;
            }
            idx += 1;
            continue;
        }
        positionals.push(s);
        idx += 1;
    }

    if !awk.has_explicit_script
        && let Some(&first_script) = positionals.first()
    {
        awk.scripts.push(first_script);
    }

    eval_awk_parsed(&mut awk, &positionals, state, engine)
}

fn eval_awk_parsed(
    awk: &mut AwkState<'_>,
    positionals: &[&str],
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut verdict = Decision::allow();
    let mut has_output_redirect = false;
    for script in &awk.scripts {
        let (d, script_inplace, script_load, script_redir) =
            check_awk_script(script, state, engine);
        awk.in_place |= script_inplace;
        has_output_redirect |= script_redir;
        if script_load {
            return Decision::deny("awk dynamic extension loading (@load) is denied (Level 1)");
        }
        verdict = strictest(verdict, d);
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    }

    if awk.has_external_script_file {
        verdict = strictest(
            verdict,
            engine.perimeter_1b_decision(
                "awk external script file (-f/--file/-E/--exec) requires approval",
            ),
        );
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    }

    let files = if awk.has_explicit_script {
        positionals
    } else {
        positionals.get(1..).unwrap_or(&[])
    };

    if awk.in_place || has_output_redirect {
        for val in awk.assign_values.iter().chain(files.iter()) {
            let target = val.split_once('=').map_or(*val, |(_, v)| v);
            verdict = strictest(
                verdict,
                check_path_slice(&[target], PathOp::Write, false, state, engine),
            );
            if verdict.kind() == DecisionKind::Deny {
                return verdict;
            }
        }
    }
    verdict
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct AwkScanMode {
    case_allows_regex: bool,
    char_class_backslash_escape: bool,
}

#[derive(Default)]
struct AwkScanAmbiguity {
    saw_case_slash: bool,
    saw_char_class_backslash: bool,
}

fn check_awk_script(
    script: &str,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> (Decision, bool, bool, bool) {
    let (has_inplace, has_load, has_redir) = scan_awk_directives_and_redirects(script);
    let mut verdict = scan_code_for_paths(script, state, engine, ScanMode::Full);
    if verdict.kind() == DecisionKind::Deny {
        return (verdict, has_inplace, has_load, has_redir);
    }
    let mut visited = [false; 4];
    let mut amb = AwkScanAmbiguity::default();
    let mut next_idx: Option<usize> = Some(0);
    while let Some(idx) = next_idx {
        visited[idx] = true;
        let mode = AwkScanMode {
            case_allows_regex: (idx & 1) != 0,
            char_class_backslash_escape: (idx & 2) == 0,
        };
        let (d, pass_amb) = scan_awk_exec_constructs(script, mode, state, engine);
        verdict = strictest(verdict, d);
        if verdict.kind() == DecisionKind::Deny {
            return (verdict, has_inplace, has_load, has_redir);
        }
        amb.saw_case_slash |= pass_amb.saw_case_slash;
        amb.saw_char_class_backslash |= pass_amb.saw_char_class_backslash;
        next_idx = (0..4).find(|&m| {
            !visited[m]
                && ((m & 1) == 0 || amb.saw_case_slash)
                && ((m & 2) == 0 || amb.saw_char_class_backslash)
        });
    }
    (verdict, has_inplace, has_load, has_redir)
}

fn scan_awk_directives_and_redirects(script: &str) -> (bool, bool, bool) {
    let bytes = script.as_bytes();
    let mut has_inplace = false;
    let mut has_load = false;
    let mut has_redir = false;
    let mut in_print = false;
    let mut paren_depth: usize = 0;
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b'"' => i = skip_awk_string(bytes, i),
            b'#' => skip_to_newline(bytes, &mut i),
            b';' | b'\n' | b'{' | b'}' => {
                in_print = false;
                paren_depth = 0;
                i += 1;
            }
            b'(' => {
                paren_depth += 1;
                i += 1;
            }
            b')' => {
                paren_depth = paren_depth.saturating_sub(1);
                i += 1;
            }
            b'@' => {
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                    i += 1;
                }
                let directive = script.get(start..i).unwrap_or("");
                if directive == "load" {
                    has_load = true;
                } else if directive == "include" {
                    let after = script.get(i..).unwrap_or("").trim_start();
                    if let Some((inc, _)) = parse_awk_quoted_string(after, 0)
                        && is_awk_inplace_value(&inc)
                    {
                        has_inplace = true;
                    }
                }
            }
            b'>' => {
                if bytes.get(i + 1) == Some(&b'>') {
                    has_redir = true;
                    i += 2;
                } else {
                    if in_print && paren_depth == 0 {
                        has_redir = true;
                    }
                    i += 1;
                }
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let ident = script.get(start..i).unwrap_or("");
                if matches!(ident, "print" | "printf") {
                    in_print = true;
                }
            }
            _ => i += 1,
        }
    }
    (has_inplace, has_load, has_redir)
}

fn awk_line_cont_len(bytes: &[u8], i: usize) -> usize {
    if bytes.get(i) != Some(&b'\\') {
        return 0;
    }
    if bytes.get(i + 1) == Some(&b'\n') {
        2
    } else if bytes.get(i + 1) == Some(&b'\r') && bytes.get(i + 2) == Some(&b'\n') {
        3
    } else {
        0
    }
}

fn skip_awk_ws_and_line_cont(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
        } else {
            let cont = awk_line_cont_len(bytes, i);
            if cont > 0 {
                i += cont;
            } else {
                break;
            }
        }
    }
    i
}

#[derive(Default)]
struct AwkCursor<'a> {
    prev_non_ws: Option<u8>,
    prev_ident: Option<&'a str>,
    prev_was_control_paren: bool,
    paren_stack: Vec<bool>,
}

impl AwkCursor<'_> {
    fn set_token(&mut self, b: u8) {
        self.prev_non_ws = Some(b);
        self.prev_ident = None;
        self.prev_was_control_paren = false;
    }
}

fn step_awk_slash(
    bytes: &[u8],
    i: usize,
    cur: &AwkCursor<'_>,
    mode: AwkScanMode,
    amb: &mut AwkScanAmbiguity,
) -> (usize, u8) {
    amb.saw_case_slash |= cur.prev_ident == Some("case");
    if awk_slash_starts_regex(
        cur.prev_non_ws,
        cur.prev_ident,
        cur.prev_was_control_paren,
        mode,
    ) {
        let (next_i, saw_bs) = skip_awk_regex(bytes, i, mode.char_class_backslash_escape);
        amb.saw_char_class_backslash |= saw_bs;
        let ended_nl = next_i > i && bytes.get(next_i - 1) == Some(&b'\n');
        return (next_i, if ended_nl { b'\n' } else { b'0' });
    }
    (i + 1, b'/')
}

fn scan_awk_exec_constructs(
    script: &str,
    mode: AwkScanMode,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> (Decision, AwkScanAmbiguity) {
    let bytes = script.as_bytes();
    let mut i = 0;
    let mut cur = AwkCursor::default();
    let mut amb = AwkScanAmbiguity::default();
    let mut verdict = Decision::allow();

    while i < bytes.len() {
        let cont = awk_line_cont_len(bytes, i);
        if cont > 0 {
            i += cont;
            continue;
        }
        let b = bytes[i];
        match b {
            b'"' => {
                i = skip_awk_string(bytes, i);
                cur.set_token(b'"');
            }
            b'\n' | b'#' => {
                if b == b'#' {
                    skip_to_newline(bytes, &mut i);
                }
                if bytes.get(i) == Some(&b'\n') {
                    cur.set_token(b'\n');
                    i += 1;
                }
            }
            b'(' => {
                cur.paren_stack
                    .push(matches!(cur.prev_ident, Some("if" | "while" | "for")));
                cur.set_token(b'(');
                i += 1;
            }
            b')' => {
                cur.prev_was_control_paren = cur.paren_stack.pop().unwrap_or(false);
                cur.prev_non_ws = Some(b')');
                cur.prev_ident = None;
                i += 1;
            }
            b'/' => {
                let (next_i, new_prev) = step_awk_slash(bytes, i, &cur, mode, &mut amb);
                cur.set_token(new_prev);
                i = next_i;
            }
            b'|' => {
                let (d, next_i) = step_awk_pipe(script, bytes, i, state, engine);
                verdict = strictest(verdict, d);
                if verdict.kind() == DecisionKind::Deny {
                    return (verdict, amb);
                }
                cur.set_token(b'|');
                i = next_i;
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let (d, next_i, new_prev, new_ident) =
                    step_awk_ident(script, bytes, i, state, engine);
                verdict = strictest(verdict, d);
                if verdict.kind() == DecisionKind::Deny {
                    return (verdict, amb);
                }
                cur.prev_non_ws = Some(new_prev);
                cur.prev_ident = new_ident;
                cur.prev_was_control_paren = false;
                i = next_i;
            }
            b'+' | b'-' if bytes.get(i + 1) == Some(&b) => {
                cur.set_token(b'0');
                i += 2;
            }
            _ => {
                if !b.is_ascii_whitespace() {
                    cur.set_token(b);
                }
                i += 1;
            }
        }
    }
    (verdict, amb)
}

fn step_awk_pipe(
    script: &str,
    bytes: &[u8],
    i: usize,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> (Decision, usize) {
    if bytes.get(i + 1) == Some(&b'|') {
        return (Decision::allow(), i + 2);
    }
    let rhs_start = if bytes.get(i + 1) == Some(&b'&') {
        i + 2
    } else {
        i + 1
    };
    (
        check_awk_pipe_rhs(script, rhs_start, state, engine),
        rhs_start,
    )
}

fn step_awk_ident<'a>(
    script: &'a str,
    bytes: &[u8],
    mut i: usize,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> (Decision, usize, u8, Option<&'a str>) {
    let ident_start = i;
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
        i += 1;
    }
    let ident = &script[ident_start..i];
    if ident == "system"
        && let Some((d, next_i)) = try_check_awk_system(script, i, state, engine)
    {
        return (d, next_i, b'0', None);
    }
    (Decision::allow(), i, bytes[i - 1], Some(ident))
}

fn awk_slash_starts_regex(
    prev: Option<u8>,
    prev_ident: Option<&str>,
    prev_was_control_paren: bool,
    mode: AwkScanMode,
) -> bool {
    if (mode.case_allows_regex && prev_ident == Some("case"))
        || (prev == Some(b')') && prev_was_control_paren)
    {
        return true;
    }
    if matches!(
        prev_ident,
        Some("print" | "printf" | "return" | "else" | "do" | "exit" | "delete" | "in")
    ) {
        return true;
    }
    matches!(
        prev,
        None | Some(
            b'(' | b'{'
                | b'}'
                | b'['
                | b';'
                | b','
                | b'!'
                | b'~'
                | b'='
                | b'&'
                | b'|'
                | b'?'
                | b':'
                | b'\n'
                | b'+'
                | b'-'
                | b'*'
                | b'/'
                | b'%'
                | b'^'
                | b'@'
                | b'$'
                | b'<'
                | b'>'
        )
    )
}

fn skip_awk_string(bytes: &[u8], mut i: usize) -> usize {
    i += 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        let done = bytes[i] == b'"';
        i += 1;
        if done {
            break;
        }
    }
    i
}

fn skip_awk_regex(bytes: &[u8], mut i: usize, char_class_backslash_escape: bool) -> (usize, bool) {
    let mut saw_char_class_backslash = false;
    i += 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if bytes[i] == b'[' {
            saw_char_class_backslash |=
                skip_awk_char_class(bytes, &mut i, char_class_backslash_escape);
            continue;
        }
        let done = bytes[i] == b'/' || bytes[i] == b'\n';
        i += 1;
        if done {
            break;
        }
    }
    (i, saw_char_class_backslash)
}

fn skip_awk_char_class(bytes: &[u8], i: &mut usize, backslash_escape: bool) -> bool {
    let mut saw_backslash = false;
    *i += 1;
    if bytes.get(*i) == Some(&b'^') {
        *i += 1;
    }
    if bytes.get(*i) == Some(&b']') {
        *i += 1;
    }
    while *i < bytes.len() {
        let b = bytes[*i];
        if b == b'\n' {
            break;
        }
        if b == b'\\' {
            saw_backslash = true;
            if backslash_escape && bytes.get(*i + 1) != Some(&b'\n') {
                *i = (*i + 2).min(bytes.len());
                continue;
            }
        }
        if b == b'['
            && let Some(&kind @ (b':' | b'.' | b'=')) = bytes.get(*i + 1)
        {
            *i += 2;
            while *i + 1 < bytes.len() && bytes[*i] != b'\n' {
                if bytes[*i] == kind && bytes[*i + 1] == b']' {
                    *i += 2;
                    break;
                }
                *i += 1;
            }
            continue;
        }
        *i += 1;
        if b == b']' {
            break;
        }
    }
    saw_backslash
}

fn parse_awk_quoted_string(script: &str, start: usize) -> Option<(String, usize)> {
    let bytes = script.as_bytes();
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let mut out = String::new();
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 1;
            let esc = *bytes.get(i)?;
            match esc {
                b'n' => out.push('\n'),
                b't' => out.push('\t'),
                b'r' => out.push('\r'),
                b'\\' => out.push('\\'),
                b'"' => out.push('"'),
                _ => return None,
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'"' {
            return Some((out, i + 1));
        }
        let ch = script[i..].chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    None
}

fn try_check_awk_system(
    script: &str,
    after_name: usize,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Option<(Decision, usize)> {
    let bytes = script.as_bytes();
    let mut i = skip_awk_ws_and_line_cont(bytes, after_name);
    if bytes.get(i) != Some(&b'(') {
        return None;
    }
    let arg_start = i + 1;
    let mut depth = 1usize;
    i = arg_start;
    while i < bytes.len() && depth > 0 {
        match bytes[i] {
            b'"' => i = skip_awk_string(bytes, i),
            b'(' => {
                depth += 1;
                i += 1;
            }
            b')' => {
                depth -= 1;
                i += 1;
            }
            _ => i += 1,
        }
    }
    if depth != 0 {
        return Some((
            Decision::deny("unterminated awk system() call is denied (fail-closed)"),
            i,
        ));
    }
    let inner = script[arg_start..i - 1].trim();
    if let Some((cmd_str, end)) = parse_awk_quoted_string(inner, 0)
        && inner[end..].trim().is_empty()
    {
        return Some((eval_nested_shell(&cmd_str, state, engine), i));
    }
    Some((
        Decision::deny("dynamic awk system() call is denied (fail-closed)"),
        i,
    ))
}

fn check_awk_pipe_rhs(
    script: &str,
    rhs_start: usize,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let rest = script.get(rhs_start..).unwrap_or("").trim_start();
    if let Some((cmd_str, end)) = parse_awk_quoted_string(rest, 0) {
        let trailing = rest[end..].trim_start();
        let is_simple_rhs = trailing.is_empty()
            || matches!(
                trailing.as_bytes().first(),
                Some(b';' | b'\n' | b'}' | b')')
            );
        if is_simple_rhs {
            return eval_nested_shell_with_opaque_pipe(&cmd_str, state, engine);
        }
    }
    Decision::deny("awk pipe to dynamic command is denied (fail-closed)")
}

fn parse_awk_long_flag<'a>(
    args: &'a [EvaluatedWord],
    idx: &mut usize,
    awk: &mut AwkState<'a>,
) -> Result<(), Decision> {
    let s = args[*idx].literal.as_str();
    if let Some(val) = split_long_flag_eq(s, "--include", "--i") {
        reject_dynamic_flag(&args[*idx], "awk")?;
        if is_awk_inplace_value(val) {
            awk.in_place = true;
        }
        return Ok(());
    }
    if !s.contains('=') && matches_long_flag(s, "--include", "--i") {
        reject_dynamic_flag(&args[*idx], "awk")?;
        *idx += 1;
        if let Some(next) = args.get(*idx) {
            reject_dynamic_flag(next, "awk")?;
            if is_awk_inplace_value(&next.literal) {
                awk.in_place = true;
            }
        }
        return Ok(());
    }
    if let Some(src) = split_long_flag_eq(s, "--source", "--so") {
        awk.has_explicit_script = true;
        awk.scripts.push(src);
        return Ok(());
    }
    if !s.contains('=') && matches_long_flag(s, "--source", "--so") {
        reject_dynamic_flag(&args[*idx], "awk")?;
        awk.has_explicit_script = true;
        *idx += 1;
        if let Some(src) = args.get(*idx) {
            awk.scripts.push(src.literal.as_str());
        }
        return Ok(());
    }
    if matches_long_flag(s, "--file", "--fil") || matches_long_flag(s, "--exec", "--e") {
        return parse_awk_file_or_exec_long_flag(args, idx, awk);
    }
    if matches_long_flag(s, "--assign", "--a") {
        if let Some((_, val)) = s.split_once('=') {
            awk.assign_values.push(val);
        } else {
            reject_dynamic_flag(&args[*idx], "awk")?;
            *idx += 1;
            if let Some(next) = args.get(*idx) {
                awk.assign_values.push(next.literal.as_str());
            }
        }
        return Ok(());
    }
    if matches_long_flag(s, "--load", "--lo") {
        return Err(Decision::deny(
            "awk dynamic extension loading (-l/--load/@load) is denied (Level 1)",
        ));
    }
    if matches_long_flag(s, "--field-separator", "--fie") {
        if !s.contains('=') {
            reject_dynamic_flag(&args[*idx], "awk")?;
            *idx += 1;
        }
        return Ok(());
    }
    if !is_known_long_flag(s, AWK_KNOWN_LONG_FLAGS) {
        return Err(Decision::deny(format!(
            "unknown awk option '{s}' is denied (fail-closed)"
        )));
    }
    Ok(())
}

fn parse_awk_file_or_exec_long_flag<'a>(
    args: &'a [EvaluatedWord],
    idx: &mut usize,
    awk: &mut AwkState<'a>,
) -> Result<(), Decision> {
    let s = args[*idx].literal.as_str();
    awk.has_explicit_script = true;
    awk.has_external_script_file = true;
    let flag_dyn = args[*idx].has_dynamic;
    if let Some((_, val)) = s.split_once('=') {
        if flag_dyn || val.is_empty() {
            return Err(Decision::deny(
                "dynamic or empty awk script file path is denied (fail-closed)",
            ));
        }
        if matches_long_flag(s, "--exec", "--e") {
            awk.scripts.push(val);
        }
    } else {
        *idx += 1;
        let Some(next) = args.get(*idx) else {
            return Err(Decision::deny(
                "missing awk script file path is denied (fail-closed)",
            ));
        };
        if flag_dyn || next.has_dynamic {
            return Err(Decision::deny(
                "dynamic awk script file path is denied (fail-closed)",
            ));
        }
        if matches_long_flag(s, "--exec", "--e") {
            awk.scripts.push(next.literal.as_str());
        }
    }
    Ok(())
}

fn parse_awk_w_option<'a>(
    val: &'a str,
    has_dynamic: bool,
    awk: &mut AwkState<'a>,
) -> Result<(), Decision> {
    if has_dynamic || val.is_empty() {
        return Err(Decision::deny(
            "dynamic or empty awk '-W' option is denied (fail-closed)",
        ));
    }
    let long_form = format!("--{val}");
    let s = long_form.as_str();
    if let Some(inc) = split_long_flag_eq(s, "--include", "--i") {
        if is_awk_inplace_value(inc) {
            awk.in_place = true;
        }
        return Ok(());
    }
    if split_long_flag_eq(s, "--source", "--so").is_some() {
        awk.has_explicit_script = true;
        if let Some((_, src)) = val.split_once('=') {
            awk.scripts.push(src);
        }
        return Ok(());
    }
    if matches_long_flag(s, "--file", "--fil") || matches_long_flag(s, "--exec", "--e") {
        awk.has_explicit_script = true;
        awk.has_external_script_file = true;
        if matches_long_flag(s, "--exec", "--e")
            && let Some((_, exec_val)) = val.split_once('=')
        {
            awk.scripts.push(exec_val);
        }
        return Ok(());
    }
    if matches_long_flag(s, "--source", "--so") {
        return Err(Decision::deny(format!(
            "awk '-W {val}' requires '=value' (fail-closed)"
        )));
    }
    if matches_long_flag(s, "--assign", "--a") {
        if let Some((_, assign_val)) = val.split_once('=') {
            awk.assign_values.push(assign_val);
        }
        return Ok(());
    }
    if matches_long_flag(s, "--load", "--lo") {
        return Err(Decision::deny(
            "awk dynamic extension loading (-l/--load/@load) is denied (Level 1)",
        ));
    }
    if matches_long_flag(s, "--field-separator", "--fie")
        || is_known_long_flag(s, AWK_KNOWN_LONG_FLAGS)
    {
        return Ok(());
    }
    Err(Decision::deny(format!(
        "unknown awk '-W {val}' option is denied (fail-closed)"
    )))
}

fn parse_awk_short_flags<'a>(
    args: &'a [EvaluatedWord],
    idx: &mut usize,
    awk: &mut AwkState<'a>,
) -> Result<(), Decision> {
    reject_dynamic_flag(&args[*idx], "awk")?;
    let cluster = &args[*idx].literal[1..];
    for (pos, ch) in cluster.char_indices() {
        let rest = &cluster[pos + ch.len_utf8()..];
        match ch {
            'i' => {
                let val = take_awk_short_val(args, idx, rest, true)?;
                if is_awk_inplace_value(val) {
                    awk.in_place = true;
                }
                return Ok(());
            }
            'e' => {
                awk.has_explicit_script = true;
                let src = take_awk_short_val(args, idx, rest, false)?;
                if !src.is_empty() {
                    awk.scripts.push(src);
                }
                return Ok(());
            }
            'f' | 'E' => {
                awk.has_explicit_script = true;
                awk.has_external_script_file = true;
                if rest.is_empty() {
                    *idx += 1;
                    if args.get(*idx).is_none_or(|w| w.has_dynamic) {
                        return Err(Decision::deny(format!(
                            "dynamic or missing awk '-{ch}' script path is denied (fail-closed)"
                        )));
                    }
                }
                return Ok(());
            }
            'W' => {
                let (val, is_dyn) = if rest.is_empty() {
                    *idx += 1;
                    args.get(*idx)
                        .map_or(("", false), |w| (w.literal.as_str(), w.has_dynamic))
                } else {
                    (rest, false)
                };
                return parse_awk_w_option(val, is_dyn, awk);
            }
            'v' => {
                let val = take_awk_short_val(args, idx, rest, false)?;
                if !val.is_empty() {
                    awk.assign_values.push(val);
                }
                return Ok(());
            }
            'l' => {
                return Err(Decision::deny(
                    "awk dynamic extension loading (-l/--load/@load) is denied (Level 1)",
                ));
            }
            'F' => {
                if rest.is_empty() {
                    *idx += 1;
                }
                return Ok(());
            }
            'p' | 'd' | 'o' => {
                return Err(Decision::deny(format!(
                    "awk file-writing option '-{ch}' is denied (fail-closed)"
                )));
            }
            _ => {}
        }
    }
    Ok(())
}

fn take_awk_short_val<'a>(
    args: &'a [EvaluatedWord],
    idx: &mut usize,
    rest: &'a str,
    reject_dyn: bool,
) -> Result<&'a str, Decision> {
    if !rest.is_empty() {
        return Ok(rest);
    }
    *idx += 1;
    let Some(next) = args.get(*idx) else {
        return Ok("");
    };
    if reject_dyn {
        reject_dynamic_flag(next, "awk")?;
    }
    Ok(next.literal.as_str())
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

#[derive(Default)]
struct InstallFlags<'a> {
    is_directory: bool,
    target_dir: Option<&'a str>,
}

fn parse_install_long_flag<'a>(
    args: &'a [EvaluatedWord],
    idx: &mut usize,
    flags: &mut InstallFlags<'a>,
) -> Result<(), Decision> {
    let s = args[*idx].literal.as_str();
    if matches_long_flag(s, "--directory", "--di") {
        reject_dynamic_flag(&args[*idx], "install")?;
        flags.is_directory = true;
        return Ok(());
    }
    if let Some(dir) = split_long_flag_eq(s, "--target-directory", "--t") {
        reject_dynamic_flag(&args[*idx], "install")?;
        flags.target_dir = Some(dir);
        return Ok(());
    }
    if !s.contains('=') && matches_long_flag(s, "--target-directory", "--t") {
        reject_dynamic_flag(&args[*idx], "install")?;
        *idx += 1;
        if let Some(dir_w) = args.get(*idx) {
            reject_dynamic_flag(dir_w, "install")?;
            flags.target_dir = Some(dir_w.literal.as_str());
        }
        return Ok(());
    }
    if matches_long_flag(s, "--mode", "--m")
        || matches_long_flag(s, "--owner", "--o")
        || matches_long_flag(s, "--group", "--g")
        || matches_long_flag(s, "--suffix", "--su")
        || matches_long_flag(s, "--strip-program", "--strip-p")
    {
        if !s.contains('=') {
            reject_dynamic_flag(&args[*idx], "install")?;
            *idx += 1;
        }
        return Ok(());
    }
    if !is_known_long_flag(s, INSTALL_KNOWN_LONG_FLAGS) {
        return Err(Decision::deny(format!(
            "unknown install option '{s}' is denied (fail-closed)"
        )));
    }
    Ok(())
}

fn check_install(args: &[EvaluatedWord], state: &EvalState<'_>, engine: &PolicyEngine) -> Decision {
    let mut flags = InstallFlags::default();
    let mut positionals = Vec::new();
    let mut after_dash = false;
    let mut idx = 0;

    while idx < args.len() {
        let s = args[idx].literal.as_str();
        if !after_dash {
            if matches!(s, "-" | "--")
                && let Err(deny) = reject_dynamic_flag(&args[idx], "install")
            {
                return deny;
            }
            if s == "--" {
                after_dash = true;
                idx += 1;
                continue;
            }
            if s.starts_with("--") {
                if let Err(deny) = parse_install_long_flag(args, &mut idx, &mut flags) {
                    return deny;
                }
                idx += 1;
                continue;
            }
            if s.starts_with('-') && s.len() > 1 {
                match parse_install_short_flags(args, &mut idx, &mut flags) {
                    Ok(Some(dir)) => flags.target_dir = Some(dir),
                    Ok(None) => {}
                    Err(deny) => return deny,
                }
                idx += 1;
                continue;
            }
        }
        positionals.push(s);
        idx += 1;
    }

    if flags.is_directory {
        return check_path_slice(
            &positionals,
            PathOp::DestructiveOrMove,
            false,
            state,
            engine,
        );
    }

    let (sources, dest) = split_sources_and_dest(&positionals, flags.target_dir);
    if let Some(d_path) = dest {
        check_copy_like_dest(sources, d_path, PathOp::Write, false, state, engine)
    } else {
        Decision::allow()
    }
}

fn parse_install_short_flags<'a>(
    args: &'a [EvaluatedWord],
    idx: &mut usize,
    flags: &mut InstallFlags<'a>,
) -> Result<Option<&'a str>, Decision> {
    reject_dynamic_flag(&args[*idx], "install")?;
    let cluster = &args[*idx].literal[1..];
    for (pos, ch) in cluster.char_indices() {
        let rest = &cluster[pos + ch.len_utf8()..];
        match ch {
            'd' => flags.is_directory = true,
            't' => {
                return if rest.is_empty() {
                    *idx += 1;
                    if let Some(dir_w) = args.get(*idx) {
                        reject_dynamic_flag(dir_w, "install")?;
                        Ok(Some(dir_w.literal.as_str()))
                    } else {
                        Ok(None)
                    }
                } else {
                    Ok(Some(rest))
                };
            }
            'm' | 'o' | 'g' | 'S' => {
                if rest.is_empty() {
                    *idx += 1;
                }
                return Ok(None);
            }
            _ => {}
        }
    }
    Ok(None)
}

fn check_truncate(
    args: &[EvaluatedWord],
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut files = Vec::new();
    let mut after_dash = false;
    let mut idx = 0;

    while idx < args.len() {
        let s = args[idx].literal.as_str();
        if !after_dash {
            if matches!(s, "-" | "--")
                && let Err(deny) = reject_dynamic_flag(&args[idx], "truncate")
            {
                return deny;
            }
            if s == "--" {
                after_dash = true;
                idx += 1;
                continue;
            }
            if s.starts_with("--") {
                if let Err(deny) = parse_truncate_long_flag(args, &mut idx) {
                    return deny;
                }
                idx += 1;
                continue;
            }
            if s.starts_with('-') && s.len() > 1 {
                if let Err(deny) = parse_truncate_short_flags(args, &mut idx) {
                    return deny;
                }
                idx += 1;
                continue;
            }
        }
        files.push(s);
        idx += 1;
    }
    check_path_slice(&files, PathOp::Write, false, state, engine)
}

fn parse_truncate_long_flag(args: &[EvaluatedWord], idx: &mut usize) -> Result<(), Decision> {
    let s = args[*idx].literal.as_str();
    reject_dynamic_flag(&args[*idx], "truncate")?;
    if matches_long_flag(s, "--size", "--si") || matches_long_flag(s, "--reference", "--ref") {
        if !s.contains('=') {
            *idx += 1;
        }
        return Ok(());
    }
    if matches_long_flag(s, "--no-create", "--n")
        || matches_long_flag(s, "--io-blocks", "--i")
        || matches_long_flag(s, "--help", "--h")
        || matches_long_flag(s, "--version", "--v")
    {
        return Ok(());
    }
    Err(Decision::deny(format!(
        "unknown truncate option '{s}' is denied (fail-closed)"
    )))
}

fn parse_truncate_short_flags(args: &[EvaluatedWord], idx: &mut usize) -> Result<(), Decision> {
    reject_dynamic_flag(&args[*idx], "truncate")?;
    let cluster = &args[*idx].literal[1..];
    for (pos, ch) in cluster.char_indices() {
        let rest = &cluster[pos + ch.len_utf8()..];
        match ch {
            's' | 'r' => {
                if rest.is_empty() {
                    *idx += 1;
                }
                return Ok(());
            }
            'c' | 'o' => {}
            _ => {
                return Err(Decision::deny(format!(
                    "unknown truncate option '-{ch}' is denied (fail-closed)"
                )));
            }
        }
    }
    Ok(())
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
    raw.rsplit(['/', '\\']).next().unwrap_or(raw)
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
