//! Git-specific AST command inspection (hooks, CI-skip commits, config, indirect mutators).

use std::path::{Path, PathBuf};

use crate::guards::paths::{PathOp, strictest};
use crate::policy::PolicyEngine;
use crate::{Decision, DecisionKind};

use super::globs::{
    PathTargetMode, PathTargetOpts, check_shell_path_target, check_shell_path_target_with_mode,
};
use super::interpreters::{PipedPayload, extract_piped_payload};
use super::mutators::check_command_invocation;
use super::words::EvaluatedWord;
use super::wrappers::apply_dir_change;
use super::{EvalState, HeredocInput, PipeInput, eval_nested_shell};

struct GitCtx<'a> {
    cwd: &'a Path,
    cwd_unknown: bool,
    state: &'a EvalState<'a>,
    engine: &'a PolicyEngine,
}

/// Evaluates a `git` invocation with all global flags and subcommands.
pub(super) fn check_git_command(
    args: &[EvaluatedWord],
    heredocs: &[HeredocInput],
    pipe: &PipeInput,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut git_cwd = state.cwd.clone();
    let mut git_cwd_unknown = state.cwd_unknown;
    let mut idx = 0;

    while idx < args.len() {
        let arg = &args[idx];
        let s = arg.literal.as_str();
        if !s.starts_with('-') {
            break;
        }
        if s == "--" {
            if arg.has_dynamic {
                return Decision::deny("dynamic git global flag is denied (Level 1)");
            }
            idx += 1;
            break;
        }
        let flag_decision =
            parse_git_global_flag(args, &mut idx, &mut git_cwd, &mut git_cwd_unknown);
        if flag_decision.kind() == DecisionKind::Deny {
            return flag_decision;
        }
        idx += 1;
    }

    let Some(subcmd) = args.get(idx) else {
        return Decision::allow();
    };
    if subcmd.has_dynamic {
        return Decision::deny("dynamic git subcommand or global flag is denied (Level 1)");
    }
    let sub_args = &args[idx + 1..];
    let gctx = GitCtx {
        cwd: &git_cwd,
        cwd_unknown: git_cwd_unknown,
        state,
        engine,
    };

    match subcmd.literal.as_str() {
        "add" => check_git_add(sub_args, engine),
        "commit" => check_git_commit(sub_args, heredocs, pipe, engine),
        "config" => check_git_config(sub_args, &gctx),
        "update-index" => check_git_update_index(sub_args),
        "apply" => check_git_apply(sub_args, heredocs, pipe, &gctx),
        "reset" => check_git_reset(sub_args, engine),
        "clean" => check_git_clean(sub_args, engine),
        "restore" => check_git_restore(sub_args, heredocs, pipe, &gctx),
        "checkout" => check_git_checkout(sub_args, heredocs, pipe, &gctx),
        "rm" => check_git_rm(sub_args, heredocs, pipe, &gctx),
        "mv" => check_git_mv(sub_args, &gctx),
        "push" | "merge" | "pull" | "rebase" | "cherry-pick" | "am" => {
            let allow_short_n = matches!(subcmd.literal.as_str(), "push" | "merge");
            let check_merge_msg = subcmd.literal == "merge";
            check_git_hook_subcmd(
                &HookSubcmdCtx {
                    subcmd: subcmd.literal.as_str(),
                    heredocs,
                    pipe,
                    allow_short_n,
                    check_merge_msg,
                    state,
                    engine,
                },
                sub_args,
            )
        }
        "bisect" => check_git_bisect(sub_args, heredocs, pipe, state, engine),
        "submodule" => check_git_submodule(sub_args, state, engine),
        _ => Decision::allow(),
    }
}

fn is_git_long_flag(s: &str, full: &str, min_len: usize) -> bool {
    s.len() >= min_len && full.starts_with(s)
}

fn split_git_long_flag_eq<'a>(s: &'a str, full: &str, min_len: usize) -> Option<&'a str> {
    let (flag, val) = s.split_once('=')?;
    if is_git_long_flag(flag, full, min_len) {
        Some(val)
    } else {
        None
    }
}

fn is_stdin_path(path: &str) -> bool {
    matches!(path, "-" | "/dev/stdin" | "/dev/fd/0" | "/proc/self/fd/0")
}

fn parse_git_global_flag(
    args: &[EvaluatedWord],
    idx: &mut usize,
    git_cwd: &mut PathBuf,
    git_cwd_unknown: &mut bool,
) -> Decision {
    let arg = &args[*idx];
    let s = arg.literal.as_str();

    if s == "-C" && !arg.has_dynamic {
        *idx += 1;
        if let Some(dir) = args.get(*idx) {
            apply_dir_change(&dir.literal, dir.has_dynamic, git_cwd, git_cwd_unknown);
        }
        return Decision::allow();
    }
    if let Some(dir) = s.strip_prefix("-C") {
        if arg.has_dynamic {
            return Decision::deny("dynamic git -C flag is denied (Level 1)");
        }
        apply_dir_change(dir, false, git_cwd, git_cwd_unknown);
        return Decision::allow();
    }
    if s == "--config-env" || s.starts_with("--config-env=") {
        return Decision::deny("git --config-env override is denied (Level 1)");
    }
    if s == "-c" && !arg.has_dynamic {
        *idx += 1;
        if let Some(kv) = args.get(*idx) {
            return check_git_config_kv(&kv.literal, kv.has_dynamic);
        }
        return Decision::allow();
    }
    if let Some(kv) = s.strip_prefix("-c") {
        return check_git_config_kv(kv, arg.has_dynamic);
    }
    if is_forbidden_git_global_flag(s) {
        return Decision::deny(format!(
            "overriding git directory/exec-path via '{s}' is denied (Level 1)"
        ));
    }
    if arg.has_dynamic {
        return Decision::deny(format!("dynamic git global flag '{s}' is denied (Level 1)"));
    }
    if matches!(s, "--namespace" | "--super-prefix" | "--attr-source") {
        *idx += 1;
    }
    Decision::allow()
}

fn is_forbidden_git_global_flag(s: &str) -> bool {
    matches!(s, "--git-dir" | "--work-tree" | "--exec-path")
        || s.starts_with("--git-dir=")
        || s.starts_with("--work-tree=")
        || s.starts_with("--exec-path=")
}

fn is_forbidden_git_config_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "core.hookspath"
            | "core.worktree"
            | "core.fsmonitor"
            | "core.sshcommand"
            | "core.pager"
            | "core.editor"
            | "core.askpass"
            | "core.gitproxy"
            | "core.alternaterefscommand"
            | "core.attributesfile"
            | "core.excludesfile"
            | "core.commentchar"
            | "core.commentstring"
            | "init.templatedir"
            | "sequence.editor"
            | "credential.helper"
            | "status.showuntrackedfiles"
            | "diff.external"
            | "clean.requireforce"
            | "include.path"
            | "uploadpack.packobjectshook"
            | "sendemail.sendmailcmd"
            | "imap.tunnel"
            | "web.browser"
    ) || lower.starts_with("alias.")
        || lower.starts_with("filter.")
        || lower.starts_with("pager.")
        || has_subsection_key(&lower, "includeif.", ".path")
        || has_subsection_key(&lower, "diff.", ".textconv")
        || has_subsection_key(&lower, "diff.", ".command")
        || has_subsection_key(&lower, "difftool.", ".cmd")
        || has_subsection_key(&lower, "mergetool.", ".cmd")
        || has_subsection_key(&lower, "guitool.", ".cmd")
        || has_subsection_key(&lower, "browser.", ".cmd")
        || has_subsection_key(&lower, "man.", ".cmd")
        || has_subsection_key(&lower, "remote.", ".uploadpack")
        || has_subsection_key(&lower, "remote.", ".receivepack")
        || has_subsection_key(&lower, "submodule.", ".update")
        || has_subsection_key(&lower, "merge.", ".driver")
        || has_subsection_key(&lower, "credential.", ".helper")
        || (lower.starts_with("gpg.")
            && lower
                .rsplit_once('.')
                .is_some_and(|(_, suffix)| suffix == "program"))
}

fn is_forbidden_git_config_section(section_raw: &str) -> bool {
    let section = section_raw
        .trim()
        .split('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        section.as_str(),
        "core"
            | "status"
            | "diff"
            | "difftool"
            | "clean"
            | "include"
            | "includeif"
            | "alias"
            | "filter"
            | "pager"
            | "merge"
            | "mergetool"
            | "guitool"
            | "browser"
            | "web"
            | "man"
            | "uploadpack"
            | "submodule"
            | "sendemail"
            | "imap"
            | "gpg"
            | "init"
            | "sequence"
    )
}

fn has_subsection_key(lower: &str, prefix: &str, suffix: &str) -> bool {
    lower
        .strip_prefix(prefix)
        .and_then(|rest| rest.strip_suffix(suffix))
        .is_some_and(|subsection| !subsection.is_empty())
}

fn check_git_add(args: &[EvaluatedWord], engine: &PolicyEngine) -> Decision {
    let mut idx = 0;
    let mut verdict = Decision::allow();
    while idx < args.len() {
        let arg = &args[idx];
        let s = arg.literal.as_str();
        if s == "--" && !arg.has_dynamic {
            break;
        }
        if arg.has_dynamic && s.starts_with('-') {
            return Decision::deny(format!("dynamic git add flag '{s}' is denied (Level 1)"));
        }
        if split_git_long_flag_eq(s, "--pathspec-from-file", 13).is_some() {
            let d = engine.perimeter_1b_decision(format!("git add flag '{s}' requires approval"));
            if d.kind() == DecisionKind::Deny {
                return d;
            }
            verdict = strictest(verdict, d);
            idx += 1;
            continue;
        }
        if is_git_long_flag(s, "--pathspec-from-file", 13) {
            let d = engine.perimeter_1b_decision(format!("git add flag '{s}' requires approval"));
            if d.kind() == DecisionKind::Deny {
                return d;
            }
            verdict = strictest(verdict, d);
            idx += 2;
            continue;
        }
        if is_git_long_flag(s, "--force", 3)
            || is_git_long_flag(s, "--chmod", 3)
            || split_git_long_flag_eq(s, "--chmod", 3).is_some()
            || (s.starts_with('-') && !s.starts_with("--") && s.len() > 1 && s[1..].contains('f'))
        {
            let d = engine.perimeter_1b_decision(format!("git add flag '{s}' requires approval"));
            if d.kind() == DecisionKind::Deny {
                return d;
            }
            verdict = strictest(verdict, d);
        }
        idx += 1;
    }
    verdict
}

fn check_git_config_kv(kv: &str, has_dynamic: bool) -> Decision {
    if has_dynamic {
        return Decision::deny("dynamic git config override is denied (Level 1)");
    }
    let (key, value) = kv.split_once('=').map_or((kv, None), |(k, v)| (k, Some(v)));
    let key = key.trim();
    let lower = key.to_ascii_lowercase();
    if lower == "core.pager" {
        if value.is_some_and(is_safe_core_pager_value) {
            return Decision::allow();
        }
        return Decision::deny(format!("overriding git config '{key}' is denied (Level 1)"));
    }
    if let Some(cmd) = lower.strip_prefix("pager.") {
        if !cmd.is_empty()
            && cmd
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            && value.is_some_and(is_safe_pager_value)
        {
            return Decision::allow();
        }
        return Decision::deny(format!("overriding git config '{key}' is denied (Level 1)"));
    }
    if is_forbidden_git_config_key(key) {
        Decision::deny(format!("overriding git config '{key}' is denied (Level 1)"))
    } else {
        Decision::allow()
    }
}

fn is_safe_core_pager_value(value: &str) -> bool {
    value.is_empty() || value == "cat"
}

fn is_safe_pager_value(value: &str) -> bool {
    matches!(value, "" | "cat" | "false" | "off" | "no" | "0")
}

fn check_git_commit(
    args: &[EvaluatedWord],
    heredocs: &[HeredocInput],
    pipe: &PipeInput,
    engine: &PolicyEngine,
) -> Decision {
    let mut verdict = Decision::allow();
    let mut idx = 0;

    while idx < args.len() {
        let arg = &args[idx];
        let s = arg.literal.as_str();
        if s == "--" && !arg.has_dynamic {
            break;
        }
        if is_no_verify_flag(s) {
            return Decision::deny("git commit --no-verify is denied (Level 1)");
        }
        let step = check_commit_arg(args, &mut idx, heredocs, pipe, engine);
        verdict = strictest(verdict, step);
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
        idx += 1;
    }
    verdict
}

fn check_commit_arg(
    args: &[EvaluatedWord],
    idx: &mut usize,
    heredocs: &[HeredocInput],
    pipe: &PipeInput,
    engine: &PolicyEngine,
) -> Decision {
    let arg = &args[*idx];
    let s = arg.literal.as_str();
    if let Some(msg) = split_git_long_flag_eq(s, "--message", 3)
        .or_else(|| split_git_long_flag_eq(s, "--trailer", 4))
    {
        return check_commit_message(msg, engine);
    }
    if s.starts_with('-') && !s.starts_with("--") {
        return check_commit_short_flags(args, idx, heredocs, pipe, engine);
    }
    if arg.has_dynamic && s.starts_with('-') {
        return Decision::deny(format!("dynamic git commit flag '{s}' is denied (Level 1)"));
    }
    if is_git_long_flag(s, "--amend", 4) {
        return Decision::allow();
    }
    if is_git_long_flag(s, "--no-edit", 6) {
        return Decision::allow();
    }
    if is_git_long_flag(s, "--message", 3) || is_git_long_flag(s, "--trailer", 4) {
        *idx += 1;
        if let Some(msg) = args.get(*idx) {
            return check_commit_message(&msg.literal, engine);
        }
        return Decision::allow();
    }
    if let Some(file) = split_git_long_flag_eq(s, "--file", 5) {
        return check_commit_file_arg(file, heredocs, pipe, engine);
    }
    if is_git_long_flag(s, "--file", 5) {
        *idx += 1;
        let file = args.get(*idx).map_or("", |w| w.literal.as_str());
        return check_commit_file_arg(file, heredocs, pipe, engine);
    }
    if let Some(takes_next) = match_non_static_commit_long_flag(s) {
        if takes_next {
            *idx += 1;
        }
        return Decision::allow();
    }
    Decision::allow()
}

fn is_no_verify_flag(s: &str) -> bool {
    is_git_long_flag(s, "--no-verify", 6)
}

/// Returns `Some(true)` if the flag expects the next argv token, `Some(false)` if `flag=value`.
fn match_non_static_commit_long_flag(s: &str) -> Option<bool> {
    const FLAGS: &[(&str, usize)] = &[
        ("--template", 4),
        ("--reuse-message", 5),
        ("--reedit-message", 5),
        ("--fixup", 5),
        ("--squash", 4),
    ];
    for &(full, min_len) in FLAGS {
        if is_git_long_flag(s, full, min_len) {
            return Some(true);
        }
        if split_git_long_flag_eq(s, full, min_len).is_some() {
            return Some(false);
        }
    }
    None
}

fn check_commit_short_flags(
    args: &[EvaluatedWord],
    idx: &mut usize,
    heredocs: &[HeredocInput],
    pipe: &PipeInput,
    engine: &PolicyEngine,
) -> Decision {
    let cluster = &args[*idx].literal[1..];
    let cluster_dynamic = args[*idx].has_dynamic;
    for (pos, ch) in cluster.char_indices() {
        let rest = &cluster[pos + ch.len_utf8()..];
        match ch {
            'n' => return Decision::deny("git commit -n (--no-verify) is denied (Level 1)"),
            'm' => {
                let msg = if rest.is_empty() && !cluster_dynamic {
                    *idx += 1;
                    args.get(*idx).map_or("", |w| w.literal.as_str())
                } else {
                    rest
                };
                return check_commit_message(msg, engine);
            }
            'F' => {
                if cluster_dynamic {
                    return Decision::deny("dynamic git commit -F flag is denied (Level 1)");
                }
                let file = if rest.is_empty() {
                    *idx += 1;
                    args.get(*idx).map_or("", |w| w.literal.as_str())
                } else {
                    rest
                };
                return check_commit_file_arg(file, heredocs, pipe, engine);
            }
            't' | 'C' | 'c' => {
                if cluster_dynamic {
                    return Decision::deny(format!(
                        "dynamic git commit -{ch} flag is denied (Level 1)"
                    ));
                }
                if rest.is_empty() {
                    *idx += 1;
                }
                return Decision::allow();
            }
            _ => {}
        }
    }
    if cluster_dynamic {
        return Decision::deny("dynamic git commit short flag is denied (Level 1)");
    }
    Decision::allow()
}

fn check_commit_message(msg: &str, engine: &PolicyEngine) -> Decision {
    check_ci_skip_message(msg, engine)
}

fn check_commit_file_arg(
    file: &str,
    heredocs: &[HeredocInput],
    pipe: &PipeInput,
    engine: &PolicyEngine,
) -> Decision {
    if is_stdin_path(file) {
        for doc in heredocs {
            let d = check_ci_skip_message(&doc.literal, engine);
            if d.kind() == DecisionKind::Deny {
                return d;
            }
        }
        if let PipedPayload::Static(msg) = extract_piped_payload(pipe) {
            let d = check_ci_skip_message(&msg, engine);
            if d.kind() == DecisionKind::Deny {
                return d;
            }
        }
    }
    Decision::allow()
}

fn check_ci_skip_message(msg: &str, engine: &PolicyEngine) -> Decision {
    let lower = msg.to_ascii_lowercase();
    for marker in &engine.embedded().hard_invariants.ci_skip_markers {
        if lower.contains(&marker.to_ascii_lowercase()) {
            return Decision::deny(format!(
                "commit message contains CI-skip marker '{marker}' (Level 1)"
            ));
        }
    }
    Decision::allow()
}

fn check_git_config(args: &[EvaluatedWord], gctx: &GitCtx<'_>) -> Decision {
    let mut verdict = Decision::allow();
    let mut after_dash = false;
    let mut pos_idx = 0usize;
    let mut first_is_subcmd = false;
    let mut seen_remove_section = false;
    let mut idx = 0;

    while idx < args.len() {
        let arg = &args[idx];
        let s = arg.literal.as_str();
        if !after_dash && s == "--" && !arg.has_dynamic {
            after_dash = true;
            idx += 1;
            continue;
        }
        if !after_dash && s.starts_with('-') {
            let flag_d = check_git_config_flag(args, &mut idx, &mut seen_remove_section, gctx);
            verdict = strictest(verdict, flag_d);
            if verdict.kind() == DecisionKind::Deny {
                return verdict;
            }
            idx += 1;
            continue;
        }
        let pos_d = check_git_config_positional(
            arg,
            pos_idx,
            &mut first_is_subcmd,
            &mut seen_remove_section,
        );
        verdict = strictest(verdict, pos_d);
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
        pos_idx += 1;
        idx += 1;
    }
    verdict
}

fn check_git_config_flag(
    args: &[EvaluatedWord],
    idx: &mut usize,
    seen_remove_section: &mut bool,
    gctx: &GitCtx<'_>,
) -> Decision {
    let arg = &args[*idx];
    let s = arg.literal.as_str();
    if split_git_long_flag_eq(s, "--comment", 3).is_some() {
        return Decision::allow();
    }
    if arg.has_dynamic {
        return Decision::deny(format!("dynamic git config flag '{s}' is denied (Level 1)"));
    }
    if is_git_long_flag(s, "--rename-section", 5) {
        return Decision::deny("git config --rename-section is denied (Level 1)");
    }
    if is_git_long_flag(s, "--edit", 4) {
        return Decision::deny("git config --edit is denied (Level 1)");
    }
    if is_git_long_flag(s, "--remove-section", 5) {
        *seen_remove_section = true;
        return Decision::allow();
    }
    if is_git_long_flag(s, "--file", 5) {
        *idx += 1;
        if let Some(target) = args.get(*idx) {
            return check_shell_path_target(
                &target.literal,
                PathOp::Write,
                false,
                gctx.cwd,
                gctx.cwd_unknown,
                gctx.state.ctx,
                gctx.engine,
            );
        }
        return Decision::allow();
    }
    if let Some(path) = split_git_long_flag_eq(s, "--file", 5) {
        return check_shell_path_target(
            path,
            PathOp::Write,
            false,
            gctx.cwd,
            gctx.cwd_unknown,
            gctx.state.ctx,
            gctx.engine,
        );
    }
    if is_git_config_value_long_flag(s) {
        *idx += 1;
        return Decision::allow();
    }
    if s.starts_with('-') && !s.starts_with("--") && s.len() > 1 {
        return check_git_config_short_cluster(args, idx, gctx);
    }
    Decision::allow()
}

fn is_git_config_value_long_flag(s: &str) -> bool {
    is_git_long_flag(s, "--blob", 4)
        || is_git_long_flag(s, "--type", 3)
        || is_git_long_flag(s, "--default", 3)
        || is_git_long_flag(s, "--value", 3)
        || is_git_long_flag(s, "--comment", 3)
        || is_git_long_flag(s, "--url", 3)
}

fn check_git_config_short_cluster(
    args: &[EvaluatedWord],
    idx: &mut usize,
    gctx: &GitCtx<'_>,
) -> Decision {
    let cluster = &args[*idx].literal[1..];
    for (pos, ch) in cluster.char_indices() {
        let rest = &cluster[pos + ch.len_utf8()..];
        match ch {
            'e' => return Decision::deny("git config -e (--edit) is denied (Level 1)"),
            'f' => {
                let target = if rest.is_empty() {
                    *idx += 1;
                    args.get(*idx).map_or("", |w| w.literal.as_str())
                } else {
                    rest
                };
                return check_shell_path_target(
                    target,
                    PathOp::Write,
                    false,
                    gctx.cwd,
                    gctx.cwd_unknown,
                    gctx.state.ctx,
                    gctx.engine,
                );
            }
            't' => {
                if rest.is_empty() {
                    *idx += 1;
                }
                return Decision::allow();
            }
            _ => {}
        }
    }
    Decision::allow()
}

fn check_git_config_positional(
    arg: &EvaluatedWord,
    pos_idx: usize,
    first_is_subcmd: &mut bool,
    seen_remove_section: &mut bool,
) -> Decision {
    let s = arg.literal.as_str();
    if pos_idx == 0 && !arg.has_dynamic && s == "rename-section" {
        return Decision::deny("git config rename-section is denied (Level 1)");
    }
    if pos_idx == 0 && !arg.has_dynamic && s == "edit" {
        return Decision::deny("git config edit is denied (Level 1)");
    }
    if pos_idx == 0 && !arg.has_dynamic && s == "remove-section" {
        *first_is_subcmd = true;
        *seen_remove_section = true;
        return Decision::allow();
    }
    if pos_idx == 0 && !arg.has_dynamic && matches!(s, "set" | "unset" | "get" | "list") {
        *first_is_subcmd = true;
        return Decision::allow();
    }
    let is_key_pos = (pos_idx == 0 && !*first_is_subcmd) || (pos_idx == 1 && *first_is_subcmd);
    if *seen_remove_section && is_key_pos {
        if arg.has_dynamic {
            return Decision::deny("removing dynamic git config section is denied (Level 1)");
        }
        if is_forbidden_git_config_section(s) {
            return Decision::deny(format!(
                "removing protected git config section '{s}' is denied (Level 1)"
            ));
        }
    }
    if is_forbidden_git_config_key(s) {
        return Decision::deny(format!(
            "modifying git config '{s}' via git config is denied (Level 1)"
        ));
    }
    if is_key_pos && arg.has_dynamic {
        return Decision::deny("modifying dynamic git config key is denied (Level 1)");
    }
    Decision::allow()
}

fn check_git_update_index(args: &[EvaluatedWord]) -> Decision {
    for arg in args {
        if arg.has_dynamic {
            return Decision::deny("dynamic git update-index argument is denied (Level 1)");
        }
        let s = arg.literal.as_str();
        if s == "--" {
            break;
        }
        if is_git_long_flag(s, "--skip-worktree", 4) || is_git_long_flag(s, "--assume-unchanged", 4)
        {
            return Decision::deny(format!("git update-index '{s}' is denied (Level 1)"));
        }
    }
    Decision::allow()
}

struct HookSubcmdCtx<'a> {
    subcmd: &'a str,
    heredocs: &'a [HeredocInput],
    pipe: &'a PipeInput,
    allow_short_n: bool,
    check_merge_msg: bool,
    state: &'a EvalState<'a>,
    engine: &'a PolicyEngine,
}

fn check_git_hook_subcmd(hctx: &HookSubcmdCtx<'_>, args: &[EvaluatedWord]) -> Decision {
    let mut verdict = Decision::allow();
    let mut idx = 0;
    while idx < args.len() {
        let arg = &args[idx];
        let s = arg.literal.as_str();
        if s == "--" && !arg.has_dynamic {
            break;
        }
        if is_no_verify_flag(s) {
            return Decision::deny(format!(
                "git {} --no-verify is denied (Level 1)",
                hctx.subcmd
            ));
        }
        let step = check_hook_subcmd_arg(hctx, args, &mut idx);
        verdict = strictest(verdict, step);
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
        idx += 1;
    }
    verdict
}

fn check_hook_subcmd_arg(
    hctx: &HookSubcmdCtx<'_>,
    args: &[EvaluatedWord],
    idx: &mut usize,
) -> Decision {
    let arg = &args[*idx];
    let s = arg.literal.as_str();
    if hctx.check_merge_msg
        && let Some(msg) = split_git_long_flag_eq(s, "--message", 3)
    {
        return check_commit_message(msg, hctx.engine);
    }
    if s.starts_with('-') && !s.starts_with("--") && s.len() > 1 {
        return check_hook_subcmd_short(hctx, args, idx);
    }
    if arg.has_dynamic && s.starts_with('-') {
        return Decision::deny(format!(
            "dynamic git {} flag '{s}' is denied (Level 1)",
            hctx.subcmd
        ));
    }
    if hctx.subcmd == "rebase" {
        if let Some(exec_cmd) = split_git_long_flag_eq(s, "--exec", 4) {
            if arg.has_dynamic {
                return Decision::deny("dynamic git rebase --exec command is denied (Level 1)");
            }
            return eval_nested_shell(exec_cmd, hctx.state, hctx.engine);
        }
        if is_git_long_flag(s, "--exec", 4) {
            *idx += 1;
            let Some(exec_word) = args.get(*idx) else {
                return Decision::deny("missing git rebase --exec command (fail-closed)");
            };
            if exec_word.has_dynamic {
                return Decision::deny("dynamic git rebase --exec command is denied (Level 1)");
            }
            return eval_nested_shell(&exec_word.literal, hctx.state, hctx.engine);
        }
    }
    if hctx.check_merge_msg {
        if is_git_long_flag(s, "--message", 3) {
            *idx += 1;
            if let Some(msg) = args.get(*idx) {
                return check_commit_message(&msg.literal, hctx.engine);
            }
            return Decision::allow();
        }
        if let Some(file) = split_git_long_flag_eq(s, "--file", 4) {
            return check_commit_file_arg(file, hctx.heredocs, hctx.pipe, hctx.engine);
        }
        if is_git_long_flag(s, "--file", 4) {
            *idx += 1;
            let file = args.get(*idx).map_or("", |w| w.literal.as_str());
            return check_commit_file_arg(file, hctx.heredocs, hctx.pipe, hctx.engine);
        }
    }
    Decision::allow()
}

fn check_hook_subcmd_short(
    hctx: &HookSubcmdCtx<'_>,
    args: &[EvaluatedWord],
    idx: &mut usize,
) -> Decision {
    let cluster = &args[*idx].literal[1..];
    let cluster_dynamic = args[*idx].has_dynamic;
    for (pos, ch) in cluster.char_indices() {
        let rest = &cluster[pos + ch.len_utf8()..];
        if ch == 'n' && hctx.allow_short_n {
            return Decision::deny(format!("git {} -n is denied (Level 1)", hctx.subcmd));
        }
        if ch == 'm' && hctx.check_merge_msg {
            let msg = if rest.is_empty() && !cluster_dynamic {
                *idx += 1;
                args.get(*idx).map_or("", |w| w.literal.as_str())
            } else {
                rest
            };
            return check_commit_message(msg, hctx.engine);
        }
        if ch == 'x' && hctx.subcmd == "rebase" {
            let (exec_cmd, is_dyn) = if rest.is_empty() {
                *idx += 1;
                match args.get(*idx) {
                    Some(w) => (w.literal.as_str(), w.has_dynamic || cluster_dynamic),
                    None => {
                        return Decision::deny("missing git rebase -x command (fail-closed)");
                    }
                }
            } else {
                (rest, cluster_dynamic)
            };
            if is_dyn {
                return Decision::deny("dynamic git rebase -x command is denied (Level 1)");
            }
            return eval_nested_shell(exec_cmd, hctx.state, hctx.engine);
        }
        if ch == 'F' && hctx.check_merge_msg {
            if cluster_dynamic {
                return Decision::deny(format!(
                    "dynamic git {} -F flag is denied (Level 1)",
                    hctx.subcmd
                ));
            }
            let file = if rest.is_empty() {
                *idx += 1;
                args.get(*idx).map_or("", |w| w.literal.as_str())
            } else {
                rest
            };
            return check_commit_file_arg(file, hctx.heredocs, hctx.pipe, hctx.engine);
        }
    }
    if cluster_dynamic {
        return Decision::deny(format!(
            "dynamic git {} short flag is denied (Level 1)",
            hctx.subcmd
        ));
    }
    Decision::allow()
}

fn check_git_bisect(
    args: &[EvaluatedWord],
    heredocs: &[HeredocInput],
    pipe: &PipeInput,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let Some(first) = args.first() else {
        return Decision::allow();
    };
    if first.has_dynamic {
        return Decision::deny("dynamic git bisect subcommand is denied (Level 1)");
    }
    if first.literal != "run" {
        return Decision::allow();
    }
    let cmd_words = args.get(1..).unwrap_or(&[]);
    if cmd_words.is_empty() {
        return Decision::deny("empty git bisect run command is denied (fail-closed)");
    }
    if cmd_words[0].has_dynamic {
        return Decision::deny("dynamic git bisect run command is denied (Level 1)");
    }
    let mut child = state.clone();
    check_command_invocation(cmd_words, heredocs, pipe, &mut child, engine)
}

fn check_git_submodule(
    args: &[EvaluatedWord],
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut idx = 0;
    while idx < args.len() && args[idx].literal.starts_with('-') {
        if args[idx].has_dynamic {
            return Decision::deny("dynamic git submodule flag is denied (Level 1)");
        }
        idx += 1;
    }
    let Some(sub) = args.get(idx) else {
        return Decision::allow();
    };
    if sub.has_dynamic {
        return Decision::deny("dynamic git submodule subcommand is denied (Level 1)");
    }
    if sub.literal != "foreach" {
        return Decision::allow();
    }
    let mut cmd_idx = idx + 1;
    while cmd_idx < args.len() {
        let s = args[cmd_idx].literal.as_str();
        if s == "--" {
            cmd_idx += 1;
            break;
        }
        if s.starts_with('-') {
            if args[cmd_idx].has_dynamic {
                return Decision::deny("dynamic git submodule foreach flag is denied (Level 1)");
            }
            cmd_idx += 1;
            continue;
        }
        break;
    }
    let Some(cmd_word) = args.get(cmd_idx) else {
        return Decision::deny("missing git submodule foreach command (fail-closed)");
    };
    if cmd_word.has_dynamic {
        return Decision::deny("dynamic git submodule foreach command is denied (Level 1)");
    }
    eval_nested_shell(&cmd_word.literal, state, engine)
}

fn check_git_apply(
    sub_args: &[EvaluatedWord],
    heredocs: &[HeredocInput],
    pipe: &PipeInput,
    gctx: &GitCtx<'_>,
) -> Decision {
    let mut eff_cwd = gctx.cwd.to_path_buf();
    let mut eff_unknown = gctx.cwd_unknown;
    let mut strip_p: usize = 1;
    let mut idx = 0;

    while idx < sub_args.len() {
        let arg = &sub_args[idx];
        let s = arg.literal.as_str();
        if s == "--" && !arg.has_dynamic {
            break;
        }
        if let Some(dir) = split_git_long_flag_eq(s, "--directory", 3) {
            apply_dir_change(dir, arg.has_dynamic, &mut eff_cwd, &mut eff_unknown);
        } else if arg.has_dynamic && s.starts_with('-') {
            return Decision::deny(format!("dynamic git apply flag '{s}' is denied (Level 1)"));
        } else if is_git_long_flag(s, "--directory", 3) {
            idx += 1;
            if let Some(dir) = sub_args.get(idx) {
                apply_dir_change(
                    &dir.literal,
                    dir.has_dynamic,
                    &mut eff_cwd,
                    &mut eff_unknown,
                );
            }
        } else if s == "-p" {
            idx += 1;
            let Some(n_str) = sub_args.get(idx).map(|w| w.literal.as_str()) else {
                return Decision::deny("git apply -p missing strip count (fail-closed)");
            };
            let Ok(n) = n_str.parse::<usize>() else {
                return Decision::deny(format!(
                    "invalid git apply -p value '{n_str}' (fail-closed)"
                ));
            };
            strip_p = n;
        } else if let Some(n_str) = s.strip_prefix("-p") {
            let n_str = n_str.strip_prefix('=').unwrap_or(n_str);
            let Ok(n) = n_str.parse::<usize>() else {
                return Decision::deny(format!(
                    "invalid git apply -p value '{n_str}' (fail-closed)"
                ));
            };
            strip_p = n;
        }
        idx += 1;
    }

    let piped_static = match extract_piped_payload(pipe) {
        PipedPayload::Static(text) => Some(text),
        PipedPayload::None | PipedPayload::Opaque => None,
    };
    let mut texts: Vec<&str> = heredocs.iter().map(|d| d.literal.as_str()).collect();
    if let Some(ref text) = piped_static {
        texts.push(text.as_str());
    }

    let mut verdict = check_patch_texts(
        &texts,
        Some(strip_p),
        &eff_cwd,
        eff_unknown,
        gctx.state,
        gctx.engine,
    );
    if verdict.kind() == DecisionKind::Deny {
        return verdict;
    }
    verdict = strictest(
        verdict,
        gctx.engine
            .perimeter_1b_decision("indirect mutator 'git apply' requires approval"),
    );
    verdict
}

/// Inspects unified diff heredocs (`git apply <<EOF`, `patch <<EOF`) for protected paths.
pub(super) fn check_patch_heredocs(
    heredocs: &[HeredocInput],
    cwd: &Path,
    cwd_unknown: bool,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let texts: Vec<&str> = heredocs.iter().map(|d| d.literal.as_str()).collect();
    check_patch_texts(&texts, None, cwd, cwd_unknown, state, engine)
}

/// Inspects patch texts (from heredocs or static pipes) for protected path targets.
pub(super) fn check_patch_texts(
    texts: &[&str],
    strip_p: Option<usize>,
    cwd: &Path,
    cwd_unknown: bool,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut verdict = Decision::allow();
    for text in texts {
        for line in text.lines() {
            let candidates = match extract_patch_paths(line, strip_p) {
                Ok(c) => c,
                Err(deny) => return deny,
            };
            for candidate in candidates {
                let d = check_shell_path_target(
                    &candidate,
                    PathOp::Write,
                    false,
                    cwd,
                    cwd_unknown,
                    state.ctx,
                    engine,
                );
                verdict = strictest(verdict, d);
                if verdict.kind() == DecisionKind::Deny {
                    return verdict;
                }
            }
        }
    }
    verdict
}

fn extract_patch_paths(line: &str, strip_p: Option<usize>) -> Result<Vec<String>, Decision> {
    if let Some(rest) = line
        .strip_prefix("rename from ")
        .or_else(|| line.strip_prefix("rename to "))
        .or_else(|| line.strip_prefix("copy from "))
        .or_else(|| line.strip_prefix("copy to "))
    {
        return extract_single_header_paths(rest, strip_p, true);
    }
    if let Some(rest) = line.strip_prefix("Index: ") {
        return extract_single_header_paths(rest, None, false);
    }
    if let Some(rest) = line
        .strip_prefix("--- ")
        .or_else(|| line.strip_prefix("+++ "))
        .or_else(|| line.strip_prefix("*** "))
    {
        return extract_single_header_paths(rest, strip_p, false);
    }
    if let Some(rest) = line.strip_prefix("diff --git ") {
        let mut out = Vec::new();
        for tok in split_diff_git_tokens(rest)? {
            if tok != "/dev/null" {
                out.extend(strip_patch_components(&tok, strip_p, false));
            }
        }
        return Ok(out);
    }
    Ok(Vec::new())
}

fn extract_single_header_paths(
    rest: &str,
    strip_p: Option<usize>,
    is_git_meta_rel: bool,
) -> Result<Vec<String>, Decision> {
    let trimmed_start = rest.trim_start();
    if trimmed_start.starts_with('"') {
        let (decoded, _) = parse_c_quoted_token(trimmed_start)?;
        if decoded == "/dev/null" {
            return Ok(Vec::new());
        }
        return Ok(strip_patch_components(&decoded, strip_p, is_git_meta_rel));
    }

    let pre_tab = rest.split('\t').next().unwrap_or(rest).trim();
    let first_ws = pre_tab.split_whitespace().next().unwrap_or("");
    let mut out = Vec::new();
    for raw in [pre_tab, first_ws] {
        if raw.is_empty() || raw == "/dev/null" {
            continue;
        }
        for candidate in strip_patch_components(raw, strip_p, is_git_meta_rel) {
            if !out.contains(&candidate) {
                out.push(candidate);
            }
        }
    }
    Ok(out)
}

fn strip_patch_components(
    path: &str,
    strip_p: Option<usize>,
    is_git_meta_rel: bool,
) -> Vec<String> {
    if path.is_empty() {
        return Vec::new();
    }
    if is_git_meta_rel {
        return vec![path.to_owned()];
    }
    let is_abs = path.starts_with('/');
    let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return Vec::new();
    }
    let (sliced, keep_abs) = match strip_p {
        None => {
            if !is_abs && matches!(parts.first().copied(), Some("a" | "b")) && parts.len() > 1 {
                (&parts[1..], false)
            } else {
                (&parts[..], is_abs)
            }
        }
        Some(0) => (&parts[..], is_abs),
        Some(n) => {
            let skip = n.saturating_sub(usize::from(is_abs));
            if parts.len() > skip {
                (&parts[skip..], false)
            } else {
                (&parts[..], is_abs)
            }
        }
    };
    let joined = sliced.join("/");
    let primary = if keep_abs {
        format!("/{joined}")
    } else {
        joined
    };
    let mut out = vec![primary];
    if strip_p.is_none()
        && parts.len() > 1
        && let Some(&base) = parts.last()
        && !out.iter().any(|existing| existing == base)
    {
        out.push(base.to_owned());
    }
    out
}

/// Decodes a C-quoted string starting with `"` (supporting `\\`, `\"`, standard escapes, and
/// 3-digit octal `\NNN`). Fails closed on malformed or unsupported escape sequences.
fn parse_c_quoted_token(s: &str) -> Result<(String, usize), Decision> {
    let bytes = s.as_bytes();
    if bytes.first() != Some(&b'"') {
        return Err(Decision::deny("expected C-quoted patch path (fail-closed)"));
    }
    let mut out = Vec::new();
    let mut i = 1usize;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                let text = String::from_utf8(out).map_err(|_| {
                    Decision::deny("non-UTF-8 C-quoted path in patch (fail-closed)")
                })?;
                return Ok((text, i + 1));
            }
            b'\\' => {
                i += 1;
                let esc = *bytes.get(i).ok_or_else(|| {
                    Decision::deny("truncated escape in C-quoted patch path (fail-closed)")
                })?;
                let decoded = decode_c_escape(bytes, &mut i, esc)?;
                out.push(decoded);
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    Err(Decision::deny(
        "unterminated C-quoted path in patch (fail-closed)",
    ))
}

fn decode_c_escape(bytes: &[u8], i: &mut usize, esc: u8) -> Result<u8, Decision> {
    let simple = match esc {
        b'\\' => Some(b'\\'),
        b'"' => Some(b'"'),
        b'n' => Some(b'\n'),
        b't' => Some(b'\t'),
        b'r' => Some(b'\r'),
        b'a' => Some(0x07),
        b'b' => Some(0x08),
        b'f' => Some(0x0C),
        b'v' => Some(0x0B),
        _ => None,
    };
    if let Some(b) = simple {
        *i += 1;
        return Ok(b);
    }
    if (b'0'..=b'3').contains(&esc) {
        let d1 = bytes.get(*i + 1).copied();
        let d2 = bytes.get(*i + 2).copied();
        if let (Some(b1 @ b'0'..=b'7'), Some(b2 @ b'0'..=b'7')) = (d1, d2) {
            let val = (esc - b'0') * 64 + (b1 - b'0') * 8 + (b2 - b'0');
            if val == 0 {
                return Err(Decision::deny(
                    "NUL byte escape in C-quoted patch path (fail-closed)",
                ));
            }
            *i += 3;
            return Ok(val);
        }
    }
    Err(Decision::deny(
        "unsupported or malformed escape in C-quoted patch path (fail-closed)",
    ))
}

/// Splits `diff --git` path tokens while decoding C-quoted paths.
fn split_diff_git_tokens(rest: &str) -> Result<Vec<String>, Decision> {
    let mut tokens = Vec::new();
    let bytes = rest.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'"' {
            let (decoded, consumed) = parse_c_quoted_token(&rest[i..])?;
            tokens.push(decoded);
            i += consumed;
        } else {
            let start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            tokens.push(rest[start..i].to_owned());
        }
    }
    Ok(tokens)
}

fn check_git_reset(args: &[EvaluatedWord], engine: &PolicyEngine) -> Decision {
    for arg in args {
        let s = arg.literal.as_str();
        if s == "--" && !arg.has_dynamic {
            break;
        }
        if arg.has_dynamic && s.starts_with('-') {
            return Decision::deny(format!("dynamic git reset flag '{s}' is denied (Level 1)"));
        }
        if is_git_long_flag(s, "--hard", 3)
            || is_git_long_flag(s, "--merge", 4)
            || is_git_long_flag(s, "--keep", 3)
        {
            return engine.perimeter_1b_decision(format!(
                "global mutator 'git reset {s}' requires approval"
            ));
        }
    }
    Decision::allow()
}

fn check_git_clean(args: &[EvaluatedWord], engine: &PolicyEngine) -> Decision {
    for arg in args {
        let s = arg.literal.as_str();
        if s == "--" && !arg.has_dynamic {
            break;
        }
        if arg.has_dynamic && s.starts_with('-') {
            return Decision::deny(format!("dynamic git clean flag '{s}' is denied (Level 1)"));
        }
        if is_git_long_flag(s, "--force", 3)
            || (s.starts_with('-') && !s.starts_with("--") && s[1..].contains(['f', 'x']))
        {
            return engine.perimeter_1b_decision("global mutator 'git clean' requires approval");
        }
    }
    Decision::allow()
}

fn check_git_rm(
    args: &[EvaluatedWord],
    heredocs: &[HeredocInput],
    pipe: &PipeInput,
    gctx: &GitCtx<'_>,
) -> Decision {
    let mut after_dash = false;
    let mut verdict = Decision::allow();
    let mut idx = 0;

    while idx < args.len() {
        let arg = &args[idx];
        let s = arg.literal.as_str();
        if !after_dash {
            if s == "--" && !arg.has_dynamic {
                after_dash = true;
                idx += 1;
                continue;
            }
            if arg.has_dynamic && s.starts_with('-') {
                return Decision::deny(format!("dynamic git rm flag '{s}' is denied (Level 1)"));
            }
            if let Some(d) = try_check_pathspec_from_file_flag(args, &mut idx, heredocs, pipe, gctx)
            {
                verdict = strictest(verdict, d);
                if verdict.kind() == DecisionKind::Deny {
                    return verdict;
                }
                idx += 1;
                continue;
            }
            if s.starts_with('-') {
                idx += 1;
                continue;
            }
        }
        let d = check_pathspec_target(s, gctx);
        verdict = strictest(verdict, d);
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
        idx += 1;
    }
    verdict
}

fn check_git_mv(args: &[EvaluatedWord], gctx: &GitCtx<'_>) -> Decision {
    let mut after_dash = false;
    let mut paths = Vec::new();
    for arg in args {
        let s = arg.literal.as_str();
        if !after_dash {
            if s == "--" && !arg.has_dynamic {
                after_dash = true;
                continue;
            }
            if arg.has_dynamic && s.starts_with('-') {
                return Decision::deny(format!("dynamic git mv flag '{s}' is denied (Level 1)"));
            }
            if s.starts_with('-') {
                continue;
            }
        }
        paths.push(s);
    }

    let mut verdict = Decision::allow();
    for &p in &paths {
        let d = check_shell_path_target(
            p,
            PathOp::DestructiveOrMove,
            false,
            gctx.cwd,
            gctx.cwd_unknown,
            gctx.state.ctx,
            gctx.engine,
        );
        verdict = strictest(verdict, d);
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    }

    if let Some((&dest, sources)) = paths.split_last() {
        let dest_trimmed = dest.trim_end_matches('/');
        for &src in sources {
            if let Some(base) = Path::new(src).file_name().and_then(|n| n.to_str()) {
                let moved_target = if dest_trimmed.is_empty() {
                    format!("/{base}")
                } else {
                    format!("{dest_trimmed}/{base}")
                };
                let d = check_shell_path_target(
                    &moved_target,
                    PathOp::DestructiveOrMove,
                    false,
                    gctx.cwd,
                    gctx.cwd_unknown,
                    gctx.state.ctx,
                    gctx.engine,
                );
                verdict = strictest(verdict, d);
                if verdict.kind() == DecisionKind::Deny {
                    return verdict;
                }
            }
        }
    }
    verdict
}

fn check_git_restore(
    args: &[EvaluatedWord],
    heredocs: &[HeredocInput],
    pipe: &PipeInput,
    gctx: &GitCtx<'_>,
) -> Decision {
    let mut after_dash = false;
    let mut verdict = Decision::allow();
    let mut idx = 0;

    while idx < args.len() {
        let arg = &args[idx];
        let s = arg.literal.as_str();
        if !after_dash {
            if s == "--" && !arg.has_dynamic {
                after_dash = true;
                idx += 1;
                continue;
            }
            if arg.has_dynamic && s.starts_with('-') {
                return Decision::deny(format!(
                    "dynamic git restore flag '{s}' is denied (Level 1)"
                ));
            }
            if let Some(d) = try_check_pathspec_from_file_flag(args, &mut idx, heredocs, pipe, gctx)
            {
                verdict = strictest(verdict, d);
                if verdict.kind() == DecisionKind::Deny {
                    return verdict;
                }
                idx += 1;
                continue;
            }
            if s == "-s"
                || is_git_long_flag(s, "--source", 4)
                || is_git_long_flag(s, "--conflict", 3)
            {
                idx += 2;
                continue;
            }
            if s.starts_with('-') {
                idx += 1;
                continue;
            }
        }
        let d = check_pathspec_target(s, gctx);
        verdict = strictest(verdict, d);
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
        idx += 1;
    }
    verdict
}

fn check_git_checkout(
    args: &[EvaluatedWord],
    heredocs: &[HeredocInput],
    pipe: &PipeInput,
    gctx: &GitCtx<'_>,
) -> Decision {
    let mut after_dash = false;
    let mut verdict = Decision::allow();
    let mut idx = 0;

    while idx < args.len() {
        let arg = &args[idx];
        let s = arg.literal.as_str();
        if !after_dash {
            if s == "--" && !arg.has_dynamic {
                after_dash = true;
                idx += 1;
                continue;
            }
            if arg.has_dynamic && s.starts_with('-') {
                return Decision::deny(format!(
                    "dynamic git checkout flag '{s}' is denied (Level 1)"
                ));
            }
            if let Some(d) = try_check_pathspec_from_file_flag(args, &mut idx, heredocs, pipe, gctx)
            {
                verdict = strictest(verdict, d);
                if verdict.kind() == DecisionKind::Deny {
                    return verdict;
                }
                idx += 1;
                continue;
            }
            if matches!(s, "-b" | "-B")
                || is_git_long_flag(s, "--orphan", 4)
                || is_git_long_flag(s, "--conflict", 3)
            {
                idx += 2;
                continue;
            }
            if is_git_long_flag(s, "--force", 3)
                || (s.starts_with('-') && !s.starts_with("--") && s[1..].contains('f'))
            {
                verdict = strictest(
                    verdict,
                    gctx.engine
                        .perimeter_1b_decision("git checkout --force requires approval"),
                );
                if verdict.kind() == DecisionKind::Deny {
                    return verdict;
                }
                idx += 1;
                continue;
            }
            if s.starts_with('-') {
                idx += 1;
                continue;
            }
        }
        let d = check_pathspec_target(s, gctx);
        verdict = strictest(verdict, d);
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
        idx += 1;
    }
    verdict
}

fn try_check_pathspec_from_file_flag(
    args: &[EvaluatedWord],
    idx: &mut usize,
    heredocs: &[HeredocInput],
    pipe: &PipeInput,
    gctx: &GitCtx<'_>,
) -> Option<Decision> {
    let s = args[*idx].literal.as_str();
    if let Some(file) = split_git_long_flag_eq(s, "--pathspec-from-file", 13) {
        return Some(check_pathspec_from_file(file, heredocs, pipe, gctx));
    }
    if is_git_long_flag(s, "--pathspec-from-file", 13) {
        *idx += 1;
        let file = args.get(*idx).map_or("", |w| w.literal.as_str());
        return Some(check_pathspec_from_file(file, heredocs, pipe, gctx));
    }
    None
}

fn check_pathspec_from_file(
    file: &str,
    heredocs: &[HeredocInput],
    pipe: &PipeInput,
    gctx: &GitCtx<'_>,
) -> Decision {
    if !is_stdin_path(file) {
        return gctx.engine.perimeter_1b_decision(format!(
            "git --pathspec-from-file '{file}' requires approval"
        ));
    }

    let mut verdict = Decision::allow();
    for doc in heredocs {
        verdict = strictest(verdict, check_pathspec_lines(&doc.literal, gctx));
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    }
    if heredocs.iter().any(|d| d.has_dynamic) {
        verdict = strictest(
            verdict,
            gctx.engine.perimeter_1b_decision(
                "git --pathspec-from-file with dynamic heredoc requires approval",
            ),
        );
    }
    match extract_piped_payload(pipe) {
        PipedPayload::Static(text) => {
            verdict = strictest(verdict, check_pathspec_lines(&text, gctx));
        }
        PipedPayload::Opaque => {
            verdict = strictest(
                verdict,
                gctx.engine.perimeter_1b_decision(
                    "git --pathspec-from-file with opaque stdin requires approval",
                ),
            );
        }
        PipedPayload::None => {
            if heredocs.is_empty() {
                verdict = strictest(
                    verdict,
                    gctx.engine.perimeter_1b_decision(
                        "git --pathspec-from-file with opaque stdin requires approval",
                    ),
                );
            }
        }
    }
    verdict
}

fn check_pathspec_lines(text: &str, gctx: &GitCtx<'_>) -> Decision {
    let mut verdict = Decision::allow();
    for entry in text.split(['\n', '\r', '\0']) {
        if entry.is_empty() {
            continue;
        }
        let d = check_pathspec_target(entry, gctx);
        verdict = strictest(verdict, d);
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    }
    verdict
}

fn eval_git_pathspec(
    target: &str,
    mode: PathTargetMode,
    eff_cwd: &Path,
    gctx: &GitCtx<'_>,
) -> Decision {
    check_shell_path_target_with_mode(
        target,
        PathTargetOpts {
            op: PathOp::DestructiveOrMove,
            hardlink: false,
            mode,
        },
        eff_cwd,
        gctx.cwd_unknown,
        gctx.state.ctx,
        gctx.engine,
    )
}

fn check_pathspec_target(raw: &str, gctx: &GitCtx<'_>) -> Decision {
    if !raw.starts_with(':') {
        return eval_git_pathspec(raw, PathTargetMode::GitDefault, gctx.cwd, gctx);
    }
    if let Some(rest) = raw.strip_prefix(":/") {
        let target = if rest.is_empty() { "." } else { rest };
        return eval_git_pathspec(
            target,
            PathTargetMode::GitDefault,
            gctx.state.ctx.repo_root,
            gctx,
        );
    }
    let Some(after_open) = raw.strip_prefix(":(") else {
        return Decision::deny(format!(
            "unsupported git pathspec magic '{raw}' is denied (fail-closed)"
        ));
    };
    let Some((magic_str, path_part)) = after_open.split_once(')') else {
        return Decision::deny(format!(
            "malformed git pathspec magic '{raw}' is denied (fail-closed)"
        ));
    };

    let mut is_top = false;
    let mut is_literal = false;
    let mut is_glob = false;
    if !magic_str.is_empty() {
        for kw in magic_str.split(',') {
            match kw {
                "top" => is_top = true,
                "literal" => is_literal = true,
                "glob" => is_glob = true,
                "icase" => {}
                _ => {
                    return Decision::deny(format!(
                        "unsupported git pathspec magic '{raw}' is denied (fail-closed)"
                    ));
                }
            }
        }
    }
    if is_literal && is_glob {
        return Decision::deny(format!(
            "incompatible git pathspec magic 'literal' and 'glob' in '{raw}' (fail-closed)"
        ));
    }

    let target = if path_part.is_empty() { "." } else { path_part };
    let eff_cwd = if is_top {
        gctx.state.ctx.repo_root
    } else {
        gctx.cwd
    };
    let mode = if is_literal {
        PathTargetMode::GitLiteral
    } else if is_glob {
        PathTargetMode::GitGlob
    } else {
        PathTargetMode::GitDefault
    };
    eval_git_pathspec(target, mode, eff_cwd, gctx)
}
