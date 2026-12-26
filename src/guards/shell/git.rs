//! Git-specific AST command inspection (hooks, CI-skip commits, config, indirect mutators).

use std::path::{Path, PathBuf};

use crate::guards::paths::{PathOp, strictest};
use crate::policy::PolicyEngine;
use crate::{Decision, DecisionKind};

use super::globs::check_shell_path_target;
use super::interpreters::{PipedPayload, extract_piped_payload};
use super::words::EvaluatedWord;
use super::wrappers::apply_dir_change;
use super::{EvalState, HeredocInput, PipeInput, level2_if_active};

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
        "push" => check_git_hook_subcmd("push", sub_args, true, false, engine),
        "merge" => check_git_hook_subcmd("merge", sub_args, true, true, engine),
        "rebase" => check_git_hook_subcmd("rebase", sub_args, false, false, engine),
        "cherry-pick" => check_git_hook_subcmd("cherry-pick", sub_args, false, false, engine),
        "am" => check_git_hook_subcmd("am", sub_args, false, false, engine),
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

    if s == "-C" {
        *idx += 1;
        if let Some(dir) = args.get(*idx) {
            apply_dir_change(&dir.literal, dir.has_dynamic, git_cwd, git_cwd_unknown);
        }
        return Decision::allow();
    }
    if let Some(dir) = s.strip_prefix("-C") {
        apply_dir_change(dir, arg.has_dynamic, git_cwd, git_cwd_unknown);
        return Decision::allow();
    }
    if s == "-c" || s == "--config-env" {
        *idx += 1;
        if let Some(kv) = args.get(*idx) {
            return check_git_config_kv(&kv.literal, kv.has_dynamic);
        }
        return Decision::allow();
    }
    if let Some(kv) = s
        .strip_prefix("-c")
        .or_else(|| s.strip_prefix("--config-env="))
    {
        return check_git_config_kv(kv, arg.has_dynamic);
    }
    if is_forbidden_git_global_flag(s) {
        return Decision::deny(format!(
            "overriding git directory/exec-path via '{s}' is denied (Level 1)"
        ));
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
            | "core.attributesfile"
            | "core.excludesfile"
            | "core.commentchar"
            | "core.commentstring"
            | "status.showuntrackedfiles"
            | "diff.external"
            | "clean.requireforce"
            | "include.path"
    ) || lower.starts_with("alias.")
        || lower.starts_with("filter.")
        || lower.starts_with("pager.")
        || has_subsection_key(&lower, "includeif.", ".path")
        || has_subsection_key(&lower, "diff.", ".textconv")
        || has_subsection_key(&lower, "diff.", ".command")
        || has_subsection_key(&lower, "merge.", ".driver")
        || (lower.starts_with("gpg.")
            && lower
                .rsplit_once('.')
                .is_some_and(|(_, suffix)| suffix == "program"))
}

fn has_subsection_key(lower: &str, prefix: &str, suffix: &str) -> bool {
    lower
        .strip_prefix(prefix)
        .and_then(|rest| rest.strip_suffix(suffix))
        .is_some_and(|subsection| !subsection.is_empty())
}

fn check_git_add(args: &[EvaluatedWord], engine: &PolicyEngine) -> Decision {
    let mut idx = 0;
    while idx < args.len() {
        let s = args[idx].literal.as_str();
        if s == "--" {
            break;
        }
        if is_git_long_flag(s, "--pathspec-from-file", 13) {
            idx += 2;
            continue;
        }
        if is_git_long_flag(s, "--force", 3)
            || is_git_long_flag(s, "--chmod", 3)
            || split_git_long_flag_eq(s, "--chmod", 3).is_some()
            || (s.starts_with('-') && !s.starts_with("--") && s.len() > 1 && s[1..].contains('f'))
        {
            return level2_if_active(engine, format!("git add flag '{s}' requires approval"));
        }
        idx += 1;
    }
    Decision::allow()
}

fn check_git_config_kv(kv: &str, has_dynamic: bool) -> Decision {
    if has_dynamic {
        return Decision::deny("dynamic git config override is denied (Level 1)");
    }
    let key = kv.split_once('=').map_or(kv, |(k, _)| k).trim();
    if is_forbidden_git_config_key(key) {
        Decision::deny(format!("overriding git config '{key}' is denied (Level 1)"))
    } else {
        Decision::allow()
    }
}

fn check_git_commit(
    args: &[EvaluatedWord],
    heredocs: &[HeredocInput],
    pipe: &PipeInput,
    engine: &PolicyEngine,
) -> Decision {
    let mut verdict = Decision::allow();
    let mut has_amend = false;
    let mut has_no_edit = false;
    let mut idx = 0;

    while idx < args.len() {
        let s = args[idx].literal.as_str();
        if s == "--" {
            break;
        }
        if is_no_verify_flag(s) {
            return Decision::deny("git commit --no-verify is denied (Level 1)");
        }
        let step = check_commit_arg(
            args,
            &mut idx,
            heredocs,
            pipe,
            engine,
            &mut has_amend,
            &mut has_no_edit,
        );
        verdict = strictest(verdict, step);
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
        idx += 1;
    }

    if has_amend && has_no_edit {
        verdict = strictest(
            verdict,
            level2_if_active(engine, "git commit --amend --no-edit requires approval"),
        );
    }
    verdict
}

fn check_commit_arg(
    args: &[EvaluatedWord],
    idx: &mut usize,
    heredocs: &[HeredocInput],
    pipe: &PipeInput,
    engine: &PolicyEngine,
    has_amend: &mut bool,
    has_no_edit: &mut bool,
) -> Decision {
    let s = args[*idx].literal.as_str();
    if is_git_long_flag(s, "--amend", 4) {
        *has_amend = true;
        return Decision::allow();
    }
    if is_git_long_flag(s, "--no-edit", 6) {
        *has_no_edit = true;
        return Decision::allow();
    }
    if let Some(msg) = split_git_long_flag_eq(s, "--message", 6)
        .or_else(|| split_git_long_flag_eq(s, "--trailer", 4))
    {
        return check_commit_message(msg, args[*idx].has_dynamic, engine);
    }
    if is_git_long_flag(s, "--message", 6) || is_git_long_flag(s, "--trailer", 4) {
        *idx += 1;
        if let Some(msg) = args.get(*idx) {
            return check_commit_message(&msg.literal, msg.has_dynamic, engine);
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
        return level2_if_active(
            engine,
            format!("non-static git commit message source '{s}' requires approval"),
        );
    }
    if s.starts_with('-') && !s.starts_with("--") {
        return check_commit_short_flags(args, idx, heredocs, pipe, engine);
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
        ("--reuse-message", 6),
        ("--reedit-message", 6),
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
                let (msg, is_dynamic) = if rest.is_empty() {
                    *idx += 1;
                    args.get(*idx)
                        .map_or(("", false), |w| (w.literal.as_str(), w.has_dynamic))
                } else {
                    (rest, cluster_dynamic)
                };
                return check_commit_message(msg, is_dynamic, engine);
            }
            'F' => {
                let file = if rest.is_empty() {
                    *idx += 1;
                    args.get(*idx).map_or("", |w| w.literal.as_str())
                } else {
                    rest
                };
                return check_commit_file_arg(file, heredocs, pipe, engine);
            }
            't' | 'C' | 'c' => {
                if rest.is_empty() {
                    *idx += 1;
                }
                return level2_if_active(
                    engine,
                    format!("non-static git commit message flag '-{ch}' requires approval"),
                );
            }
            _ => {}
        }
    }
    Decision::allow()
}

fn check_commit_message(msg: &str, has_dynamic: bool, engine: &PolicyEngine) -> Decision {
    let ci_check = check_ci_skip_message(msg, engine);
    if ci_check.kind() == DecisionKind::Deny {
        return ci_check;
    }
    if has_dynamic {
        return level2_if_active(engine, "dynamic git commit message requires approval");
    }
    Decision::allow()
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
        if heredocs.iter().any(|doc| doc.has_dynamic) {
            return level2_if_active(
                engine,
                "git commit -F - with dynamic heredoc/here-string requires approval",
            );
        }
        return match extract_piped_payload(pipe) {
            PipedPayload::Static(msg) => check_ci_skip_message(&msg, engine),
            PipedPayload::Opaque => level2_if_active(
                engine,
                "git commit -F - with dynamic stdin requires approval",
            ),
            PipedPayload::None => {
                if heredocs.is_empty() {
                    level2_if_active(
                        engine,
                        "git commit -F - with dynamic stdin requires approval",
                    )
                } else {
                    Decision::allow()
                }
            }
        };
    }
    level2_if_active(
        engine,
        format!("non-static git commit message file '{file}' requires approval"),
    )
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
    let mut idx = 0;

    while idx < args.len() {
        let arg = &args[idx];
        let s = arg.literal.as_str();
        if !after_dash && s == "--" {
            after_dash = true;
            idx += 1;
            continue;
        }
        if !after_dash && s.starts_with('-') {
            let flag_d = check_git_config_flag(args, &mut idx, gctx);
            verdict = strictest(verdict, flag_d);
            if verdict.kind() == DecisionKind::Deny {
                return verdict;
            }
            idx += 1;
            continue;
        }
        let pos_d = check_git_config_positional(arg, pos_idx, &mut first_is_subcmd);
        verdict = strictest(verdict, pos_d);
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
        pos_idx += 1;
        idx += 1;
    }
    verdict
}

fn check_git_config_flag(args: &[EvaluatedWord], idx: &mut usize, gctx: &GitCtx<'_>) -> Decision {
    let s = args[*idx].literal.as_str();
    if is_git_long_flag(s, "--rename-section", 10) {
        return Decision::deny("git config --rename-section is denied (Level 1)");
    }
    if s == "-f" || is_git_long_flag(s, "--file", 5) {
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
    if let Some(path) = s
        .strip_prefix("-f")
        .filter(|p| !p.is_empty())
        .or_else(|| split_git_long_flag_eq(s, "--file", 5))
    {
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
    if matches!(
        s,
        "--blob" | "--type" | "--default" | "--value" | "--comment"
    ) {
        *idx += 1;
    }
    Decision::allow()
}

fn check_git_config_positional(
    arg: &EvaluatedWord,
    pos_idx: usize,
    first_is_subcmd: &mut bool,
) -> Decision {
    let s = arg.literal.as_str();
    if pos_idx == 0 && s == "rename-section" {
        return Decision::deny("git config rename-section is denied (Level 1)");
    }
    if pos_idx == 0
        && matches!(
            s,
            "set" | "unset" | "get" | "list" | "edit" | "remove-section"
        )
    {
        *first_is_subcmd = true;
        return Decision::allow();
    }
    if is_forbidden_git_config_key(s) {
        return Decision::deny(format!(
            "modifying git config '{s}' via git config is denied (Level 1)"
        ));
    }
    let is_key_pos = (pos_idx == 0 && !*first_is_subcmd) || (pos_idx == 1 && *first_is_subcmd);
    if is_key_pos && arg.has_dynamic {
        return Decision::deny("modifying dynamic git config key is denied (Level 1)");
    }
    Decision::allow()
}

fn check_git_update_index(args: &[EvaluatedWord]) -> Decision {
    for arg in args {
        let s = arg.literal.as_str();
        if s == "--" {
            break;
        }
        if is_git_long_flag(s, "--skip-worktree", 8)
            || is_git_long_flag(s, "--assume-unchanged", 10)
        {
            return Decision::deny(format!("git update-index '{s}' is denied (Level 1)"));
        }
    }
    Decision::allow()
}

fn check_git_hook_subcmd(
    subcmd: &str,
    args: &[EvaluatedWord],
    allow_short_n: bool,
    check_merge_msg: bool,
    engine: &PolicyEngine,
) -> Decision {
    let mut verdict = Decision::allow();
    let mut idx = 0;
    while idx < args.len() {
        let s = args[idx].literal.as_str();
        if s == "--" {
            break;
        }
        if is_no_verify_flag(s) {
            return Decision::deny(format!("git {subcmd} --no-verify is denied (Level 1)"));
        }
        if check_merge_msg {
            if let Some(msg) = split_git_long_flag_eq(s, "--message", 6) {
                verdict = strictest(
                    verdict,
                    check_commit_message(msg, args[idx].has_dynamic, engine),
                );
            } else if is_git_long_flag(s, "--message", 6) {
                idx += 1;
                if let Some(msg) = args.get(idx) {
                    verdict = strictest(
                        verdict,
                        check_commit_message(&msg.literal, msg.has_dynamic, engine),
                    );
                }
            }
        }
        if s.starts_with('-') && !s.starts_with("--") && s.len() > 1 {
            let short_d = check_hook_subcmd_short(
                subcmd,
                args,
                &mut idx,
                allow_short_n,
                check_merge_msg,
                engine,
            );
            verdict = strictest(verdict, short_d);
        }
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
        idx += 1;
    }
    verdict
}

fn check_hook_subcmd_short(
    subcmd: &str,
    args: &[EvaluatedWord],
    idx: &mut usize,
    allow_short_n: bool,
    check_merge_msg: bool,
    engine: &PolicyEngine,
) -> Decision {
    let cluster = &args[*idx].literal[1..];
    let cluster_dynamic = args[*idx].has_dynamic;
    for (pos, ch) in cluster.char_indices() {
        let rest = &cluster[pos + ch.len_utf8()..];
        if ch == 'n' && allow_short_n {
            return Decision::deny(format!("git {subcmd} -n is denied (Level 1)"));
        }
        if ch == 'm' && check_merge_msg {
            let (msg, is_dynamic) = if rest.is_empty() {
                *idx += 1;
                args.get(*idx)
                    .map_or(("", false), |w| (w.literal.as_str(), w.has_dynamic))
            } else {
                (rest, cluster_dynamic)
            };
            return check_commit_message(msg, is_dynamic, engine);
        }
    }
    Decision::allow()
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
        let s = sub_args[idx].literal.as_str();
        if s == "--" {
            break;
        }
        if s == "--directory" {
            idx += 1;
            if let Some(dir) = sub_args.get(idx) {
                apply_dir_change(
                    &dir.literal,
                    dir.has_dynamic,
                    &mut eff_cwd,
                    &mut eff_unknown,
                );
            }
        } else if let Some(dir) = s.strip_prefix("--directory=") {
            apply_dir_change(
                dir,
                sub_args[idx].has_dynamic,
                &mut eff_cwd,
                &mut eff_unknown,
            );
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
        level2_if_active(
            gctx.engine,
            "indirect mutator 'git apply' requires approval",
        ),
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
        if s == "--" {
            break;
        }
        if is_git_long_flag(s, "--hard", 4)
            || is_git_long_flag(s, "--merge", 5)
            || is_git_long_flag(s, "--keep", 4)
        {
            return level2_if_active(
                engine,
                format!("global mutator 'git reset {s}' requires approval"),
            );
        }
    }
    Decision::allow()
}

fn check_git_clean(args: &[EvaluatedWord], engine: &PolicyEngine) -> Decision {
    for arg in args {
        let s = arg.literal.as_str();
        if s == "--" {
            break;
        }
        if is_git_long_flag(s, "--force", 4)
            || (s.starts_with('-') && !s.starts_with("--") && s[1..].contains(['f', 'x']))
        {
            return level2_if_active(engine, "global mutator 'git clean' requires approval");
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
        let s = args[idx].literal.as_str();
        if !after_dash {
            if s == "--" {
                after_dash = true;
                idx += 1;
                continue;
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
        let s = args[idx].literal.as_str();
        if !after_dash {
            if s == "--" {
                after_dash = true;
                idx += 1;
                continue;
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
            if matches!(s, "-s" | "--source" | "--conflict") {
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
        let s = args[idx].literal.as_str();
        if !after_dash {
            if s == "--" {
                after_dash = true;
                idx += 1;
                continue;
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
            if matches!(s, "-b" | "-B" | "--orphan" | "--conflict") {
                idx += 2;
                continue;
            }
            if is_git_long_flag(s, "--force", 4)
                || (s.starts_with('-') && !s.starts_with("--") && s[1..].contains('f'))
            {
                verdict = strictest(
                    verdict,
                    level2_if_active(gctx.engine, "git checkout --force requires approval"),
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
        return level2_if_active(
            gctx.engine,
            format!("git --pathspec-from-file '{file}' requires approval"),
        );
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
            level2_if_active(
                gctx.engine,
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
                level2_if_active(
                    gctx.engine,
                    "git --pathspec-from-file with opaque stdin requires approval",
                ),
            );
        }
        PipedPayload::None => {
            if heredocs.is_empty() {
                verdict = strictest(
                    verdict,
                    level2_if_active(
                        gctx.engine,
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

fn check_pathspec_target(raw: &str, gctx: &GitCtx<'_>) -> Decision {
    if !raw.starts_with(':') {
        return check_shell_path_target(
            raw,
            PathOp::DestructiveOrMove,
            false,
            gctx.cwd,
            gctx.cwd_unknown,
            gctx.state.ctx,
            gctx.engine,
        );
    }
    if let Some(rest) = raw.strip_prefix(":/") {
        let target = if rest.is_empty() { "." } else { rest };
        return check_shell_path_target(
            target,
            PathOp::DestructiveOrMove,
            false,
            gctx.state.ctx.repo_root,
            gctx.cwd_unknown,
            gctx.state.ctx,
            gctx.engine,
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
    if !magic_str.is_empty() {
        for kw in magic_str.split(',') {
            match kw {
                "top" => is_top = true,
                "literal" | "icase" | "glob" => {}
                _ => {
                    return Decision::deny(format!(
                        "unsupported git pathspec magic '{raw}' is denied (fail-closed)"
                    ));
                }
            }
        }
    }

    let target = if path_part.is_empty() { "." } else { path_part };
    let eff_cwd = if is_top {
        gctx.state.ctx.repo_root
    } else {
        gctx.cwd
    };
    check_shell_path_target(
        target,
        PathOp::DestructiveOrMove,
        false,
        eff_cwd,
        gctx.cwd_unknown,
        gctx.state.ctx,
        gctx.engine,
    )
}
