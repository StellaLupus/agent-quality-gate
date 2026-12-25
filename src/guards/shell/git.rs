//! Git-specific AST command inspection (hooks, CI-skip commits, config, indirect mutators).

use std::path::{Path, PathBuf};

use crate::guards::paths::{PathOp, strictest};
use crate::policy::PolicyEngine;
use crate::{Decision, DecisionKind};

use super::globs::{check_shell_path_target, contains_glob_meta};
use super::interpreters::{PipedPayload, extract_piped_payload};
use super::words::EvaluatedWord;
use super::{EvalState, HeredocInput, PipeInput};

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

    match subcmd.literal.as_str() {
        "commit" => check_git_commit(sub_args, heredocs, pipe, engine),
        "config" => check_git_config(sub_args),
        "update-index" => check_git_update_index(sub_args),
        "apply" => check_git_apply(sub_args, heredocs, &git_cwd, git_cwd_unknown, state, engine),
        "reset" => check_git_reset(sub_args, engine),
        "clean" => check_git_clean(sub_args, engine),
        "restore" => check_git_restore(sub_args, &git_cwd, git_cwd_unknown, state, engine),
        "checkout" => check_git_checkout(sub_args, &git_cwd, git_cwd_unknown, state, engine),
        _ => Decision::allow(),
    }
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
    if s == "-c" {
        *idx += 1;
        if let Some(kv) = args.get(*idx) {
            return check_git_config_kv(&kv.literal);
        }
        return Decision::allow();
    }
    if let Some(kv) = s.strip_prefix("-c") {
        return check_git_config_kv(kv);
    }
    if s == "--config-env" {
        *idx += 1;
        if let Some(kv) = args.get(*idx) {
            return check_git_config_kv(&kv.literal);
        }
        return Decision::allow();
    }
    if let Some(kv) = s.strip_prefix("--config-env=") {
        return check_git_config_kv(kv);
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

fn apply_dir_change(dir: &str, has_dynamic: bool, cwd: &mut PathBuf, cwd_unknown: &mut bool) {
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

fn is_forbidden_git_global_flag(s: &str) -> bool {
    matches!(s, "--git-dir" | "--work-tree" | "--exec-path")
        || s.starts_with("--git-dir=")
        || s.starts_with("--work-tree=")
        || s.starts_with("--exec-path=")
}

fn check_git_config_kv(kv: &str) -> Decision {
    let key = kv.split_once('=').map_or(kv, |(k, _)| k).trim();
    if key.eq_ignore_ascii_case("core.hookspath") {
        Decision::deny("overriding git core.hooksPath is denied (Level 1)")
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
        if s == "--amend" {
            has_amend = true;
        } else if s == "--no-edit" {
            has_no_edit = true;
        } else if let Some(msg) = s.strip_prefix("--message=") {
            verdict = strictest(
                verdict,
                check_commit_message(msg, args[idx].has_dynamic, engine),
            );
        } else if s == "--message" {
            idx += 1;
            if let Some(msg) = args.get(idx) {
                verdict = strictest(
                    verdict,
                    check_commit_message(&msg.literal, msg.has_dynamic, engine),
                );
            }
        } else if let Some(file) = s.strip_prefix("--file=") {
            verdict = strictest(verdict, check_commit_file_arg(file, heredocs, pipe, engine));
        } else if s == "--file" {
            idx += 1;
            let file = args.get(idx).map_or("", |w| w.literal.as_str());
            verdict = strictest(verdict, check_commit_file_arg(file, heredocs, pipe, engine));
        } else if is_non_static_commit_long_flag(s) {
            verdict = strictest(
                verdict,
                engine.level2_decision(format!(
                    "non-static git commit message source '{s}' requires approval"
                )),
            );
        } else if s.starts_with('-') && !s.starts_with("--") {
            let short_verdict = check_commit_short_flags(args, &mut idx, heredocs, pipe, engine);
            verdict = strictest(verdict, short_verdict);
        }

        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
        idx += 1;
    }

    if has_amend && has_no_edit {
        verdict = strictest(
            verdict,
            engine.level2_decision("git commit --amend --no-edit requires approval"),
        );
    }
    verdict
}

fn is_no_verify_flag(s: &str) -> bool {
    s.len() >= 6 && "--no-verify".starts_with(s)
}

fn is_non_static_commit_long_flag(s: &str) -> bool {
    matches!(s, "--template" | "--reuse-message" | "--reedit-message")
        || s.starts_with("--template=")
        || s.starts_with("--reuse-message=")
        || s.starts_with("--reedit-message=")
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
                return engine.level2_decision(format!(
                    "non-static git commit message flag '-{ch}' requires approval"
                ));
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
        return engine.level2_decision("dynamic git commit message requires approval");
    }
    Decision::allow()
}

fn check_commit_file_arg(
    file: &str,
    heredocs: &[HeredocInput],
    pipe: &PipeInput,
    engine: &PolicyEngine,
) -> Decision {
    if file == "-" || file == "/dev/stdin" {
        for doc in heredocs {
            let d = check_ci_skip_message(&doc.literal, engine);
            if d.kind() == DecisionKind::Deny {
                return d;
            }
        }
        if heredocs.iter().any(|doc| doc.has_dynamic) {
            return engine.level2_decision(
                "git commit -F - with dynamic heredoc/here-string requires approval",
            );
        }
        match extract_piped_payload(pipe) {
            PipedPayload::Static(msg) => {
                let d = check_ci_skip_message(&msg, engine);
                if d.kind() == DecisionKind::Deny {
                    return d;
                }
                return Decision::allow();
            }
            PipedPayload::Opaque => {
                return engine
                    .level2_decision("git commit -F - with dynamic stdin requires approval");
            }
            PipedPayload::None => {
                if heredocs.is_empty() {
                    return engine
                        .level2_decision("git commit -F - with dynamic stdin requires approval");
                }
                return Decision::allow();
            }
        }
    }
    engine.level2_decision(format!(
        "non-static git commit message file '{file}' requires approval"
    ))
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

fn check_git_config(args: &[EvaluatedWord]) -> Decision {
    for arg in args {
        if arg.literal.eq_ignore_ascii_case("core.hookspath") {
            return Decision::deny(
                "modifying git core.hooksPath via git config is denied (Level 1)",
            );
        }
    }
    Decision::allow()
}

fn check_git_update_index(args: &[EvaluatedWord]) -> Decision {
    for arg in args {
        if matches!(
            arg.literal.as_str(),
            "--skip-worktree" | "--assume-unchanged"
        ) {
            return Decision::deny(format!(
                "git update-index '{}' is denied (Level 1)",
                arg.literal
            ));
        }
    }
    Decision::allow()
}

fn check_git_apply(
    sub_args: &[EvaluatedWord],
    heredocs: &[HeredocInput],
    git_cwd: &Path,
    git_cwd_unknown: bool,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut eff_cwd = git_cwd.to_path_buf();
    let mut eff_unknown = git_cwd_unknown;
    let mut idx = 0;
    while idx < sub_args.len() {
        let s = sub_args[idx].literal.as_str();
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
        }
        idx += 1;
    }

    let mut verdict = check_patch_heredocs(heredocs, &eff_cwd, eff_unknown, state, engine);
    if verdict.kind() == DecisionKind::Deny {
        return verdict;
    }
    verdict = strictest(
        verdict,
        engine.level2_decision("indirect mutator 'git apply' requires approval"),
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
    let mut verdict = Decision::allow();
    for doc in heredocs {
        for line in doc.literal.lines() {
            for candidate in extract_patch_paths(line) {
                let d = check_shell_path_target(
                    candidate,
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

fn extract_patch_paths(line: &str) -> Vec<&str> {
    let mut paths = Vec::new();
    if let Some(rest) = line
        .strip_prefix("--- ")
        .or_else(|| line.strip_prefix("+++ "))
        .or_else(|| line.strip_prefix("rename from "))
        .or_else(|| line.strip_prefix("rename to "))
        .or_else(|| line.strip_prefix("copy from "))
        .or_else(|| line.strip_prefix("copy to "))
    {
        let raw = rest.split('\t').next().unwrap_or(rest).trim();
        let trimmed = raw.trim_matches('"');
        if trimmed != "/dev/null" {
            let cleaned = trimmed
                .strip_prefix("a/")
                .or_else(|| trimmed.strip_prefix("b/"))
                .unwrap_or(trimmed);
            if !cleaned.is_empty() {
                paths.push(cleaned);
            }
        }
    } else if let Some(rest) = line.strip_prefix("diff --git ") {
        for tok in split_diff_git_tokens(rest) {
            let cleaned = tok
                .strip_prefix("a/")
                .or_else(|| tok.strip_prefix("b/"))
                .unwrap_or(tok);
            if !cleaned.is_empty() {
                paths.push(cleaned);
            }
        }
    }
    paths
}

/// Splits `diff --git` path tokens while preserving double-quoted paths containing spaces.
fn split_diff_git_tokens(rest: &str) -> Vec<&str> {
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
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            tokens.push(&rest[start..i]);
            if i < bytes.len() {
                i += 1;
            }
        } else {
            let start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            tokens.push(&rest[start..i]);
        }
    }
    tokens
}

fn check_git_reset(args: &[EvaluatedWord], engine: &PolicyEngine) -> Decision {
    if args.iter().any(|a| a.literal == "--hard") {
        engine.level2_decision("global mutator 'git reset --hard' requires approval")
    } else {
        Decision::allow()
    }
}

fn check_git_clean(args: &[EvaluatedWord], engine: &PolicyEngine) -> Decision {
    for arg in args {
        let s = arg.literal.as_str();
        if s == "--force"
            || (s.starts_with('-') && !s.starts_with("--") && s[1..].contains(['f', 'x']))
        {
            return engine.level2_decision("global mutator 'git clean' requires approval");
        }
    }
    Decision::allow()
}

fn check_git_restore(
    args: &[EvaluatedWord],
    git_cwd: &Path,
    git_cwd_unknown: bool,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut after_dash = false;
    let mut skip_next = false;
    let mut verdict = Decision::allow();
    for arg in args {
        if skip_next {
            skip_next = false;
            continue;
        }
        let s = arg.literal.as_str();
        if !after_dash {
            if s == "--" {
                after_dash = true;
                continue;
            }
            if matches!(s, "-s" | "--source" | "--conflict") {
                skip_next = true;
                continue;
            }
            if s.starts_with('-') {
                continue;
            }
        }
        let d = check_shell_path_target(
            s,
            PathOp::DestructiveOrMove,
            false,
            git_cwd,
            git_cwd_unknown,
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

fn check_git_checkout(
    args: &[EvaluatedWord],
    git_cwd: &Path,
    git_cwd_unknown: bool,
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let Some(dash_pos) = args.iter().position(|a| a.literal == "--") else {
        return Decision::allow();
    };
    let mut verdict = Decision::allow();
    for arg in args.get(dash_pos + 1..).unwrap_or(&[]) {
        let d = check_shell_path_target(
            &arg.literal,
            PathOp::DestructiveOrMove,
            false,
            git_cwd,
            git_cwd_unknown,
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
