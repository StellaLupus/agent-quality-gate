//! Self-execution protection for `quality-guard`, `.quality-gate/*`, and `run-hook.sh`.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use globset::{GlobBuilder, GlobMatcher};

#[cfg(unix)]
use crate::guards::paths::resolve_path_literal;
use crate::guards::paths::{PathContext, ResolvedPath, resolve_path};
use crate::policy::{GuardMode, PolicyEngine, Scope};
use crate::{Decision, DecisionKind};

use super::globs::{contains_extglob, expand_braces};
use super::mutators::{cmd_basename, reject_dynamic_flag};
use super::words::EvaluatedWord;
use super::{EvalState, HeredocInput, PipeInput};

const QUALITY_GUARD_NAMES: &[&str] = &["quality-guard", "quality-guard.exe"];
const RUN_HOOK_NAMES: &[&str] = &["run-hook.sh"];

const QUALITY_GUARD_READONLY_SUBCOMMANDS: &[&str] = &[
    "check-diff",
    "check-commit-msg",
    "inspect",
    "doctor",
    "verify",
    "--version",
    "-V",
    "--help",
    "-h",
];

/// Returns `true` if `word` may execute `quality-guard`, `run-hook.sh`, or anything inside `.quality-gate`.
pub(super) fn is_self_exec_target(word: &EvaluatedWord, state: &EvalState<'_>) -> bool {
    if word_overlaps_basenames(word, QUALITY_GUARD_NAMES) {
        return true;
    }
    if is_script_like_word(word) {
        return check_script_target(word, state).kind() != DecisionKind::Allow;
    }
    false
}

/// Checks direct command execution for `quality-guard` binary calls and direct script execution.
pub(super) fn check_direct_invocation(
    cmd_word: &EvaluatedWord,
    args: &[EvaluatedWord],
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let is_literal = is_literal_word(cmd_word);
    let is_literal_qg_name =
        is_literal && is_quality_guard_literal_name(cmd_basename(&cmd_word.literal));
    if !is_literal_qg_name && word_overlaps_basenames(cmd_word, QUALITY_GUARD_NAMES) {
        return Decision::deny(format!(
            "dynamic or globbed quality-guard invocation '{}' is denied (Level 1)",
            cmd_word.literal
        ));
    }
    let has_sep = cmd_word.literal.contains(['/', '\\']);
    if is_literal_qg_name
        || (is_literal && has_sep && literal_resolves_to_quality_guard(&cmd_word.literal, state))
    {
        if has_sep {
            let path_verdict = check_script_target_with_mode(cmd_word, state, false);
            if path_verdict.kind() == DecisionKind::Deny {
                return path_verdict;
            }
        }
        return check_quality_guard_subcommand(args, state, engine);
    }
    if is_script_like_word(cmd_word) {
        return check_script_target(cmd_word, state);
    }
    Decision::allow()
}

/// Checks `.` / `source` builtin invocations.
pub(super) fn check_source_builtin(args: &[EvaluatedWord], state: &EvalState<'_>) -> Decision {
    let mut idx = 0;
    if let Some(first) = args.first()
        && first.literal == "--"
    {
        if let Err(deny) = reject_dynamic_flag(first, "source") {
            return deny;
        }
        idx = 1;
    }
    let Some(target) = args.get(idx) else {
        return Decision::allow();
    };
    check_script_target(target, state)
}

/// Checks whether an executed/sourced script path touches `.quality-gate`, `run-hook.sh`, or has a dynamic basename.
pub(super) fn check_script_target(word: &EvaluatedWord, state: &EvalState<'_>) -> Decision {
    check_script_target_with_mode(word, state, true)
}

fn check_script_target_with_mode(
    word: &EvaluatedWord,
    state: &EvalState<'_>,
    deny_quality_guard_bin: bool,
) -> Decision {
    if word.has_dynamic && word.literal == "/dev/fd/procsub" {
        return Decision::deny(
            "process substitution script target cannot be verified statically (Level 1)",
        );
    }
    if word.basename_has_dynamic {
        return Decision::deny(format!(
            "dynamic script basename '{}' cannot be verified statically (Level 1)",
            word.literal
        ));
    }
    if word.literal.is_empty()
        && !word.glob_flags.has_unquoted_glob
        && !word.glob_flags.has_brace_or_extglob
    {
        return Decision::allow();
    }
    if word.literal == "-" && is_literal_word(word) {
        return Decision::allow();
    }

    let candidates = match expand_word_candidates(word) {
        Ok(items) => items,
        Err(deny) => return deny,
    };

    if (word.has_dynamic || !Path::new(&word.literal).is_absolute())
        && cwd_touches_quality_gate(state)
    {
        return Decision::deny(format!(
            "script execution '{}' inside '.quality-gate' directory is denied (Level 1)",
            word.literal
        ));
    }

    for cand in &candidates {
        if let Some(deny) = check_candidate_glob(word, cand, state) {
            return deny;
        }
    }

    if is_literal_word(word) {
        return check_literal_script_fs(&word.literal, state, deny_quality_guard_bin);
    }
    Decision::allow()
}

/// Returns `true` ONLY for a pure static syntax-check invocation (`-n`, or `--no-execute` for `fish`)
/// with no heredocs, no piped stdin, no dynamic/glob tokens, and no other flags.
pub(super) fn is_pure_syntax_check(
    shell_cmd: &str,
    args: &[EvaluatedWord],
    heredocs: &[HeredocInput],
    pipe: &PipeInput,
) -> bool {
    if !heredocs.is_empty() || pipe.has_stdin {
        return false;
    }
    if args.iter().any(|w| !is_literal_word(w)) {
        return false;
    }

    let mut saw_noexec = false;
    for arg in args {
        let s = arg.literal.as_str();
        if s == "--" {
            break;
        }
        if s == "-n" || (shell_cmd == "fish" && s == "--no-execute") {
            saw_noexec = true;
            continue;
        }
        if s.starts_with('-') || s.starts_with('+') {
            return false;
        }
        break;
    }
    saw_noexec
}

/// Checks a single inline-interpreter code token for unconditional Level 1 self-exec references.
pub(super) fn check_inline_self_exec_token(tok: &str) -> Option<Decision> {
    for seg in tok.split(['/', '\\']) {
        if seg.eq_ignore_ascii_case(".quality-gate") {
            return Some(Decision::deny(format!(
                "inline interpreter reference to '.quality-gate' in '{tok}' is denied (Level 1)"
            )));
        }
    }
    let base = cmd_basename(tok);
    if is_quality_guard_literal_name(base) || base.eq_ignore_ascii_case("run-hook.sh") {
        return Some(Decision::deny(format!(
            "inline interpreter reference to '{base}' in '{tok}' is denied (Level 1)"
        )));
    }
    None
}

fn is_literal_word(word: &EvaluatedWord) -> bool {
    !word.has_dynamic && !word.glob_flags.has_unquoted_glob && !word.glob_flags.has_brace_or_extglob
}

fn is_quality_guard_literal_name(name: &str) -> bool {
    QUALITY_GUARD_NAMES
        .iter()
        .any(|target| name.eq_ignore_ascii_case(target))
}

fn is_script_like_word(word: &EvaluatedWord) -> bool {
    word.literal.contains(['/', '\\'])
        || word.glob_pattern.contains('/')
        || word_overlaps_basenames(word, RUN_HOOK_NAMES)
}

fn check_quality_guard_subcommand(
    args: &[EvaluatedWord],
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let Some(sub) = args.first() else {
        return Decision::deny("quality-guard invocation without subcommand is denied (Level 1)");
    };
    if !is_literal_word(sub) {
        return Decision::deny(format!(
            "dynamic or globbed quality-guard subcommand '{}' is denied (Level 1)",
            sub.literal
        ));
    }
    let sub_str = sub.literal.as_str();
    if sub_str == "init" {
        if engine.scope() == Scope::Global {
            return Decision::allow();
        }
        return Decision::deny("quality-guard subcommand 'init' is denied in repo scope (Level 1)");
    }
    if sub_str == "upgrade" {
        return check_quality_guard_upgrade(&args[1..], state, engine);
    }
    if sub_str == "run-check" {
        if state.path_mutated {
            return Decision::deny(
                "quality-guard run-check after PATH mutation is denied (Level 1)",
            );
        }
        state.mark_path_sensitive_qg_in_function();
        return Decision::allow();
    }
    if QUALITY_GUARD_READONLY_SUBCOMMANDS.contains(&sub_str) {
        return Decision::allow();
    }
    Decision::deny(format!(
        "quality-guard subcommand '{sub_str}' is denied (Level 1)"
    ))
}

fn check_quality_guard_upgrade(
    rest_args: &[EvaluatedWord],
    state: &EvalState<'_>,
    engine: &PolicyEngine,
) -> Decision {
    if state.path_mutated {
        return Decision::deny("quality-guard upgrade after PATH mutation is denied (Level 1)");
    }
    state.mark_path_sensitive_qg_in_function();
    if engine.scope() == Scope::Global {
        return Decision::allow();
    }
    if engine.effective_mode() == GuardMode::Strict {
        return Decision::deny(
            "quality-guard subcommand 'upgrade' is denied in strict repo mode (Level 1)",
        );
    }
    if rest_args.iter().any(|w| !is_literal_word(w)) {
        return Decision::deny(
            "dynamic or globbed argument to 'quality-guard upgrade' is denied in repo scope (Level 1)",
        );
    }
    if matches!(rest_args, [only] if matches!(only.literal.as_str(), "--help" | "-h")) {
        return Decision::allow();
    }
    let mut is_dry_run = false;
    for arg in rest_args {
        match arg.literal.as_str() {
            "--dry-run" => is_dry_run = true,
            "--json" => {}
            other => {
                return Decision::deny(format!(
                    "unsupported argument '{other}' for 'quality-guard upgrade' is denied in repo scope (Level 1)"
                ));
            }
        }
    }
    if is_dry_run {
        Decision::allow()
    } else {
        Decision::ask(
            "quality-guard upgrade modifies managed repository guardrails; confirm to proceed",
        )
    }
}

fn word_overlaps_basenames(word: &EvaluatedWord, targets: &[&str]) -> bool {
    if is_literal_word(word) {
        let base = cmd_basename(&word.literal);
        return targets.iter().any(|t| base.eq_ignore_ascii_case(t));
    }
    let Ok(candidates) = expand_word_candidates_relaxed(word) else {
        return true;
    };
    for cand in candidates {
        let segs = split_glob_segments(&cand);
        let Some(last) = segs.last() else {
            continue;
        };
        let norm = replace_extglob_with_star(last);
        if norm == "*"
            && !word.glob_flags.has_unquoted_glob
            && !word.glob_flags.has_brace_or_extglob
        {
            continue;
        }
        if targets.iter().any(|t| glob_matches_ci(&norm, t)) {
            return true;
        }
    }
    false
}

fn expand_word_candidates(word: &EvaluatedWord) -> Result<Vec<String>, Decision> {
    if !word.glob_flags.has_brace_or_extglob {
        return Ok(vec![word.glob_pattern.clone()]);
    }
    let expanded = expand_braces(&word.glob_pattern)?;
    for item in &expanded {
        if contains_extglob(item) {
            return Err(Decision::deny(format!(
                "shell extglob pattern '{}' in script target is denied (Level 1)",
                word.literal
            )));
        }
    }
    Ok(expanded)
}

fn expand_word_candidates_relaxed(word: &EvaluatedWord) -> Result<Vec<String>, Decision> {
    if word.glob_flags.has_brace_or_extglob {
        expand_braces(&word.glob_pattern)
    } else {
        Ok(vec![word.glob_pattern.clone()])
    }
}

fn check_candidate_glob(
    word: &EvaluatedWord,
    cand: &str,
    state: &EvalState<'_>,
) -> Option<Decision> {
    let segs = split_glob_segments(cand);
    if segs.is_empty() {
        return None;
    }

    // Check `.quality-gate` segment overlap, skipping leading dynamic `*` prefix segments
    // so patterns like `"$HOME/.cargo/env"` (`*/.cargo/env`) remain allowed.
    let start_idx = if word.has_dynamic {
        segs.iter().take_while(|s| s.as_str() == "*").count()
    } else {
        0
    };
    for seg in &segs[start_idx..] {
        if glob_matches_ci(seg, ".quality-gate") {
            return Some(Decision::deny(format!(
                "script target '{}' overlaps '.quality-gate' (Level 1)",
                word.literal
            )));
        }
    }

    let base = segs.last()?;
    if glob_matches_ci(base, "run-hook.sh") && !is_safe_pure_extension_filter(word, &segs, state) {
        return Some(Decision::deny(format!(
            "script target '{}' may execute 'run-hook.sh' (Level 1)",
            word.literal
        )));
    }
    None
}

fn is_safe_pure_extension_filter(
    word: &EvaluatedWord,
    segs: &[String],
    state: &EvalState<'_>,
) -> bool {
    let Some((base, dir_segs)) = segs.split_last() else {
        return false;
    };
    if base != "*.sh" && base != "*" {
        return false;
    }
    if word.has_dynamic
        || word.glob_flags.has_brace_or_extglob
        || state.cwd_unknown
        || word.literal.contains('\\')
    {
        return false;
    }
    if dir_segs.iter().any(|s| has_unescaped_glob_meta(s)) {
        return false;
    }

    let dir_path = if dir_segs.is_empty() {
        if word.literal.starts_with('/') {
            PathBuf::from("/")
        } else {
            state.cwd.clone()
        }
    } else {
        let joined = dir_segs
            .iter()
            .map(|s| unescape_glob_literal(s))
            .collect::<Vec<_>>()
            .join("/");
        let p = Path::new(&joined);
        if p.is_absolute() || word.literal.starts_with('/') {
            Path::new("/").join(p)
        } else {
            state.cwd.join(p)
        }
    };

    let eff_ctx = PathContext::new(state.ctx.repo_root, Some(&state.cwd));
    let Ok(resolved_dir) = resolve_path(&dir_path, eff_ctx) else {
        return false;
    };
    if path_has_quality_gate_segment(&resolved_dir.lexical)
        || path_has_quality_gate_segment(&resolved_dir.canonical)
    {
        return false;
    }
    dir_lacks_run_hook_ci(&resolved_dir.canonical, base, eff_ctx)
}

fn dir_lacks_run_hook_ci(dir: &Path, base: &str, eff_ctx: PathContext<'_>) -> bool {
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == ErrorKind::NotFound => return true,
        Err(_) => return false,
    };
    for entry_res in entries {
        let Ok(entry) = entry_res else {
            return false;
        };
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            return false;
        };
        if name.eq_ignore_ascii_case("run-hook.sh") {
            return false;
        }
        let Ok(ft) = entry.file_type() else {
            return false;
        };
        if base != "*" && !glob_matches_ci(base, name) {
            continue;
        }
        let entry_path = entry.path();
        if ft.is_symlink() {
            if symlink_entry_is_protected(&entry_path, eff_ctx) {
                return false;
            }
        } else if is_quality_guard_literal_name(name)
            || is_same_as_current_exe(&entry_path) != Ok(false)
        {
            return false;
        }
    }
    true
}

fn symlink_entry_is_protected(entry_path: &Path, eff_ctx: PathContext<'_>) -> bool {
    let Ok(canon) = fs::canonicalize(entry_path) else {
        return true;
    };
    let Ok(resolved) = resolve_path(entry_path, eff_ctx) else {
        return true;
    };
    is_protected_self_exec_path(&canon)
        || is_protected_self_exec_path(&resolved.canonical)
        || is_same_as_current_exe(&canon) != Ok(false)
}

fn is_protected_self_exec_path(path: &Path) -> bool {
    if path_has_quality_gate_segment(path) {
        return true;
    }
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("run-hook.sh") || is_quality_guard_literal_name(n))
}

#[cfg(unix)]
fn is_same_as_current_exe(path: &Path) -> Result<bool, ()> {
    use std::os::unix::fs::MetadataExt as _;

    let Ok(exe) = std::env::current_exe() else {
        return Err(());
    };
    let Ok(exe_meta) = fs::metadata(&exe) else {
        return Err(());
    };
    match fs::metadata(path) {
        Ok(target_meta) => {
            Ok(exe_meta.dev() == target_meta.dev() && exe_meta.ino() == target_meta.ino())
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(_) => Err(()),
    }
}

#[cfg(not(unix))]
fn is_same_as_current_exe(_path: &Path) -> Result<bool, ()> {
    Ok(false)
}

fn resolved_is_quality_guard(canonical: &Path) -> Result<bool, ()> {
    if canonical
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(is_quality_guard_literal_name)
    {
        return Ok(true);
    }
    is_same_as_current_exe(canonical)
}

fn resolve_target_variants(
    target: &str,
    eff_ctx: PathContext<'_>,
) -> Result<Vec<ResolvedPath>, ()> {
    let target_path = Path::new(target);
    let mut variants = Vec::with_capacity(2);
    let normalized = resolve_path(target_path, eff_ctx).map_err(|_| ())?;
    variants.push(normalized);
    #[cfg(unix)]
    if target.contains('\\') {
        let literal = resolve_path_literal(target_path, eff_ctx).map_err(|_| ())?;
        variants.push(literal);
    }
    Ok(variants)
}

fn literal_resolves_to_quality_guard(target: &str, state: &EvalState<'_>) -> bool {
    let target_path = Path::new(target);
    if state.cwd_unknown && !target_path.is_absolute() {
        return false;
    }
    let eff_ctx = PathContext::new(state.ctx.repo_root, Some(&state.cwd));
    let Ok(variants) = resolve_target_variants(target, eff_ctx) else {
        return false;
    };
    let mut any_qg = false;
    for resolved in &variants {
        match resolved_is_quality_guard(&resolved.canonical) {
            Ok(true) => any_qg = true,
            Ok(false) => {}
            Err(()) => return false,
        }
    }
    any_qg
}

fn check_literal_script_fs(
    target: &str,
    state: &EvalState<'_>,
    deny_quality_guard_bin: bool,
) -> Decision {
    let target_path = Path::new(target);
    if state.cwd_unknown && !target_path.is_absolute() {
        return Decision::allow();
    }
    let eff_ctx = PathContext::new(state.ctx.repo_root, Some(&state.cwd));
    let Ok(variants) = resolve_target_variants(target, eff_ctx) else {
        return Decision::deny(format!(
            "failed to resolve script path '{target}' (fail-closed, Level 1)"
        ));
    };
    for resolved in &variants {
        if path_has_quality_gate_segment(&resolved.lexical)
            || path_has_quality_gate_segment(&resolved.canonical)
        {
            return Decision::deny(format!(
                "script execution '{target}' resolves inside '.quality-gate' (Level 1)"
            ));
        }
        if resolved
            .canonical
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("run-hook.sh"))
        {
            return Decision::deny(format!(
                "script execution '{target}' resolves to 'run-hook.sh' (Level 1)"
            ));
        }
        if deny_quality_guard_bin && resolved_is_quality_guard(&resolved.canonical) != Ok(false) {
            return Decision::deny(format!(
                "script execution '{target}' resolves to 'quality-guard' binary (Level 1)"
            ));
        }
    }
    Decision::allow()
}

fn cwd_touches_quality_gate(state: &EvalState<'_>) -> bool {
    if path_has_quality_gate_segment(&state.cwd) {
        return true;
    }
    let eff_ctx = PathContext::new(state.ctx.repo_root, Some(&state.cwd));
    match resolve_path(Path::new("."), eff_ctx) {
        Ok(resolved) => {
            path_has_quality_gate_segment(&resolved.lexical)
                || path_has_quality_gate_segment(&resolved.canonical)
        }
        Err(_) => true,
    }
}

fn path_has_quality_gate_segment(path: &Path) -> bool {
    path.components().any(|c| {
        c.as_os_str()
            .to_str()
            .is_some_and(|s| s.eq_ignore_ascii_case(".quality-gate"))
    })
}

fn glob_matches_ci(pattern: &str, candidate: &str) -> bool {
    compile_ci_glob(pattern).is_none_or(|m| m.is_match(candidate))
}

fn compile_ci_glob(pattern: &str) -> Option<GlobMatcher> {
    GlobBuilder::new(pattern)
        .case_insensitive(true)
        .backslash_escape(true)
        .literal_separator(true)
        .build()
        .ok()
        .map(|g| g.compile_matcher())
}

fn split_glob_segments(pat: &str) -> Vec<String> {
    let mut segs = Vec::new();
    let mut cur = String::new();
    let mut chars = pat.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == '/' {
            if !cur.is_empty() && cur != "." {
                segs.push(std::mem::take(&mut cur));
            } else {
                cur.clear();
            }
            continue;
        }
        if ch == '\\'
            && let Some(&next) = chars.peek()
        {
            if next == '\\' {
                chars.next();
                if !cur.is_empty() && cur != "." {
                    segs.push(std::mem::take(&mut cur));
                } else {
                    cur.clear();
                }
                continue;
            }
            cur.push('\\');
            cur.push(next);
            chars.next();
            continue;
        }
        cur.push(ch);
    }
    if !cur.is_empty() && cur != "." {
        segs.push(cur);
    }
    segs
}

fn has_unescaped_glob_meta(seg: &str) -> bool {
    let mut chars = seg.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let _ = chars.next();
            continue;
        }
        if matches!(ch, '*' | '?' | '[') {
            return true;
        }
    }
    false
}

fn unescape_glob_literal(seg: &str) -> String {
    let mut out = String::with_capacity(seg.len());
    let mut chars = seg.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn replace_extglob_with_star(seg: &str) -> String {
    if !contains_extglob(seg) {
        return seg.to_owned();
    }
    let mut out = String::with_capacity(seg.len());
    let bytes = seg.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if i + 1 < bytes.len()
            && matches!(bytes[i], b'@' | b'+' | b'!' | b'?' | b'*')
            && bytes[i + 1] == b'('
        {
            out.push('*');
            break;
        }
        let ch = seg[i..].chars().next().unwrap_or('?');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}
