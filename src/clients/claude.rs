//! Claude Code (`claude`) hook adapter (`PreToolUse`, `ConfigChange`, `PostToolUse`, `Stop`, `TaskCompleted`).

use std::path::Path;

use serde_json::{Map, Value};

use crate::guards::paths::{
    PathContext, PathOp, ResolvedPath, check_path, check_path_level1_excluding_global_absolute,
    check_path_strict_source_roots, is_unlocked_candidate, path_starts_with_ci, resolve_path,
    validate_env_roots,
};
use crate::guards::shell::check_shell_command;
use crate::policy::{GuardEnv, GuardMode, PolicyEngine, PolicyError, ProofOfDoneMode, Scope};
use crate::proof::{
    MAX_STOP_RETRIES, StopRetryState, claude_session_key, evaluate_stop_gate, load_stop_retries,
    proof_mode, record_hybrid_baseline, remove_hybrid_baseline, reset_stop_retries,
    save_stop_retries,
};
use crate::{Client, Decision, DecisionKind, escape_json_string};

#[cfg(unix)]
use crate::guards::paths::resolve_path_literal;

use super::envelope::{
    extract_effective_cwd, load_context, parse_envelope, require_str, validate_path_str,
};
use super::eval::{
    EditKeySpec, eval_edit_tool, eval_file_write, eval_multiedit_tool, eval_notebook_edit,
};
use super::mcp::{
    eval_unknown_or_mcp_args, is_builtin_read_only, is_delegating_tool, is_read_only_mcp_tool,
};
use super::{AuditMetadata, EXIT_CLAUDE_DENY, HookResponse, fail_closed_response};

/// Handles a Claude Code (`claude`) hook invocation.
pub(crate) fn handle_claude(
    scope: Scope,
    stdin_bytes: &[u8],
    process_cwd: &Path,
    env: &GuardEnv,
) -> HookResponse {
    let obj = match parse_envelope(stdin_bytes) {
        Ok(map) => map,
        Err(msg) => return fail_closed_response(Client::Claude, "invalid", &msg),
    };

    let Some(event) = obj.get("hook_event_name").and_then(Value::as_str) else {
        return fail_closed_response(
            Client::Claude,
            "unknown",
            "missing or non-string 'hook_event_name' (fail-closed)",
        );
    };

    match event {
        "PostToolUse" => return handle_post_tool_use(),
        "Stop" => return handle_stop(&obj, scope, process_cwd, env),
        "TaskCompleted" => return handle_task_completed(&obj, scope, process_cwd, env),
        _ => {}
    }

    let effective_cwd = match extract_effective_cwd(&obj, process_cwd) {
        Ok(cwd) => cwd,
        Err(msg) => return fail_closed_response(Client::Claude, event, &msg),
    };

    match event {
        "PreToolUse" => handle_pre_tool_use(&obj, scope, &effective_cwd, env),
        "ConfigChange" => handle_config_change(&obj, scope, &effective_cwd, env),
        other => fail_closed_response(
            Client::Claude,
            other,
            &format!("unsupported claude hook_event_name '{other}' (fail-closed)"),
        ),
    }
}

fn handle_pre_tool_use(
    obj: &Map<String, Value>,
    scope: Scope,
    effective_cwd: &Path,
    env: &GuardEnv,
) -> HookResponse {
    let tool_name = match require_str(obj, "tool_name") {
        Ok(name) if !name.trim().is_empty() => name,
        Ok(_) => {
            return fail_closed_response(
                Client::Claude,
                "PreToolUse",
                "field 'tool_name' must not be empty (fail-closed)",
            );
        }
        Err(msg) => return fail_closed_response(Client::Claude, "PreToolUse", &msg),
    };
    let Some(tool_input) = obj.get("tool_input").and_then(Value::as_object) else {
        return fail_closed_response(
            Client::Claude,
            "PreToolUse",
            "field 'tool_input' must be a JSON object (fail-closed)",
        );
    };

    if is_builtin_read_only(tool_name) {
        return format_claude_pre_tool_response(tool_name, None, &Decision::allow());
    }
    if tool_name.starts_with("mcp__") && is_read_only_mcp_tool(tool_name, None) {
        return format_claude_pre_tool_response(tool_name, None, &Decision::allow());
    }

    let (repo_root, engine) = match load_context(scope, effective_cwd, env) {
        Ok(ctx) => ctx,
        Err(msg) => return fail_closed_response(Client::Claude, "PreToolUse", &msg),
    };
    if scope == Scope::Global && engine.is_global_noop() {
        return format_claude_pre_tool_response(tool_name, None, &Decision::allow());
    }
    if is_delegating_tool(tool_name) {
        if let Err(msg) = maybe_record_claude_baseline(obj, scope, &repo_root, &engine, env) {
            return fail_closed_response(Client::Claude, "PreToolUse", &msg);
        }
        return format_claude_pre_tool_response(tool_name, None, &Decision::allow());
    }
    let ctx = PathContext::new(&repo_root, Some(effective_cwd));

    let (target, decision) = eval_claude_tool(tool_name, tool_input, ctx, &engine);
    if decision.kind() != DecisionKind::Deny
        && let Err(msg) = maybe_record_claude_baseline(obj, scope, &repo_root, &engine, env)
    {
        return fail_closed_response(Client::Claude, "PreToolUse", &msg);
    }
    format_claude_pre_tool_response(tool_name, target, &decision)
}

fn maybe_record_claude_baseline(
    obj: &Map<String, Value>,
    scope: Scope,
    repo_root: &Path,
    engine: &PolicyEngine,
    env: &GuardEnv,
) -> Result<(), String> {
    if scope != Scope::Repo || proof_mode(engine) == ProofOfDoneMode::Off {
        return Ok(());
    }
    let key = claude_session_key(obj);
    let _ = record_hybrid_baseline(env, repo_root, key.as_deref())?;
    Ok(())
}

const CLAUDE_EDIT_KEYS: EditKeySpec<'static> = EditKeySpec {
    path: &["file_path"],
    old: &["old_string"],
    new: &["new_string"],
    replace_all: &["replace_all"],
};

fn eval_claude_tool(
    tool_name: &str,
    input: &Map<String, Value>,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> (Option<String>, Decision) {
    match tool_name {
        "Write" => eval_claude_write(input, ctx, engine),
        "Edit" => eval_edit_tool(input, CLAUDE_EDIT_KEYS, ctx, engine),
        "MultiEdit" => eval_multiedit_tool(input, CLAUDE_EDIT_KEYS, ctx, engine),
        "NotebookEdit" => eval_notebook_edit(input, ctx, engine),
        "Bash" | "PowerShell" => eval_claude_shell(input, ctx, engine),
        _ => eval_unknown_or_mcp_args(input, ctx, engine),
    }
}

fn eval_claude_write(
    input: &Map<String, Value>,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> (Option<String>, Decision) {
    let raw_path = match require_str(input, "file_path") {
        Ok(p) => p,
        Err(msg) => return (None, Decision::deny(msg)),
    };
    let content = match require_str(input, "content") {
        Ok(c) => c,
        Err(msg) => return (Some(raw_path.to_owned()), Decision::deny(msg)),
    };
    (
        Some(raw_path.to_owned()),
        eval_file_write(raw_path, content, false, ctx, engine),
    )
}

fn eval_claude_shell(
    input: &Map<String, Value>,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> (Option<String>, Decision) {
    let cmd = match require_str(input, "command") {
        Ok(c) => c,
        Err(msg) => return (None, Decision::deny(msg)),
    };
    (Some(cmd.to_owned()), check_shell_command(cmd, ctx, engine))
}

fn format_claude_pre_tool_response(
    tool_name: &str,
    target: Option<String>,
    decision: &Decision,
) -> HookResponse {
    let degraded = decision.degrade_for(Client::Claude.capabilities());
    let audit = AuditMetadata {
        event: "PreToolUse".to_owned(),
        tool: Some(tool_name.to_owned()),
        target,
        decision: degraded.kind().as_str().to_owned(),
        reason: degraded.reason().map(str::to_owned),
    };
    match degraded.kind() {
        DecisionKind::Allow => HookResponse {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
            audit,
        },
        DecisionKind::Ask | DecisionKind::ForceAsk => {
            let reason = degraded
                .reason()
                .unwrap_or("confirmation required by policy");
            let escaped = escape_json_string(reason);
            let stdout = format!(
                "{{\"hookSpecificOutput\":{{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"ask\",\"permissionDecisionReason\":\"{escaped}\"}}}}\n"
            );
            HookResponse {
                exit_code: 0,
                stdout,
                stderr: String::new(),
                audit,
            }
        }
        DecisionKind::Deny => {
            let reason = degraded
                .reason()
                .unwrap_or("denied by policy (fail-closed)");
            HookResponse {
                exit_code: EXIT_CLAUDE_DENY,
                stdout: String::new(),
                stderr: format!("{reason}\n"),
                audit,
            }
        }
    }
}

fn handle_config_change(
    obj: &Map<String, Value>,
    scope: Scope,
    effective_cwd: &Path,
    env: &GuardEnv,
) -> HookResponse {
    let (repo_root, engine) = match load_context(scope, effective_cwd, env) {
        Ok(ctx) => ctx,
        Err(msg) => return fail_closed_response(Client::Claude, "ConfigChange", &msg),
    };
    if scope == Scope::Global && engine.is_global_noop() {
        return claude_allow_response("ConfigChange", None);
    }
    let ctx = PathContext::new(&repo_root, Some(effective_cwd));

    let source = match require_str(obj, "source") {
        Ok(s) => s,
        Err(msg) => return fail_closed_response(Client::Claude, "ConfigChange", &msg),
    };

    let file_path = match obj.get("file_path") {
        None | Some(Value::Null) => None,
        Some(Value::String(raw)) => match validate_path_str(raw, "file_path") {
            Ok(valid) => Some(valid),
            Err(msg) => return fail_closed_response(Client::Claude, "ConfigChange", &msg),
        },
        Some(_) => {
            return fail_closed_response(
                Client::Claude,
                "ConfigChange",
                "ConfigChange 'file_path' must be a string (fail-closed)",
            );
        }
    };

    match source {
        "policy_settings" => eval_policy_settings_change(file_path, ctx, &engine),
        "skills" => eval_skills_change(file_path, ctx, &engine),
        other => fail_closed_response(
            Client::Claude,
            "ConfigChange",
            &format!("ConfigChange from '{other}' is denied (fail-closed)"),
        ),
    }
}

const CLAUDE_MANAGED_POLICY_PATHS: &[&str] = &[
    "/etc/claude-code/managed-settings.json",
    "/etc/claude-code/managed-mcp.json",
];

fn eval_policy_settings_change(
    file_path: Option<&str>,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> HookResponse {
    let Some(raw) = file_path else {
        return claude_allow_response("ConfigChange", None);
    };
    if engine.env().home_dirs.is_empty() {
        return fail_closed_response(
            Client::Claude,
            "ConfigChange",
            "cannot verify policy_settings path without home directories (fail-closed)",
        );
    }
    if let Err(reason) = verify_policy_settings_path(raw, ctx, engine) {
        return fail_closed_response(Client::Claude, "ConfigChange", &reason);
    }
    claude_allow_response("ConfigChange", Some(raw.to_owned()))
}

fn eval_skills_change(
    file_path: Option<&str>,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> HookResponse {
    let Some(raw) = file_path else {
        return fail_closed_response(
            Client::Claude,
            "ConfigChange",
            "ConfigChange 'skills' requires 'file_path' (fail-closed)",
        );
    };
    let path_verdict = check_path(Path::new(raw), PathOp::Write, ctx, engine);
    if path_verdict.kind() == DecisionKind::Deny {
        let reason = path_verdict
            .reason()
            .unwrap_or("skills ConfigChange path denied by Level 1 policy");
        return fail_closed_response(Client::Claude, "ConfigChange", reason);
    }
    if engine.effective_mode() == GuardMode::Interactive {
        claude_allow_response("ConfigChange", Some(raw.to_owned()))
    } else {
        match check_unlocked_repo_skill_path(raw, ctx, engine) {
            Ok(SkillPathVerdict::Unlocked) => {
                claude_allow_response("ConfigChange", Some(raw.to_owned()))
            }
            Ok(SkillPathVerdict::Denied(rel_opt)) => {
                let reason = format!(
                    "ConfigChange 'skills' is denied in strict mode{}",
                    engine.format_unlock_deny_suffix(rel_opt.as_deref(), false)
                );
                fail_closed_response(Client::Claude, "ConfigChange", &reason)
            }
            Err(err) => fail_closed_response(Client::Claude, "ConfigChange", &err.to_string()),
        }
    }
}

enum SkillPathVerdict {
    Unlocked,
    Denied(Option<String>),
}

fn check_unlocked_repo_skill_path(
    raw: &str,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> Result<SkillPathVerdict, PolicyError> {
    let path = Path::new(raw);
    let resolved = resolve_path(path, ctx)?;
    if let SkillPathVerdict::Denied(rel_opt) =
        resolved_unlocked_repo_skill_verdict(&resolved, engine)
    {
        return Ok(SkillPathVerdict::Denied(rel_opt));
    }
    #[cfg(unix)]
    if raw.contains('\\') {
        let literal = resolve_path_literal(path, ctx)?;
        if let SkillPathVerdict::Denied(rel_opt) =
            resolved_unlocked_repo_skill_verdict(&literal, engine)
        {
            return Ok(SkillPathVerdict::Denied(rel_opt));
        }
    }
    Ok(SkillPathVerdict::Unlocked)
}

fn resolved_unlocked_repo_skill_verdict(
    resolved: &ResolvedPath,
    engine: &PolicyEngine,
) -> SkillPathVerdict {
    let Some(rel_lex) = resolved.repo_rel_lexical.as_deref() else {
        return SkillPathVerdict::Denied(resolved.repo_rel_lexical.clone());
    };
    if !is_unlocked_candidate(&resolved.lexical, rel_lex, engine) {
        return SkillPathVerdict::Denied(resolved.repo_rel_lexical.clone());
    }
    let Some(rel_canon) = resolved.repo_rel_canonical.as_deref() else {
        return SkillPathVerdict::Denied(resolved.repo_rel_canonical.clone());
    };
    if !is_unlocked_candidate(&resolved.canonical, rel_canon, engine) {
        return SkillPathVerdict::Denied(resolved.repo_rel_canonical.clone());
    }
    SkillPathVerdict::Unlocked
}

fn verify_policy_settings_path(
    raw: &str,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> Result<(), String> {
    validate_env_roots(engine).map_err(|err| err.to_string())?;
    let path = Path::new(raw);
    let resolved = resolve_path(path, ctx).map_err(|err| err.to_string())?;
    verify_resolved_is_external(raw, &resolved, ctx, engine)?;

    #[cfg(unix)]
    let literal_opt = if raw.contains('\\') {
        let literal = resolve_path_literal(path, ctx).map_err(|err| err.to_string())?;
        verify_resolved_is_external(raw, &literal, ctx, engine)?;
        Some(literal)
    } else {
        None
    };

    if is_claude_managed_policy_path(&resolved, ctx)? {
        #[cfg(unix)]
        if let Some(ref literal) = literal_opt
            && !is_claude_managed_policy_path(literal, ctx)?
        {
            return check_policy_settings_path_guard(path, ctx, engine, true);
        }
        verify_managed_not_symlink_or_hardlinked(raw, &resolved)?;
        return check_policy_settings_path_guard(path, ctx, engine, false);
    }

    check_policy_settings_path_guard(path, ctx, engine, true)
}

fn check_policy_settings_path_guard(
    path: &Path,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
    include_global_absolute: bool,
) -> Result<(), String> {
    let verdict = if include_global_absolute {
        check_path_strict_source_roots(path, PathOp::Write, ctx, engine)
    } else {
        check_path_level1_excluding_global_absolute(path, PathOp::Write, ctx, engine)
    };
    if verdict.kind() == DecisionKind::Allow {
        Ok(())
    } else {
        Err(verdict
            .reason()
            .unwrap_or("policy_settings path denied by Level 1 policy (fail-closed)")
            .to_owned())
    }
}

fn verify_resolved_is_external(
    raw: &str,
    resolved: &ResolvedPath,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> Result<(), String> {
    if resolved.repo_rel_lexical.is_some() || resolved.repo_rel_canonical.is_some() {
        return Err(format!(
            "policy_settings path '{raw}' points inside repository (denied)"
        ));
    }
    for home in &engine.env().home_dirs {
        let home_res = resolve_path(home, ctx).map_err(|err| err.to_string())?;
        if resolved_starts_with_any(resolved, &home_res) {
            return Err(format!(
                "policy_settings path '{raw}' points inside home directory (denied)"
            ));
        }
    }
    Ok(())
}

fn resolved_starts_with_any(target: &ResolvedPath, base: &ResolvedPath) -> bool {
    for cand in [&target.lexical, &target.canonical] {
        if path_starts_with_ci(cand, &base.lexical) || path_starts_with_ci(cand, &base.canonical) {
            return true;
        }
    }
    false
}

fn is_claude_managed_policy_path(
    resolved: &ResolvedPath,
    ctx: PathContext<'_>,
) -> Result<bool, String> {
    for managed in CLAUDE_MANAGED_POLICY_PATHS {
        let managed_res = resolve_path(Path::new(managed), ctx).map_err(|err| err.to_string())?;
        if resolved.lexical == managed_res.lexical && resolved.canonical == managed_res.canonical {
            return Ok(true);
        }
    }
    Ok(false)
}

fn verify_managed_not_symlink_or_hardlinked(
    raw: &str,
    resolved: &ResolvedPath,
) -> Result<(), String> {
    use std::io::ErrorKind;

    for cand in [&resolved.canonical, &resolved.lexical] {
        match std::fs::symlink_metadata(cand) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "managed policy_settings path '{raw}' is a symlink (denied)"
                    ));
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt as _;
                    if !meta.file_type().is_dir() && meta.nlink() > 1 {
                        return Err(format!(
                            "managed policy_settings path '{raw}' is a hardlink alias (denied)"
                        ));
                    }
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => {
                return Err(format!(
                    "failed to inspect policy_settings path '{raw}' (fail-closed): {err}"
                ));
            }
        }
        #[cfg(unix)]
        match std::fs::metadata(cand) {
            Ok(meta) => {
                use std::os::unix::fs::MetadataExt as _;
                if !meta.file_type().is_dir() && meta.nlink() > 1 {
                    return Err(format!(
                        "managed policy_settings path '{raw}' is a hardlink alias (denied)"
                    ));
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => {
                return Err(format!(
                    "failed to inspect policy_settings path '{raw}' (fail-closed): {err}"
                ));
            }
        }
    }
    Ok(())
}

fn handle_post_tool_use() -> HookResponse {
    claude_allow_response("PostToolUse", None)
}

fn handle_stop(
    obj: &Map<String, Value>,
    scope: Scope,
    process_cwd: &Path,
    env: &GuardEnv,
) -> HookResponse {
    if scope == Scope::Global {
        return claude_allow_response("Stop", None);
    }
    let stop_context = load_claude_stop_context(obj, process_cwd, env);
    if stop_context
        .as_ref()
        .is_ok_and(|(_, engine)| proof_mode(engine) == ProofOfDoneMode::Off)
    {
        return claude_allow_response("Stop", None);
    }

    let session_id = obj
        .get("session_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("default");
    let retry_key = format!("claude-{session_id}");
    let stop_hook_active = obj.get("stop_hook_active").and_then(Value::as_bool);

    let current_count = if stop_hook_active == Some(false) {
        let _ = reset_stop_retries(env, &retry_key);
        0
    } else {
        if env.state_home.is_none() {
            delete_claude_baseline_from_context(obj, &stop_context, env);
            return claude_allow_response("Stop", None);
        }
        match load_stop_retries(env, &retry_key) {
            Ok(Some(st)) if st.count >= MAX_STOP_RETRIES => {
                delete_claude_baseline_from_context(obj, &stop_context, env);
                return claude_allow_response("Stop", None);
            }
            Ok(Some(st)) => st.count,
            Ok(None) => 0,
            Err(_) => {
                delete_claude_baseline_from_context(obj, &stop_context, env);
                return claude_allow_response("Stop", None);
            }
        }
    };

    match evaluate_claude_stop_or_task_with_context(&stop_context, obj, env) {
        Ok(()) => {
            let _ = reset_stop_retries(env, &retry_key);
            claude_allow_response("Stop", None)
        }
        Err(reason) => {
            let next = StopRetryState {
                count: current_count.saturating_add(1),
            };
            let persisted = save_stop_retries(env, &retry_key, &next);
            if !matches!(persisted, Ok(true)) && stop_hook_active != Some(false) {
                delete_claude_baseline_from_context(obj, &stop_context, env);
                return claude_allow_response("Stop", None);
            }
            fail_closed_response(Client::Claude, "Stop", &reason)
        }
    }
}

fn handle_task_completed(
    obj: &Map<String, Value>,
    scope: Scope,
    process_cwd: &Path,
    env: &GuardEnv,
) -> HookResponse {
    if scope == Scope::Global {
        return claude_allow_response("TaskCompleted", None);
    }
    match evaluate_claude_stop_or_task(obj, process_cwd, env) {
        Ok(()) => claude_allow_response("TaskCompleted", None),
        Err(reason) => fail_closed_response(Client::Claude, "TaskCompleted", &reason),
    }
}

fn load_claude_stop_context(
    obj: &Map<String, Value>,
    process_cwd: &Path,
    env: &GuardEnv,
) -> Result<(std::path::PathBuf, PolicyEngine), String> {
    let effective_cwd = extract_effective_cwd(obj, process_cwd)?;
    load_context(Scope::Repo, &effective_cwd, env)
}

fn delete_claude_baseline_from_context(
    obj: &Map<String, Value>,
    stop_context: &Result<(std::path::PathBuf, PolicyEngine), String>,
    env: &GuardEnv,
) {
    if let Ok((repo_root, engine)) = stop_context {
        let _ = delete_claude_baseline(obj, repo_root, engine, env);
    }
}

fn delete_claude_baseline(
    obj: &Map<String, Value>,
    repo_root: &Path,
    engine: &PolicyEngine,
    env: &GuardEnv,
) -> Result<(), String> {
    if proof_mode(engine) == ProofOfDoneMode::Off {
        return Ok(());
    }
    let key = claude_session_key(obj);
    let _ = remove_hybrid_baseline(env, repo_root, key.as_deref())?;
    Ok(())
}

fn evaluate_claude_stop_or_task(
    obj: &Map<String, Value>,
    process_cwd: &Path,
    env: &GuardEnv,
) -> Result<(), String> {
    let context = load_claude_stop_context(obj, process_cwd, env);
    evaluate_claude_stop_or_task_with_context(&context, obj, env)
}

fn evaluate_claude_stop_or_task_with_context(
    stop_context: &Result<(std::path::PathBuf, PolicyEngine), String>,
    obj: &Map<String, Value>,
    env: &GuardEnv,
) -> Result<(), String> {
    let (repo_root, engine) = match stop_context {
        Ok((root, engine)) => (root, engine),
        Err(err) => return Err(err.clone()),
    };
    let key = claude_session_key(obj);
    evaluate_stop_gate(repo_root, engine, env, key.as_deref())
}

fn claude_allow_response(event: &str, target: Option<String>) -> HookResponse {
    HookResponse {
        exit_code: 0,
        stdout: String::new(),
        stderr: String::new(),
        audit: AuditMetadata {
            event: event.to_owned(),
            tool: None,
            target,
            decision: "allow".to_owned(),
            reason: None,
        },
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard(PathBuf);

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn temp_dir(label: &str) -> Result<TempDirGuard, String> {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "aqg-claude-unit-{label}-{}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        Ok(TempDirGuard(dir))
    }

    #[test]
    fn verify_managed_not_symlink_or_hardlinked_handles_all_cases() -> Result<(), String> {
        let guard = temp_dir("managed-check")?;
        let root = &guard.0;
        let real_dir = root.join("private/etc/claude-code");
        fs::create_dir_all(&real_dir).map_err(|e| e.to_string())?;
        let etc_link = root.join("etc");
        symlink(root.join("private/etc"), &etc_link).map_err(|e| e.to_string())?;

        // 1. Regular file -> Ok.
        let reg = real_dir.join("managed-settings.json");
        fs::write(&reg, "{}\n").map_err(|e| e.to_string())?;
        let resolved_reg = ResolvedPath {
            lexical: reg.clone(),
            canonical: reg.clone(),
            repo_rel_lexical: None,
            repo_rel_canonical: None,
        };
        assert!(verify_managed_not_symlink_or_hardlinked("reg", &resolved_reg).is_ok());

        // 2. File under symlink directory (/etc -> /private/etc) -> Ok.
        let via_symdir = etc_link.join("claude-code/managed-settings.json");
        let resolved_symdir = ResolvedPath {
            lexical: via_symdir,
            canonical: reg.clone(),
            repo_rel_lexical: None,
            repo_rel_canonical: None,
        };
        assert!(verify_managed_not_symlink_or_hardlinked("symdir", &resolved_symdir).is_ok());

        // 3. Live symlink file -> Err.
        let live_link = real_dir.join("live-link.json");
        symlink(&reg, &live_link).map_err(|e| e.to_string())?;
        let resolved_live = ResolvedPath {
            lexical: live_link,
            canonical: reg.clone(),
            repo_rel_lexical: None,
            repo_rel_canonical: None,
        };
        assert!(verify_managed_not_symlink_or_hardlinked("live", &resolved_live).is_err());

        // 4. Dangling symlink file -> Err.
        let dangling_link = real_dir.join("dangling-link.json");
        let missing_target = real_dir.join("does-not-exist.json");
        symlink(&missing_target, &dangling_link).map_err(|e| e.to_string())?;
        let resolved_dangling = ResolvedPath {
            lexical: dangling_link,
            canonical: missing_target.clone(),
            repo_rel_lexical: None,
            repo_rel_canonical: None,
        };
        assert!(verify_managed_not_symlink_or_hardlinked("dangling", &resolved_dangling).is_err());

        // 5. Hardlink (nlink > 1) -> Err.
        let hard_a = real_dir.join("hard-a.json");
        let hard_b = real_dir.join("hard-b.json");
        fs::write(&hard_a, "{}\n").map_err(|e| e.to_string())?;
        fs::hard_link(&hard_a, &hard_b).map_err(|e| e.to_string())?;
        let resolved_hard = ResolvedPath {
            lexical: hard_b.clone(),
            canonical: hard_b,
            repo_rel_lexical: None,
            repo_rel_canonical: None,
        };
        assert!(verify_managed_not_symlink_or_hardlinked("hard", &resolved_hard).is_err());

        // 6. NotFound -> Ok.
        let resolved_missing = ResolvedPath {
            lexical: missing_target.clone(),
            canonical: missing_target,
            repo_rel_lexical: None,
            repo_rel_canonical: None,
        };
        assert!(verify_managed_not_symlink_or_hardlinked("missing", &resolved_missing).is_ok());

        Ok(())
    }
}
