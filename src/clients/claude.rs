//! Claude Code (`claude`) hook adapter (`PreToolUse`, `ConfigChange`, `PostToolUse`, `Stop`, `TaskCompleted`).

use std::path::Path;

use serde_json::{Map, Value};

use crate::guards::paths::{PathContext, PathOp, check_path, path_starts_with_ci, resolve_path};
use crate::guards::shell::check_shell_command;
use crate::policy::{GuardEnv, GuardMode, PolicyEngine, Scope};
use crate::{Client, Decision, DecisionKind, escape_json_string};

#[cfg(unix)]
use crate::guards::paths::resolve_path_literal;

use super::envelope::{
    extract_effective_cwd, load_context, parse_envelope, require_str, validate_path_str,
};
use super::eval::{
    EditKeySpec, eval_edit_tool, eval_file_write, eval_multiedit_tool, eval_notebook_edit,
};
use super::mcp::{eval_unknown_or_mcp_args, is_builtin_read_only, is_read_only_mcp_tool};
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

    let effective_cwd = match extract_effective_cwd(&obj, process_cwd) {
        Ok(cwd) => cwd,
        Err(msg) => return fail_closed_response(Client::Claude, event, &msg),
    };

    match event {
        "PreToolUse" => handle_pre_tool_use(&obj, scope, &effective_cwd, env),
        "ConfigChange" => handle_config_change(&obj, scope, &effective_cwd, env),
        "PostToolUse" | "Stop" | "TaskCompleted" => handle_deferred_event(event, scope),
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

    let (repo_root, engine) = match load_context(scope, effective_cwd, env) {
        Ok(ctx) => ctx,
        Err(msg) => return fail_closed_response(Client::Claude, "PreToolUse", &msg),
    };
    let ctx = PathContext::new(&repo_root, Some(effective_cwd));

    let (target, decision) = eval_claude_tool(tool_name, tool_input, ctx, &engine);
    format_claude_pre_tool_response(tool_name, target, &decision)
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
    if is_builtin_read_only(tool_name) {
        return (None, Decision::allow());
    }
    if tool_name.starts_with("mcp__") && is_read_only_mcp_tool(tool_name, None) {
        return (None, Decision::allow());
    }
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
    let path = Path::new(raw);
    if !is_strictly_external_path(path, ctx, engine) {
        return fail_closed_response(
            Client::Claude,
            "ConfigChange",
            &format!("policy_settings path '{raw}' points inside repo or home directory (denied)"),
        );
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
        fail_closed_response(
            Client::Claude,
            "ConfigChange",
            "ConfigChange 'skills' is denied in strict mode",
        )
    }
}

fn is_strictly_external_path(path: &Path, ctx: PathContext<'_>, engine: &PolicyEngine) -> bool {
    let Ok(resolved) = resolve_path(path, ctx) else {
        return false;
    };
    if !resolved_is_external(&resolved, ctx, engine) {
        return false;
    }
    #[cfg(unix)]
    if path.to_str().is_some_and(|s| s.contains('\\')) {
        let Ok(literal) = resolve_path_literal(path, ctx) else {
            return false;
        };
        if !resolved_is_external(&literal, ctx, engine) {
            return false;
        }
    }
    true
}

fn resolved_is_external(
    resolved: &crate::guards::paths::ResolvedPath,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> bool {
    if resolved.repo_rel_lexical.is_some() || resolved.repo_rel_canonical.is_some() {
        return false;
    }
    for home in &engine.env().home_dirs {
        let Ok(home_res) = resolve_path(home, ctx) else {
            return false;
        };
        for cand in [&resolved.lexical, &resolved.canonical] {
            if path_starts_with_ci(cand, &home_res.lexical)
                || path_starts_with_ci(cand, &home_res.canonical)
            {
                return false;
            }
        }
    }
    true
}

fn handle_deferred_event(event: &str, scope: Scope) -> HookResponse {
    if scope == Scope::Global {
        return claude_allow_response(event, None);
    }
    fail_closed_response(
        Client::Claude,
        event,
        &format!("claude {event} verification is not yet implemented (fail-closed)"),
    )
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
