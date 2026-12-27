//! Google Antigravity (`agy`) hook adapter (`PreToolUse`, `PostToolUse`, `Stop`).

use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use crate::guards::paths::PathContext;
use crate::guards::shell::check_shell_command;
use crate::policy::{GuardEnv, PolicyEngine, Scope};
use crate::{Client, Decision, escape_json_string, format_agy_json};

use super::envelope::{
    extract_effective_cwd, load_context, optional_bool, parse_envelope, require_str,
    validate_path_str,
};
use super::eval::{eval_agy_edit_file, eval_file_write, eval_manage_task};
use super::mcp::{eval_agy_call_mcp_tool, eval_unknown_or_mcp_args, is_builtin_read_only};
use super::{AuditMetadata, HookResponse, fail_closed_response};

/// Handles an Antigravity (`agy`) hook invocation.
pub(crate) fn handle_agy(
    scope: Scope,
    stdin_bytes: &[u8],
    process_cwd: &Path,
    env: &GuardEnv,
) -> HookResponse {
    let obj = match parse_envelope(stdin_bytes) {
        Ok(map) => map,
        Err(msg) => return fail_closed_response(Client::Agy, "invalid", &msg),
    };

    let Some(event) = obj.get("hookEventName").and_then(Value::as_str) else {
        return fail_closed_response(
            Client::Agy,
            "unknown",
            "missing or non-string 'hookEventName' (fail-closed)",
        );
    };

    let effective_cwd = match extract_effective_cwd(&obj, process_cwd) {
        Ok(cwd) => cwd,
        Err(msg) => return fail_closed_response(Client::Agy, event, &msg),
    };

    match event {
        "PreToolUse" => handle_pre_tool_use(&obj, scope, &effective_cwd, env),
        "PostToolUse" => agy_empty_ok("PostToolUse"),
        "Stop" => handle_stop_stub(scope),
        other => fail_closed_response(
            Client::Agy,
            other,
            &format!("unsupported agy hookEventName '{other}' (fail-closed)"),
        ),
    }
}

fn handle_pre_tool_use(
    obj: &Map<String, Value>,
    scope: Scope,
    effective_cwd: &Path,
    env: &GuardEnv,
) -> HookResponse {
    let (tool_name, args) = match extract_tool_call(obj) {
        Ok(pair) => pair,
        Err(msg) => return fail_closed_response(Client::Agy, "PreToolUse", &msg),
    };

    let (repo_root, engine) = match load_context(scope, effective_cwd, env) {
        Ok(ctx) => ctx,
        Err(msg) => return fail_closed_response(Client::Agy, "PreToolUse", &msg),
    };
    let ctx = PathContext::new(&repo_root, Some(effective_cwd));

    let (target, decision) = eval_agy_tool(tool_name, args, ctx, &engine);
    let degraded = decision.degrade_for(Client::Agy.capabilities());
    HookResponse {
        exit_code: 0,
        stdout: format_agy_json(&degraded),
        stderr: String::new(),
        audit: AuditMetadata {
            event: "PreToolUse".to_owned(),
            tool: Some(tool_name.to_owned()),
            target,
            decision: degraded.kind().as_str().to_owned(),
            reason: degraded.reason().map(str::to_owned),
        },
    }
}

fn extract_tool_call(obj: &Map<String, Value>) -> Result<(&str, &Map<String, Value>), String> {
    if let Some(call_val) = obj.get("toolCall") {
        if obj.contains_key("toolName") || obj.contains_key("toolInput") {
            return Err(
                "conflicting 'toolCall' and 'toolName'/'toolInput' fields (fail-closed)".to_owned(),
            );
        }
        let Some(call) = call_val.as_object() else {
            return Err("field 'toolCall' must be a JSON object (fail-closed)".to_owned());
        };
        let name = require_str(call, "name")?;
        if name.trim().is_empty() {
            return Err("field 'toolCall.name' must not be empty (fail-closed)".to_owned());
        }
        let Some(args) = call.get("args").and_then(Value::as_object) else {
            return Err("field 'toolCall.args' must be a JSON object (fail-closed)".to_owned());
        };
        return Ok((name, args));
    }

    let name = require_str(obj, "toolName")?;
    if name.trim().is_empty() {
        return Err("field 'toolName' must not be empty (fail-closed)".to_owned());
    }
    let Some(args) = obj.get("toolInput").and_then(Value::as_object) else {
        return Err("field 'toolInput' must be a JSON object (fail-closed)".to_owned());
    };
    Ok((name, args))
}

fn eval_agy_tool(
    tool_name: &str,
    args: &Map<String, Value>,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> (Option<String>, Decision) {
    if is_builtin_read_only(tool_name) {
        return (None, Decision::allow());
    }
    match tool_name {
        "write_file" => eval_agy_write_file(args, ctx, engine),
        "edit_file" => eval_agy_edit_file(args, ctx, engine),
        "run_command" => eval_agy_run_command(args, ctx, engine),
        "manage_task" => eval_manage_task(args, ctx, engine),
        "call_mcp_tool" => eval_agy_call_mcp_tool(args, ctx, engine),
        _ => eval_unknown_or_mcp_args(args, ctx, engine),
    }
}

fn eval_agy_write_file(
    args: &Map<String, Value>,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> (Option<String>, Decision) {
    let raw_path = match require_str(args, "Path") {
        Ok(p) => p,
        Err(msg) => return (None, Decision::deny(msg)),
    };
    let content = match require_str(args, "Content") {
        Ok(c) => c,
        Err(msg) => return (Some(raw_path.to_owned()), Decision::deny(msg)),
    };
    let append = match optional_bool(args, "Append") {
        Ok(val) => val.unwrap_or(false),
        Err(msg) => return (Some(raw_path.to_owned()), Decision::deny(msg)),
    };
    (
        Some(raw_path.to_owned()),
        eval_file_write(raw_path, content, append, ctx, engine),
    )
}

fn eval_agy_run_command(
    args: &Map<String, Value>,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> (Option<String>, Decision) {
    let cmd = match require_str(args, "CommandLine") {
        Ok(c) => c,
        Err(msg) => return (None, Decision::deny(msg)),
    };
    let cmd_cwd: Option<PathBuf> = match args.get("Cwd") {
        None => None,
        Some(Value::String(raw)) => match validate_path_str(raw, "Cwd") {
            Ok(valid) => {
                let p = Path::new(valid);
                if p.is_absolute() {
                    Some(p.to_path_buf())
                } else {
                    Some(ctx.effective_cwd().join(p))
                }
            }
            Err(msg) => return (Some(cmd.to_owned()), Decision::deny(msg)),
        },
        Some(_) => {
            return (
                Some(cmd.to_owned()),
                Decision::deny("run_command 'Cwd' must be a string (fail-closed)"),
            );
        }
    };
    let effective_ctx = match cmd_cwd.as_deref() {
        Some(dir) => PathContext::new(ctx.repo_root, Some(dir)),
        None => ctx,
    };
    (
        Some(cmd.to_owned()),
        check_shell_command(cmd, effective_ctx, engine),
    )
}

fn handle_stop_stub(scope: Scope) -> HookResponse {
    if scope == Scope::Global {
        return agy_empty_ok("Stop");
    }
    let reason = "stop hook verification is not yet implemented (fail-closed)";
    let escaped = escape_json_string(reason);
    HookResponse {
        exit_code: 0,
        stdout: format!("{{\"decision\":\"continue\",\"reason\":\"{escaped}\"}}\n"),
        stderr: String::new(),
        audit: AuditMetadata {
            event: "Stop".to_owned(),
            tool: None,
            target: None,
            decision: "continue".to_owned(),
            reason: Some(reason.to_owned()),
        },
    }
}

fn agy_empty_ok(event: &str) -> HookResponse {
    HookResponse {
        exit_code: 0,
        stdout: "{}\n".to_owned(),
        stderr: String::new(),
        audit: AuditMetadata {
            event: event.to_owned(),
            tool: None,
            target: None,
            decision: "allow".to_owned(),
            reason: None,
        },
    }
}
