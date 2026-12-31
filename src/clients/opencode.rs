//! `OpenCode` (`opencode`) v2 hook adapter (`tool.execute.before`, including `shell`/`bash` with `workdir` and freeform `patch`/`apply_patch`).

use std::path::Path;

use serde_json::{Map, Value};

use crate::guards::paths::PathContext;
use crate::guards::shell::check_shell_command;
use crate::policy::{GuardEnv, PolicyEngine, Scope};
use crate::{Client, Decision, DecisionKind};

use super::envelope::{
    extract_effective_cwd, load_context, parse_envelope, require_str, require_str_any,
    resolve_optional_cwd,
};
use super::eval::{EditKeySpec, eval_edit_tool, eval_file_write, eval_multiedit_tool};
use super::mcp::{
    eval_unknown_or_mcp_args, is_builtin_read_only, is_delegating_tool, is_read_only_mcp_tool,
};
use super::patch::eval_patch;
use super::{AuditMetadata, EXIT_OPENCODE_DENY, HookResponse, fail_closed_response};

const EVENT_NAME: &str = "tool.execute.before";

/// Handles an `OpenCode` (`opencode`) `tool.execute.before` hook invocation.
pub(crate) fn handle_opencode(
    scope: Scope,
    stdin_bytes: &[u8],
    process_cwd: &Path,
    env: &GuardEnv,
) -> HookResponse {
    let obj = match parse_envelope(stdin_bytes) {
        Ok(map) => map,
        Err(msg) => return fail_closed_response(Client::OpenCode, "invalid", &msg),
    };

    if let Some(ev_val) = obj.get("hook_event_name") {
        let Some(ev) = ev_val.as_str() else {
            return fail_closed_response(
                Client::OpenCode,
                "unknown",
                "field 'hook_event_name' must be a string (fail-closed)",
            );
        };
        if ev != EVENT_NAME {
            return fail_closed_response(
                Client::OpenCode,
                ev,
                &format!("unsupported opencode hook_event_name '{ev}' (fail-closed)"),
            );
        }
    }

    let effective_cwd = match extract_effective_cwd(&obj, process_cwd) {
        Ok(cwd) => cwd,
        Err(msg) => return fail_closed_response(Client::OpenCode, EVENT_NAME, &msg),
    };

    let tool_name = match require_str(&obj, "tool") {
        Ok(name) if !name.trim().is_empty() => name,
        Ok(_) => {
            return fail_closed_response(
                Client::OpenCode,
                EVENT_NAME,
                "field 'tool' must not be empty (fail-closed)",
            );
        }
        Err(msg) => return fail_closed_response(Client::OpenCode, EVENT_NAME, &msg),
    };

    let args = match extract_opencode_args(&obj, tool_name) {
        Ok(val) => val,
        Err(msg) => return fail_closed_response(Client::OpenCode, EVENT_NAME, &msg),
    };
    if is_builtin_read_only(tool_name) {
        return format_opencode_response(tool_name, None, &Decision::allow());
    }
    if tool_name.starts_with("mcp__") && is_read_only_mcp_tool(tool_name, None) {
        return format_opencode_response(tool_name, None, &Decision::allow());
    }

    let (repo_root, engine) = match load_context(scope, &effective_cwd, env) {
        Ok(ctx) => ctx,
        Err(msg) => return fail_closed_response(Client::OpenCode, EVENT_NAME, &msg),
    };
    if scope == Scope::Global && engine.is_global_noop() {
        return format_opencode_response(tool_name, None, &Decision::allow());
    }
    if is_delegating_tool(tool_name) {
        return format_opencode_response(tool_name, None, &Decision::allow());
    }
    let ctx = PathContext::new(&repo_root, Some(&effective_cwd));

    let (target, decision) = match args {
        OpencodeArgs::FreeformPatch(text) => eval_patch(text, ctx, &engine),
        OpencodeArgs::Object(map) => eval_opencode_tool(tool_name, map, ctx, &engine),
    };
    format_opencode_response(tool_name, target, &decision)
}

const OPENCODE_EDIT_KEYS: EditKeySpec<'static> = EditKeySpec {
    path: &["filePath", "file_path", "path"],
    old: &["oldString", "old_string"],
    new: &["newString", "new_string"],
    replace_all: &["replaceAll", "replace_all"],
};

enum OpencodeArgs<'a> {
    Object(&'a Map<String, Value>),
    FreeformPatch(&'a str),
}

fn is_patch_tool(tool_name: &str) -> bool {
    tool_name.eq_ignore_ascii_case("patch") || tool_name.eq_ignore_ascii_case("apply_patch")
}

fn extract_opencode_args<'a>(
    obj: &'a Map<String, Value>,
    tool_name: &str,
) -> Result<OpencodeArgs<'a>, String> {
    let val = match (obj.get("args"), obj.get("input")) {
        (Some(_), Some(_)) => {
            return Err(
                "conflicting 'args' and 'input' fields in opencode payload (fail-closed)"
                    .to_owned(),
            );
        }
        (Some(v), None) | (None, Some(v)) => v,
        (None, None) => {
            return Err("missing required 'args' or 'input' JSON object (fail-closed)".to_owned());
        }
    };
    match val {
        Value::Object(map) => Ok(OpencodeArgs::Object(map)),
        Value::String(text) if is_patch_tool(tool_name) => Ok(OpencodeArgs::FreeformPatch(text)),
        _ => Err(
            "opencode tool arguments must be a JSON object or freeform patch string (fail-closed)"
                .to_owned(),
        ),
    }
}

fn eval_opencode_tool(
    tool_name: &str,
    args: &Map<String, Value>,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> (Option<String>, Decision) {
    match tool_name.to_ascii_lowercase().as_str() {
        "write" => eval_opencode_write(args, ctx, engine),
        "edit" => eval_edit_tool(args, OPENCODE_EDIT_KEYS, ctx, engine),
        "multiedit" => eval_multiedit_tool(args, OPENCODE_EDIT_KEYS, ctx, engine),
        "patch" | "apply_patch" => eval_opencode_patch(args, ctx, engine),
        "bash" | "shell" => eval_opencode_bash(args, ctx, engine),
        _ => eval_unknown_or_mcp_args(args, ctx, engine),
    }
}

fn eval_opencode_write(
    args: &Map<String, Value>,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> (Option<String>, Decision) {
    let raw_path = match require_str_any(args, &["filePath", "file_path", "path"]) {
        Ok(p) => p,
        Err(msg) => return (None, Decision::deny(msg)),
    };
    let content = match require_str(args, "content") {
        Ok(c) => c,
        Err(msg) => return (Some(raw_path.to_owned()), Decision::deny(msg)),
    };
    (
        Some(raw_path.to_owned()),
        eval_file_write(raw_path, content, false, ctx, engine),
    )
}

fn eval_opencode_patch(
    args: &Map<String, Value>,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> (Option<String>, Decision) {
    let text = match require_str_any(args, &["patchText", "patch", "diff"]) {
        Ok(t) => t,
        Err(msg) => return (None, Decision::deny(msg)),
    };
    eval_patch(text, ctx, engine)
}

fn eval_opencode_bash(
    args: &Map<String, Value>,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> (Option<String>, Decision) {
    let cmd = match require_str(args, "command") {
        Ok(c) => c,
        Err(msg) => return (None, Decision::deny(msg)),
    };
    let workdir = match resolve_optional_cwd(args, "workdir", ctx) {
        Ok(dir) => dir,
        Err(msg) => return (Some(cmd.to_owned()), Decision::deny(msg)),
    };
    let effective_ctx = match workdir.as_deref() {
        Some(dir) => PathContext::new(ctx.repo_root, Some(dir)),
        None => ctx,
    };
    (
        Some(cmd.to_owned()),
        check_shell_command(cmd, effective_ctx, engine),
    )
}

fn format_opencode_response(
    tool_name: &str,
    target: Option<String>,
    decision: &Decision,
) -> HookResponse {
    let degraded = decision.degrade_for(Client::OpenCode.capabilities());
    let audit = AuditMetadata {
        event: EVENT_NAME.to_owned(),
        tool: Some(tool_name.to_owned()),
        target,
        decision: degraded.kind().as_str().to_owned(),
        reason: degraded.reason().map(str::to_owned),
    };
    if degraded.kind() == DecisionKind::Allow {
        HookResponse {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
            audit,
        }
    } else {
        let reason = degraded
            .reason()
            .unwrap_or("denied by policy (fail-closed)");
        HookResponse {
            exit_code: EXIT_OPENCODE_DENY,
            stdout: String::new(),
            stderr: format!("{reason}\n"),
            audit,
        }
    }
}
