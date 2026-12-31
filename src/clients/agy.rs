//! Google Antigravity (`agy`) hook adapter (`PreToolUse`, `PostToolUse`, `Stop`).

use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use crate::guards::paths::PathContext;
use crate::guards::shell::check_shell_command;
use crate::policy::{GuardEnv, PolicyEngine, ProofOfDoneMode, Scope};
use crate::proof::{
    MAX_STOP_RETRIES, StopRetryState, agy_session_key, evaluate_stop_gate, load_stop_retries,
    proof_mode, record_hybrid_baseline, remove_hybrid_baseline, reset_stop_retries,
    save_stop_retries,
};
use crate::{Client, Decision, DecisionKind, escape_json_string, format_agy_json};

use super::envelope::{
    extract_effective_cwd, load_context, optional_bool, parse_envelope, require_str,
    validate_path_str,
};
use super::eval::{eval_agy_edit_file, eval_file_write, eval_manage_task};
use super::mcp::{
    agy_call_mcp_is_read_only, eval_agy_call_mcp_tool, eval_unknown_or_mcp_args,
    is_builtin_read_only, is_delegating_tool,
};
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

    if event == "Stop" {
        return handle_stop(&obj, scope, process_cwd, env);
    }
    if event == "PostToolUse" && scope == Scope::Global {
        return agy_empty_ok("PostToolUse");
    }

    let effective_cwd = match extract_effective_cwd(&obj, process_cwd) {
        Ok(cwd) => cwd,
        Err(msg) => return fail_closed_response(Client::Agy, event, &msg),
    };

    match event {
        "PreToolUse" => handle_pre_tool_use(&obj, scope, &effective_cwd, env),
        "PostToolUse" => agy_empty_ok("PostToolUse"),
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
    if is_builtin_read_only(tool_name) {
        return agy_pre_tool_response(tool_name, None, &Decision::allow());
    }
    if tool_name == "call_mcp_tool" {
        match agy_call_mcp_is_read_only(args) {
            Ok(true) => return agy_pre_tool_response(tool_name, None, &Decision::allow()),
            Ok(false) => {}
            Err(msg) => return fail_closed_response(Client::Agy, "PreToolUse", &msg),
        }
    }

    let (repo_root, engine) = match load_context(scope, effective_cwd, env) {
        Ok(ctx) => ctx,
        Err(msg) => return fail_closed_response(Client::Agy, "PreToolUse", &msg),
    };
    if scope == Scope::Global && engine.is_global_noop() {
        return agy_pre_tool_response(tool_name, None, &Decision::allow());
    }
    if is_delegating_tool(tool_name) {
        if let Err(msg) = maybe_record_agy_baseline(obj, scope, &repo_root, &engine, env) {
            return fail_closed_response(Client::Agy, "PreToolUse", &msg);
        }
        return agy_pre_tool_response(tool_name, None, &Decision::allow());
    }
    let ctx = PathContext::new(&repo_root, Some(effective_cwd));

    let (target, decision) = eval_agy_tool(tool_name, args, ctx, &engine);
    if decision.kind() != DecisionKind::Deny
        && let Err(msg) = maybe_record_agy_baseline(obj, scope, &repo_root, &engine, env)
    {
        return fail_closed_response(Client::Agy, "PreToolUse", &msg);
    }
    agy_pre_tool_response(tool_name, target, &decision)
}

fn maybe_record_agy_baseline(
    obj: &Map<String, Value>,
    scope: Scope,
    repo_root: &Path,
    engine: &PolicyEngine,
    env: &GuardEnv,
) -> Result<(), String> {
    if scope != Scope::Repo || proof_mode(engine) == ProofOfDoneMode::Off {
        return Ok(());
    }
    let key = agy_session_key(obj);
    let _ = record_hybrid_baseline(env, repo_root, key.as_deref())?;
    Ok(())
}

fn agy_pre_tool_response(
    tool_name: &str,
    target: Option<String>,
    decision: &Decision,
) -> HookResponse {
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

fn handle_stop(
    obj: &Map<String, Value>,
    scope: Scope,
    process_cwd: &Path,
    env: &GuardEnv,
) -> HookResponse {
    if scope == Scope::Global {
        return agy_empty_ok("Stop");
    }
    if is_agy_subagent(obj) || obj.get("fullyIdle").and_then(Value::as_bool) != Some(true) {
        return agy_empty_ok("Stop");
    }
    let stop_context = load_agy_stop_context(obj, process_cwd, env);
    if stop_context
        .as_ref()
        .is_ok_and(|(_, engine)| proof_mode(engine) == ProofOfDoneMode::Off)
    {
        return agy_empty_ok("Stop");
    }
    let conv_id = obj
        .get("conversationId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("default");
    let retry_key = format!("agy-{conv_id}");
    if obj.get("terminationReason").and_then(Value::as_str) != Some("NO_TOOL_CALL")
        || obj
            .get("executionNum")
            .and_then(Value::as_u64)
            .is_some_and(|n| n >= u64::from(MAX_STOP_RETRIES))
    {
        let _ = reset_stop_retries(env, &retry_key);
        delete_agy_baseline_from_context(obj, &stop_context, env);
        return agy_empty_ok("Stop");
    }

    let continuation_active = obj.get("continuationActive").and_then(Value::as_bool);
    let execution_num = obj.get("executionNum").and_then(Value::as_u64);
    let should_reset = continuation_active == Some(false)
        || (!obj.contains_key("continuationActive") && execution_num == Some(0));

    let current_count = if should_reset {
        let _ = reset_stop_retries(env, &retry_key);
        0
    } else {
        if env.state_home.is_none() {
            delete_agy_baseline_from_context(obj, &stop_context, env);
            return agy_empty_ok("Stop");
        }
        match load_stop_retries(env, &retry_key) {
            Ok(Some(st)) if st.count >= MAX_STOP_RETRIES => {
                delete_agy_baseline_from_context(obj, &stop_context, env);
                return agy_empty_ok("Stop");
            }
            Ok(Some(st)) => st.count,
            Ok(None) => 0,
            Err(_) => {
                delete_agy_baseline_from_context(obj, &stop_context, env);
                return agy_empty_ok("Stop");
            }
        }
    };

    match evaluate_agy_stop(&stop_context, obj, env) {
        Ok(()) => {
            let _ = reset_stop_retries(env, &retry_key);
            agy_empty_ok("Stop")
        }
        Err(reason) => {
            agy_continue_and_increment(env, obj, &stop_context, &retry_key, current_count, &reason)
        }
    }
}

fn is_agy_subagent(obj: &Map<String, Value>) -> bool {
    let conv_id = obj.get("conversationId").and_then(Value::as_str);
    obj.get("rootConversationId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .is_some_and(|root_id| Some(root_id) != conv_id)
}

fn load_agy_stop_context(
    obj: &Map<String, Value>,
    process_cwd: &Path,
    env: &GuardEnv,
) -> Result<(PathBuf, PolicyEngine), String> {
    let effective_cwd = extract_effective_cwd(obj, process_cwd)?;
    load_context(Scope::Repo, &effective_cwd, env)
}

fn delete_agy_baseline_from_context(
    obj: &Map<String, Value>,
    stop_context: &Result<(PathBuf, PolicyEngine), String>,
    env: &GuardEnv,
) {
    if let Ok((repo_root, engine)) = stop_context {
        let _ = delete_agy_baseline(obj, repo_root, engine, env);
    }
}

fn delete_agy_baseline(
    obj: &Map<String, Value>,
    repo_root: &Path,
    engine: &PolicyEngine,
    env: &GuardEnv,
) -> Result<(), String> {
    if proof_mode(engine) == ProofOfDoneMode::Off {
        return Ok(());
    }
    let key = agy_session_key(obj);
    let _ = remove_hybrid_baseline(env, repo_root, key.as_deref())?;
    Ok(())
}

fn evaluate_agy_stop(
    stop_context: &Result<(PathBuf, PolicyEngine), String>,
    obj: &Map<String, Value>,
    env: &GuardEnv,
) -> Result<(), String> {
    let (repo_root, engine) = match stop_context {
        Ok((root, engine)) => (root, engine),
        Err(err) => return Err(err.clone()),
    };
    let key = agy_session_key(obj);
    evaluate_stop_gate(repo_root, engine, env, key.as_deref())
}

fn agy_continue_and_increment(
    env: &GuardEnv,
    obj: &Map<String, Value>,
    stop_context: &Result<(PathBuf, PolicyEngine), String>,
    retry_key: &str,
    current_count: u32,
    reason: &str,
) -> HookResponse {
    let next = StopRetryState {
        count: current_count.saturating_add(1),
    };
    let persisted = save_stop_retries(env, retry_key, &next);
    let continuation_active = obj.get("continuationActive").and_then(Value::as_bool);
    if !matches!(persisted, Ok(true)) && continuation_active != Some(false) {
        delete_agy_baseline_from_context(obj, stop_context, env);
        return agy_empty_ok("Stop");
    }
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
