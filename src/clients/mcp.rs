//! Read-only tool classification, MCP dispatch, and normalized path-key scanning.

use std::path::Path;

use serde_json::{Map, Value};

use crate::Decision;
use crate::guards::paths::{
    PathContext, PathOp, check_path, classify_mixed_manifest, resolve_path, strictest,
};
use crate::policy::PolicyEngine;

#[cfg(unix)]
use crate::guards::paths::resolve_path_literal;

const BUILTIN_READ_ONLY_TOOLS: &[&str] = &[
    "read_file",
    "view_file",
    "list_dir",
    "find_by_name",
    "grep_search",
    "Read",
    "Glob",
    "Grep",
    "LS",
    "read",
    "glob",
    "grep",
    "list",
    "search_web",
    "WebSearch",
    "WebFetch",
    "ask_question",
    "AskUserQuestion",
    "update_focus",
    "update_steps",
    "TodoWrite",
    "TodoRead",
    "TaskCreate",
    "TaskUpdate",
    "TaskGet",
    "TaskList",
    "list_resources",
    "read_resource",
    "list_plugin_accounts",
    "search_marketplace",
    "send_message",
    "invoke_subagent",
    "define_subagent",
    "manage_subagents",
    "schedule",
    "swarm",
];

const READ_ONLY_MCP_VERBS: &[&str] = &[
    "get", "read", "list", "search", "find", "query", "resolve", "ask", "show", "view", "inspect",
    "analyze", "detect", "recall", "stats", "diagnose",
];

const NORMALIZED_PATH_KEYS: &[&str] = &[
    "path",
    "paths",
    "file",
    "files",
    "filepath",
    "filepaths",
    "targetfile",
    "targetpath",
    "sourcepath",
    "srcpath",
    "destpath",
    "destination",
    "destinationpath",
    "frompath",
    "topath",
    "oldpath",
    "newpath",
    "directory",
    "dir",
    "dirpath",
    "folder",
    "notebookpath",
];

/// Returns `true` when `tool_name` is a known built-in read-only or coordination tool.
#[must_use]
pub(crate) fn is_builtin_read_only(tool_name: &str) -> bool {
    BUILTIN_READ_ONLY_TOOLS.contains(&tool_name)
}

/// Returns `true` when an MCP tool name classifies as read-only after stripping
/// `mcp__<server>__`, `<server>_`, or `mnemosyne_` prefixes.
#[must_use]
pub(crate) fn is_read_only_mcp_tool(tool_name: &str, server_hint: Option<&str>) -> bool {
    let (detected_server, stripped) = if let Some(rest) = tool_name.strip_prefix("mcp__") {
        match rest.split_once("__") {
            Some((srv, base)) => (Some(srv), base),
            None => (server_hint, tool_name),
        }
    } else {
        (server_hint, tool_name)
    };

    if stripped.eq_ignore_ascii_case("ts_search") {
        return true;
    }

    let base = strip_server_prefix(stripped, detected_server);
    if base.eq_ignore_ascii_case("ts_search") {
        return true;
    }

    let first_token = base.split(['_', '-']).next().unwrap_or("");
    let lower = first_token.to_ascii_lowercase();
    READ_ONLY_MCP_VERBS.contains(&lower.as_str())
}

fn strip_server_prefix<'a>(name: &'a str, server_hint: Option<&str>) -> &'a str {
    if let Some(rest) = name.strip_prefix("mnemosyne_") {
        return rest;
    }
    if let Some(srv) = server_hint
        && !srv.is_empty()
    {
        let prefix = format!("{srv}_");
        if let Some(rest) = name.strip_prefix(&prefix) {
            return rest;
        }
        let underscored = format!("{}_", srv.replace('-', "_"));
        if let Some(rest) = name.strip_prefix(&underscored) {
            return rest;
        }
    }
    name
}

/// Evaluates `call_mcp_tool` (Antigravity) arguments.
pub(crate) fn eval_agy_call_mcp_tool(
    args: &Map<String, Value>,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> (Option<String>, Decision) {
    let Some(tool_name) = args.get("ToolName").and_then(Value::as_str) else {
        return (
            None,
            Decision::deny("call_mcp_tool requires string 'ToolName' (fail-closed)"),
        );
    };
    if tool_name.trim().is_empty() {
        return (
            None,
            Decision::deny("call_mcp_tool 'ToolName' must not be empty (fail-closed)"),
        );
    }
    let Some(mcp_args) = args.get("Arguments").and_then(Value::as_object) else {
        return (
            Some(tool_name.to_owned()),
            Decision::deny("call_mcp_tool 'Arguments' must be a JSON object (fail-closed)"),
        );
    };
    let server_name = match args.get("ServerName") {
        None => None,
        Some(Value::String(s)) => Some(s.as_str()),
        Some(_) => {
            return (
                Some(tool_name.to_owned()),
                Decision::deny("call_mcp_tool 'ServerName' must be a string (fail-closed)"),
            );
        }
    };
    if is_read_only_mcp_tool(tool_name, server_name) {
        return (Some(tool_name.to_owned()), Decision::allow());
    }
    let (target, decision) = eval_unknown_or_mcp_args(mcp_args, ctx, engine);
    (target.or_else(|| Some(tool_name.to_owned())), decision)
}

/// Recursively scans JSON objects and arrays for normalized path keys, ignoring free-text fields.
pub(crate) fn eval_unknown_or_mcp_args(
    args: &Map<String, Value>,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> (Option<String>, Decision) {
    let mut first_target: Option<String> = None;
    let verdict = scan_object(args, ctx, engine, &mut first_target);
    (first_target, verdict)
}

fn scan_object(
    obj: &Map<String, Value>,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
    first_target: &mut Option<String>,
) -> Decision {
    let mut verdict = Decision::allow();
    for (key, val) in obj {
        let next = if is_path_key(key) {
            eval_path_key_value(key, val, ctx, engine, first_target)
        } else {
            scan_non_path_value(val, ctx, engine, first_target)
        };
        verdict = strictest(verdict, next);
        if verdict.kind() == crate::DecisionKind::Deny {
            return verdict;
        }
    }
    verdict
}

fn scan_non_path_value(
    val: &Value,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
    first_target: &mut Option<String>,
) -> Decision {
    match val {
        Value::Object(child) => scan_object(child, ctx, engine, first_target),
        Value::Array(items) => {
            let mut verdict = Decision::allow();
            for item in items {
                let next = scan_non_path_value(item, ctx, engine, first_target);
                verdict = strictest(verdict, next);
                if verdict.kind() == crate::DecisionKind::Deny {
                    return verdict;
                }
            }
            verdict
        }
        _ => Decision::allow(),
    }
}

fn eval_path_key_value(
    key: &str,
    val: &Value,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
    first_target: &mut Option<String>,
) -> Decision {
    match val {
        Value::Null => Decision::allow(),
        Value::String(raw) => check_mcp_path(raw, ctx, engine, first_target),
        Value::Array(items) => eval_path_array(key, items, ctx, engine, first_target),
        _ => Decision::deny(format!(
            "path key '{key}' must be a string, array, or null (fail-closed)"
        )),
    }
}

fn eval_path_array(
    key: &str,
    items: &[Value],
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
    first_target: &mut Option<String>,
) -> Decision {
    let mut verdict = Decision::allow();
    for item in items {
        let next = match item {
            Value::String(raw) => check_mcp_path(raw, ctx, engine, first_target),
            Value::Object(child) => scan_object(child, ctx, engine, first_target),
            _ => Decision::deny(format!(
                "path array '{key}' contains non-string/non-object element (fail-closed)"
            )),
        };
        verdict = strictest(verdict, next);
        if verdict.kind() == crate::DecisionKind::Deny {
            return verdict;
        }
    }
    verdict
}

fn check_mcp_path(
    raw: &str,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
    first_target: &mut Option<String>,
) -> Decision {
    if raw.trim().is_empty() || raw.contains('\0') {
        return Decision::deny("empty or NUL-containing path in tool arguments (fail-closed)");
    }
    if first_target.is_none() {
        *first_target = Some(raw.to_owned());
    }
    let path = Path::new(raw);
    let mut verdict = check_path(path, PathOp::DestructiveOrMove, ctx, engine);
    if verdict.kind() == crate::DecisionKind::Deny {
        return verdict;
    }
    if engine.is_level2_active() {
        verdict = strictest(verdict, check_manifest_path_tier(path, ctx, engine));
    }
    verdict
}

pub(crate) fn check_manifest_path_tier(
    path: &Path,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> Decision {
    if !engine.is_level2_active() {
        return Decision::allow();
    }
    let resolved = match resolve_path(path, ctx) {
        Ok(r) => r,
        Err(err) => return err.to_decision(),
    };
    let mut verdict = check_resolved_manifest_tier(&resolved, engine);

    #[cfg(unix)]
    if path.to_str().is_some_and(|s| s.contains('\\')) {
        match resolve_path_literal(path, ctx) {
            Ok(literal) => {
                verdict = strictest(verdict, check_resolved_manifest_tier(&literal, engine));
            }
            Err(err) => return err.to_decision(),
        }
    }
    verdict
}

fn check_resolved_manifest_tier(
    resolved: &crate::guards::paths::ResolvedPath,
    engine: &PolicyEngine,
) -> Decision {
    for candidate in [&resolved.lexical, &resolved.canonical] {
        let lossy = candidate.to_string_lossy();
        if classify_mixed_manifest(&lossy).is_some() {
            return engine.level2_decision(format!(
                "modification of mixed manifest '{}' requires approval",
                candidate.display()
            ));
        }
    }
    Decision::allow()
}

fn is_path_key(key: &str) -> bool {
    let normalized: String = key
        .chars()
        .filter(|&ch| ch != '_' && ch != '-')
        .map(|ch| ch.to_ascii_lowercase())
        .collect();
    NORMALIZED_PATH_KEYS.contains(&normalized.as_str())
}
