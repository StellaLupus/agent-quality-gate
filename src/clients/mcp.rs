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
    "webfetch",
    "websearch",
    "todoread",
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
];

const DELEGATING_TOOLS: &[&str] = &[
    "invoke_subagent",
    "send_message",
    "define_subagent",
    "manage_subagents",
    "schedule",
    "swarm",
];

const READ_ONLY_MCP_VERBS: &[&str] = &[
    "get", "read", "list", "search", "find", "query", "resolve", "ask", "show", "view", "inspect",
    "analyze", "detect", "recall", "stats", "diagnose",
];

const MUTATING_MCP_TOKENS: &[&str] = &[
    "write", "edit", "replace", "delete", "remove", "create", "update", "modify", "set", "put",
    "patch", "move", "rename", "copy", "apply", "exec", "execute", "run", "insert", "append", "rm",
    "mv", "cp", "drop", "truncate", "clear", "reset", "save", "push", "commit", "unlink", "mkdir",
    "chmod", "chown",
];

const NORMALIZED_PATH_KEYS: &[&str] = &[
    "path",
    "paths",
    "file",
    "files",
    "filename",
    "filenames",
    "filepath",
    "filepaths",
    "fileuri",
    "fileuris",
    "uri",
    "uris",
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

/// Returns `true` when `tool_name` is a known strictly read-only built-in tool.
#[must_use]
pub(crate) fn is_builtin_read_only(tool_name: &str) -> bool {
    BUILTIN_READ_ONLY_TOOLS.contains(&tool_name)
}

/// Returns `true` when `tool_name` delegates work to another agent or scheduler.
#[must_use]
pub(crate) fn is_delegating_tool(tool_name: &str) -> bool {
    DELEGATING_TOOLS.contains(&tool_name)
}

struct AgyMcpCall<'a> {
    tool_name: &'a str,
    server_name: Option<&'a str>,
    mcp_args: &'a Map<String, Value>,
}

fn parse_agy_call_mcp(
    args: &Map<String, Value>,
) -> Result<AgyMcpCall<'_>, (Option<String>, String)> {
    let Some(tool_name) = args.get("ToolName").and_then(Value::as_str) else {
        return Err((
            None,
            "call_mcp_tool requires string 'ToolName' (fail-closed)".to_owned(),
        ));
    };
    if tool_name.trim().is_empty() {
        return Err((
            None,
            "call_mcp_tool 'ToolName' must not be empty (fail-closed)".to_owned(),
        ));
    }
    let Some(mcp_args) = args.get("Arguments").and_then(Value::as_object) else {
        return Err((
            Some(tool_name.to_owned()),
            "call_mcp_tool 'Arguments' must be a JSON object (fail-closed)".to_owned(),
        ));
    };
    let server_name = match args.get("ServerName") {
        None => None,
        Some(Value::String(s)) => Some(s.as_str()),
        Some(_) => {
            return Err((
                Some(tool_name.to_owned()),
                "call_mcp_tool 'ServerName' must be a string (fail-closed)".to_owned(),
            ));
        }
    };
    Ok(AgyMcpCall {
        tool_name,
        server_name,
        mcp_args,
    })
}

/// Validates `call_mcp_tool` arguments enough for the pre-context read-only fast-path.
///
/// # Errors
///
/// Returns an error when `ToolName`, `Arguments`, or `ServerName` has an invalid shape.
pub(crate) fn agy_call_mcp_is_read_only(args: &Map<String, Value>) -> Result<bool, String> {
    let call = parse_agy_call_mcp(args).map_err(|(_, msg)| msg)?;
    Ok(is_read_only_mcp_tool(call.tool_name, call.server_name))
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

    if base.starts_with(['_', '-']) {
        return false;
    }
    let tokens = split_mcp_name_tokens(base);
    let Some(first) = tokens.first() else {
        return false;
    };
    if !READ_ONLY_MCP_VERBS.contains(&first.as_str()) {
        return false;
    }
    !tokens
        .iter()
        .skip(1)
        .any(|tok| MUTATING_MCP_TOKENS.contains(&tok.as_str()))
}

fn split_mcp_name_tokens(name: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    for part in name.split(['_', '-']).filter(|s| !s.is_empty()) {
        let mut current = String::new();
        for ch in part.chars() {
            if ch.is_ascii_uppercase() && !current.is_empty() {
                tokens.push(current);
                current = String::new();
            }
            current.push(ch.to_ascii_lowercase());
        }
        if !current.is_empty() {
            tokens.push(current);
        }
    }
    tokens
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
    let call = match parse_agy_call_mcp(args) {
        Ok(call) => call,
        Err((target, msg)) => return (target, Decision::deny(msg)),
    };
    if is_read_only_mcp_tool(call.tool_name, call.server_name) {
        return (Some(call.tool_name.to_owned()), Decision::allow());
    }
    let (target, decision) = eval_unknown_or_mcp_args(call.mcp_args, ctx, engine);
    (target.or_else(|| Some(call.tool_name.to_owned())), decision)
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
    let normalized = match normalize_mcp_path_input(raw) {
        Ok(Some(path)) => path,
        Ok(None) => return Decision::allow(),
        Err(decision) => return decision,
    };
    if first_target.is_none() {
        *first_target = Some(raw.to_owned());
    }
    if normalized.starts_with('~') {
        return check_mcp_tilde_path(&normalized, ctx, engine);
    }
    check_mcp_resolved_path(Path::new(&normalized), ctx, engine)
}

fn check_mcp_tilde_path(raw: &str, ctx: PathContext<'_>, engine: &PolicyEngine) -> Decision {
    if raw == "~" || (!raw.starts_with("~/") && !raw.starts_with("~\\")) {
        return Decision::deny(format!(
            "unexpanded tilde path '{raw}' in MCP arguments is denied (fail-closed)"
        ));
    }
    let rest = &raw[2..];
    if engine.env().home_dirs.is_empty() {
        return Decision::deny(format!(
            "tilde path '{raw}' cannot be resolved without home directory (fail-closed)"
        ));
    }
    let mut verdict = Decision::allow();
    for home in &engine.env().home_dirs {
        let expanded = home.join(rest);
        verdict = strictest(verdict, check_mcp_resolved_path(&expanded, ctx, engine));
        if verdict.kind() == crate::DecisionKind::Deny {
            return verdict;
        }
    }
    verdict
}

fn check_mcp_resolved_path(path: &Path, ctx: PathContext<'_>, engine: &PolicyEngine) -> Decision {
    let mut verdict = check_path(path, PathOp::DestructiveOrMove, ctx, engine);
    if verdict.kind() == crate::DecisionKind::Deny {
        return verdict;
    }
    if engine.is_level2_active() {
        verdict = strictest(verdict, check_manifest_path_tier(path, ctx, engine));
    }
    verdict
}

fn normalize_mcp_path_input(raw: &str) -> Result<Option<String>, Decision> {
    if raw.trim().is_empty() || raw.contains('\0') {
        return Err(Decision::deny(
            "empty or NUL-containing path in tool arguments (fail-closed)",
        ));
    }
    let candidate = raw.trim_start();
    let lower = candidate.to_ascii_lowercase();
    if (lower.starts_with("http://") || lower.starts_with("https://"))
        && !raw.starts_with(char::is_whitespace)
        && !candidate.contains('\\')
        && !candidate.split('/').any(|seg| seg == "..")
    {
        return Ok(None);
    }
    if lower.starts_with("file:") {
        let path_part = extract_file_uri_path(&candidate[5..])?;
        if path_part.contains('?') || path_part.contains('#') {
            return Err(Decision::deny(
                "file URI query/fragment is denied (fail-closed)",
            ));
        }
        let decoded = decode_file_uri_path(&path_part)?;
        if decoded.trim().is_empty() || decoded.contains('\0') {
            return Err(Decision::deny(
                "empty or NUL-containing file URI path (fail-closed)",
            ));
        }
        return Ok(Some(decoded));
    }
    Ok(Some(raw.to_owned()))
}

fn extract_file_uri_path(rest: &str) -> Result<String, Decision> {
    if let Some(after_slashes) = rest.strip_prefix("//") {
        let Some((authority, tail)) = after_slashes.split_once('/') else {
            return Err(Decision::deny(
                "file URI without absolute path is denied (fail-closed)",
            ));
        };
        if !authority.is_empty() && !authority.eq_ignore_ascii_case("localhost") {
            return Err(Decision::deny(
                "file URI with non-local authority is denied (fail-closed)",
            ));
        }
        return Ok(format!("/{tail}"));
    }
    if !rest.starts_with('/') {
        return Err(Decision::deny(
            "file URI without absolute path is denied (fail-closed)",
        ));
    }
    Ok(rest.to_owned())
}

fn decode_file_uri_path(input: &str) -> Result<String, Decision> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'%' {
            if idx + 2 >= bytes.len() {
                return Err(Decision::deny(
                    "truncated percent-encoding in file URI is denied (fail-closed)",
                ));
            }
            let Some(hi) = hex_value(bytes[idx + 1]) else {
                return Err(Decision::deny(
                    "invalid percent-encoding in file URI is denied (fail-closed)",
                ));
            };
            let Some(lo) = hex_value(bytes[idx + 2]) else {
                return Err(Decision::deny(
                    "invalid percent-encoding in file URI is denied (fail-closed)",
                ));
            };
            let decoded = (hi << 4) | lo;
            if decoded == 0 {
                return Err(Decision::deny(
                    "NUL percent-encoding in file URI is denied (fail-closed)",
                ));
            }
            out.push(decoded);
            idx += 3;
        } else {
            out.push(bytes[idx]);
            idx += 1;
        }
    }
    String::from_utf8(out).map_err(|_| {
        Decision::deny("invalid UTF-8 percent-encoding in file URI is denied (fail-closed)")
    })
}

const fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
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
            return engine.quality_config_decision(format!(
                "modification of mixed manifest '{}' is denied",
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
