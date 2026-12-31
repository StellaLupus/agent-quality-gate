//! Final-step atomic client hook configuration for Antigravity (`.agents/hooks.json`),
//! Claude Code (`.claude/settings.json`), and `OpenCode` (`.opencode/plugins/quality-gate.ts`).

use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use serde_json::{Map, Value, json};

use crate::Client;
use crate::audit::state_dir::verify_no_symlink_ancestors;
use crate::policy::{
    EmbeddedPolicies, PerimeterPreset, ProofOfDoneMode, parse_json_value_no_duplicates,
    read_verified_regular_bytes,
};

/// Embedded offline `OpenCode` plugin template (reused by `init` and `doctor`).
pub const OPENCODE_PLUGIN_TEMPLATE: &str =
    include_str!("../../../templates/opencode/quality-gate.ts");

pub(crate) const MAX_CLIENT_HOOK_BYTES: u64 = 1024 * 1024;
pub(crate) const AGY_HOOKS_REL: &str = ".agents/hooks.json";
pub(crate) const CLAUDE_SETTINGS_REL: &str = ".claude/settings.json";
pub(crate) const OPENCODE_PLUGIN_REL: &str = ".opencode/plugins/quality-gate.ts";

const AGY_SHIM_CMD: &str = "../.quality-gate/run-hook.sh --client agy --scope repo";
const CLAUDE_SHIM_CMD: &str = "./.quality-gate/run-hook.sh --client claude --scope repo";

const CLAUDE_HOOK_EVENTS: [(&str, Option<&str>, u64); 5] = [
    ("PreToolUse", Some("*"), 15),
    ("ConfigChange", None, 15),
    ("PostToolUse", Some("*"), 15),
    ("Stop", None, 135),
    ("TaskCompleted", None, 135),
];

/// Planned file write (or preservation) for a client hook configuration file.
#[derive(Debug, Clone)]
pub(crate) struct ClientHookPlan {
    pub(crate) rel_path: String,
    pub(crate) content: Option<Vec<u8>>,
    pub(crate) mode: u32,
    pub(crate) existed: bool,
}

struct ExistingJsonObject {
    map: Map<String, Value>,
    bytes: Vec<u8>,
    target_mode: u32,
    mode_ok: bool,
}

/// Validates all selected client hook targets during preflight and prepares their merged bytes.
///
/// Never writes to disk. Rejects symlinks, special files, malformed JSON, duplicate keys,
/// and incompatible JSON field types fail-closed.
///
/// # Errors
///
/// Returns an error if any selected target fails preflight validation.
pub(crate) fn prepare_client_hook_plans(
    repo_root: &Path,
    clients: &[Client],
    embedded: &EmbeddedPolicies,
) -> Result<Vec<ClientHookPlan>, String> {
    let mut plans = Vec::new();
    for client in [Client::Agy, Client::Claude, Client::OpenCode] {
        if !clients.contains(&client) {
            continue;
        }
        let plan = match client {
            Client::Agy => prepare_agy_hooks(repo_root)?,
            Client::Claude => prepare_claude_settings(repo_root, embedded)?,
            Client::OpenCode => prepare_opencode_plugin(repo_root)?,
        };
        plans.push(plan);
    }
    Ok(plans)
}

/// Config-aware variant of [`prepare_client_hook_plans`] for `quality-guard configure`.
///
/// Renders hooks according to `perimeter` and `stop_mode` (Tier-dependent Claude deny rules,
/// `Stop`/`TaskCompleted`/`PostToolUse` cleanup, and `OpenCode` plugin refresh).
///
/// # Errors
///
/// Returns an error if any selected target fails preflight validation.
pub(crate) fn prepare_client_hook_plans_for_config(
    repo_root: &Path,
    clients: &[Client],
    embedded: &EmbeddedPolicies,
    perimeter: PerimeterPreset,
    stop_mode: ProofOfDoneMode,
) -> Result<Vec<ClientHookPlan>, String> {
    let include_stop = !matches!(stop_mode, ProofOfDoneMode::Off);
    let mut plans = Vec::new();
    for client in [Client::Agy, Client::Claude, Client::OpenCode] {
        if !clients.contains(&client) {
            continue;
        }
        let plan = match client {
            Client::Agy => prepare_agy_hooks_for_config(repo_root, include_stop)?,
            Client::Claude => {
                prepare_claude_settings_for_config(repo_root, embedded, perimeter, include_stop)?
            }
            Client::OpenCode => prepare_opencode_plugin(repo_root)?,
        };
        plans.push(plan);
    }
    Ok(plans)
}

/// Detects already-connected clients while preflighting existing client config files.
///
/// # Errors
///
/// Returns an error if any existing client config is a symlink, special file, hardlink,
/// malformed JSON, or has duplicate keys.
pub(crate) fn detect_connected_clients(repo_root: &Path) -> Result<Vec<Client>, String> {
    let mut connected = Vec::new();
    if let Some(agy_map) = read_existing_json_object(repo_root, AGY_HOOKS_REL)? {
        verify_single_link_target(repo_root, AGY_HOOKS_REL)?;
        if agy_map.map.contains_key("quality-gate") {
            connected.push(Client::Agy);
        }
    }
    if let Some(claude_map) = read_existing_json_object(repo_root, CLAUDE_SETTINGS_REL)? {
        verify_single_link_target(repo_root, CLAUDE_SETTINGS_REL)?;
        if claude_json_has_quality_gate_hook(&claude_map.map) {
            connected.push(Client::Claude);
        }
    }
    if opencode_plugin_exists(repo_root)? {
        connected.push(Client::OpenCode);
    }
    Ok(connected)
}

fn verify_single_link_target(repo_root: &Path, rel_path: &str) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let target = repo_root.join(rel_path);
        let meta = fs::symlink_metadata(&target)
            .map_err(|err| format!("failed to stat '{rel_path}' (fail-closed): {err}"))?;
        if meta.nlink() != 1 {
            return Err(format!(
                "target '{rel_path}' must not be a hardlink (nlink={}) (fail-closed)",
                meta.nlink()
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = (repo_root, rel_path);
    Ok(())
}

fn claude_json_has_quality_gate_hook(root: &Map<String, Value>) -> bool {
    let Some(hooks_obj) = root.get("hooks").and_then(Value::as_object) else {
        return false;
    };
    hooks_obj.values().any(|event_val| {
        event_val.as_array().is_some_and(|entries| {
            entries.iter().any(|entry| {
                entry
                    .get("hooks")
                    .and_then(Value::as_array)
                    .is_some_and(|hooks| hooks.iter().any(is_quality_gate_claude_hook))
            })
        })
    })
}

fn opencode_plugin_exists(repo_root: &Path) -> Result<bool, String> {
    let target = repo_root.join(OPENCODE_PLUGIN_REL);
    verify_no_symlink_ancestors(repo_root, &target)?;
    match fs::symlink_metadata(&target) {
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(format!(
                    "target '{OPENCODE_PLUGIN_REL}' must be a regular file (fail-closed)"
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;
                if meta.nlink() != 1 {
                    return Err(format!(
                        "target '{OPENCODE_PLUGIN_REL}' must not be a hardlink (fail-closed)"
                    ));
                }
            }
            Ok(true)
        }
        Err(err) => Err(format!(
            "failed to stat '{OPENCODE_PLUGIN_REL}' (fail-closed): {err}"
        )),
    }
}

fn prepare_agy_hooks(repo_root: &Path) -> Result<ClientHookPlan, String> {
    prepare_agy_hooks_for_config(repo_root, true)
}

fn prepare_agy_hooks_for_config(
    repo_root: &Path,
    include_stop: bool,
) -> Result<ClientHookPlan, String> {
    let existing = read_existing_json_object(repo_root, AGY_HOOKS_REL)?;
    let (mut root, orig_bytes, target_mode, existed, mode_ok) = match existing {
        Some(obj) => (obj.map, Some(obj.bytes), obj.target_mode, true, obj.mode_ok),
        None => (Map::new(), None, 0o644, false, false),
    };

    if let Some(qg_val) = root.get("quality-gate") {
        validate_agy_quality_gate_group(qg_val)?;
    }

    root.insert(
        "quality-gate".to_owned(),
        build_canonical_agy_group(include_stop),
    );
    finalize_json_plan(
        AGY_HOOKS_REL,
        root,
        orig_bytes.as_deref(),
        target_mode,
        existed,
        mode_ok,
    )
}

fn validate_agy_quality_gate_group(val: &Value) -> Result<(), String> {
    let Some(obj) = val.as_object() else {
        return Err(format!(
            "invalid {AGY_HOOKS_REL}: 'quality-gate' must be a JSON object (fail-closed)"
        ));
    };
    for field in ["PreToolUse", "Stop"] {
        if let Some(entry) = obj.get(field)
            && !entry.is_array()
        {
            return Err(format!(
                "invalid {AGY_HOOKS_REL}: 'quality-gate.{field}' must be a JSON array (fail-closed)"
            ));
        }
    }
    Ok(())
}

fn build_canonical_agy_group(include_stop: bool) -> Value {
    let mut group = json!({
        "PreToolUse": [
            {
                "matcher": "*",
                "hooks": [
                    {
                        "type": "command",
                        "command": AGY_SHIM_CMD,
                        "timeout": 15
                    }
                ]
            }
        ]
    });
    if include_stop {
        group["Stop"] = json!([
            {
                "type": "command",
                "command": AGY_SHIM_CMD,
                "timeout": 135
            }
        ]);
    }
    group
}

fn prepare_claude_settings(
    repo_root: &Path,
    embedded: &EmbeddedPolicies,
) -> Result<ClientHookPlan, String> {
    let existing = read_existing_json_object(repo_root, CLAUDE_SETTINGS_REL)?;
    let (mut root, orig_bytes, target_mode, existed, mode_ok) = match existing {
        Some(obj) => (obj.map, Some(obj.bytes), obj.target_mode, true, obj.mode_ok),
        None => (Map::new(), None, 0o644, false, false),
    };

    merge_claude_hooks(&mut root)?;
    merge_claude_permissions(&mut root, &embedded.hard_invariants.project_globs)?;
    finalize_json_plan(
        CLAUDE_SETTINGS_REL,
        root,
        orig_bytes.as_deref(),
        target_mode,
        existed,
        mode_ok,
    )
}

fn prepare_claude_settings_for_config(
    repo_root: &Path,
    embedded: &EmbeddedPolicies,
    perimeter: PerimeterPreset,
    include_stop: bool,
) -> Result<ClientHookPlan, String> {
    let existing = read_existing_json_object(repo_root, CLAUDE_SETTINGS_REL)?;
    let (mut root, orig_bytes, target_mode, existed, mode_ok) = match existing {
        Some(obj) => (obj.map, Some(obj.bytes), obj.target_mode, true, obj.mode_ok),
        None => (Map::new(), None, 0o644, false, false),
    };
    merge_claude_hooks_for_config(&mut root, include_stop)?;
    merge_claude_permissions_for_config(&mut root, embedded, perimeter)?;
    finalize_json_plan(
        CLAUDE_SETTINGS_REL,
        root,
        orig_bytes.as_deref(),
        target_mode,
        existed,
        mode_ok,
    )
}

fn merge_claude_hooks_for_config(
    root: &mut Map<String, Value>,
    include_stop: bool,
) -> Result<(), String> {
    let hooks_val = root
        .entry("hooks".to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    let Some(hooks_obj) = hooks_val.as_object_mut() else {
        return Err(format!(
            "invalid {CLAUDE_SETTINGS_REL}: 'hooks' must be a JSON object (fail-closed)"
        ));
    };
    for (event, matcher, timeout) in [("PreToolUse", Some("*"), 15), ("ConfigChange", None, 15)] {
        upsert_claude_event_for_config(hooks_obj, event, matcher, timeout)?;
    }
    for (event, timeout) in [("Stop", 135), ("TaskCompleted", 135)] {
        if include_stop {
            upsert_claude_event_for_config(hooks_obj, event, None, timeout)?;
        } else {
            remove_claude_event_qg_hooks(hooks_obj, event)?;
        }
    }
    remove_claude_event_qg_hooks(hooks_obj, "PostToolUse")?;
    Ok(())
}

fn upsert_claude_event_for_config(
    hooks_obj: &mut Map<String, Value>,
    event: &str,
    matcher: Option<&str>,
    timeout: u64,
) -> Result<(), String> {
    let ev_val = hooks_obj
        .entry(event.to_owned())
        .or_insert_with(|| Value::Array(Vec::new()));
    let Some(ev_arr) = ev_val.as_array_mut() else {
        return Err(format!(
            "invalid {CLAUDE_SETTINGS_REL}: 'hooks.{event}' must be a JSON array (fail-closed)"
        ));
    };
    validate_claude_event_entries(event, ev_arr)?;
    upsert_claude_event_hook(ev_arr, matcher, timeout);
    Ok(())
}

fn remove_claude_event_qg_hooks(
    hooks_obj: &mut Map<String, Value>,
    event: &str,
) -> Result<(), String> {
    let mut remove_event = false;
    if let Some(ev_val) = hooks_obj.get_mut(event) {
        let Some(ev_arr) = ev_val.as_array_mut() else {
            return Err(format!(
                "invalid {CLAUDE_SETTINGS_REL}: 'hooks.{event}' must be a JSON array (fail-closed)"
            ));
        };
        validate_claude_event_entries(event, ev_arr)?;
        strip_quality_gate_entries(ev_arr);
        remove_event = ev_arr.is_empty();
    }
    if remove_event {
        hooks_obj.remove(event);
    }
    Ok(())
}

fn strip_quality_gate_entries(ev_arr: &mut Vec<Value>) {
    ev_arr.retain_mut(|entry| {
        let Some(hooks_arr) = entry.get_mut("hooks").and_then(Value::as_array_mut) else {
            return true;
        };
        let before = hooks_arr.len();
        hooks_arr.retain(|h| !is_quality_gate_claude_hook(h));
        let stripped = hooks_arr.len() < before;
        !(stripped && hooks_arr.is_empty())
    });
}

fn merge_claude_permissions_for_config(
    root: &mut Map<String, Value>,
    embedded: &EmbeddedPolicies,
    perimeter: PerimeterPreset,
) -> Result<(), String> {
    let deny_arr = claude_deny_array(root)?;
    let hard = &embedded.hard_invariants;
    let mut managed: Vec<String> = hard
        .project_globs
        .iter()
        .chain(hard.tier_1b_project_globs.iter())
        .map(|glob| project_glob_to_claude_edit_deny(glob))
        .collect();
    managed.push("Edit(/.claude/settings*)".to_owned());
    managed.push("Edit(/.git/info/**)".to_owned());
    let mut desired: Vec<String> = hard
        .project_globs
        .iter()
        .map(|glob| project_glob_to_claude_edit_deny(glob))
        .collect();
    if !matches!(perimeter, PerimeterPreset::Off) {
        desired.extend(
            hard.tier_1b_project_globs
                .iter()
                .map(|glob| project_glob_to_claude_edit_deny(glob)),
        );
    }
    deny_arr.retain(|item| {
        item.as_str().is_none_or(|rule| {
            !managed.iter().any(|m| m == rule) || desired.iter().any(|d| d == rule)
        })
    });
    for rule in desired {
        if !deny_arr
            .iter()
            .any(|existing| existing.as_str() == Some(rule.as_str()))
        {
            deny_arr.push(Value::String(rule));
        }
    }
    Ok(())
}

fn claude_deny_array(root: &mut Map<String, Value>) -> Result<&mut Vec<Value>, String> {
    let perms_val = root
        .entry("permissions".to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    let Some(perms_obj) = perms_val.as_object_mut() else {
        return Err(format!(
            "invalid {CLAUDE_SETTINGS_REL}: 'permissions' must be a JSON object (fail-closed)"
        ));
    };
    let deny_val = perms_obj
        .entry("deny".to_owned())
        .or_insert_with(|| Value::Array(Vec::new()));
    let Some(deny_arr) = deny_val.as_array_mut() else {
        return Err(format!(
            "invalid {CLAUDE_SETTINGS_REL}: 'permissions.deny' must be a JSON array (fail-closed)"
        ));
    };
    if deny_arr.iter().any(|item| !item.is_string()) {
        return Err(format!(
            "invalid {CLAUDE_SETTINGS_REL}: 'permissions.deny' must contain only strings (fail-closed)"
        ));
    }
    Ok(deny_arr)
}

fn merge_claude_hooks(root: &mut Map<String, Value>) -> Result<(), String> {
    let hooks_val = root
        .entry("hooks".to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    let Some(hooks_obj) = hooks_val.as_object_mut() else {
        return Err(format!(
            "invalid {CLAUDE_SETTINGS_REL}: 'hooks' must be a JSON object (fail-closed)"
        ));
    };

    for (event, matcher, timeout) in CLAUDE_HOOK_EVENTS {
        let ev_val = hooks_obj
            .entry(event.to_owned())
            .or_insert_with(|| Value::Array(Vec::new()));
        let Some(ev_arr) = ev_val.as_array_mut() else {
            return Err(format!(
                "invalid {CLAUDE_SETTINGS_REL}: 'hooks.{event}' must be a JSON array (fail-closed)"
            ));
        };
        validate_claude_event_entries(event, ev_arr)?;
        upsert_claude_event_hook(ev_arr, matcher, timeout);
    }
    Ok(())
}

fn validate_claude_event_entries(event: &str, ev_arr: &[Value]) -> Result<(), String> {
    for entry in ev_arr {
        let Some(entry_obj) = entry.as_object() else {
            return Err(format!(
                "invalid {CLAUDE_SETTINGS_REL}: 'hooks.{event}' entries must be JSON objects (fail-closed)"
            ));
        };
        if let Some(hooks_val) = entry_obj.get("hooks") {
            let Some(hooks_arr) = hooks_val.as_array() else {
                return Err(format!(
                    "invalid {CLAUDE_SETTINGS_REL}: 'hooks.{event}[].hooks' must be a JSON array (fail-closed)"
                ));
            };
            if hooks_arr.iter().any(|h| !h.is_object()) {
                return Err(format!(
                    "invalid {CLAUDE_SETTINGS_REL}: 'hooks.{event}[].hooks' elements must be JSON objects (fail-closed)"
                ));
            }
        }
    }
    Ok(())
}

fn upsert_claude_event_hook(ev_arr: &mut Vec<Value>, matcher: Option<&str>, timeout: u64) {
    let canonical_hook = json!({
        "type": "command",
        "command": CLAUDE_SHIM_CMD,
        "timeout": timeout
    });
    let canonical_entry = match matcher {
        Some(m) => json!({ "matcher": m, "hooks": [canonical_hook] }),
        None => json!({ "hooks": [canonical_hook] }),
    };

    if has_exact_single_canonical_qg_hook(ev_arr, &canonical_entry) {
        return;
    }

    strip_quality_gate_entries(ev_arr);
    ev_arr.push(canonical_entry);
}

fn has_exact_single_canonical_qg_hook(ev_arr: &[Value], canonical_entry: &Value) -> bool {
    let mut canonical_count = 0usize;
    let mut other_qg_count = 0usize;
    for entry in ev_arr {
        if entry == canonical_entry {
            canonical_count += 1;
            continue;
        }
        if let Some(hooks_arr) = entry.get("hooks").and_then(Value::as_array)
            && hooks_arr.iter().any(is_quality_gate_claude_hook)
        {
            other_qg_count += 1;
        }
    }
    canonical_count == 1 && other_qg_count == 0
}

pub(crate) fn is_quality_gate_claude_hook(hook: &Value) -> bool {
    let Some(cmd) = hook.get("command").and_then(Value::as_str) else {
        return false;
    };
    let mut tokens = cmd.split_whitespace();
    let Some(first) = tokens.next() else {
        return false;
    };
    let candidate = match strip_quotes(first) {
        "sh" | "/bin/sh" | "bash" | "/bin/bash" => tokens.next().map(strip_quotes),
        "env" | "/usr/bin/env" => match tokens.next().map(strip_quotes) {
            Some("sh" | "bash") => tokens.next().map(strip_quotes),
            other => other,
        },
        other => Some(other),
    };
    candidate.is_some_and(|tok| {
        matches!(
            tok,
            ".quality-gate/run-hook.sh"
                | "./.quality-gate/run-hook.sh"
                | "../.quality-gate/run-hook.sh"
        ) || tok.ends_with("/.quality-gate/run-hook.sh")
    })
}

pub(crate) fn strip_quotes(token: &str) -> &str {
    token
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| token.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        .unwrap_or(token)
}

fn merge_claude_permissions(
    root: &mut Map<String, Value>,
    project_globs: &[String],
) -> Result<(), String> {
    let perms_val = root
        .entry("permissions".to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    let Some(perms_obj) = perms_val.as_object_mut() else {
        return Err(format!(
            "invalid {CLAUDE_SETTINGS_REL}: 'permissions' must be a JSON object (fail-closed)"
        ));
    };

    let deny_val = perms_obj
        .entry("deny".to_owned())
        .or_insert_with(|| Value::Array(Vec::new()));
    let Some(deny_arr) = deny_val.as_array_mut() else {
        return Err(format!(
            "invalid {CLAUDE_SETTINGS_REL}: 'permissions.deny' must be a JSON array (fail-closed)"
        ));
    };
    if deny_arr.iter().any(|item| !item.is_string()) {
        return Err(format!(
            "invalid {CLAUDE_SETTINGS_REL}: 'permissions.deny' must contain only strings (fail-closed)"
        ));
    }

    for glob in project_globs {
        let rule = project_glob_to_claude_edit_deny(glob);
        if !deny_arr
            .iter()
            .any(|existing| existing.as_str() == Some(rule.as_str()))
        {
            deny_arr.push(Value::String(rule));
        }
    }
    Ok(())
}

fn project_glob_to_claude_edit_deny(glob: &str) -> String {
    let stripped = glob.strip_prefix("**/").unwrap_or(glob);
    let trimmed = stripped.trim_start_matches('/');
    format!("Edit(/{trimmed})")
}

fn prepare_opencode_plugin(repo_root: &Path) -> Result<ClientHookPlan, String> {
    let target = repo_root.join(OPENCODE_PLUGIN_REL);
    verify_no_symlink_ancestors(repo_root, &target)?;

    match fs::symlink_metadata(&target) {
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(ClientHookPlan {
            rel_path: OPENCODE_PLUGIN_REL.to_owned(),
            content: Some(OPENCODE_PLUGIN_TEMPLATE.as_bytes().to_vec()),
            mode: 0o644,
            existed: false,
        }),
        Ok(meta) => {
            let existing = read_verified_regular_bytes(
                &target,
                &meta,
                MAX_CLIENT_HOOK_BYTES,
                OPENCODE_PLUGIN_REL,
            )
            .map_err(|err| err.to_string())?;
            let desired = OPENCODE_PLUGIN_TEMPLATE.as_bytes();
            let content = if existing == desired && super::check_unix_mode(&meta, 0o644) {
                None
            } else {
                Some(desired.to_vec())
            };
            Ok(ClientHookPlan {
                rel_path: OPENCODE_PLUGIN_REL.to_owned(),
                content,
                mode: 0o644,
                existed: true,
            })
        }
        Err(err) => Err(format!(
            "failed to stat '{OPENCODE_PLUGIN_REL}' (fail-closed): {err}"
        )),
    }
}

fn read_existing_json_object(
    repo_root: &Path,
    rel_path: &str,
) -> Result<Option<ExistingJsonObject>, String> {
    let target = repo_root.join(rel_path);
    verify_no_symlink_ancestors(repo_root, &target)?;

    match fs::symlink_metadata(&target) {
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Ok(meta) => {
            let bytes =
                read_verified_regular_bytes(&target, &meta, MAX_CLIENT_HOOK_BYTES, rel_path)
                    .map_err(|err| err.to_string())?;
            let raw = std::str::from_utf8(&bytes)
                .map_err(|err| format!("{rel_path} is not valid UTF-8 (fail-closed): {err}"))?;
            let parsed = parse_json_value_no_duplicates(raw)
                .map_err(|err| format!("invalid {rel_path} (fail-closed): {err}"))?;
            let Value::Object(map) = parsed else {
                return Err(format!(
                    "invalid {rel_path}: top-level value must be a JSON object (fail-closed)"
                ));
            };
            let (target_mode, mode_ok) = resolve_existing_json_mode(&meta);
            Ok(Some(ExistingJsonObject {
                map,
                bytes,
                target_mode,
                mode_ok,
            }))
        }
        Err(err) => Err(format!("failed to stat '{rel_path}' (fail-closed): {err}")),
    }
}

fn resolve_existing_json_mode(meta: &fs::Metadata) -> (u32, bool) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = meta.permissions().mode() & 0o777;
        // Preserve stricter modes (e.g. 0600, 0640, 0644) that keep owner rw without widening.
        if (mode & 0o600) == 0o600 && (mode & !0o644) == 0 {
            (mode, true)
        } else {
            (0o644, false)
        }
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        (0o644, true)
    }
}

fn finalize_json_plan(
    rel_path: &str,
    root: Map<String, Value>,
    orig_bytes: Option<&[u8]>,
    target_mode: u32,
    existed: bool,
    mode_ok: bool,
) -> Result<ClientHookPlan, String> {
    let mut rendered = serde_json::to_string_pretty(&Value::Object(root))
        .map_err(|err| format!("failed to serialize {rel_path}: {err}"))?;
    rendered.push('\n');
    let new_bytes = rendered.into_bytes();

    let unchanged = orig_bytes.is_some_and(|orig| orig == new_bytes.as_slice()) && mode_ok;
    Ok(ClientHookPlan {
        rel_path: rel_path.to_owned(),
        content: if unchanged { None } else { Some(new_bytes) },
        mode: target_mode,
        existed,
    })
}
