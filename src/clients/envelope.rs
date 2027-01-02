//! Envelope parsing, `cwd` validation, and `PolicyEngine` context loading.

use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use crate::git_diff::plumbing::find_repo_root;
use crate::guards::paths::PathContext;
use crate::policy::{GuardEnv, PolicyEngine, Scope, parse_json_value_no_duplicates};

pub(crate) const MAX_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;

/// Parses `stdin_bytes` as a non-empty UTF-8 JSON object without duplicate keys.
pub(crate) fn parse_envelope(stdin_bytes: &[u8]) -> Result<Map<String, Value>, String> {
    if stdin_bytes.is_empty() {
        return Err("empty hook input (fail-closed)".to_owned());
    }
    if stdin_bytes.len() > MAX_PAYLOAD_BYTES {
        return Err("hook input exceeds maximum allowed size (fail-closed)".to_owned());
    }
    let text = std::str::from_utf8(stdin_bytes)
        .map_err(|_| "hook input is not valid UTF-8 (fail-closed)".to_owned())?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("empty hook input (fail-closed)".to_owned());
    }
    let value = parse_json_value_no_duplicates(trimmed)
        .map_err(|err| format!("invalid JSON hook input (fail-closed): {err}"))?;
    match value {
        Value::Object(map) => Ok(map),
        _ => Err("invalid JSON hook input: expected object (fail-closed)".to_owned()),
    }
}

/// Resolves the effective working directory from optional `"cwd"` or `process_cwd`.
pub(crate) fn extract_effective_cwd(
    obj: &Map<String, Value>,
    process_cwd: &Path,
) -> Result<PathBuf, String> {
    match obj.get("cwd") {
        None => validate_abs_path(process_cwd, "process cwd"),
        Some(Value::String(raw)) => validate_cwd_str(raw),
        Some(_) => {
            Err("field 'cwd' must be a non-empty absolute path string (fail-closed)".to_owned())
        }
    }
}

pub(crate) fn validate_cwd_str(raw: &str) -> Result<PathBuf, String> {
    if raw.trim().is_empty() || raw.contains('\0') {
        return Err(
            "field 'cwd' must be a non-empty path without NUL bytes (fail-closed)".to_owned(),
        );
    }
    let path = Path::new(raw);
    if !path.is_absolute() {
        return Err(format!(
            "field 'cwd' must be an absolute path, got '{raw}' (fail-closed)"
        ));
    }
    Ok(path.to_path_buf())
}

fn validate_abs_path(path: &Path, label: &str) -> Result<PathBuf, String> {
    if path.as_os_str().is_empty() || !path.is_absolute() {
        return Err(format!(
            "{label} '{}' must be an absolute path (fail-closed)",
            path.display()
        ));
    }
    Ok(path.to_path_buf())
}

/// Loads `(repo_root, PolicyEngine)` for the requested `scope` and `effective_cwd`.
pub(crate) fn load_context(
    scope: Scope,
    effective_cwd: &Path,
    env: &GuardEnv,
) -> Result<(PathBuf, PolicyEngine), String> {
    match scope {
        Scope::Repo => {
            let repo_root = find_repo_root(effective_cwd)?;
            let engine = PolicyEngine::load(Scope::Repo, &repo_root, env)
                .and_then(PolicyEngine::with_session_unlocks_from_env)
                .map_err(|err| err.to_string())?;
            Ok((repo_root, engine))
        }
        Scope::Global => {
            let engine = PolicyEngine::load(Scope::Global, effective_cwd, env)
                .map_err(|err| err.to_string())?;
            if engine.is_global_noop() {
                return Ok((effective_cwd.to_path_buf(), engine));
            }
            let repo_root =
                find_repo_root(effective_cwd).unwrap_or_else(|_| effective_cwd.to_path_buf());
            Ok((repo_root, engine))
        }
    }
}

/// Validates a non-empty path string without NUL bytes.
pub(crate) fn validate_path_str<'a>(raw: &'a str, field: &str) -> Result<&'a str, String> {
    if raw.trim().is_empty() || raw.contains('\0') {
        return Err(format!(
            "field '{field}' must be a non-empty path without NUL bytes (fail-closed)"
        ));
    }
    Ok(raw)
}

/// Resolves an optional command working-directory field (`Cwd` / `workdir`) against `ctx`.
pub(crate) fn resolve_optional_cwd(
    args: &Map<String, Value>,
    key: &str,
    ctx: PathContext<'_>,
) -> Result<Option<PathBuf>, String> {
    match args.get(key) {
        None => Ok(None),
        Some(Value::String(raw)) => {
            let valid = validate_path_str(raw, key)?;
            let path = Path::new(valid);
            if path.is_absolute() {
                Ok(Some(path.to_path_buf()))
            } else {
                Ok(Some(ctx.effective_cwd().join(path)))
            }
        }
        Some(_) => Err(format!("field '{key}' must be a string (fail-closed)")),
    }
}

/// Extracts a required string field from a JSON object.
pub(crate) fn require_str<'a>(obj: &'a Map<String, Value>, key: &str) -> Result<&'a str, String> {
    obj.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing or non-string field '{key}' (fail-closed)"))
}

/// Extracts a required string field using any of the candidate keys, rejecting conflicting aliases.
pub(crate) fn require_str_any<'a>(
    obj: &'a Map<String, Value>,
    keys: &[&str],
) -> Result<&'a str, String> {
    let mut found: Option<(&str, &'a Value)> = None;
    for &key in keys {
        if let Some(val) = obj.get(key) {
            if let Some((prev_key, _)) = found {
                return Err(format!(
                    "conflicting alias fields '{prev_key}' and '{key}' (fail-closed)"
                ));
            }
            found = Some((key, val));
        }
    }
    let Some((key, val)) = found else {
        return Err(format!(
            "missing required string field (expected one of {keys:?}) (fail-closed)"
        ));
    };
    val.as_str()
        .ok_or_else(|| format!("field '{key}' must be a string (fail-closed)"))
}

/// Extracts an optional boolean field (rejecting non-boolean values when present).
pub(crate) fn optional_bool(obj: &Map<String, Value>, key: &str) -> Result<Option<bool>, String> {
    match obj.get(key) {
        None => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(format!("field '{key}' must be a boolean (fail-closed)")),
    }
}

/// Extracts an optional boolean field using any of the candidate keys, rejecting conflicting aliases.
pub(crate) fn optional_bool_any(
    obj: &Map<String, Value>,
    keys: &[&str],
) -> Result<Option<bool>, String> {
    let mut found: Option<(&str, &Value)> = None;
    for &key in keys {
        if let Some(val) = obj.get(key) {
            if let Some((prev_key, _)) = found {
                return Err(format!(
                    "conflicting alias fields '{prev_key}' and '{key}' (fail-closed)"
                ));
            }
            found = Some((key, val));
        }
    }
    match found {
        None => Ok(None),
        Some((key, val)) => val
            .as_bool()
            .map(Some)
            .ok_or_else(|| format!("field '{key}' must be a boolean (fail-closed)")),
    }
}
