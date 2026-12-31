//! Base-policy loading, `bootstrap_init` detection, and `.quality-gate.json` upgrade validation.

use std::fs;
use std::path::Path;

use crate::policy::{
    EmbeddedPolicies, GuardEnv, PolicyEngine, read_verified_regular_bytes,
    validate_candidate_project_config,
};

use super::batch::{CachedBlob, CatFileBatch};
use super::plumbing::{HeadState, ls_files_stage_entry, ls_tree_entries};

/// Maximum permitted `.quality-gate.json` size (`1 MiB`).
pub const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

/// Canonical repo-relative path of the project quality-gate configuration file.
pub const CONFIG_REL_PATH: &str = ".quality-gate.json";

/// Active policy resolved for a `check-diff` run.
#[derive(Debug, Clone)]
pub struct LoadedPolicy {
    pub engine: PolicyEngine,
    pub bootstrap_init: bool,
    pub base_min_version: Option<String>,
}

/// Loads the active policy for `--base <ref>`, falling back to `bootstrap_init`
/// (`strict_repo_baseline`) when `<base_sha>` lacks `.quality-gate.json` and `<head_sha>`
/// introduces a valid regular `.quality-gate.json`.
///
/// # Errors
///
/// Returns an error if `.quality-gate.json` is missing in both base and target, is a symlink
/// or non-regular file, exceeds `1 MiB`, is invalid UTF-8, or fails schema/Level 1 validation.
pub fn load_policy_for_base(
    repo_root: &Path,
    base_sha: &str,
    head_sha: &str,
    batch: &mut CatFileBatch,
    env: &GuardEnv,
) -> Result<LoadedPolicy, String> {
    if let Some(loaded) = try_load_from_commit(repo_root, base_sha, batch, env)? {
        return Ok(loaded);
    }

    let raw = read_regular_config_from_commit(repo_root, head_sha, batch)?.ok_or_else(|| {
        "missing .quality-gate.json in both base commit and HEAD (fail-closed)".to_owned()
    })?;
    build_bootstrap_policy(&raw, env)
}

/// Loads the active policy for `--staged` from `HEAD`, or via `bootstrap_init` from the index.
///
/// # Errors
///
/// Returns an error on missing, symlinked, oversized, or invalid `.quality-gate.json`.
pub fn load_policy_for_staged(
    repo_root: &Path,
    head_state: &HeadState,
    batch: &mut CatFileBatch,
    env: &GuardEnv,
) -> Result<LoadedPolicy, String> {
    if let Some(head_sha) = head_state.commit_sha()
        && let Some(loaded) = try_load_from_commit(repo_root, head_sha, batch, env)?
    {
        return Ok(loaded);
    }

    let raw = read_regular_config_from_index(repo_root, batch)?.ok_or_else(|| {
        "missing .quality-gate.json in both HEAD and staged index (fail-closed)".to_owned()
    })?;
    build_bootstrap_policy(&raw, env)
}

/// Loads the active policy for `working-tree` from `HEAD`, or via `bootstrap_init` from disk.
///
/// # Errors
///
/// Returns an error on missing, symlinked, oversized, or invalid `.quality-gate.json`.
pub fn load_policy_for_working_tree(
    repo_root: &Path,
    head_state: &HeadState,
    batch: &mut CatFileBatch,
    env: &GuardEnv,
) -> Result<LoadedPolicy, String> {
    if let Some(head_sha) = head_state.commit_sha()
        && let Some(loaded) = try_load_from_commit(repo_root, head_sha, batch, env)?
    {
        return Ok(loaded);
    }

    let raw = read_regular_config_from_disk(repo_root)?.ok_or_else(|| {
        "missing .quality-gate.json in both HEAD and working tree (fail-closed)".to_owned()
    })?;
    build_bootstrap_policy(&raw, env)
}

/// Validates raw bytes of a target `.quality-gate.json` against size, UTF-8, schema,
/// Level 1 invariants, and non-downgrading `min_engine_version`.
///
/// # Errors
///
/// Returns an error if validation fails.
pub fn validate_target_config_bytes(
    bytes: &[u8],
    base_min_version: Option<&str>,
    embedded: &EmbeddedPolicies,
) -> Result<(), String> {
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err(format!(
            ".quality-gate.json exceeds maximum size of {MAX_CONFIG_BYTES} bytes (fail-closed)"
        ));
    }
    let raw = std::str::from_utf8(bytes)
        .map_err(|err| format!(".quality-gate.json is not valid UTF-8 (fail-closed): {err}"))?;
    validate_candidate_project_config(raw, base_min_version, embedded)
        .map_err(|err| err.to_string())?;
    Ok(())
}

/// Returns `true` for regular Git file modes (`100644` or `100755`).
#[must_use]
pub fn is_regular_git_mode(mode: &str) -> bool {
    mode == "100644" || mode == "100755"
}

fn try_load_from_commit(
    repo_root: &Path,
    commit_sha: &str,
    batch: &mut CatFileBatch,
    env: &GuardEnv,
) -> Result<Option<LoadedPolicy>, String> {
    let Some(raw) = read_regular_config_from_commit(repo_root, commit_sha, batch)? else {
        return Ok(None);
    };
    let engine = PolicyEngine::from_project_json(Some(&raw), env).map_err(|err| err.to_string())?;
    let base_min_version = engine.project().map(|p| p.min_engine_version.clone());
    Ok(Some(LoadedPolicy {
        engine,
        bootstrap_init: false,
        base_min_version,
    }))
}

fn build_bootstrap_policy(candidate_raw: &str, env: &GuardEnv) -> Result<LoadedPolicy, String> {
    let embedded = EmbeddedPolicies::load().map_err(|err| err.to_string())?;
    validate_candidate_project_config(candidate_raw, None, &embedded)
        .map_err(|err| err.to_string())?;
    let engine = PolicyEngine::strict_repo_baseline(env).map_err(|err| err.to_string())?;
    Ok(LoadedPolicy {
        engine,
        bootstrap_init: true,
        base_min_version: None,
    })
}

fn read_regular_config_from_commit(
    repo_root: &Path,
    commit_sha: &str,
    batch: &mut CatFileBatch,
) -> Result<Option<String>, String> {
    let entries = ls_tree_entries(repo_root, commit_sha, &[CONFIG_REL_PATH])?;
    let Some(entry) = entries.get(CONFIG_REL_PATH) else {
        return Ok(None);
    };
    if !is_regular_git_mode(&entry.mode) || entry.object_type != "blob" {
        return Err(format!(
            ".quality-gate.json in '{commit_sha}' must be a regular file (got mode {}, type {}) (fail-closed)",
            entry.mode, entry.object_type
        ));
    }
    let raw = read_config_blob_utf8(&entry.oid, batch)?;
    Ok(Some(raw))
}

fn read_regular_config_from_index(
    repo_root: &Path,
    batch: &mut CatFileBatch,
) -> Result<Option<String>, String> {
    let Some((mode, oid)) = ls_files_stage_entry(repo_root, CONFIG_REL_PATH)? else {
        return Ok(None);
    };
    if !is_regular_git_mode(&mode) {
        return Err(format!(
            "staged .quality-gate.json must be a regular file (got mode {mode}) (fail-closed)"
        ));
    }
    let raw = read_config_blob_utf8(&oid, batch)?;
    Ok(Some(raw))
}

fn read_regular_config_from_disk(repo_root: &Path) -> Result<Option<String>, String> {
    let path = repo_root.join(CONFIG_REL_PATH);
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(format!(
                "failed to stat .quality-gate.json on disk (fail-closed): {err}"
            ));
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(
            ".quality-gate.json in working tree must be a regular file, not a symlink (fail-closed)"
                .to_owned(),
        );
    }
    let bytes = read_verified_regular_bytes(&path, &meta, MAX_CONFIG_BYTES, CONFIG_REL_PATH)
        .map_err(|err| err.to_string())?;
    let raw = String::from_utf8(bytes)
        .map_err(|err| format!("{CONFIG_REL_PATH} is not valid UTF-8 (fail-closed): {err}"))?;
    Ok(Some(raw))
}

fn read_config_blob_utf8(oid: &str, batch: &mut CatFileBatch) -> Result<String, String> {
    match batch.get_blob(oid)? {
        CachedBlob::Small(bytes) => {
            if bytes.len() as u64 > MAX_CONFIG_BYTES {
                return Err(format!(
                    ".quality-gate.json exceeds maximum size of {MAX_CONFIG_BYTES} bytes (fail-closed)"
                ));
            }
            std::str::from_utf8(&bytes)
                .map(str::to_owned)
                .map_err(|err| {
                    format!(".quality-gate.json is not valid UTF-8 (fail-closed): {err}")
                })
        }
        CachedBlob::Oversized { .. } => Err(format!(
            ".quality-gate.json exceeds maximum size of {MAX_CONFIG_BYTES} bytes (fail-closed)"
        )),
    }
}
