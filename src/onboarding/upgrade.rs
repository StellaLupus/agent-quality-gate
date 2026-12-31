//! Strictly offline repository engine upgrade (`quality-guard upgrade [--dry-run] [--json]`).

mod json_patch;

use std::fmt::Write as _;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use serde::Serialize;
use serde_json::{Map, Value};

use crate::Client;
use crate::audit::state_dir::verify_no_symlink_ancestors;
use crate::onboarding::init::ci;
use crate::onboarding::init::client_hooks::{
    AGY_HOOKS_REL, CLAUDE_SETTINGS_REL, MAX_CLIENT_HOOK_BYTES, OPENCODE_PLUGIN_REL,
    is_quality_gate_claude_hook, prepare_client_hook_plans,
};
use crate::onboarding::init::{
    PlannedWrite, RUN_HOOK_SH_TEMPLATE, apply_planned_writes, check_unix_mode,
    detect_external_hook_manager, is_repo_githooks_path, plan_exact_file,
    read_effective_hooks_path, render_git_hook_script, verify_planned_overwrites_not_hardlinked,
};
use crate::onboarding::{inspect, workspace};
use crate::policy::config::validate_project_config;
use crate::policy::{
    EmbeddedPolicies, Forge, ProjectConfig, parse_json_no_duplicates,
    parse_json_value_no_duplicates, read_verified_regular_bytes,
};

const CONFIG_REL: &str = ".quality-gate.json";
const SHIM_REL: &str = ".quality-gate/run-hook.sh";
const GITHOOK_MANAGED_MARKER: &str = "# Offline POSIX sh";
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

/// Summary report returned by `quality-guard upgrade [--dry-run] [--json]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UpgradeReport {
    pub status: String,
    pub exit_code: u8,
    pub dry_run: bool,
    pub min_engine_version: String,
    pub created: Vec<String>,
    pub updated: Vec<String>,
    pub preserved: Vec<String>,
    pub warnings: Vec<String>,
}

struct UpgradePlan {
    core_writes: Vec<PlannedWrite>,
    client_hook_writes: Vec<PlannedWrite>,
    preserved: Vec<String>,
    warnings: Vec<String>,
}

/// Executes `quality-guard upgrade` and formats either JSON or text output for CLI stdout.
///
/// # Errors
///
/// Returns an error if preflight validation, upgrade execution, or JSON serialization fails.
pub fn run_upgrade_cli(cwd: &Path, dry_run: bool, json: bool) -> Result<String, String> {
    let report = upgrade_repo(cwd, dry_run)?;
    if json {
        format_upgrade_json(&report)
    } else {
        Ok(format_upgrade_text(&report))
    }
}

/// Upgrades engine-managed mechanics in the Git repository containing `cwd` strictly offline.
///
/// Performs all fail-closed preflight checks before writing any file. When `dry_run` is `true`,
/// computes the full plan without modifying the filesystem.
///
/// # Errors
///
/// Returns an error (with zero disk writes) if `cwd` is outside Git, `.quality-gate.json` is
/// missing/malformed/downgraded, any target or client config is a symlink/hardlink/malformed JSON,
/// or atomic writes fail.
pub fn upgrade_repo(cwd: &Path, dry_run: bool) -> Result<UpgradeReport, String> {
    let repo_root = workspace::find_repo_root(cwd)?;
    let embedded = EmbeddedPolicies::load().map_err(|err| err.to_string())?;
    let plan = build_upgrade_plan(&repo_root, &embedded)?;

    let (created, updated) = if dry_run {
        collect_planned_paths(&plan.core_writes, &plan.client_hook_writes)
    } else {
        let (mut created, mut updated) = apply_planned_writes(&repo_root, plan.core_writes)?;
        // Write client hook configs strictly last after all core mechanics succeed.
        let (client_created, client_updated) =
            apply_planned_writes(&repo_root, plan.client_hook_writes)?;
        created.extend(client_created);
        updated.extend(client_updated);
        (created, updated)
    };

    Ok(UpgradeReport {
        status: if dry_run { "dry_run" } else { "ok" }.to_owned(),
        exit_code: 0,
        dry_run,
        min_engine_version: env!("CARGO_PKG_VERSION").to_owned(),
        created,
        updated,
        preserved: plan.preserved,
        warnings: plan.warnings,
    })
}

/// Formats an [`UpgradeReport`] as a single-line JSON string with trailing newline.
///
/// # Errors
///
/// Returns an error if JSON serialization fails.
pub fn format_upgrade_json(report: &UpgradeReport) -> Result<String, String> {
    let mut json = serde_json::to_string(report)
        .map_err(|err| format!("failed to serialize upgrade report: {err}"))?;
    json.push('\n');
    Ok(json)
}

/// Formats an [`UpgradeReport`] as human-readable text output for CLI stdout.
#[must_use]
pub fn format_upgrade_text(report: &UpgradeReport) -> String {
    let mut out = String::new();
    let mode_label = if report.dry_run {
        "dry-run"
    } else {
        "complete"
    };
    let _ = writeln!(
        out,
        "quality-guard upgrade {mode_label} (min_engine_version={})",
        report.min_engine_version
    );
    if !report.created.is_empty() {
        let _ = writeln!(out, "Created: {}", report.created.join(", "));
    }
    if !report.updated.is_empty() {
        let _ = writeln!(out, "Updated: {}", report.updated.join(", "));
    }
    if !report.preserved.is_empty() {
        let _ = writeln!(out, "Preserved: {}", report.preserved.join(", "));
    }
    for warning in &report.warnings {
        let _ = writeln!(out, "Warning: {warning}");
    }
    out
}

fn collect_planned_paths(
    core_writes: &[PlannedWrite],
    client_writes: &[PlannedWrite],
) -> (Vec<String>, Vec<String>) {
    let mut created = Vec::new();
    let mut updated = Vec::new();
    for item in core_writes.iter().chain(client_writes.iter()) {
        if item.existed {
            updated.push(item.rel_path.clone());
        } else {
            created.push(item.rel_path.clone());
        }
    }
    (created, updated)
}

fn build_upgrade_plan(
    repo_root: &Path,
    embedded: &EmbeddedPolicies,
) -> Result<UpgradePlan, String> {
    let mut core_writes = Vec::new();
    let mut client_hook_writes = Vec::new();
    let mut preserved = Vec::new();
    let mut warnings = Vec::new();

    let cfg = plan_project_config_upgrade(repo_root, embedded, &mut core_writes, &mut preserved)?;
    let walk = workspace::walk_repo_tree(repo_root)?;
    let forge = cfg
        .forge
        .unwrap_or_else(|| inspect::detect_forge(repo_root, &walk.files));

    plan_run_hook_upgrade(repo_root, &mut core_writes, &mut preserved)?;
    plan_ci_workflow_upgrade(
        repo_root,
        forge,
        &mut core_writes,
        &mut preserved,
        &mut warnings,
    )?;
    plan_githooks_upgrade(
        repo_root,
        &walk.files,
        &mut core_writes,
        &mut preserved,
        &mut warnings,
    )?;
    plan_client_hooks_upgrade(
        repo_root,
        embedded,
        cfg.perimeter,
        cfg.proof_of_done.effective_mode(),
        &mut client_hook_writes,
        &mut preserved,
    )?;

    verify_planned_overwrites_not_hardlinked(repo_root, &core_writes)?;
    verify_planned_overwrites_not_hardlinked(repo_root, &client_hook_writes)?;

    Ok(UpgradePlan {
        core_writes,
        client_hook_writes,
        preserved,
        warnings,
    })
}

fn plan_project_config_upgrade(
    repo_root: &Path,
    embedded: &EmbeddedPolicies,
    writes: &mut Vec<PlannedWrite>,
    preserved: &mut Vec<String>,
) -> Result<ProjectConfig, String> {
    let target = repo_root.join(CONFIG_REL);
    verify_no_symlink_ancestors(repo_root, &target)?;

    let meta = fs::symlink_metadata(&target).map_err(|err| {
        if err.kind() == ErrorKind::NotFound {
            format!("missing {CONFIG_REL}; run `quality-guard init` first (fail-closed)")
        } else {
            format!("failed to stat '{CONFIG_REL}' (fail-closed): {err}")
        }
    })?;
    verify_regular_not_hardlinked(&meta, CONFIG_REL)?;

    let bytes = read_verified_regular_bytes(&target, &meta, MAX_CONFIG_BYTES, CONFIG_REL)
        .map_err(|err| err.to_string())?;
    let raw = String::from_utf8(bytes)
        .map_err(|err| format!("{CONFIG_REL} is not valid UTF-8 (fail-closed): {err}"))?;
    let cfg: ProjectConfig = parse_json_no_duplicates(&raw)
        .map_err(|err| format!("invalid {CONFIG_REL} (fail-closed): {err}"))?;

    let target_version = env!("CARGO_PKG_VERSION");
    validate_project_config(&cfg, embedded, target_version).map_err(|err| err.to_string())?;

    if cfg.min_engine_version == target_version {
        preserved.push(CONFIG_REL.to_owned());
        return Ok(cfg);
    }

    let patched =
        json_patch::patch_top_level_min_engine_version(&raw, &cfg, embedded, target_version)?;
    writes.push(PlannedWrite {
        rel_path: CONFIG_REL.to_owned(),
        bytes: patched.into_bytes(),
        mode: 0o644,
        existed: true,
    });
    Ok(cfg)
}

fn plan_run_hook_upgrade(
    repo_root: &Path,
    writes: &mut Vec<PlannedWrite>,
    preserved: &mut Vec<String>,
) -> Result<(), String> {
    let target = repo_root.join(SHIM_REL);
    verify_no_symlink_ancestors(repo_root, &target)?;
    if let Ok(meta) = fs::symlink_metadata(&target) {
        verify_regular_not_hardlinked(&meta, SHIM_REL)?;
    }
    plan_exact_file(
        repo_root,
        SHIM_REL,
        RUN_HOOK_SH_TEMPLATE.as_bytes(),
        0o755,
        writes,
        preserved,
    )
}

fn plan_ci_workflow_upgrade(
    repo_root: &Path,
    forge: Forge,
    writes: &mut Vec<PlannedWrite>,
    preserved: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> Result<(), String> {
    let rel_path = ci::ci_workflow_rel_path(forge);
    let target = repo_root.join(rel_path);
    verify_no_symlink_ancestors(repo_root, &target)?;

    match fs::symlink_metadata(&target) {
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(format!("failed to stat '{rel_path}' (fail-closed): {err}")),
        Ok(_) => {}
    }

    let ci_plan = ci::plan_ci_workflow(repo_root, forge, env!("CARGO_PKG_VERSION"))?;
    warnings.extend(ci_plan.warnings);
    if let Some(bytes) = ci_plan.content {
        writes.push(PlannedWrite {
            rel_path: ci_plan.rel_path,
            bytes,
            mode: 0o644,
            existed: ci_plan.existed,
        });
    } else {
        preserved.push(ci_plan.rel_path);
    }
    Ok(())
}

fn plan_githooks_upgrade(
    repo_root: &Path,
    files: &[String],
    writes: &mut Vec<PlannedWrite>,
    preserved: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> Result<(), String> {
    if detect_external_hook_manager(files).is_some() {
        return Ok(());
    }
    let hooks_path_is_githooks = read_effective_hooks_path(repo_root)?
        .as_deref()
        .is_some_and(is_repo_githooks_path);
    if !hooks_path_is_githooks || !githooks_dir_exists(repo_root)? {
        return Ok(());
    }

    let hooks = [
        (
            ".githooks/pre-commit",
            render_git_hook_script("pre-commit", "check-diff --staged"),
        ),
        (
            ".githooks/commit-msg",
            render_git_hook_script("commit-msg", "check-commit-msg \"$1\""),
        ),
    ];
    for (rel_path, desired) in hooks {
        plan_single_githook(
            repo_root,
            rel_path,
            desired.as_bytes(),
            writes,
            preserved,
            warnings,
        )?;
    }
    Ok(())
}

fn githooks_dir_exists(repo_root: &Path) -> Result<bool, String> {
    let dir = repo_root.join(".githooks");
    verify_no_symlink_ancestors(repo_root, &dir)?;
    match fs::symlink_metadata(&dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(
                    "'.githooks' must be a real directory, not a symlink or file (fail-closed)"
                        .to_owned(),
                );
            }
            Ok(true)
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(format!("failed to stat '.githooks' (fail-closed): {err}")),
    }
}

fn plan_single_githook(
    repo_root: &Path,
    rel_path: &str,
    desired: &[u8],
    writes: &mut Vec<PlannedWrite>,
    preserved: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> Result<(), String> {
    let target = repo_root.join(rel_path);
    verify_no_symlink_ancestors(repo_root, &target)?;

    match fs::symlink_metadata(&target) {
        Err(err) if err.kind() == ErrorKind::NotFound => {
            writes.push(PlannedWrite {
                rel_path: rel_path.to_owned(),
                bytes: desired.to_vec(),
                mode: 0o755,
                existed: false,
            });
            Ok(())
        }
        Ok(meta) => {
            verify_regular_not_hardlinked(&meta, rel_path)?;
            let existing = workspace::read_repo_file_bytes(repo_root, Path::new(rel_path))?;
            let is_managed =
                std::str::from_utf8(&existing).is_ok_and(|s| s.contains(GITHOOK_MANAGED_MARKER));
            if !is_managed {
                preserved.push(rel_path.to_owned());
                warnings.push(format!(
                    "Custom '{rel_path}' without '{GITHOOK_MANAGED_MARKER}' header was preserved untouched."
                ));
                return Ok(());
            }
            if existing == desired && check_unix_mode(&meta, 0o755) {
                preserved.push(rel_path.to_owned());
            } else {
                writes.push(PlannedWrite {
                    rel_path: rel_path.to_owned(),
                    bytes: desired.to_vec(),
                    mode: 0o755,
                    existed: true,
                });
            }
            Ok(())
        }
        Err(err) => Err(format!("failed to stat '{rel_path}' (fail-closed): {err}")),
    }
}

fn plan_client_hooks_upgrade(
    repo_root: &Path,
    embedded: &EmbeddedPolicies,
    perimeter: crate::policy::PerimeterPreset,
    stop_mode: crate::policy::ProofOfDoneMode,
    client_writes: &mut Vec<PlannedWrite>,
    preserved: &mut Vec<String>,
) -> Result<(), String> {
    let connected = detect_and_preflight_connected_clients(repo_root)?;
    if connected.is_empty() {
        return Ok(());
    }
    let plans = prepare_client_hook_plans(repo_root, &connected, embedded, perimeter, stop_mode)?;
    for plan in plans {
        if let Some(bytes) = plan.content {
            client_writes.push(PlannedWrite {
                rel_path: plan.rel_path,
                bytes,
                mode: plan.mode,
                existed: plan.existed,
            });
        } else {
            preserved.push(plan.rel_path);
        }
    }
    Ok(())
}

fn detect_and_preflight_connected_clients(repo_root: &Path) -> Result<Vec<Client>, String> {
    let mut connected = Vec::new();

    if let Some(agy_map) = preflight_optional_json_object(repo_root, AGY_HOOKS_REL)?
        && agy_map.contains_key("quality-gate")
    {
        connected.push(Client::Agy);
    }

    if let Some(claude_map) = preflight_optional_json_object(repo_root, CLAUDE_SETTINGS_REL)?
        && claude_settings_has_quality_gate_hook(&claude_map)
    {
        connected.push(Client::Claude);
    }

    if preflight_opencode_plugin_exists(repo_root)? {
        connected.push(Client::OpenCode);
    }

    Ok(connected)
}

fn preflight_optional_json_object(
    repo_root: &Path,
    rel_path: &str,
) -> Result<Option<Map<String, Value>>, String> {
    let target = repo_root.join(rel_path);
    verify_no_symlink_ancestors(repo_root, &target)?;

    match fs::symlink_metadata(&target) {
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!("failed to stat '{rel_path}' (fail-closed): {err}")),
        Ok(meta) => {
            verify_regular_not_hardlinked(&meta, rel_path)?;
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
            Ok(Some(map))
        }
    }
}

fn claude_settings_has_quality_gate_hook(root: &Map<String, Value>) -> bool {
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

fn preflight_opencode_plugin_exists(repo_root: &Path) -> Result<bool, String> {
    let target = repo_root.join(OPENCODE_PLUGIN_REL);
    verify_no_symlink_ancestors(repo_root, &target)?;

    match fs::symlink_metadata(&target) {
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(format!(
            "failed to stat '{OPENCODE_PLUGIN_REL}' (fail-closed): {err}"
        )),
        Ok(meta) => {
            verify_regular_not_hardlinked(&meta, OPENCODE_PLUGIN_REL)?;
            Ok(true)
        }
    }
}

fn verify_regular_not_hardlinked(meta: &fs::Metadata, rel_path: &str) -> Result<(), String> {
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "'{rel_path}' must be a regular file, not a symlink or special file (fail-closed)"
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if meta.nlink() != 1 {
            return Err(format!(
                "target '{rel_path}' must not be a hardlink (nlink={}) (fail-closed)",
                meta.nlink()
            ));
        }
    }
    Ok(())
}
