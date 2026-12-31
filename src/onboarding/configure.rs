//! Offline perimeter configuration (`quality-guard configure [--global] ...`).

use std::fmt::Write as _;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::audit::state_dir::{
    remove_file_safe, verify_no_symlink_ancestors, write_file_atomic_with_mode,
};
use crate::onboarding::init::client_hooks::{
    detect_connected_clients, prepare_client_hook_plans_for_config,
};
use crate::onboarding::init::{
    PlannedWrite, apply_planned_writes, verify_planned_overwrites_not_hardlinked,
};
use crate::onboarding::workspace;
use crate::policy::config::validate_project_config;
use crate::policy::machine_config::load_machine_config;
use crate::policy::{
    EmbeddedPolicies, GlobalPerimeter, GuardEnv, PerimeterPreset, ProjectConfig, ProofOfDoneMode,
    parse_json_no_duplicates, read_verified_regular_bytes,
};

const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
const CONFIG_REL: &str = ".quality-gate.json";
const GLOBAL_CONFIG_REL: [&str; 2] = [".config", "agent-quality-gate"];
const PLUGIN_REL: [&str; 4] = [".gemini", "config", "plugins", "quality-gate"];
const GLOBAL_AGY_HOOKS_JSON: &str = r#"{
  "quality-gate-global": {
    "PreToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "command": "./run-hook.sh --client agy --scope global",
            "timeout": 15
          }
        ]
      }
    ]
  }
}
"#;

/// Raw CLI options for `quality-guard configure`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfigureOptions {
    pub global: bool,
    pub perimeter: Option<String>,
    pub proof_of_done: Option<String>,
    pub sync: bool,
    pub json: bool,
}

#[derive(Debug, Serialize)]
struct ConfigureReport {
    status: &'static str,
    exit_code: u8,
    scope: &'static str,
    perimeter: String,
    proof_of_done: Option<String>,
    updated: Vec<String>,
    removed: Vec<String>,
    warnings: Vec<String>,
}

enum ResolvedOptions {
    Global {
        perimeter: Option<GlobalPerimeter>,
        sync: bool,
    },
    Repo {
        perimeter: Option<PerimeterPreset>,
        proof: Option<ProofOfDoneMode>,
    },
}

/// Executes `quality-guard configure` and formats JSON or text stdout.
///
/// # Errors
///
/// Returns an error (before any disk write) on invalid flag combinations, missing or
/// invalid Git/config paths, symlinks, special files, hardlinks, or IO failures.
pub fn run_configure_cli(cwd: &Path, opts: &ConfigureOptions) -> Result<String, String> {
    let resolved = resolve_options(opts)?;
    let report = match resolved {
        ResolvedOptions::Global { perimeter, sync } => run_global_configure(perimeter, sync)?,
        ResolvedOptions::Repo { perimeter, proof } => run_repo_configure(cwd, perimeter, proof)?,
    };
    if opts.json {
        let mut out = serde_json::to_string(&report)
            .map_err(|err| format!("failed to serialize configure report: {err}"))?;
        out.push('\n');
        Ok(out)
    } else {
        Ok(format_configure_text(&report))
    }
}

fn resolve_options(opts: &ConfigureOptions) -> Result<ResolvedOptions, String> {
    if opts.sync && !opts.global {
        return Err("--sync requires --global (fail-closed)".to_owned());
    }
    if opts.sync && (opts.perimeter.is_some() || opts.proof_of_done.is_some()) {
        return Err("--sync must not be combined with --perimeter/--proof-of-done".to_owned());
    }
    if !opts.sync && opts.perimeter.is_none() && opts.proof_of_done.is_none() {
        return Err(
            "configure requires --perimeter, --proof-of-done, or --global --sync (fail-closed)"
                .to_owned(),
        );
    }
    if opts.global {
        return resolve_global_options(opts);
    }
    resolve_repo_options(opts)
}

fn resolve_global_options(opts: &ConfigureOptions) -> Result<ResolvedOptions, String> {
    if opts.proof_of_done.is_some() {
        return Err("--global cannot be combined with --proof-of-done (fail-closed)".to_owned());
    }
    let perimeter = match opts.perimeter.as_deref() {
        None => None,
        Some("off") => Some(GlobalPerimeter::Off),
        Some("agent-configs") => Some(GlobalPerimeter::AgentConfigs),
        Some("strict-home") => Some(GlobalPerimeter::StrictHome),
        Some(other) => {
            return Err(format!(
                "invalid global --perimeter '{other}' (expected off, agent-configs, or strict-home)"
            ));
        }
    };
    Ok(ResolvedOptions::Global {
        perimeter,
        sync: opts.sync,
    })
}

fn resolve_repo_options(opts: &ConfigureOptions) -> Result<ResolvedOptions, String> {
    let perimeter = match opts.perimeter.as_deref() {
        None => None,
        Some("off") => Some(PerimeterPreset::Off),
        Some("repo-hardened") => Some(PerimeterPreset::RepoHardened),
        Some("full") => Some(PerimeterPreset::Full),
        Some(other) => {
            return Err(format!(
                "invalid repo --perimeter '{other}' (expected off, repo-hardened, or full)"
            ));
        }
    };
    let proof = match opts.proof_of_done.as_deref() {
        None => None,
        Some("off") => Some(ProofOfDoneMode::Off),
        Some("diff-only") => Some(ProofOfDoneMode::DiffOnly),
        Some("receipt") => Some(ProofOfDoneMode::Receipt),
        Some(other) => {
            return Err(format!(
                "invalid --proof-of-done '{other}' (expected off, diff-only, or receipt)"
            ));
        }
    };
    Ok(ResolvedOptions::Repo { perimeter, proof })
}

fn format_configure_text(report: &ConfigureReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "quality-guard configure complete (scope={}, perimeter={})",
        report.scope, report.perimeter
    );
    if !report.updated.is_empty() {
        let _ = writeln!(out, "Updated: {}", report.updated.join(", "));
    }
    if !report.removed.is_empty() {
        let _ = writeln!(out, "Removed: {}", report.removed.join(", "));
    }
    for warning in &report.warnings {
        let _ = writeln!(out, "Warning: {warning}");
    }
    out
}

fn require_home() -> Result<PathBuf, String> {
    let env = GuardEnv::from_process_env();
    let home = env
        .state_home
        .ok_or_else(|| "configure requires an explicit absolute HOME (fail-closed)".to_owned())?;
    Ok(home)
}

fn global_config_paths(home: &Path) -> (PathBuf, PathBuf) {
    let mut dir = home.to_path_buf();
    for seg in GLOBAL_CONFIG_REL {
        dir.push(seg);
    }
    let config = dir.join("config.json");
    (dir, config)
}

fn global_plugin_paths(home: &Path) -> (PathBuf, PathBuf) {
    let mut dir = home.to_path_buf();
    for seg in PLUGIN_REL {
        dir.push(seg);
    }
    let hooks = dir.join("hooks.json");
    (dir, hooks)
}

fn run_global_configure(
    perimeter: Option<GlobalPerimeter>,
    sync: bool,
) -> Result<ConfigureReport, String> {
    let home = require_home()?;
    verify_home_is_dir(&home)?;
    preflight_global_paths(&home)?;
    let effective = if sync {
        read_global_perimeter_for_sync(&home)?
    } else {
        perimeter.ok_or_else(|| "missing --perimeter for global configure".to_owned())?
    };
    let mut updated = Vec::new();
    let mut removed = Vec::new();
    let mut warnings = Vec::new();
    if !sync {
        write_global_config(&home, effective, &mut updated)?;
    }
    sync_global_hooks(&home, effective, &mut updated, &mut removed, &mut warnings)?;
    Ok(ConfigureReport {
        status: "ok",
        exit_code: 0,
        scope: "global",
        perimeter: global_perimeter_label(effective).to_owned(),
        proof_of_done: None,
        updated,
        removed,
        warnings,
    })
}

fn verify_home_is_dir(home: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(home)
        .map_err(|err| format!("failed to stat HOME '{}': {err}", home.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(format!(
            "HOME '{}' must be a real directory",
            home.display()
        ));
    }
    Ok(())
}

fn preflight_global_paths(home: &Path) -> Result<(), String> {
    check_dir_chain(home, &GLOBAL_CONFIG_REL)?;
    let (_, config) = global_config_paths(home);
    check_optional_regular_file(&config, "config.json")?;
    check_dir_chain(home, &PLUGIN_REL)?;
    let (plugin_dir, hooks) = global_plugin_paths(home);
    check_optional_regular_file(&hooks, "hooks.json")?;
    if plugin_dir.exists() {
        check_optional_regular_file(&plugin_dir.join("plugin.json"), "plugin.json")?;
    }
    Ok(())
}

fn check_dir_chain(home: &Path, segments: &[&str]) -> Result<(), String> {
    let mut cur = home.to_path_buf();
    for seg in segments {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(format!(
                        "'{}' must be a real directory, not a symlink or file (fail-closed)",
                        cur.display()
                    ));
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
            Err(err) => {
                return Err(format!("failed to stat '{}': {err}", cur.display()));
            }
        }
    }
    Ok(())
}

fn check_optional_regular_file(path: &Path, label: &str) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(format!(
                    "{label} '{}' must be a regular file (fail-closed)",
                    path.display()
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;
                if meta.nlink() > 1 {
                    return Err(format!(
                        "{label} '{}' must not be a hardlink (fail-closed)",
                        path.display()
                    ));
                }
            }
            Ok(())
        }
        Err(err) => Err(format!("failed to stat '{}': {err}", path.display())),
    }
}

fn ensure_real_dir_chain(home: &Path, segments: &[&str]) -> Result<PathBuf, String> {
    let mut cur = home.to_path_buf();
    for seg in segments {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(format!(
                        "'{}' must be a real directory (fail-closed)",
                        cur.display()
                    ));
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => create_dir_0700(&cur)?,
            Err(err) => return Err(format!("failed to stat '{}': {err}", cur.display())),
        }
    }
    Ok(cur)
}

#[cfg(unix)]
fn create_dir_0700(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt as _;
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    match builder.create(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::AlreadyExists => verify_created_dir(path),
        Err(err) => Err(format!("failed to create '{}': {err}", path.display())),
    }
}

#[cfg(not(unix))]
fn create_dir_0700(path: &Path) -> Result<(), String> {
    match fs::create_dir(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::AlreadyExists => verify_created_dir(path),
        Err(err) => Err(format!("failed to create '{}': {err}", path.display())),
    }
}

fn verify_created_dir(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|err| format!("failed to stat '{}': {err}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(format!(
            "'{}' must be a real directory (fail-closed)",
            path.display()
        ));
    }
    Ok(())
}

fn write_global_config(
    home: &Path,
    perimeter: GlobalPerimeter,
    updated: &mut Vec<String>,
) -> Result<(), String> {
    let dir = ensure_real_dir_chain(home, &GLOBAL_CONFIG_REL)?;
    let config_path = dir.join("config.json");
    verify_no_symlink_ancestors(home, &config_path)?;
    let payload = serde_json::json!({
        "schema_version": 1,
        "global_perimeter": perimeter,
    });
    let mut rendered = serde_json::to_string(&payload)
        .map_err(|err| format!("failed to serialize machine config: {err}"))?;
    rendered.push('\n');
    write_file_atomic_with_mode(&dir, "config.json", rendered.as_bytes(), 0o600, true)?;
    updated.push(config_path.to_string_lossy().into_owned());
    Ok(())
}

fn read_global_perimeter_for_sync(home: &Path) -> Result<GlobalPerimeter, String> {
    match fs::symlink_metadata(home.join(".config")) {
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(GlobalPerimeter::Off),
        Err(err) => return Err(format!("failed to stat .config: {err}")),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(".config must be a real directory (fail-closed)".to_owned());
            }
        }
    }
    let (_, config_path) = global_config_paths(home);
    match fs::symlink_metadata(&config_path) {
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(GlobalPerimeter::Off),
        Err(err) => return Err(format!("failed to stat config.json: {err}")),
        Ok(_) => {}
    }
    let env = GuardEnv {
        state_home: Some(home.to_path_buf()),
        home_dirs: vec![home.to_path_buf()],
        ..GuardEnv::default()
    };
    let config = load_machine_config(&env).map_err(|err| err.to_string())?;
    Ok(config.global_perimeter)
}

fn sync_global_hooks(
    home: &Path,
    perimeter: GlobalPerimeter,
    updated: &mut Vec<String>,
    removed: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> Result<(), String> {
    let (plugin_dir, hooks_path) = global_plugin_paths(home);
    if matches!(perimeter, GlobalPerimeter::Off) {
        verify_no_symlink_ancestors(home, &hooks_path)?;
        if remove_file_safe(&plugin_dir, "hooks.json")? {
            removed.push(hooks_path.to_string_lossy().into_owned());
        }
        return Ok(());
    }
    if !plugin_installed(&plugin_dir)? {
        warnings.push(format!(
            "AGY plugin is not installed at '{}'; run `make install-global` or `scripts/install.sh --global` first",
            plugin_dir.display()
        ));
        return Ok(());
    }
    verify_no_symlink_ancestors(home, &hooks_path)?;
    write_file_atomic_with_mode(
        &plugin_dir,
        "hooks.json",
        GLOBAL_AGY_HOOKS_JSON.as_bytes(),
        0o644,
        false,
    )?;
    updated.push(hooks_path.to_string_lossy().into_owned());
    Ok(())
}

fn plugin_installed(plugin_dir: &Path) -> Result<bool, String> {
    let manifest = plugin_dir.join("plugin.json");
    match fs::symlink_metadata(&manifest) {
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(format!("failed to stat plugin.json: {err}")),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err("plugin.json must be a regular file (fail-closed)".to_owned());
            }
            Ok(true)
        }
    }
}

fn global_perimeter_label(perimeter: GlobalPerimeter) -> &'static str {
    match perimeter {
        GlobalPerimeter::Off => "off",
        GlobalPerimeter::AgentConfigs => "agent-configs",
        GlobalPerimeter::StrictHome => "strict-home",
    }
}

fn repo_perimeter_label(perimeter: PerimeterPreset) -> &'static str {
    match perimeter {
        PerimeterPreset::Off => "off",
        PerimeterPreset::RepoHardened => "repo-hardened",
        PerimeterPreset::Full => "full",
    }
}

fn proof_mode_label(mode: ProofOfDoneMode) -> &'static str {
    match mode {
        ProofOfDoneMode::Off => "off",
        ProofOfDoneMode::DiffOnly => "diff-only",
        ProofOfDoneMode::Receipt => "receipt",
    }
}

fn run_repo_configure(
    cwd: &Path,
    perimeter: Option<PerimeterPreset>,
    proof: Option<ProofOfDoneMode>,
) -> Result<ConfigureReport, String> {
    let repo_root = workspace::find_repo_root(cwd)?;
    let embedded = EmbeddedPolicies::load().map_err(|err| err.to_string())?;
    let existing = read_project_config(&repo_root)?;
    let mut config = existing.config;
    validate_project_config(&config, &embedded, env!("CARGO_PKG_VERSION"))
        .map_err(|err| err.to_string())?;
    let effective_proof = proof.unwrap_or_else(|| config.proof_of_done.effective_mode());
    if let Some(p) = perimeter {
        config.perimeter = p;
    }
    normalize_proof_of_done(&mut config, effective_proof);
    env!("CARGO_PKG_VERSION").clone_into(&mut config.min_engine_version);
    validate_project_config(&config, &embedded, env!("CARGO_PKG_VERSION"))
        .map_err(|err| err.to_string())?;
    let connected = detect_connected_clients(&repo_root)?;
    let plans = prepare_client_hook_plans_for_config(
        &repo_root,
        &connected,
        &embedded,
        config.perimeter,
        effective_proof,
    )?;
    let mut rendered = serde_json::to_string_pretty(&config)
        .map_err(|err| format!("failed to serialize {CONFIG_REL}: {err}"))?;
    rendered.push('\n');
    let rendered_bytes = rendered.into_bytes();
    let config_unchanged = existing.mode_ok && existing.bytes == rendered_bytes;
    let mut writes = Vec::new();
    if !config_unchanged {
        writes.push(PlannedWrite {
            rel_path: CONFIG_REL.to_owned(),
            bytes: rendered_bytes,
            mode: existing.mode,
            existed: true,
        });
    }
    for plan in plans {
        if let Some(bytes) = plan.content {
            writes.push(PlannedWrite {
                rel_path: plan.rel_path,
                bytes,
                mode: plan.mode,
                existed: plan.existed,
            });
        }
    }
    verify_planned_overwrites_not_hardlinked(&repo_root, &writes)?;
    let (_, updated) = apply_planned_writes(&repo_root, writes)?;
    Ok(ConfigureReport {
        status: "ok",
        exit_code: 0,
        scope: "repo",
        perimeter: repo_perimeter_label(config.perimeter).to_owned(),
        proof_of_done: Some(proof_mode_label(effective_proof).to_owned()),
        updated,
        removed: Vec::new(),
        warnings: Vec::new(),
    })
}

fn normalize_proof_of_done(config: &mut ProjectConfig, mode: ProofOfDoneMode) {
    config.proof_of_done.mode = Some(mode);
    config.proof_of_done.require_fresh_check = None;
    config.proof_of_done.run_check_in_stop_hook = None;
    config.proof_of_done.require_fresh_check_present = false;
    config.proof_of_done.run_check_in_stop_hook_present = false;
}

struct ExistingProjectConfig {
    config: ProjectConfig,
    bytes: Vec<u8>,
    mode: u32,
    mode_ok: bool,
}

fn resolve_config_mode(meta: &fs::Metadata) -> (u32, bool) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = meta.permissions().mode() & 0o777;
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

fn read_project_config(repo_root: &Path) -> Result<ExistingProjectConfig, String> {
    let target = repo_root.join(CONFIG_REL);
    verify_no_symlink_ancestors(repo_root, &target)?;
    let meta = fs::symlink_metadata(&target).map_err(|err| {
        if err.kind() == ErrorKind::NotFound {
            format!("missing {CONFIG_REL}; run `quality-guard init` first (fail-closed)")
        } else {
            format!("failed to stat '{CONFIG_REL}' (fail-closed): {err}")
        }
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "{CONFIG_REL} must be a regular file, not a symlink or special file (fail-closed)"
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if meta.nlink() != 1 {
            return Err(format!(
                "{CONFIG_REL} must not be a hardlink (nlink={}) (fail-closed)",
                meta.nlink()
            ));
        }
    }
    let (mode, mode_ok) = resolve_config_mode(&meta);
    let bytes = read_verified_regular_bytes(&target, &meta, MAX_CONFIG_BYTES, CONFIG_REL)
        .map_err(|err| err.to_string())?;
    let raw = String::from_utf8(bytes.clone())
        .map_err(|err| format!("{CONFIG_REL} is not valid UTF-8 (fail-closed): {err}"))?;
    let config = parse_json_no_duplicates::<ProjectConfig>(&raw)
        .map_err(|err| format!("invalid {CONFIG_REL} (fail-closed): {err}"))?;
    Ok(ExistingProjectConfig {
        config,
        bytes,
        mode,
        mode_ok,
    })
}
