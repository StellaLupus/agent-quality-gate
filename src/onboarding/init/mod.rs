//! Idempotent, offline, fail-closed repository onboarding (`quality-guard init`).

pub mod check_sh;
pub mod ci;
pub mod client_hooks;
pub mod governance;

use std::fmt::Write as _;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::Client;
use crate::audit::state_dir::verify_no_symlink_ancestors;
use crate::git_diff::plumbing;
use crate::onboarding::{inspect, workspace};
use crate::policy::config::validate_project_config;
use crate::policy::{
    EmbeddedPolicies, Forge, GuardMode, PerimeterPreset, Profile, ProjectConfig, ProofOfDoneConfig,
    ProofOfDoneMode, ProtectConfig, StackEntry, TestTamperGuard, parse_json_no_duplicates,
    read_verified_regular_bytes,
};

pub use check_sh::PLACEHOLDER_CHECK_MARKER;
pub use client_hooks::OPENCODE_PLUGIN_TEMPLATE;
pub use governance::{parse_codeowners_csv, parse_origin_owner};

/// Embedded offline POSIX sh hook shim template (reused by `init` and `doctor`).
pub const RUN_HOOK_SH_TEMPLATE: &str = include_str!("../../../templates/shim/run-hook.sh");

const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

/// Options controlling `quality-guard init`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InitOptions {
    pub profile: Option<Profile>,
    pub forge: Option<Forge>,
    pub clients: Option<String>,
    pub codeowners: Option<String>,
    pub merge_governance: bool,
    pub perimeter: Option<PerimeterPreset>,
    pub proof_of_done: Option<ProofOfDoneMode>,
}

/// Summary of actions taken by [`init_repo`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitReport {
    pub created: Vec<String>,
    pub updated: Vec<String>,
    pub preserved: Vec<String>,
    pub warnings: Vec<String>,
    pub git_hooks_instruction: Option<String>,
    pub clients: Vec<Client>,
    pub forge: Forge,
    pub profile: Profile,
}

#[derive(Debug, Clone)]
pub(crate) struct PlannedWrite {
    pub(crate) rel_path: String,
    pub(crate) bytes: Vec<u8>,
    pub(crate) mode: u32,
    pub(crate) existed: bool,
}

#[derive(Debug, Clone)]
enum GitHooksPlan {
    Install { use_worktree_config: bool },
    SkipWithInstruction(String),
}

fn detect_clients_for_init(repo_root: &Path) -> Result<Vec<Client>, String> {
    let mut clients = Vec::new();
    if marker_dir_exists(repo_root, ".agents")? {
        clients.push(Client::Agy);
    }
    if marker_dir_exists(repo_root, ".claude")? {
        clients.push(Client::Claude);
    }
    if marker_dir_exists(repo_root, ".opencode")? || root_opencode_json_exists(repo_root)? {
        clients.push(Client::OpenCode);
    }
    Ok(clients)
}

fn marker_dir_exists(repo_root: &Path, rel: &str) -> Result<bool, String> {
    let target = repo_root.join(rel);
    match fs::symlink_metadata(&target) {
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(format!("failed to stat '{rel}' (fail-closed): {err}")),
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "client marker '{rel}' must not be a symlink (fail-closed)"
                ));
            }
            if !meta.file_type().is_dir() {
                return Err(format!(
                    "client marker '{rel}' must be a directory (fail-closed)"
                ));
            }
            Ok(true)
        }
    }
}

fn root_opencode_json_exists(repo_root: &Path) -> Result<bool, String> {
    let entries = fs::read_dir(repo_root)
        .map_err(|err| format!("failed to read repository root (fail-closed): {err}"))?;
    let mut found = false;
    for entry_res in entries {
        let entry = entry_res
            .map_err(|err| format!("failed to read repository root entry (fail-closed): {err}"))?;
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            continue;
        };
        if !name.starts_with("opencode.json") {
            continue;
        }
        let target = repo_root.join(name);
        let meta = fs::symlink_metadata(&target)
            .map_err(|err| format!("failed to stat '{name}' (fail-closed): {err}"))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "client marker '{name}' must not be a symlink (fail-closed)"
            ));
        }
        if !meta.file_type().is_file() {
            return Err(format!(
                "client marker '{name}' must be a regular file (fail-closed)"
            ));
        }
        found = true;
    }
    Ok(found)
}

/// Parses a comma-separated list of `--clients` (`agy`, `claude`, `opencode`).
///
/// # Errors
///
/// Returns an error if the string is empty, contains empty segments, or names an unknown client.
pub fn parse_clients_csv(raw: &str) -> Result<Vec<Client>, String> {
    if raw.is_empty() {
        return Err("--clients must not be empty (fail-closed)".to_owned());
    }
    let mut clients = Vec::new();
    for seg in raw.split(',') {
        let Some(client) = Client::parse(seg) else {
            return Err(format!(
                "invalid client '{seg}' in --clients (expected agy, claude, or opencode)"
            ));
        };
        if !clients.contains(&client) {
            clients.push(client);
        }
    }
    Ok(clients)
}

/// Initializes quality-gate configuration, shim, `scripts/check.sh`, governance files, and
/// `.githooks` inside the Git repository containing `cwd`.
///
/// Runs all preflight validations before writing any file to disk.
///
/// # Errors
///
/// Returns an error (with zero disk writes) if `cwd` is outside Git, flags are invalid,
/// `.quality-gate.json` is malformed or requires a newer engine, governance markers are
/// broken, or any target path traverses a symlink or special file.
pub fn init_repo(cwd: &Path, opts: &InitOptions) -> Result<InitReport, String> {
    let repo_root = workspace::find_repo_root(cwd)?;
    let clients = match opts.clients.as_deref() {
        Some(raw) => parse_clients_csv(raw)?,
        None => detect_clients_for_init(&repo_root)?,
    };
    let owners = match opts.codeowners.as_deref() {
        Some(raw) => Some(parse_codeowners_csv(raw)?),
        None => None,
    };

    let embedded = EmbeddedPolicies::load().map_err(|err| err.to_string())?;
    let walk = workspace::walk_repo_tree(&repo_root)?;
    let inspect_report = inspect::inspect_repo_with_walk(&repo_root, &walk);
    let forge = opts.forge.unwrap_or(inspect_report.forge);
    let profile = opts.profile.unwrap_or(inspect_report.recommended_profile);

    let ctx = InitPlanContext {
        repo_root: &repo_root,
        files: &walk.files,
        inspect_report: &inspect_report,
        embedded: &embedded,
        clients: &clients,
        forge,
        profile,
        owners: owners.as_deref(),
        merge_governance: opts.merge_governance,
        perimeter: opts.perimeter,
        proof_of_done: opts.proof_of_done,
    };
    let mut plan = build_init_plan(&ctx)?;
    if opts.clients.is_none() && clients.is_empty() {
        plan.warnings.push(
            "No AI client markers detected (.agents/, .claude/, .opencode/, or opencode.json*); \
             client hooks were not created. Rerun with `quality-guard init --clients agy,claude,opencode` \
             to configure them."
                .to_owned(),
        );
    }

    // All preflight checks have passed — perform atomic writes now.
    let (mut created, mut updated) = apply_planned_writes(&repo_root, plan.core_writes)?;
    let git_hooks_instruction = match plan.hooks_plan {
        GitHooksPlan::Install {
            use_worktree_config,
        } => {
            configure_git_hooks_path(&repo_root, use_worktree_config)?;
            None
        }
        GitHooksPlan::SkipWithInstruction(msg) => Some(msg),
    };

    // Write client hook configs strictly last so a partial failure never leaves active hooks
    // pointing at an uninitialized repository.
    let (client_created, client_updated) =
        apply_planned_writes(&repo_root, plan.client_hook_writes)?;
    created.extend(client_created);
    updated.extend(client_updated);

    Ok(InitReport {
        created,
        updated,
        preserved: plan.preserved,
        warnings: plan.warnings,
        git_hooks_instruction,
        clients,
        forge,
        profile,
    })
}

/// Formats a human-readable summary of an [`InitReport`] for CLI stdout.
#[must_use]
pub fn format_init_text(report: &InitReport) -> String {
    let mut out = String::new();
    let clients_csv = report
        .clients
        .iter()
        .map(|c| match c {
            Client::Agy => "agy",
            Client::Claude => "claude",
            Client::OpenCode => "opencode",
        })
        .collect::<Vec<_>>()
        .join(",");
    let forge = inspect::forge_label(report.forge);
    let profile = inspect::profile_label(report.profile);
    let _ = writeln!(
        out,
        "quality-guard init complete (forge={forge}, profile={profile}, clients={clients_csv})"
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
    if let Some(instr) = &report.git_hooks_instruction {
        let _ = writeln!(out, "Git hooks: {instr}");
    }
    out
}

struct InitPlanContext<'a> {
    repo_root: &'a Path,
    files: &'a [String],
    inspect_report: &'a inspect::InspectReport,
    embedded: &'a EmbeddedPolicies,
    clients: &'a [Client],
    forge: Forge,
    profile: Profile,
    owners: Option<&'a [String]>,
    merge_governance: bool,
    perimeter: Option<PerimeterPreset>,
    proof_of_done: Option<ProofOfDoneMode>,
}

struct InitPlan {
    core_writes: Vec<PlannedWrite>,
    client_hook_writes: Vec<PlannedWrite>,
    preserved: Vec<String>,
    warnings: Vec<String>,
    hooks_plan: GitHooksPlan,
}

fn build_init_plan(ctx: &InitPlanContext<'_>) -> Result<InitPlan, String> {
    let mut core_writes: Vec<PlannedWrite> = Vec::new();
    let mut client_hook_writes: Vec<PlannedWrite> = Vec::new();
    let mut preserved: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    let effective_clients =
        plan_project_config(ctx, &mut core_writes, &mut preserved, &mut warnings)?;
    plan_exact_file(
        ctx.repo_root,
        ".quality-gate/run-hook.sh",
        RUN_HOOK_SH_TEMPLATE.as_bytes(),
        0o755,
        &mut core_writes,
        &mut preserved,
    )?;

    let check_plan = check_sh::prepare_check_sh(
        ctx.repo_root,
        ctx.files,
        &ctx.inspect_report.stacks,
        ctx.profile,
    )?;
    warnings.extend(check_plan.warnings);
    if let Some(bytes) = check_plan.content {
        core_writes.push(PlannedWrite {
            rel_path: "scripts/check.sh".to_owned(),
            bytes,
            mode: 0o755,
            existed: false,
        });
    } else {
        preserved.push("scripts/check.sh".to_owned());
    }

    let gov_plans = governance::prepare_governance_plans(
        ctx.repo_root,
        ctx.forge,
        ctx.inspect_report.has_ui,
        ctx.owners,
        ctx.merge_governance,
    )?;
    for plan in gov_plans {
        if let Some(bytes) = plan.content {
            core_writes.push(PlannedWrite {
                rel_path: plan.rel_path,
                bytes,
                mode: 0o644,
                existed: plan.existed,
            });
        } else {
            preserved.push(plan.rel_path);
        }
    }

    let hooks_plan = plan_git_hooks(ctx.repo_root, ctx.files)?;
    if matches!(hooks_plan, GitHooksPlan::Install { .. }) {
        plan_git_hook_scripts(ctx.repo_root, &mut core_writes, &mut preserved)?;
    }

    plan_ci_workflow_into(ctx, &mut core_writes, &mut preserved, &mut warnings)?;
    plan_client_hooks(
        ctx,
        effective_clients,
        &mut client_hook_writes,
        &mut preserved,
    )?;

    verify_planned_overwrites_not_hardlinked(ctx.repo_root, &core_writes)?;
    verify_planned_overwrites_not_hardlinked(ctx.repo_root, &client_hook_writes)?;

    Ok(InitPlan {
        core_writes,
        client_hook_writes,
        preserved,
        warnings,
        hooks_plan,
    })
}

fn plan_ci_workflow_into(
    ctx: &InitPlanContext<'_>,
    core_writes: &mut Vec<PlannedWrite>,
    preserved: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> Result<(), String> {
    let ci_plan = ci::plan_ci_workflow(ctx.repo_root, ctx.forge, env!("CARGO_PKG_VERSION"))?;
    warnings.extend(ci_plan.warnings);
    if let Some(bytes) = ci_plan.content {
        core_writes.push(PlannedWrite {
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

#[derive(Debug, Clone, Copy)]
struct EffectiveClientConfig {
    perimeter: PerimeterPreset,
    stop_mode: ProofOfDoneMode,
}

fn plan_client_hooks(
    ctx: &InitPlanContext<'_>,
    effective: EffectiveClientConfig,
    client_hook_writes: &mut Vec<PlannedWrite>,
    preserved: &mut Vec<String>,
) -> Result<(), String> {
    let client_plans = client_hooks::prepare_client_hook_plans(
        ctx.repo_root,
        ctx.clients,
        ctx.embedded,
        effective.perimeter,
        effective.stop_mode,
    )?;
    for plan in client_plans {
        if let Some(bytes) = plan.content {
            client_hook_writes.push(PlannedWrite {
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

pub(crate) fn verify_planned_overwrites_not_hardlinked(
    repo_root: &Path,
    writes: &[PlannedWrite],
) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        for item in writes {
            if !item.existed {
                continue;
            }
            let target = repo_root.join(&item.rel_path);
            let meta = fs::symlink_metadata(&target).map_err(|err| {
                format!("failed to stat '{}' (fail-closed): {err}", item.rel_path)
            })?;
            if meta.nlink() != 1 {
                return Err(format!(
                    "target '{}' must not be a hardlink (nlink={}) (fail-closed)",
                    item.rel_path,
                    meta.nlink()
                ));
            }
        }
    }
    #[cfg(not(unix))]
    let _ = (repo_root, writes);
    Ok(())
}

fn plan_git_hook_scripts(
    repo_root: &Path,
    writes: &mut Vec<PlannedWrite>,
    preserved: &mut Vec<String>,
) -> Result<(), String> {
    let pre_commit = render_git_hook_script("pre-commit", "check-diff --staged");
    plan_exact_file(
        repo_root,
        ".githooks/pre-commit",
        pre_commit.as_bytes(),
        0o755,
        writes,
        preserved,
    )?;
    let commit_msg = render_git_hook_script("commit-msg", "check-commit-msg \"$1\"");
    plan_exact_file(
        repo_root,
        ".githooks/commit-msg",
        commit_msg.as_bytes(),
        0o755,
        writes,
        preserved,
    )
}

struct WriteRollbackEntry {
    rel_path: String,
    prior: Option<(Vec<u8>, u32)>,
}

fn snapshot_write_target(repo_root: &Path, rel_path: &str) -> Option<(Vec<u8>, u32)> {
    let target = repo_root.join(rel_path);
    let meta = fs::symlink_metadata(&target).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    let bytes = fs::read(&target).ok()?;
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt as _;
        meta.permissions().mode() & 0o777
    };
    #[cfg(not(unix))]
    let mode = 0o644;
    Some((bytes, mode))
}

fn rollback_applied_writes(repo_root: &Path, applied: &[WriteRollbackEntry]) {
    for entry in applied.iter().rev() {
        match &entry.prior {
            Some((bytes, mode)) => {
                let _ = workspace::write_repo_file_atomic(
                    repo_root,
                    Path::new(&entry.rel_path),
                    bytes,
                    *mode,
                    false,
                );
            }
            None => {
                let _ = fs::remove_file(repo_root.join(&entry.rel_path));
            }
        }
    }
}

pub(crate) fn apply_planned_writes(
    repo_root: &Path,
    writes: Vec<PlannedWrite>,
) -> Result<(Vec<String>, Vec<String>), String> {
    let mut created = Vec::new();
    let mut updated = Vec::new();
    let mut applied: Vec<WriteRollbackEntry> = Vec::new();
    for item in writes {
        let prior = if item.existed {
            snapshot_write_target(repo_root, &item.rel_path)
        } else {
            None
        };
        if let Err(err) = workspace::write_repo_file_atomic(
            repo_root,
            Path::new(&item.rel_path),
            &item.bytes,
            item.mode,
            false,
        ) {
            rollback_applied_writes(repo_root, &applied);
            return Err(err);
        }
        applied.push(WriteRollbackEntry {
            rel_path: item.rel_path.clone(),
            prior,
        });
        if item.existed {
            updated.push(item.rel_path);
        } else {
            created.push(item.rel_path);
        }
    }
    Ok((created, updated))
}

fn plan_project_config(
    ctx: &InitPlanContext<'_>,
    writes: &mut Vec<PlannedWrite>,
    preserved: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> Result<EffectiveClientConfig, String> {
    let repo_root = ctx.repo_root;
    let embedded = ctx.embedded;
    let perimeter = ctx.perimeter;
    let proof_of_done = ctx.proof_of_done;
    let rel = ".quality-gate.json";
    let target = repo_root.join(rel);
    verify_no_symlink_ancestors(repo_root, &target)?;

    match fs::symlink_metadata(&target) {
        Ok(meta) => {
            ensure_not_hardlinked(&meta, rel)?;
            let bytes = read_verified_regular_bytes(&target, &meta, MAX_CONFIG_BYTES, rel)
                .map_err(|err| err.to_string())?;
            let raw = String::from_utf8(bytes)
                .map_err(|err| format!("{rel} is not valid UTF-8 (fail-closed): {err}"))?;
            let cfg: ProjectConfig = parse_json_no_duplicates(&raw)
                .map_err(|err| format!("invalid {rel} (fail-closed): {err}"))?;
            validate_project_config(&cfg, embedded, env!("CARGO_PKG_VERSION"))
                .map_err(|err| err.to_string())?;
            let saved_stop = cfg.proof_of_done.effective_mode();
            if let Some(requested) = perimeter
                && requested != cfg.perimeter
            {
                warnings.push(format!(
                    "Ignoring --perimeter '{}': preserved .quality-gate.json keeps perimeter '{}'; \
                     run `quality-guard configure --perimeter ...` to change it.",
                    perimeter_label(requested),
                    perimeter_label(cfg.perimeter)
                ));
            }
            if let Some(requested) = proof_of_done
                && requested != saved_stop
            {
                warnings.push(format!(
                    "Ignoring --proof-of-done '{}': preserved .quality-gate.json keeps proof_of_done.mode '{}'; \
                     run `quality-guard configure --proof-of-done ...` to change it.",
                    proof_mode_label(requested),
                    proof_mode_label(saved_stop)
                ));
            }
            preserved.push(rel.to_owned());
            Ok(EffectiveClientConfig {
                perimeter: cfg.perimeter,
                stop_mode: saved_stop,
            })
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let chosen_perimeter = perimeter.unwrap_or(PerimeterPreset::Off);
            let chosen_proof = proof_of_done.unwrap_or(ProofOfDoneMode::Off);
            let cfg = build_default_project_config(
                repo_root,
                ctx.forge,
                ctx.profile,
                &ctx.inspect_report.stacks,
                chosen_perimeter,
                chosen_proof,
            );
            validate_project_config(&cfg, embedded, env!("CARGO_PKG_VERSION"))
                .map_err(|e| e.to_string())?;
            let mut json = serde_json::to_string_pretty(&cfg)
                .map_err(|e| format!("failed to serialize {rel}: {e}"))?;
            json.push('\n');
            writes.push(PlannedWrite {
                rel_path: rel.to_owned(),
                bytes: json.into_bytes(),
                mode: 0o644,
                existed: false,
            });
            Ok(EffectiveClientConfig {
                perimeter: chosen_perimeter,
                stop_mode: chosen_proof,
            })
        }
        Err(err) => Err(format!("failed to stat '{rel}' (fail-closed): {err}")),
    }
}

fn ensure_not_hardlinked(meta: &fs::Metadata, rel: &str) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if meta.nlink() != 1 {
            return Err(format!(
                "{rel} must not be a hardlink (nlink={}) (fail-closed)",
                meta.nlink()
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = (meta, rel);
    Ok(())
}

const fn perimeter_label(perimeter: PerimeterPreset) -> &'static str {
    perimeter.as_str()
}

const fn proof_mode_label(mode: ProofOfDoneMode) -> &'static str {
    mode.as_str()
}

fn build_default_project_config(
    repo_root: &Path,
    forge: Forge,
    profile: Profile,
    stacks: &[StackEntry],
    perimeter: PerimeterPreset,
    proof_mode: ProofOfDoneMode,
) -> ProjectConfig {
    let mut extra_globs = Vec::new();
    if let Ok(meta) = fs::symlink_metadata(repo_root.join("openspec"))
        && !meta.file_type().is_symlink()
        && meta.file_type().is_dir()
    {
        extra_globs.push("openspec/config.yaml".to_owned());
        extra_globs.push("openspec/config.yml".to_owned());
        extra_globs.push("openspec/schemas/**".to_owned());
    }

    ProjectConfig {
        schema_version: 1,
        min_engine_version: env!("CARGO_PKG_VERSION").to_owned(),
        forge: Some(forge),
        profile: Some(profile),
        stacks: stacks.to_vec(),
        mode: GuardMode::Interactive,
        perimeter,
        protect: ProtectConfig {
            extra_globs,
            extra_mixed_manifests: Vec::new(),
            test_tamper_guard: TestTamperGuard::Strict,
            max_new_suppressions: 0,
            ignore_suppression_paths: Vec::new(),
            allowed_suppressions: Vec::new(),
        },
        proof_of_done: ProofOfDoneConfig {
            mode: Some(proof_mode),
            require_fresh_check: None,
            check_cmd_patterns: vec![
                "./scripts/check.sh".to_owned(),
                "bash scripts/check.sh".to_owned(),
            ],
            run_check_in_stop_hook: None,
            require_fresh_check_present: false,
            run_check_in_stop_hook_present: false,
        },
    }
}

pub(crate) fn plan_exact_file(
    repo_root: &Path,
    rel_path: &str,
    desired: &[u8],
    mode: u32,
    writes: &mut Vec<PlannedWrite>,
    preserved: &mut Vec<String>,
) -> Result<(), String> {
    let target = repo_root.join(rel_path);
    verify_no_symlink_ancestors(repo_root, &target)?;

    match fs::symlink_metadata(&target) {
        Err(err) if err.kind() == ErrorKind::NotFound => {
            writes.push(PlannedWrite {
                rel_path: rel_path.to_owned(),
                bytes: desired.to_vec(),
                mode,
                existed: false,
            });
            Ok(())
        }
        Ok(meta) => {
            let existing = workspace::read_repo_file_bytes(repo_root, Path::new(rel_path))?;
            let mode_matches = check_unix_mode(&meta, mode);
            if existing == desired && mode_matches {
                preserved.push(rel_path.to_owned());
            } else {
                writes.push(PlannedWrite {
                    rel_path: rel_path.to_owned(),
                    bytes: desired.to_vec(),
                    mode,
                    existed: true,
                });
            }
            Ok(())
        }
        Err(err) => Err(format!("failed to stat '{rel_path}' (fail-closed): {err}")),
    }
}

pub(crate) fn check_unix_mode(meta: &fs::Metadata, expected_mode: u32) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        (meta.permissions().mode() & 0o777) == (expected_mode & 0o777)
    }
    #[cfg(not(unix))]
    {
        let _ = (meta, expected_mode);
        true
    }
}

fn plan_git_hooks(repo_root: &Path, files: &[String]) -> Result<GitHooksPlan, String> {
    if let Some(mgr) = detect_external_hook_manager(files) {
        return Ok(GitHooksPlan::SkipWithInstruction(format!(
            "Detected existing git hook manager ({mgr}); core.hooksPath was not modified. \
             Add `quality-guard check-diff --staged` to pre-commit and `quality-guard check-commit-msg \"$1\"` to commit-msg in your {mgr} configuration."
        )));
    }

    if let Some(existing_path) = read_effective_hooks_path(repo_root)?
        && !is_repo_githooks_path(&existing_path)
    {
        return Ok(GitHooksPlan::SkipWithInstruction(format!(
            "Existing core.hooksPath='{existing_path}' was preserved. \
             Invoke `quality-guard check-diff --staged` from pre-commit and `quality-guard check-commit-msg \"$1\"` from commit-msg in '{existing_path}'."
        )));
    }

    if is_linked_worktree(repo_root)? {
        if is_worktree_config_enabled(repo_root) {
            return Ok(GitHooksPlan::Install {
                use_worktree_config: true,
            });
        }
        return Ok(GitHooksPlan::SkipWithInstruction(
            "Linked git worktree detected without extensions.worktreeConfig=true; core.hooksPath was not modified to avoid mutating the shared repository config. \
             Enable `git config extensions.worktreeConfig true` or configure `.githooks` in the main worktree."
                .to_owned(),
        ));
    }

    Ok(GitHooksPlan::Install {
        use_worktree_config: false,
    })
}

pub(crate) fn detect_external_hook_manager(files: &[String]) -> Option<&'static str> {
    let has = |p: &str| files.binary_search_by(|f| f.as_str().cmp(p)).is_ok();
    if has("prek.toml") || has(".prek.toml") {
        return Some("prek");
    }
    if files.iter().any(|f| is_root_lefthook_config(f)) {
        return Some("lefthook");
    }
    if has(".pre-commit-config.yaml") || has(".pre-commit-config.yml") {
        return Some("pre-commit");
    }
    if has("hk.pkl") {
        return Some("hk");
    }
    None
}

fn is_root_lefthook_config(path: &str) -> bool {
    !path.contains('/')
        && (path.starts_with("lefthook") || path.starts_with(".lefthook"))
        && Path::new(path)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("yml") || ext.eq_ignore_ascii_case("yaml"))
}

pub(crate) fn normalize_hooks_path(raw: &str) -> &str {
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() && raw.starts_with('/') {
        "/"
    } else {
        trimmed
    }
}

pub(crate) fn is_repo_githooks_path(raw: &str) -> bool {
    matches!(normalize_hooks_path(raw), ".githooks" | "./.githooks")
}

pub(crate) fn read_effective_hooks_path(repo_root: &Path) -> Result<Option<String>, String> {
    let out = plumbing::git_cmd(repo_root)
        .args(["config", "--get", "core.hooksPath"])
        .output()
        .map_err(|err| format!("failed to run git config --get core.hooksPath: {err}"))?;
    if out.status.code() == Some(1) {
        return Ok(None);
    }
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "git config --get core.hooksPath failed ({}): {}",
            out.status,
            stderr.trim()
        ));
    }
    let text = String::from_utf8(out.stdout)
        .map_err(|err| format!("core.hooksPath is not valid UTF-8: {err}"))?;
    Ok(Some(text.trim_end_matches(['\r', '\n']).to_owned()))
}

fn is_linked_worktree(repo_root: &Path) -> Result<bool, String> {
    let git_dir = resolve_git_rev_parse_path(repo_root, "--git-dir")?;
    let common_dir = resolve_git_rev_parse_path(repo_root, "--git-common-dir")?;
    Ok(git_dir != common_dir)
}

fn resolve_git_rev_parse_path(repo_root: &Path, flag: &str) -> Result<PathBuf, String> {
    let out = plumbing::git_cmd(repo_root)
        .args(["rev-parse", flag])
        .output()
        .map_err(|err| format!("failed to run git rev-parse {flag}: {err}"))?;
    if !out.status.success() {
        return Err(format!("git rev-parse {flag} failed"));
    }
    let text = String::from_utf8(out.stdout)
        .map_err(|err| format!("git rev-parse {flag} returned invalid UTF-8: {err}"))?;
    let raw = PathBuf::from(text.trim());
    let abs = if raw.is_absolute() {
        raw
    } else {
        repo_root.join(raw)
    };
    Ok(fs::canonicalize(&abs).unwrap_or(abs))
}

fn is_worktree_config_enabled(repo_root: &Path) -> bool {
    let Ok(out) = plumbing::git_cmd(repo_root)
        .args(["config", "--get", "--bool", "extensions.worktreeConfig"])
        .output()
    else {
        return false;
    };
    out.status.success() && String::from_utf8_lossy(&out.stdout).trim() == "true"
}

fn configure_git_hooks_path(repo_root: &Path, use_worktree_config: bool) -> Result<(), String> {
    if read_effective_hooks_path(repo_root)?
        .as_deref()
        .is_some_and(is_repo_githooks_path)
    {
        return Ok(());
    }
    let mut cmd = plumbing::git_cmd(repo_root);
    cmd.arg("config");
    if use_worktree_config {
        cmd.arg("--worktree");
    }
    let out = cmd
        .args(["core.hooksPath", ".githooks"])
        .output()
        .map_err(|err| format!("failed to set core.hooksPath: {err}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "git config core.hooksPath failed: {}",
            stderr.trim()
        ));
    }
    Ok(())
}

const INSTALL_CMD_HINT: &str = "curl -fsSL --proto '=https' --proto-default https --tlsv1.2 github.com/StellaLupus/agent-quality-gate/releases/latest/download/install.sh | sh";

pub(crate) fn render_git_hook_script(hook_name: &str, exec_args: &str) -> String {
    if hook_name == "pre-commit" {
        return format!(
            "#!/bin/sh\n\
             set -eu\n\n\
             # Offline POSIX sh {hook_name} hook for quality-guard (zero network calls, fail-closed).\n\n\
             {GIT_HOOK_BINARY_LOOKUP}\n\n\
             if [ -z \"$bin\" ]; then\n\
             \tprintf \"quality-guard {hook_name} hook: quality-guard binary not found (install: {INSTALL_CMD_HINT})\\n\" >&2\n\
             \texit 2\n\
             fi\n\n\
             {PRE_COMMIT_B_REFINED_BODY}\n"
        );
    }
    format!(
        "#!/bin/sh\n\
         set -eu\n\n\
         # Offline POSIX sh {hook_name} hook for quality-guard (zero network calls, fail-closed).\n\n\
         {GIT_HOOK_BINARY_LOOKUP}\n\n\
         if [ -z \"$bin\" ]; then\n\
         \tprintf \"quality-guard {hook_name} hook: quality-guard binary not found (install: {INSTALL_CMD_HINT})\\n\" >&2\n\
         \texit 2\n\
         fi\n\n\
         exec \"$bin\" {exec_args}\n"
    )
}

const PRE_COMMIT_B_REFINED_BODY: &str = r#"is_truthy() {
	val="$1"
	while :; do
		case "$val" in
		[[:blank:]]*)
			val="${val#?}"
			;;
		*[[:blank:]])
			val="${val%?}"
			;;
		*)
			break
			;;
		esac
	done
	case "$val" in
	1 | [Tt][Rr][Uu][Ee] | [Yy][Ee][Ss] | [Oo][Nn])
		return 0
		;;
	*)
		return 1
		;;
	esac
}

rc=0
"$bin" check-diff --staged || rc=$?
if [ "$rc" -eq 0 ]; then
	exit 0
fi
if [ "$rc" -ne 3 ]; then
	exit "$rc"
fi

if is_truthy "${QUALITY_GATE_FAIL_ON_PROTECTED:-}"; then
	exit 3
fi
if is_truthy "${CI:-}"; then
	exit 3
fi
if is_truthy "${LLM_LOOP_RUN:-}"; then
	exit 3
fi
if is_truthy "${AGY_AUTONOMOUS:-}"; then
	exit 3
fi

if [ -n "${QUALITY_GUARD_MODE+1}" ]; then
	mode_val="${QUALITY_GUARD_MODE}"
	while :; do
		case "$mode_val" in
		[[:blank:]]*)
			mode_val="${mode_val#?}"
			;;
		*[[:blank:]])
			mode_val="${mode_val%?}"
			;;
		*)
			break
			;;
		esac
	done
	case "$mode_val" in
	[Ii][Nn][Tt][Ee][Rr][Aa][Cc][Tt][Ii][Vv][Ee])
		;;
	*)
		exit 3
		;;
	esac
fi

printf 'quality-guard pre-commit: warning: protected or review-required changes staged (exit 3); verify CODEOWNERS review in PR\n' >&2
exit 0"#;

const GIT_HOOK_BINARY_LOOKUP: &str = r#"bin=""
home_dir="${HOME:-}"
case "$home_dir" in
/*)
	;;
*)
	home_dir=""
	;;
esac

if [ -f "/usr/local/bin/quality-guard" ] && [ -x "/usr/local/bin/quality-guard" ]; then
	bin="/usr/local/bin/quality-guard"
elif [ -n "$home_dir" ] && [ -f "${home_dir}/.local/bin/quality-guard" ] && [ -x "${home_dir}/.local/bin/quality-guard" ]; then
	bin="${home_dir}/.local/bin/quality-guard"
else
	path_rem="${PATH:-}:"
	while [ -n "$path_rem" ]; do
		path_dir="${path_rem%%:*}"
		path_rem="${path_rem#*:}"
		case "$path_dir" in
		/*)
			if [ -f "${path_dir}/quality-guard" ] && [ -x "${path_dir}/quality-guard" ]; then
				bin="${path_dir}/quality-guard"
				break
			fi
			;;
		esac
	done
	if [ -z "$bin" ] && [ -n "$home_dir" ] && [ -f "${home_dir}/.cache/agent-quality-gate/bin/quality-guard" ] && [ -x "${home_dir}/.cache/agent-quality-gate/bin/quality-guard" ]; then
		bin="${home_dir}/.cache/agent-quality-gate/bin/quality-guard"
	fi
fi"#;
