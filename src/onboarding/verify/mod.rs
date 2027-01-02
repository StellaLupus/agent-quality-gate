//! Two-contour adversarial verification (`quality-guard verify [--skip-check]`).

mod canaries;

use std::collections::{BTreeSet, HashSet};
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{ErrorKind, Read as _};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::audit::state_dir::verify_no_symlink_ancestors;
use crate::git_diff::plumbing::git_cmd_sanitized_with_config;
use crate::git_diff::{is_code_or_infra_path, should_skip_body_read};
use crate::guards::paths::classify_mixed_manifest;
use crate::onboarding::workspace::{self, MAX_READ_BYTES};
use crate::onboarding::{is_executable_meta, same_file_identity};
use crate::policy::config::validate_project_config;
use crate::policy::{
    EmbeddedPolicies, ProjectConfig, parse_json_no_duplicates, read_verified_regular_bytes,
};
use crate::proof::{
    DEFAULT_STOP_CHECK_TIMEOUT, compute_worktree_sha256_sanitized,
    reject_non_ignored_special_files, run_check_command_with_timeout_env, select_check_command,
};

const DEFAULT_USR_LOCAL_BIN: &str = "/usr/local/bin/quality-guard";
const CONFIG_REL: &str = ".quality-gate.json";
const SHIM_REL: &str = ".quality-gate/run-hook.sh";
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
const BINARY_SNIFF_BYTES: usize = 8000;

const SANITIZED_ENV_REMOVALS: &[&str] = &[
    "XDG_CONFIG_HOME",
    "CI",
    "QUALITY_GUARD_MODE",
    "QUALITY_GUARD_SOURCE_ROOT",
    "AGY_AUTONOMOUS",
    "AGY_STOP_CHECK",
];
const SANITIZED_ENV_PREFIXES: &[&str] = &["GIT_", "LLM_LOOP_"];

/// Hermetic path/check overrides for integration tests (never exposed via CLI or env).
#[doc(hidden)]
#[derive(Debug, Clone)]
pub struct VerifyOptions {
    pub skip_check: bool,
    pub current_exe: Option<PathBuf>,
    pub usr_local_bin: Option<PathBuf>,
    pub check_usr_local_shadow: bool,
    pub temp_base_dir: Option<PathBuf>,
}

impl Default for VerifyOptions {
    fn default() -> Self {
        Self {
            skip_check: false,
            current_exe: None,
            usr_local_bin: None,
            check_usr_local_shadow: true,
            temp_base_dir: None,
        }
    }
}

/// Single completed verification step in [`VerifyReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyStep {
    pub id: String,
    pub detail: String,
}

/// Summary report produced by a passing `quality-guard verify` run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub checks: Vec<VerifyStep>,
}

/// RAII guard that unconditionally removes the temporary Contour B directory on drop.
struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create(base_override: Option<&Path>) -> Result<Self, String> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let raw_base = base_override.map_or_else(std::env::temp_dir, Path::to_path_buf);
        let base = if raw_base.is_absolute() {
            raw_base
        } else {
            let cwd = std::env::current_dir().map_err(|err| {
                format!("failed to resolve current directory for verify temp base: {err}")
            })?;
            cwd.join(raw_base)
        };
        let pid = std::process::id();
        for _ in 0..64 {
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = base.join(format!("qg-verify-{pid}-{seq}"));
            match create_new_dir_0700(&candidate) {
                Ok(()) => {
                    let mut guard = Self { path: candidate };
                    enforce_dir_mode_0700(&guard.path)?;
                    if let Ok(canon) = fs::canonicalize(&guard.path) {
                        guard.path = canon;
                    }
                    return Ok(guard);
                }
                Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
                Err(err) => {
                    return Err(format!(
                        "failed to create isolated verify temp directory '{}': {err}",
                        candidate.display()
                    ));
                }
            }
        }
        Err("failed to allocate unique temporary directory for verify".to_owned())
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn create_new_dir_0700(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        fs::DirBuilder::new().mode(0o700).create(path)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(path)
    }
}

fn enforce_dir_mode_0700(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|err| {
            format!(
                "failed to enforce 0700 permissions on verify temp directory '{}': {err}",
                path.display()
            )
        })
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

/// Verifies the repository containing `cwd` using default production options.
///
/// # Errors
///
/// Returns a fail-closed error describing the failed contour or canary.
pub fn verify_repo(cwd: &Path, skip_check: bool) -> Result<VerifyReport, String> {
    let opts = VerifyOptions {
        skip_check,
        ..VerifyOptions::default()
    };
    verify_with_options(cwd, &opts)
}

/// Verifies the repository containing `cwd` with explicit hermetic overrides.
///
/// # Errors
///
/// Returns a fail-closed error describing the failed contour or canary.
#[doc(hidden)]
pub fn verify_with_options(cwd: &Path, opts: &VerifyOptions) -> Result<VerifyReport, String> {
    let repo_root = workspace::find_repo_root(cwd)?;
    let cfg = validate_preflight(&repo_root)?;
    let current_exe = resolve_current_exe(opts)?;
    if opts.check_usr_local_shadow {
        check_usr_local_shadow(&current_exe, opts.usr_local_bin.as_deref())?;
    }

    let mut checks = Vec::with_capacity(8);
    if opts.skip_check {
        checks.push(VerifyStep {
            id: "contour_a_check".to_owned(),
            detail: "skipped (--skip-check)".to_owned(),
        });
    } else {
        let cmd = run_contour_a(&repo_root, &cfg)?;
        checks.push(VerifyStep {
            id: "contour_a_check".to_owned(),
            detail: format!("passed '{cmd}' without mutating worktree SHA-256"),
        });
    }

    let temp_guard = TempDirGuard::create(opts.temp_base_dir.as_deref())?;
    let temp_home = prepare_temp_home(temp_guard.path(), &current_exe)?;
    let temp_repo = temp_guard.path().join("repo");
    prepare_contour_b_snapshot(&repo_root, &temp_repo, &temp_home)?;
    let synthetic_usr_local = (!opts.check_usr_local_shadow && opts.usr_local_bin.is_none())
        .then(|| temp_guard.path().join("no-usr-local-quality-guard"));
    let effective_usr_local = opts
        .usr_local_bin
        .as_deref()
        .or(synthetic_usr_local.as_deref());
    let shim_path = prepare_canary_shim(temp_guard.path(), &temp_repo, effective_usr_local)?;

    let canary_ctx = canaries::CanaryContext {
        temp_root: temp_guard.path(),
        temp_repo: &temp_repo,
        temp_home: &temp_home,
        shim_path: &shim_path,
        current_exe: &current_exe,
        cfg: &cfg,
    };
    let canary_steps = canaries::run_all_canaries(&canary_ctx)?;
    checks.extend(canary_steps);

    Ok(VerifyReport { checks })
}

/// Formats a passing [`VerifyReport`] as human-readable text.
#[must_use]
pub fn format_verify_text(report: &VerifyReport) -> String {
    let mut out = String::from("quality-guard verify: ok\n");
    for step in &report.checks {
        out.push_str("  [ok] ");
        out.push_str(&step.id);
        out.push_str(": ");
        out.push_str(&step.detail);
        out.push('\n');
    }
    out
}

fn validate_preflight(repo_root: &Path) -> Result<ProjectConfig, String> {
    let config_path = repo_root.join(CONFIG_REL);
    verify_no_symlink_ancestors(repo_root, &config_path)?;
    let cfg_meta = fs::symlink_metadata(&config_path)
        .map_err(|err| format!("preflight failed: missing or unreadable {CONFIG_REL}: {err}"))?;
    let cfg_bytes =
        read_verified_regular_bytes(&config_path, &cfg_meta, MAX_CONFIG_BYTES, CONFIG_REL)
            .map_err(|err| format!("preflight failed: {err}"))?;
    let cfg_raw = String::from_utf8(cfg_bytes)
        .map_err(|err| format!("preflight failed: {CONFIG_REL} is not valid UTF-8: {err}"))?;
    let cfg: ProjectConfig = parse_json_no_duplicates(&cfg_raw)
        .map_err(|err| format!("preflight failed: invalid {CONFIG_REL}: {err}"))?;
    let embedded = EmbeddedPolicies::load().map_err(|err| err.to_string())?;
    validate_project_config(&cfg, &embedded, env!("CARGO_PKG_VERSION"))
        .map_err(|err| format!("preflight failed: {err}"))?;

    let shim_path = repo_root.join(SHIM_REL);
    verify_no_symlink_ancestors(repo_root, &shim_path)?;
    let shim_meta = fs::symlink_metadata(&shim_path)
        .map_err(|err| format!("preflight failed: missing or unreadable {SHIM_REL}: {err}"))?;
    if shim_meta.file_type().is_symlink() || !shim_meta.file_type().is_file() {
        return Err(format!(
            "preflight failed: {SHIM_REL} must be a regular file, not a symlink or special file"
        ));
    }
    if !is_executable_meta(&shim_meta) {
        return Err(format!(
            "preflight failed: {SHIM_REL} is not executable (expected mode 0755)"
        ));
    }

    Ok(cfg)
}

fn resolve_current_exe(opts: &VerifyOptions) -> Result<PathBuf, String> {
    let raw = match &opts.current_exe {
        Some(path) => path.clone(),
        None => std::env::current_exe()
            .map_err(|err| format!("failed to resolve current executable: {err}"))?,
    };
    fs::canonicalize(&raw).map_err(|err| {
        format!(
            "failed to canonicalize current executable '{}': {err}",
            raw.display()
        )
    })
}

fn check_usr_local_shadow(
    current_exe: &Path,
    usr_local_override: Option<&Path>,
) -> Result<(), String> {
    let usr_local = usr_local_override.unwrap_or_else(|| Path::new(DEFAULT_USR_LOCAL_BIN));
    let Ok(usr_meta) = fs::metadata(usr_local) else {
        return Ok(());
    };
    if !usr_meta.file_type().is_file() || !is_executable_meta(&usr_meta) {
        return Ok(());
    }
    let exe_meta = fs::metadata(current_exe).map_err(|err| {
        format!(
            "failed to stat current executable '{}': {err}",
            current_exe.display()
        )
    })?;
    if same_file_identity(&usr_meta, &exe_meta) {
        return Ok(());
    }
    Err(format!(
        "preflight failed: '{}' shadows current binary '{}' (different device/inode); \
         run-hook.sh always prefers /usr/local/bin/quality-guard, so update it first:\n  \
         sudo install -m 0755 '{}' '{}'",
        usr_local.display(),
        current_exe.display(),
        current_exe.display(),
        usr_local.display()
    ))
}

fn run_contour_a(repo_root: &Path, cfg: &ProjectConfig) -> Result<String, String> {
    let cmd = select_check_command(&cfg.proof_of_done.check_cmd_patterns);
    let sha_before = compute_worktree_sha256_sanitized(repo_root)
        .map_err(|err| format!("contour A (pre-check SHA-256): {err}"))?;
    run_check_command_with_timeout_env(
        repo_root,
        cmd,
        DEFAULT_STOP_CHECK_TIMEOUT,
        &[],
        SANITIZED_ENV_REMOVALS,
        SANITIZED_ENV_PREFIXES,
    )
    .map_err(|err| format!("contour A (check command): {err}"))?;
    let sha_after = compute_worktree_sha256_sanitized(repo_root)
        .map_err(|err| format!("contour A (post-check SHA-256): {err}"))?;
    if sha_after != sha_before {
        return Err(format!(
            "contour A (check command): check command '{cmd}' mutated git-visible files \
             (worktree SHA-256 changed from {sha_before} to {sha_after})"
        ));
    }
    Ok(cmd.to_owned())
}

fn prepare_temp_home(temp_root: &Path, current_exe: &Path) -> Result<PathBuf, String> {
    let temp_home = temp_root.join("home");
    let local_bin = temp_home.join(".local/bin");
    fs::create_dir_all(&local_bin).map_err(|err| {
        format!(
            "failed to create isolated home bin dir '{}': {err}",
            local_bin.display()
        )
    })?;
    let link_path = local_bin.join("quality-guard");
    #[cfg(unix)]
    std::os::unix::fs::symlink(current_exe, &link_path).map_err(|err| {
        format!(
            "failed to symlink '{}' -> '{}': {err}",
            link_path.display(),
            current_exe.display()
        )
    })?;
    #[cfg(not(unix))]
    fs::copy(current_exe, &link_path).map_err(|err| {
        format!(
            "failed to copy '{}' -> '{}': {err}",
            current_exe.display(),
            link_path.display()
        )
    })?;
    Ok(temp_home)
}

fn prepare_canary_shim(
    temp_root: &Path,
    temp_repo: &Path,
    usr_local_override: Option<&Path>,
) -> Result<PathBuf, String> {
    let repo_shim = temp_repo.join(SHIM_REL);
    let Some(override_path) = usr_local_override else {
        return Ok(repo_shim);
    };
    let override_str = override_path.to_str().ok_or_else(|| {
        "verify: usr_local_bin override must be valid UTF-8 (fail-closed)".to_owned()
    })?;
    if override_str
        .chars()
        .any(|c| matches!(c, '"' | '\'' | '$' | '`' | '\\' | '\n' | '\r'))
    {
        return Err(format!(
            "verify: usr_local_bin override '{override_str}' contains forbidden shell characters (fail-closed)"
        ));
    }

    let raw = fs::read_to_string(&repo_shim).map_err(|err| {
        format!(
            "verify: failed to read snapshot shim '{}': {err}",
            repo_shim.display()
        )
    })?;
    let isolated_content = raw.replace(DEFAULT_USR_LOCAL_BIN, override_str);
    let isolated_shim = temp_root.join("isolated-run-hook.sh");
    fs::write(&isolated_shim, isolated_content).map_err(|err| {
        format!(
            "verify: failed to write isolated shim '{}': {err}",
            isolated_shim.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&isolated_shim, fs::Permissions::from_mode(0o755)).map_err(|err| {
            format!(
                "verify: failed to chmod isolated shim '{}': {err}",
                isolated_shim.display()
            )
        })?;
    }
    Ok(isolated_shim)
}

fn prepare_contour_b_snapshot(
    repo_root: &Path,
    temp_repo: &Path,
    temp_home: &Path,
) -> Result<(), String> {
    reject_non_ignored_special_files(repo_root, true)
        .map_err(|err| format!("contour B snapshot: {err}"))?;
    let files = list_git_visible_files(repo_root)?;
    for required in [CONFIG_REL, SHIM_REL] {
        if fs::symlink_metadata(repo_root.join(required)).is_ok()
            && !files.iter().any(|f| f == required)
        {
            return Err(format!(
                "contour B snapshot: required file '{required}' is ignored by Git and cannot be snapshotted (fail-closed)"
            ));
        }
    }

    fs::create_dir_all(temp_repo).map_err(|err| {
        format!(
            "failed to create Contour B repo dir '{}': {err}",
            temp_repo.display()
        )
    })?;
    run_sanitized_git(temp_repo, Some(temp_home), &["init", "-q", "-b", "main"])?;

    let canon_root = fs::canonicalize(repo_root).map_err(|err| {
        format!(
            "failed to canonicalize repo root '{}': {err}",
            repo_root.display()
        )
    })?;
    for rel_path in &files {
        copy_snapshot_entry(repo_root, &canon_root, temp_repo, rel_path)?;
    }

    run_sanitized_git(temp_repo, Some(temp_home), &["add", "-A"])?;
    run_sanitized_git_with_pairs(
        temp_repo,
        Some(temp_home),
        &[
            ("user.name", "quality-guard"),
            ("user.email", "verify@local"),
            ("commit.gpgsign", "false"),
            ("core.hooksPath", "/dev/null"),
        ],
        &["commit", "--allow-empty", "-q", "-m", "verify baseline"],
    )?;
    Ok(())
}

fn list_git_visible_files(repo_root: &Path) -> Result<Vec<String>, String> {
    let stage_out = run_sanitized_git(repo_root, None, &["ls-files", "--stage", "-z"])?;
    let mut gitlinks = HashSet::new();
    for raw in stage_out.split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        let text = std::str::from_utf8(raw)
            .map_err(|err| format!("non-UTF-8 path in git ls-files --stage: {err}"))?;
        if let Some((meta, path)) = text.split_once('\t')
            && meta.starts_with("160000 ")
        {
            gitlinks.insert(path.to_owned());
        }
    }

    let list_out = run_sanitized_git(
        repo_root,
        None,
        &[
            "ls-files",
            "--cached",
            "--others",
            "--exclude-standard",
            "--full-name",
            "-z",
        ],
    )?;
    let mut paths = BTreeSet::new();
    for raw in list_out.split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        let path = std::str::from_utf8(raw)
            .map_err(|err| format!("non-UTF-8 path in git ls-files: {err}"))?;
        if path == ".git" || path.starts_with(".git/") || gitlinks.contains(path) {
            continue;
        }
        paths.insert(path.to_owned());
    }
    Ok(paths.into_iter().collect())
}

fn copy_snapshot_entry(
    repo_root: &Path,
    canon_root: &Path,
    temp_repo: &Path,
    rel_path: &str,
) -> Result<(), String> {
    let rel = Path::new(rel_path);
    validate_clean_rel_path(rel)?;
    let src_path = repo_root.join(rel);
    if let Some(parent) = src_path.parent()
        && parent != repo_root
    {
        verify_no_symlink_ancestors(repo_root, parent)?;
    }

    let meta = match fs::symlink_metadata(&src_path) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(format!(
                "contour B snapshot: failed to stat '{rel_path}': {err}"
            ));
        }
    };
    let ft = meta.file_type();
    if ft.is_symlink() {
        return copy_internal_symlink(&src_path, canon_root, temp_repo, rel_path);
    }
    if ft.is_dir() {
        return Ok(());
    }
    if !ft.is_file() {
        return Err(format!(
            "contour B snapshot: refusing to copy special file (FIFO/socket/device) '{rel_path}' (fail-closed)"
        ));
    }

    if meta.len() > MAX_READ_BYTES {
        return handle_oversized_snapshot_file(&src_path, &meta, rel_path);
    }

    let bytes = read_verified_regular_bytes(&src_path, &meta, MAX_READ_BYTES, rel_path)
        .map_err(|err| format!("contour B snapshot: {err}"))?;
    let dst_path = temp_repo.join(rel);
    if let Some(parent) = dst_path.parent() {
        fs::create_dir_all(parent).map_err(|err| {
            format!("contour B snapshot: failed to create parent dir for '{rel_path}': {err}")
        })?;
    }
    fs::write(&dst_path, &bytes)
        .map_err(|err| format!("contour B snapshot: failed to write '{rel_path}': {err}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = if is_executable_meta(&meta) {
            0o755
        } else {
            0o644
        };
        fs::set_permissions(&dst_path, fs::Permissions::from_mode(mode))
            .map_err(|err| format!("contour B snapshot: failed to chmod '{rel_path}': {err}"))?;
    }
    Ok(())
}

fn copy_internal_symlink(
    src_path: &Path,
    canon_root: &Path,
    temp_repo: &Path,
    rel_path: &str,
) -> Result<(), String> {
    let target = fs::read_link(src_path)
        .map_err(|err| format!("contour B snapshot: failed to read symlink '{rel_path}': {err}"))?;
    if target.is_absolute() {
        return Err(format!(
            "contour B snapshot: refusing absolute symlink '{rel_path}' -> '{}' (fail-closed)",
            target.display()
        ));
    }
    let parent_rel = Path::new(rel_path)
        .parent()
        .unwrap_or_else(|| Path::new(""));
    ensure_lexical_inside_repo(&parent_rel.join(&target), rel_path)?;
    match fs::canonicalize(src_path) {
        Ok(canon_target) => {
            if !canon_target.starts_with(canon_root) {
                return Err(format!(
                    "contour B snapshot: symlink '{rel_path}' resolves outside repository root (fail-closed)"
                ));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(format!(
                "contour B snapshot: failed to canonicalize symlink '{rel_path}' (fail-closed): {err}"
            ));
        }
    }

    let dst_path = temp_repo.join(rel_path);
    if let Some(parent) = dst_path.parent() {
        fs::create_dir_all(parent).map_err(|err| {
            format!(
                "contour B snapshot: failed to create parent dir for symlink '{rel_path}': {err}"
            )
        })?;
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target, &dst_path).map_err(|err| {
        format!("contour B snapshot: failed to recreate symlink '{rel_path}': {err}")
    })?;
    Ok(())
}

fn handle_oversized_snapshot_file(
    src_path: &Path,
    link_meta: &fs::Metadata,
    rel_path: &str,
) -> Result<(), String> {
    if should_skip_body_read(rel_path) {
        return Ok(());
    }
    if classify_mixed_manifest(rel_path).is_none() && !is_code_or_infra_path(rel_path) {
        let prefix = sniff_verified_regular_prefix(src_path, link_meta, rel_path)?;
        if !prefix.starts_with(b"#!") && prefix.contains(&0) {
            return Ok(());
        }
    }
    Err(format!(
        "contour B snapshot: file '{rel_path}' ({} bytes) exceeds 16 MiB source limit (fail-closed)",
        link_meta.len()
    ))
}

fn sniff_verified_regular_prefix(
    src_path: &Path,
    link_meta: &fs::Metadata,
    rel_path: &str,
) -> Result<Vec<u8>, String> {
    let mut file = File::open(src_path)
        .map_err(|err| format!("contour B snapshot: failed to open '{rel_path}': {err}"))?;
    let fd_meta = file
        .metadata()
        .map_err(|err| format!("contour B snapshot: failed to stat open '{rel_path}': {err}"))?;
    if !fd_meta.file_type().is_file() || !same_file_identity(&fd_meta, link_meta) {
        return Err(format!(
            "contour B snapshot: '{rel_path}' changed identity or is not a regular file (fail-closed)"
        ));
    }
    let mut buf = vec![0u8; BINARY_SNIFF_BYTES];
    let mut read_total = 0;
    while read_total < buf.len() {
        match file.read(&mut buf[read_total..]) {
            Ok(0) => break,
            Ok(n) => read_total += n,
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(err) => {
                return Err(format!(
                    "contour B snapshot: failed to sniff '{rel_path}': {err}"
                ));
            }
        }
    }
    buf.truncate(read_total);
    Ok(buf)
}

fn validate_clean_rel_path(rel: &Path) -> Result<(), String> {
    if rel.is_absolute() {
        return Err(format!(
            "contour B snapshot: unexpected absolute path '{}' (fail-closed)",
            rel.display()
        ));
    }
    for comp in rel.components() {
        if matches!(
            comp,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err(format!(
                "contour B snapshot: path '{}' escapes repository root (fail-closed)",
                rel.display()
            ));
        }
    }
    Ok(())
}

fn ensure_lexical_inside_repo(combined: &Path, label: &str) -> Result<(), String> {
    let mut depth: usize = 0;
    for comp in combined.components() {
        match comp {
            Component::Normal(_) => depth = depth.saturating_add(1),
            Component::CurDir => {}
            Component::ParentDir => {
                if depth == 0 {
                    return Err(format!(
                        "contour B snapshot: symlink '{label}' escapes repository root (fail-closed)"
                    ));
                }
                depth -= 1;
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "contour B snapshot: symlink '{label}' escapes repository root (fail-closed)"
                ));
            }
        }
    }
    Ok(())
}

pub(super) fn sanitized_git_cmd(cwd: &Path, temp_home: Option<&Path>) -> Command {
    sanitized_git_cmd_with_pairs(cwd, temp_home, &[])
}

fn sanitized_git_cmd_with_pairs(
    cwd: &Path,
    temp_home: Option<&Path>,
    extra_pairs: &[(&str, &str)],
) -> Command {
    let mut pairs: Vec<(&str, &str)> = vec![("core.autocrlf", "false")];
    pairs.extend_from_slice(extra_pairs);
    let mut cmd = git_cmd_sanitized_with_config(cwd, &pairs);
    strip_sanitized_env(&mut cmd, EnvStripMode::PreserveGitIsolation);
    if let Some(home) = temp_home {
        cmd.env("HOME", OsStr::new(home.as_os_str()));
    }
    cmd
}

fn run_sanitized_git(
    cwd: &Path,
    temp_home: Option<&Path>,
    args: &[&str],
) -> Result<Vec<u8>, String> {
    run_sanitized_git_with_pairs(cwd, temp_home, &[], args)
}

fn run_sanitized_git_with_pairs(
    cwd: &Path,
    temp_home: Option<&Path>,
    extra_pairs: &[(&str, &str)],
    args: &[&str],
) -> Result<Vec<u8>, String> {
    let out = sanitized_git_cmd_with_pairs(cwd, temp_home, extra_pairs)
        .args(args)
        .output()
        .map_err(|err| format!("failed to execute git {args:?}: {err}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "git {} failed ({}): {}",
            args.first().copied().unwrap_or(""),
            out.status,
            stderr.trim()
        ));
    }
    Ok(out.stdout)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EnvStripMode {
    All,
    PreserveGitIsolation,
}

pub(super) fn apply_sanitized_env(cmd: &mut Command, temp_home: Option<&Path>) {
    strip_sanitized_env(cmd, EnvStripMode::All);
    if let Some(home) = temp_home {
        cmd.env("HOME", OsStr::new(home.as_os_str()));
    }
}

fn strip_sanitized_env(cmd: &mut Command, mode: EnvStripMode) {
    let preserve_git = mode == EnvStripMode::PreserveGitIsolation;
    for &key in SANITIZED_ENV_REMOVALS {
        if preserve_git && key == "XDG_CONFIG_HOME" {
            continue;
        }
        cmd.env_remove(key);
    }
    for (key, _) in std::env::vars_os() {
        let key_bytes = key.as_encoded_bytes();
        if SANITIZED_ENV_PREFIXES.iter().any(|&prefix| {
            !(preserve_git && prefix == "GIT_")
                && crate::proof::git_sanitized::ascii_starts_with(key_bytes, prefix.as_bytes())
        }) {
            cmd.env_remove(&key);
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::Write as _;
    use std::os::unix::fs::symlink;

    #[test]
    fn snapshot_excludes_ignored_and_oversized_assets_and_preserves_internal_symlink()
    -> Result<(), Box<dyn std::error::Error>> {
        let guard = TempDirGuard::create(None)?;
        let src_repo = guard.path().join("src_repo");
        let dst_repo = guard.path().join("dst_repo");
        let temp_home = guard.path().join("home");
        fs::create_dir_all(&src_repo)?;
        fs::create_dir_all(&temp_home)?;

        run_sanitized_git(&src_repo, Some(&temp_home), &["init", "-q", "-b", "main"])?;
        fs::write(src_repo.join(".gitignore"), ".env\n")?;
        fs::write(src_repo.join(".env"), "SECRET=1\n")?;
        fs::create_dir_all(src_repo.join("src"))?;
        fs::write(src_repo.join("src/target.txt"), "hello\n")?;
        symlink("target.txt", src_repo.join("src/link.txt"))?;

        let over_16mib: u64 = 16 * 1024 * 1024 + 4096;
        let mut lock = File::create(src_repo.join("package-lock.json"))?;
        lock.write_all(b"{}\n")?;
        lock.set_len(over_16mib)?;

        fs::create_dir_all(src_repo.join("assets"))?;
        let mut blob = File::create(src_repo.join("assets/blob.bin"))?;
        blob.write_all(b"\x00\x01\x02BIN")?;
        blob.set_len(over_16mib)?;

        prepare_contour_b_snapshot(&src_repo, &dst_repo, &temp_home)?;

        assert!(!dst_repo.join(".env").exists(), ".env must be excluded");
        assert!(
            !dst_repo.join("package-lock.json").exists(),
            "oversized package-lock.json must be skipped without copying"
        );
        assert!(
            !dst_repo.join("assets/blob.bin").exists(),
            "oversized binary asset must be skipped without copying"
        );
        let link_meta = fs::symlink_metadata(dst_repo.join("src/link.txt"))?;
        assert!(
            link_meta.file_type().is_symlink(),
            "internal symlink must be preserved as symlink"
        );
        assert_eq!(
            fs::read_link(dst_repo.join("src/link.txt"))?,
            PathBuf::from("target.txt")
        );
        Ok(())
    }

    #[test]
    fn snapshot_rejects_symlink_loop_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
        let guard = TempDirGuard::create(None)?;
        let src_repo = guard.path().join("src_repo");
        let dst_repo = guard.path().join("dst_repo");
        let temp_home = guard.path().join("home");
        fs::create_dir_all(&src_repo)?;
        fs::create_dir_all(&temp_home)?;

        run_sanitized_git(&src_repo, Some(&temp_home), &["init", "-q", "-b", "main"])?;
        symlink("loop_b", src_repo.join("loop_a"))?;
        symlink("loop_a", src_repo.join("loop_b"))?;

        let err = prepare_contour_b_snapshot(&src_repo, &dst_repo, &temp_home)
            .err()
            .ok_or("expected symlink loop (ELOOP) to fail closed")?;
        assert!(
            err.contains("canonicalize symlink"),
            "expected canonicalize symlink error, got: {err}"
        );
        Ok(())
    }

    #[test]
    fn sanitized_git_cmd_preserves_git_isolation_and_xdg_dev_null()
    -> Result<(), Box<dyn std::error::Error>> {
        let guard = TempDirGuard::create(None)?;
        let cmd =
            sanitized_git_cmd_with_pairs(guard.path(), None, &[("core.hooksPath", "/dev/null")]);
        let envs: std::collections::HashMap<_, _> = cmd.get_envs().collect();
        assert_eq!(
            envs.get(OsStr::new("XDG_CONFIG_HOME")),
            Some(&Some(OsStr::new("/dev/null"))),
            "sanitized_git_cmd_with_pairs must preserve XDG_CONFIG_HOME=/dev/null on Unix"
        );
        assert_eq!(
            envs.get(OsStr::new("GIT_CONFIG_GLOBAL")),
            Some(&Some(OsStr::new("/dev/null")))
        );
        assert_eq!(
            envs.get(OsStr::new("GIT_CONFIG_NOSYSTEM")),
            Some(&Some(OsStr::new("1")))
        );
        assert_eq!(
            envs.get(OsStr::new("GIT_PAGER")),
            Some(&Some(OsStr::new("cat")))
        );
        assert_eq!(
            envs.get(OsStr::new("GIT_NO_LAZY_FETCH")),
            Some(&Some(OsStr::new("1")))
        );
        assert_eq!(
            envs.get(OsStr::new("GIT_LITERAL_PATHSPECS")),
            Some(&Some(OsStr::new("1")))
        );
        assert_eq!(
            envs.get(OsStr::new("GIT_CONFIG_COUNT")),
            Some(&Some(OsStr::new("6")))
        );
        for removed in [
            "CI",
            "QUALITY_GUARD_MODE",
            "QUALITY_GUARD_SOURCE_ROOT",
            "AGY_AUTONOMOUS",
            "AGY_STOP_CHECK",
        ] {
            assert_eq!(
                envs.get(OsStr::new(removed)),
                Some(&None),
                "expected {removed} to be removed"
            );
        }

        let mut plain = Command::new("true");
        apply_sanitized_env(&mut plain, None);
        let plain_envs: std::collections::HashMap<_, _> = plain.get_envs().collect();
        assert_eq!(
            plain_envs.get(OsStr::new("XDG_CONFIG_HOME")),
            Some(&None),
            "apply_sanitized_env must remove XDG_CONFIG_HOME"
        );
        Ok(())
    }
}
