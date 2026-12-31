//! Offline, read-only environment and policy self-diagnostics (`quality-guard doctor [--json]`).

use std::fmt::Write as _;
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use semver::Version;
use serde::Serialize;
use serde_json::Value;

use crate::audit::state_dir::verify_no_symlink_ancestors;
use crate::guards::shell::audit_posix_shim_script;
use crate::onboarding::init::client_hooks::{
    AGY_HOOKS_REL, CLAUDE_SETTINGS_REL, OPENCODE_PLUGIN_REL, claude_edit_rule_sets, strip_quotes,
};
use crate::onboarding::init::governance::{
    PLACEHOLDER_OWNER, path_exists_no_follow, resolve_codeowners_path,
};
use crate::onboarding::init::{
    detect_external_hook_manager, is_repo_githooks_path, normalize_hooks_path,
    read_effective_hooks_path,
};
use crate::onboarding::{init, inspect, is_executable_meta, same_file_identity, workspace};
use crate::policy::config::validate_project_config;
use crate::policy::{
    EmbeddedPolicies, PerimeterPreset, ProjectConfig, ProofOfDoneMode, parse_json_no_duplicates,
    parse_json_value_no_duplicates, read_verified_regular_bytes,
};
use crate::proof::select_check_command;

const DEFAULT_USR_LOCAL_BIN: &str = "/usr/local/bin/quality-guard";
const DEFAULT_CLAUDE_MANAGED_PATHS: [&str; 2] = [
    "/etc/claude-code/managed-settings.json",
    "/Library/Application Support/ClaudeCode/managed-settings.json",
];
const MAX_DIAG_FILE_BYTES: u64 = 1024 * 1024;
const VERSION_CHECK_TIMEOUT: Duration = Duration::from_secs(5);
const POLL_INTERVAL: Duration = Duration::from_millis(25);
const MAX_VERSION_STDOUT_BYTES: usize = 4096;
const SHIM_REL: &str = ".quality-gate/run-hook.sh";
const CONFIG_REL: &str = ".quality-gate.json";
const AGY_SHIM_PATH: &str = "../.quality-gate/run-hook.sh";

/// Status of an individual diagnostic check or overall `doctor` report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DoctorStatus {
    Ok,
    Warn,
    Fail,
}

impl DoctorStatus {
    #[must_use]
    const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Fail => "fail",
        }
    }

    #[must_use]
    const fn worst(self, other: Self) -> Self {
        match (self, other) {
            (Self::Fail, _) | (_, Self::Fail) => Self::Fail,
            (Self::Warn, _) | (_, Self::Warn) => Self::Warn,
            (Self::Ok, Self::Ok) => Self::Ok,
        }
    }
}

/// Single check entry in [`DoctorReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorCheck {
    pub id: String,
    pub status: DoctorStatus,
    pub path: Option<String>,
    pub message: String,
}

impl DoctorCheck {
    fn new(id: &str, status: DoctorStatus, path: Option<String>, msg: impl Into<String>) -> Self {
        Self {
            id: id.to_owned(),
            status,
            path,
            message: msg.into(),
        }
    }
}

/// Complete report returned by `quality-guard doctor [--json]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorReport {
    pub status: DoctorStatus,
    pub exit_code: u8,
    pub checks: Vec<DoctorCheck>,
}

/// Hermetic path/UID overrides for integration tests (never exposed via CLI or env).
#[doc(hidden)]
#[derive(Debug, Clone, Default)]
pub struct DoctorOptions {
    pub current_exe: Option<PathBuf>,
    pub usr_local_bin: Option<PathBuf>,
    pub home_dir: Option<PathBuf>,
    pub claude_managed_paths: Option<Vec<PathBuf>>,
    pub effective_uid: Option<u32>,
}

/// Runs offline read-only diagnostics on the Git repository containing `cwd`.
///
/// # Errors
///
/// Returns an error if `cwd` is outside a Git repository or internal policy assets cannot load.
pub fn doctor_repo(cwd: &Path) -> Result<DoctorReport, String> {
    doctor_with_options(cwd, &DoctorOptions::default())
}

/// Runs offline read-only diagnostics with explicit path/UID overrides for testing.
///
/// # Errors
///
/// Returns an error if `cwd` is outside a Git repository or internal policy assets cannot load.
#[doc(hidden)]
pub fn doctor_with_options(cwd: &Path, opts: &DoctorOptions) -> Result<DoctorReport, String> {
    let repo_root = workspace::find_repo_root(cwd)?;
    let embedded = EmbeddedPolicies::load().map_err(|err| err.to_string())?;
    let walk = workspace::walk_repo_tree(&repo_root)?;

    let (config_check, parsed_cfg) = check_config(&repo_root, &embedded);
    let min_version = resolve_min_version(parsed_cfg.as_ref());
    let binary_check = check_binary(opts, &min_version);
    let shim_check = check_shim(&repo_root);
    let forge = parsed_cfg
        .as_ref()
        .and_then(|c| c.forge)
        .unwrap_or_else(|| inspect::detect_forge(&repo_root, &walk.files));
    let codeowners_check = check_codeowners(&repo_root, forge);
    let claude_flags_check = check_claude_managed_flags(&repo_root, opts);
    let client_hooks_check = check_client_hooks(&repo_root, parsed_cfg.as_ref(), &embedded);
    let git_hooks_check = check_git_hooks(&repo_root, &walk.files);
    let workspace_trust_check = DoctorCheck::new(
        "workspace_trust",
        DoctorStatus::Ok,
        None,
        "Ensure IDE Workspace Trust is enabled so repository hooks execute automatically.",
    );

    let checks = vec![
        binary_check,
        config_check,
        shim_check,
        codeowners_check,
        claude_flags_check,
        client_hooks_check,
        git_hooks_check,
        workspace_trust_check,
    ];
    let overall = checks
        .iter()
        .fold(DoctorStatus::Ok, |acc, item| acc.worst(item.status));
    let exit_code = if overall == DoctorStatus::Fail { 2 } else { 0 };

    Ok(DoctorReport {
        status: overall,
        exit_code,
        checks,
    })
}

/// Formats a [`DoctorReport`] as a single-line JSON string with trailing newline.
///
/// # Errors
///
/// Returns an error if JSON serialization fails.
pub fn format_doctor_json(report: &DoctorReport) -> Result<String, String> {
    let mut json = serde_json::to_string(report)
        .map_err(|err| format!("failed to serialize doctor report: {err}"))?;
    json.push('\n');
    Ok(json)
}

/// Formats a [`DoctorReport`] as human-readable diagnostic output.
#[must_use]
pub fn format_doctor_text(report: &DoctorReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "quality-guard doctor: {} (exit_code={})",
        report.status.as_str(),
        report.exit_code
    );
    for check in &report.checks {
        match &check.path {
            Some(path) => {
                let _ = writeln!(
                    out,
                    "  [{}] {} ({}): {}",
                    check.status.as_str(),
                    check.id,
                    path,
                    check.message
                );
            }
            None => {
                let _ = writeln!(
                    out,
                    "  [{}] {}: {}",
                    check.status.as_str(),
                    check.id,
                    check.message
                );
            }
        }
    }
    out
}

fn read_repo_diag_file(repo_root: &Path, rel: &str) -> Result<(fs::Metadata, Vec<u8>), String> {
    let target = repo_root.join(rel);
    verify_no_symlink_ancestors(repo_root, &target)?;
    let meta = fs::symlink_metadata(&target)
        .map_err(|err| format!("missing or unreadable {rel}: {err}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if meta.file_type().is_file() && meta.nlink() != 1 {
            return Err(format!(
                "{rel} must not be a hardlink (nlink={})",
                meta.nlink()
            ));
        }
    }
    let bytes = read_verified_regular_bytes(&target, &meta, MAX_DIAG_FILE_BYTES, rel)
        .map_err(|err| err.to_string())?;
    Ok((meta, bytes))
}

fn resolve_min_version(cfg: Option<&ProjectConfig>) -> Version {
    if let Some(project) = cfg
        && let Ok(ver) = Version::parse(&project.min_engine_version)
    {
        return ver;
    }
    Version::parse(env!("CARGO_PKG_VERSION")).unwrap_or_else(|_| Version::new(0, 2, 0))
}

fn check_binary(opts: &DoctorOptions, min_version: &Version) -> DoctorCheck {
    let current_exe = match &opts.current_exe {
        Some(path) => path.clone(),
        None => match std::env::current_exe() {
            Ok(path) => path,
            Err(err) => {
                return DoctorCheck::new(
                    "binary",
                    DoctorStatus::Fail,
                    None,
                    format!("failed to resolve current executable: {err}"),
                );
            }
        },
    };
    let exe_meta = match fs::metadata(&current_exe) {
        Ok(meta) => meta,
        Err(err) => {
            return DoctorCheck::new(
                "binary",
                DoctorStatus::Fail,
                Some(current_exe.display().to_string()),
                format!("failed to stat current executable: {err}"),
            );
        }
    };

    let usr_local = opts
        .usr_local_bin
        .as_deref()
        .unwrap_or_else(|| Path::new(DEFAULT_USR_LOCAL_BIN));
    let mut status = DoctorStatus::Ok;
    let mut path = Some(current_exe.display().to_string());
    let mut notes = Vec::new();

    if let Some((shadow_status, shadow_msg)) =
        check_usr_local_shadowing(usr_local, &exe_meta, min_version)
    {
        status = status.worst(shadow_status);
        path = Some(usr_local.display().to_string());
        notes.push(shadow_msg);
    }

    if let Some((perm_status, perm_msg)) =
        check_binary_permissions(&current_exe, &exe_meta, opts.effective_uid)
    {
        status = status.worst(perm_status);
        notes.push(perm_msg);
    }

    let message = if notes.is_empty() {
        format!(
            "binary {} is properly protected and not shadowed",
            current_exe.display()
        )
    } else {
        notes.join("; ")
    };
    DoctorCheck::new("binary", status, path, message)
}

fn check_usr_local_shadowing(
    usr_local: &Path,
    exe_meta: &fs::Metadata,
    min_version: &Version,
) -> Option<(DoctorStatus, String)> {
    let meta = fs::metadata(usr_local).ok()?;
    if !meta.file_type().is_file() || !is_executable_meta(&meta) {
        return None;
    }
    if same_file_identity(&meta, exe_meta) {
        return None;
    }
    match probe_binary_version(usr_local) {
        Ok(ver) if ver < *min_version => Some((
            DoctorStatus::Fail,
            format!(
                "outdated binary {} (v{ver} < min_engine_version {min_version}) shadows current binary",
                usr_local.display()
            ),
        )),
        Ok(ver) => Some((
            DoctorStatus::Warn,
            format!(
                "another compatible binary {} (v{ver}) shadows current binary",
                usr_local.display()
            ),
        )),
        Err(err) => Some((
            DoctorStatus::Fail,
            format!(
                "damaged or unresponsive binary {} shadows current binary: {err}",
                usr_local.display()
            ),
        )),
    }
}

fn probe_binary_version(bin: &Path) -> Result<Version, String> {
    let mut child = Command::new(bin)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|err| format!("failed to spawn: {err}"))?;

    let stdout_rx = child.stdout.take().map(spawn_bounded_stdout_reader);
    let deadline = Instant::now() + VERSION_CHECK_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("timed out after 5s".to_owned());
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                thread::sleep(POLL_INTERVAL.min(remaining));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("wait failed: {err}"));
            }
        }
    };
    let bytes = match stdout_rx {
        Some(rx) => {
            let remaining = deadline.saturating_duration_since(Instant::now());
            rx.recv_timeout(remaining)
                .map_err(|_| "timed out reading --version stdout".to_owned())?
        }
        None => Vec::new(),
    };
    if !status.success() {
        return Err(format!("exited with {status}"));
    }
    let text = String::from_utf8_lossy(&bytes);
    let trimmed = text.trim();
    let ver_str = trimmed
        .strip_prefix("quality-guard ")
        .ok_or_else(|| format!("unexpected --version output '{trimmed}'"))?;
    Version::parse(ver_str.trim())
        .map_err(|err| format!("invalid SemVer in --version output '{trimmed}': {err}"))
}

fn spawn_bounded_stdout_reader<R: Read + Send + 'static>(mut reader: R) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buf = Vec::new();
        let mut handle = (&mut reader).take(MAX_VERSION_STDOUT_BYTES as u64);
        let _ = handle.read_to_end(&mut buf);
        let _ = tx.send(buf);
    });
    rx
}

fn check_binary_permissions(
    exe_path: &Path,
    exe_meta: &fs::Metadata,
    override_uid: Option<u32>,
) -> Option<(DoctorStatus, String)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let mode = exe_meta.permissions().mode();
        if (mode & 0o022) != 0 {
            return Some((
                DoctorStatus::Warn,
                format!(
                    "binary {} is group/world-writable (mode {:04o}); recommend root:root 0755",
                    exe_path.display(),
                    mode & 0o777
                ),
            ));
        }
        let Some(euid) = override_uid.or_else(detect_effective_uid) else {
            return Some((
                DoctorStatus::Warn,
                "could not determine effective UID to verify binary ownership".to_owned(),
            ));
        };
        let file_uid = exe_meta.uid();
        if euid != 0 && file_uid == euid {
            return Some((
                DoctorStatus::Warn,
                format!(
                    "binary {} is owned by current non-root UID {euid}; install as root:root 0755 in /usr/local/bin",
                    exe_path.display()
                ),
            ));
        }
        if euid == 0 && file_uid != 0 {
            return Some((
                DoctorStatus::Warn,
                format!(
                    "binary {} is owned by non-root UID {file_uid} while running as root",
                    exe_path.display()
                ),
            ));
        }
        if let Some(parent) = exe_path.parent() {
            let parent_meta = match fs::metadata(parent) {
                Ok(m) => m,
                Err(err) => {
                    return Some((
                        DoctorStatus::Warn,
                        format!(
                            "could not stat parent directory {} to verify permissions: {err}",
                            parent.display()
                        ),
                    ));
                }
            };
            let parent_mode = parent_meta.permissions().mode();
            let parent_uid = parent_meta.uid();
            let writable_by_non_root = (parent_mode & 0o022) != 0
                || (euid != 0 && parent_uid == euid)
                || (euid == 0 && parent_uid != 0);
            if writable_by_non_root {
                return Some((
                    DoctorStatus::Warn,
                    format!(
                        "parent directory {} is writable or owned by current user; install binary in a root-owned 0755 directory",
                        parent.display()
                    ),
                ));
            }
        }
        None
    }
    #[cfg(not(unix))]
    {
        let _ = (exe_path, exe_meta, override_uid);
        None
    }
}

#[cfg(unix)]
fn detect_effective_uid() -> Option<u32> {
    use std::os::unix::fs::MetadataExt as _;
    if let Ok(meta) = fs::metadata("/proc/self") {
        return Some(meta.uid());
    }
    let out = Command::new("id").arg("-u").output().ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8(out.stdout)
        .ok()?
        .trim()
        .parse::<u32>()
        .ok()
}

fn is_group_or_world_writable(meta: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        (meta.permissions().mode() & 0o022) != 0
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        false
    }
}

fn load_project_config(repo_root: &Path) -> Result<ProjectConfig, String> {
    let (_, bytes) = read_repo_diag_file(repo_root, CONFIG_REL)?;
    let raw = String::from_utf8(bytes)
        .map_err(|err| format!("{CONFIG_REL} is not valid UTF-8: {err}"))?;
    parse_json_no_duplicates(&raw).map_err(|err| format!("invalid {CONFIG_REL}: {err}"))
}

fn check_config(
    repo_root: &Path,
    embedded: &EmbeddedPolicies,
) -> (DoctorCheck, Option<ProjectConfig>) {
    let cfg = match load_project_config(repo_root) {
        Ok(c) => c,
        Err(err) => {
            return (
                DoctorCheck::new(
                    "config",
                    DoctorStatus::Fail,
                    Some(CONFIG_REL.to_owned()),
                    err,
                ),
                None,
            );
        }
    };
    if let Err(err) = validate_project_config(&cfg, embedded, env!("CARGO_PKG_VERSION")) {
        return (
            DoctorCheck::new(
                "config",
                DoctorStatus::Fail,
                Some(CONFIG_REL.to_owned()),
                err.to_string(),
            ),
            None,
        );
    }

    let check_cmd = select_check_command(&cfg.proof_of_done.check_cmd_patterns);
    if let Some((script_rel, requires_exec)) = extract_local_check_script(check_cmd)
        && let Some(script_check) = verify_local_check_script(repo_root, &script_rel, requires_exec)
    {
        return (script_check, Some(cfg));
    }

    (
        DoctorCheck::new(
            "config",
            DoctorStatus::Ok,
            Some(CONFIG_REL.to_owned()),
            format!("{CONFIG_REL} and check command '{check_cmd}' are valid"),
        ),
        Some(cfg),
    )
}

fn is_posix_env_assignment(token: &str) -> bool {
    let Some((name, _)) = token.split_once('=') else {
        return false;
    };
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn tokenize_simple_shell(cmd: &str) -> Option<Vec<String>> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut chars = cmd.chars().peekable();
    let mut quote: Option<char> = None;

    while let Some(ch) = chars.next() {
        match quote {
            Some('\'') => {
                if ch == '\'' {
                    quote = None;
                } else {
                    cur.push(ch);
                }
            }
            Some('"') => {
                if ch == '"' {
                    quote = None;
                } else if ch == '\\' {
                    if let Some(&next) = chars.peek()
                        && matches!(next, '"' | '\\' | '$' | '`')
                    {
                        cur.push(chars.next()?);
                    } else {
                        cur.push(ch);
                    }
                } else {
                    cur.push(ch);
                }
            }
            Some(_) => return None,
            None => match ch {
                '\'' | '"' => {
                    quote = Some(ch);
                    in_token = true;
                }
                '\\' => {
                    cur.push(chars.next()?);
                    in_token = true;
                }
                c if c.is_whitespace() => {
                    if in_token {
                        tokens.push(std::mem::take(&mut cur));
                        in_token = false;
                    }
                }
                _ => {
                    cur.push(ch);
                    in_token = true;
                }
            },
        }
    }
    if quote.is_some() {
        return None;
    }
    if in_token {
        tokens.push(cur);
    }
    Some(tokens)
}

fn skip_shell_script_flags(tokens: &[String]) -> Option<&str> {
    let mut idx = 0;
    while let Some(tok) = tokens.get(idx) {
        if tok == "--" {
            idx += 1;
            break;
        }
        if (tok.starts_with('-') || tok.starts_with('+')) && !tok.starts_with("--") && tok.len() > 1
        {
            let is_minus = tok.starts_with('-');
            let flags = &tok[1..];
            if is_minus && (flags.contains('c') || flags.contains('s')) {
                return None;
            }
            let mut takes_arg = false;
            let mut chars = flags.chars().peekable();
            while let Some(c) = chars.next() {
                if matches!(c, 'o' | 'O') && chars.peek().is_none() {
                    takes_arg = true;
                } else if !matches!(
                    c,
                    'e' | 'u' | 'x' | 'f' | 'v' | 'a' | 'h' | 'm' | 'n' | 'B' | 'H' | 'P'
                ) {
                    return None;
                }
            }
            if takes_arg {
                tokens.get(idx + 1)?;
                idx += 2;
            } else {
                idx += 1;
            }
            continue;
        }
        break;
    }
    tokens.get(idx).map(String::as_str)
}

fn skip_env_flags_and_assignments(tokens: &[String], idx: &mut usize) -> Option<()> {
    while let Some(tok) = tokens.get(*idx) {
        if tok == "--" {
            *idx += 1;
            break;
        }
        if is_posix_env_assignment(tok)
            || matches!(
                tok.as_str(),
                "-i" | "-0" | "--ignore-environment" | "--null"
            )
            || tok.starts_with("--unset=")
            || tok.starts_with("--chdir=")
        {
            *idx += 1;
        } else if matches!(tok.as_str(), "-u" | "-C" | "--unset" | "--chdir") {
            tokens.get(*idx + 1)?;
            *idx += 2;
        } else if tok.starts_with('-') {
            return None;
        } else {
            break;
        }
    }
    Some(())
}

fn extract_local_check_script(cmd: &str) -> Option<(String, bool)> {
    let tokens = tokenize_simple_shell(cmd)?;
    let mut idx = 0;
    while tokens
        .get(idx)
        .is_some_and(|tok| is_posix_env_assignment(tok))
    {
        idx += 1;
    }
    if tokens
        .get(idx)
        .is_some_and(|tok| matches!(tok.as_str(), "env" | "/usr/bin/env"))
    {
        idx += 1;
        skip_env_flags_and_assignments(&tokens, &mut idx)?;
    }
    let first = tokens.get(idx)?.as_str();
    if let Some(rel) = first.strip_prefix("./") {
        return (!rel.is_empty()).then(|| (rel.to_owned(), true));
    }
    if first.contains('/') && !first.starts_with('/') && !first.contains('=') {
        return Some((first.to_owned(), true));
    }
    if !matches!(first, "sh" | "/bin/sh" | "bash" | "/bin/bash") {
        return None;
    }
    let script_tok = skip_shell_script_flags(tokens.get(idx + 1..)?)?;
    if script_tok.starts_with('-') || script_tok.starts_with('/') {
        return None;
    }
    let clean = script_tok.strip_prefix("./").unwrap_or(script_tok);
    (!clean.is_empty()).then(|| (clean.to_owned(), false))
}

fn verify_local_check_script(
    repo_root: &Path,
    script_rel: &str,
    requires_exec: bool,
) -> Option<DoctorCheck> {
    let (meta, bytes) = match read_repo_diag_file(repo_root, script_rel) {
        Ok(pair) => pair,
        Err(err) => {
            return Some(DoctorCheck::new(
                "config",
                DoctorStatus::Fail,
                Some(script_rel.to_owned()),
                format!("configured check script '{script_rel}' failed validation: {err}"),
            ));
        }
    };
    if requires_exec && !is_executable_meta(&meta) {
        return Some(DoctorCheck::new(
            "config",
            DoctorStatus::Fail,
            Some(script_rel.to_owned()),
            format!("configured check script '{script_rel}' is not executable"),
        ));
    }
    let content = String::from_utf8_lossy(&bytes);
    if content.contains(init::PLACEHOLDER_CHECK_MARKER) {
        return Some(DoctorCheck::new(
            "config",
            DoctorStatus::Warn,
            Some(script_rel.to_owned()),
            format!(
                "check script '{script_rel}' contains placeholder stub ({}); replace with real project checks",
                init::PLACEHOLDER_CHECK_MARKER
            ),
        ));
    }
    None
}

fn check_shim(repo_root: &Path) -> DoctorCheck {
    let (meta, bytes) = match read_repo_diag_file(repo_root, SHIM_REL) {
        Ok(pair) => pair,
        Err(err) => {
            return DoctorCheck::new("shim", DoctorStatus::Fail, Some(SHIM_REL.to_owned()), err);
        }
    };
    if !is_executable_meta(&meta) {
        return DoctorCheck::new(
            "shim",
            DoctorStatus::Fail,
            Some(SHIM_REL.to_owned()),
            format!("{SHIM_REL} is not executable (expected mode 0755)"),
        );
    }
    let src = match String::from_utf8(bytes) {
        Ok(s) => s,
        Err(err) => {
            return DoctorCheck::new(
                "shim",
                DoctorStatus::Fail,
                Some(SHIM_REL.to_owned()),
                format!("{SHIM_REL} is not valid UTF-8: {err}"),
            );
        }
    };
    if !src.starts_with("#!/bin/sh\n") {
        return DoctorCheck::new(
            "shim",
            DoctorStatus::Fail,
            Some(SHIM_REL.to_owned()),
            format!("{SHIM_REL} must start with POSIX shebang '#!/bin/sh'"),
        );
    }
    if let Err(err) = audit_posix_shim_script(&src) {
        return DoctorCheck::new(
            "shim",
            DoctorStatus::Fail,
            Some(SHIM_REL.to_owned()),
            format!("{SHIM_REL} failed POSIX/offline AST audit: {err}"),
        );
    }
    let mut warnings = Vec::new();
    if is_group_or_world_writable(&meta) {
        warnings.push(format!(
            "{SHIM_REL} is group/world-writable; recommend mode 0755"
        ));
    }
    if src != init::RUN_HOOK_SH_TEMPLATE {
        warnings.push(format!(
            "{SHIM_REL} passed POSIX AST audit but differs from canonical template; run `quality-guard init` to refresh"
        ));
    }
    if !warnings.is_empty() {
        return DoctorCheck::new(
            "shim",
            DoctorStatus::Warn,
            Some(SHIM_REL.to_owned()),
            warnings.join("; "),
        );
    }
    DoctorCheck::new(
        "shim",
        DoctorStatus::Ok,
        Some(SHIM_REL.to_owned()),
        format!("{SHIM_REL} matches canonical template and passed POSIX AST audit"),
    )
}

fn check_codeowners(repo_root: &Path, forge: crate::policy::Forge) -> DoctorCheck {
    let rel = resolve_codeowners_path(repo_root, forge);
    let target = repo_root.join(rel);
    if let Err(err) = verify_no_symlink_ancestors(repo_root, &target) {
        return DoctorCheck::new("codeowners", DoctorStatus::Fail, Some(rel.to_owned()), err);
    }
    let meta = match fs::symlink_metadata(&target) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return DoctorCheck::new(
                "codeowners",
                DoctorStatus::Warn,
                Some(rel.to_owned()),
                format!("{rel} is missing; run `quality-guard init --codeowners @org/team`"),
            );
        }
        Err(err) => {
            return DoctorCheck::new(
                "codeowners",
                DoctorStatus::Fail,
                Some(rel.to_owned()),
                format!("failed to stat {rel}: {err}"),
            );
        }
    };
    let bytes = match read_verified_regular_bytes(&target, &meta, MAX_DIAG_FILE_BYTES, rel) {
        Ok(b) => b,
        Err(err) => {
            return DoctorCheck::new(
                "codeowners",
                DoctorStatus::Fail,
                Some(rel.to_owned()),
                err.to_string(),
            );
        }
    };
    let text = String::from_utf8_lossy(&bytes);
    if text.contains(PLACEHOLDER_OWNER) {
        return DoctorCheck::new(
            "codeowners",
            DoctorStatus::Warn,
            Some(rel.to_owned()),
            format!(
                "{rel} still contains placeholder {PLACEHOLDER_OWNER}; run `quality-guard init --codeowners @org/team`"
            ),
        );
    }
    DoctorCheck::new(
        "codeowners",
        DoctorStatus::Ok,
        Some(rel.to_owned()),
        format!("{rel} is configured without placeholder owners"),
    )
}

fn check_claude_managed_flags(repo_root: &Path, opts: &DoctorOptions) -> DoctorCheck {
    let has_project_claude = path_exists_no_follow(&repo_root.join(CLAUDE_SETTINGS_REL));
    let candidate_paths = collect_claude_settings_paths(repo_root, opts);

    let mut worst_status = DoctorStatus::Ok;
    let mut flagged_path: Option<String> = None;
    let mut notes = Vec::new();

    for path in candidate_paths {
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => {
                worst_status = worst_status.worst(DoctorStatus::Warn);
                flagged_path.get_or_insert_with(|| path.display().to_string());
                notes.push(format!("cannot stat {}: {err}", path.display()));
                continue;
            }
        };
        let label = path.display().to_string();
        let bytes = match read_verified_regular_bytes(&path, &meta, MAX_DIAG_FILE_BYTES, &label) {
            Ok(b) => b,
            Err(err) => {
                worst_status = worst_status.worst(DoctorStatus::Warn);
                flagged_path.get_or_insert(label);
                notes.push(err.to_string());
                continue;
            }
        };
        let val = match std::str::from_utf8(&bytes)
            .map_err(|err| format!("invalid UTF-8: {err}"))
            .and_then(parse_json_value_no_duplicates)
        {
            Ok(v) => v,
            Err(err) => {
                worst_status = worst_status.worst(DoctorStatus::Warn);
                flagged_path.get_or_insert(label.clone());
                notes.push(format!("invalid JSON in {label}: {err}"));
                continue;
            }
        };
        if let Some(flag_name) = find_blocking_claude_flag(&val) {
            let severity = if has_project_claude {
                DoctorStatus::Fail
            } else {
                DoctorStatus::Warn
            };
            worst_status = worst_status.worst(severity);
            flagged_path = Some(label.clone());
            notes.push(format!(
                "{label} sets {flag_name}=true which disables repository Claude hooks"
            ));
        }
    }

    let message = if notes.is_empty() {
        "no blocking Claude managed/user hook flags detected".to_owned()
    } else {
        notes.join("; ")
    };
    DoctorCheck::new("claude_managed_flags", worst_status, flagged_path, message)
}

fn collect_claude_settings_paths(repo_root: &Path, opts: &DoctorOptions) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = match &opts.claude_managed_paths {
        Some(custom) => custom.clone(),
        None => DEFAULT_CLAUDE_MANAGED_PATHS
            .iter()
            .map(PathBuf::from)
            .collect(),
    };
    let home = opts.home_dir.clone().or_else(|| {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    });
    if let Some(home_dir) = home {
        paths.push(home_dir.join(".claude/settings.json"));
        paths.push(home_dir.join(".claude.json"));
    }
    paths.push(repo_root.join(CLAUDE_SETTINGS_REL));
    paths.push(repo_root.join(".claude/settings.local.json"));
    paths
}

fn find_blocking_claude_flag(val: &Value) -> Option<&'static str> {
    let obj = val.as_object()?;
    if obj.get("allowManagedHooksOnly").and_then(Value::as_bool) == Some(true) {
        return Some("allowManagedHooksOnly");
    }
    if obj.get("disableAllHooks").and_then(Value::as_bool) == Some(true) {
        return Some("disableAllHooks");
    }
    None
}

fn check_client_hooks(
    repo_root: &Path,
    cfg: Option<&ProjectConfig>,
    embedded: &EmbeddedPolicies,
) -> DoctorCheck {
    let has_agy = path_exists_no_follow(&repo_root.join(AGY_HOOKS_REL));
    let has_claude = path_exists_no_follow(&repo_root.join(CLAUDE_SETTINGS_REL));
    let has_opencode = path_exists_no_follow(&repo_root.join(OPENCODE_PLUGIN_REL));

    if !has_agy && !has_claude && !has_opencode {
        return DoctorCheck::new(
            "client_hooks",
            DoctorStatus::Warn,
            None,
            "no AI client hook configurations found (.agents/hooks.json, .claude/settings.json, or .opencode/plugins/quality-gate.ts); run `quality-guard init --clients agy,claude,opencode` to configure them",
        );
    }

    let perimeter = cfg.map_or(PerimeterPreset::Off, |item| item.perimeter);
    let stop_required = cfg.map_or(ProofOfDoneMode::Off, |item| {
        item.proof_of_done.effective_mode()
    }) != ProofOfDoneMode::Off;
    let mut status = DoctorStatus::Ok;
    let mut first_issue_path: Option<String> = None;
    let mut messages = Vec::new();

    if has_agy {
        let (st, msg) = verify_agy_hooks(repo_root, stop_required);
        record_client_result(
            AGY_HOOKS_REL,
            st,
            msg,
            &mut status,
            &mut first_issue_path,
            &mut messages,
        );
    }
    if has_claude {
        let (st, msg) = verify_claude_hooks(repo_root, embedded, perimeter, stop_required);
        record_client_result(
            CLAUDE_SETTINGS_REL,
            st,
            msg,
            &mut status,
            &mut first_issue_path,
            &mut messages,
        );
    }
    if has_opencode {
        let (st, msg) = verify_opencode_plugin(repo_root);
        record_client_result(
            OPENCODE_PLUGIN_REL,
            st,
            msg,
            &mut status,
            &mut first_issue_path,
            &mut messages,
        );
    }

    let summary = if messages.is_empty() {
        "configured client hooks are valid".to_owned()
    } else {
        messages.join("; ")
    };
    DoctorCheck::new("client_hooks", status, first_issue_path, summary)
}

fn record_client_result(
    rel: &str,
    st: DoctorStatus,
    msg: Option<String>,
    overall: &mut DoctorStatus,
    issue_path: &mut Option<String>,
    messages: &mut Vec<String>,
) {
    *overall = overall.worst(st);
    if let Some(text) = msg {
        if st != DoctorStatus::Ok && issue_path.is_none() {
            *issue_path = Some(rel.to_owned());
        }
        messages.push(format!("{rel}: {text}"));
    }
}

fn read_strict_json_object(
    repo_root: &Path,
    rel: &str,
) -> Result<serde_json::Map<String, Value>, String> {
    let (_, bytes) = read_repo_diag_file(repo_root, rel)?;
    let raw = String::from_utf8(bytes).map_err(|err| format!("invalid UTF-8: {err}"))?;
    let val = parse_json_value_no_duplicates(&raw)?;
    match val {
        Value::Object(map) => Ok(map),
        _ => Err("top-level value must be a JSON object".to_owned()),
    }
}

fn parse_hook_command_parts(cmd: &str) -> Option<(&str, Vec<&str>)> {
    if cmd.chars().any(|ch| {
        matches!(
            ch,
            ';' | '|' | '&' | '>' | '<' | '`' | '$' | '(' | ')' | '\n' | '\r' | '\\'
        )
    }) {
        return None;
    }
    let mut tokens = cmd.split_whitespace().map(strip_quotes);
    let first = tokens.next()?;
    let script = match first {
        "sh" | "/bin/sh" | "bash" | "/bin/bash" => tokens.next()?,
        "env" | "/usr/bin/env" => match tokens.next()? {
            "sh" | "bash" => tokens.next()?,
            other => other,
        },
        other => other,
    };
    Some((script, tokens.collect()))
}

fn validate_hook_args(args: &[&str], expected_client: &str) -> bool {
    let mut seen_client = false;
    let mut seen_scope = false;
    let mut idx = 0;

    while let Some(&arg) = args.get(idx) {
        if arg == "--client" {
            let Some(&val) = args.get(idx + 1) else {
                return false;
            };
            if seen_client || val != expected_client {
                return false;
            }
            seen_client = true;
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--client=") {
            if seen_client || val != expected_client {
                return false;
            }
            seen_client = true;
            idx += 1;
        } else if arg == "--scope" {
            let Some(&val) = args.get(idx + 1) else {
                return false;
            };
            if seen_scope || val != "repo" {
                return false;
            }
            seen_scope = true;
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--scope=") {
            if seen_scope || val != "repo" {
                return false;
            }
            seen_scope = true;
            idx += 1;
        } else {
            return false;
        }
    }
    seen_client
}

fn is_valid_agy_hook_entry(hook: &Value) -> bool {
    if hook.get("type").and_then(Value::as_str) != Some("command") {
        return false;
    }
    let Some(cmd) = hook.get("command").and_then(Value::as_str) else {
        return false;
    };
    let Some((script, args)) = parse_hook_command_parts(cmd) else {
        return false;
    };
    script == AGY_SHIM_PATH && validate_hook_args(&args, "agy")
}

fn is_valid_claude_hook_entry(hook: &Value) -> bool {
    if hook.get("type").and_then(Value::as_str) != Some("command") {
        return false;
    }
    let Some(cmd) = hook.get("command").and_then(Value::as_str) else {
        return false;
    };
    let Some((script, args)) = parse_hook_command_parts(cmd) else {
        return false;
    };
    matches!(
        script,
        ".quality-gate/run-hook.sh" | "./.quality-gate/run-hook.sh"
    ) && validate_hook_args(&args, "claude")
}

fn verify_agy_hooks(repo_root: &Path, stop_required: bool) -> (DoctorStatus, Option<String>) {
    let map = match read_strict_json_object(repo_root, AGY_HOOKS_REL) {
        Ok(m) => m,
        Err(err) => return (DoctorStatus::Fail, Some(err)),
    };

    if let Some(hooks_val) = map.get("hooks")
        && json_contains_substring(hooks_val, "run-hook.sh")
    {
        return (
            DoctorStatus::Fail,
            Some("erroneous top-level 'hooks' key references run-hook.sh (must use named group 'quality-gate')".to_owned()),
        );
    }
    if map.values().any(json_has_broken_agy_shim_path) {
        return (
            DoctorStatus::Fail,
            Some(
                "broken relative shim path in hooks (must be '../.quality-gate/run-hook.sh')"
                    .to_owned(),
            ),
        );
    }

    let Some(qg_obj) = map.get("quality-gate").and_then(Value::as_object) else {
        return (
            DoctorStatus::Fail,
            Some("missing top-level named group 'quality-gate'".to_owned()),
        );
    };

    if let Err(msg) = validate_agy_pre_tool_use(qg_obj) {
        return (DoctorStatus::Fail, Some(msg));
    }
    if let Err(msg) = validate_agy_stop(qg_obj, stop_required) {
        return (DoctorStatus::Fail, Some(msg));
    }
    (DoctorStatus::Ok, None)
}

fn validate_agy_pre_tool_use(qg_obj: &serde_json::Map<String, Value>) -> Result<(), String> {
    let Some(arr) = qg_obj.get("PreToolUse").and_then(Value::as_array) else {
        return Err("missing 'PreToolUse' array in 'quality-gate' group".to_owned());
    };
    let mut found_valid = false;
    for entry in arr {
        let Some(hooks) = entry.get("hooks").and_then(Value::as_array) else {
            if json_contains_substring(entry, "run-hook.sh") {
                return Err(
                    "malformed PreToolUse entry referencing run-hook.sh in 'quality-gate' group"
                        .to_owned(),
                );
            }
            continue;
        };
        for hook in hooks {
            if json_contains_substring(hook, "run-hook.sh") && !is_valid_agy_hook_entry(hook) {
                return Err(
                    "invalid run-hook.sh entry in quality-gate.PreToolUse (must use type 'command', '../.quality-gate/run-hook.sh', '--client agy', and repo scope)"
                        .to_owned(),
                );
            }
        }
        let matcher_ok = entry.get("matcher").and_then(Value::as_str) == Some("*");
        if matcher_ok && hooks.iter().any(is_valid_agy_hook_entry) {
            found_valid = true;
        }
    }
    if !found_valid {
        return Err(
            "missing valid PreToolUse entry with matcher '*', type 'command', '../.quality-gate/run-hook.sh', and '--client agy'"
                .to_owned(),
        );
    }
    Ok(())
}

fn validate_agy_stop(
    qg_obj: &serde_json::Map<String, Value>,
    required: bool,
) -> Result<(), String> {
    let arr = match qg_obj.get("Stop") {
        None => {
            if required {
                return Err("missing flat 'Stop' array in 'quality-gate' group".to_owned());
            }
            return Ok(());
        }
        Some(val) => match val.as_array() {
            Some(items) => items,
            None => return Err("quality-gate.Stop must be an array".to_owned()),
        },
    };
    let mut found_cmd = false;
    for entry in arr {
        if !json_contains_substring(entry, "run-hook.sh") {
            continue;
        }
        if !is_valid_agy_hook_entry(entry) {
            return Err(
                "invalid run-hook.sh entry in quality-gate.Stop (must use type 'command', '../.quality-gate/run-hook.sh', '--client agy', and repo scope)"
                    .to_owned(),
            );
        }
        if required {
            let timeout_ok = entry
                .get("timeout")
                .and_then(Value::as_f64)
                .is_some_and(|t| t > 120.0);
            if !timeout_ok {
                return Err("Stop hook timeout must be strictly > 120 seconds".to_owned());
            }
        }
        found_cmd = true;
    }
    if required && !found_cmd {
        return Err(
            "missing flat Stop hook with type 'command', '../.quality-gate/run-hook.sh', '--client agy', and timeout > 120"
                .to_owned(),
        );
    }
    Ok(())
}

fn json_has_broken_agy_shim_path(val: &Value) -> bool {
    match val {
        Value::String(s) => s.split_whitespace().any(|tok| {
            let clean = strip_quotes(tok);
            clean.contains(".quality-gate/")
                && clean.contains("run-hook.sh")
                && clean != AGY_SHIM_PATH
        }),
        Value::Array(items) => items.iter().any(json_has_broken_agy_shim_path),
        Value::Object(map) => map.values().any(json_has_broken_agy_shim_path),
        _ => false,
    }
}

fn json_contains_substring(val: &Value, needle: &str) -> bool {
    match val {
        Value::String(s) => s.contains(needle),
        Value::Array(items) => items
            .iter()
            .any(|item| json_contains_substring(item, needle)),
        Value::Object(map) => map.values().any(|v| json_contains_substring(v, needle)),
        _ => false,
    }
}

fn validate_claude_event_entries(
    event: &str,
    entries: &[Value],
    require_wildcard_matcher: bool,
    check_long_timeout: bool,
) -> Result<bool, String> {
    let mut found_valid = false;
    for entry in entries {
        let Some(hooks) = entry.get("hooks").and_then(Value::as_array) else {
            if json_contains_substring(entry, "run-hook.sh") {
                return Err(format!(
                    "malformed hooks.{event} entry referencing run-hook.sh"
                ));
            }
            continue;
        };
        for hook in hooks {
            if !json_contains_substring(hook, "run-hook.sh") {
                continue;
            }
            if !is_valid_claude_hook_entry(hook) {
                return Err(format!(
                    "invalid run-hook.sh entry in hooks.{event} (must use type 'command', './.quality-gate/run-hook.sh', '--client claude', and repo scope)"
                ));
            }
            if check_long_timeout
                && !hook
                    .get("timeout")
                    .and_then(Value::as_f64)
                    .is_some_and(|t| t > 120.0)
            {
                return Err(format!(
                    "hooks.{event} timeout must be set and strictly > 120 seconds"
                ));
            }
        }
        let has_valid_hook = hooks.iter().any(is_valid_claude_hook_entry);
        let matcher_ok =
            !require_wildcard_matcher || entry.get("matcher").and_then(Value::as_str) == Some("*");
        if has_valid_hook && !matcher_ok {
            return Err(format!(
                "hooks.{event} run-hook.sh entry must use matcher '*'"
            ));
        }
        if matcher_ok && has_valid_hook {
            found_valid = true;
        }
    }
    Ok(found_valid)
}

fn verify_claude_hooks(
    repo_root: &Path,
    embedded: &EmbeddedPolicies,
    perimeter: PerimeterPreset,
    stop_required: bool,
) -> (DoctorStatus, Option<String>) {
    let map = match read_strict_json_object(repo_root, CLAUDE_SETTINGS_REL) {
        Ok(m) => m,
        Err(err) => return (DoctorStatus::Fail, Some(err)),
    };
    let Some(hooks_obj) = map.get("hooks").and_then(Value::as_object) else {
        return (
            DoctorStatus::Fail,
            Some("missing 'hooks' object".to_owned()),
        );
    };
    let mut has_pre_tool_use = false;
    let mut has_stop = false;
    let mut has_config_change = false;
    let mut has_task_completed = false;
    for (event, val) in hooks_obj {
        let require_wildcard = matches!(event.as_str(), "PreToolUse" | "PostToolUse");
        let check_long_timeout =
            stop_required && matches!(event.as_str(), "Stop" | "TaskCompleted");
        let Some(entries) = val.as_array() else {
            let is_managed = matches!(
                event.as_str(),
                "PreToolUse" | "ConfigChange" | "Stop" | "TaskCompleted" | "PostToolUse"
            );
            if is_managed || json_contains_substring(val, "run-hook.sh") {
                return (
                    DoctorStatus::Fail,
                    Some(format!("hooks.{event} must be an array")),
                );
            }
            continue;
        };
        match validate_claude_event_entries(event, entries, require_wildcard, check_long_timeout) {
            Ok(found) => match event.as_str() {
                "PreToolUse" => has_pre_tool_use = found,
                "Stop" => has_stop = found,
                "ConfigChange" => has_config_change = found,
                "TaskCompleted" => has_task_completed = found,
                _ => {}
            },
            Err(msg) => return (DoctorStatus::Fail, Some(msg)),
        }
    }
    if !has_pre_tool_use {
        return (
            DoctorStatus::Fail,
            Some(
                "missing valid hooks.PreToolUse entry with matcher '*', type 'command', './.quality-gate/run-hook.sh', and '--client claude'"
                    .to_owned(),
            ),
        );
    }
    if stop_required && !has_stop {
        return (
            DoctorStatus::Fail,
            Some(
                "missing valid hooks.Stop entry with type 'command', './.quality-gate/run-hook.sh', and '--client claude'"
                    .to_owned(),
            ),
        );
    }
    if let Err(msg) = validate_claude_permissions_shape(&map) {
        return (DoctorStatus::Fail, Some(msg));
    }
    let warnings = collect_claude_hook_warnings(
        &map,
        embedded,
        perimeter,
        stop_required,
        has_config_change,
        has_task_completed,
    );
    if !warnings.is_empty() {
        return (DoctorStatus::Warn, Some(warnings.join("; ")));
    }
    (DoctorStatus::Ok, None)
}

fn validate_claude_permissions_shape(map: &serde_json::Map<String, Value>) -> Result<(), String> {
    let Some(perms_val) = map.get("permissions") else {
        return Ok(());
    };
    let Some(perms) = perms_val.as_object() else {
        return Err("permissions must be a JSON object".to_owned());
    };
    if let Some(deny_val) = perms.get("deny") {
        let Some(deny) = deny_val.as_array() else {
            return Err("permissions.deny must be an array of strings".to_owned());
        };
        if deny.iter().any(|entry| !entry.is_string()) {
            return Err("permissions.deny entries must all be strings".to_owned());
        }
    }
    Ok(())
}

fn collect_claude_hook_warnings(
    map: &serde_json::Map<String, Value>,
    embedded: &EmbeddedPolicies,
    perimeter: PerimeterPreset,
    stop_required: bool,
    has_config_change: bool,
    has_task_completed: bool,
) -> Vec<String> {
    let mut warnings = Vec::new();
    if !has_config_change {
        warnings.push("missing recommended hooks.ConfigChange entry".to_owned());
    }
    if stop_required && !has_task_completed {
        warnings.push("missing recommended hooks.TaskCompleted entry".to_owned());
    }
    let deny = map
        .get("permissions")
        .and_then(|p| p.get("deny"))
        .and_then(Value::as_array);
    if deny.is_some_and(|rules| {
        rules
            .iter()
            .filter_map(Value::as_str)
            .any(|rule| rule.starts_with("Write("))
    }) {
        warnings.push(
            "permissions.deny contains deprecated Write(...) rule; use Edit(/...)".to_owned(),
        );
    }
    let rules = claude_edit_rule_sets(embedded, perimeter);
    let edit_rules: Vec<&str> = deny
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|rule| rule.starts_with("Edit(/"))
        .collect();
    let missing: Vec<&str> = rules
        .desired
        .iter()
        .map(String::as_str)
        .filter(|rule| !edit_rules.contains(rule))
        .collect();
    let stale: Vec<&str> = rules
        .retired
        .iter()
        .map(String::as_str)
        .filter(|rule| edit_rules.contains(rule))
        .collect();
    if !missing.is_empty() || !stale.is_empty() {
        warnings.push(format!(
            "permissions.deny Edit(/...) rules are incomplete or stale (missing={}, stale={}); run `quality-guard upgrade`",
            missing.len(),
            stale.len()
        ));
    }
    warnings
}

fn verify_opencode_plugin(repo_root: &Path) -> (DoctorStatus, Option<String>) {
    let (_, bytes) = match read_repo_diag_file(repo_root, OPENCODE_PLUGIN_REL) {
        Ok(pair) => pair,
        Err(err) => return (DoctorStatus::Fail, Some(err)),
    };
    let Ok(src) = String::from_utf8(bytes) else {
        return (
            DoctorStatus::Fail,
            Some("not valid UTF-8; run `quality-guard upgrade` to refresh".to_owned()),
        );
    };
    if src.trim().is_empty() {
        return (
            DoctorStatus::Fail,
            Some("plugin file is empty; run `quality-guard upgrade` to refresh".to_owned()),
        );
    }
    if src != init::OPENCODE_PLUGIN_TEMPLATE {
        return (
            DoctorStatus::Fail,
            Some(
                "plugin differs from canonical OpenCode v2 template; run `quality-guard upgrade` to refresh"
                    .to_owned(),
            ),
        );
    }
    (DoctorStatus::Ok, None)
}

fn check_git_hooks(repo_root: &Path, files: &[String]) -> DoctorCheck {
    let hooks_path = match read_effective_hooks_path(repo_root) {
        Ok(val) => val,
        Err(err) => {
            return DoctorCheck::new("git_hooks", DoctorStatus::Fail, None, err);
        }
    };
    if let Some(raw) = hooks_path.as_deref() {
        let norm = normalize_hooks_path(raw);
        if norm.is_empty() {
            return DoctorCheck::new(
                "git_hooks",
                DoctorStatus::Warn,
                None,
                "core.hooksPath is empty, which disables git hooks",
            );
        }
        if norm == "/dev/null" {
            return DoctorCheck::new(
                "git_hooks",
                DoctorStatus::Warn,
                Some(raw.to_owned()),
                "core.hooksPath=/dev/null disables all git hooks",
            );
        }
        if is_repo_githooks_path(raw) {
            return verify_githooks_scripts(repo_root, true);
        }
    }
    if let Some(mgr) = detect_external_hook_manager(files) {
        return DoctorCheck::new(
            "git_hooks",
            DoctorStatus::Ok,
            None,
            format!("external git hook manager ({mgr}) detected"),
        );
    }
    if let Some(custom_path) = hooks_path {
        return DoctorCheck::new(
            "git_hooks",
            DoctorStatus::Ok,
            Some(custom_path.clone()),
            format!("custom core.hooksPath '{custom_path}' is configured"),
        );
    }
    if path_exists_no_follow(&repo_root.join(".githooks/pre-commit"))
        || path_exists_no_follow(&repo_root.join(".githooks/commit-msg"))
    {
        let check = verify_githooks_scripts(repo_root, false);
        if check.status == DoctorStatus::Fail {
            return check;
        }
        return DoctorCheck::new(
            "git_hooks",
            DoctorStatus::Warn,
            Some(".githooks".to_owned()),
            ".githooks scripts exist but git core.hooksPath is not set to .githooks",
        );
    }
    DoctorCheck::new(
        "git_hooks",
        DoctorStatus::Warn,
        None,
        "git hooks are not configured; run `quality-guard init`",
    )
}

fn strip_shell_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut brace_depth: usize = 0;
    let mut prev: Option<char> = None;
    let mut chars = line.char_indices().peekable();
    while let Some((idx, ch)) = chars.next() {
        if escaped {
            escaped = false;
            prev = Some(ch);
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            prev = Some(ch);
            continue;
        }
        if ch == '\\' {
            escaped = true;
            prev = Some(ch);
            continue;
        }
        if in_double {
            if ch == '"' {
                in_double = false;
            }
            prev = Some(ch);
            continue;
        }
        match ch {
            '\'' => in_single = true,
            '"' => in_double = true,
            '$' if chars.peek().is_some_and(|&(_, next)| next == '{') => {
                let _ = chars.next();
                brace_depth = brace_depth.saturating_add(1);
                prev = Some('{');
                continue;
            }
            '}' if brace_depth > 0 => brace_depth -= 1,
            '#' if brace_depth == 0
                && prev.is_none_or(|p| {
                    p.is_ascii_whitespace() || matches!(p, ';' | '&' | '|' | '(' | ')')
                }) =>
            {
                return &line[..idx];
            }
            _ => {}
        }
        prev = Some(ch);
    }
    line
}

fn has_uncommented_substring(content: &str, needle: &str) -> bool {
    content.lines().any(|line| {
        let code = strip_shell_comment(line).trim();
        !code.is_empty() && code.contains(needle)
    })
}

fn verify_githooks_scripts(repo_root: &Path, active: bool) -> DoctorCheck {
    let specs = [
        (".githooks/pre-commit", "check-diff"),
        (".githooks/commit-msg", "check-commit-msg"),
    ];
    let mut warnings = Vec::new();
    for (rel, expected_cmd) in specs {
        let (meta, bytes) = match read_repo_diag_file(repo_root, rel) {
            Ok(pair) => pair,
            Err(err) => {
                return DoctorCheck::new(
                    "git_hooks",
                    DoctorStatus::Fail,
                    Some(rel.to_owned()),
                    err,
                );
            }
        };
        if !is_executable_meta(&meta) {
            return DoctorCheck::new(
                "git_hooks",
                DoctorStatus::Fail,
                Some(rel.to_owned()),
                format!("{rel} is not executable"),
            );
        }
        let content = match String::from_utf8(bytes) {
            Ok(s) => s,
            Err(err) => {
                return DoctorCheck::new(
                    "git_hooks",
                    DoctorStatus::Fail,
                    Some(rel.to_owned()),
                    format!("{rel} is not valid UTF-8: {err}"),
                );
            }
        };
        if !content.starts_with("#!/bin/sh\n") {
            return DoctorCheck::new(
                "git_hooks",
                DoctorStatus::Fail,
                Some(rel.to_owned()),
                format!("{rel} must start with POSIX shebang '#!/bin/sh'"),
            );
        }
        if !has_uncommented_substring(&content, expected_cmd) {
            return DoctorCheck::new(
                "git_hooks",
                DoctorStatus::Fail,
                Some(rel.to_owned()),
                format!("{rel} does not invoke `quality-guard {expected_cmd}`"),
            );
        }
        if is_group_or_world_writable(&meta) {
            warnings.push(format!(
                "{rel} is group/world-writable; recommend mode 0755"
            ));
        }
    }
    if !warnings.is_empty() {
        return DoctorCheck::new(
            "git_hooks",
            DoctorStatus::Warn,
            Some(".githooks".to_owned()),
            warnings.join("; "),
        );
    }
    let msg = if active {
        "core.hooksPath=.githooks with executable pre-commit and commit-msg hooks"
    } else {
        ".githooks scripts are valid"
    };
    DoctorCheck::new(
        "git_hooks",
        DoctorStatus::Ok,
        Some(".githooks".to_owned()),
        msg,
    )
}
