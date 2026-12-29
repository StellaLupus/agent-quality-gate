//! Verified binary self-update command (`quality-guard self-update`).

mod archive;
mod fetch;
mod preflight;
mod replace;

use std::cmp::Ordering;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use semver::Version;
use serde::Serialize;

#[doc(hidden)]
pub use archive::parse_sha256sums;
pub use fetch::DEFAULT_MIRROR_URL;
#[doc(hidden)]
pub use fetch::{build_curl_args, normalize_mirror_url};
#[doc(hidden)]
pub use preflight::map_release_target;
#[doc(hidden)]
pub use replace::replace_windows_two_step_with_ops;

use archive::{TempDirGuard, extract_and_smoke_test, verify_file_sha256};
use fetch::{
    MAX_ARCHIVE_BYTES, MAX_SHA256SUMS_BYTES, MAX_VERSION_BYTES, fetch_artifact, resolve_mirror_url,
};
use preflight::{
    parse_strict_semver, resolve_current_version, resolve_target_triple, validate_mutating_target,
};
use replace::replace_binary_atomically;

/// Outcome status of `quality-guard self-update`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SelfUpdateStatus {
    UpToDate,
    UpdateAvailable,
    Updated,
}

/// Structured report produced by `quality-guard self-update`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SelfUpdateReport {
    pub status: SelfUpdateStatus,
    pub exit_code: u8,
    pub current_version: String,
    pub target_version: String,
    pub updated: bool,
}

/// Hermetic overrides for offline integration tests (never exposed via CLI or env).
#[doc(hidden)]
#[derive(Debug, Clone, Default)]
pub struct SelfUpdateOptions {
    pub current_exe: Option<PathBuf>,
    pub usr_local_bin: Option<PathBuf>,
    pub effective_uid: Option<u32>,
    pub exe_uid: Option<u32>,
    pub parent_uid: Option<u32>,
    pub target_os: Option<String>,
    pub target_arch: Option<String>,
    pub target_triple: Option<String>,
    pub current_version: Option<String>,
    pub mirror_url: Option<String>,
    pub local_mirror_dir: Option<PathBuf>,
    pub temp_base_dir: Option<PathBuf>,
    pub warnings_out: Option<Arc<Mutex<Vec<String>>>>,
}

/// Executes `quality-guard self-update` with production defaults.
///
/// # Errors
///
/// Returns a fail-closed error message for any preflight, transport, verification, or replacement failure.
pub fn run_self_update_cli(
    check: bool,
    version: Option<&str>,
    json: bool,
) -> Result<String, String> {
    let report = self_update_with_options(check, version, &SelfUpdateOptions::default())?;
    if json {
        format_self_update_json(&report)
    } else {
        Ok(format_self_update_text(&report))
    }
}

/// Formats [`SelfUpdateReport`] as a single-line JSON document with trailing newline.
///
/// # Errors
///
/// Returns an error if serialization fails.
pub fn format_self_update_json(report: &SelfUpdateReport) -> Result<String, String> {
    let body = serde_json::to_string(report)
        .map_err(|err| format!("failed to serialize self-update JSON report: {err}"))?;
    Ok(format!("{body}\n"))
}

/// Formats [`SelfUpdateReport`] as a human-readable line with trailing newline.
#[must_use]
pub fn format_self_update_text(report: &SelfUpdateReport) -> String {
    match report.status {
        SelfUpdateStatus::UpToDate => {
            format!(
                "quality-guard {} is already up to date\n",
                report.current_version
            )
        }
        SelfUpdateStatus::UpdateAvailable => format!(
            "quality-guard update available: {} -> {}\n",
            report.current_version, report.target_version
        ),
        SelfUpdateStatus::Updated => format!(
            "quality-guard updated: {} -> {}\n",
            report.current_version, report.target_version
        ),
    }
}

/// Executes `quality-guard self-update` with explicit hermetic overrides.
///
/// # Errors
///
/// Returns a fail-closed error message for any preflight, transport, verification, or replacement failure.
#[doc(hidden)]
pub fn self_update_with_options(
    check: bool,
    version: Option<&str>,
    opts: &SelfUpdateOptions,
) -> Result<SelfUpdateReport, String> {
    let triple = resolve_target_triple(opts)?;
    let current_ver = resolve_current_version(opts)?;
    let (base_url, is_http) = resolve_mirror_url(opts)?;

    // Mutating runs MUST fail-closed on target preflight before any network I/O.
    let install_plan = if check {
        None
    } else {
        Some(validate_mutating_target(opts)?)
    };

    let explicit_ver = version
        .map(|raw| parse_strict_semver(raw, true))
        .transpose()?;
    let mut temp_guard: Option<TempDirGuard> = None;
    let mut http_warned = false;
    let target_ver = if let Some(ver) = explicit_ver {
        ver
    } else {
        maybe_warn_http(opts, &base_url, is_http, &mut http_warned);
        let guard = get_or_create_temp_dir(&mut temp_guard, opts.temp_base_dir.as_deref())?;
        resolve_latest_version(&base_url, is_http, guard.path(), opts)?
    };

    match target_ver.cmp(&current_ver) {
        Ordering::Less => {
            return Err(format!(
                "downgrade refused: target version {target_ver} is older than current version {current_ver} (fail-closed)"
            ));
        }
        Ordering::Equal => {
            return Ok(build_report(
                SelfUpdateStatus::UpToDate,
                &current_ver,
                &target_ver,
                false,
            ));
        }
        Ordering::Greater => {}
    }

    if check {
        return Ok(build_report(
            SelfUpdateStatus::UpdateAvailable,
            &current_ver,
            &target_ver,
            false,
        ));
    }

    let plan = install_plan
        .ok_or_else(|| "internal error: missing install plan for mutating update".to_owned())?;
    maybe_warn_http(opts, &base_url, is_http, &mut http_warned);
    let guard = get_or_create_temp_dir(&mut temp_guard, opts.temp_base_dir.as_deref())?;
    download_verify_and_install(
        &base_url,
        is_http,
        &triple,
        &target_ver,
        guard.path(),
        &plan,
        opts,
    )?;

    Ok(build_report(
        SelfUpdateStatus::Updated,
        &current_ver,
        &target_ver,
        true,
    ))
}

fn get_or_create_temp_dir<'a>(
    slot: &'a mut Option<TempDirGuard>,
    base_dir: Option<&std::path::Path>,
) -> Result<&'a TempDirGuard, String> {
    if slot.is_none() {
        *slot = Some(TempDirGuard::create(base_dir)?);
    }
    slot.as_ref()
        .ok_or_else(|| "internal error: missing temp directory guard".to_owned())
}

fn build_report(
    status: SelfUpdateStatus,
    current_ver: &Version,
    target_ver: &Version,
    updated: bool,
) -> SelfUpdateReport {
    SelfUpdateReport {
        status,
        exit_code: 0,
        current_version: current_ver.to_string(),
        target_version: target_ver.to_string(),
        updated,
    }
}

fn resolve_latest_version(
    base_url: &str,
    is_http: bool,
    temp_dir: &std::path::Path,
    opts: &SelfUpdateOptions,
) -> Result<Version, String> {
    let version_file = temp_dir.join("VERSION");
    fetch_artifact(
        base_url,
        "latest/download/VERSION",
        is_http,
        &version_file,
        MAX_VERSION_BYTES,
        opts,
    )?;
    let raw = fs::read_to_string(&version_file)
        .map_err(|err| format!("failed to read downloaded VERSION file: {err}"))?;
    let trimmed = raw
        .strip_suffix("\r\n")
        .or_else(|| raw.strip_suffix('\n'))
        .unwrap_or(&raw);
    parse_strict_semver(trimmed, true)
}

fn download_verify_and_install(
    base_url: &str,
    is_http: bool,
    triple: &str,
    target_ver: &Version,
    temp_dir: &std::path::Path,
    plan: &preflight::TargetInstallPlan,
    opts: &SelfUpdateOptions,
) -> Result<(), String> {
    let archive_name = format!("quality-guard-{triple}.tar.gz");
    let bin_name = if triple.contains("windows") {
        "quality-guard.exe"
    } else {
        "quality-guard"
    };

    let sums_path = temp_dir.join("SHA256SUMS");
    let sums_rel = format!("download/v{target_ver}/SHA256SUMS");
    fetch_artifact(
        base_url,
        &sums_rel,
        is_http,
        &sums_path,
        MAX_SHA256SUMS_BYTES,
        opts,
    )?;
    let sums_text = fs::read_to_string(&sums_path)
        .map_err(|err| format!("failed to read SHA256SUMS: {err}"))?;
    let expected_sha = parse_sha256sums(&sums_text, &archive_name)?;

    let extract_dir = temp_dir.join("extract");
    fs::create_dir(&extract_dir)
        .map_err(|err| format!("failed to create extract directory: {err}"))?;
    let archive_rel_name = "archive.tar.gz";
    let archive_path = extract_dir.join(archive_rel_name);
    let archive_rel = format!("download/v{target_ver}/{archive_name}");
    fetch_artifact(
        base_url,
        &archive_rel,
        is_http,
        &archive_path,
        MAX_ARCHIVE_BYTES,
        opts,
    )?;

    // Cryptographically verify SHA-256 in Rust BEFORE invoking tar.
    verify_file_sha256(&archive_path, &expected_sha)?;
    let extracted_bin =
        extract_and_smoke_test(&extract_dir, archive_rel_name, bin_name, target_ver)?;
    replace_binary_atomically(&extracted_bin, &plan.current_exe, plan.target_mode)
}

fn maybe_warn_http(opts: &SelfUpdateOptions, base_url: &str, is_http: bool, warned: &mut bool) {
    if is_http && !*warned {
        *warned = true;
        emit_warning(
            opts,
            &format!(
                "warning: using plain http:// mirror '{base_url}'; SHA256SUMS verification remains enforced"
            ),
        );
    }
}

fn emit_warning(opts: &SelfUpdateOptions, msg: &str) {
    if let Some(sink) = &opts.warnings_out {
        if let Ok(mut guard) = sink.lock() {
            guard.push(msg.to_owned());
        }
    } else {
        eprintln!("{msg}");
    }
}
