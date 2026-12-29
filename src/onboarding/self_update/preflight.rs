//! Preflight target protection, platform mapping, and strict `SemVer` parsing.

use std::fs;
use std::path::{Component, Path, PathBuf};

use semver::Version;

use super::SelfUpdateOptions;
#[cfg(unix)]
use crate::onboarding::same_file_identity;

#[cfg(unix)]
const DEFAULT_USR_LOCAL_BIN: &str = "/usr/local/bin/quality-guard";

/// Resolved target binary path and Unix permission mode for a mutating update.
#[derive(Debug, Clone)]
pub(crate) struct TargetInstallPlan {
    pub(crate) current_exe: PathBuf,
    pub(crate) target_mode: u32,
}

/// Maps `(OS, arch)` to one of the 4 supported static release target triples.
///
/// # Errors
///
/// Returns a fail-closed error for any unsupported `(OS, arch)` combination.
#[doc(hidden)]
pub fn map_release_target(os: &str, arch: &str) -> Result<&'static str, String> {
    match (os, arch) {
        ("linux", "x86_64") => Ok("x86_64-unknown-linux-musl"),
        ("linux", "aarch64") => Ok("aarch64-unknown-linux-musl"),
        ("macos", "aarch64") => Ok("aarch64-apple-darwin"),
        ("windows", "x86_64") => Ok("x86_64-pc-windows-msvc"),
        _ => Err(format!(
            "unsupported platform ({os}, {arch}) for quality-guard self-update (fail-closed)"
        )),
    }
}

pub(crate) fn resolve_target_triple(opts: &SelfUpdateOptions) -> Result<String, String> {
    if let Some(triple) = &opts.target_triple {
        return Ok(triple.clone());
    }
    let os = opts.target_os.as_deref().unwrap_or(std::env::consts::OS);
    let arch = opts
        .target_arch
        .as_deref()
        .unwrap_or(std::env::consts::ARCH);
    map_release_target(os, arch).map(str::to_owned)
}

pub(crate) fn parse_strict_semver(raw: &str, allow_leading_v: bool) -> Result<Version, String> {
    if raw.is_empty()
        || raw
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace() || ch == '/' || ch == '\\')
    {
        return Err(format!(
            "invalid version '{raw}': must be MAJOR.MINOR.PATCH"
        ));
    }
    let normalized = if allow_leading_v {
        raw.strip_prefix('v').unwrap_or(raw)
    } else {
        raw
    };
    let parsed = Version::parse(normalized)
        .map_err(|err| format!("invalid SemVer version '{raw}': {err}"))?;
    if !parsed.pre.is_empty() || !parsed.build.is_empty() || parsed.to_string() != normalized {
        return Err(format!(
            "version '{raw}' must be strict MAJOR.MINOR.PATCH without pre-release or build metadata"
        ));
    }
    Ok(parsed)
}

pub(crate) fn resolve_current_version(opts: &SelfUpdateOptions) -> Result<Version, String> {
    let raw = opts
        .current_version
        .as_deref()
        .unwrap_or(env!("CARGO_PKG_VERSION"));
    parse_strict_semver(raw, false)
}

pub(crate) fn validate_mutating_target(
    opts: &SelfUpdateOptions,
) -> Result<TargetInstallPlan, String> {
    let current_exe = match &opts.current_exe {
        Some(path) => path.clone(),
        None => std::env::current_exe()
            .map_err(|err| format!("failed to resolve current executable path: {err}"))?,
    };
    if let Some(reason) = blocked_install_path_reason(&current_exe) {
        return Err(reason.to_owned());
    }
    let target_mode = validate_platform_target(&current_exe, opts)?;
    Ok(TargetInstallPlan {
        current_exe,
        target_mode,
    })
}

fn blocked_install_path_reason(path: &Path) -> Option<&'static str> {
    let mut normals: Vec<String> = Vec::new();
    let mut starts_with_root = false;
    for comp in path.components() {
        match comp {
            Component::RootDir => {
                if normals.is_empty() {
                    starts_with_root = true;
                }
            }
            Component::Normal(seg) => normals.push(seg.to_string_lossy().into_owned()),
            Component::ParentDir => {
                let _ = normals.pop();
            }
            Component::Prefix(_) | Component::CurDir => {}
        }
    }
    if starts_with_root
        && normals.first().map(String::as_str) == Some("nix")
        && normals.get(1).map(String::as_str) == Some("store")
    {
        return Some("refusing self-update of binary inside /nix/store (fail-closed)");
    }
    for (idx, seg) in normals.iter().enumerate() {
        if eq_path_segment(seg, "target") {
            let next1 = normals.get(idx + 1).map(String::as_str);
            let next2 = normals.get(idx + 2).map(String::as_str);
            if is_cargo_profile_dir(next1) || is_cargo_profile_dir(next2) {
                return Some(
                    "refusing self-update of binary inside Cargo target/ directory (fail-closed)",
                );
            }
        }
    }
    None
}

fn eq_path_segment(actual: &str, expected: &str) -> bool {
    if cfg!(windows) {
        actual.eq_ignore_ascii_case(expected)
    } else {
        actual == expected
    }
}

fn is_cargo_profile_dir(seg: Option<&str>) -> bool {
    seg.is_some_and(|s| eq_path_segment(s, "debug") || eq_path_segment(s, "release"))
}

#[cfg(unix)]
fn validate_platform_target(current_exe: &Path, opts: &SelfUpdateOptions) -> Result<u32, String> {
    use std::os::unix::fs::MetadataExt as _;

    let exe_meta = fs::symlink_metadata(current_exe).map_err(|err| {
        format!(
            "failed to stat current executable '{}': {err}",
            current_exe.display()
        )
    })?;
    if exe_meta.file_type().is_symlink() || !exe_meta.file_type().is_file() {
        return Err(format!(
            "refusing self-update: '{}' is not a regular file (fail-closed)",
            current_exe.display()
        ));
    }
    if exe_meta.nlink() != 1 {
        return Err(format!(
            "refusing self-update: '{}' has hardlinks (nlink={}) (fail-closed)",
            current_exe.display(),
            exe_meta.nlink()
        ));
    }
    let parent = current_exe.parent().ok_or_else(|| {
        format!(
            "refusing self-update: '{}' has no parent directory",
            current_exe.display()
        )
    })?;
    let parent_meta = fs::symlink_metadata(parent).map_err(|err| {
        format!(
            "failed to stat parent directory '{}': {err}",
            parent.display()
        )
    })?;
    if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
        return Err(format!(
            "refusing self-update: parent '{}' is not a real directory (fail-closed)",
            parent.display()
        ));
    }

    let euid = opts
        .effective_uid
        .or_else(detect_effective_uid)
        .ok_or_else(|| {
            "failed to determine effective UID for self-update (fail-closed)".to_owned()
        })?;
    let usr_local = opts
        .usr_local_bin
        .as_deref()
        .unwrap_or_else(|| Path::new(DEFAULT_USR_LOCAL_BIN));

    if let Some(mode) = check_usr_local_shadowing(usr_local, &exe_meta, euid)? {
        return Ok(mode);
    }

    if euid == 0 {
        let exe_uid = opts.exe_uid.unwrap_or_else(|| exe_meta.uid());
        let parent_uid = opts.parent_uid.unwrap_or_else(|| parent_meta.uid());
        if exe_uid != 0 || parent_uid != 0 {
            return Err(
                "refusing root self-update of non-root-owned binary or directory (fail-closed)"
                    .to_owned(),
            );
        }
        return Ok(0o755);
    }

    Ok(0o555)
}

#[cfg(unix)]
fn check_usr_local_shadowing(
    usr_local: &Path,
    exe_meta: &fs::Metadata,
    euid: u32,
) -> Result<Option<u32>, String> {
    match fs::symlink_metadata(usr_local) {
        Ok(usr_meta) => {
            if !same_file_identity(&usr_meta, exe_meta) {
                return Err(
                    "system binary /usr/local/bin/quality-guard shadows current executable; \
                     run `sudo /usr/local/bin/quality-guard self-update`"
                        .to_owned(),
                );
            }
            if euid != 0 {
                return Err("updating /usr/local/bin/quality-guard requires root; \
                     run `sudo /usr/local/bin/quality-guard self-update`"
                    .to_owned());
            }
            Ok(Some(0o755))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!(
            "failed to stat '{}' (fail-closed): {err}",
            usr_local.display()
        )),
    }
}

#[cfg(not(unix))]
fn validate_platform_target(current_exe: &Path, _opts: &SelfUpdateOptions) -> Result<u32, String> {
    let exe_meta = fs::symlink_metadata(current_exe).map_err(|err| {
        format!(
            "failed to stat current executable '{}': {err}",
            current_exe.display()
        )
    })?;
    if exe_meta.file_type().is_symlink() || !exe_meta.file_type().is_file() {
        return Err(format!(
            "refusing self-update: '{}' is not a regular file (fail-closed)",
            current_exe.display()
        ));
    }
    Ok(0)
}

#[cfg(unix)]
fn detect_effective_uid() -> Option<u32> {
    use std::os::unix::fs::MetadataExt as _;
    use std::process::Command;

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
