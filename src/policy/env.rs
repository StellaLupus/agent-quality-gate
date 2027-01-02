//! Safe environment snapshot (`GuardEnv`) and monotonic mode resolution.

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use super::PolicyError;
use super::config::GuardMode;

/// Immutable snapshot of process environment relevant to policy evaluation.
///
/// Injecting `GuardEnv` allows 100% safe tests in Rust Edition 2024 without
/// calling `unsafe` `std::env::set_var` or `std::env::remove_var`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GuardEnv {
    pub quality_guard_mode: Option<String>,
    pub ci: Option<String>,
    pub llm_loop_run: Option<String>,
    pub llm_loop_role: Option<String>,
    pub llm_loop_unlock: Option<String>,
    pub llm_loop_turn: Option<String>,
    pub agy_autonomous: Option<String>,
    pub agy_stop_check: Option<String>,
    pub home_dirs: Vec<PathBuf>,
    pub state_home: Option<PathBuf>,
    pub source_roots: Vec<PathBuf>,
    pub current_exe: Option<PathBuf>,
}

impl GuardEnv {
    /// Captures a snapshot from the current process environment using 100% safe Rust.
    #[must_use]
    pub fn from_process_env() -> Self {
        let home_dirs = collect_home_dirs();
        let state_home = Self::state_home_from_env_val(std::env::var_os("HOME").as_deref());
        let source_roots = collect_source_roots();
        Self {
            quality_guard_mode: read_env_lossy("QUALITY_GUARD_MODE"),
            ci: read_env_lossy("CI"),
            llm_loop_run: read_env_lossy("LLM_LOOP_RUN"),
            llm_loop_role: read_env_lossy("LLM_LOOP_ROLE"),
            llm_loop_unlock: read_env_lossy("LLM_LOOP_UNLOCK"),
            llm_loop_turn: read_env_lossy("LLM_LOOP_TURN"),
            agy_autonomous: read_env_lossy("AGY_AUTONOMOUS"),
            agy_stop_check: read_env_lossy("AGY_STOP_CHECK"),
            home_dirs,
            state_home,
            source_roots,
            current_exe: std::env::current_exe().ok(),
        }
    }

    /// Resolves `state_home` strictly from an explicit absolute `HOME` environment value.
    ///
    /// Returns `None` when `HOME` is unset, empty, whitespace-only, or relative, never
    /// falling back to `/etc/passwd`.
    #[must_use]
    pub fn state_home_from_env_val(val: Option<&OsStr>) -> Option<PathBuf> {
        let raw = val?;
        if raw.is_empty() || raw.to_str().is_some_and(|s| s.trim().is_empty()) {
            return None;
        }
        let path = Path::new(raw);
        if !path.is_absolute() {
            return None;
        }
        Some(path.to_path_buf())
    }

    /// Evaluates `AGY_STOP_CHECK` without escalating `GuardMode`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if `AGY_STOP_CHECK` contains non-UTF-8 data (`\u{FFFD}`).
    pub fn is_agy_stop_check_enabled(&self) -> Result<bool, PolicyError> {
        let Some(raw) = self.agy_stop_check.as_deref() else {
            return Ok(false);
        };
        if raw.contains('\u{FFFD}') {
            return Err(PolicyError::new(
                "environment variable AGY_STOP_CHECK contains invalid UTF-8 (fail-closed)",
            ));
        }
        Ok(is_truthy_env(raw))
    }

    /// Builds the additive list of protected `agent-quality-gate` source roots
    /// from the compiled `CARGO_MANIFEST_DIR` and an optional `QUALITY_GUARD_SOURCE_ROOT`
    /// override.
    ///
    /// Empty values are ignored so they cannot clear the built-in root. Non-empty values
    /// (including relative, whitespace-only, or non-UTF-8 entries) are preserved so the
    /// path guard can reject them fail-closed.
    #[must_use]
    pub fn source_roots_with_override(extra: Option<&OsStr>) -> Vec<PathBuf> {
        collect_source_roots_with(option_env!("CARGO_MANIFEST_DIR"), extra)
    }

    /// Resolves the effective [`GuardMode`] monotonically (`Interactive` -> `Strict` only).
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if `QUALITY_GUARD_MODE` is present with an empty
    /// or unrecognized value, or if an autonomous env variable contains non-UTF-8 data.
    pub fn resolve_mode(&self, project_mode: GuardMode) -> Result<GuardMode, PolicyError> {
        let _ = self.is_agy_stop_check_enabled()?;

        let env_mode = match self.quality_guard_mode.as_deref() {
            None => None,
            Some(raw) => Some(parse_mode_env(raw)?),
        };

        let autonomous_vars = [
            ("CI", self.ci.as_deref()),
            ("LLM_LOOP_RUN", self.llm_loop_run.as_deref()),
            ("AGY_AUTONOMOUS", self.agy_autonomous.as_deref()),
        ];

        let mut autonomous = false;
        for (name, value) in autonomous_vars {
            if let Some(raw) = value {
                if raw.contains('\u{FFFD}') {
                    return Err(PolicyError::new(format!(
                        "environment variable {name} contains invalid UTF-8 (fail-closed)"
                    )));
                }
                if is_truthy_env(raw) {
                    autonomous = true;
                }
            }
        }

        if project_mode == GuardMode::Strict || env_mode == Some(GuardMode::Strict) || autonomous {
            Ok(GuardMode::Strict)
        } else {
            Ok(GuardMode::Interactive)
        }
    }
}

fn read_env_lossy(name: &str) -> Option<String> {
    std::env::var_os(name).map(|val| val.to_string_lossy().into_owned())
}

fn read_env_path(name: &str) -> Option<PathBuf> {
    let val = std::env::var_os(name)?;
    if val.is_empty() || val.to_str().is_some_and(|s| s.trim().is_empty()) {
        return None;
    }
    Some(PathBuf::from(val))
}

fn parse_mode_env(raw: &str) -> Result<GuardMode, PolicyError> {
    if raw.eq_ignore_ascii_case("interactive") {
        Ok(GuardMode::Interactive)
    } else if raw.eq_ignore_ascii_case("strict") {
        Ok(GuardMode::Strict)
    } else {
        Err(PolicyError::new(format!(
            "invalid QUALITY_GUARD_MODE '{raw}': expected 'interactive' or 'strict'"
        )))
    }
}

pub(super) fn is_truthy_env(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.eq_ignore_ascii_case("1")
        || trimmed.eq_ignore_ascii_case("true")
        || trimmed.eq_ignore_ascii_case("yes")
        || trimmed.eq_ignore_ascii_case("on")
}

fn collect_home_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(home) = read_env_path("HOME") {
        push_unique_path(&mut dirs, home);
    }

    for passwd_home in read_passwd_homes() {
        push_unique_path(&mut dirs, passwd_home);
    }
    dirs
}

fn read_passwd_homes() -> Vec<PathBuf> {
    let Ok(passwd_bytes) = fs::read("/etc/passwd") else {
        return Vec::new();
    };
    let uids = read_proc_uids();
    let user_names = read_env_usernames();
    parse_passwd_homes(&passwd_bytes, &uids, &user_names)
}

fn parse_passwd_homes(passwd_bytes: &[u8], uids: &[String], user_names: &[String]) -> Vec<PathBuf> {
    let mut homes = Vec::new();
    for raw_line in passwd_bytes.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        let mut fields = line.split(|&b| b == b':');
        let Some(name_bytes) = fields.next() else {
            continue;
        };
        let Some(_pw) = fields.next() else { continue };
        let Some(uid_bytes) = fields.next() else {
            continue;
        };
        let Some(_gid) = fields.next() else { continue };
        let Some(_gecos) = fields.next() else {
            continue;
        };
        let Some(home_bytes) = fields.next() else {
            continue;
        };

        let Ok(name) = std::str::from_utf8(name_bytes) else {
            continue;
        };
        let Ok(uid) = std::str::from_utf8(uid_bytes) else {
            continue;
        };

        let matched = if uids.is_empty() {
            user_names.iter().any(|u| u == name)
        } else {
            uids.iter().any(|u| u == uid)
        };
        if matched && let Some(home) = bytes_to_non_empty_path(home_bytes) {
            push_unique_path(&mut homes, home);
        }
    }
    homes
}

#[cfg(unix)]
fn bytes_to_non_empty_path(bytes: &[u8]) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt as _;
    if bytes.is_empty() || std::str::from_utf8(bytes).is_ok_and(|s| s.trim().is_empty()) {
        return None;
    }
    Some(PathBuf::from(OsStr::from_bytes(bytes)))
}

#[cfg(not(unix))]
fn bytes_to_non_empty_path(bytes: &[u8]) -> Option<PathBuf> {
    let text = std::str::from_utf8(bytes).ok()?;
    if text.trim().is_empty() {
        return None;
    }
    Some(PathBuf::from(OsStr::new(text)))
}

fn read_proc_uids() -> Vec<String> {
    let Ok(status) = fs::read_to_string("/proc/self/status") else {
        return Vec::new();
    };
    parse_proc_uids(&status)
}

fn parse_proc_uids(status: &str) -> Vec<String> {
    let mut uids = Vec::new();
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            for uid in rest.split_whitespace().take(2) {
                if !uids.iter().any(|existing| existing == uid) {
                    uids.push(uid.to_owned());
                }
            }
            break;
        }
    }
    uids
}

fn read_env_usernames() -> Vec<String> {
    let mut names = Vec::new();
    for key in ["USER", "LOGNAME"] {
        if let Ok(val) = std::env::var(key)
            && !val.trim().is_empty()
            && !names.iter().any(|existing| existing == &val)
        {
            names.push(val);
        }
    }
    names
}

fn collect_source_roots() -> Vec<PathBuf> {
    let extra = std::env::var_os("QUALITY_GUARD_SOURCE_ROOT");
    collect_source_roots_with(option_env!("CARGO_MANIFEST_DIR"), extra.as_deref())
}

fn collect_source_roots_with(compiled: Option<&str>, extra: Option<&OsStr>) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(dir) = compiled
        && !dir.trim().is_empty()
    {
        push_unique_path(&mut roots, PathBuf::from(dir));
    }
    if let Some(val) = extra
        && !val.is_empty()
    {
        push_unique_path(&mut roots, PathBuf::from(val));
    }
    roots
}

fn push_unique_path(list: &mut Vec<PathBuf>, candidate: PathBuf) {
    if !list.iter().any(|existing| existing == &candidate) {
        list.push(candidate);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_proc_uids_extracts_unique_real_and_effective_uids() {
        let status = "Name:\tquality-guard\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\n";
        assert_eq!(parse_proc_uids(status), vec!["1000"]);

        let setuid_status = "Uid:\t1000\t0\t0\t0\n";
        assert_eq!(parse_proc_uids(setuid_status), vec!["1000", "0"]);
    }

    #[test]
    fn parse_passwd_homes_tolerates_non_utf8_in_other_records() {
        let mut raw = Vec::new();
        raw.extend_from_slice(b"other:x:999:999:Bad\xffGecos:/home/other:/bin/sh\n");
        raw.extend_from_slice(b"alice:x:1000:1000:Alice:/home/alice:/bin/bash\n");
        raw.extend_from_slice(b"root:x:0:0:root:/root:/bin/bash\n");

        let by_uid = parse_passwd_homes(&raw, &["1000".to_owned()], &[]);
        assert_eq!(by_uid, vec![PathBuf::from("/home/alice")]);

        let by_name = parse_passwd_homes(&raw, &[], &["alice".to_owned()]);
        assert_eq!(by_name, vec![PathBuf::from("/home/alice")]);
    }
}
