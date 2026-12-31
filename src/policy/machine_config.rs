//! Machine-level perimeter configuration (`$HOME/.config/agent-quality-gate/config.json`).

use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::env::GuardEnv;
use super::{PolicyError, parse_json_no_duplicates, read_verified_regular_utf8_no_hardlink};

const MAX_MACHINE_CONFIG_BYTES: u64 = 1024 * 1024;
const SUPPORTED_MACHINE_SCHEMA_VERSION: u32 = 1;
const CONFIG_LABEL: &str = "machine config.json";

/// Global (OS/home) perimeter preset stored in the machine config.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum GlobalPerimeter {
    #[default]
    Off,
    AgentConfigs,
    StrictHome,
}

impl GlobalPerimeter {
    /// Returns the canonical kebab-case label for this global perimeter preset.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::AgentConfigs => "agent-configs",
            Self::StrictHome => "strict-home",
        }
    }

    /// Parses a kebab-case global perimeter preset name.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "off" => Some(Self::Off),
            "agent-configs" => Some(Self::AgentConfigs),
            "strict-home" => Some(Self::StrictHome),
            _ => None,
        }
    }
}

/// Strict schema of `$HOME/.config/agent-quality-gate/config.json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MachineConfig {
    pub schema_version: u32,
    pub global_perimeter: GlobalPerimeter,
}

impl MachineConfig {
    /// Strictly loads and validates the machine config from `env.state_home`
    /// (always `$HOME/.config/agent-quality-gate/config.json`, ignoring `XDG_CONFIG_HOME`).
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if `state_home` is missing/invalid, any path component is a
    /// symlink or non-directory, `config.json` is missing, a symlink, non-regular, hardlinked,
    /// oversized, unreadable, invalid UTF-8/JSON, has duplicate keys, or violates the schema.
    pub fn load(env: &GuardEnv) -> Result<Self, PolicyError> {
        load_machine_config(env)
    }
}

/// Strictly loads and validates the machine config from `env.state_home`.
///
/// # Errors
///
/// Returns [`PolicyError`] fail-closed on any missing, invalid, symlinked, or malformed path.
pub fn load_machine_config(env: &GuardEnv) -> Result<MachineConfig, PolicyError> {
    let home = env
        .state_home
        .as_deref()
        .filter(|path| path.is_absolute() && !path.as_os_str().is_empty())
        .ok_or_else(|| {
            PolicyError::new(
                "machine config requires an explicit absolute HOME/state_home (fail-closed)",
            )
        })?;

    let config_dir = home.join(".config");
    verify_ancestor_dir(&config_dir, ".config")?;
    let app_dir = config_dir.join("agent-quality-gate");
    verify_ancestor_dir(&app_dir, ".config/agent-quality-gate")?;

    let config_path = app_dir.join("config.json");
    let link_meta = fs::symlink_metadata(&config_path).map_err(|err| {
        PolicyError::new(format!(
            "missing or inaccessible machine config at '{}': {err} (fail-closed)",
            config_path.display()
        ))
    })?;
    if link_meta.file_type().is_symlink() || !link_meta.file_type().is_file() {
        return Err(PolicyError::new(format!(
            "machine config at '{}' must be a regular file, not a symlink or special file (fail-closed)",
            config_path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if link_meta.nlink() > 1 {
            return Err(PolicyError::new(format!(
                "machine config at '{}' must not be a hardlink alias (fail-closed)",
                config_path.display()
            )));
        }
    }

    let raw = read_verified_regular_utf8_no_hardlink(
        &config_path,
        &link_meta,
        MAX_MACHINE_CONFIG_BYTES,
        CONFIG_LABEL,
    )?;
    let config: MachineConfig = parse_json_no_duplicates(&raw)
        .map_err(|err| PolicyError::new(format!("invalid machine config: {err}")))?;
    if config.schema_version != SUPPORTED_MACHINE_SCHEMA_VERSION {
        return Err(PolicyError::new(format!(
            "unsupported machine config schema_version {} (expected {SUPPORTED_MACHINE_SCHEMA_VERSION})",
            config.schema_version
        )));
    }
    Ok(config)
}

fn verify_ancestor_dir(path: &Path, label: &str) -> Result<(), PolicyError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(PolicyError::new(format!(
                    "machine config ancestor '{label}' at '{}' must not be a symlink (fail-closed)",
                    path.display()
                )));
            }
            if !meta.file_type().is_dir() {
                return Err(PolicyError::new(format!(
                    "machine config ancestor '{label}' at '{}' must be a directory (fail-closed)",
                    path.display()
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Err(PolicyError::new(format!(
            "missing machine config ancestor '{label}' at '{}' (fail-closed)",
            path.display()
        ))),
        Err(err) => Err(PolicyError::new(format!(
            "failed to inspect machine config ancestor '{label}' at '{}': {err} (fail-closed)",
            path.display()
        ))),
    }
}
