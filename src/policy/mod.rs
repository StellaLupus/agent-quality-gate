//! Two-tier policy engine (`Level 1` embedded invariants + `Level 2` `.quality-gate.json`).

pub mod config;
pub mod embedded;
pub mod env;
pub(crate) mod glob_overlap;
pub mod json_strict;

use std::fmt;
use std::fs::{self, File};
use std::io::Read as _;
use std::path::Path;

use crate::Decision;

const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

pub use config::{
    Forge, GuardMode, Profile, ProjectConfig, ProofOfDoneConfig, ProtectConfig, StackEntry,
    TestTamperGuard, validate_candidate_project_config,
};
pub use embedded::{
    EmbeddedPolicies, HardInvariants, MixedManifests, ProtectedGlobs, SuppressionRules,
    TestTamperingRules, build_glob_set,
};
pub use env::GuardEnv;
pub use json_strict::{parse_json_no_duplicates, parse_json_value_no_duplicates};

/// Evaluation scope controlling whether project-level `.quality-gate.json` is loaded.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Scope {
    #[default]
    Repo,
    Global,
}

/// Fail-closed error produced while loading or validating policies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyError {
    message: String,
}

impl PolicyError {
    /// Creates a new [`PolicyError`] with a non-empty message.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        let raw = message.into();
        let message = if raw.trim().is_empty() {
            "policy validation failed (fail-closed)".to_owned()
        } else {
            raw
        };
        Self { message }
    }

    /// Converts this policy error into a fail-closed `Deny` [`Decision`].
    #[must_use]
    pub fn to_decision(&self) -> Decision {
        Decision::deny(self.message.clone())
    }
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for PolicyError {}

impl From<PolicyError> for Decision {
    fn from(err: PolicyError) -> Self {
        err.to_decision()
    }
}

/// Loaded and validated two-tier policy engine.
#[derive(Debug, Clone)]
pub struct PolicyEngine {
    embedded: EmbeddedPolicies,
    project: Option<ProjectConfig>,
    scope: Scope,
    effective_mode: GuardMode,
    env: GuardEnv,
}

impl PolicyEngine {
    /// Constructs a Level 1-only engine without reading `.quality-gate.json`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if embedded policies fail to load or `QUALITY_GUARD_MODE`
    /// is invalid.
    pub fn baseline(env: &GuardEnv) -> Result<Self, PolicyError> {
        let embedded = EmbeddedPolicies::load()?;
        let effective_mode = env.resolve_mode(GuardMode::Interactive)?;
        Ok(Self {
            embedded,
            project: None,
            scope: Scope::Global,
            effective_mode,
            env: env.clone(),
        })
    }

    /// Constructs a strict repository baseline (`Scope::Repo`, `GuardMode::Strict`,
    /// default empty `ProtectConfig` / `ProofOfDoneConfig`) without reading a config file.
    ///
    /// Used during `bootstrap_init` when `.quality-gate.json` is being introduced for
    /// the first time so uncommitted relaxations cannot weaken evaluation.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if embedded policies fail to load or `QUALITY_GUARD_MODE`
    /// is invalid.
    pub fn strict_repo_baseline(env: &GuardEnv) -> Result<Self, PolicyError> {
        let embedded = EmbeddedPolicies::load()?;
        let effective_mode = env.resolve_mode(GuardMode::Strict)?;
        let project = ProjectConfig {
            schema_version: 1,
            min_engine_version: env!("CARGO_PKG_VERSION").to_owned(),
            forge: None,
            profile: None,
            stacks: Vec::new(),
            mode: GuardMode::Strict,
            protect: ProtectConfig::default(),
            proof_of_done: ProofOfDoneConfig::default(),
        };
        Ok(Self {
            embedded,
            project: Some(project),
            scope: Scope::Repo,
            effective_mode,
            env: env.clone(),
        })
    }

    /// Constructs a [`PolicyEngine`] from an optional raw `.quality-gate.json` string.
    ///
    /// When `project_json` is `None`, behaves identically to [`Self::baseline`].
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if embedded policies fail to load, the JSON is malformed
    /// or violates schema/Level 1 invariants, `min_engine_version` is not satisfied,
    /// or `QUALITY_GUARD_MODE` is invalid.
    pub fn from_project_json(
        project_json: Option<&str>,
        env: &GuardEnv,
    ) -> Result<Self, PolicyError> {
        let Some(raw) = project_json else {
            return Self::baseline(env);
        };
        let embedded = EmbeddedPolicies::load()?;
        let project: ProjectConfig = parse_json_no_duplicates(raw)
            .map_err(|err| PolicyError::new(format!("invalid .quality-gate.json: {err}")))?;
        config::validate_project_config(&project, &embedded, env!("CARGO_PKG_VERSION"))?;
        let effective_mode = env.resolve_mode(project.mode)?;
        Ok(Self {
            embedded,
            project: Some(project),
            scope: Scope::Repo,
            effective_mode,
            env: env.clone(),
        })
    }

    /// Loads a [`PolicyEngine`] for the given [`Scope`] and repository root.
    ///
    /// - [`Scope::Global`] never reads `.quality-gate.json` and enforces only Level 1.
    /// - [`Scope::Repo`] requires a valid `.quality-gate.json` at `repo_root/.quality-gate.json`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if `.quality-gate.json` is missing, is a symlink or
    /// non-regular file, cannot be read, or fails validation.
    pub fn load(scope: Scope, repo_root: &Path, env: &GuardEnv) -> Result<Self, PolicyError> {
        if scope == Scope::Global {
            return Self::baseline(env);
        }

        let config_path = repo_root.join(".quality-gate.json");
        let link_meta = fs::symlink_metadata(&config_path).map_err(|err| {
            PolicyError::new(format!(
                "missing or inaccessible .quality-gate.json at '{}': {err}",
                config_path.display()
            ))
        })?;
        if link_meta.file_type().is_symlink() || !link_meta.file_type().is_file() {
            return Err(PolicyError::new(format!(
                ".quality-gate.json at '{}' must be a regular file, not a symlink or special file (fail-closed)",
                config_path.display()
            )));
        }

        let raw = read_verified_regular_utf8(
            &config_path,
            &link_meta,
            MAX_CONFIG_BYTES,
            ".quality-gate.json",
        )?;
        Self::from_project_json(Some(&raw), env)
    }

    /// Returns the loaded embedded policies.
    #[must_use]
    pub const fn embedded(&self) -> &EmbeddedPolicies {
        &self.embedded
    }

    /// Returns the validated project configuration when loaded in [`Scope::Repo`].
    #[must_use]
    pub const fn project(&self) -> Option<&ProjectConfig> {
        self.project.as_ref()
    }

    /// Returns the evaluation [`Scope`].
    #[must_use]
    pub const fn scope(&self) -> Scope {
        self.scope
    }

    /// Returns the resolved monotonic [`GuardMode`].
    #[must_use]
    pub const fn effective_mode(&self) -> GuardMode {
        self.effective_mode
    }

    /// Returns the environment snapshot associated with this engine.
    #[must_use]
    pub const fn env(&self) -> &GuardEnv {
        &self.env
    }

    /// Returns `true` when Level 2 project rules are active (`Scope::Repo` with project config).
    #[must_use]
    pub const fn is_level2_active(&self) -> bool {
        matches!(self.scope, Scope::Repo) && self.project.is_some()
    }

    /// Builds a Level 2 decision (`ForceAsk` in `Interactive`, `Deny` in `Strict`).
    #[must_use]
    pub fn level2_decision(&self, reason: impl Into<String>) -> Decision {
        match self.effective_mode {
            GuardMode::Interactive => Decision::force_ask(reason),
            GuardMode::Strict => Decision::deny(reason),
        }
    }
}

pub(crate) fn read_verified_regular_bytes(
    path: &Path,
    link_meta: &fs::Metadata,
    max_bytes: u64,
    label: &str,
) -> Result<Vec<u8>, PolicyError> {
    if link_meta.file_type().is_symlink() || !link_meta.file_type().is_file() {
        return Err(PolicyError::new(format!(
            "{label} '{}' must be a regular file, not a symlink or special file (fail-closed)",
            path.display()
        )));
    }
    if link_meta.len() > max_bytes {
        return Err(PolicyError::new(format!(
            "{label} at '{}' exceeds maximum size of {max_bytes} bytes (fail-closed)",
            path.display()
        )));
    }
    let file = File::open(path).map_err(|err| {
        PolicyError::new(format!(
            "failed to open {label} '{}' (fail-closed): {err}",
            path.display()
        ))
    })?;
    let fd_meta = file.metadata().map_err(|err| {
        PolicyError::new(format!(
            "failed to stat open {label} '{}' (fail-closed): {err}",
            path.display()
        ))
    })?;
    if !fd_meta.file_type().is_file() {
        return Err(PolicyError::new(format!(
            "open {label} '{}' is not a regular file (fail-closed)",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if fd_meta.dev() != link_meta.dev() || fd_meta.ino() != link_meta.ino() {
            return Err(PolicyError::new(format!(
                "{label} '{}' changed identity between stat and open (fail-closed)",
                path.display()
            )));
        }
    }
    #[cfg(not(unix))]
    let _ = link_meta;
    if fd_meta.len() > max_bytes {
        return Err(PolicyError::new(format!(
            "{label} at '{}' exceeds maximum size of {max_bytes} bytes (fail-closed)",
            path.display()
        )));
    }
    read_open_file_bytes_bounded(file, path, max_bytes, label)
}

fn read_verified_regular_utf8(
    path: &Path,
    link_meta: &fs::Metadata,
    max_bytes: u64,
    label: &str,
) -> Result<String, PolicyError> {
    let bytes = read_verified_regular_bytes(path, link_meta, max_bytes, label)?;
    String::from_utf8(bytes).map_err(|err| {
        PolicyError::new(format!(
            "{label} at '{}' is not valid UTF-8 (fail-closed): {err}",
            path.display()
        ))
    })
}

pub(crate) fn read_file_utf8_bounded(
    path: &Path,
    max_bytes: u64,
    label: &str,
) -> Result<String, PolicyError> {
    let file = File::open(path).map_err(|err| {
        PolicyError::new(format!(
            "failed to open {label} '{}' (fail-closed): {err}",
            path.display()
        ))
    })?;
    let bytes = read_open_file_bytes_bounded(file, path, max_bytes, label)?;
    String::from_utf8(bytes).map_err(|err| {
        PolicyError::new(format!(
            "{label} at '{}' is not valid UTF-8 (fail-closed): {err}",
            path.display()
        ))
    })
}

fn read_open_file_bytes_bounded(
    file: File,
    path: &Path,
    max_bytes: u64,
    label: &str,
) -> Result<Vec<u8>, PolicyError> {
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| {
            PolicyError::new(format!(
                "failed to read {label} '{}' (fail-closed): {err}",
                path.display()
            ))
        })?;
    if buf.len() as u64 > max_bytes {
        return Err(PolicyError::new(format!(
            "{label} at '{}' exceeds maximum size of {max_bytes} bytes (fail-closed)",
            path.display()
        )));
    }
    Ok(buf)
}
