//! Two-tier policy engine (`Level 1` embedded invariants + `Level 2` `.quality-gate.json`).

pub mod config;
pub mod embedded;
pub mod env;
pub(crate) mod glob_overlap;
pub mod json_strict;
pub mod machine_config;
pub(crate) mod unlocks;

use std::fmt;
use std::fs::{self, File};
use std::io::Read as _;
use std::path::Path;
use std::sync::Arc;

use crate::Decision;
use unlocks::SessionUnlocks;

const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

pub use config::{
    Forge, GuardMode, PerimeterPreset, Profile, ProjectConfig, ProofOfDoneConfig, ProofOfDoneMode,
    ProtectConfig, StackEntry, TestTamperGuard, validate_candidate_project_config,
};
pub use embedded::{
    EmbeddedPolicies, HardInvariants, MixedManifests, ProtectedGlobs, SuppressionRules,
    TestTamperingRules, build_glob_set,
};
pub use env::GuardEnv;
pub use json_strict::{parse_json_no_duplicates, parse_json_value_no_duplicates};
pub use machine_config::{GlobalPerimeter, MachineConfig, load_machine_config};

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
    embedded: Arc<EmbeddedPolicies>,
    project: Option<ProjectConfig>,
    scope: Scope,
    effective_mode: GuardMode,
    perimeter: PerimeterPreset,
    global_perimeter: GlobalPerimeter,
    session_unlocks: Arc<SessionUnlocks>,
    env: GuardEnv,
}

impl PolicyEngine {
    /// Constructs a Level 1-only engine without reading `.quality-gate.json` or `config.json`.
    ///
    /// Uses `Scope::Global` with `GlobalPerimeter::AgentConfigs` (Tier 1A + Tier 1C
    /// without `.ssh`/`.aws`) for tests and built-in scenarios.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if embedded policies fail to load or `QUALITY_GUARD_MODE`
    /// is invalid.
    pub fn baseline(env: &GuardEnv) -> Result<Self, PolicyError> {
        let embedded = Arc::new(EmbeddedPolicies::load()?);
        let effective_mode = env.resolve_mode(GuardMode::Interactive)?;
        Ok(Self {
            embedded,
            project: None,
            scope: Scope::Global,
            effective_mode,
            perimeter: PerimeterPreset::Off,
            global_perimeter: GlobalPerimeter::AgentConfigs,
            session_unlocks: Arc::new(SessionUnlocks::empty()),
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
        let embedded = Arc::new(EmbeddedPolicies::load()?);
        let effective_mode = env.resolve_mode(GuardMode::Strict)?;
        let project = ProjectConfig {
            schema_version: 1,
            min_engine_version: env!("CARGO_PKG_VERSION").to_owned(),
            forge: None,
            profile: None,
            stacks: Vec::new(),
            mode: GuardMode::Strict,
            perimeter: PerimeterPreset::Off,
            protect: ProtectConfig::default(),
            proof_of_done: ProofOfDoneConfig::default(),
        };
        Ok(Self {
            embedded,
            project: Some(project),
            scope: Scope::Repo,
            effective_mode,
            perimeter: PerimeterPreset::Off,
            global_perimeter: GlobalPerimeter::Off,
            session_unlocks: Arc::new(SessionUnlocks::empty()),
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
        let embedded = Arc::new(EmbeddedPolicies::load()?);
        let project: ProjectConfig = parse_json_no_duplicates(raw)
            .map_err(|err| PolicyError::new(format!("invalid .quality-gate.json: {err}")))?;
        config::validate_project_config(&project, &embedded, env!("CARGO_PKG_VERSION"))?;
        let effective_mode = env.resolve_mode(project.mode)?;
        let perimeter = project.perimeter;
        Ok(Self {
            embedded,
            project: Some(project),
            scope: Scope::Repo,
            effective_mode,
            perimeter,
            global_perimeter: GlobalPerimeter::Off,
            session_unlocks: Arc::new(SessionUnlocks::empty()),
            env: env.clone(),
        })
    }

    /// Loads a [`PolicyEngine`] for the given [`Scope`] and repository root.
    ///
    /// - [`Scope::Global`] never reads `.quality-gate.json`; it strictly reads
    ///   `$HOME/.config/agent-quality-gate/config.json` (fail-closed when missing/broken).
    /// - [`Scope::Repo`] requires a valid `.quality-gate.json` at `repo_root/.quality-gate.json`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if the relevant config is missing, is a symlink or
    /// non-regular file, cannot be read, or fails validation.
    pub fn load(scope: Scope, repo_root: &Path, env: &GuardEnv) -> Result<Self, PolicyError> {
        if scope == Scope::Global {
            let machine = machine_config::load_machine_config(env)?;
            let embedded = Arc::new(EmbeddedPolicies::load()?);
            let effective_mode = env.resolve_mode(GuardMode::Interactive)?;
            return Ok(Self {
                embedded,
                project: None,
                scope: Scope::Global,
                effective_mode,
                perimeter: PerimeterPreset::Off,
                global_perimeter: machine.global_perimeter,
                session_unlocks: Arc::new(SessionUnlocks::empty()),
                env: env.clone(),
            });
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
    pub fn embedded(&self) -> &EmbeddedPolicies {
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

    /// Returns the repository perimeter preset for this engine.
    #[must_use]
    pub const fn perimeter(&self) -> PerimeterPreset {
        self.perimeter
    }

    /// Returns the machine (OS/home) perimeter preset loaded for this engine.
    #[must_use]
    pub const fn global_perimeter(&self) -> GlobalPerimeter {
        self.global_perimeter
    }

    /// Returns `true` when `--scope global` resolved to a valid `global_perimeter: off` no-op.
    #[must_use]
    pub const fn is_global_noop(&self) -> bool {
        matches!(self.scope, Scope::Global)
            && matches!(self.global_perimeter, GlobalPerimeter::Off)
            && self.project.is_none()
    }

    /// Returns `true` when Level 2 project rules are active (`Scope::Repo` with project config).
    #[must_use]
    pub const fn is_level2_active(&self) -> bool {
        matches!(self.scope, Scope::Repo) && self.project.is_some()
    }

    /// Returns a clone with Level 2 project rules disabled so only Tier 1 applies.
    #[must_use]
    pub(crate) fn tier1_only(&self) -> Self {
        let mut cloned = self.without_session_unlocks();
        cloned.project = None;
        cloned
    }

    /// Parses and activates [`SessionUnlocks`] from the captured environment.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] when `LLM_LOOP_*` contains invalid UTF-8 or a
    /// malformed, oversized, or overbroad `LLM_LOOP_UNLOCK`/`LLM_LOOP_TURN`
    /// value on an executor turn (fail-closed).
    pub fn with_session_unlocks_from_env(mut self) -> Result<Self, PolicyError> {
        let unlocks = SessionUnlocks::from_env(self.scope, &self.env)?;
        self.session_unlocks = Arc::new(unlocks);
        Ok(self)
    }

    /// Returns a clone with session unlocks disabled (used for hardlink checks).
    #[must_use]
    pub(crate) fn without_session_unlocks(&self) -> Self {
        let mut cloned = self.clone();
        cloned.session_unlocks = Arc::new(SessionUnlocks::empty());
        cloned
    }

    /// Returns `true` when a valid executor turn activated session unlocks.
    #[must_use]
    pub fn is_session_unlocks_active(&self) -> bool {
        self.is_level2_active() && self.session_unlocks.is_active()
    }

    /// Returns `true` when the repo-relative path is unlocked for Level 2 in this turn.
    #[must_use]
    pub fn is_level2_path_unlocked(&self, repo_rel: &str) -> bool {
        if !self.is_level2_active() {
            return false;
        }
        let normalized = unlocks::normalize_repo_rel(repo_rel);
        self.session_unlocks.matches_path(&normalized)
    }

    /// Returns `true` when the repo-relative directory subtree is unlocked for Level 2.
    #[must_use]
    pub fn is_level2_subtree_unlocked(&self, repo_rel_dir: &str) -> bool {
        if !self.is_level2_active() {
            return false;
        }
        let normalized = unlocks::normalize_repo_rel(repo_rel_dir);
        self.session_unlocks.matches_subtree(&normalized)
    }

    /// Builds the contextual unlock hint suffix for a `Deny` reason.
    #[must_use]
    pub(crate) fn format_unlock_deny_suffix(
        &self,
        repo_rel: Option<&str>,
        is_tier1: bool,
    ) -> String {
        if !self.is_level2_active() {
            return String::new();
        }
        self.session_unlocks.format_deny_suffix(repo_rel, is_tier1)
    }

    /// Returns `true` when Tier 1B project perimeter is active (`repo-hardened` or `full`).
    #[must_use]
    pub const fn tier_1b_active(&self) -> bool {
        matches!(
            self.perimeter,
            PerimeterPreset::RepoHardened | PerimeterPreset::Full
        )
    }

    /// Returns `true` when Tier 1C home/global perimeter is active.
    #[must_use]
    pub const fn tier_1c_active(&self) -> bool {
        match self.scope {
            Scope::Repo => matches!(self.perimeter, PerimeterPreset::Full),
            Scope::Global => !matches!(self.global_perimeter, GlobalPerimeter::Off),
        }
    }

    /// Returns `true` when the global `strict-home` preset (`~/.ssh`, `~/.aws`) is active.
    #[must_use]
    pub const fn strict_home_active(&self) -> bool {
        matches!(self.scope, Scope::Global)
            && matches!(self.global_perimeter, GlobalPerimeter::StrictHome)
    }

    /// Returns the compiled active project self-protection `GlobSet`.
    #[must_use]
    pub fn active_project_self_protection_set(&self) -> &globset::GlobSet {
        if self.tier_1b_active() {
            self.embedded.project_1b_active_set()
        } else {
            self.embedded.project_self_protection_set()
        }
    }

    /// Returns the compiled active global home `GlobSet`.
    #[must_use]
    pub fn active_home_globs_set(&self) -> &globset::GlobSet {
        if self.strict_home_active() {
            self.embedded.global_home_1c_strict_set()
        } else if self.tier_1c_active() {
            self.embedded.global_home_1c_set()
        } else {
            self.embedded.global_home_globs_set()
        }
    }

    /// Returns the active project protection glob patterns.
    #[must_use]
    pub fn active_project_globs(&self) -> Vec<String> {
        let hard = &self.embedded.hard_invariants;
        let mut globs = hard.project_globs.clone();
        if self.tier_1b_active() {
            globs.extend(hard.tier_1b_project_globs.iter().cloned());
        }
        globs
    }

    /// Returns the active global home protection glob patterns.
    #[must_use]
    pub fn active_home_globs(&self) -> Vec<String> {
        let hard = &self.embedded.hard_invariants;
        let mut globs = hard.global_home_globs.clone();
        if self.tier_1c_active() {
            globs.extend(hard.tier_1c_global_home_globs.iter().cloned());
        }
        if self.strict_home_active() {
            globs.extend(hard.tier_1c_strict_home_globs.iter().cloned());
        }
        globs
    }

    /// Returns the active global absolute protection paths.
    #[must_use]
    pub fn active_global_absolute_paths(&self) -> Vec<String> {
        let hard = &self.embedded.hard_invariants;
        let mut paths = hard.global_absolute_paths.clone();
        if self.tier_1c_active() {
            paths.extend(hard.tier_1c_global_absolute_paths.iter().cloned());
        }
        paths
    }

    /// Builds a `quality_configs` decision: always `Deny` (never `ForceAsk`).
    #[must_use]
    pub fn quality_config_decision(&self, reason: impl Into<String>) -> Decision {
        Decision::deny(reason)
    }

    /// Builds a `governance_files` / justified-security decision:
    /// `Allow` in `Interactive`, `Deny` in `Strict` (never `ForceAsk`).
    #[must_use]
    pub fn governance_decision(&self, reason: impl Into<String>) -> Decision {
        match self.effective_mode {
            GuardMode::Interactive => Decision::allow(),
            GuardMode::Strict => Decision::deny(reason),
        }
    }

    /// Builds a Tier 1B perimeter decision: `Allow` when `perimeter: off`,
    /// otherwise `Deny` (never `ForceAsk`).
    #[must_use]
    pub fn perimeter_1b_decision(&self, reason: impl Into<String>) -> Decision {
        if matches!(self.perimeter, PerimeterPreset::Off) {
            Decision::allow()
        } else {
            Decision::deny(reason)
        }
    }
}

pub(crate) fn read_verified_regular_bytes(
    path: &Path,
    link_meta: &fs::Metadata,
    max_bytes: u64,
    label: &str,
) -> Result<Vec<u8>, PolicyError> {
    read_verified_regular_bytes_inner(path, link_meta, max_bytes, label, false)
}

fn read_verified_regular_bytes_inner(
    path: &Path,
    link_meta: &fs::Metadata,
    max_bytes: u64,
    label: &str,
    reject_hardlink: bool,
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
        if reject_hardlink && fd_meta.nlink() > 1 {
            return Err(PolicyError::new(format!(
                "open {label} '{}' must not be a hardlink alias (nlink={}) (fail-closed)",
                path.display(),
                fd_meta.nlink()
            )));
        }
        if fd_meta.dev() != link_meta.dev() || fd_meta.ino() != link_meta.ino() {
            return Err(PolicyError::new(format!(
                "{label} '{}' changed identity between stat and open (fail-closed)",
                path.display()
            )));
        }
    }
    #[cfg(not(unix))]
    let _ = (link_meta, reject_hardlink);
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

pub(crate) fn read_verified_regular_utf8_no_hardlink(
    path: &Path,
    link_meta: &fs::Metadata,
    max_bytes: u64,
    label: &str,
) -> Result<String, PolicyError> {
    let bytes = read_verified_regular_bytes_inner(path, link_meta, max_bytes, label, true)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn active_unlock_engine() -> Result<PolicyEngine, PolicyError> {
        let env = GuardEnv {
            llm_loop_run: Some("1".to_owned()),
            llm_loop_role: Some("executor".to_owned()),
            llm_loop_turn: Some("turn-1".to_owned()),
            llm_loop_unlock: Some(r#"["Makefile"]"#.to_owned()),
            ..GuardEnv::default()
        };
        let json = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive"}"#;
        PolicyEngine::from_project_json(Some(json), &env)?.with_session_unlocks_from_env()
    }

    #[test]
    fn tier1_only_and_without_session_unlocks_strip_unlocks() -> Result<(), String> {
        let engine = active_unlock_engine().map_err(|err| err.to_string())?;
        assert!(engine.is_session_unlocks_active());
        assert!(engine.is_level2_path_unlocked("Makefile"));

        let tier1 = engine.tier1_only();
        assert!(!tier1.is_session_unlocks_active());
        assert!(!tier1.is_level2_path_unlocked("Makefile"));
        assert_eq!(tier1.format_unlock_deny_suffix(Some("Makefile"), true), "");

        let stripped = engine.without_session_unlocks();
        assert!(!stripped.is_session_unlocks_active());
        assert!(!stripped.is_level2_path_unlocked("Makefile"));
        assert!(engine.is_level2_path_unlocked("Makefile"));
        Ok(())
    }

    #[test]
    fn format_unlock_deny_suffix_delegates_only_when_level2_active() -> Result<(), String> {
        let engine = active_unlock_engine().map_err(|err| err.to_string())?;
        assert_eq!(
            engine.format_unlock_deny_suffix(Some("Makefile"), true),
            " (Tier 1 self-protection cannot be unlocked via LLM_LOOP_UNLOCK / --unlock)"
        );
        assert_eq!(
            engine.format_unlock_deny_suffix(Some("Makefile"), false),
            " (LLM_LOOP_UNLOCK entry 'Makefile' matches only that exact path; use 'Makefile/' or 'Makefile/**')"
        );
        assert_eq!(engine.format_unlock_deny_suffix(Some("other"), false), "");
        Ok(())
    }
}
