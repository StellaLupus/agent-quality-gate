//! Canonical `.quality-gate.json` schema and strict fail-closed validation.

use std::fmt;

use globset::GlobBuilder;
use semver::Version;
use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use super::PolicyError;
use super::embedded::{EmbeddedPolicies, build_glob_set};
use super::glob_overlap::{GlobOverlapOpts, glob_overlaps_policy_pattern};
use super::json_strict::parse_json_no_duplicates;

const SUPPORTED_SCHEMA_VERSION: u32 = 1;

/// Supported Git forge identifiers in `.quality-gate.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Forge {
    Github,
    Forgejo,
    Gitverse,
}

/// Repository quality profile in `.quality-gate.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Profile {
    WrapFreeze,
    BrownfieldRatchet,
    GreenfieldStrict,
}

/// Guard enforcement mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum GuardMode {
    #[default]
    Interactive,
    Strict,
}

/// Test-tampering guard enforcement mode (only `strict` is permitted in v0.1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TestTamperGuard {
    #[default]
    Strict,
}

/// Stack entry declaring a language root in `.quality-gate.json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StackEntry {
    pub lang: String,
    pub root: String,
}

/// Project-level protection configuration under `protect` in `.quality-gate.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProtectConfig {
    pub extra_globs: Vec<String>,
    pub extra_mixed_manifests: Vec<serde_json::Value>,
    pub test_tamper_guard: TestTamperGuard,
    pub max_new_suppressions: usize,
    pub ignore_suppression_paths: Vec<String>,
    pub allowed_suppressions: Vec<String>,
}

/// Repository perimeter preset opt-in tier.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PerimeterPreset {
    #[default]
    Off,
    RepoHardened,
    Full,
}

impl PerimeterPreset {
    /// Returns the canonical kebab-case label for this preset.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::RepoHardened => "repo-hardened",
            Self::Full => "full",
        }
    }

    /// Parses a kebab-case perimeter preset name.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "off" => Some(Self::Off),
            "repo-hardened" => Some(Self::RepoHardened),
            "full" => Some(Self::Full),
            _ => None,
        }
    }
}

/// Proof-of-done stop-gate mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProofOfDoneMode {
    #[default]
    Off,
    DiffOnly,
    Receipt,
}

impl ProofOfDoneMode {
    /// Returns the canonical kebab-case label for this mode.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::DiffOnly => "diff-only",
            Self::Receipt => "receipt",
        }
    }

    /// Parses a kebab-case proof-of-done mode name.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "off" => Some(Self::Off),
            "diff-only" => Some(Self::DiffOnly),
            "receipt" => Some(Self::Receipt),
            _ => None,
        }
    }
}

/// Proof-of-done configuration under `proof_of_done` in `.quality-gate.json`.
///
/// New configs use `mode`. Legacy v0.2 configs may omit `mode` and use
/// `require_fresh_check` / `run_check_in_stop_hook`; mixing both is rejected by validation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ProofOfDoneConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<ProofOfDoneMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub require_fresh_check: Option<bool>,
    pub check_cmd_patterns: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_check_in_stop_hook: Option<bool>,
    #[serde(skip)]
    pub(crate) require_fresh_check_present: bool,
    #[serde(skip)]
    pub(crate) run_check_in_stop_hook_present: bool,
}

impl ProofOfDoneConfig {
    /// Returns the effective stop-gate mode, mapping legacy v0.2 fields when `mode` is absent.
    #[must_use]
    pub const fn effective_mode(&self) -> ProofOfDoneMode {
        match self.mode {
            Some(mode) => mode,
            None if matches!(self.require_fresh_check, Some(true)) => ProofOfDoneMode::Receipt,
            None => ProofOfDoneMode::Off,
        }
    }
}

impl<'de> Deserialize<'de> for ProofOfDoneConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_map(ProofOfDoneVisitor)
    }
}

const PROOF_OF_DONE_FIELDS: &[&str] = &[
    "mode",
    "require_fresh_check",
    "check_cmd_patterns",
    "run_check_in_stop_hook",
];

struct ProofOfDoneVisitor;

fn reject_duplicate_field<E: de::Error>(seen: bool, field: &str) -> Result<(), E> {
    if seen {
        Err(E::custom(format!("duplicate field `{field}`")))
    } else {
        Ok(())
    }
}

fn parse_legacy_bool<E: de::Error>(
    field: &str,
    value: &serde_json::Value,
) -> Result<Option<bool>, E> {
    match value {
        serde_json::Value::Null => Ok(None),
        serde_json::Value::Bool(val) => Ok(Some(*val)),
        _ => Err(E::custom(format!(
            "field `{field}` must be a boolean or null"
        ))),
    }
}

impl<'de> Visitor<'de> for ProofOfDoneVisitor {
    type Value = ProofOfDoneConfig;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(
            "a proof_of_done object with optional keys mode, require_fresh_check, check_cmd_patterns, run_check_in_stop_hook",
        )
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut config = ProofOfDoneConfig::default();
        let mut seen_mode = false;
        let mut seen_require = false;
        let mut seen_patterns = false;
        let mut seen_run_in_stop = false;

        while let Some((key, value)) = map.next_entry::<String, serde_json::Value>()? {
            match key.as_str() {
                "mode" => {
                    reject_duplicate_field(seen_mode, "mode")?;
                    seen_mode = true;
                    config.mode = Some(serde_json::from_value(value).map_err(de::Error::custom)?);
                }
                "require_fresh_check" => {
                    reject_duplicate_field(seen_require, "require_fresh_check")?;
                    seen_require = true;
                    config.require_fresh_check_present = true;
                    config.require_fresh_check = parse_legacy_bool("require_fresh_check", &value)?;
                }
                "check_cmd_patterns" => {
                    reject_duplicate_field(seen_patterns, "check_cmd_patterns")?;
                    seen_patterns = true;
                    config.check_cmd_patterns =
                        serde_json::from_value(value).map_err(de::Error::custom)?;
                }
                "run_check_in_stop_hook" => {
                    reject_duplicate_field(seen_run_in_stop, "run_check_in_stop_hook")?;
                    seen_run_in_stop = true;
                    config.run_check_in_stop_hook_present = true;
                    config.run_check_in_stop_hook =
                        parse_legacy_bool("run_check_in_stop_hook", &value)?;
                }
                other => return Err(de::Error::unknown_field(other, PROOF_OF_DONE_FIELDS)),
            }
        }
        Ok(config)
    }
}

/// Canonical `.quality-gate.json` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectConfig {
    pub schema_version: u32,
    pub min_engine_version: String,
    #[serde(default)]
    pub forge: Option<Forge>,
    #[serde(default)]
    pub profile: Option<Profile>,
    #[serde(default)]
    pub stacks: Vec<StackEntry>,
    #[serde(default)]
    pub mode: GuardMode,
    #[serde(default)]
    pub perimeter: PerimeterPreset,
    #[serde(default)]
    pub protect: ProtectConfig,
    #[serde(default)]
    pub proof_of_done: ProofOfDoneConfig,
}

/// Validates a parsed [`ProjectConfig`] against v0.1 invariants and Level 1 rules.
///
/// # Errors
///
/// Returns [`PolicyError`] if `schema_version != 1`, `min_engine_version` is invalid
/// or higher than `current_version`, `extra_mixed_manifests` is non-empty, or any
/// `protect` entry attempts to weaken Level 1 invariants.
pub fn validate_project_config(
    config: &ProjectConfig,
    embedded: &EmbeddedPolicies,
    current_version: &str,
) -> Result<(), PolicyError> {
    if config.schema_version != SUPPORTED_SCHEMA_VERSION {
        return Err(PolicyError::new(format!(
            "unsupported .quality-gate.json schema_version {} (expected {SUPPORTED_SCHEMA_VERSION})",
            config.schema_version
        )));
    }

    validate_min_engine_version(&config.min_engine_version, current_version)?;
    validate_project_config_body(config, embedded)
}

/// Parses and validates a candidate `.quality-gate.json` without comparing
/// `min_engine_version` against the currently running binary version.
///
/// When `base_min_version` is `Some`, verifies that `after.min_engine_version`
/// is a valid `SemVer` `>= base_min_version` (preventing version downgrades while
/// allowing upgrades to versions newer than the running engine).
///
/// # Errors
///
/// Returns [`PolicyError`] if the JSON is malformed or has duplicate keys,
/// `schema_version != 1`, `min_engine_version` is invalid or downgraded, or any
/// `protect` setting violates v0.1 / Level 1 invariants.
pub fn validate_candidate_project_config(
    after_raw: &str,
    base_min_version: Option<&str>,
    embedded: &EmbeddedPolicies,
) -> Result<ProjectConfig, PolicyError> {
    let config: ProjectConfig = parse_json_no_duplicates(after_raw)
        .map_err(|err| PolicyError::new(format!("invalid .quality-gate.json: {err}")))?;

    if config.schema_version != SUPPORTED_SCHEMA_VERSION {
        return Err(PolicyError::new(format!(
            "unsupported .quality-gate.json schema_version {} (expected {SUPPORTED_SCHEMA_VERSION})",
            config.schema_version
        )));
    }

    let after_ver = Version::parse(&config.min_engine_version).map_err(|err| {
        PolicyError::new(format!(
            "invalid min_engine_version '{}': expected strict SemVer ({err})",
            config.min_engine_version
        ))
    })?;

    if let Some(base_raw) = base_min_version {
        let base_ver = Version::parse(base_raw).map_err(|err| {
            PolicyError::new(format!(
                "invalid base min_engine_version '{base_raw}': expected strict SemVer ({err})"
            ))
        })?;
        if after_ver < base_ver {
            return Err(PolicyError::new(format!(
                "candidate .quality-gate.json downgrades min_engine_version from {base_ver} to {after_ver}"
            )));
        }
    }

    validate_project_config_body(&config, embedded)?;
    Ok(config)
}

fn validate_project_config_body(
    config: &ProjectConfig,
    embedded: &EmbeddedPolicies,
) -> Result<(), PolicyError> {
    validate_proof_of_done_config(&config.proof_of_done)?;

    if !config.protect.extra_mixed_manifests.is_empty() {
        return Err(PolicyError::new(
            "protect.extra_mixed_manifests is not supported in v0.1 and must be empty",
        ));
    }

    for extra in &config.protect.extra_globs {
        validate_extra_glob(extra)?;
    }
    let _ = build_glob_set(&config.protect.extra_globs)?;

    for path_glob in &config.protect.ignore_suppression_paths {
        validate_ignore_suppression_path(path_glob, embedded)?;
    }

    for entry in &config.protect.allowed_suppressions {
        validate_allowed_suppression(entry, embedded)?;
    }

    Ok(())
}

fn validate_proof_of_done_config(config: &ProofOfDoneConfig) -> Result<(), PolicyError> {
    let require_present =
        config.require_fresh_check_present || config.require_fresh_check.is_some();
    let run_present =
        config.run_check_in_stop_hook_present || config.run_check_in_stop_hook.is_some();

    if config.mode.is_some() {
        if require_present || run_present {
            return Err(PolicyError::new(
                "proof_of_done.mode must not be combined with legacy require_fresh_check/run_check_in_stop_hook fields (fail-closed)",
            ));
        }
        return Ok(());
    }

    if config.run_check_in_stop_hook == Some(true) && config.require_fresh_check != Some(true) {
        return Err(PolicyError::new(
            "proof_of_done.run_check_in_stop_hook=true requires legacy require_fresh_check=true when mode is omitted (fail-closed)",
        ));
    }
    Ok(())
}

fn validate_extra_glob(extra: &str) -> Result<(), PolicyError> {
    if extra.is_empty() || extra.trim() != extra {
        return Err(PolicyError::new(format!(
            "protect.extra_globs entry '{extra}' must not be empty or whitespace-padded"
        )));
    }
    if extra.contains(['{', '}']) {
        return Err(PolicyError::new(format!(
            "protect.extra_globs entry '{extra}' must not contain brace alternation '{{...}}'"
        )));
    }
    if extra.contains('\\') {
        return Err(PolicyError::new(format!(
            "protect.extra_globs entry '{extra}' must use '/' separators, not backslashes"
        )));
    }
    if is_absolute_pattern(extra) {
        return Err(PolicyError::new(format!(
            "protect.extra_globs entry '{extra}' must be a repo-relative glob, not an absolute path"
        )));
    }
    if extra.ends_with('/') {
        return Err(PolicyError::new(format!(
            "protect.extra_globs entry '{extra}' must not have a trailing '/'"
        )));
    }
    if extra.contains("//") {
        return Err(PolicyError::new(format!(
            "protect.extra_globs entry '{extra}' must not contain empty path segments '//'"
        )));
    }
    if extra.split('/').any(|seg| seg == "." || seg == "..") {
        return Err(PolicyError::new(format!(
            "protect.extra_globs entry '{extra}' must not contain '.' or '..' segments"
        )));
    }
    Ok(())
}

fn validate_min_engine_version(required_raw: &str, current_raw: &str) -> Result<(), PolicyError> {
    let required = Version::parse(required_raw).map_err(|err| {
        PolicyError::new(format!(
            "invalid min_engine_version '{required_raw}': expected strict SemVer ({err})"
        ))
    })?;
    let current = Version::parse(current_raw).map_err(|err| {
        PolicyError::new(format!(
            "invalid current engine version '{current_raw}': {err}"
        ))
    })?;
    if current < required {
        return Err(PolicyError::new(format!(
            "quality-guard version {current} is older than required min_engine_version {required}; run `quality-guard self-update` (or install with `curl -fsSL --proto '=https' --proto-default https --tlsv1.2 github.com/StellaLupus/agent-quality-gate/releases/latest/download/install.sh | sh`)"
        )));
    }
    Ok(())
}

fn validate_ignore_suppression_path(
    raw_pattern: &str,
    embedded: &EmbeddedPolicies,
) -> Result<(), PolicyError> {
    if raw_pattern.is_empty() || raw_pattern.trim() != raw_pattern {
        return Err(PolicyError::new(format!(
            "protect.ignore_suppression_paths entry '{raw_pattern}' must not be empty or whitespace-padded"
        )));
    }
    if raw_pattern.contains(['{', '}']) {
        return Err(PolicyError::new(format!(
            "protect.ignore_suppression_paths entry '{raw_pattern}' must not contain brace alternation '{{...}}'"
        )));
    }
    let slash_norm = raw_pattern.replace('\\', "/");
    if is_absolute_pattern(&slash_norm) {
        return Err(PolicyError::new(format!(
            "protect.ignore_suppression_paths must not contain absolute path '{raw_pattern}'"
        )));
    }
    if slash_norm.split('/').any(|seg| seg == "..") {
        return Err(PolicyError::new(format!(
            "protect.ignore_suppression_paths must not contain '..' segment in '{raw_pattern}'"
        )));
    }
    let normalized = slash_norm
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect::<Vec<_>>()
        .join("/");
    if normalized.is_empty() {
        return Err(PolicyError::new(format!(
            "protect.ignore_suppression_paths entry '{raw_pattern}' must not normalize to an empty path"
        )));
    }

    let matcher = GlobBuilder::new(&normalized)
        .literal_separator(true)
        .case_insensitive(true)
        .build()
        .map_err(|err| {
            PolicyError::new(format!(
                "invalid glob in protect.ignore_suppression_paths '{raw_pattern}': {err}"
            ))
        })?
        .compile_matcher();

    let opts = GlobOverlapOpts {
        match_policy_ancestors: false,
        wildcard_matches_leading_dot: true,
        cross_slash_wildcards: false,
    };
    let overlaps_project = embedded
        .hard_invariants
        .project_globs
        .iter()
        .chain(embedded.hard_invariants.tier_1b_project_globs.iter())
        .any(|pat| glob_overlaps_policy_pattern(&matcher, &normalized, pat, opts));
    let normalized_lower = normalized.to_ascii_lowercase();
    let covers_git_info_exclude =
        normalized_lower == ".git/info" || normalized_lower.ends_with("/.git/info");
    if embedded.project_1b_active_set().is_match(&normalized)
        || overlaps_project
        || covers_git_info_exclude
    {
        return Err(PolicyError::new(format!(
            "protect.ignore_suppression_paths entry '{raw_pattern}' cannot weaken Level 1 self-protection"
        )));
    }
    Ok(())
}

fn is_absolute_pattern(normalized: &str) -> bool {
    if normalized.starts_with('/') {
        return true;
    }
    let bytes = normalized.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn validate_allowed_suppression(
    entry: &str,
    embedded: &EmbeddedPolicies,
) -> Result<(), PolicyError> {
    let Some((tool, rule)) = entry.split_once(':') else {
        return Err(PolicyError::new(format!(
            "protect.allowed_suppressions entry '{entry}' must use '<tool>:<rule>' format"
        )));
    };
    if tool.is_empty() || rule.is_empty() || tool.trim() != tool || rule.trim() != rule {
        return Err(PolicyError::new(format!(
            "protect.allowed_suppressions entry '{entry}' has empty or whitespace-padded tool/rule"
        )));
    }
    if !embedded
        .suppressions
        .allowed_tools
        .iter()
        .any(|t| t == tool)
    {
        return Err(PolicyError::new(format!(
            "protect.allowed_suppressions entry '{entry}' uses unknown tool '{tool}'"
        )));
    }
    if rule
        .chars()
        .any(|ch| ch.is_whitespace() || matches!(ch, '*' | '?' | '[' | ']' | ','))
    {
        return Err(PolicyError::new(format!(
            "protect.allowed_suppressions entry '{entry}' must not contain wildcards, commas, or whitespace"
        )));
    }

    let rule_lower = rule.to_ascii_lowercase();
    if embedded
        .suppressions
        .global_forbidden_rules
        .iter()
        .any(|forbidden| forbidden.eq_ignore_ascii_case(&rule_lower))
    {
        return Err(PolicyError::new(format!(
            "protect.allowed_suppressions entry '{entry}' attempts to weaken a Level 1 rule"
        )));
    }

    if is_forbidden_tool_rule(tool, rule, embedded) {
        return Err(PolicyError::new(format!(
            "protect.allowed_suppressions entry '{entry}' attempts to allow a forbidden or security rule"
        )));
    }
    Ok(())
}

fn is_forbidden_tool_rule(tool: &str, rule: &str, embedded: &EmbeddedPolicies) -> bool {
    let rule_lower = rule.to_ascii_lowercase();
    let normalized_rule = if matches!(tool, "rust" | "clippy") {
        rule_lower.strip_prefix("clippy::").unwrap_or(&rule_lower)
    } else {
        &rule_lower
    };

    if embedded
        .suppressions
        .forbidden_exact_rules_by_tool
        .get(tool)
        .is_some_and(|exact_list| {
            exact_list
                .iter()
                .any(|forbidden| forbidden.eq_ignore_ascii_case(normalized_rule))
        })
    {
        return true;
    }

    if is_qualified_js_eval_rule(tool, normalized_rule) {
        return true;
    }

    let Some(prefixes) = embedded
        .suppressions
        .security_rule_prefixes_by_tool
        .get(tool)
    else {
        return false;
    };
    for prefix in prefixes {
        let prefix_lower = prefix.to_ascii_lowercase();
        if tool == "ruff" && prefix_lower == "s" {
            if is_ruff_security_code(normalized_rule) {
                return true;
            }
            continue;
        }
        if normalized_rule == prefix_lower || normalized_rule.starts_with(&prefix_lower) {
            return true;
        }
    }
    false
}

pub(crate) fn is_qualified_js_eval_rule(tool: &str, rule_lower: &str) -> bool {
    matches!(tool, "eslint" | "oxlint")
        && (rule_lower.ends_with("/no-eval") || rule_lower.ends_with("/no-implied-eval"))
}

fn is_ruff_security_code(rule_lower: &str) -> bool {
    let Some(rest) = rule_lower.strip_prefix('s') else {
        return false;
    };
    rest.is_empty() || rest.bytes().all(|b| b.is_ascii_digit())
}
