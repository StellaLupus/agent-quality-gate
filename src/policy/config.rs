//! Canonical `.quality-gate.json` schema and strict fail-closed validation.

use globset::GlobBuilder;
use semver::Version;
use serde::Deserialize;

use super::PolicyError;
use super::embedded::{EmbeddedPolicies, build_glob_set};

const SUPPORTED_SCHEMA_VERSION: u32 = 1;

const LEVEL1_SAMPLE_PATHS: &[&str] = &[
    ".quality-gate",
    ".quality-gate/config.json",
    ".quality-gate.json",
    ".agents",
    ".agents/hooks.json",
    ".claude/settings.json",
    ".claude/CLAUDE.md",
    ".mcp.json",
    ".claude/.mcp.json",
    ".opencode",
    ".opencode/config.json",
    "opencode.json",
    "opencode.jsonc",
    ".cursor/hooks.json",
    ".codex/hooks.json",
    ".git",
    ".git/hooks",
    ".git/hooks/pre-commit",
    ".git/config",
    ".git/config.worktree",
    ".git/commondir",
    ".git/info",
    ".git/info/exclude",
    ".git/worktrees",
    ".git/worktrees/w/HEAD",
    ".git/modules",
    ".git/modules/m/config",
    ".gitattributes",
    ".gitmodules",
    "sub/.git/config",
    "sub/.claude/settings.json",
    "sub/.cursor/hooks.json",
    "sub/.codex/hooks.json",
];

const LEVEL1_PROTECTED_DIR_SEGMENTS: &[&str] = &[
    ".git",
    ".claude",
    ".cursor",
    ".codex",
    ".agents",
    ".quality-gate",
    ".opencode",
];

/// Supported Git forge identifiers in `.quality-gate.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Forge {
    Github,
    Forgejo,
    Gitverse,
}

/// Repository quality profile in `.quality-gate.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Profile {
    WrapFreeze,
    BrownfieldRatchet,
    GreenfieldStrict,
}

/// Guard enforcement mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GuardMode {
    #[default]
    Interactive,
    Strict,
}

/// Test-tampering guard enforcement mode (only `strict` is permitted in v0.1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TestTamperGuard {
    #[default]
    Strict,
}

/// Stack entry declaring a language root in `.quality-gate.json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StackEntry {
    pub lang: String,
    pub root: String,
}

/// Project-level protection configuration under `protect` in `.quality-gate.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProtectConfig {
    pub extra_globs: Vec<String>,
    pub extra_mixed_manifests: Vec<serde_json::Value>,
    pub test_tamper_guard: TestTamperGuard,
    pub max_new_suppressions: usize,
    pub ignore_suppression_paths: Vec<String>,
    pub allowed_suppressions: Vec<String>,
}

/// Proof-of-done configuration under `proof_of_done` in `.quality-gate.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProofOfDoneConfig {
    pub require_fresh_check: bool,
    pub check_cmd_patterns: Vec<String>,
    pub run_check_in_stop_hook: bool,
}

/// Canonical `.quality-gate.json` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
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

    if !config.protect.extra_mixed_manifests.is_empty() {
        return Err(PolicyError::new(
            "protect.extra_mixed_manifests is not supported in v0.1 and must be empty",
        ));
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
            "quality-guard version {current} is older than required min_engine_version {required}; please upgrade quality-guard"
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
    let normalized = raw_pattern.replace('\\', "/");
    if is_absolute_pattern(&normalized) {
        return Err(PolicyError::new(format!(
            "protect.ignore_suppression_paths must not contain absolute path '{raw_pattern}'"
        )));
    }
    if normalized.split('/').any(|seg| seg == "..") {
        return Err(PolicyError::new(format!(
            "protect.ignore_suppression_paths must not contain '..' segment in '{raw_pattern}'"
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

    let self_set = embedded.project_self_protection_set();
    if self_set.is_match(&normalized)
        || LEVEL1_SAMPLE_PATHS
            .iter()
            .any(|sample| matcher.is_match(sample))
        || pattern_weakens_nested_level1_dir(&normalized, self_set)
    {
        return Err(PolicyError::new(format!(
            "protect.ignore_suppression_paths entry '{raw_pattern}' cannot weaken Level 1 self-protection"
        )));
    }
    Ok(())
}

fn pattern_weakens_nested_level1_dir(normalized: &str, self_set: &globset::GlobSet) -> bool {
    let segments: Vec<&str> = normalized.split('/').collect();
    for (idx, seg) in segments.iter().enumerate() {
        if !segment_matches_level1_dir(seg) {
            continue;
        }
        let suffix = segments[idx..].join("/");
        if self_set.is_match(&suffix) {
            return true;
        }
        let Ok(suffix_glob) = GlobBuilder::new(&suffix)
            .literal_separator(true)
            .case_insensitive(true)
            .build()
        else {
            return true;
        };
        let suffix_matcher = suffix_glob.compile_matcher();
        if LEVEL1_SAMPLE_PATHS
            .iter()
            .any(|sample| suffix_matcher.is_match(sample))
        {
            return true;
        }
    }
    false
}

fn segment_matches_level1_dir(seg: &str) -> bool {
    if LEVEL1_PROTECTED_DIR_SEGMENTS
        .iter()
        .any(|protected| seg.eq_ignore_ascii_case(protected))
    {
        return true;
    }
    let Ok(seg_glob) = GlobBuilder::new(seg)
        .literal_separator(true)
        .case_insensitive(true)
        .build()
    else {
        return true;
    };
    let seg_matcher = seg_glob.compile_matcher();
    LEVEL1_PROTECTED_DIR_SEGMENTS
        .iter()
        .any(|protected| seg_matcher.is_match(protected))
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
