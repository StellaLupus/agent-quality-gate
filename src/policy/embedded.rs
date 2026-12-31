//! Embedded Level 1 (Tier 1A/1B/1C) and Level 2 policy registries compiled into the binary.

use std::collections::BTreeMap;

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use serde::Deserialize;

use super::PolicyError;
use super::json_strict::parse_json_no_duplicates;

const HARD_INVARIANTS_JSON: &str = include_str!("../../policies/hard-invariants.json");
const PROTECTED_GLOBS_JSON: &str = include_str!("../../policies/protected-globs.json");
const MIXED_MANIFESTS_JSON: &str = include_str!("../../policies/mixed-manifests.json");
const SUPPRESSIONS_JSON: &str = include_str!("../../policies/suppressions.json");
const TEST_TAMPERING_JSON: &str = include_str!("../../policies/test-tampering.json");

/// Self-protection invariants split into Tier 1A (always active), Tier 1B (repo opt-in),
/// and Tier 1C (home/global opt-in).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HardInvariants {
    pub global_absolute_paths: Vec<String>,
    pub global_home_globs: Vec<String>,
    pub project_globs: Vec<String>,
    pub tier_1b_project_globs: Vec<String>,
    pub tier_1c_global_absolute_paths: Vec<String>,
    pub tier_1c_global_home_globs: Vec<String>,
    pub tier_1c_strict_home_globs: Vec<String>,
    pub ci_skip_markers: Vec<String>,
    pub protected_env_vars: Vec<String>,
}

/// Level 2 protected files split into always-denied quality configs and governance files.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectedGlobs {
    pub quality_configs: Vec<String>,
    pub governance_files: Vec<String>,
}

/// Protected structural sections of mixed manifest files.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MixedManifests {
    pub pyproject_toml: Vec<String>,
    pub cargo_toml: Vec<String>,
    pub package_json: Vec<String>,
    pub dotnet_project: Vec<String>,
    pub pom_xml: Vec<String>,
}

/// Inline suppression rules, allowed tool vocabulary, and justification policy.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SuppressionRules {
    pub allowed_tools: Vec<String>,
    pub bare_and_file_markers: Vec<String>,
    pub cfg_attr_directives: Vec<String>,
    pub security_markers: Vec<String>,
    pub global_forbidden_rules: Vec<String>,
    pub forbidden_exact_rules_by_tool: BTreeMap<String, Vec<String>>,
    pub security_rule_prefixes_by_tool: BTreeMap<String, Vec<String>>,
    pub justification_keywords: Vec<String>,
    pub min_justification_non_ws_chars: usize,
    pub placeholder_stop_words: Vec<String>,
}

/// Test-skip and test-focus tampering markers.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestTamperingRules {
    pub markers: Vec<String>,
}

/// All embedded policy registries along with their compiled `GlobSet` matchers.
#[derive(Debug, Clone)]
pub struct EmbeddedPolicies {
    pub hard_invariants: HardInvariants,
    pub protected_globs: ProtectedGlobs,
    pub mixed_manifests: MixedManifests,
    pub suppressions: SuppressionRules,
    pub test_tampering: TestTamperingRules,
    project_self_protection_set: GlobSet,
    project_1b_active_set: GlobSet,
    global_home_globs_set: GlobSet,
    global_home_1c_set: GlobSet,
    global_home_1c_strict_set: GlobSet,
    quality_configs_set: GlobSet,
    governance_files_set: GlobSet,
    protected_globs_set: GlobSet,
}

impl EmbeddedPolicies {
    /// Loads and compiles all embedded JSON policy registries.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if any embedded registry fails strict JSON parsing
    /// or glob compilation.
    pub fn load() -> Result<Self, PolicyError> {
        let hard_invariants: HardInvariants = parse_json_no_duplicates(HARD_INVARIANTS_JSON)
            .map_err(|err| {
                PolicyError::new(format!("embedded hard-invariants.json error: {err}"))
            })?;
        let protected_globs: ProtectedGlobs = parse_json_no_duplicates(PROTECTED_GLOBS_JSON)
            .map_err(|err| {
                PolicyError::new(format!("embedded protected-globs.json error: {err}"))
            })?;
        let mixed_manifests: MixedManifests = parse_json_no_duplicates(MIXED_MANIFESTS_JSON)
            .map_err(|err| {
                PolicyError::new(format!("embedded mixed-manifests.json error: {err}"))
            })?;
        let suppressions: SuppressionRules = parse_json_no_duplicates(SUPPRESSIONS_JSON)
            .map_err(|err| PolicyError::new(format!("embedded suppressions.json error: {err}")))?;
        let test_tampering: TestTamperingRules = parse_json_no_duplicates(TEST_TAMPERING_JSON)
            .map_err(|err| {
                PolicyError::new(format!("embedded test-tampering.json error: {err}"))
            })?;

        let project_self_protection_set = build_glob_set(&hard_invariants.project_globs)?;
        let project_1b_active_set = build_combined_glob_set(&[
            hard_invariants.project_globs.as_slice(),
            hard_invariants.tier_1b_project_globs.as_slice(),
        ])?;
        let global_home_globs_set = build_glob_set(&hard_invariants.global_home_globs)?;
        let global_home_1c_set = build_combined_glob_set(&[
            hard_invariants.global_home_globs.as_slice(),
            hard_invariants.tier_1c_global_home_globs.as_slice(),
        ])?;
        let global_home_1c_strict_set = build_combined_glob_set(&[
            hard_invariants.global_home_globs.as_slice(),
            hard_invariants.tier_1c_global_home_globs.as_slice(),
            hard_invariants.tier_1c_strict_home_globs.as_slice(),
        ])?;
        let quality_configs_set = build_glob_set(&protected_globs.quality_configs)?;
        let governance_files_set = build_glob_set(&protected_globs.governance_files)?;
        let protected_globs_set = build_combined_glob_set(&[
            protected_globs.quality_configs.as_slice(),
            protected_globs.governance_files.as_slice(),
        ])?;

        Ok(Self {
            hard_invariants,
            protected_globs,
            mixed_manifests,
            suppressions,
            test_tampering,
            project_self_protection_set,
            project_1b_active_set,
            global_home_globs_set,
            global_home_1c_set,
            global_home_1c_strict_set,
            quality_configs_set,
            governance_files_set,
            protected_globs_set,
        })
    }

    /// Returns the compiled Tier 1A project self-protection `GlobSet`.
    #[must_use]
    pub fn project_self_protection_set(&self) -> &GlobSet {
        &self.project_self_protection_set
    }

    /// Returns the compiled Tier 1A + Tier 1B project self-protection `GlobSet`.
    #[must_use]
    pub fn project_1b_active_set(&self) -> &GlobSet {
        &self.project_1b_active_set
    }

    /// Returns the compiled Tier 1A global home-relative self-protection `GlobSet`.
    #[must_use]
    pub fn global_home_globs_set(&self) -> &GlobSet {
        &self.global_home_globs_set
    }

    /// Returns the compiled Tier 1A + Tier 1C (agent-configs) global home `GlobSet`.
    #[must_use]
    pub fn global_home_1c_set(&self) -> &GlobSet {
        &self.global_home_1c_set
    }

    /// Returns the compiled Tier 1A + Tier 1C + strict-home (`~/.ssh`, `~/.aws`) `GlobSet`.
    #[must_use]
    pub fn global_home_1c_strict_set(&self) -> &GlobSet {
        &self.global_home_1c_strict_set
    }

    /// Returns the compiled `quality_configs` Level 2 `GlobSet`.
    #[must_use]
    pub fn quality_configs_set(&self) -> &GlobSet {
        &self.quality_configs_set
    }

    /// Returns the compiled `governance_files` Level 2 `GlobSet`.
    #[must_use]
    pub fn governance_files_set(&self) -> &GlobSet {
        &self.governance_files_set
    }

    /// Returns the compiled union of all Level 2 protected globs.
    #[must_use]
    pub fn protected_globs_set(&self) -> &GlobSet {
        &self.protected_globs_set
    }
}

fn build_combined_glob_set(groups: &[&[String]]) -> Result<GlobSet, PolicyError> {
    let mut builder = GlobSetBuilder::new();
    for patterns in groups {
        for pattern in *patterns {
            let normalized = pattern.replace('\\', "/");
            let glob = GlobBuilder::new(&normalized)
                .literal_separator(true)
                .case_insensitive(true)
                .build()
                .map_err(|err| PolicyError::new(format!("invalid glob '{pattern}': {err}")))?;
            builder.add(glob);
        }
    }
    builder
        .build()
        .map_err(|err| PolicyError::new(format!("failed to compile glob set: {err}")))
}

/// Compiles a slice of glob patterns with `literal_separator(true)` and `case_insensitive(true)`.
///
/// # Errors
///
/// Returns [`PolicyError`] if any glob pattern is invalid or the `GlobSet` fails to build.
pub fn build_glob_set(patterns: &[String]) -> Result<GlobSet, PolicyError> {
    build_combined_glob_set(&[patterns])
}
