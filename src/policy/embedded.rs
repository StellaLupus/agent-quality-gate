//! Embedded Level 1 and Level 2 policy registries compiled into the binary.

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

/// Level 1 self-protection and shell invariants.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HardInvariants {
    pub global_absolute_paths: Vec<String>,
    pub global_home_globs: Vec<String>,
    pub project_globs: Vec<String>,
    pub ci_skip_markers: Vec<String>,
    pub protected_env_vars: Vec<String>,
}

/// Level 2 protected configuration, CI, hook, and build file globs.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectedGlobs {
    pub globs: Vec<String>,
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
    global_home_globs_set: GlobSet,
    protected_globs_set: GlobSet,
}

impl EmbeddedPolicies {
    /// Loads and compiles all five embedded JSON policy registries.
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
        let global_home_globs_set = build_glob_set(&hard_invariants.global_home_globs)?;
        let protected_globs_set = build_glob_set(&protected_globs.globs)?;

        Ok(Self {
            hard_invariants,
            protected_globs,
            mixed_manifests,
            suppressions,
            test_tampering,
            project_self_protection_set,
            global_home_globs_set,
            protected_globs_set,
        })
    }

    /// Returns the compiled Level 1 project self-protection `GlobSet`.
    #[must_use]
    pub fn project_self_protection_set(&self) -> &GlobSet {
        &self.project_self_protection_set
    }

    /// Returns the compiled Level 1 global home-relative self-protection `GlobSet`.
    #[must_use]
    pub fn global_home_globs_set(&self) -> &GlobSet {
        &self.global_home_globs_set
    }

    /// Returns the compiled Level 2 protected configuration `GlobSet`.
    #[must_use]
    pub fn protected_globs_set(&self) -> &GlobSet {
        &self.protected_globs_set
    }
}

/// Compiles a slice of glob patterns with `literal_separator(true)` and `case_insensitive(true)`.
///
/// # Errors
///
/// Returns [`PolicyError`] if any glob pattern is invalid or the `GlobSet` fails to build.
pub fn build_glob_set(patterns: &[String]) -> Result<GlobSet, PolicyError> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        let normalized = pattern.replace('\\', "/");
        let glob = GlobBuilder::new(&normalized)
            .literal_separator(true)
            .case_insensitive(true)
            .build()
            .map_err(|err| PolicyError::new(format!("invalid glob '{pattern}': {err}")))?;
        builder.add(glob);
    }
    builder
        .build()
        .map_err(|err| PolicyError::new(format!("failed to compile glob set: {err}")))
}
