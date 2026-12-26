//! Path classification and source/infrastructure file registry for `git_diff`.

use std::path::Path;

use crate::guards::paths::{RepoPathTier, classify_mixed_manifest, classify_repo_rel_path};
use crate::guards::suppressions::is_prose_data_or_lock_path;
use crate::policy::{PolicyEngine, build_glob_set};

use super::policy_load::CONFIG_REL_PATH;

const CODE_OR_INFRA_NAMES: &[&str] = &[
    "jenkinsfile",
    "rakefile",
    "gemfile",
    "vagrantfile",
    "tiltfile",
    "build",
    "build.bazel",
    "workspace",
    "workspace.bazel",
    "gnumakefile",
    "justfile",
    ".justfile",
];

const CODE_OR_INFRA_EXTS: &[&str] = &[
    "rs",
    "py",
    "pyi",
    "pyw",
    "js",
    "jsx",
    "ts",
    "tsx",
    "mjs",
    "cjs",
    "mts",
    "cts",
    "vue",
    "svelte",
    "astro",
    "go",
    "java",
    "kt",
    "kts",
    "scala",
    "groovy",
    "gradle",
    "cs",
    "fs",
    "vb",
    "c",
    "h",
    "cc",
    "cpp",
    "cxx",
    "hh",
    "hpp",
    "hxx",
    "m",
    "mm",
    "swift",
    "rb",
    "rake",
    "gemspec",
    "php",
    "pl",
    "pm",
    "lua",
    "r",
    "jl",
    "ex",
    "exs",
    "erl",
    "hrl",
    "hs",
    "ml",
    "mli",
    "clj",
    "cljs",
    "dart",
    "zig",
    "nim",
    "v",
    "sh",
    "bash",
    "zsh",
    "fish",
    "ksh",
    "ps1",
    "psm1",
    "bat",
    "cmd",
    "yml",
    "yaml",
    "toml",
    "ini",
    "cfg",
    "conf",
    "properties",
    "xml",
    "html",
    "htm",
    "css",
    "scss",
    "sass",
    "less",
    "sql",
    "graphql",
    "gql",
    "proto",
    "tf",
    "tfvars",
    "hcl",
    "nix",
    "bzl",
    "bazel",
    "cmake",
    "mk",
    "just",
    "dockerfile",
    "containerfile",
];

/// Returns `true` when `path` is a non-manifest pure prose, structured data, or lockfile
/// whose blob body should not be read or size-checked.
#[must_use]
pub(super) fn should_skip_body_read(path: &str) -> bool {
    path != CONFIG_REL_PATH
        && classify_mixed_manifest(path).is_none()
        && is_prose_data_or_lock_path(Path::new(path))
}

/// Returns `true` when `rel_path` matches the explicit source code / infrastructure registry.
#[must_use]
pub(super) fn is_code_or_infra_path(rel_path: &str) -> bool {
    let path = Path::new(rel_path);
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        let lower = name.to_ascii_lowercase();
        if lower.starts_with("dockerfile")
            || lower.starts_with("containerfile")
            || lower.starts_with("makefile")
            || CODE_OR_INFRA_NAMES.contains(&lower.as_str())
        {
            return true;
        }
    }
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    let lower_ext = ext.to_ascii_lowercase();
    CODE_OR_INFRA_EXTS.contains(&lower_ext.as_str())
}

/// Returns `true` when `rel_path` matches `protect.ignore_suppression_paths`.
#[must_use]
pub(super) fn is_ignored_suppression_path(rel_path: &str, patterns: &[String]) -> bool {
    if patterns.is_empty() {
        return false;
    }
    build_glob_set(patterns).is_ok_and(|set| set.is_match(rel_path))
}

/// Classifies a non-manifest repo-relative path into its protection tier.
pub(super) fn classify_non_manifest_path(
    path: &str,
    engine: &PolicyEngine,
) -> Result<RepoPathTier, String> {
    if classify_mixed_manifest(path).is_some() {
        return Ok(RepoPathTier::Clean);
    }
    classify_repo_rel_path(path, false, engine).map_err(|err| err.to_string())
}
