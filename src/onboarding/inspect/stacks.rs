//! Stack discovery, workspace folding, fixture exclusion, and strict UI detection.

use std::collections::BTreeSet;
use std::path::Path;

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};

use crate::onboarding::inspect::{ConfigRead, has_ext, read_optional_config};
use crate::onboarding::workspace::{self, YamlNode};
use crate::policy::StackEntry;

const IGNORED_DIRS: [&str; 19] = [
    "fixtures",
    "testdata",
    "templates",
    "examples",
    "node_modules",
    "target",
    ".venv",
    "venv",
    "vendor",
    "dist",
    "build",
    ".next",
    "bin",
    "obj",
    ".git",
    "__pycache__",
    ".mypy_cache",
    ".ruff_cache",
    ".pytest_cache",
];

const UI_PACKAGES: [&str; 15] = [
    "react",
    "vue",
    "svelte",
    "next",
    "nuxt",
    "astro",
    "solid-js",
    "angular",
    "@angular/core",
    "tailwindcss",
    "lit",
    "preact",
    "qwik",
    "remix",
    "@remix-run/react",
];

const UI_EXTENSIONS: [&str; 5] = [".tsx", ".jsx", ".vue", ".svelte", ".astro"];

/// Detects language stacks (with Cargo/npm workspace folding and fixture exclusion) and `has_ui`.
#[must_use]
pub fn detect_stacks_and_ui(repo_root: &Path, files: &[String]) -> (Vec<StackEntry>, bool) {
    let mut raw_stacks: BTreeSet<(String, String)> = BTreeSet::new();
    for rel in files {
        if has_ignored_ancestor(rel) {
            continue;
        }
        let (dir, name) = split_dir_and_name(rel);
        if let Some(lang) = classify_manifest_file(name) {
            raw_stacks.insert((dir.to_owned(), lang.to_owned()));
        }
    }

    let cargo_ws = collect_cargo_workspaces(repo_root, &raw_stacks);
    let npm_ws = collect_npm_workspaces(repo_root, &raw_stacks);
    let dotnet_ws = collect_dotnet_roots(&raw_stacks, files);

    let mut stacks = Vec::new();
    for (root, lang) in &raw_stacks {
        let folded = match lang.as_str() {
            "rust" => is_folded_child(root, &cargo_ws),
            "ts" => is_folded_child(root, &npm_ws),
            "dotnet" => is_folded_dotnet(root, &dotnet_ws),
            _ => false,
        };
        if !folded {
            stacks.push(StackEntry {
                lang: lang.clone(),
                root: root.clone(),
            });
        }
    }
    stacks.sort_by(|a, b| a.root.cmp(&b.root).then_with(|| a.lang.cmp(&b.lang)));

    let has_ui = detect_has_ui(repo_root, files);
    (stacks, has_ui)
}

/// Returns `true` if any directory component of `rel_path` is an ignored fixture/build folder.
#[must_use]
pub fn has_ignored_ancestor(rel_path: &str) -> bool {
    let mut parts = rel_path.split('/');
    let _file = parts.next_back();
    parts.any(|seg| IGNORED_DIRS.contains(&seg))
}

/// Splits a repo-relative POSIX path into `(dir, file_name)`, using `"."` for root files.
#[must_use]
pub fn split_dir_and_name(rel: &str) -> (&str, &str) {
    match rel.rsplit_once('/') {
        Some((dir, name)) => (dir, name),
        None => (".", rel),
    }
}

fn classify_manifest_file(name: &str) -> Option<&'static str> {
    if matches!(
        name,
        "pyproject.toml"
            | "setup.py"
            | "setup.cfg"
            | "requirements.txt"
            | "Pipfile"
            | "ruff.toml"
            | ".ruff.toml"
    ) {
        return Some("python");
    }
    if matches!(name, "package.json" | "tsconfig.json") {
        return Some("ts");
    }
    if name == "go.mod" {
        return Some("go");
    }
    if name == "Cargo.toml" {
        return Some("rust");
    }
    if matches!(name, "pom.xml" | "build.gradle" | "build.gradle.kts") {
        return Some("jvm");
    }
    if name == "Directory.Build.props"
        || name.ends_with(".csproj")
        || name.ends_with(".fsproj")
        || name.ends_with(".vbproj")
        || has_ext(name, "sln")
    {
        return Some("dotnet");
    }
    None
}

struct WorkspaceRule {
    root: String,
    members: GlobSet,
    exclude: Option<GlobSet>,
}

fn collect_cargo_workspaces(
    repo_root: &Path,
    raw_stacks: &BTreeSet<(String, String)>,
) -> Vec<WorkspaceRule> {
    let mut rules = Vec::new();
    for (root, lang) in raw_stacks {
        if lang != "rust" {
            continue;
        }
        let rel = if root == "." {
            "Cargo.toml".to_owned()
        } else {
            format!("{root}/Cargo.toml")
        };
        let ConfigRead::Ok(raw) = read_optional_config(repo_root, &rel) else {
            continue;
        };
        let Ok(doc) = raw.parse::<toml_edit::DocumentMut>() else {
            continue;
        };
        let Some(ws) = doc
            .get("workspace")
            .and_then(toml_edit::Item::as_table_like)
        else {
            continue;
        };
        let members = extract_toml_string_array(ws.get("members"));
        if members.is_empty() {
            continue;
        }
        let exclude = extract_toml_string_array(ws.get("exclude"));
        if let Some(member_set) = build_ws_globset(&members) {
            let exclude_set = (!exclude.is_empty())
                .then(|| build_ws_globset(&exclude))
                .flatten();
            rules.push(WorkspaceRule {
                root: root.clone(),
                members: member_set,
                exclude: exclude_set,
            });
        }
    }
    rules
}

fn collect_npm_workspaces(
    repo_root: &Path,
    raw_stacks: &BTreeSet<(String, String)>,
) -> Vec<WorkspaceRule> {
    let mut rules = Vec::new();
    for (root, lang) in raw_stacks {
        if lang != "ts" {
            continue;
        }
        let mut patterns = Vec::new();
        let pkg_rel = if root == "." {
            "package.json".to_owned()
        } else {
            format!("{root}/package.json")
        };
        if let ConfigRead::Ok(raw) = read_optional_config(repo_root, &pkg_rel)
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
        {
            patterns.extend(extract_npm_workspace_patterns(&val));
        }
        let pnpm_rel = if root == "." {
            "pnpm-workspace.yaml".to_owned()
        } else {
            format!("{root}/pnpm-workspace.yaml")
        };
        if let ConfigRead::Ok(raw) = read_optional_config(repo_root, &pnpm_rel)
            && let Ok(node) = workspace::parse_yaml_bounded(&raw)
            && let Some(seq) = node.get("packages").and_then(YamlNode::as_seq)
        {
            for item in seq {
                if let Some(s) = item.as_str() {
                    patterns.push(s.to_owned());
                }
            }
        }
        if !patterns.is_empty()
            && let Some(member_set) = build_ws_globset(&patterns)
        {
            let exclude_patterns: Vec<String> = patterns
                .iter()
                .filter_map(|p| p.trim().strip_prefix('!').map(str::to_owned))
                .collect();
            let exclude = (!exclude_patterns.is_empty())
                .then(|| build_ws_globset(&exclude_patterns))
                .flatten();
            rules.push(WorkspaceRule {
                root: root.clone(),
                members: member_set,
                exclude,
            });
        }
    }
    rules
}

fn collect_dotnet_roots(raw_stacks: &BTreeSet<(String, String)>, files: &[String]) -> Vec<String> {
    let mut roots = Vec::new();
    for (root, lang) in raw_stacks {
        if lang != "dotnet" {
            continue;
        }
        let has_solution_or_props = files.iter().any(|f| {
            let (dir, name) = split_dir_and_name(f);
            dir == root && (name == "Directory.Build.props" || has_ext(name, "sln"))
        });
        if has_solution_or_props {
            roots.push(root.clone());
        }
    }
    roots
}

fn is_folded_dotnet(candidate: &str, dotnet_roots: &[String]) -> bool {
    dotnet_roots
        .iter()
        .any(|ws_root| relative_under(ws_root, candidate).is_some())
}

fn is_folded_child(candidate: &str, workspaces: &[WorkspaceRule]) -> bool {
    for ws in workspaces {
        let Some(sub) = relative_under(&ws.root, candidate) else {
            continue;
        };
        if ws.exclude.as_ref().is_some_and(|ex| ex.is_match(sub)) {
            continue;
        }
        if ws.members.is_match(sub) {
            return true;
        }
    }
    false
}

fn relative_under<'a>(ws_root: &str, candidate: &'a str) -> Option<&'a str> {
    if ws_root == candidate {
        return None;
    }
    if ws_root == "." {
        Some(candidate)
    } else {
        candidate
            .strip_prefix(ws_root)
            .and_then(|rest| rest.strip_prefix('/'))
    }
}

fn extract_toml_string_array(item: Option<&toml_edit::Item>) -> Vec<String> {
    let Some(arr) = item.and_then(toml_edit::Item::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect()
}

fn extract_npm_workspace_patterns(val: &serde_json::Value) -> Vec<String> {
    let Some(ws) = val.get("workspaces") else {
        return Vec::new();
    };
    let arr = ws
        .as_array()
        .or_else(|| ws.get("packages").and_then(serde_json::Value::as_array));
    let Some(items) = arr else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect()
}

fn build_ws_globset(patterns: &[String]) -> Option<GlobSet> {
    let mut builder = GlobSetBuilder::new();
    let mut added = false;
    for raw in patterns {
        let trimmed = raw.trim().trim_start_matches("./").trim_end_matches('/');
        if trimmed.is_empty() || trimmed.starts_with('!') {
            continue;
        }
        if let Ok(glob) = GlobBuilder::new(trimmed).literal_separator(true).build() {
            builder.add(glob);
            added = true;
        }
    }
    if !added {
        return None;
    }
    builder.build().ok()
}

fn detect_has_ui(repo_root: &Path, files: &[String]) -> bool {
    for rel in files {
        if has_ignored_ancestor(rel) {
            continue;
        }
        // Ignore docs/ for UI component files so a lone docs/style.css or doc snippet doesn't trigger.
        let in_docs = rel.starts_with("docs/") || rel.contains("/docs/");
        if !in_docs && UI_EXTENSIONS.iter().any(|ext| rel.ends_with(ext)) {
            return true;
        }
        let (_, name) = split_dir_and_name(rel);
        if name == "package.json" && package_json_has_ui_dep(repo_root, rel) {
            return true;
        }
    }
    false
}

pub(crate) fn package_json_value_has_ui(val: &serde_json::Value) -> bool {
    for section in ["dependencies", "devDependencies", "peerDependencies"] {
        if let Some(obj) = val.get(section).and_then(serde_json::Value::as_object)
            && UI_PACKAGES.iter().any(|pkg| obj.contains_key(*pkg))
        {
            return true;
        }
    }
    false
}

fn package_json_has_ui_dep(repo_root: &Path, rel: &str) -> bool {
    let ConfigRead::Ok(raw) = read_optional_config(repo_root, rel) else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return false;
    };
    package_json_value_has_ui(&val)
}
