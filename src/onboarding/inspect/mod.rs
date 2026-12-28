//! Deterministic, read-only, offline repository audit (`quality-guard inspect [--json]`).

mod eval_ci;
mod eval_go_rust;
mod eval_jvm_dotnet;
mod eval_python;
mod eval_ts;
pub mod stacks;

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use serde::Serialize;

use crate::git_diff::plumbing;
use crate::onboarding::workspace;
use crate::policy::{Forge, Profile, StackEntry};

/// Three-tier assessment grade for each anti-slop quality layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Grade {
    Strong,
    Weak,
    Missing,
}

impl Grade {
    #[must_use]
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Strong => "strong",
            Self::Weak => "weak",
            Self::Missing => "missing",
        }
    }
}

/// Presence flags for supported AI client hook configurations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ClientHooksMap {
    pub agy: bool,
    pub claude: bool,
    pub opencode: bool,
}

/// Presence flags for core quality-gate files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ExistingCoreFlags {
    pub quality_gate_json: bool,
    pub run_hook_sh: bool,
    pub check_sh: bool,
}

/// Presence flags for repository governance documents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ExistingGovernanceFlags {
    pub codeowners: bool,
    pub review_md: bool,
    pub agents_md: bool,
}

/// Inventory of existing quality-gate, task runner, hook, and governance artifacts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExistingConfig {
    #[serde(flatten)]
    pub core: ExistingCoreFlags,
    pub task_runners: Vec<String>,
    pub git_hook_manager: String,
    #[serde(flatten)]
    pub governance: ExistingGovernanceFlags,
    pub client_hooks: ClientHooksMap,
    pub qlty_optional: bool,
}

/// Assessment result for a single quality layer within a stack or repo scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LayerAssessment {
    pub layer: String,
    pub scope: String,
    pub grade: Grade,
    pub tools: Vec<String>,
    pub reasons: Vec<String>,
}

/// Complete deterministic report returned by `quality-guard inspect [--json]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InspectReport {
    pub status: String,
    pub forge: Forge,
    pub stacks: Vec<StackEntry>,
    pub has_ui: bool,
    pub existing: ExistingConfig,
    pub layers: Vec<LayerAssessment>,
    pub top_risks: Vec<String>,
    pub recommended_profile: Profile,
}

/// Result of attempting to read an optional config file inside `repo_root`.
pub(crate) enum ConfigRead {
    Missing,
    Ok(String),
    Error(String),
}

/// Inspects the Git repository containing `cwd` in read-only offline mode.
///
/// # Errors
///
/// Returns an error if `cwd` is outside a Git repository or the root directory cannot be read.
pub fn inspect_repo(cwd: &Path) -> Result<InspectReport, String> {
    let repo_root = workspace::find_repo_root(cwd)?;
    let walk = workspace::walk_repo_tree(&repo_root)?;
    Ok(inspect_repo_with_walk(&repo_root, &walk))
}

pub(crate) fn inspect_repo_with_walk(
    repo_root: &Path,
    walk: &workspace::WalkResult,
) -> InspectReport {
    let forge = detect_forge(repo_root, &walk.files);
    let (stacks, has_ui) = stacks::detect_stacks_and_ui(repo_root, &walk.files);
    let existing = detect_existing(repo_root, &walk.files);

    let mut layers = Vec::new();
    let repo_ctx = RepoContext {
        repo_root,
        files: &walk.files,
        stacks: &stacks,
        check_sh_content: read_check_sh_if_present(repo_root),
        ci_run_lines: eval_ci::collect_ci_run_commands(repo_root, &walk.files),
    };
    for stack in &stacks {
        evaluate_stack(&repo_ctx, stack, &mut layers);
    }
    eval_ci::evaluate_ci_and_governance(repo_root, walk, &existing, &mut layers);

    let top_risks = compute_top_risks(&layers, walk.truncated);
    let recommended_profile = recommend_profile(&stacks, &existing, &layers);

    InspectReport {
        status: "ok".to_owned(),
        forge,
        stacks,
        has_ui,
        existing,
        layers,
        top_risks,
        recommended_profile,
    }
}

/// Formats an [`InspectReport`] as a single-line JSON string with trailing newline.
///
/// # Errors
///
/// Returns an error if serialization fails.
pub fn format_inspect_json(report: &InspectReport) -> Result<String, String> {
    let mut json = serde_json::to_string(report)
        .map_err(|err| format!("failed to serialize inspect report: {err}"))?;
    json.push('\n');
    Ok(json)
}

/// Formats an [`InspectReport`] as a concise human-readable text report.
#[must_use]
pub fn format_inspect_text(report: &InspectReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Forge: {}", forge_label(report.forge));
    let _ = writeln!(
        out,
        "Recommended profile: {}",
        profile_label(report.recommended_profile)
    );
    let _ = writeln!(out, "Has UI: {}", report.has_ui);
    if report.stacks.is_empty() {
        let _ = writeln!(out, "Stacks: none");
    } else {
        let stack_list: Vec<String> = report
            .stacks
            .iter()
            .map(|s| format!("{}:{}", s.lang, s.root))
            .collect();
        let _ = writeln!(out, "Stacks: {}", stack_list.join(", "));
    }
    let _ = writeln!(out, "Layers:");
    for layer in &report.layers {
        let tools = if layer.tools.is_empty() {
            "-".to_owned()
        } else {
            layer.tools.join(", ")
        };
        let _ = writeln!(
            out,
            "  - [{}] {} ({}) tools=[{}]",
            layer.grade.as_str(),
            layer.layer,
            layer.scope,
            tools
        );
        for reason in &layer.reasons {
            let _ = writeln!(out, "      * {reason}");
        }
    }
    if !report.top_risks.is_empty() {
        let _ = writeln!(out, "Top risks:");
        for risk in &report.top_risks {
            let _ = writeln!(out, "  - {risk}");
        }
    }
    out
}

pub(crate) struct RepoContext<'a> {
    pub(crate) repo_root: &'a Path,
    pub(crate) files: &'a [String],
    pub(crate) stacks: &'a [StackEntry],
    pub(crate) check_sh_content: Option<String>,
    pub(crate) ci_run_lines: Vec<String>,
}

pub(crate) fn read_optional_config(repo_root: &Path, rel: &str) -> ConfigRead {
    let full = repo_root.join(rel);
    match fs::symlink_metadata(&full) {
        Err(err) if err.kind() == ErrorKind::NotFound => ConfigRead::Missing,
        Ok(_) | Err(_) => match workspace::read_repo_file_utf8(repo_root, Path::new(rel)) {
            Ok(content) => ConfigRead::Ok(content),
            Err(err) => ConfigRead::Error(err),
        },
    }
}

pub(crate) fn join_stack_path(root: &str, rel: &str) -> String {
    if root == "." || root.is_empty() {
        rel.to_owned()
    } else {
        format!("{root}/{rel}")
    }
}

pub(crate) fn has_ext(path: &str, ext: &str) -> bool {
    Path::new(path)
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case(ext))
}

/// Checks whether a shell script or CI `run:` snippet invokes a command token outside `#` comments.
pub(crate) fn shell_has_token(script: &str, needle: &str) -> bool {
    for raw_line in script.lines() {
        let code = raw_line.split('#').next().unwrap_or("");
        if code.trim().is_empty() {
            continue;
        }
        if needle.contains(' ') {
            let normalized: Vec<&str> = code.split_whitespace().collect();
            let parts: Vec<&str> = needle.split_whitespace().collect();
            if normalized
                .windows(parts.len())
                .any(|w| w == parts.as_slice())
            {
                return true;
            }
        } else if code
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
            .any(|tok| tok == needle)
        {
            return true;
        }
    }
    false
}

pub(crate) fn stack_scope(stack: &StackEntry) -> String {
    format!("{}:{}", stack.lang, stack.root)
}

fn read_check_sh_if_present(repo_root: &Path) -> Option<String> {
    match read_optional_config(repo_root, "scripts/check.sh") {
        ConfigRead::Ok(content) => Some(content),
        ConfigRead::Missing | ConfigRead::Error(_) => None,
    }
}

fn evaluate_stack(ctx: &RepoContext<'_>, stack: &StackEntry, layers: &mut Vec<LayerAssessment>) {
    match stack.lang.as_str() {
        "python" => eval_python::evaluate(ctx, stack, layers),
        "ts" => eval_ts::evaluate(ctx, stack, layers),
        "go" => eval_go_rust::evaluate_go(ctx, stack, layers),
        "rust" => eval_go_rust::evaluate_rust(ctx, stack, layers),
        "jvm" => eval_jvm_dotnet::evaluate_jvm(ctx, stack, layers),
        "dotnet" => eval_jvm_dotnet::evaluate_dotnet(ctx, stack, layers),
        _ => {}
    }
}

pub(crate) fn detect_forge(repo_root: &Path, files: &[String]) -> Forge {
    if files.iter().any(|f| f.starts_with(".forgejo/")) {
        return Forge::Forgejo;
    }
    if files.iter().any(|f| f.starts_with(".gitverse/")) {
        return Forge::Gitverse;
    }
    if let Some(remote) = read_origin_url(repo_root)
        && let Some(host) = extract_remote_host(&remote)
    {
        if host == "gitverse.ru" || host.ends_with(".gitverse.ru") {
            return Forge::Gitverse;
        }
        if host == "github.com" || host.ends_with(".github.com") {
            return Forge::Github;
        }
        if host == "codeberg.org" || host.ends_with(".codeberg.org") || host.contains("forgejo") {
            return Forge::Forgejo;
        }
    }
    Forge::Github
}

fn extract_remote_host(remote: &str) -> Option<String> {
    let trimmed = remote.trim();
    if let Some(rest) = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .or_else(|| trimmed.strip_prefix("ssh://"))
    {
        let authority = rest.split('/').next()?;
        let host_port = authority.rsplit('@').next().unwrap_or(authority);
        let host = host_port.split(':').next()?;
        return (!host.is_empty()).then(|| host.to_ascii_lowercase());
    }
    // SCP-like syntax: git@host:owner/repo.git
    if let Some((left, _)) = trimmed.split_once(':')
        && let Some((_, host)) = left.split_once('@')
        && !host.is_empty()
    {
        return Some(host.to_ascii_lowercase());
    }
    None
}

pub(crate) fn read_origin_url(repo_root: &Path) -> Option<String> {
    let out = plumbing::git_cmd(repo_root)
        .args(["remote", "get-url", "origin"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8(out.stdout).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn detect_existing(repo_root: &Path, files: &[String]) -> ExistingConfig {
    let has = |p: &str| files.binary_search_by(|f| f.as_str().cmp(p)).is_ok();
    let codeowners = has(".github/CODEOWNERS")
        || has("CODEOWNERS")
        || has("docs/CODEOWNERS")
        || has(".forgejo/CODEOWNERS")
        || has(".gitverse/CODEOWNERS");
    let client_hooks = ClientHooksMap {
        agy: has(".agents/hooks.json"),
        claude: has(".claude/settings.json"),
        opencode: has(".opencode/plugins/quality-gate.ts")
            || files.iter().any(|f| {
                f.starts_with(".opencode/plugins/") && (has_ext(f, "ts") || has_ext(f, "js"))
            }),
    };

    ExistingConfig {
        core: ExistingCoreFlags {
            quality_gate_json: has(".quality-gate.json"),
            run_hook_sh: has(".quality-gate/run-hook.sh"),
            check_sh: has("scripts/check.sh"),
        },
        task_runners: detect_task_runners(repo_root, files),
        git_hook_manager: detect_git_hook_manager(files),
        governance: ExistingGovernanceFlags {
            codeowners,
            review_md: has("REVIEW.md"),
            agents_md: has("AGENTS.md"),
        },
        client_hooks,
        qlty_optional: has(".qlty/qlty.toml"),
    }
}

fn detect_task_runners(repo_root: &Path, files: &[String]) -> Vec<String> {
    let has = |p: &str| files.binary_search_by(|f| f.as_str().cmp(p)).is_ok();
    let mut runners = BTreeSet::new();
    if has("Makefile") || has("GNUmakefile") {
        runners.insert("make".to_owned());
    }
    if has("justfile") || has("Justfile") || has(".justfile") {
        runners.insert("just".to_owned());
    }
    if has("Taskfile.yml") || has("Taskfile.yaml") {
        runners.insert("task".to_owned());
    }
    if has("noxfile.py") {
        runners.insert("nox".to_owned());
    }
    if has("mise.toml") || has(".mise.toml") {
        runners.insert("mise".to_owned());
    }
    if let ConfigRead::Ok(raw) = read_optional_config(repo_root, "package.json")
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
        && val
            .get("scripts")
            .and_then(serde_json::Value::as_object)
            .is_some_and(|obj| !obj.is_empty())
    {
        runners.insert("npm-scripts".to_owned());
    }
    runners.into_iter().collect()
}

fn detect_git_hook_manager(files: &[String]) -> String {
    let has = |p: &str| files.binary_search_by(|f| f.as_str().cmp(p)).is_ok();
    if has("prek.toml") || has(".prek.toml") {
        return "prek".to_owned();
    }
    if has("lefthook.yml")
        || has("lefthook.yaml")
        || has(".lefthook.yml")
        || has(".lefthook.yaml")
        || has("lefthook-local.yml")
        || has("lefthook-local.yaml")
    {
        return "lefthook".to_owned();
    }
    if has(".pre-commit-config.yaml") || has(".pre-commit-config.yml") {
        return "pre-commit".to_owned();
    }
    if has("hk.pkl") {
        return "hk".to_owned();
    }
    if files.iter().any(|f| f.starts_with(".husky/")) {
        return "husky".to_owned();
    }
    if files.iter().any(|f| f.starts_with(".githooks/")) {
        return "githooks".to_owned();
    }
    "none".to_owned()
}

fn compute_top_risks(layers: &[LayerAssessment], truncated: bool) -> Vec<String> {
    let mut risks: Vec<String> = Vec::new();
    let mut push_unique = |msg: String| {
        if risks.len() < 3 && !risks.contains(&msg) {
            risks.push(msg);
        }
    };

    if truncated {
        push_unique(
            "repository walk was truncated by depth/entry limits; inspection results may be incomplete"
                .to_owned(),
        );
    }

    // Priority 1: Broken/unsafe configs (weak layers with parse/symlink/FIFO/budget errors)
    for layer in layers {
        if layer.grade == Grade::Weak
            && let Some(reason) = layer.reasons.iter().find(|r| is_unsafe_or_parse_reason(r))
        {
            push_unique(format!("{} ({}): {reason}", layer.layer, layer.scope));
        }
    }

    // Priority 2: Missing/weak CI security & ci-gate
    for layer in layers {
        if layer.layer == "ci_security" && layer.grade != Grade::Strong {
            let detail = layer
                .reasons
                .first()
                .cloned()
                .unwrap_or_else(|| "missing CI security checks or ci-gate".to_owned());
            push_unique(format!("ci_security ({}): {detail}", layer.scope));
        }
    }

    // Priority 3: Critical anti-slop layers (typing, linting, boundaries, dead_code)
    for target_grade in [Grade::Missing, Grade::Weak] {
        for layer in layers {
            if layer.grade == target_grade && layer.layer != "governance" {
                let detail = layer
                    .reasons
                    .first()
                    .cloned()
                    .unwrap_or_else(|| format!("{} is {}", layer.layer, layer.grade.as_str()));
                push_unique(format!("{} ({}): {detail}", layer.layer, layer.scope));
            }
        }
    }

    // Priority 4: Governance
    for layer in layers {
        if layer.layer == "governance" && layer.grade != Grade::Strong {
            let detail = layer
                .reasons
                .first()
                .cloned()
                .unwrap_or_else(|| "incomplete repository governance".to_owned());
            push_unique(format!("governance ({}): {detail}", layer.scope));
        }
    }

    risks
}

fn is_unsafe_or_parse_reason(reason: &str) -> bool {
    let lower = reason.to_ascii_lowercase();
    lower.contains("symlink")
        || lower.contains("regular file")
        || lower.contains("invalid")
        || lower.contains("budget")
        || lower.contains("nodes_limit")
        || lower.contains("escapes")
        || lower.contains("truncat")
        || lower.contains("maximum size")
        || lower.contains("not valid utf-8")
        || lower.contains("exceeds limit")
        || lower.contains("cyclic")
}

fn recommend_profile(
    stacks: &[StackEntry],
    existing: &ExistingConfig,
    layers: &[LayerAssessment],
) -> Profile {
    let has_runner = existing.core.check_sh || !existing.task_runners.is_empty();
    if stacks.is_empty() && !has_runner {
        return Profile::GreenfieldStrict;
    }

    let stack_layers: Vec<&LayerAssessment> = layers.iter().filter(|l| l.scope != "repo").collect();

    if !stack_layers.is_empty() && stack_layers.iter().all(|l| l.grade == Grade::Strong) {
        return Profile::GreenfieldStrict;
    }

    let weak_or_missing = stack_layers
        .iter()
        .filter(|l| l.grade != Grade::Strong)
        .count();
    if has_runner && (stack_layers.is_empty() || weak_or_missing * 2 >= stack_layers.len()) {
        return Profile::WrapFreeze;
    }

    Profile::BrownfieldRatchet
}

pub(crate) const fn forge_label(forge: Forge) -> &'static str {
    match forge {
        Forge::Github => "github",
        Forge::Forgejo => "forgejo",
        Forge::Gitverse => "gitverse",
    }
}

pub(crate) const fn profile_label(profile: Profile) -> &'static str {
    match profile {
        Profile::WrapFreeze => "wrap-freeze",
        Profile::BrownfieldRatchet => "brownfield-ratchet",
        Profile::GreenfieldStrict => "greenfield-strict",
    }
}
