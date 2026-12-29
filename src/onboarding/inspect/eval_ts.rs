//! TypeScript / JavaScript (+ UI) stack evaluator.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use serde_json::Value;

use crate::onboarding::inspect::stacks::{has_ignored_ancestor, package_json_value_has_ui};
use crate::onboarding::inspect::{
    ConfigRead, Grade, LayerAssessment, RepoContext, has_ext, join_stack_path,
    read_optional_config, shell_has_token, stack_scope,
};
use crate::onboarding::workspace;
use crate::policy::StackEntry;

const MAX_TSCONFIG_EXTENDS_DEPTH: usize = 8;
const MAX_TSCONFIG_VISITS: usize = 64;
const MAX_TSCONFIG_EXTENDS: usize = 64;
const UI_EXTS: [&str; 5] = ["tsx", "jsx", "vue", "svelte", "astro"];

pub(crate) fn evaluate(
    ctx: &RepoContext<'_>,
    stack: &StackEntry,
    layers: &mut Vec<LayerAssessment>,
) {
    let scope = stack_scope(stack);
    let pkg_path = join_stack_path(&stack.root, "package.json");
    let (pkg_json, pkg_err) = match read_optional_config(ctx.repo_root, &pkg_path) {
        ConfigRead::Ok(raw) => match serde_json::from_str::<Value>(&raw) {
            Ok(val) => (Some(val), None),
            Err(err) => (None, Some(format!("{pkg_path}: invalid JSON: {err}"))),
        },
        ConfigRead::Error(err) => (None, Some(format!("{pkg_path}: {err}"))),
        ConfigRead::Missing => (None, None),
    };

    eval_typing(ctx, stack, &scope, layers);
    eval_linting(
        ctx,
        stack,
        &scope,
        pkg_json.as_ref(),
        pkg_err.as_deref(),
        layers,
    );
    eval_dead_code(
        ctx,
        stack,
        &scope,
        pkg_json.as_ref(),
        pkg_err.as_deref(),
        layers,
    );
    eval_boundaries(
        ctx,
        stack,
        &scope,
        pkg_json.as_ref(),
        pkg_err.as_deref(),
        layers,
    );
    if stack_has_ui(ctx, stack, pkg_json.as_ref()) {
        eval_ui_styles(ctx, stack, &scope, pkg_json.as_ref(), layers);
    }
}

fn file_belongs_to_ts_stack(rel: &str, stack_root: &str, all_stacks: &[StackEntry]) -> bool {
    if has_ignored_ancestor(rel) || rel.starts_with("docs/") || rel.contains("/docs/") {
        return false;
    }
    let under_self = stack_root == "." || rel.starts_with(&format!("{stack_root}/"));
    if !under_self {
        return false;
    }
    let self_depth = if stack_root == "." {
        0
    } else {
        stack_root.len()
    };
    !all_stacks.iter().any(|other| {
        other.lang == "ts"
            && other.root != stack_root
            && other.root != "."
            && other.root.len() > self_depth
            && rel.starts_with(&format!("{}/", other.root))
    })
}

fn file_name(rel: &str) -> &str {
    rel.rsplit('/').next().unwrap_or(rel)
}

fn ts_stack_has_file_prefix(ctx: &RepoContext<'_>, stack: &StackEntry, prefix: &str) -> bool {
    ctx.files.iter().any(|f| {
        file_belongs_to_ts_stack(f, &stack.root, ctx.stacks) && file_name(f).starts_with(prefix)
    })
}

fn read_ts_subpackage_jsons(ctx: &RepoContext<'_>, stack: &StackEntry) -> Vec<Value> {
    let root_pkg = join_stack_path(&stack.root, "package.json");
    let mut out = Vec::new();
    for f in ctx.files {
        if f != &root_pkg
            && file_name(f) == "package.json"
            && file_belongs_to_ts_stack(f, &stack.root, ctx.stacks)
            && let ConfigRead::Ok(raw) = read_optional_config(ctx.repo_root, f)
            && let Ok(val) = serde_json::from_str::<Value>(&raw)
        {
            out.push(val);
        }
    }
    out
}

fn stack_has_ui(ctx: &RepoContext<'_>, stack: &StackEntry, pkg: Option<&Value>) -> bool {
    if pkg.is_some_and(package_json_value_has_ui) {
        return true;
    }
    if ctx.files.iter().any(|f| {
        file_belongs_to_ts_stack(f, &stack.root, ctx.stacks)
            && UI_EXTS.iter().any(|ext| has_ext(f, ext))
    }) {
        return true;
    }
    read_ts_subpackage_jsons(ctx, stack)
        .iter()
        .any(package_json_value_has_ui)
}

fn eval_typing(
    ctx: &RepoContext<'_>,
    stack: &StackEntry,
    scope: &str,
    layers: &mut Vec<LayerAssessment>,
) {
    let tsconfig_path = join_stack_path(&stack.root, "tsconfig.json");
    let mut resolver = TsconfigResolver::new(ctx.repo_root);
    match resolver.resolve(&tsconfig_path, 0) {
        TsconfigOutcome::Missing => {
            layers.push(LayerAssessment {
                layer: "typing".to_owned(),
                scope: scope.to_owned(),
                grade: Grade::Missing,
                tools: Vec::new(),
                reasons: vec!["missing tsconfig.json".to_owned()],
            });
        }
        TsconfigOutcome::Error(err) => {
            layers.push(LayerAssessment {
                layer: "typing".to_owned(),
                scope: scope.to_owned(),
                grade: Grade::Weak,
                tools: vec!["tsc".to_owned()],
                reasons: vec![err],
            });
        }
        TsconfigOutcome::Ok(flags) => {
            let strict = flags.strict == FlagState::Enabled;
            let unchecked = flags.no_unchecked_indexed_access == FlagState::Enabled;
            let mut reasons = Vec::new();
            if !strict {
                reasons.push("tsconfig.json compilerOptions.strict is not true".to_owned());
            }
            if !unchecked {
                reasons.push(
                    "tsconfig.json compilerOptions.noUncheckedIndexedAccess is not true".to_owned(),
                );
            }
            let grade = if reasons.is_empty() {
                Grade::Strong
            } else {
                Grade::Weak
            };
            layers.push(LayerAssessment {
                layer: "typing".to_owned(),
                scope: scope.to_owned(),
                grade,
                tools: vec!["tsc".to_owned()],
                reasons,
            });
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum FlagState {
    #[default]
    Unset,
    Enabled,
    Disabled,
}

impl FlagState {
    fn from_json(val: &Value) -> Self {
        if val.as_bool() == Some(true) {
            Self::Enabled
        } else {
            Self::Disabled
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct TsconfigFlags {
    strict: FlagState,
    no_unchecked_indexed_access: FlagState,
}

impl TsconfigFlags {
    fn merge_from(&mut self, other: Self) {
        if other.strict != FlagState::Unset {
            self.strict = other.strict;
        }
        if other.no_unchecked_indexed_access != FlagState::Unset {
            self.no_unchecked_indexed_access = other.no_unchecked_indexed_access;
        }
    }

    fn apply_compiler_options(&mut self, opts: &serde_json::Map<String, Value>) {
        if let Some(val) = opts.get("strict") {
            self.strict = FlagState::from_json(val);
        }
        if let Some(val) = opts.get("noUncheckedIndexedAccess") {
            self.no_unchecked_indexed_access = FlagState::from_json(val);
        }
    }
}

#[derive(Clone)]
enum TsconfigOutcome {
    Missing,
    Ok(TsconfigFlags),
    Error(String),
}

struct TsconfigResolver<'a> {
    repo_root: &'a Path,
    active_stack: HashSet<String>,
    cache: HashMap<String, TsconfigOutcome>,
    visits: usize,
}

impl<'a> TsconfigResolver<'a> {
    fn new(repo_root: &'a Path) -> Self {
        Self {
            repo_root,
            active_stack: HashSet::new(),
            cache: HashMap::new(),
            visits: 0,
        }
    }

    fn resolve(&mut self, rel_path: &str, depth: usize) -> TsconfigOutcome {
        if depth > MAX_TSCONFIG_EXTENDS_DEPTH {
            return TsconfigOutcome::Error(format!(
                "{rel_path}: tsconfig extends depth exceeds limit ({MAX_TSCONFIG_EXTENDS_DEPTH})"
            ));
        }
        if self.active_stack.contains(rel_path) {
            return TsconfigOutcome::Error(format!("{rel_path}: cyclic tsconfig extends detected"));
        }
        if let Some(cached) = self.cache.get(rel_path) {
            return cached.clone();
        }
        self.visits = self.visits.saturating_add(1);
        if self.visits > MAX_TSCONFIG_VISITS {
            return TsconfigOutcome::Error(format!(
                "{rel_path}: tsconfig extends node budget exceeded (limit {MAX_TSCONFIG_VISITS})"
            ));
        }
        self.active_stack.insert(rel_path.to_owned());
        let outcome = self.resolve_body(rel_path, depth);
        self.active_stack.remove(rel_path);
        self.cache.insert(rel_path.to_owned(), outcome.clone());
        outcome
    }

    fn resolve_body(&mut self, rel_path: &str, depth: usize) -> TsconfigOutcome {
        let raw = match read_optional_config(self.repo_root, rel_path) {
            ConfigRead::Missing => return TsconfigOutcome::Missing,
            ConfigRead::Error(err) => return TsconfigOutcome::Error(format!("{rel_path}: {err}")),
            ConfigRead::Ok(s) => s,
        };
        let parsed = match workspace::parse_jsonc_value(&raw) {
            Ok(val) => val,
            Err(err) => return TsconfigOutcome::Error(format!("{rel_path}: {err}")),
        };
        let Some(obj) = parsed.as_object() else {
            return TsconfigOutcome::Error(format!(
                "{rel_path}: root JSONC value must be an object"
            ));
        };

        let mut merged = TsconfigFlags::default();
        if let Some(ext) = obj.get("extends") {
            let targets = match extract_extends_targets(rel_path, ext) {
                Ok(list) => list,
                Err(err) => return TsconfigOutcome::Error(err),
            };
            for target in targets {
                if let Err(err) = self.merge_parent(rel_path, target, depth, &mut merged) {
                    return TsconfigOutcome::Error(err);
                }
            }
        }

        if let Some(opts) = obj.get("compilerOptions").and_then(Value::as_object) {
            merged.apply_compiler_options(opts);
        }
        TsconfigOutcome::Ok(merged)
    }

    fn merge_parent(
        &mut self,
        current_rel: &str,
        target: &str,
        depth: usize,
        merged: &mut TsconfigFlags,
    ) -> Result<(), String> {
        if target.starts_with('/') {
            return Err(format!(
                "{current_rel}: extends '{target}' escapes repository root"
            ));
        }
        if !target.starts_with("./") && !target.starts_with("../") {
            return Ok(());
        }
        let resolved = resolve_relative_posix(current_rel, target)
            .ok_or_else(|| format!("{current_rel}: extends '{target}' escapes repository root"))?;
        let candidates = if has_ext(&resolved, "json") {
            vec![resolved]
        } else {
            vec![
                format!("{resolved}.json"),
                format!("{resolved}/tsconfig.json"),
                resolved,
            ]
        };
        for cand in candidates {
            match self.resolve(&cand, depth + 1) {
                TsconfigOutcome::Missing => {}
                TsconfigOutcome::Error(err) => return Err(err),
                TsconfigOutcome::Ok(parent_flags) => {
                    merged.merge_from(parent_flags);
                    return Ok(());
                }
            }
        }
        Err(format!(
            "{current_rel}: unresolved tsconfig extends '{target}'"
        ))
    }
}

fn extract_extends_targets<'a>(rel_path: &str, ext: &'a Value) -> Result<Vec<&'a str>, String> {
    let raw: Vec<&'a str> = match ext {
        Value::String(s) => vec![s.as_str()],
        Value::Array(arr) => {
            if arr.len() > MAX_TSCONFIG_EXTENDS {
                return Err(format!(
                    "{rel_path}: tsconfig extends array exceeds limit ({MAX_TSCONFIG_EXTENDS})"
                ));
            }
            arr.iter().filter_map(Value::as_str).collect()
        }
        _ => Vec::new(),
    };
    // Deduplicate targets while preserving last-occurrence override precedence.
    let mut seen = HashSet::with_capacity(raw.len());
    let mut deduped = Vec::with_capacity(raw.len());
    for &target in raw.iter().rev() {
        if seen.insert(target) {
            deduped.push(target);
        }
    }
    deduped.reverse();
    Ok(deduped)
}

fn resolve_relative_posix(base_file: &str, target: &str) -> Option<String> {
    let mut parts: Vec<&str> = match base_file.rsplit_once('/') {
        Some((dir, _)) => dir.split('/').filter(|s| !s.is_empty()).collect(),
        None => Vec::new(),
    };
    for seg in target.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn eval_linting(
    ctx: &RepoContext<'_>,
    stack: &StackEntry,
    scope: &str,
    pkg: Option<&Value>,
    pkg_err: Option<&str>,
    layers: &mut Vec<LayerAssessment>,
) {
    let mut tools = Vec::new();
    let mut errors = Vec::new();
    if let Some(err) = pkg_err {
        errors.push(err.to_owned());
    }
    let has_biome = check_jsonc_tool(
        ctx,
        &stack.root,
        &["biome.json", "biome.jsonc"],
        pkg_has_dep(pkg, "@biomejs/biome"),
        &mut errors,
    );
    if has_biome {
        tools.push("biome".to_owned());
    }

    let has_oxlint = check_jsonc_tool(
        ctx,
        &stack.root,
        &[".oxlintrc.json", "oxlintrc.json"],
        pkg_has_dep(pkg, "oxlint"),
        &mut errors,
    );
    if has_oxlint {
        tools.push("oxlint".to_owned());
    }
    let has_oxlint_type_aware =
        pkg_scripts_contain(pkg, "--type-aware") || check_sh_has_oxlint_type_aware(ctx, stack);

    let has_eslint =
        pkg_has_dep(pkg, "eslint") || has_file_prefix(ctx, &stack.root, "eslint.config.");
    if has_eslint {
        tools.push("eslint".to_owned());
    }
    let has_prettier = pkg_has_dep(pkg, "prettier");
    if has_prettier {
        tools.push("prettier".to_owned());
    }

    let (grade, reasons) = if !errors.is_empty() {
        (Grade::Weak, errors)
    } else if (has_biome && has_oxlint && has_oxlint_type_aware)
        || (has_eslint && (has_prettier || has_biome))
    {
        (Grade::Strong, Vec::new())
    } else if tools.is_empty() {
        (
            Grade::Missing,
            vec![
                "no JS/TS linter or formatter configured (biome + oxlint --type-aware or eslint)"
                    .to_owned(),
            ],
        )
    } else {
        (
            Grade::Weak,
            vec![
                "partial JS/TS linting; expected biome + oxlint --type-aware or eslint + formatter"
                    .to_owned(),
            ],
        )
    };

    layers.push(LayerAssessment {
        layer: "linting".to_owned(),
        scope: scope.to_owned(),
        grade,
        tools,
        reasons,
    });
}

fn extract_cd_dir(seg: &str) -> Option<String> {
    let trimmed = seg
        .trim()
        .trim_start_matches('(')
        .trim_end_matches(')')
        .trim();
    let mut parts = trimmed.split_whitespace();
    if parts.next()? != "cd" {
        return None;
    }
    let raw = match parts.next()? {
        "--" => parts.next()?,
        other => other,
    };
    let unquoted = raw.trim_matches(|c| matches!(c, '\'' | '"'));
    let normalized = unquoted.trim_start_matches("./").trim_end_matches('/');
    if normalized.is_empty() {
        Some(".".to_owned())
    } else {
        Some(normalized.to_owned())
    }
}

fn seg_targets_root(seg: &str, root: &str) -> bool {
    seg.split(|c: char| c.is_whitespace() || matches!(c, '\'' | '"' | '(' | ')'))
        .any(|tok| {
            let trimmed = tok.trim_start_matches("./").trim_end_matches('/');
            trimmed == root || trimmed.starts_with(&format!("{root}/"))
        })
}

fn check_sh_has_oxlint_type_aware(ctx: &RepoContext<'_>, stack: &StackEntry) -> bool {
    let Some(script) = ctx.check_sh_content.as_deref() else {
        return false;
    };
    let other_ts_roots: Vec<&str> = ctx
        .stacks
        .iter()
        .filter(|s| s.lang == "ts" && s.root != stack.root && s.root != ".")
        .map(|s| s.root.as_str())
        .collect();

    for raw_line in script.lines() {
        let code = raw_line.split('#').next().unwrap_or("");
        let mut current_dir: Option<String> = None;
        for seg in code.split([';', '&', '|']) {
            let trimmed = seg.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(dir) = extract_cd_dir(trimmed) {
                current_dir = Some(dir);
            } else if shell_has_token(trimmed, "oxlint") && shell_has_token(trimmed, "--type-aware")
            {
                let matches_stack = if stack.root == "." {
                    current_dir.as_deref().is_none_or(|d| d == ".")
                        && !other_ts_roots.iter().any(|r| seg_targets_root(trimmed, r))
                } else {
                    current_dir.as_deref() == Some(stack.root.as_str())
                        || seg_targets_root(trimmed, &stack.root)
                };
                if matches_stack {
                    return true;
                }
            }
            if trimmed.ends_with(')') {
                current_dir = None;
            }
        }
    }
    false
}

fn check_jsonc_tool(
    ctx: &RepoContext<'_>,
    root: &str,
    names: &[&str],
    initial: bool,
    errors: &mut Vec<String>,
) -> bool {
    let mut found = initial;
    for name in names {
        let p = join_stack_path(root, name);
        match read_optional_config(ctx.repo_root, &p) {
            ConfigRead::Ok(raw) => {
                found = true;
                match workspace::parse_jsonc_value(&raw) {
                    Ok(val) if val.is_object() => {}
                    Ok(_) => errors.push(format!("{p}: root JSONC value must be an object")),
                    Err(err) => errors.push(format!("{p}: {err}")),
                }
            }
            ConfigRead::Error(err) => errors.push(format!("{p}: {err}")),
            ConfigRead::Missing => {}
        }
    }
    found
}

fn eval_dead_code(
    ctx: &RepoContext<'_>,
    stack: &StackEntry,
    scope: &str,
    pkg: Option<&Value>,
    pkg_err: Option<&str>,
    layers: &mut Vec<LayerAssessment>,
) {
    let mut errors = Vec::new();
    if let Some(err) = pkg_err {
        errors.push(err.to_owned());
    }
    let has_knip = check_jsonc_tool(
        ctx,
        &stack.root,
        &["knip.json", "knip.jsonc"],
        pkg_has_dep(pkg, "knip") || pkg_scripts_contain(pkg, "knip"),
        &mut errors,
    );

    let (grade, tools, reasons) = if !errors.is_empty() {
        let t = if has_knip {
            vec!["knip".to_owned()]
        } else {
            Vec::new()
        };
        (Grade::Weak, t, errors)
    } else if has_knip {
        (Grade::Strong, vec!["knip".to_owned()], Vec::new())
    } else {
        (
            Grade::Missing,
            Vec::new(),
            vec!["missing knip for unused files/exports/dependencies".to_owned()],
        )
    };
    layers.push(LayerAssessment {
        layer: "dead_code".to_owned(),
        scope: scope.to_owned(),
        grade,
        tools,
        reasons,
    });
}

fn eval_boundaries(
    ctx: &RepoContext<'_>,
    stack: &StackEntry,
    scope: &str,
    pkg: Option<&Value>,
    pkg_err: Option<&str>,
    layers: &mut Vec<LayerAssessment>,
) {
    let has_dep_cruiser = pkg_has_dep(pkg, "dependency-cruiser")
        || pkg_scripts_contain(pkg, "depcruise")
        || has_file_prefix(ctx, &stack.root, ".dependency-cruiser.");

    let (grade, tools, reasons) = if let Some(err) = pkg_err {
        let t = if has_dep_cruiser {
            vec!["dependency-cruiser".to_owned()]
        } else {
            Vec::new()
        };
        (Grade::Weak, t, vec![err.to_owned()])
    } else if has_dep_cruiser {
        (
            Grade::Strong,
            vec!["dependency-cruiser".to_owned()],
            Vec::new(),
        )
    } else {
        (
            Grade::Missing,
            Vec::new(),
            vec!["missing dependency-cruiser for JS/TS module boundaries".to_owned()],
        )
    };
    layers.push(LayerAssessment {
        layer: "boundaries".to_owned(),
        scope: scope.to_owned(),
        grade,
        tools,
        reasons,
    });
}

fn eval_ui_styles(
    ctx: &RepoContext<'_>,
    stack: &StackEntry,
    scope: &str,
    pkg: Option<&Value>,
    layers: &mut Vec<LayerAssessment>,
) {
    let sub_pkgs = read_ts_subpackage_jsons(ctx, stack);
    let has_stylelint = pkg_has_dep(pkg, "stylelint")
        || sub_pkgs.iter().any(|v| pkg_has_dep(Some(v), "stylelint"))
        || ts_stack_has_file_prefix(ctx, stack, "stylelint.config.")
        || ts_stack_has_file_prefix(ctx, stack, ".stylelintrc");
    if has_stylelint {
        layers.push(LayerAssessment {
            layer: "ui_styles".to_owned(),
            scope: scope.to_owned(),
            grade: Grade::Strong,
            tools: vec!["stylelint".to_owned()],
            reasons: Vec::new(),
        });
        return;
    }

    let is_tailwind = pkg_has_dep(pkg, "tailwindcss")
        || sub_pkgs.iter().any(|v| pkg_has_dep(Some(v), "tailwindcss"))
        || ts_stack_has_file_prefix(ctx, stack, "tailwind.config.");
    if is_tailwind {
        return;
    }

    let has_custom_css = ctx.files.iter().any(|f| {
        file_belongs_to_ts_stack(f, &stack.root, ctx.stacks)
            && (has_ext(f, "css") || has_ext(f, "scss"))
    });
    if has_custom_css {
        layers.push(LayerAssessment {
            layer: "ui_styles".to_owned(),
            scope: scope.to_owned(),
            grade: Grade::Missing,
            tools: Vec::new(),
            reasons: vec!["custom CSS/SCSS detected without stylelint".to_owned()],
        });
    }
}

fn pkg_has_dep(pkg: Option<&Value>, name: &str) -> bool {
    let Some(val) = pkg else {
        return false;
    };
    for sec in ["dependencies", "devDependencies", "peerDependencies"] {
        if val
            .get(sec)
            .and_then(Value::as_object)
            .is_some_and(|obj| obj.contains_key(name))
        {
            return true;
        }
    }
    false
}

fn pkg_scripts_contain(pkg: Option<&Value>, needle: &str) -> bool {
    let Some(scripts) = pkg
        .and_then(|v| v.get("scripts"))
        .and_then(Value::as_object)
    else {
        return false;
    };
    scripts
        .values()
        .filter_map(Value::as_str)
        .any(|cmd| cmd.contains(needle))
}

fn has_file_prefix(ctx: &RepoContext<'_>, root: &str, file_prefix: &str) -> bool {
    let full_prefix = join_stack_path(root, file_prefix);
    ctx.files.iter().any(|f| f.starts_with(&full_prefix))
}
