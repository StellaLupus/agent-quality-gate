//! Go (`.golangci.yml` v1/v2, `.go-arch-lint.yml`) and Rust (`Cargo.toml`, `clippy.toml`, `deny.toml`) evaluators.

use std::collections::BTreeSet;

use crate::onboarding::inspect::{
    ConfigRead, Grade, LayerAssessment, RepoContext, join_stack_path, read_optional_config,
    shell_has_token, stack_scope,
};
use crate::onboarding::workspace::{self, YamlNode};
use crate::policy::StackEntry;

pub(crate) fn evaluate_go(
    ctx: &RepoContext<'_>,
    stack: &StackEntry,
    layers: &mut Vec<LayerAssessment>,
) {
    let scope = stack_scope(stack);
    let mut enabled_linters = BTreeSet::new();
    let mut has_formatter = false;
    let mut has_golangci = false;
    let mut golangci_err: Option<String> = None;

    for name in [".golangci.yml", ".golangci.yaml"] {
        let p = join_stack_path(&stack.root, name);
        match read_optional_config(ctx.repo_root, &p) {
            ConfigRead::Ok(raw) => {
                has_golangci = true;
                match workspace::parse_yaml_bounded(&raw) {
                    Ok(doc) => {
                        extract_golangci_linters(&doc, &mut enabled_linters, &mut has_formatter);
                    }
                    Err(err) => golangci_err = Some(format!("{p}: {err}")),
                }
                break;
            }
            ConfigRead::Error(err) => {
                has_golangci = true;
                golangci_err = Some(format!("{p}: {err}"));
                break;
            }
            ConfigRead::Missing => {}
        }
    }

    if !has_formatter
        && ctx
            .check_sh_content
            .as_deref()
            .is_some_and(|s| shell_has_token(s, "gofmt") || shell_has_token(s, "gofumpt"))
    {
        has_formatter = true;
    }

    eval_go_linting(
        &scope,
        has_golangci,
        golangci_err,
        &enabled_linters,
        has_formatter,
        layers,
    );
    eval_go_boundaries(ctx, stack, &scope, &enabled_linters, layers);
}

const GOLANGCI_STANDARD_DEFAULTS: [&str; 5] =
    ["errcheck", "govet", "ineffassign", "staticcheck", "unused"];

fn seed_golangci_defaults(is_v2: bool, linters: Option<&YamlNode>, out: &mut BTreeSet<String>) {
    if is_v2 {
        match linters
            .and_then(|l| l.get("default"))
            .and_then(YamlNode::as_str)
        {
            None | Some("standard") => {
                out.extend(GOLANGCI_STANDARD_DEFAULTS.iter().map(|&s| s.to_owned()));
            }
            Some("all") => {
                out.extend(GOLANGCI_STANDARD_DEFAULTS.iter().map(|&s| s.to_owned()));
                out.insert("gosec".to_owned());
                out.insert("gocognit".to_owned());
            }
            Some(_) => {}
        }
        return;
    }

    let enable_all = linters
        .and_then(|l| l.get("enable-all"))
        .and_then(YamlNode::as_bool)
        == Some(true);
    let disable_all = linters
        .and_then(|l| l.get("disable-all"))
        .and_then(YamlNode::as_bool)
        == Some(true);
    if enable_all {
        out.extend(GOLANGCI_STANDARD_DEFAULTS.iter().map(|&s| s.to_owned()));
        out.insert("gosec".to_owned());
        out.insert("gocyclo".to_owned());
    } else if !disable_all {
        out.extend(GOLANGCI_STANDARD_DEFAULTS.iter().map(|&s| s.to_owned()));
    }
}

fn extract_golangci_linters(doc: &YamlNode, out: &mut BTreeSet<String>, has_formatter: &mut bool) {
    let is_v2 = matches!(doc.get("version"), Some(YamlNode::Str(s)) if s == "2")
        || matches!(doc.get("version"), Some(YamlNode::Int(2)));

    let linters = doc.get("linters");
    seed_golangci_defaults(is_v2, linters, out);
    if let Some(linters) = linters {
        if let Some(seq) = linters.get("enable").and_then(YamlNode::as_seq) {
            for item in seq {
                if let Some(name) = item.as_str() {
                    out.insert(name.to_owned());
                }
            }
        }
        if let Some(seq) = linters.get("disable").and_then(YamlNode::as_seq) {
            for item in seq {
                if let Some(name) = item.as_str() {
                    out.remove(name);
                }
            }
        }
    }

    if !is_v2
        && ["gofmt", "gofumpt", "goimports"]
            .iter()
            .any(|f| out.contains(*f))
    {
        *has_formatter = true;
    }
    if is_v2
        && let Some(seq) = doc
            .get("formatters")
            .and_then(|f| f.get("enable"))
            .and_then(YamlNode::as_seq)
        && seq
            .iter()
            .filter_map(YamlNode::as_str)
            .any(|f| matches!(f, "gofmt" | "gofumpt" | "goimports" | "gci" | "golines"))
    {
        *has_formatter = true;
    }
}

fn eval_go_linting(
    scope: &str,
    has_golangci: bool,
    golangci_err: Option<String>,
    enabled: &BTreeSet<String>,
    has_formatter: bool,
    layers: &mut Vec<LayerAssessment>,
) {
    if let Some(err) = golangci_err {
        layers.push(LayerAssessment {
            layer: "linting".to_owned(),
            scope: scope.to_owned(),
            grade: Grade::Weak,
            tools: vec!["golangci-lint".to_owned()],
            reasons: vec![err],
        });
        return;
    }
    if !has_golangci {
        layers.push(LayerAssessment {
            layer: "linting".to_owned(),
            scope: scope.to_owned(),
            grade: Grade::Missing,
            tools: Vec::new(),
            reasons: vec!["missing .golangci.yml / .golangci.yaml".to_owned()],
        });
        return;
    }

    let has_complexity = ["gocyclo", "cyclop", "gocognit", "funlen", "nestif"]
        .iter()
        .any(|l| enabled.contains(*l));
    let has_security = enabled.contains("gosec");
    let has_core = enabled.contains("errcheck")
        && (enabled.contains("govet") || enabled.contains("staticcheck"));
    let has_unused = enabled.contains("unused");

    let mut reasons = Vec::new();
    if !has_core {
        reasons
            .push("golangci-lint missing core linters (errcheck + govet/staticcheck)".to_owned());
    }
    if !has_security {
        reasons.push("golangci-lint missing gosec".to_owned());
    }
    if !has_complexity {
        reasons
            .push("golangci-lint missing complexity linter (gocyclo/cyclop/gocognit)".to_owned());
    }
    if !has_unused {
        reasons.push("golangci-lint missing unused linter".to_owned());
    }
    if !has_formatter {
        reasons.push("missing Go formatter (gofmt/gofumpt/goimports)".to_owned());
    }

    let grade = if reasons.is_empty() {
        Grade::Strong
    } else {
        Grade::Weak
    };
    layers.push(LayerAssessment {
        layer: "linting".to_owned(),
        scope: scope.to_owned(),
        grade,
        tools: vec!["golangci-lint".to_owned()],
        reasons,
    });
}

fn eval_go_boundaries(
    ctx: &RepoContext<'_>,
    stack: &StackEntry,
    scope: &str,
    enabled: &BTreeSet<String>,
    layers: &mut Vec<LayerAssessment>,
) {
    for name in [".go-arch-lint.yml", ".go-arch-lint.yaml"] {
        let p = join_stack_path(&stack.root, name);
        match read_optional_config(ctx.repo_root, &p) {
            ConfigRead::Ok(raw) => match workspace::parse_yaml_bounded(&raw) {
                Ok(doc) => {
                    let has_rules = yaml_node_non_empty(doc.get("deps"))
                        || yaml_node_non_empty(doc.get("components"));
                    let (grade, reasons) = if has_rules {
                        (Grade::Strong, Vec::new())
                    } else {
                        (
                            Grade::Weak,
                            vec![format!(
                                "{p} lacks non-empty 'deps' or 'components' boundary rules"
                            )],
                        )
                    };
                    layers.push(LayerAssessment {
                        layer: "boundaries".to_owned(),
                        scope: scope.to_owned(),
                        grade,
                        tools: vec!["go-arch-lint".to_owned()],
                        reasons,
                    });
                    return;
                }
                Err(err) => {
                    layers.push(LayerAssessment {
                        layer: "boundaries".to_owned(),
                        scope: scope.to_owned(),
                        grade: Grade::Weak,
                        tools: vec!["go-arch-lint".to_owned()],
                        reasons: vec![format!("{p}: {err}")],
                    });
                    return;
                }
            },
            ConfigRead::Error(err) => {
                layers.push(LayerAssessment {
                    layer: "boundaries".to_owned(),
                    scope: scope.to_owned(),
                    grade: Grade::Weak,
                    tools: vec!["go-arch-lint".to_owned()],
                    reasons: vec![format!("{p}: {err}")],
                });
                return;
            }
            ConfigRead::Missing => {}
        }
    }

    if enabled.contains("depguard") {
        layers.push(LayerAssessment {
            layer: "boundaries".to_owned(),
            scope: scope.to_owned(),
            grade: Grade::Strong,
            tools: vec!["depguard".to_owned()],
            reasons: Vec::new(),
        });
        return;
    }

    layers.push(LayerAssessment {
        layer: "boundaries".to_owned(),
        scope: scope.to_owned(),
        grade: Grade::Missing,
        tools: Vec::new(),
        reasons: vec!["missing .go-arch-lint.yml or depguard in .golangci.yml".to_owned()],
    });
}

fn yaml_node_non_empty(node: Option<&YamlNode>) -> bool {
    match node {
        Some(YamlNode::Map(entries)) => !entries.is_empty(),
        Some(YamlNode::Seq(items)) => !items.is_empty(),
        _ => false,
    }
}

pub(crate) fn evaluate_rust(
    ctx: &RepoContext<'_>,
    stack: &StackEntry,
    layers: &mut Vec<LayerAssessment>,
) {
    let scope = stack_scope(stack);
    let cargo_path = join_stack_path(&stack.root, "Cargo.toml");
    let (cargo_doc, cargo_err) = match read_optional_config(ctx.repo_root, &cargo_path) {
        ConfigRead::Ok(raw) => match raw.parse::<toml_edit::DocumentMut>() {
            Ok(doc) => (Some(doc), None),
            Err(err) => (None, Some(format!("{cargo_path}: invalid TOML: {err}"))),
        },
        ConfigRead::Error(err) => (None, Some(format!("{cargo_path}: {err}"))),
        ConfigRead::Missing => (None, None),
    };

    eval_rust_linting(
        ctx,
        stack,
        &scope,
        cargo_doc.as_ref(),
        cargo_err.as_deref(),
        layers,
    );
    eval_rust_dead_code(
        ctx,
        &scope,
        cargo_doc.as_ref(),
        cargo_err.as_deref(),
        layers,
    );
    eval_rust_supply_chain(ctx, stack, &scope, layers);
}

fn eval_rust_linting(
    ctx: &RepoContext<'_>,
    stack: &StackEntry,
    scope: &str,
    cargo: Option<&toml_edit::DocumentMut>,
    cargo_err: Option<&str>,
    layers: &mut Vec<LayerAssessment>,
) {
    let mut reasons = Vec::new();
    let mut tools = vec!["clippy".to_owned()];
    if let Some(err) = cargo_err {
        layers.push(LayerAssessment {
            layer: "linting".to_owned(),
            scope: scope.to_owned(),
            grade: Grade::Weak,
            tools,
            reasons: vec![err.to_owned()],
        });
        return;
    }

    let (has_unsafe, has_panic_lints) = cargo.map_or((false, false), inspect_cargo_lints);
    if !has_unsafe {
        reasons.push("Cargo.toml [lints.rust] missing unsafe_code = forbid/deny".to_owned());
    }
    if !has_panic_lints {
        reasons.push("Cargo.toml [lints.clippy] missing unwrap_used/expect_used/panic".to_owned());
    }

    let has_clippy_error = eval_rust_clippy_config(ctx, stack, &mut tools, &mut reasons);

    let grade = if reasons.is_empty() {
        Grade::Strong
    } else if !has_unsafe && !has_panic_lints && tools.len() == 1 && !has_clippy_error {
        Grade::Missing
    } else {
        Grade::Weak
    };
    layers.push(LayerAssessment {
        layer: "linting".to_owned(),
        scope: scope.to_owned(),
        grade,
        tools,
        reasons,
    });
}

fn eval_rust_clippy_config(
    ctx: &RepoContext<'_>,
    stack: &StackEntry,
    tools: &mut Vec<String>,
    reasons: &mut Vec<String>,
) -> bool {
    for name in ["clippy.toml", ".clippy.toml"] {
        let clippy_path = join_stack_path(&stack.root, name);
        match read_optional_config(ctx.repo_root, &clippy_path) {
            ConfigRead::Ok(raw) => match raw.parse::<toml_edit::DocumentMut>() {
                Ok(doc) => {
                    tools.push(name.to_owned());
                    let has_limit = doc.get("cognitive-complexity-threshold").is_some()
                        || doc.get("too-many-lines-threshold").is_some();
                    if !has_limit {
                        reasons.push(format!(
                            "{name} lacks cognitive-complexity-threshold or too-many-lines-threshold"
                        ));
                    }
                    return false;
                }
                Err(err) => {
                    reasons.push(format!("{clippy_path}: invalid TOML: {err}"));
                    return true;
                }
            },
            ConfigRead::Error(err) => {
                reasons.push(format!("{clippy_path}: {err}"));
                return true;
            }
            ConfigRead::Missing => {}
        }
    }
    reasons.push("missing clippy.toml complexity/line thresholds".to_owned());
    false
}

fn inspect_cargo_lints(doc: &toml_edit::DocumentMut) -> (bool, bool) {
    let pkg_lints = doc.get("lints").and_then(toml_edit::Item::as_table_like);
    let ws_lints = doc
        .get("workspace")
        .and_then(toml_edit::Item::as_table_like)
        .and_then(|ws| ws.get("lints"))
        .and_then(toml_edit::Item::as_table_like);

    let is_virtual_workspace = doc.get("package").is_none() && doc.get("workspace").is_some();
    let inherit_ws = (pkg_lints.is_none() && is_virtual_workspace)
        || pkg_lints
            .and_then(|t| t.get("workspace"))
            .and_then(toml_edit::Item::as_bool)
            == Some(true);

    let effective_level = |section: &str, key: &str| -> Option<&str> {
        let pkg_val = pkg_lints
            .and_then(|t| t.get(section))
            .and_then(toml_edit::Item::as_table_like)
            .and_then(|s| s.get(key))
            .and_then(toml_lint_level);
        if pkg_val.is_some() {
            return pkg_val;
        }
        if inherit_ws {
            return ws_lints
                .and_then(|t| t.get(section))
                .and_then(toml_edit::Item::as_table_like)
                .and_then(|s| s.get(key))
                .and_then(toml_lint_level);
        }
        None
    };

    let has_unsafe = matches!(
        effective_level("rust", "unsafe_code"),
        Some("forbid" | "deny")
    );
    let panic_hits = ["unwrap_used", "expect_used", "panic"]
        .iter()
        .filter(|key| {
            matches!(
                effective_level("clippy", key),
                Some("forbid" | "deny" | "warn")
            )
        })
        .count();

    (has_unsafe, panic_hits >= 2)
}

fn toml_lint_level(item: &toml_edit::Item) -> Option<&str> {
    if let Some(s) = item.as_str() {
        return Some(s);
    }
    item.as_table_like()
        .and_then(|tbl| tbl.get("level"))
        .and_then(toml_edit::Item::as_str)
}

fn eval_rust_dead_code(
    ctx: &RepoContext<'_>,
    scope: &str,
    cargo: Option<&toml_edit::DocumentMut>,
    cargo_err: Option<&str>,
    layers: &mut Vec<LayerAssessment>,
) {
    let mut tools = Vec::new();
    let check_tool = |meta_key: &str, tokens: &[&str]| {
        let in_meta = cargo.is_some_and(|doc| cargo_has_metadata(doc, meta_key));
        let in_check = ctx
            .check_sh_content
            .as_deref()
            .is_some_and(|s| tokens.iter().any(|t| shell_has_token(s, t)));
        let in_ci = ctx
            .ci_run_lines
            .iter()
            .any(|run| tokens.iter().any(|t| shell_has_token(run, t)));
        in_meta || in_check || in_ci
    };

    if check_tool("cargo-machete", &["cargo-machete", "cargo machete"]) {
        tools.push("cargo-machete".to_owned());
    }
    if check_tool("cargo-shear", &["cargo-shear", "cargo shear"]) {
        tools.push("cargo-shear".to_owned());
    }

    let (grade, reasons) = if !tools.is_empty() {
        (Grade::Strong, Vec::new())
    } else if let Some(err) = cargo_err {
        (Grade::Weak, vec![err.to_owned()])
    } else {
        (
            Grade::Missing,
            vec!["missing cargo-machete or cargo-shear for unused Rust dependencies".to_owned()],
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

fn cargo_has_metadata(doc: &toml_edit::DocumentMut, key: &str) -> bool {
    for root_key in ["package", "workspace"] {
        if doc
            .get(root_key)
            .and_then(toml_edit::Item::as_table_like)
            .and_then(|t| t.get("metadata"))
            .and_then(toml_edit::Item::as_table_like)
            .is_some_and(|m| m.get(key).is_some())
        {
            return true;
        }
    }
    false
}

fn eval_rust_supply_chain(
    ctx: &RepoContext<'_>,
    stack: &StackEntry,
    scope: &str,
    layers: &mut Vec<LayerAssessment>,
) {
    let deny_path = join_stack_path(&stack.root, "deny.toml");
    let (grade, tools, reasons) = match read_optional_config(ctx.repo_root, &deny_path) {
        ConfigRead::Ok(raw) => match raw.parse::<toml_edit::DocumentMut>() {
            Ok(doc) => {
                let has_section = ["advisories", "bans", "licenses", "sources"]
                    .iter()
                    .any(|s| doc.get(s).is_some());
                if has_section {
                    (Grade::Strong, vec!["cargo-deny".to_owned()], Vec::new())
                } else {
                    (
                        Grade::Weak,
                        vec!["cargo-deny".to_owned()],
                        vec![format!(
                            "{deny_path} lacks advisories/bans/licenses/sources sections"
                        )],
                    )
                }
            }
            Err(err) => (
                Grade::Weak,
                vec!["cargo-deny".to_owned()],
                vec![format!("{deny_path}: invalid TOML: {err}")],
            ),
        },
        ConfigRead::Error(err) => (
            Grade::Weak,
            vec!["cargo-deny".to_owned()],
            vec![format!("{deny_path}: {err}")],
        ),
        ConfigRead::Missing => (
            Grade::Missing,
            Vec::new(),
            vec!["missing deny.toml for cargo-deny supply-chain checks".to_owned()],
        ),
    };
    layers.push(LayerAssessment {
        layer: "supply_chain".to_owned(),
        scope: scope.to_owned(),
        grade,
        tools,
        reasons,
    });
}
