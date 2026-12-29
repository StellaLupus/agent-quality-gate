//! JVM (Maven/Gradle, spotless/ktlint, detekt/checkstyle/pmd/spotbugs/errorprone, `ArchUnit`)
//! and .NET (`Directory.Build.props`, `*proj`, `CSharpier`, `ArchUnitNET`/`NetArchTest`) evaluators.

use std::collections::BTreeSet;

use crate::onboarding::inspect::stacks::{has_ignored_ancestor, split_dir_and_name};
use crate::onboarding::inspect::{
    ConfigRead, Grade, LayerAssessment, RepoContext, has_ext, join_stack_path,
    read_optional_config, stack_scope,
};
use crate::onboarding::workspace;
use crate::policy::StackEntry;

pub(crate) fn evaluate_jvm(
    ctx: &RepoContext<'_>,
    stack: &StackEntry,
    layers: &mut Vec<LayerAssessment>,
) {
    let scope = stack_scope(stack);
    let mut identifiers = BTreeSet::new();
    let mut errors = Vec::new();

    let pom_path = join_stack_path(&stack.root, "pom.xml");
    match read_optional_config(ctx.repo_root, &pom_path) {
        ConfigRead::Ok(raw) => match workspace::parse_diagnostic_xml(&raw) {
            Ok(doc) => collect_pom_identifiers(&doc, &mut identifiers),
            Err(err) => errors.push(format!("{pom_path}: {err}")),
        },
        ConfigRead::Error(err) => errors.push(format!("{pom_path}: {err}")),
        ConfigRead::Missing => {}
    }

    for gradle in ["build.gradle", "build.gradle.kts"] {
        let p = join_stack_path(&stack.root, gradle);
        match read_optional_config(ctx.repo_root, &p) {
            ConfigRead::Ok(raw) => collect_gradle_identifiers(&raw, &mut identifiers),
            ConfigRead::Error(err) => errors.push(format!("{p}: {err}")),
            ConfigRead::Missing => {}
        }
    }

    eval_jvm_formatting(&scope, &identifiers, layers);
    eval_jvm_linting(ctx, stack, &scope, &identifiers, errors, layers);
    eval_jvm_boundaries(&scope, &identifiers, layers);
}

fn collect_pom_identifiers(doc: &roxmltree::Document<'_>, out: &mut BTreeSet<String>) {
    for node in doc.descendants().filter(roxmltree::Node::is_element) {
        let local = node.tag_name().name();
        if !local.eq_ignore_ascii_case("artifactId") && !local.eq_ignore_ascii_case("groupId") {
            continue;
        }
        let Some(parent) = node.parent_element() else {
            continue;
        };
        let parent_name = parent.tag_name().name();
        // Only count dependency/plugin coordinates (ignore root <project> and <exclusion>).
        if !parent_name.eq_ignore_ascii_case("dependency")
            && !parent_name.eq_ignore_ascii_case("plugin")
            && !parent_name.eq_ignore_ascii_case("annotationProcessorPath")
            && !parent_name.eq_ignore_ascii_case("path")
        {
            continue;
        }
        let text = node.text().map_or("", str::trim).to_ascii_lowercase();
        if !text.is_empty() {
            for tok in text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
                if !tok.is_empty() {
                    out.insert(tok.to_owned());
                }
            }
        }
    }
}

fn collect_gradle_identifiers(raw: &str, out: &mut BTreeSet<String>) {
    let stripped = strip_c_style_comments(raw).to_ascii_lowercase();
    for tok in stripped.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
        if !tok.is_empty() {
            out.insert(tok.to_owned());
        }
    }
}

fn strip_c_style_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let rest = &input[i..];
        if rest.starts_with('"') || rest.starts_with('\'') {
            i = copy_gradle_string(input, i, &mut out);
        } else if rest.starts_with("/*") {
            i = rest
                .get(2..)
                .and_then(|s| s.find("*/"))
                .map_or(bytes.len(), |end| i + 2 + end + 2);
            out.push(' ');
        } else if rest.starts_with("//") {
            i = rest.find('\n').map_or(bytes.len(), |nl| i + nl);
        } else if let Some(ch) = rest.chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn copy_gradle_string(input: &str, start: usize, out: &mut String) -> usize {
    let rest = &input[start..];
    let quote = if rest.starts_with('"') { '"' } else { '\'' };
    let triple_delim = if quote == '"' { "\"\"\"" } else { "'''" };
    if let Some(after_open) = rest.strip_prefix(triple_delim) {
        let end = after_open
            .find(triple_delim)
            .map_or(input.len(), |pos| start + 3 + pos + 3);
        out.push_str(&input[start..end]);
        return end;
    }

    let mut i = start + 1;
    let mut escaped = false;
    for (offset, ch) in input[start + 1..].char_indices() {
        i = start + 1 + offset + ch.len_utf8();
        if escaped {
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == quote {
            break;
        }
    }
    out.push_str(&input[start..i]);
    i
}

fn eval_jvm_formatting(scope: &str, ids: &BTreeSet<String>, layers: &mut Vec<LayerAssessment>) {
    let mut tools = Vec::new();
    if ids.contains("spotless") {
        tools.push("spotless".to_owned());
    }
    if ids.contains("ktlint") {
        tools.push("ktlint".to_owned());
    }
    let (grade, reasons) = if tools.is_empty() {
        (
            Grade::Missing,
            vec!["missing JVM formatter (spotless or ktlint)".to_owned()],
        )
    } else {
        (Grade::Strong, Vec::new())
    };
    layers.push(LayerAssessment {
        layer: "formatting".to_owned(),
        scope: scope.to_owned(),
        grade,
        tools,
        reasons,
    });
}

fn eval_jvm_linting(
    ctx: &RepoContext<'_>,
    stack: &StackEntry,
    scope: &str,
    ids: &BTreeSet<String>,
    mut errors: Vec<String>,
    layers: &mut Vec<LayerAssessment>,
) {
    let mut tools = BTreeSet::new();
    for (needle, label) in [
        ("detekt", "detekt"),
        ("checkstyle", "checkstyle"),
        ("pmd", "pmd"),
        ("spotbugs", "spotbugs"),
        ("errorprone", "errorprone"),
        ("error_prone", "errorprone"),
        ("nullaway", "nullaway"),
    ] {
        if ids.contains(needle) {
            tools.insert(label.to_owned());
        }
    }
    if ids
        .iter()
        .any(|id| id.starts_with("error_prone") || id.starts_with("errorprone"))
    {
        tools.insert("errorprone".to_owned());
    }

    scan_jvm_tool_configs(ctx, &stack.root, &mut tools, &mut errors);

    let has_other_analyzer = ["detekt", "checkstyle", "pmd", "spotbugs"]
        .iter()
        .any(|t| tools.contains(*t));
    let errorprone_only =
        tools.contains("errorprone") && !tools.contains("nullaway") && !has_other_analyzer;

    let tool_list: Vec<String> = tools.into_iter().collect();
    let (grade, reasons) = if !errors.is_empty() {
        (Grade::Weak, errors)
    } else if errorprone_only {
        (
            Grade::Weak,
            vec!["ErrorProne is configured without NullAway".to_owned()],
        )
    } else if tool_list.is_empty() {
        (
            Grade::Missing,
            vec![
                "no JVM static analysis configured (detekt, checkstyle, pmd, spotbugs, errorprone+nullaway)"
                    .to_owned(),
            ],
        )
    } else {
        (Grade::Strong, Vec::new())
    };
    layers.push(LayerAssessment {
        layer: "linting".to_owned(),
        scope: scope.to_owned(),
        grade,
        tools: tool_list,
        reasons,
    });
}

fn scan_jvm_tool_configs(
    ctx: &RepoContext<'_>,
    root: &str,
    tools: &mut BTreeSet<String>,
    errors: &mut Vec<String>,
) {
    let xml_candidates = collect_stack_files_matching(ctx, root, |name| {
        (name.starts_with("checkstyle") || name.starts_with("pmd") || name.starts_with("spotbugs"))
            && has_ext(name, "xml")
    });
    for xml_rel in xml_candidates {
        match read_optional_config(ctx.repo_root, &xml_rel) {
            ConfigRead::Ok(raw) => match workspace::parse_diagnostic_xml(&raw) {
                Err(err) => errors.push(format!("{xml_rel}: {err}")),
                Ok(doc) => {
                    let root_tag = doc.root_element().tag_name().name();
                    let (_, name) = split_dir_and_name(&xml_rel);
                    if name.starts_with("checkstyle") && root_tag.eq_ignore_ascii_case("module") {
                        tools.insert("checkstyle".to_owned());
                    } else if name.starts_with("pmd") && root_tag.eq_ignore_ascii_case("ruleset") {
                        tools.insert("pmd".to_owned());
                    } else if name.starts_with("spotbugs")
                        && !root_tag.eq_ignore_ascii_case("BugCollection")
                    {
                        tools.insert("spotbugs".to_owned());
                    }
                }
            },
            ConfigRead::Error(err) => errors.push(format!("{xml_rel}: {err}")),
            ConfigRead::Missing => {}
        }
    }

    let yaml_candidates = collect_stack_files_matching(ctx, root, |name| {
        name.starts_with("detekt") && (has_ext(name, "yml") || has_ext(name, "yaml"))
    });
    for yml_rel in yaml_candidates {
        match read_optional_config(ctx.repo_root, &yml_rel) {
            ConfigRead::Ok(raw) => {
                if let Err(err) = workspace::parse_yaml_bounded(&raw) {
                    errors.push(format!("{yml_rel}: {err}"));
                } else {
                    tools.insert("detekt".to_owned());
                }
            }
            ConfigRead::Error(err) => errors.push(format!("{yml_rel}: {err}")),
            ConfigRead::Missing => {}
        }
    }
}

fn eval_jvm_boundaries(scope: &str, ids: &BTreeSet<String>, layers: &mut Vec<LayerAssessment>) {
    let (grade, tools, reasons) = if ids.contains("archunit") {
        (Grade::Strong, vec!["archunit".to_owned()], Vec::new())
    } else {
        (
            Grade::Missing,
            Vec::new(),
            vec!["missing ArchUnit for JVM architecture boundaries".to_owned()],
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

const FLAG_TREAT_WARNINGS: u8 = 1 << 0;
const FLAG_NULLABLE_ENABLE: u8 = 1 << 1;
const FLAG_HAS_ANALYZERS: u8 = 1 << 2;
const FLAG_HAS_CSHARPIER: u8 = 1 << 3;
const FLAG_HAS_ARCH_TESTS: u8 = 1 << 4;
const FLAG_TREAT_WARNINGS_DISABLED: u8 = 1 << 5;
const FLAG_NULLABLE_DISABLED: u8 = 1 << 6;
const FLAG_ANALYZERS_DISABLED: u8 = 1 << 7;

#[derive(Default)]
struct DotnetSignals {
    flags: u8,
    errors: Vec<String>,
}

impl DotnetSignals {
    fn set(&mut self, bit: u8) {
        self.flags |= bit;
    }

    const fn has(&self, bit: u8) -> bool {
        (self.flags & bit) != 0
    }
}

pub(crate) fn evaluate_dotnet(
    ctx: &RepoContext<'_>,
    stack: &StackEntry,
    layers: &mut Vec<LayerAssessment>,
) {
    let scope = stack_scope(stack);
    let mut sig = DotnetSignals::default();

    let xml_files = collect_stack_files_matching(ctx, &stack.root, |name| {
        name == "Directory.Build.props"
            || name == "Directory.Build.targets"
            || name.ends_with(".csproj")
            || name.ends_with(".fsproj")
            || name.ends_with(".vbproj")
    });

    for rel in xml_files {
        match read_optional_config(ctx.repo_root, &rel) {
            ConfigRead::Ok(raw) => match workspace::parse_diagnostic_xml(&raw) {
                Ok(doc) => inspect_dotnet_xml(&doc, &mut sig),
                Err(err) => sig.errors.push(format!("{rel}: {err}")),
            },
            ConfigRead::Error(err) => sig.errors.push(format!("{rel}: {err}")),
            ConfigRead::Missing => {}
        }
    }

    eval_dotnet_linting(&scope, &sig, layers);
    eval_dotnet_formatting(ctx, stack, &scope, &sig, layers);
    eval_dotnet_boundaries(&scope, &sig, layers);
}

fn inspect_dotnet_xml(doc: &roxmltree::Document<'_>, sig: &mut DotnetSignals) {
    for node in doc.descendants().filter(roxmltree::Node::is_element) {
        let local = node.tag_name().name();
        let text = node.text().map_or("", str::trim);
        if local.eq_ignore_ascii_case("TreatWarningsAsErrors") {
            if text.eq_ignore_ascii_case("true") {
                sig.set(FLAG_TREAT_WARNINGS);
            } else if text.eq_ignore_ascii_case("false") {
                sig.set(FLAG_TREAT_WARNINGS_DISABLED);
            }
        } else if local.eq_ignore_ascii_case("Nullable") {
            if text.eq_ignore_ascii_case("enable") {
                sig.set(FLAG_NULLABLE_ENABLE);
            } else if text.eq_ignore_ascii_case("disable") {
                sig.set(FLAG_NULLABLE_DISABLED);
            }
        } else if local.eq_ignore_ascii_case("EnableNETAnalyzers") {
            if text.eq_ignore_ascii_case("true") {
                sig.set(FLAG_HAS_ANALYZERS);
            } else if text.eq_ignore_ascii_case("false") {
                sig.set(FLAG_ANALYZERS_DISABLED);
            }
        } else if local.eq_ignore_ascii_case("EnforceCodeStyleInBuild")
            && text.eq_ignore_ascii_case("true")
        {
            sig.set(FLAG_HAS_ANALYZERS);
        } else if local.eq_ignore_ascii_case("AnalysisLevel") && !text.is_empty() {
            if is_dotnet_analysis_disabled(text) {
                sig.set(FLAG_ANALYZERS_DISABLED);
            } else {
                sig.set(FLAG_HAS_ANALYZERS);
            }
        } else if local.eq_ignore_ascii_case("PackageReference") {
            inspect_dotnet_package_ref(node, sig);
        }
    }
}

fn is_dotnet_analysis_disabled(text: &str) -> bool {
    text.eq_ignore_ascii_case("false")
        || text.split('-').any(|seg| seg.eq_ignore_ascii_case("none"))
}

fn inspect_dotnet_package_ref(node: roxmltree::Node<'_, '_>, sig: &mut DotnetSignals) {
    let include = node
        .attributes()
        .find(|a| a.name().eq_ignore_ascii_case("Include"))
        .map_or("", |a| a.value())
        .to_ascii_lowercase();
    if include.contains("analyzer")
        || include.contains("roslynator")
        || include.contains("stylecop")
        || include.contains("meziantou")
        || include.contains("microsoft.codeanalysis")
    {
        sig.set(FLAG_HAS_ANALYZERS);
    }
    if include.contains("csharpier") {
        sig.set(FLAG_HAS_CSHARPIER);
    }
    if include.contains("archunitnet") || include.contains("netarchtest") {
        sig.set(FLAG_HAS_ARCH_TESTS);
    }
}

fn eval_dotnet_linting(scope: &str, sig: &DotnetSignals, layers: &mut Vec<LayerAssessment>) {
    let mut reasons = sig.errors.clone();
    if sig.has(FLAG_TREAT_WARNINGS_DISABLED) {
        reasons.push("<TreatWarningsAsErrors> is explicitly disabled (false)".to_owned());
    } else if !sig.has(FLAG_TREAT_WARNINGS) {
        reasons.push("missing <TreatWarningsAsErrors>true</TreatWarningsAsErrors>".to_owned());
    }
    if sig.has(FLAG_NULLABLE_DISABLED) {
        reasons.push("<Nullable> is explicitly disabled".to_owned());
    } else if !sig.has(FLAG_NULLABLE_ENABLE) {
        reasons.push("missing <Nullable>enable</Nullable>".to_owned());
    }
    if sig.has(FLAG_ANALYZERS_DISABLED) {
        reasons.push(
            "<EnableNETAnalyzers> or <AnalysisLevel> explicitly disables .NET analyzers".to_owned(),
        );
    } else if !sig.has(FLAG_HAS_ANALYZERS) {
        reasons.push(
            "missing .NET analyzers (EnableNETAnalyzers/AnalysisLevel or analyzer PackageReference)"
                .to_owned(),
        );
    }

    let mut tools = Vec::new();
    if sig.has(FLAG_HAS_ANALYZERS) {
        tools.push("roslyn-analyzers".to_owned());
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
        tools,
        reasons,
    });
}

fn eval_dotnet_formatting(
    ctx: &RepoContext<'_>,
    stack: &StackEntry,
    scope: &str,
    sig: &DotnetSignals,
    layers: &mut Vec<LayerAssessment>,
) {
    let csharpier_files =
        collect_stack_files_matching(ctx, &stack.root, |name| name.starts_with(".csharpierrc"));
    let mut has_csharpier = sig.has(FLAG_HAS_CSHARPIER);
    let mut errors = Vec::new();
    for rel in csharpier_files {
        match read_optional_config(ctx.repo_root, &rel) {
            ConfigRead::Ok(raw) => {
                has_csharpier = true;
                if !is_valid_csharpierrc(&rel, &raw) {
                    errors.push(format!("{rel}: invalid CSharpier configuration"));
                }
            }
            ConfigRead::Error(err) => errors.push(format!("{rel}: {err}")),
            ConfigRead::Missing => {}
        }
    }

    if !errors.is_empty() {
        layers.push(LayerAssessment {
            layer: "formatting".to_owned(),
            scope: scope.to_owned(),
            grade: Grade::Weak,
            tools: vec!["csharpier".to_owned()],
            reasons: errors,
        });
        return;
    }
    if has_csharpier {
        layers.push(LayerAssessment {
            layer: "formatting".to_owned(),
            scope: scope.to_owned(),
            grade: Grade::Strong,
            tools: vec!["csharpier".to_owned()],
            reasons: Vec::new(),
        });
        return;
    }

    let editorconfig = join_stack_path(&stack.root, ".editorconfig");
    let (grade, tools, reasons) = match read_optional_config(ctx.repo_root, &editorconfig) {
        ConfigRead::Ok(_) => (
            Grade::Weak,
            vec!["editorconfig".to_owned()],
            vec![".editorconfig found without CSharpier formatting".to_owned()],
        ),
        ConfigRead::Error(err) => (
            Grade::Weak,
            vec!["editorconfig".to_owned()],
            vec![format!("{editorconfig}: {err}")],
        ),
        ConfigRead::Missing => (
            Grade::Missing,
            Vec::new(),
            vec!["missing CSharpier (.csharpierrc*) and .editorconfig".to_owned()],
        ),
    };
    layers.push(LayerAssessment {
        layer: "formatting".to_owned(),
        scope: scope.to_owned(),
        grade,
        tools,
        reasons,
    });
}

fn is_valid_csharpierrc(rel: &str, raw: &str) -> bool {
    if has_ext(rel, "yml") || has_ext(rel, "yaml") {
        workspace::parse_yaml_bounded(raw)
            .ok()
            .and_then(|n| n.as_map().map(|_| ()))
            .is_some()
    } else if has_ext(rel, "json") || has_ext(rel, "jsonc") {
        workspace::parse_jsonc_value(raw).is_ok_and(|v| v.is_object())
    } else {
        workspace::parse_jsonc_value(raw).is_ok_and(|v| v.is_object())
            || workspace::parse_yaml_bounded(raw)
                .ok()
                .and_then(|n| n.as_map().map(|_| ()))
                .is_some()
    }
}

fn eval_dotnet_boundaries(scope: &str, sig: &DotnetSignals, layers: &mut Vec<LayerAssessment>) {
    let (grade, tools, reasons) = if sig.has(FLAG_HAS_ARCH_TESTS) {
        (Grade::Strong, vec!["archunitnet".to_owned()], Vec::new())
    } else {
        (
            Grade::Missing,
            Vec::new(),
            vec!["missing ArchUnitNET or NetArchTest for .NET architecture boundaries".to_owned()],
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

fn collect_stack_files_matching<F>(ctx: &RepoContext<'_>, root: &str, pred: F) -> Vec<String>
where
    F: Fn(&str) -> bool,
{
    let prefix = if root == "." {
        String::new()
    } else {
        format!("{root}/")
    };
    ctx.files
        .iter()
        .filter(|f| {
            if has_ignored_ancestor(f) {
                return false;
            }
            let under = prefix.is_empty() || f.starts_with(&prefix);
            if !under {
                return false;
            }
            let (_, name) = split_dir_and_name(f);
            pred(name)
        })
        .cloned()
        .collect()
}
