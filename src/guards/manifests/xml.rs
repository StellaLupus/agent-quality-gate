//! Namespace-agnostic structural `(before, after)` AST-diff guard for XML mixed manifests
//! (`**/*.csproj`, `**/*.fsproj`, `**/*.vbproj`, `**/pom.xml`).

use std::collections::{BTreeMap, BTreeSet};

use roxmltree::{Document, Node, ParsingOptions};
use semver::Version;

use super::{ManifestDiffOutcome, ManifestError};
use crate::policy::PolicyEngine;

const XML_NODES_LIMIT: u32 = 100_000;
const MAX_XML_DEPTH: usize = 256;
const MAX_XML_NS_CHECKS: usize = 200_000;
const MAX_XML_NS_BYTES: usize = 16 * 1024 * 1024;

const DOTNET_PROTECTED_ELEMENTS: &[&str] = &[
    "import",
    "target",
    "usingtask",
    "analyzer",
    "additionalfiles",
    "globalanalyzerconfigfiles",
    "editorconfigfiles",
    "itemdefinitiongroup",
    "choose",
    "when",
    "otherwise",
    "sdk",
];

const DOTNET_ANALYZER_PATTERNS: &[&str] = &[
    "*analyzer*",
    "stylecop*",
    "sonaranalyzer*",
    "meziantou*",
    "roslynator*",
    "csharpier*",
    "archunit*",
    "netarchtest*",
    "microsoft.codeanalysis.*",
];

const POM_PROTECTED_SECTIONS: &[&str] = &["parent", "build", "reporting", "profiles"];

const POM_ANALYZER_PATTERNS: &[&str] = &[
    "*archunit*",
    "*error_prone*",
    "*errorprone*",
    "*nullaway*",
    "*spotbugs*",
    "*checkstyle*",
    "*pmd*",
    "*detekt*",
];

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct CanonXmlElement {
    name: String,
    namespace: Option<String>,
    namespaces: Vec<(Option<String>, String)>,
    attrs: BTreeMap<(Option<String>, String), String>,
    children: Vec<CanonXmlChild>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum CanonXmlChild {
    Element(CanonXmlElement),
    Text(String),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct DotnetProjection {
    root_name: Option<String>,
    root_attrs: BTreeMap<(Option<String>, String), String>,
    root_namespaces: BTreeMap<Option<String>, String>,
    protected_elements: Vec<(Vec<String>, CanonXmlElement)>,
    protected_properties: Vec<(Vec<String>, CanonXmlElement)>,
    analyzers: BTreeMap<String, Vec<AnalyzerPkgRef>>,
    analyzer_mutators: Vec<AnalyzerPkgRef>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FieldState {
    Absent,
    Single(String),
    Ambiguous(Vec<String>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AnalyzerPkgRef {
    include_ids: Vec<String>,
    update_ids: Vec<String>,
    remove_ids: Vec<String>,
    element_namespace: Option<String>,
    element_namespaces: Vec<(Option<String>, String)>,
    has_remove: bool,
    has_update: bool,
    has_condition: bool,
    conditions: Vec<String>,
    exclude_assets: FieldState,
    private_assets: FieldState,
    include_assets: FieldState,
    version: FieldState,
    version_override: FieldState,
    other_attrs: BTreeMap<(Option<String>, String), String>,
    other_children: Vec<CanonXmlChild>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct PomProjection {
    sections: BTreeMap<String, Vec<CanonXmlElement>>,
    modules_present: bool,
    modules_headers: Vec<CanonXmlElement>,
    modules_unexpected: Vec<CanonXmlElement>,
    modules: Vec<String>,
    protected_properties: BTreeMap<String, Vec<CanonXmlElement>>,
    analyzer_deps: BTreeMap<(String, CanonXmlElement), usize>,
}

/// Classifies a `(before, after)` diff for `.NET` `*proj` XML manifests.
pub(super) fn classify_dotnet_project_diff(
    before: Option<&str>,
    after: &str,
    engine: &PolicyEngine,
) -> ManifestDiffOutcome {
    let patterns = &engine.embedded().mixed_manifests.dotnet_project;
    let before_proj = match before {
        Some(raw) => {
            match parse_xml(raw, "*proj", "before").and_then(|doc| project_dotnet(&doc, patterns)) {
                Ok(proj) => proj,
                Err(err) => return ManifestDiffOutcome::ParseError(err),
            }
        }
        None => DotnetProjection::default(),
    };
    let after_proj =
        match parse_xml(after, "*proj", "after").and_then(|doc| project_dotnet(&doc, patterns)) {
            Ok(proj) => proj,
            Err(err) => return ManifestDiffOutcome::ParseError(err),
        };

    if before_proj.root_name != after_proj.root_name
        || before_proj.root_attrs != after_proj.root_attrs
        || before_proj.root_namespaces != after_proj.root_namespaces
    {
        return ManifestDiffOutcome::ProtectedChange(
            "modification of root <Project> attributes in .NET project manifest requires approval"
                .to_owned(),
        );
    }
    if before_proj.protected_elements != after_proj.protected_elements {
        return ManifestDiffOutcome::ProtectedChange(
            "modification of protected MSBuild elements in .NET project manifest requires approval"
                .to_owned(),
        );
    }
    if before_proj.protected_properties != after_proj.protected_properties {
        return ManifestDiffOutcome::ProtectedChange(
            "modification of protected MSBuild properties in .NET project manifest requires approval"
                .to_owned(),
        );
    }
    compare_dotnet_analyzers(&before_proj, &after_proj)
}

/// Classifies a `(before, after)` diff for Maven `pom.xml` manifests.
pub(super) fn classify_pom_xml_diff(
    before: Option<&str>,
    after: &str,
    engine: &PolicyEngine,
) -> ManifestDiffOutcome {
    let patterns = &engine.embedded().mixed_manifests.pom_xml;
    let before_proj = match before {
        Some(raw) => {
            match parse_xml(raw, "pom.xml", "before").and_then(|doc| project_pom(&doc, patterns)) {
                Ok(proj) => proj,
                Err(err) => return ManifestDiffOutcome::ParseError(err),
            }
        }
        None => PomProjection::default(),
    };
    let after_proj =
        match parse_xml(after, "pom.xml", "after").and_then(|doc| project_pom(&doc, patterns)) {
            Ok(proj) => proj,
            Err(err) => return ManifestDiffOutcome::ParseError(err),
        };

    for &section in POM_PROTECTED_SECTIONS {
        if before_proj.sections.get(section) != after_proj.sections.get(section) {
            return ManifestDiffOutcome::ProtectedChange(format!(
                "modification of protected <{section}> section in mixed manifest 'pom.xml' requires approval"
            ));
        }
    }
    if before_proj.protected_properties != after_proj.protected_properties {
        return ManifestDiffOutcome::ProtectedChange(
            "modification of protected <properties> in mixed manifest 'pom.xml' requires approval"
                .to_owned(),
        );
    }
    if let Some(outcome) = check_pom_modules(&before_proj, &after_proj) {
        return outcome;
    }
    if before_proj.analyzer_deps != after_proj.analyzer_deps {
        return ManifestDiffOutcome::ProtectedChange(
            "modification of analyzer/architecture <dependency> in mixed manifest 'pom.xml' requires approval"
                .to_owned(),
        );
    }
    ManifestDiffOutcome::Clean
}

fn parse_xml<'a>(input: &'a str, label: &str, stage: &str) -> Result<Document<'a>, ManifestError> {
    let doc = Document::parse_with_options(
        input,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: XML_NODES_LIMIT,
            ..ParsingOptions::default()
        },
    )
    .map_err(|err| {
        ManifestError::new(format!(
            "failed to parse {label} ({stage}) as XML (fail-closed): {err}"
        ))
    })?;
    validate_xml_ns_budget(&doc)?;
    Ok(doc)
}

fn validate_xml_ns_budget(doc: &Document<'_>) -> Result<(), ManifestError> {
    let mut ns_checks = 0usize;
    let mut ns_bytes = 0usize;
    for elem in doc.descendants().filter(Node::is_element) {
        if let Some(uri) = elem.tag_name().namespace() {
            ns_bytes = ns_bytes.saturating_add(uri.len());
        }
        for ns in elem.namespaces() {
            ns_checks = ns_checks.saturating_add(1);
            ns_bytes = ns_bytes
                .saturating_add(ns.uri().len())
                .saturating_add(ns.name().map_or(0, str::len));
        }
        if ns_checks > MAX_XML_NS_CHECKS {
            return Err(ManifestError::new(format!(
                "XML namespace check budget exceeded limit {MAX_XML_NS_CHECKS} (fail-closed)"
            )));
        }
        if ns_bytes > MAX_XML_NS_BYTES {
            return Err(ManifestError::new(format!(
                "XML namespace byte budget exceeded limit {MAX_XML_NS_BYTES} (fail-closed)"
            )));
        }
    }
    Ok(())
}

fn check_xml_depth(depth: usize) -> Result<(), ManifestError> {
    if depth > MAX_XML_DEPTH {
        return Err(ManifestError::new(format!(
            "XML nesting depth exceeded limit {MAX_XML_DEPTH} (fail-closed)"
        )));
    }
    Ok(())
}

fn collect_namespaces(node: Node<'_, '_>, lowercase_names: bool) -> Vec<(Option<String>, String)> {
    let mut pairs: Vec<(Option<String>, String)> = node
        .namespaces()
        .map(|ns| {
            (
                ns.name().map(|n| norm_name(n, lowercase_names)),
                ns.uri().trim().to_owned(),
            )
        })
        .collect();
    pairs.sort();
    pairs
}

fn canonicalize_element_header(
    node: Node<'_, '_>,
    lowercase_names: bool,
) -> Result<CanonXmlElement, ManifestError> {
    let name = norm_name(node.tag_name().name(), lowercase_names);
    let namespace = node.tag_name().namespace().map(|uri| uri.trim().to_owned());
    let namespaces = collect_namespaces(node, lowercase_names);
    let mut attrs = BTreeMap::new();
    for attr in node.attributes() {
        let key = (
            attr.namespace().map(|uri| uri.trim().to_owned()),
            norm_name(attr.name(), lowercase_names),
        );
        if attrs.insert(key, attr.value().trim().to_owned()).is_some() {
            let kind = if lowercase_names {
                "duplicate case-insensitive attribute"
            } else {
                "duplicate attribute"
            };
            return Err(ManifestError::new(format!(
                "{kind} '{}' on <{}> (fail-closed)",
                attr.name(),
                node.tag_name().name()
            )));
        }
    }
    Ok(CanonXmlElement {
        name,
        namespace,
        namespaces,
        attrs,
        children: Vec::new(),
    })
}

fn canonicalize_element(
    node: Node<'_, '_>,
    lowercase_names: bool,
    depth: usize,
) -> Result<CanonXmlElement, ManifestError> {
    check_xml_depth(depth)?;
    let mut elem = canonicalize_element_header(node, lowercase_names)?;
    for child in node.children() {
        if child.is_element() {
            elem.children
                .push(CanonXmlChild::Element(canonicalize_element(
                    child,
                    lowercase_names,
                    depth + 1,
                )?));
        } else if child.is_text()
            && let Some(text) = child.text()
        {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                elem.children.push(CanonXmlChild::Text(trimmed.to_owned()));
            }
        }
    }
    Ok(elem)
}

fn norm_name(name: &str, lowercase: bool) -> String {
    if lowercase {
        name.to_ascii_lowercase()
    } else {
        name.to_owned()
    }
}

fn wildcard_matches_ci(pattern: &str, candidate: &str) -> bool {
    let pat_lower = pattern.to_ascii_lowercase();
    let cand_lower = candidate.to_ascii_lowercase();
    let pat_bytes = pat_lower.as_bytes();
    let cand_bytes = cand_lower.as_bytes();
    let (mut pat_idx, mut cand_idx) = (0usize, 0usize);
    let (mut star_pat, mut star_cand) = (None, 0usize);

    while cand_idx < cand_bytes.len() {
        if pat_idx < pat_bytes.len() && pat_bytes[pat_idx] == cand_bytes[cand_idx] {
            pat_idx += 1;
            cand_idx += 1;
        } else if pat_idx < pat_bytes.len() && pat_bytes[pat_idx] == b'*' {
            star_pat = Some(pat_idx);
            star_cand = cand_idx;
            pat_idx += 1;
        } else if let Some(sp) = star_pat {
            pat_idx = sp + 1;
            star_cand += 1;
            cand_idx = star_cand;
        } else {
            return false;
        }
    }
    while pat_idx < pat_bytes.len() && pat_bytes[pat_idx] == b'*' {
        pat_idx += 1;
    }
    pat_idx == pat_bytes.len()
}

fn matches_any_pattern<S: AsRef<str>>(patterns: &[S], candidate: &str) -> bool {
    patterns
        .iter()
        .any(|pat| wildcard_matches_ci(pat.as_ref(), candidate))
}

fn validate_dotnet_no_case_duplicates(doc: &Document<'_>) -> Result<(), ManifestError> {
    for elem in doc.descendants().filter(Node::is_element) {
        let mut seen_ns_prefixes: BTreeMap<String, &str> = BTreeMap::new();
        for ns in elem.namespaces() {
            if let Some(prefix) = ns.name()
                && let Some(prev) = seen_ns_prefixes.insert(prefix.to_ascii_lowercase(), prefix)
                && prev != prefix
            {
                return Err(ManifestError::new(format!(
                    "duplicate case-insensitive xmlns prefix '{prefix}' (conflicts with '{prev}') on <{}> (fail-closed)",
                    elem.tag_name().name()
                )));
            }
        }
        let mut seen_attrs = BTreeSet::new();
        for attr in elem.attributes() {
            let key = (
                attr.namespace().map(|uri| uri.trim().to_owned()),
                attr.name().to_ascii_lowercase(),
            );
            if !seen_attrs.insert(key) {
                return Err(ManifestError::new(format!(
                    "duplicate case-insensitive attribute '{}' on <{}> (fail-closed)",
                    attr.name(),
                    elem.tag_name().name()
                )));
            }
        }
    }
    Ok(())
}

fn project_dotnet(
    doc: &Document<'_>,
    prop_patterns: &[String],
) -> Result<DotnetProjection, ManifestError> {
    validate_dotnet_no_case_duplicates(doc)?;
    let root = doc.root_element();
    let mut proj = DotnetProjection {
        root_name: Some(root.tag_name().name().to_ascii_lowercase()),
        root_attrs: root
            .attributes()
            .map(|a| {
                (
                    (
                        a.namespace().map(|uri| uri.trim().to_owned()),
                        a.name().to_ascii_lowercase(),
                    ),
                    a.value().trim().to_owned(),
                )
            })
            .collect(),
        root_namespaces: root
            .namespaces()
            .map(|ns| {
                (
                    ns.name().map(str::to_ascii_lowercase),
                    ns.uri().trim().to_owned(),
                )
            })
            .collect(),
        ..DotnetProjection::default()
    };
    let mut conditions = Vec::new();
    walk_dotnet_node(root, prop_patterns, &mut conditions, &mut proj, 0)?;
    Ok(proj)
}

fn walk_dotnet_node(
    node: Node<'_, '_>,
    prop_patterns: &[String],
    conditions: &mut Vec<String>,
    proj: &mut DotnetProjection,
    depth: usize,
) -> Result<(), ManifestError> {
    check_xml_depth(depth)?;
    for child in node.children().filter(Node::is_element) {
        let local = child.tag_name().name().to_ascii_lowercase();
        if DOTNET_PROTECTED_ELEMENTS.contains(&local.as_str()) {
            proj.protected_elements.push((
                conditions.clone(),
                canonicalize_element(child, true, depth + 1)?,
            ));
            continue;
        }

        let pushed = push_conditions(child, conditions);
        if local == "propertygroup" {
            collect_dotnet_properties(child, prop_patterns, conditions, proj, depth + 1)?;
        } else if local == "packagereference" {
            collect_dotnet_package_reference(child, conditions, proj, depth + 1)?;
        } else {
            walk_dotnet_node(child, prop_patterns, conditions, proj, depth + 1)?;
        }
        conditions.truncate(conditions.len().saturating_sub(pushed));
    }
    Ok(())
}

fn push_conditions(node: Node<'_, '_>, conditions: &mut Vec<String>) -> usize {
    let mut pushed = 0usize;
    if let Some(cond) = find_attr_ci(node, "condition") {
        conditions.push(cond.trim().to_owned());
        pushed += 1;
    }
    for attr in node.attributes() {
        if let Some(ns) = attr.namespace() {
            conditions.push(format!(
                "{{{}}}{}={}",
                ns.trim(),
                attr.name().to_ascii_lowercase(),
                attr.value().trim()
            ));
            pushed += 1;
        }
    }
    pushed
}

fn collect_dotnet_properties(
    group: Node<'_, '_>,
    prop_patterns: &[String],
    conditions: &[String],
    proj: &mut DotnetProjection,
    depth: usize,
) -> Result<(), ManifestError> {
    check_xml_depth(depth)?;
    for prop in group.children().filter(Node::is_element) {
        let prop_name = prop.tag_name().name();
        if matches_any_pattern(prop_patterns, prop_name) {
            proj.protected_properties.push((
                conditions.to_vec(),
                canonicalize_element(prop, true, depth + 1)?,
            ));
        }
    }
    Ok(())
}

fn is_analyzer_mutator_item(id: &str) -> bool {
    matches_any_pattern(DOTNET_ANALYZER_PATTERNS, id)
        || id.contains('*')
        || id.contains('?')
        || id.contains("$(")
        || id.contains("@(")
        || id.contains('%')
}

fn collect_dotnet_package_reference(
    node: Node<'_, '_>,
    conditions: &[String],
    proj: &mut DotnetProjection,
    depth: usize,
) -> Result<(), ManifestError> {
    let include_ids = split_msbuild_items(find_attr_ci(node, "include"));
    let update_ids = split_msbuild_items(find_attr_ci(node, "update"));
    let remove_ids = split_msbuild_items(find_attr_ci(node, "remove"));

    let analyzer_includes: Vec<String> = include_ids
        .iter()
        .filter(|id| matches_any_pattern(DOTNET_ANALYZER_PATTERNS, id))
        .cloned()
        .collect();
    let has_analyzer_update = update_ids.iter().any(|id| is_analyzer_mutator_item(id));
    let has_analyzer_remove = remove_ids.iter().any(|id| is_analyzer_mutator_item(id));

    if analyzer_includes.is_empty() && !has_analyzer_update && !has_analyzer_remove {
        return Ok(());
    }

    let pkg_ref = build_analyzer_pkg_ref(
        node,
        conditions,
        (include_ids, update_ids, remove_ids),
        (has_analyzer_update, has_analyzer_remove),
        depth,
    )?;
    if has_analyzer_update || has_analyzer_remove {
        proj.analyzer_mutators.push(pkg_ref.clone());
    }
    for id in analyzer_includes {
        proj.analyzers.entry(id).or_default().push(pkg_ref.clone());
    }
    Ok(())
}

fn build_analyzer_pkg_ref(
    node: Node<'_, '_>,
    conditions: &[String],
    item_lists: (Vec<String>, Vec<String>, Vec<String>),
    mutator_flags: (bool, bool),
    depth: usize,
) -> Result<AnalyzerPkgRef, ManifestError> {
    let (include_ids, update_ids, remove_ids) = item_lists;
    let (has_update, has_remove) = mutator_flags;
    let mut other_attrs = BTreeMap::new();
    for attr in node.attributes() {
        let lower = attr.name().to_ascii_lowercase();
        let attr_ns = attr.namespace().map(|uri| uri.trim().to_owned());
        if attr_ns.is_some() || !is_known_pkg_ref_field(&lower) {
            other_attrs.insert((attr_ns, lower), attr.value().trim().to_owned());
        }
    }
    let mut pkg_conditions = conditions.to_vec();
    let mut other_children = Vec::new();
    let parent_ns = node.tag_name().namespace();
    let parent_ns_pairs = collect_namespaces(node, true);
    for child in node.children() {
        if child.is_element() {
            let lower = child.tag_name().name().to_ascii_lowercase();
            let is_known = is_known_pkg_ref_child(&lower);
            let child_ns_pairs = collect_namespaces(child, true);
            let ns_changed =
                child.tag_name().namespace() != parent_ns || child_ns_pairs != parent_ns_pairs;
            let has_extra = child.attributes().len() > 0
                || child.children().any(|n| n.is_element())
                || ns_changed;
            if is_known {
                let _ = push_conditions(child, &mut pkg_conditions);
            }
            if !is_known || has_extra {
                other_children.push(CanonXmlChild::Element(canonicalize_element(
                    child,
                    true,
                    depth + 1,
                )?));
            }
        } else if child.is_text()
            && let Some(text) = child.text()
        {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                other_children.push(CanonXmlChild::Text(trimmed.to_owned()));
            }
        }
    }

    Ok(AnalyzerPkgRef {
        include_ids,
        update_ids,
        remove_ids,
        element_namespace: parent_ns.map(|uri| uri.trim().to_owned()),
        element_namespaces: parent_ns_pairs,
        has_remove,
        has_update,
        has_condition: !pkg_conditions.is_empty(),
        conditions: pkg_conditions,
        exclude_assets: extract_pkg_field(node, "excludeassets"),
        private_assets: extract_pkg_field(node, "privateassets"),
        include_assets: extract_pkg_field(node, "includeassets"),
        version: extract_pkg_field(node, "version"),
        version_override: extract_pkg_field(node, "versionoverride"),
        other_attrs,
        other_children,
    })
}

fn is_known_pkg_ref_field(lower: &str) -> bool {
    matches!(
        lower,
        "include"
            | "update"
            | "remove"
            | "condition"
            | "excludeassets"
            | "privateassets"
            | "includeassets"
            | "version"
            | "versionoverride"
    )
}

fn is_known_pkg_ref_child(lower: &str) -> bool {
    matches!(
        lower,
        "excludeassets" | "privateassets" | "includeassets" | "version" | "versionoverride"
    )
}

fn extract_pkg_field(node: Node<'_, '_>, field_lower: &str) -> FieldState {
    let mut values = Vec::new();
    if let Some(attr_val) = find_attr_ci(node, field_lower) {
        values.push(attr_val.trim().to_owned());
    }
    for child in node.children().filter(Node::is_element) {
        if child.tag_name().name().eq_ignore_ascii_case(field_lower) {
            let text = collect_element_text(child);
            values.push(text);
        }
    }
    match values.len() {
        0 => FieldState::Absent,
        1 => FieldState::Single(values.swap_remove(0)),
        _ => FieldState::Ambiguous(values),
    }
}

fn compare_dotnet_analyzers(
    before: &DotnetProjection,
    after: &DotnetProjection,
) -> ManifestDiffOutcome {
    if before.analyzer_mutators != after.analyzer_mutators {
        return ManifestDiffOutcome::ProtectedChange(
            "use of Remove/Update on analyzer <PackageReference> in .NET project manifest requires approval"
                .to_owned(),
        );
    }
    for (pkg_id, after_list) in &after.analyzers {
        if let Some(before_list) = before.analyzers.get(pkg_id) {
            if !analyzer_lists_compatible(before_list, after_list) {
                return ManifestDiffOutcome::ProtectedChange(format!(
                    "protected modification of analyzer <PackageReference Include=\"{pkg_id}\"> requires approval"
                ));
            }
        } else if after_list.iter().any(has_disallowed_analyzer_modifier) {
            return ManifestDiffOutcome::ProtectedChange(format!(
                "analyzer <PackageReference Include=\"{pkg_id}\"> with Condition/ExcludeAssets/Remove/Update requires approval"
            ));
        }
    }
    for pkg_id in before.analyzers.keys() {
        if !after.analyzers.contains_key(pkg_id) {
            return ManifestDiffOutcome::ProtectedChange(format!(
                "removal of analyzer <PackageReference Include=\"{pkg_id}\"> requires approval"
            ));
        }
    }
    ManifestDiffOutcome::Clean
}

fn analyzer_lists_compatible(before: &[AnalyzerPkgRef], after: &[AnalyzerPkgRef]) -> bool {
    if before == after {
        return true;
    }
    if before.len() != after.len() {
        return false;
    }
    before
        .iter()
        .zip(after.iter())
        .all(|(b, a)| analyzer_entry_compatible(b, a))
}

fn analyzer_entry_compatible(before: &AnalyzerPkgRef, after: &AnalyzerPkgRef) -> bool {
    if before == after {
        return true;
    }
    if has_disallowed_analyzer_modifier(after) {
        return false;
    }
    if before.include_ids != after.include_ids
        || before.update_ids != after.update_ids
        || before.remove_ids != after.remove_ids
        || before.element_namespace != after.element_namespace
        || before.element_namespaces != after.element_namespaces
        || before.private_assets != after.private_assets
        || before.include_assets != after.include_assets
        || before.other_attrs != after.other_attrs
        || before.other_children != after.other_children
    {
        return false;
    }
    if before.version != after.version && !is_strict_semver_upgrade(&before.version, &after.version)
    {
        return false;
    }
    if before.version_override != after.version_override
        && !is_strict_semver_upgrade(&before.version_override, &after.version_override)
    {
        return false;
    }
    true
}

fn has_disallowed_analyzer_modifier(entry: &AnalyzerPkgRef) -> bool {
    entry.has_remove
        || entry.has_update
        || entry.has_condition
        || entry.exclude_assets != FieldState::Absent
}

fn is_strict_semver_upgrade(before: &FieldState, after: &FieldState) -> bool {
    let (FieldState::Single(b_raw), FieldState::Single(a_raw)) = (before, after) else {
        return false;
    };
    let (Ok(b_ver), Ok(a_ver)) = (Version::parse(b_raw), Version::parse(a_raw)) else {
        return false;
    };
    a_ver > b_ver
}

fn project_pom(
    doc: &Document<'_>,
    prop_patterns: &[String],
) -> Result<PomProjection, ManifestError> {
    let root = doc.root_element();
    let mut proj = PomProjection::default();

    for child in root.children().filter(Node::is_element) {
        let local = child.tag_name().name();
        if POM_PROTECTED_SECTIONS.contains(&local) {
            proj.sections
                .entry(local.to_owned())
                .or_default()
                .push(canonicalize_element(child, false, 1)?);
        } else if local == "modules" {
            collect_pom_modules(child, &mut proj)?;
        } else if local == "properties" {
            collect_pom_properties(child, prop_patterns, &mut proj)?;
        } else if local == "dependencies" {
            collect_pom_dependencies(child, "dependencies", &mut proj)?;
        } else if local == "dependencyManagement" {
            for sub in child.children().filter(Node::is_element) {
                if sub.tag_name().name() == "dependencies" {
                    collect_pom_dependencies(sub, "dependencyManagement", &mut proj)?;
                }
            }
        }
    }
    Ok(proj)
}

fn collect_pom_modules(node: Node<'_, '_>, proj: &mut PomProjection) -> Result<(), ManifestError> {
    proj.modules_present = true;
    let parent_ns = node.tag_name().namespace();
    let parent_ns_pairs = collect_namespaces(node, false);
    proj.modules_headers
        .push(canonicalize_element_header(node, false)?);
    for child in node.children().filter(Node::is_element) {
        let is_plain_module = child.tag_name().name() == "module"
            && child.tag_name().namespace() == parent_ns
            && collect_namespaces(child, false) == parent_ns_pairs
            && child.attributes().len() == 0
            && !child.children().any(|n| n.is_element());
        if is_plain_module {
            let text = collect_element_text(child);
            if !text.is_empty() {
                proj.modules.push(text);
            }
        } else {
            proj.modules_unexpected
                .push(canonicalize_element(child, false, 2)?);
        }
    }
    Ok(())
}

fn collect_pom_properties(
    node: Node<'_, '_>,
    prop_patterns: &[String],
    proj: &mut PomProjection,
) -> Result<(), ManifestError> {
    for prop in node.children().filter(Node::is_element) {
        let prop_name = prop.tag_name().name();
        if matches_any_pattern(prop_patterns, prop_name) {
            proj.protected_properties
                .entry(prop_name.to_owned())
                .or_default()
                .push(canonicalize_element(prop, false, 2)?);
        }
    }
    Ok(())
}

fn collect_pom_dependencies(
    node: Node<'_, '_>,
    scope: &str,
    proj: &mut PomProjection,
) -> Result<(), ManifestError> {
    for dep in node.children().filter(Node::is_element) {
        if dep.tag_name().name() != "dependency" {
            continue;
        }
        let group_id = find_child_text(dep, "groupId").unwrap_or_default();
        let artifact_id = find_child_text(dep, "artifactId").unwrap_or_default();
        if matches_any_pattern(POM_ANALYZER_PATTERNS, &group_id)
            || matches_any_pattern(POM_ANALYZER_PATTERNS, &artifact_id)
        {
            let canon = canonicalize_element(dep, false, 2)?;
            *proj
                .analyzer_deps
                .entry((scope.to_owned(), canon))
                .or_insert(0) += 1;
        }
    }
    Ok(())
}

fn check_pom_modules(before: &PomProjection, after: &PomProjection) -> Option<ManifestDiffOutcome> {
    if before.modules_present == after.modules_present
        && before.modules == after.modules
        && before.modules_headers == after.modules_headers
        && before.modules_unexpected == after.modules_unexpected
    {
        return None;
    }
    if before.modules_headers != after.modules_headers
        || before.modules_unexpected != after.modules_unexpected
    {
        return Some(ManifestDiffOutcome::ProtectedChange(
            "modification of <modules> in mixed manifest 'pom.xml' requires approval".to_owned(),
        ));
    }
    if before.modules_present
        && after.modules_present
        && !before.modules.is_empty()
        && before
            .modules
            .iter()
            .all(|item| after.modules.contains(item))
    {
        return None;
    }
    Some(ManifestDiffOutcome::ProtectedChange(
        "modification of <modules> in mixed manifest 'pom.xml' requires approval".to_owned(),
    ))
}

fn find_attr_ci<'a>(node: Node<'a, '_>, name_lower: &str) -> Option<&'a str> {
    node.attributes()
        .find(|attr| attr.namespace().is_none() && attr.name().eq_ignore_ascii_case(name_lower))
        .map(|attr| attr.value())
}

fn split_msbuild_items(raw: Option<&str>) -> Vec<String> {
    let Some(text) = raw else {
        return Vec::new();
    };
    text.split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .collect()
}

fn collect_element_text(node: Node<'_, '_>) -> String {
    let mut out = String::new();
    for child in node.children() {
        if child.is_text()
            && let Some(text) = child.text()
        {
            out.push_str(text);
        }
    }
    out.trim().to_owned()
}

fn find_child_text(node: Node<'_, '_>, local_name: &str) -> Option<String> {
    node.children()
        .find(|c| c.is_element() && c.tag_name().name() == local_name)
        .map(collect_element_text)
}
