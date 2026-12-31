//! Structural `(before, after)` AST-diff guard for mixed manifest files
//! (`**/pyproject.toml`, `**/Cargo.toml`, `**/package.json`, `**/*.csproj`, `**/*.fsproj`,
//! `**/*.vbproj`, `**/pom.xml`).

mod xml;

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use serde_json::Value as JsonValue;
use toml_edit::{
    Document as TomlDocument, Item as TomlItem, Table as TomlTable, Value as TomlValue,
};

use crate::Decision;
use crate::guards::paths::{MixedManifestKind, classify_mixed_manifest};
use crate::policy::{PolicyEngine, parse_json_value_no_duplicates};

/// Typed classification result of a mixed-manifest diff, separating Level 2
/// protected-section edits (`ProtectedChange`) from fail-closed parse/syntax errors (`ParseError`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestDiffOutcome {
    /// No protected section was modified (or Level 2 is inactive / path is not a mixed manifest).
    Clean,
    /// A protected section or the manifest itself was modified/deleted (Level 2 / Class B2).
    ProtectedChange(String),
    /// Parsing or strict JSON/TOML validation failed (fail-closed Class A / unconditional `Deny`).
    ParseError(ManifestError),
}

impl ManifestDiffOutcome {
    /// Converts this outcome into a hook [`Decision`] under `engine`.
    #[must_use]
    pub fn into_decision(&self, engine: &PolicyEngine) -> Decision {
        match self {
            Self::Clean => Decision::allow(),
            Self::ProtectedChange(reason) => engine.quality_config_decision(reason.clone()),
            Self::ParseError(err) => err.to_decision(),
        }
    }
}

/// Fail-closed error produced during manifest parsing or partial-edit reconstruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestError {
    message: String,
}

impl ManifestError {
    /// Creates a new [`ManifestError`] with a non-empty message.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        let raw = message.into();
        let message = if raw.trim().is_empty() {
            "mixed manifest validation failed (fail-closed)".to_owned()
        } else {
            raw
        };
        Self { message }
    }

    /// Converts this manifest error into an unconditional fail-closed `Deny` [`Decision`].
    #[must_use]
    pub fn to_decision(&self) -> Decision {
        Decision::deny(self.message.clone())
    }
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ManifestError {}

impl From<ManifestError> for Decision {
    fn from(err: ManifestError) -> Self {
        err.to_decision()
    }
}

/// Canonical representation of TOML and JSON values used for syntactic-form-independent diffing.
#[derive(Debug, Clone, PartialEq, Eq)]
enum CanonValue {
    Table(BTreeMap<String, Self>),
    Array(Vec<Self>),
    String(String),
    Int(i64),
    Uint(u64),
    FloatBits(u64),
    Bool(bool),
    Datetime(String),
    Null,
}

impl CanonValue {
    fn empty_table() -> Self {
        Self::Table(BTreeMap::new())
    }
}

/// Applies a partial text replacement to `before` in fail-closed mode.
///
/// # Errors
///
/// Returns [`ManifestError`] when `target` is empty, does not occur in `before`, or occurs more
/// than once while `replace_all` is `false`.
pub fn apply_replace(
    before: &str,
    target: &str,
    replacement: &str,
    replace_all: bool,
) -> Result<String, ManifestError> {
    if target.is_empty() {
        return Err(ManifestError::new(
            "partial edit target must not be empty (fail-closed)",
        ));
    }

    let match_count = before.matches(target).count();
    if match_count == 0 {
        return Err(ManifestError::new(
            "partial edit target not found in manifest (fail-closed)",
        ));
    }
    if !replace_all && match_count > 1 {
        return Err(ManifestError::new(format!(
            "partial edit target matched {match_count} times in single-replace mode (fail-closed)"
        )));
    }

    if replace_all {
        Ok(before.replace(target, replacement))
    } else {
        Ok(before.replacen(target, replacement, 1))
    }
}

/// Evaluates a `(before, after)` edit to `path` if it classifies as a mixed manifest.
///
/// Returns `Allow` when Level 2 is inactive (`Scope::Global`) or `path` is not a mixed manifest.
#[must_use]
pub fn check_manifest_diff(
    path: &Path,
    before: Option<&str>,
    after: &str,
    engine: &PolicyEngine,
) -> Decision {
    check_manifest_diff_optional(path, before, Some(after), engine)
}

/// Evaluates a `(before, after)` edit or deletion (`after = None`) to `path` if it classifies as
/// a mixed manifest.
///
/// Returns `Allow` when Level 2 is inactive (`Scope::Global`) or `path` is not a mixed manifest.
/// Full deletion (`after = None`) immediately returns Level 2 without parsing `before`.
#[must_use]
pub fn check_manifest_diff_optional(
    path: &Path,
    before: Option<&str>,
    after: Option<&str>,
    engine: &PolicyEngine,
) -> Decision {
    classify_manifest_diff_optional(path, before, after, engine).into_decision(engine)
}

/// Classifies a `(before, after)` edit or deletion (`after = None`) to `path` into a typed
/// [`ManifestDiffOutcome`] without collapsing Level 2 protected edits into `Deny` under strict mode.
#[must_use]
pub fn classify_manifest_diff_optional(
    path: &Path,
    before: Option<&str>,
    after: Option<&str>,
    engine: &PolicyEngine,
) -> ManifestDiffOutcome {
    if !engine.is_level2_active() {
        return ManifestDiffOutcome::Clean;
    }
    let path_str = path.to_string_lossy();
    let Some(kind) = classify_mixed_manifest(&path_str) else {
        return ManifestDiffOutcome::Clean;
    };
    classify_manifest_diff_by_kind_optional(kind, before, after, engine)
}

/// Evaluates a `(before, after)` edit for an already-classified [`MixedManifestKind`].
///
/// Used directly when a symlink or hardlink target resolves to a mixed manifest.
#[must_use]
pub fn check_manifest_diff_by_kind(
    kind: MixedManifestKind,
    before: Option<&str>,
    after: &str,
    engine: &PolicyEngine,
) -> Decision {
    check_manifest_diff_by_kind_optional(kind, before, Some(after), engine)
}

/// Evaluates a `(before, after)` edit or deletion (`after = None`) for an already-classified
/// [`MixedManifestKind`].
///
/// Full deletion (`after = None`) immediately returns Level 2 without parsing `before`.
#[must_use]
pub fn check_manifest_diff_by_kind_optional(
    kind: MixedManifestKind,
    before: Option<&str>,
    after: Option<&str>,
    engine: &PolicyEngine,
) -> Decision {
    classify_manifest_diff_by_kind_optional(kind, before, after, engine).into_decision(engine)
}

/// Classifies a `(before, after)` edit or deletion (`after = None`) for an already-classified
/// [`MixedManifestKind`] into a typed [`ManifestDiffOutcome`].
#[must_use]
pub fn classify_manifest_diff_by_kind_optional(
    kind: MixedManifestKind,
    before: Option<&str>,
    after: Option<&str>,
    engine: &PolicyEngine,
) -> ManifestDiffOutcome {
    if !engine.is_level2_active() {
        return ManifestDiffOutcome::Clean;
    }

    let label = manifest_label(kind);
    let Some(after_raw) = after else {
        return ManifestDiffOutcome::ProtectedChange(format!(
            "deletion of mixed manifest '{label}' requires approval"
        ));
    };

    if kind == MixedManifestKind::DotnetProject {
        return xml::classify_dotnet_project_diff(before, after_raw, engine);
    }
    if kind == MixedManifestKind::PomXml {
        return xml::classify_pom_xml_diff(before, after_raw, engine);
    }

    let before_tree = match before {
        Some(raw) => match parse_manifest(kind, raw, "before") {
            Ok(tree) => tree,
            Err(err) => return ManifestDiffOutcome::ParseError(err),
        },
        None => CanonValue::empty_table(),
    };
    let after_tree = match parse_manifest(kind, after_raw, "after") {
        Ok(tree) => tree,
        Err(err) => return ManifestDiffOutcome::ParseError(err),
    };

    let patterns = protected_patterns(kind, engine);
    for pattern in patterns {
        let segments: Vec<&str> = pattern.split('.').collect();
        let before_proj = project_segments(&before_tree, &segments);
        let after_proj = project_segments(&after_tree, &segments);
        if before_proj != after_proj {
            return ManifestDiffOutcome::ProtectedChange(format!(
                "modification of protected section '{pattern}' in mixed manifest '{label}' requires approval"
            ));
        }
    }

    if kind == MixedManifestKind::CargoToml {
        return classify_cargo_workspace_members(&before_tree, &after_tree);
    }

    ManifestDiffOutcome::Clean
}

fn classify_cargo_workspace_members(
    before_tree: &CanonValue,
    after_tree: &CanonValue,
) -> ManifestDiffOutcome {
    let before_members = get_nested_value(before_tree, &["workspace", "members"]);
    let after_members = get_nested_value(after_tree, &["workspace", "members"]);

    if before_members == after_members {
        return ManifestDiffOutcome::Clean;
    }

    if let (Some(before_val), Some(after_val)) = (before_members, after_members)
        && let (Some(before_strs), Some(after_strs)) = (
            extract_non_empty_string_array(before_val),
            extract_string_array(after_val),
        )
        && before_strs.iter().all(|item| after_strs.contains(item))
    {
        return ManifestDiffOutcome::Clean;
    }

    ManifestDiffOutcome::ProtectedChange(
        "modification of 'workspace.members' in mixed manifest 'Cargo.toml' requires approval"
            .to_owned(),
    )
}

fn get_nested_value<'a>(value: &'a CanonValue, path: &[&str]) -> Option<&'a CanonValue> {
    let mut current = value;
    for &key in path {
        match current {
            CanonValue::Table(map) => {
                current = map.get(key)?;
            }
            _ => return None,
        }
    }
    Some(current)
}

fn extract_string_array(value: &CanonValue) -> Option<Vec<&str>> {
    let CanonValue::Array(items) = value else {
        return None;
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let CanonValue::String(s) = item else {
            return None;
        };
        out.push(s.as_str());
    }
    Some(out)
}

fn extract_non_empty_string_array(value: &CanonValue) -> Option<Vec<&str>> {
    let items = extract_string_array(value)?;
    if items.is_empty() { None } else { Some(items) }
}

fn manifest_label(kind: MixedManifestKind) -> &'static str {
    match kind {
        MixedManifestKind::CargoToml => "Cargo.toml",
        MixedManifestKind::PyprojectToml => "pyproject.toml",
        MixedManifestKind::PackageJson => "package.json",
        MixedManifestKind::DotnetProject => "*proj",
        MixedManifestKind::PomXml => "pom.xml",
    }
}

fn protected_patterns(kind: MixedManifestKind, engine: &PolicyEngine) -> &[String] {
    let manifests = &engine.embedded().mixed_manifests;
    match kind {
        MixedManifestKind::CargoToml => &manifests.cargo_toml,
        MixedManifestKind::PyprojectToml => &manifests.pyproject_toml,
        MixedManifestKind::PackageJson => &manifests.package_json,
        MixedManifestKind::DotnetProject => &manifests.dotnet_project,
        MixedManifestKind::PomXml => &manifests.pom_xml,
    }
}

fn parse_manifest(
    kind: MixedManifestKind,
    input: &str,
    stage: &str,
) -> Result<CanonValue, ManifestError> {
    match kind {
        MixedManifestKind::CargoToml | MixedManifestKind::PyprojectToml => {
            parse_toml_canonical(input, manifest_label(kind), stage)
        }
        MixedManifestKind::PackageJson => parse_json_canonical(input, stage),
        MixedManifestKind::DotnetProject | MixedManifestKind::PomXml => Err(ManifestError::new(
            "XML mixed manifests must be dispatched to xml diff handler (fail-closed)",
        )),
    }
}

fn parse_toml_canonical(
    input: &str,
    label: &str,
    stage: &str,
) -> Result<CanonValue, ManifestError> {
    let doc = TomlDocument::parse(input).map_err(|err| {
        ManifestError::new(format!(
            "failed to parse {label} ({stage}) as TOML (fail-closed): {err}"
        ))
    })?;
    Ok(canon_toml_table(doc.as_table()))
}

fn canon_toml_table(table: &TomlTable) -> CanonValue {
    let mut map = BTreeMap::new();
    for (key, item) in table {
        if let Some(value) = canon_toml_item(item) {
            map.insert(key.to_owned(), value);
        }
    }
    CanonValue::Table(map)
}

fn canon_toml_item(item: &TomlItem) -> Option<CanonValue> {
    match item {
        TomlItem::None => None,
        TomlItem::Value(val) => Some(canon_toml_value(val)),
        TomlItem::Table(tbl) => Some(canon_toml_table(tbl)),
        TomlItem::ArrayOfTables(aot) => {
            let items = aot.iter().map(canon_toml_table).collect();
            Some(CanonValue::Array(items))
        }
    }
}

fn canon_toml_value(val: &TomlValue) -> CanonValue {
    match val {
        TomlValue::String(s) => CanonValue::String(s.value().clone()),
        TomlValue::Integer(i) => CanonValue::Int(*i.value()),
        TomlValue::Float(f) => CanonValue::FloatBits(canonical_float_bits(*f.value())),
        TomlValue::Boolean(b) => CanonValue::Bool(*b.value()),
        TomlValue::Datetime(dt) => CanonValue::Datetime(dt.value().to_string()),
        TomlValue::Array(arr) => CanonValue::Array(arr.iter().map(canon_toml_value).collect()),
        TomlValue::InlineTable(inline) => {
            let mut map = BTreeMap::new();
            for (key, child) in inline {
                map.insert(key.to_owned(), canon_toml_value(child));
            }
            CanonValue::Table(map)
        }
    }
}

fn parse_json_canonical(input: &str, stage: &str) -> Result<CanonValue, ManifestError> {
    let value = parse_json_value_no_duplicates(input).map_err(|err| {
        ManifestError::new(format!(
            "failed to parse package.json ({stage}) as strict JSON (fail-closed): {err}"
        ))
    })?;
    if !value.is_object() {
        return Err(ManifestError::new(format!(
            "invalid package.json ({stage}): root must be a JSON object (fail-closed)"
        )));
    }
    canon_json_value(value)
}

fn canon_json_value(value: JsonValue) -> Result<CanonValue, ManifestError> {
    match value {
        JsonValue::Null => Ok(CanonValue::Null),
        JsonValue::Bool(b) => Ok(CanonValue::Bool(b)),
        JsonValue::Number(num) => canon_json_number(&num),
        JsonValue::String(s) => Ok(CanonValue::String(s)),
        JsonValue::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(canon_json_value(item)?);
            }
            Ok(CanonValue::Array(out))
        }
        JsonValue::Object(entries) => {
            let mut map = BTreeMap::new();
            for (key, child) in entries {
                map.insert(key, canon_json_value(child)?);
            }
            Ok(CanonValue::Table(map))
        }
    }
}

fn canon_json_number(num: &serde_json::Number) -> Result<CanonValue, ManifestError> {
    if let Some(i) = num.as_i64() {
        Ok(CanonValue::Int(i))
    } else if let Some(u) = num.as_u64() {
        Ok(CanonValue::Uint(u))
    } else if let Some(f) = num.as_f64() {
        Ok(CanonValue::FloatBits(canonical_float_bits(f)))
    } else {
        Err(ManifestError::new(
            "unsupported JSON number representation in package.json (fail-closed)",
        ))
    }
}

fn canonical_float_bits(value: f64) -> u64 {
    if value.is_nan() {
        f64::NAN.to_bits()
    } else if value.to_bits() == (-0.0_f64).to_bits() {
        0.0_f64.to_bits()
    } else {
        value.to_bits()
    }
}

fn segment_matches(pattern_seg: &str, key: &str) -> bool {
    match pattern_seg.strip_suffix('*') {
        Some(prefix) => key.starts_with(prefix),
        None => key == pattern_seg,
    }
}

fn project_segments(value: &CanonValue, segments: &[&str]) -> Option<CanonValue> {
    let Some((&head, tail)) = segments.split_first() else {
        return Some(value.clone());
    };

    match value {
        CanonValue::Table(map) => {
            let mut projected = BTreeMap::new();
            for (key, child) in map {
                if segment_matches(head, key)
                    && let Some(sub) = project_segments(child, tail)
                {
                    projected.insert(key.clone(), sub);
                }
            }
            if projected.is_empty() {
                None
            } else {
                Some(CanonValue::Table(projected))
            }
        }
        CanonValue::Array(items) => {
            let mut projected = Vec::new();
            for item in items {
                if let Some(sub) = project_segments(item, segments) {
                    let entry = match item {
                        CanonValue::Table(map) => {
                            let mut wrapper = BTreeMap::new();
                            if let Some(name) = map.get("name") {
                                wrapper.insert("name".to_owned(), name.clone());
                            }
                            wrapper.insert("__projected__".to_owned(), sub);
                            CanonValue::Table(wrapper)
                        }
                        _ => sub,
                    };
                    projected.push(entry);
                }
            }
            if projected.is_empty() {
                None
            } else {
                Some(CanonValue::Array(projected))
            }
        }
        _ => None,
    }
}
