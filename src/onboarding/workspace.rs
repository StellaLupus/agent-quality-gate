//! Safe repository workspace primitives and bounded AST parsers for `inspect`/`init`/`doctor`/`verify`.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use yaml_rust2::parser::{Event, Parser};
use yaml_rust2::scanner::TScalarStyle;

use crate::audit::state_dir::{verify_no_symlink_ancestors, write_file_atomic_with_mode};
use crate::git_diff::plumbing;
use crate::policy::read_verified_regular_bytes;

/// Maximum directory traversal depth inside `repo_root`.
pub const MAX_WALK_DEPTH: usize = 12;
/// Maximum number of visited entries during repository traversal.
pub const MAX_WALK_ENTRIES: usize = 20_000;
/// Maximum file size (`16 MiB`) allowed for safe repository reads.
pub const MAX_READ_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum XML nodes allowed in diagnostic `roxmltree` parses.
pub const MAX_XML_NODES: u32 = 100_000;
/// Maximum nesting depth allowed in bounded YAML parsing.
pub const MAX_YAML_DEPTH: usize = 64;
/// Maximum materialized nodes allowed in bounded YAML parsing.
pub const MAX_YAML_NODES: usize = 50_000;
/// Maximum materialized scalar string bytes allowed in bounded YAML parsing.
pub const MAX_YAML_BYTES: usize = 16 * 1024 * 1024;
/// Maximum raw parser events allowed in bounded YAML parsing.
pub const MAX_YAML_EVENTS: usize = 50_000;

/// Result of safely walking a repository tree without following symlinks or opening special files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalkResult {
    /// Sorted repo-relative POSIX paths (`/`-separated) of regular files.
    pub files: Vec<String>,
    /// `true` when traversal hit `MAX_WALK_DEPTH`, `MAX_WALK_ENTRIES`, or an unreadable
    /// subdirectory/entry IO error (other than `ErrorKind::NotFound`).
    pub truncated: bool,
}

/// Owned YAML AST node built under strict depth, node-count, byte, and event budgets.
#[derive(Debug, Clone, PartialEq)]
pub enum YamlNode {
    Null,
    Bool(bool),
    Int(i64),
    Float(String),
    Str(String),
    Seq(Vec<Self>),
    Map(Vec<(Self, Self)>),
}

impl YamlNode {
    /// Returns the string slice when this node is [`Self::Str`].
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Returns the boolean value when this node is [`Self::Bool`].
    #[must_use]
    pub const fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Returns the slice of items when this node is [`Self::Seq`].
    #[must_use]
    pub fn as_seq(&self) -> Option<&[Self]> {
        match self {
            Self::Seq(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    /// Returns the slice of key-value pairs when this node is [`Self::Map`].
    #[must_use]
    pub fn as_map(&self) -> Option<&[(Self, Self)]> {
        match self {
            Self::Map(entries) => Some(entries.as_slice()),
            _ => None,
        }
    }

    /// Looks up a string key in a [`Self::Map`] node.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Self> {
        self.as_map()?.iter().find_map(|(k, v)| {
            if k.as_str() == Some(key) {
                Some(v)
            } else {
                None
            }
        })
    }
}

/// Resolves the canonical Git repository root for `cwd` (normal repo, submodule, or linked worktree).
///
/// # Errors
///
/// Returns an error if `cwd` is not inside a Git work tree or `git` fails.
pub fn find_repo_root(cwd: &Path) -> Result<PathBuf, String> {
    plumbing::find_repo_root(cwd)
}

const PRUNED_CACHE_DIRS: &[&str] = &[
    "node_modules",
    ".venv",
    "venv",
    ".next",
    "__pycache__",
    ".mypy_cache",
    ".ruff_cache",
    ".pytest_cache",
    ".tox",
    ".nox",
];

fn is_pruned_cache_dir(name: &str, dir_path: &Path) -> bool {
    if PRUNED_CACHE_DIRS.contains(&name) {
        return true;
    }
    if name == "target" {
        return fs::symlink_metadata(dir_path.join("CACHEDIR.TAG"))
            .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.file_type().is_file());
    }
    false
}

/// Walks regular files inside `repo_root` in breadth-first order up to [`MAX_WALK_DEPTH`] and
/// [`MAX_WALK_ENTRIES`].
///
/// Uses BFS with deterministic alphabetical ordering per directory so shallow config and
/// governance directories (`.agents/`, `.claude/`, `.github/`, `crates/`) are visited before
/// deep subtrees can trigger [`MAX_WALK_ENTRIES`] truncation. Skips `.git` and known build/dependency
/// cache directories before incrementing the entry budget, never follows symlinks, never opens FIFOs
/// or special files, and sets `WalkResult::truncated = true` instead of failing when limits are
/// reached or a non-root directory/entry cannot be read.
///
/// # Errors
///
/// Returns an error if `repo_root` cannot be read as a directory.
pub fn walk_repo_tree(repo_root: &Path) -> Result<WalkResult, String> {
    let mut files = Vec::new();
    let mut visited: usize = 0;
    let mut truncated = false;
    let mut queue: VecDeque<(PathBuf, String, usize)> =
        VecDeque::from([(repo_root.to_path_buf(), String::new(), 0)]);

    while let Some((dir_path, rel_prefix, depth)) = queue.pop_front() {
        let Some(children) = read_dir_children(&dir_path, depth == 0, &mut truncated)? else {
            continue;
        };

        for entry in children {
            if visited >= MAX_WALK_ENTRIES {
                truncated = true;
                break;
            }

            let name_os = entry.file_name();
            let Some(name) = name_os.to_str() else {
                visited += 1;
                continue;
            };
            if name == ".git" {
                continue;
            }

            let file_type = match entry.file_type() {
                Ok(ft) => ft,
                Err(err) if err.kind() == ErrorKind::NotFound => continue,
                Err(_) => {
                    visited += 1;
                    truncated = true;
                    continue;
                }
            };
            if file_type.is_symlink() {
                visited += 1;
                continue;
            }

            let entry_path = entry.path();
            if file_type.is_dir() && is_pruned_cache_dir(name, &entry_path) {
                continue;
            }

            visited += 1;

            let rel = if rel_prefix.is_empty() {
                name.to_owned()
            } else {
                format!("{rel_prefix}/{name}")
            };

            if file_type.is_dir() {
                if depth >= MAX_WALK_DEPTH {
                    truncated = true;
                } else {
                    queue.push_back((entry_path, rel, depth + 1));
                }
            } else if file_type.is_file() {
                files.push(rel);
            }
        }
        if truncated && visited >= MAX_WALK_ENTRIES {
            break;
        }
    }

    files.sort();
    Ok(WalkResult { files, truncated })
}

fn read_dir_children(
    dir_path: &Path,
    is_root: bool,
    truncated: &mut bool,
) -> Result<Option<Vec<fs::DirEntry>>, String> {
    let entries = match fs::read_dir(dir_path) {
        Ok(rd) => rd,
        Err(err) if is_root => {
            return Err(format!(
                "failed to read directory '{}': {err}",
                dir_path.display()
            ));
        }
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => {
            *truncated = true;
            return Ok(None);
        }
    };
    let mut children = Vec::new();
    for entry_res in entries {
        match entry_res {
            Ok(entry) => children.push(entry),
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(_) => {
                *truncated = true;
            }
        }
    }
    children.sort_by_key(fs::DirEntry::file_name);
    Ok(Some(children))
}

/// Safely reads a regular file inside `repo_root` (up to [`MAX_READ_BYTES`]).
///
/// Rejects path traversal, symlink ancestors, target symlinks, and non-regular files
/// (including FIFOs) without ever opening them.
///
/// # Errors
///
/// Returns an error if `rel_path` escapes `repo_root`, contains symlinks, is a FIFO or
/// non-regular file, exceeds [`MAX_READ_BYTES`], or fails IO.
pub fn read_repo_file_bytes(repo_root: &Path, rel_path: &Path) -> Result<Vec<u8>, String> {
    let target = resolve_safe_repo_target(repo_root, rel_path)?;
    verify_no_symlink_ancestors(repo_root, &target)?;

    let link_meta = fs::symlink_metadata(&target)
        .map_err(|err| format!("failed to stat '{}' inside repo: {err}", rel_path.display()))?;
    if link_meta.file_type().is_symlink() || !link_meta.file_type().is_file() {
        return Err(format!(
            "'{}' must be a regular file, not a symlink or special file (fail-closed)",
            rel_path.display()
        ));
    }

    let label = rel_path.display().to_string();
    read_verified_regular_bytes(&target, &link_meta, MAX_READ_BYTES, &label)
        .map_err(|err| err.to_string())
}

/// Safely reads a UTF-8 regular file inside `repo_root`.
///
/// # Errors
///
/// Returns an error if [`read_repo_file_bytes`] fails or the file is not valid UTF-8.
pub fn read_repo_file_utf8(repo_root: &Path, rel_path: &Path) -> Result<String, String> {
    let bytes = read_repo_file_bytes(repo_root, rel_path)?;
    String::from_utf8(bytes).map_err(|err| {
        format!(
            "'{}' is not valid UTF-8 (fail-closed): {err}",
            rel_path.display()
        )
    })
}

/// Atomically writes a regular file inside `repo_root` with explicit Unix `unix_mode`.
///
/// Verifies no symlink ancestors exist, creates missing parent directories safely without
/// traversing symlinks, and atomically writes via `write_file_atomic_with_mode`.
///
/// # Errors
///
/// Returns an error if `rel_path` is invalid, traverses a symlink, targets a symlink or
/// special file, or IO fails.
pub fn write_repo_file_atomic(
    repo_root: &Path,
    rel_path: &Path,
    bytes: &[u8],
    unix_mode: u32,
    sync: bool,
) -> Result<(), String> {
    let target = resolve_safe_repo_target(repo_root, rel_path)?;
    verify_no_symlink_ancestors(repo_root, &target)?;

    let Some(parent) = target.parent() else {
        return Err(format!(
            "target '{}' has no parent directory (fail-closed)",
            rel_path.display()
        ));
    };
    let Some(filename) = target.file_name().and_then(|n| n.to_str()) else {
        return Err(format!(
            "target '{}' has invalid or non-UTF-8 file name (fail-closed)",
            rel_path.display()
        ));
    };

    ensure_repo_dirs(repo_root, parent)?;
    verify_no_symlink_ancestors(repo_root, &target)?;
    write_file_atomic_with_mode(parent, filename, bytes, unix_mode, sync)
}

fn resolve_safe_repo_target(repo_root: &Path, rel_path: &Path) -> Result<PathBuf, String> {
    if rel_path.is_absolute() {
        return Err(format!(
            "path '{}' must be relative to repository root (fail-closed)",
            rel_path.display()
        ));
    }
    let mut clean = PathBuf::new();
    for comp in rel_path.components() {
        match comp {
            Component::Normal(seg) => clean.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "path '{}' escapes repository root (fail-closed)",
                    rel_path.display()
                ));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err("relative repository path must not be empty (fail-closed)".to_owned());
    }
    Ok(repo_root.join(clean))
}

fn ensure_repo_dirs(repo_root: &Path, target_dir: &Path) -> Result<(), String> {
    let rel = target_dir.strip_prefix(repo_root).map_err(|_| {
        format!(
            "directory '{}' is outside repository root '{}' (fail-closed)",
            target_dir.display(),
            repo_root.display()
        )
    })?;
    let mut cur = repo_root.to_path_buf();
    for comp in rel.components() {
        let Component::Normal(seg) = comp else {
            continue;
        };
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(format!(
                        "directory segment '{}' must be a real directory (fail-closed)",
                        cur.display()
                    ));
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                fs::create_dir(&cur)
                    .map_err(|e| format!("failed to create directory '{}': {e}", cur.display()))?;
            }
            Err(err) => {
                return Err(format!(
                    "failed to stat directory '{}': {err}",
                    cur.display()
                ));
            }
        }
    }
    Ok(())
}

/// Parses a JSONC document (`//`, `/* */` comments and trailing commas) into `serde_json::Value`.
///
/// Empty or comment-only documents return `Err` so `inspect` can classify them as `weak`.
///
/// # Errors
///
/// Returns an error if the JSONC is malformed or contains no root value.
pub fn parse_jsonc_value(input: &str) -> Result<serde_json::Value, String> {
    let options = jsonc_parser::ParseOptions::default();
    match jsonc_parser::parse_to_serde_value(input, &options) {
        Ok(Some(value)) => Ok(value),
        Ok(None) => Err("JSONC document is empty or contains only comments".to_owned()),
        Err(err) => Err(format!("invalid JSONC: {err}")),
    }
}

/// Parses a diagnostic XML document (`checkstyle*.xml`, `pmd*.xml`, `spotbugs*.xml`) with
/// `allow_dtd: true` (for external `PUBLIC`/`SYSTEM` DOCTYPE headers) and `nodes_limit: 100_000`,
/// while rejecting internal DTD subsets (`<!DOCTYPE ... [`) and `<!ENTITY` declarations fail-closed
/// to prevent quadratic entity-expansion OOM.
///
/// # Errors
///
/// Returns an error if the XML defines internal DTD entities, is malformed, or exceeds
/// [`MAX_XML_NODES`].
pub fn parse_diagnostic_xml(input: &str) -> Result<roxmltree::Document<'_>, String> {
    reject_xml_internal_dtd_entities(input)?;
    let options = roxmltree::ParsingOptions {
        allow_dtd: true,
        nodes_limit: MAX_XML_NODES,
        ..roxmltree::ParsingOptions::default()
    };
    roxmltree::Document::parse_with_options(input, options)
        .map_err(|err| format!("invalid XML: {err}"))
}

fn reject_xml_internal_dtd_entities(input: &str) -> Result<(), String> {
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"<!--") {
            let Some(end) = input[i + 4..].find("-->") else {
                break;
            };
            i += 4 + end + 3;
            continue;
        }
        if bytes[i..].starts_with(b"<![CDATA[") {
            let Some(end) = input[i + 9..].find("]]>") else {
                break;
            };
            i += 9 + end + 3;
            continue;
        }
        if bytes
            .get(i..i + 8)
            .is_some_and(|s| s.eq_ignore_ascii_case(b"<!ENTITY"))
        {
            return Err(
                "XML internal <!ENTITY> declaration is forbidden in diagnostic XML (fail-closed)"
                    .to_owned(),
            );
        }
        if bytes
            .get(i..i + 9)
            .is_some_and(|s| s.eq_ignore_ascii_case(b"<!DOCTYPE"))
            && doctype_has_internal_subset(&input[i + 9..])
        {
            return Err(
                "XML internal DTD subset ('<!DOCTYPE ... [...]>') is forbidden in diagnostic XML (fail-closed)"
                    .to_owned(),
            );
        }
        i += 1;
    }
    Ok(())
}

fn doctype_has_internal_subset(rest: &str) -> bool {
    let mut quote: Option<u8> = None;
    for &b in rest.as_bytes() {
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
            continue;
        }
        match b {
            b'"' | b'\'' => quote = Some(b),
            b'[' => return true,
            b'>' => return false,
            _ => {}
        }
    }
    false
}

#[derive(Debug, Clone, Copy)]
struct NodeWeight {
    nodes: usize,
    bytes: usize,
    height: usize,
}

#[derive(Debug, Clone)]
struct AnchoredNode {
    node: YamlNode,
    weight: NodeWeight,
}

enum ContainerFrame {
    Seq {
        anchor_id: usize,
        items: Vec<YamlNode>,
        weight: NodeWeight,
    },
    Map {
        anchor_id: usize,
        entries: Vec<(YamlNode, YamlNode)>,
        pending_key: Option<(YamlNode, NodeWeight)>,
        weight: NodeWeight,
    },
}

struct BoundedYamlBuilder {
    events: usize,
    total_nodes: usize,
    total_bytes: usize,
    stack: Vec<ContainerFrame>,
    anchors: HashMap<usize, AnchoredNode>,
    root: Option<YamlNode>,
    document_count: usize,
}

impl BoundedYamlBuilder {
    fn new() -> Self {
        Self {
            events: 0,
            total_nodes: 0,
            total_bytes: 0,
            stack: Vec::new(),
            anchors: HashMap::new(),
            root: None,
            document_count: 0,
        }
    }

    fn charge_storage(&mut self, weight: NodeWeight) -> Result<(), String> {
        let next_nodes = self.total_nodes.saturating_add(weight.nodes);
        if next_nodes > MAX_YAML_NODES {
            return Err(format!(
                "YAML node budget exceeded (limit {MAX_YAML_NODES})"
            ));
        }
        let next_bytes = self.total_bytes.saturating_add(weight.bytes);
        if next_bytes > MAX_YAML_BYTES {
            return Err(format!(
                "YAML byte budget exceeded (limit {MAX_YAML_BYTES})"
            ));
        }
        self.total_nodes = next_nodes;
        self.total_bytes = next_bytes;
        Ok(())
    }

    fn charge(&mut self, weight: NodeWeight) -> Result<(), String> {
        if self.stack.len().saturating_add(weight.height) > MAX_YAML_DEPTH {
            return Err(format!(
                "YAML nesting depth exceeded (limit {MAX_YAML_DEPTH})"
            ));
        }
        self.charge_storage(weight)
    }

    fn handle_event(&mut self, event: Event) -> Result<(), String> {
        self.events = self.events.saturating_add(1);
        if self.events > MAX_YAML_EVENTS {
            return Err(format!(
                "YAML event budget exceeded (limit {MAX_YAML_EVENTS})"
            ));
        }
        match event {
            Event::StreamStart | Event::StreamEnd | Event::DocumentEnd | Event::Nothing => Ok(()),
            Event::DocumentStart => {
                self.document_count += 1;
                if self.document_count > 1 {
                    return Err("multi-document YAML is not supported".to_owned());
                }
                Ok(())
            }
            Event::SequenceStart(anchor_id, _) => self.start_seq(anchor_id),
            Event::SequenceEnd => self.end_seq(),
            Event::MappingStart(anchor_id, _) => self.start_map(anchor_id),
            Event::MappingEnd => self.end_map(),
            Event::Scalar(val, style, anchor_id, _) => self.handle_scalar(val, style, anchor_id),
            Event::Alias(anchor_id) => self.handle_alias(anchor_id),
        }
    }

    fn start_seq(&mut self, anchor_id: usize) -> Result<(), String> {
        let w = NodeWeight {
            nodes: 1,
            bytes: 0,
            height: 1,
        };
        self.charge(w)?;
        self.stack.push(ContainerFrame::Seq {
            anchor_id,
            items: Vec::new(),
            weight: w,
        });
        Ok(())
    }

    fn end_seq(&mut self) -> Result<(), String> {
        let Some(ContainerFrame::Seq {
            anchor_id,
            items,
            weight,
        }) = self.stack.pop()
        else {
            return Err("unexpected YAML SequenceEnd".to_owned());
        };
        let node = YamlNode::Seq(items);
        self.record_anchor(anchor_id, &node, weight)?;
        self.attach(node, weight)
    }

    fn start_map(&mut self, anchor_id: usize) -> Result<(), String> {
        let w = NodeWeight {
            nodes: 1,
            bytes: 0,
            height: 1,
        };
        self.charge(w)?;
        self.stack.push(ContainerFrame::Map {
            anchor_id,
            entries: Vec::new(),
            pending_key: None,
            weight: w,
        });
        Ok(())
    }

    fn end_map(&mut self) -> Result<(), String> {
        let Some(ContainerFrame::Map {
            anchor_id,
            entries,
            pending_key,
            weight,
        }) = self.stack.pop()
        else {
            return Err("unexpected YAML MappingEnd".to_owned());
        };
        if pending_key.is_some() {
            return Err("dangling key in YAML mapping".to_owned());
        }
        let node = YamlNode::Map(entries);
        self.record_anchor(anchor_id, &node, weight)?;
        self.attach(node, weight)
    }

    fn handle_scalar(
        &mut self,
        val: String,
        style: TScalarStyle,
        anchor_id: usize,
    ) -> Result<(), String> {
        let weight = NodeWeight {
            nodes: 1,
            bytes: val.len(),
            height: 1,
        };
        self.charge(weight)?;
        let node = parse_yaml_scalar(val, style);
        self.record_anchor(anchor_id, &node, weight)?;
        self.attach(node, weight)
    }

    fn handle_alias(&mut self, anchor_id: usize) -> Result<(), String> {
        let Some(weight) = self.anchors.get(&anchor_id).map(|a| a.weight) else {
            return Err(format!("unknown YAML alias anchor id {anchor_id}"));
        };
        // Charge materialized subtree weight BEFORE cloning to prevent Billion Laughs OOM.
        self.charge(weight)?;
        let Some(node) = self.anchors.get(&anchor_id).map(|a| a.node.clone()) else {
            return Err(format!("unknown YAML alias anchor id {anchor_id}"));
        };
        self.attach(node, weight)
    }

    fn record_anchor(
        &mut self,
        anchor_id: usize,
        node: &YamlNode,
        weight: NodeWeight,
    ) -> Result<(), String> {
        if anchor_id != 0 {
            // Charge anchor table storage BEFORE cloning so nested anchored wrappers cannot bypass budgets.
            self.charge_storage(weight)?;
            self.anchors.insert(
                anchor_id,
                AnchoredNode {
                    node: node.clone(),
                    weight,
                },
            );
        }
        Ok(())
    }

    fn attach(&mut self, node: YamlNode, child_weight: NodeWeight) -> Result<(), String> {
        match self.stack.last_mut() {
            Some(ContainerFrame::Seq { items, weight, .. }) => {
                items.push(node);
                accumulate_weight(weight, child_weight);
                Ok(())
            }
            Some(ContainerFrame::Map {
                entries,
                pending_key,
                weight,
                ..
            }) => {
                if let Some((key, key_weight)) = pending_key.take() {
                    entries.push((key, node));
                    accumulate_weight(weight, key_weight);
                    accumulate_weight(weight, child_weight);
                } else {
                    *pending_key = Some((node, child_weight));
                }
                Ok(())
            }
            None => {
                if self.root.is_some() {
                    return Err("multiple root YAML nodes".to_owned());
                }
                self.root = Some(node);
                Ok(())
            }
        }
    }
}

fn accumulate_weight(parent: &mut NodeWeight, child: NodeWeight) {
    parent.nodes = parent.nodes.saturating_add(child.nodes);
    parent.bytes = parent.bytes.saturating_add(child.bytes);
    parent.height = parent.height.max(child.height.saturating_add(1));
}

fn parse_yaml_scalar(val: String, style: TScalarStyle) -> YamlNode {
    if style != TScalarStyle::Plain {
        return YamlNode::Str(val);
    }
    match val.as_str() {
        "" | "~" | "null" | "Null" | "NULL" => YamlNode::Null,
        "true" | "True" | "TRUE" => YamlNode::Bool(true),
        "false" | "False" | "FALSE" => YamlNode::Bool(false),
        _ => {
            if let Ok(int_val) = val.parse::<i64>() {
                YamlNode::Int(int_val)
            } else if val.parse::<f64>().is_ok()
                && (val.contains('.') || val.contains('e') || val.contains('E'))
            {
                YamlNode::Float(val)
            } else {
                YamlNode::Str(val)
            }
        }
    }
}

/// Parses a YAML document using streaming `yaml_rust2::parser::Parser` under strict
/// depth, materialized node/byte, and event budgets (immune to Billion Laughs OOM).
///
/// YAML tags (such as `!!str` or custom tags) are not interpreted, and YAML 1.1 merge keys
/// (`<<:`) are not expanded — they remain plain scalar/string keys (`"<<"`) in the resulting
/// [`YamlNode::Map`].
///
/// # Errors
///
/// Returns an error if the YAML is malformed, empty, exceeds any budget, or has unknown aliases.
pub fn parse_yaml_bounded(input: &str) -> Result<YamlNode, String> {
    let mut parser = Parser::new_from_str(input);
    let mut builder = BoundedYamlBuilder::new();
    loop {
        let (event, _marker) = parser
            .next_token()
            .map_err(|err| format!("invalid YAML: {err}"))?;
        let is_end = matches!(event, Event::StreamEnd);
        builder.handle_event(event)?;
        if is_end {
            break;
        }
    }
    if !builder.stack.is_empty() {
        return Err("unclosed YAML container".to_owned());
    }
    builder
        .root
        .ok_or_else(|| "YAML document is empty".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDirGuard(PathBuf);

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn yaml_node_helpers_and_truncation_flag_work() -> Result<(), Box<dyn std::error::Error>> {
        let root = parse_yaml_bounded("enabled: true\nitems:\n  - ruff\n  - mypy\n")?;
        assert_eq!(root.get("enabled").and_then(YamlNode::as_bool), Some(true));
        let items = root.get("items").and_then(YamlNode::as_seq);
        assert_eq!(items.map(<[YamlNode]>::len), Some(2));
        assert_eq!(
            items.and_then(|s| s.first()).and_then(YamlNode::as_str),
            Some("ruff")
        );

        let dir = std::env::temp_dir().join(format!(
            "qg-ws-depth-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        let _guard = TempDirGuard(dir.clone());

        let mut nested = dir.clone();
        for idx in 0..=(MAX_WALK_DEPTH + 2) {
            nested.push(format!("d{idx}"));
        }
        fs::create_dir_all(&nested)?;
        fs::write(nested.join("deep.txt"), "deep")?;

        let walk = walk_repo_tree(&dir)?;
        assert!(
            walk.truncated,
            "exceeding MAX_WALK_DEPTH must set truncated"
        );
        Ok(())
    }
}
