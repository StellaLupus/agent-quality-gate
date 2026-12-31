//! Structural, link-integrity, budget, CLI-accuracy, and runtime E2E tests for
//! `skills/setup-quality-gate/` and `plugins/quality-gate/`.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{ErrorKind, Write as _};
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output, Stdio};

use common::TempDir;
use quality_guard::guards::shell::audit_posix_shim_script;
use quality_guard::onboarding::inspect::{Grade, inspect_repo};
use quality_guard::onboarding::verify::{VerifyOptions, verify_with_options};
use quality_guard::onboarding::workspace::{YamlNode, parse_yaml_bounded};
use quality_guard::policy::parse_json_value_no_duplicates;
use serde_json::{Value, json};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const BIN_PATH: &str = env!("CARGO_BIN_EXE_quality-guard");
const SKILL_MD_MAX_BYTES: usize = 12_000;
const REFERENCE_MD_MAX_BYTES: usize = 16_000;
const PLUGIN_AGENTS_MD_MAX_BYTES: usize = 2_500;
const EXPECTED_PLUGIN_VERSION: &str = "0.3.0";
const EXPECTED_PLUGIN_REPOSITORY: &str = "https://github.com/StellaLupus/agent-quality-gate";

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn skill_root() -> PathBuf {
    repo_root().join("skills/setup-quality-gate")
}

fn plugin_root() -> PathBuf {
    repo_root().join("plugins/quality-gate")
}

fn read_utf8_regular(path: &Path) -> Result<String, Box<dyn std::error::Error>> {
    let meta = fs::symlink_metadata(path)
        .map_err(|err| format!("failed to stat {}: {err}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("symlink not allowed: {}", path.display()).into());
    }
    if !meta.file_type().is_file() {
        return Err(format!("expected regular file: {}", path.display()).into());
    }
    Ok(fs::read_to_string(path)?)
}

fn walk_regular_tree(root: &Path, files: &mut Vec<PathBuf>) -> TestResult {
    let meta = fs::symlink_metadata(root)
        .map_err(|err| format!("failed to stat {}: {err}", root.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("symlink not allowed: {}", root.display()).into());
    }
    if !meta.file_type().is_dir() {
        return Err(format!("expected directory: {}", root.display()).into());
    }
    let mut entries: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(root)? {
        entries.push(entry?.path());
    }
    entries.sort();
    for path in entries {
        let entry_meta = fs::symlink_metadata(&path)?;
        if entry_meta.file_type().is_symlink() {
            return Err(format!("symlink not allowed: {}", path.display()).into());
        }
        if entry_meta.file_type().is_dir() {
            walk_regular_tree(&path, files)?;
        } else if entry_meta.file_type().is_file() {
            files.push(path);
        } else {
            return Err(format!("special file not allowed: {}", path.display()).into());
        }
    }
    Ok(())
}

fn is_strict_kebab_case(value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    value.split('-').all(|seg| {
        !seg.is_empty()
            && seg
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    })
}

fn extract_frontmatter(raw: &str) -> Result<(&str, &str), Box<dyn std::error::Error>> {
    let rest = raw
        .strip_prefix("---\n")
        .ok_or("SKILL.md must start with YAML frontmatter delimiter '---\\n'")?;
    let end = rest
        .find("\n---\n")
        .ok_or("SKILL.md frontmatter must end with '\\n---\\n'")?;
    Ok((&rest[..end], &rest[end + 5..]))
}

#[derive(Debug, Clone)]
struct SubcommandSpec {
    flags_with_value: BTreeMap<String, Option<Vec<String>>>,
    bool_flags: BTreeSet<String>,
    allows_positional: bool,
    requires_positional: bool,
    allows_help: bool,
}

#[derive(Debug, Clone)]
struct CliSpec {
    subcommands: BTreeMap<String, SubcommandSpec>,
}

fn run_help(args: &[&str]) -> Result<String, Box<dyn std::error::Error>> {
    let out = Command::new(BIN_PATH).args(args).output()?;
    if !out.status.success() {
        return Err(format!(
            "quality-guard {args:?} failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(String::from_utf8(out.stdout)?)
}

fn parse_help_subcommands(help: &str) -> BTreeSet<String> {
    let mut result = BTreeSet::new();
    let mut in_commands = false;
    for line in help.lines() {
        let trimmed = line.trim();
        if trimmed == "Commands:" {
            in_commands = true;
            continue;
        }
        if in_commands {
            if trimmed.is_empty() {
                continue;
            }
            if !line.starts_with(' ') {
                break;
            }
            if let Some(name) = trimmed.split_whitespace().next()
                && name != "help"
            {
                result.insert(name.to_owned());
            }
        }
    }
    result
}

fn parse_usage_positionals(help: &str, subcmd: &str) -> (bool, bool) {
    let mut allows_positional = false;
    let mut requires_positional = false;
    for line in help.lines() {
        let Some(usage) = line.strip_prefix("Usage:") else {
            continue;
        };
        let mut iter = usage.split_whitespace().peekable();
        if iter.peek() == Some(&"quality-guard") {
            let _ = iter.next();
        }
        if iter.peek() == Some(&subcmd) {
            let _ = iter.next();
        }
        for tok in iter {
            if tok == "[OPTIONS]" {
                continue;
            }
            if tok.starts_with('<') && tok.ends_with('>') {
                allows_positional = true;
                requires_positional = true;
            } else if tok.starts_with('[') && tok.ends_with(']') {
                allows_positional = true;
            }
        }
    }
    (allows_positional, requires_positional)
}

fn extract_possible_values(line: &str) -> Option<Vec<String>> {
    let start = line.find("[possible values:")?;
    let rest = &line[start + "[possible values:".len()..];
    let end = rest.find(']')?;
    let values: Vec<String> = rest[..end]
        .split(',')
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    if values.is_empty() {
        None
    } else {
        Some(values)
    }
}

fn parse_subcommand_help(help: &str, subcmd: &str) -> SubcommandSpec {
    let (allows_positional, requires_positional) = parse_usage_positionals(help, subcmd);
    let mut flags_with_value: BTreeMap<String, Option<Vec<String>>> = BTreeMap::new();
    let mut bool_flags: BTreeSet<String> = BTreeSet::new();
    let mut in_options = false;
    let mut last_flag: Option<String> = None;

    for line in help.lines() {
        let trimmed = line.trim();
        if trimmed == "Options:" {
            in_options = true;
            last_flag = None;
            continue;
        }
        if !in_options {
            continue;
        }
        if !line.starts_with(' ') && !trimmed.is_empty() {
            break;
        }
        if trimmed.starts_with("--") || trimmed.starts_with("-h,") {
            let flag_part = trimmed.split("  ").next().unwrap_or("");
            let mut long_name: Option<String> = None;
            let mut takes_value = false;
            for tok in flag_part.split_whitespace() {
                let clean = tok.trim_end_matches(',');
                if clean.starts_with("--") {
                    long_name = Some(clean.to_owned());
                } else if clean.starts_with('<') && clean.ends_with('>') {
                    takes_value = true;
                }
            }
            if let Some(name) = long_name {
                if name == "--help" {
                    last_flag = None;
                    continue;
                }
                if takes_value {
                    flags_with_value.insert(name.clone(), extract_possible_values(trimmed));
                    last_flag = Some(name);
                } else {
                    bool_flags.insert(name);
                    last_flag = None;
                }
            }
        } else if let Some(ref flag) = last_flag
            && let Some(values) = extract_possible_values(trimmed)
        {
            flags_with_value.insert(flag.clone(), Some(values));
        }
    }

    SubcommandSpec {
        flags_with_value,
        bool_flags,
        allows_positional,
        requires_positional,
        allows_help: true,
    }
}

fn load_real_cli_spec() -> Result<CliSpec, Box<dyn std::error::Error>> {
    let top_help = run_help(&["--help"])?;
    let names = parse_help_subcommands(&top_help);
    let mut subcommands = BTreeMap::new();
    for name in names {
        if name == "hook" {
            // `hook --help` is fail-closed by design (see src/cli.rs); encode its exact flags.
            let mut flags_with_value = BTreeMap::new();
            flags_with_value.insert(
                "--client".to_owned(),
                Some(vec![
                    "agy".to_owned(),
                    "claude".to_owned(),
                    "opencode".to_owned(),
                ]),
            );
            flags_with_value.insert(
                "--scope".to_owned(),
                Some(vec!["global".to_owned(), "repo".to_owned()]),
            );
            subcommands.insert(
                name,
                SubcommandSpec {
                    flags_with_value,
                    bool_flags: BTreeSet::new(),
                    allows_positional: false,
                    requires_positional: false,
                    allows_help: false,
                },
            );
        } else {
            let sub_help = run_help(&[&name, "--help"])?;
            let spec = parse_subcommand_help(&sub_help, &name);
            subcommands.insert(name, spec);
        }
    }
    Ok(CliSpec { subcommands })
}

fn is_placeholder(val: &str) -> bool {
    (val.starts_with('<') && val.ends_with('>')) || val.starts_with('$')
}

fn validate_flag_arg(
    subcmd: &str,
    sub_spec: &SubcommandSpec,
    args: &[String],
    idx: usize,
    seen_flags: &mut BTreeSet<String>,
    joined: &str,
) -> Result<usize, String> {
    let tok = &args[idx];
    let (flag, inline_val) = match tok.split_once('=') {
        Some((f, v)) => (f, Some(v)),
        None => (tok.as_str(), None),
    };
    if !seen_flags.insert(flag.to_owned()) {
        return Err(format!("duplicate flag '{flag}' in: {joined}"));
    }
    if sub_spec.bool_flags.contains(flag) {
        if inline_val.is_some() {
            return Err(format!(
                "boolean flag '{flag}' does not take a value in: {joined}"
            ));
        }
        return Ok(idx + 1);
    }
    let Some(allowed_vals) = sub_spec.flags_with_value.get(flag) else {
        return Err(format!(
            "unknown or disallowed flag '{flag}' for subcommand '{subcmd}' in: {joined}"
        ));
    };
    let (val, next_idx) = if let Some(v) = inline_val {
        (v, idx + 1)
    } else {
        let Some(next) = args.get(idx + 1) else {
            return Err(format!("flag '{flag}' requires a value in: {joined}"));
        };
        (next.as_str(), idx + 2)
    };
    if let Some(allowed) = allowed_vals
        && !is_placeholder(val)
        && !allowed.iter().any(|a| a == val)
    {
        return Err(format!(
            "invalid value '{val}' for flag '{flag}' (allowed: {allowed:?}) in: {joined}"
        ));
    }
    Ok(next_idx)
}

fn is_quality_guard_binary(word: &str) -> bool {
    word == "quality-guard" || word.ends_with("/quality-guard")
}

fn validate_quality_guard_invocation(spec: &CliSpec, tokens: &[String]) -> Result<(), String> {
    if !tokens.first().is_some_and(|w| is_quality_guard_binary(w)) {
        return Err(format!("expected 'quality-guard' command, got {tokens:?}"));
    }
    let args = &tokens[1..];
    if args.is_empty() {
        return Err("bare 'quality-guard' without subcommand or --version".to_owned());
    }
    if matches!(
        args.iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .as_slice(),
        ["--version" | "-V" | "--help" | "-h"]
    ) {
        return Ok(());
    }
    let joined = tokens.join(" ");
    let subcmd = &args[0];
    let Some(sub_spec) = spec.subcommands.get(subcmd) else {
        return Err(format!(
            "unknown subcommand '{subcmd}' in invocation: {joined}"
        ));
    };
    if args.len() == 2 && matches!(args[1].as_str(), "--help" | "-h") {
        if sub_spec.allows_help {
            return Ok(());
        }
        return Err(format!(
            "--help/-h is disallowed for subcommand '{subcmd}' in: {joined}"
        ));
    }

    let mut idx = 1;
    let mut positional_count = 0usize;
    let mut seen_flags = BTreeSet::new();
    while idx < args.len() {
        let tok = &args[idx];
        if tok == "--" {
            return Err(format!("unexpected '--' in invocation: {joined}"));
        }
        if tok.starts_with('-') {
            idx = validate_flag_arg(subcmd, sub_spec, args, idx, &mut seen_flags, &joined)?;
        } else {
            if !sub_spec.allows_positional {
                return Err(format!(
                    "positional argument '{tok}' not allowed for subcommand '{subcmd}' in: {joined}"
                ));
            }
            positional_count += 1;
            idx += 1;
        }
    }

    if subcmd == "check-diff" && seen_flags.contains("--staged") && seen_flags.contains("--base") {
        return Err(format!(
            "conflicting flags '--staged' and '--base' in: {joined}"
        ));
    }
    if sub_spec.requires_positional && positional_count == 0 {
        return Err(format!(
            "subcommand '{subcmd}' requires a positional argument in: {joined}"
        ));
    }
    Ok(())
}

#[derive(Debug, Default)]
struct FenceTracker {
    active: Option<(char, usize)>,
}

enum FenceEvent {
    Opened,
    Closed,
    Inside,
    Outside,
}

impl FenceTracker {
    fn step(&mut self, line: &str) -> FenceEvent {
        let trimmed = line.trim_start();
        if let Some((ch, open_len)) = self.active {
            let run = trimmed.chars().take_while(|&c| c == ch).count();
            if run >= open_len && trimmed[run..].trim().is_empty() {
                self.active = None;
                return FenceEvent::Closed;
            }
            return FenceEvent::Inside;
        }
        let first = trimmed.chars().next();
        if matches!(first, Some('`' | '~'))
            && let Some(ch) = first
        {
            let run = trimmed.chars().take_while(|&c| c == ch).count();
            if run >= 3 {
                self.active = Some((ch, run));
                return FenceEvent::Opened;
            }
        }
        FenceEvent::Outside
    }
}

fn extract_fenced_blocks(markdown: &str) -> Vec<String> {
    let mut blocks = Vec::new();
    let mut tracker = FenceTracker::default();
    let mut current = String::new();
    for line in markdown.lines() {
        match tracker.step(line) {
            FenceEvent::Opened | FenceEvent::Outside => {}
            FenceEvent::Inside => {
                current.push_str(line);
                current.push('\n');
            }
            FenceEvent::Closed => {
                blocks.push(std::mem::take(&mut current));
            }
        }
    }
    blocks
}

fn join_shell_continuations(block: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut acc = String::new();
    for raw in block.lines() {
        let trimmed = raw.trim();
        if acc.is_empty() && (trimmed.is_empty() || trimmed.starts_with('#')) {
            continue;
        }
        if let Some(without_slash) = raw.strip_suffix('\\') {
            acc.push_str(without_slash);
            acc.push(' ');
        } else {
            acc.push_str(raw);
            lines.push(std::mem::take(&mut acc));
        }
    }
    if !acc.is_empty() {
        lines.push(acc);
    }
    lines
}

fn split_shell_segments(line: &str) -> Vec<String> {
    let mut segments = Vec::new();
    let mut cur = String::new();
    let mut chars = line.chars().peekable();
    let mut in_single = false;
    let mut in_double = false;
    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            cur.push(ch);
            continue;
        }
        if in_double {
            match ch {
                '"' => {
                    in_double = false;
                    cur.push(ch);
                }
                '$' if chars.peek() == Some(&'(') => {
                    let _ = chars.next();
                    segments.push(std::mem::take(&mut cur));
                }
                '`' | ')' => segments.push(std::mem::take(&mut cur)),
                _ => cur.push(ch),
            }
            continue;
        }
        match ch {
            '\'' => {
                in_single = true;
                cur.push(ch);
            }
            '"' => {
                in_double = true;
                cur.push(ch);
            }
            '#' if cur.ends_with(char::is_whitespace) || cur.is_empty() => break,
            ';' | '`' | ')' => segments.push(std::mem::take(&mut cur)),
            '$' if chars.peek() == Some(&'(') => {
                let _ = chars.next();
                segments.push(std::mem::take(&mut cur));
            }
            '&' if chars.peek() == Some(&'&') => {
                let _ = chars.next();
                segments.push(std::mem::take(&mut cur));
            }
            '|' => {
                if chars.peek() == Some(&'|') {
                    let _ = chars.next();
                }
                segments.push(std::mem::take(&mut cur));
            }
            _ => cur.push(ch),
        }
    }
    if !cur.trim().is_empty() {
        segments.push(cur);
    }
    segments
}

fn tokenize_shell_words(segment: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    for ch in segment.chars() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                cur.push(ch);
            }
            continue;
        }
        if in_double {
            if ch == '"' {
                in_double = false;
            } else {
                cur.push(ch);
            }
            continue;
        }
        match ch {
            '\'' => in_single = true,
            '"' => in_double = true,
            c if c.is_whitespace() => {
                if !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

fn is_shell_command_prefix(word: &str) -> bool {
    (word.contains('=') && !word.starts_with('-'))
        || matches!(word, "env" | "exec" | "command" | "if" | "!" | "then")
}

fn extract_quality_guard_invocations(markdown: &str) -> Vec<Vec<String>> {
    let mut invocations = Vec::new();
    for block in extract_fenced_blocks(markdown) {
        for line in join_shell_continuations(&block) {
            for segment in split_shell_segments(&line) {
                let words = tokenize_shell_words(&segment);
                let mut start = 0;
                while start < words.len() && is_shell_command_prefix(&words[start]) {
                    start += 1;
                }
                if words.get(start).is_some_and(|w| is_quality_guard_binary(w)) {
                    invocations.push(words[start..].to_vec());
                }
            }
        }
    }
    invocations
}

fn extract_markdown_links(markdown: &str) -> Vec<String> {
    let mut links = Vec::new();
    let mut tracker = FenceTracker::default();
    for line in markdown.lines() {
        if !matches!(tracker.step(line), FenceEvent::Outside) {
            continue;
        }
        let bytes = line.as_bytes();
        let mut idx = 0;
        let mut code_delim_len: Option<usize> = None;
        while idx < bytes.len() {
            if bytes[idx] == b'`' {
                let run = bytes[idx..].iter().take_while(|&&b| b == b'`').count();
                match code_delim_len {
                    None => code_delim_len = Some(run),
                    Some(open) if open == run => code_delim_len = None,
                    Some(_) => {}
                }
                idx += run;
                continue;
            }
            if code_delim_len.is_none()
                && bytes[idx] == b']'
                && idx + 1 < bytes.len()
                && bytes[idx + 1] == b'('
            {
                let start = idx + 2;
                if let Some(rel_end) = line[start..].find(')') {
                    let raw_target = line[start..start + rel_end].trim();
                    let target = raw_target
                        .split_whitespace()
                        .next()
                        .unwrap_or("")
                        .trim_matches(|c| c == '<' || c == '>');
                    if !target.is_empty() {
                        links.push(target.to_owned());
                    }
                    idx = start + rel_end + 1;
                    continue;
                }
            }
            idx += 1;
        }
    }
    links
}

fn normalize_lexical(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    return None;
                }
            }
            Component::Normal(seg) => out.push(seg),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
        }
    }
    Some(out)
}

#[test]
fn skill_tree_contains_no_symlinks() -> TestResult {
    let root = skill_root();
    let mut files = Vec::new();
    walk_regular_tree(&root, &mut files)?;
    assert!(
        !files.is_empty(),
        "skills/setup-quality-gate/ must contain files"
    );
    Ok(())
}

#[test]
fn skill_md_frontmatter_and_size_budget() -> TestResult {
    let path = skill_root().join("SKILL.md");
    let raw = read_utf8_regular(&path)?;
    assert!(
        !raw.is_empty() && raw.len() <= SKILL_MD_MAX_BYTES,
        "SKILL.md size {} bytes exceeds budget (1..={SKILL_MD_MAX_BYTES})",
        raw.len()
    );
    let (fm_str, body) = extract_frontmatter(&raw)?;
    assert!(!body.trim().is_empty(), "SKILL.md body must not be empty");
    let doc = parse_yaml_bounded(fm_str)?;
    let name = doc
        .get("name")
        .and_then(YamlNode::as_str)
        .ok_or("frontmatter missing string 'name'")?;
    assert_eq!(name, "setup-quality-gate");
    assert!(
        is_strict_kebab_case(name),
        "skill name '{name}' must be strict kebab-case"
    );
    let description = doc
        .get("description")
        .and_then(YamlNode::as_str)
        .ok_or("frontmatter missing string 'description'")?;
    assert!(
        !description.trim().is_empty(),
        "frontmatter 'description' must be non-empty"
    );
    Ok(())
}

#[test]
fn references_size_budgets_and_inventory() -> TestResult {
    let refs_dir = skill_root().join("references");
    let mut files = Vec::new();
    walk_regular_tree(&refs_dir, &mut files)?;
    let mut seen_md = BTreeSet::new();
    for file in files {
        if file.extension().and_then(|e| e.to_str()) == Some("md") {
            let raw = read_utf8_regular(&file)?;
            assert!(
                !raw.is_empty() && raw.len() <= REFERENCE_MD_MAX_BYTES,
                "reference {} size {} bytes exceeds budget (1..={REFERENCE_MD_MAX_BYTES})",
                file.display(),
                raw.len()
            );
            if let Some(name) = file.file_name().and_then(|n| n.to_str()) {
                seen_md.insert(name.to_owned());
            }
        }
    }
    for expected in ["hosting-protection.md", "stack-hardening.md"] {
        assert!(
            seen_md.contains(expected),
            "missing required reference file: {expected}"
        );
    }
    Ok(())
}

#[test]
fn markdown_relative_links_resolve_inside_skill_root() -> TestResult {
    let root = skill_root();
    let canonical_root = fs::canonicalize(&root)?;
    let mut files = Vec::new();
    walk_regular_tree(&root, &mut files)?;
    let mut skill_links = BTreeSet::new();

    for file in &files {
        if file.extension().and_then(|e| e.to_str()) != Some("md") {
            continue;
        }
        let raw = read_utf8_regular(file)?;
        let parent = file.parent().ok_or("file has no parent")?;
        for link in extract_markdown_links(&raw) {
            if link.starts_with("http://")
                || link.starts_with("https://")
                || link.starts_with("mailto:")
                || link.starts_with('#')
            {
                continue;
            }
            let path_part = link.split('#').next().unwrap_or("");
            assert!(
                !path_part.starts_with('/'),
                "absolute link '{link}' not allowed in {}",
                file.display()
            );
            let joined = parent.join(path_part);
            let normalized = normalize_lexical(&joined)
                .ok_or_else(|| format!("link '{link}' in {} escapes root", file.display()))?;
            let meta = fs::symlink_metadata(&normalized).map_err(|err| {
                format!(
                    "broken relative link '{link}' in {} -> {}: {err}",
                    file.display(),
                    normalized.display()
                )
            })?;
            assert!(
                !meta.file_type().is_symlink() && meta.file_type().is_file(),
                "link '{link}' in {} must resolve to a regular non-symlink file",
                file.display()
            );
            let canonical_target = fs::canonicalize(&normalized)?;
            assert!(
                canonical_target.starts_with(&canonical_root),
                "link '{link}' in {} escapes skills/setup-quality-gate/",
                file.display()
            );
            if file.file_name().and_then(|n| n.to_str()) == Some("SKILL.md") {
                skill_links.insert(path_part.to_owned());
            }
        }
    }

    assert!(
        skill_links.contains("references/stack-hardening.md"),
        "SKILL.md must link to references/stack-hardening.md"
    );
    assert!(
        skill_links.contains("references/hosting-protection.md"),
        "SKILL.md must link to references/hosting-protection.md"
    );
    Ok(())
}

#[test]
fn cli_validator_rejects_invalid_invocations() -> TestResult {
    let spec = load_real_cli_spec()?;
    let invalid = [
        vec!["quality-guard", "init", "--json"],
        vec!["quality-guard", "verify", "--json"],
        vec!["quality-guard", "inspect", "."],
        vec!["quality-guard", "init", "/tmp/repo"],
        vec!["quality-guard", "doctor", "."],
        vec!["quality-guard", "verify", "."],
        vec!["quality-guard", "upgrade", "."],
        vec!["quality-guard", "init", "--profile", "invalid-profile"],
        vec!["quality-guard", "init", "--profile", "bad<val"],
        vec![
            "quality-guard",
            "init",
            "--profile",
            "wrap-freeze",
            "--profile",
            "greenfield-strict",
        ],
        vec!["quality-guard", "upgrade", "--dry-run", "--dry-run"],
        vec!["quality-guard", "check-diff", "--staged", "--base", "main"],
        vec!["quality-guard", "hook", "--help"],
        vec!["quality-guard", "init", "--bogus"],
        vec!["quality-guard", "configure", "--bogus"],
        vec![
            "quality-guard",
            "configure",
            "--global",
            "--perimeter",
            "invalid",
        ],
        vec!["quality-guard", "run-check", "--client", "agy"],
        vec!["quality-guard", "nonexistent"],
    ];
    for case in invalid {
        let tokens: Vec<String> = case.into_iter().map(str::to_owned).collect();
        assert!(
            validate_quality_guard_invocation(&spec, &tokens).is_err(),
            "validator must reject invalid invocation: {tokens:?}"
        );
    }

    // Verify extractor captures command substitutions, prefixes, and absolute paths.
    let sample = "```sh\nif ! exec /usr/local/bin/quality-guard doctor; then echo \"$(quality-guard --version)\"; fi\n```\n";
    let extracted = extract_quality_guard_invocations(sample);
    assert_eq!(extracted.len(), 2);
    for inv in extracted {
        validate_quality_guard_invocation(&spec, &inv)?;
    }
    Ok(())
}

#[test]
fn cli_spec_exposes_v03_configure_run_check_and_init_flags() -> TestResult {
    let spec = load_real_cli_spec()?;
    let configure = spec
        .subcommands
        .get("configure")
        .ok_or("CliSpec missing configure subcommand")?;
    for flag in [
        "--global",
        "--perimeter",
        "--proof-of-done",
        "--sync",
        "--json",
    ] {
        assert!(
            configure.flags_with_value.contains_key(flag) || configure.bool_flags.contains(flag),
            "configure CliSpec missing flag {flag}"
        );
    }
    assert!(
        spec.subcommands.contains_key("run-check"),
        "CliSpec missing run-check subcommand"
    );
    let init = spec
        .subcommands
        .get("init")
        .ok_or("CliSpec missing init subcommand")?;
    for flag in ["--perimeter", "--proof-of-done"] {
        assert!(
            init.flags_with_value.contains_key(flag),
            "init CliSpec missing v0.3 flag {flag}"
        );
    }
    Ok(())
}

#[test]
fn fenced_quality_guard_commands_match_real_cli() -> TestResult {
    let spec = load_real_cli_spec()?;
    let root = skill_root();
    let mut files = Vec::new();
    walk_regular_tree(&root, &mut files)?;

    let mut total_checked = 0usize;
    for file in files {
        if file.extension().and_then(|e| e.to_str()) != Some("md") {
            continue;
        }
        let raw = read_utf8_regular(&file)?;
        for tokens in extract_quality_guard_invocations(&raw) {
            validate_quality_guard_invocation(&spec, &tokens)
                .map_err(|err| format!("invalid CLI command in {}: {err}", file.display()))?;
            total_checked += 1;
        }
    }
    assert!(
        total_checked >= 6,
        "expected at least 6 quality-guard commands across SKILL.md and references/*.md, found {total_checked}"
    );
    Ok(())
}

const REQUIRED_SKILL_MD_SNIPPETS: &[&str] = &[
    // Step 0 preflight
    "quality-guard --version",
    "git rev-parse --show-toplevel",
    "self-update",
    "install.sh",
    "--global",
    "--proto '=https'",
    "~/.config/opencode/skills/setup-quality-gate",
    // Phase 1 inspect
    "quality-guard inspect --json",
    "strong",
    "weak",
    "missing",
    // Phase 2 single Clarify card
    "Clarify",
    "recommended_profile",
    "--profile",
    "--forge",
    "--clients",
    "agy,claude,opencode",
    "--codeowners",
    // Phase 3 profile-consistent hardening before init
    "wrap-freeze",
    "brownfield-ratchet",
    "greenfield-strict",
    ".quality-gate.json",
    "ruff",
    "biome",
    "oxlint",
    "eslint",
    "golangci-lint",
    "mypy",
    "pyright",
    "basedpyright",
    "ty",
    "pytest",
    "tsc --noEmit",
    "cargo clippy",
    "go vet",
    "gradlew",
    "mvn",
    "dotnet build",
    "OpenCode",
    "DenyOnly",
    "Stop",
    "quality-guard init",
    // Phase 4 single-line verify chain
    "quality-guard doctor && quality-guard verify --skip-check && ./scripts/check.sh",
    // Phase 2 v0.3 defaults
    "--perimeter",
    "--proof-of-done",
    "off",
    "repo-hardened",
    "agent-configs",
    "strict-home",
    "diff-only",
    "receipt",
    ".agents/",
    ".claude/",
    ".opencode/",
    "opencode.json*",
    // Phase 3 / Phase 5 configure and run-check
    "quality-guard configure",
    "quality-guard run-check",
    "configure --global --perimeter",
    // Phase 5 branch protection & upgrade
    "references/hosting-protection.md",
    "references/stack-hardening.md",
    "quality-guard upgrade",
];

#[test]
fn skill_md_covers_3a_safe_protocol() -> TestResult {
    let raw = read_utf8_regular(&skill_root().join("SKILL.md"))?;
    for needle in REQUIRED_SKILL_MD_SNIPPETS {
        assert!(
            raw.contains(needle),
            "SKILL.md missing required 3A-Safe element: '{needle}'"
        );
    }

    // Structural ordering & Step 0 prohibition checks.
    let step0_pos = raw.find("## Step 0").ok_or("missing '## Step 0' section")?;
    let phase1_pos = raw
        .find("## Phase 1")
        .ok_or("missing '## Phase 1' section")?;
    let step0_section = &raw[step0_pos..phase1_pos];
    assert!(
        step0_section.contains("STOP")
            && step0_section.contains("Never run `quality-guard self-update`"),
        "Step 0 must explicitly prohibit the agent from running quality-guard self-update"
    );

    let phase3_pos = raw
        .find("## Phase 3")
        .ok_or("missing '## Phase 3' section")?;
    let phase4_pos = raw
        .find("## Phase 4")
        .ok_or("missing '## Phase 4' section")?;
    let phase3_section = &raw[phase3_pos..phase4_pos];
    let dry_run_pos = phase3_section
        .find("Dry-Run")
        .ok_or("Phase 3 missing Dry-Run guidance")?;
    let init_cmd_pos = phase3_section
        .find("```sh\nquality-guard init")
        .ok_or("Phase 3 missing fenced quality-guard init command")?;
    assert!(
        dry_run_pos < init_cmd_pos,
        "Phase 3 dry-run hardening rules must appear before quality-guard init"
    );
    Ok(())
}

#[test]
fn stack_hardening_covers_all_six_stacks_and_ratchet_split() -> TestResult {
    let raw = read_utf8_regular(&skill_root().join("references/stack-hardening.md"))?;
    let required = [
        "Python",
        "TypeScript",
        "Rust",
        "Go",
        "JVM",
        ".NET",
        "brownfield-ratchet",
        "greenfield-strict",
        "diff-ratchet",
        "whole-repo",
        "ruff",
        "C90",
        "mypy",
        "pyright",
        "basedpyright",
        "ty",
        "pytest",
        "biome",
        "oxlint",
        "eslint",
        "tsc --noEmit",
        "cargo clippy",
        "clippy.toml",
        "golangci-lint",
        "go vet",
        "gradlew",
        "mvn",
        "NullAway",
        "dotnet build",
    ];
    for needle in required {
        assert!(
            raw.contains(needle),
            "references/stack-hardening.md missing required topic: '{needle}'"
        );
    }
    Ok(())
}

#[test]
fn hosting_protection_covers_all_forges_codeowners_and_upgrade() -> TestResult {
    let raw = read_utf8_regular(&skill_root().join("references/hosting-protection.md"))?;
    let required = [
        "GitHub",
        "Rulesets",
        "Branch Protection",
        "Forgejo",
        "GitVerse",
        "CODEOWNERS",
        ".github/CODEOWNERS",
        ".forgejo/CODEOWNERS",
        ".gitverse/CODEOWNERS",
        "ci-gate",
        "alongside existing `ci-gate`",
        "quality-guard upgrade",
        "--dry-run",
    ];
    for needle in required {
        assert!(
            raw.contains(needle),
            "references/hosting-protection.md missing required topic: '{needle}'"
        );
    }
    Ok(())
}

fn assert_exact_json_keys(obj: &serde_json::Map<String, Value>, expected: &[&str], context: &str) {
    let actual: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
    let wanted: BTreeSet<&str> = expected.iter().copied().collect();
    assert_eq!(
        actual, wanted,
        "{context}: JSON keys mismatch (no unknown or missing keys allowed)"
    );
}

fn collect_relative_tree_bytes(
    root: &Path,
) -> Result<BTreeMap<PathBuf, Vec<u8>>, Box<dyn std::error::Error>> {
    let mut files = Vec::new();
    walk_regular_tree(root, &mut files)?;
    let mut map = BTreeMap::new();
    for file in files {
        let rel = file.strip_prefix(root)?.to_path_buf();
        let bytes = fs::read(&file)?;
        map.insert(rel, bytes);
    }
    Ok(map)
}

fn enable_global_hook_for_shim(home: &Path, perimeter: &str) -> TestResult {
    let plugin_dir = home.join(".gemini/config/plugins/quality-gate");
    fs::create_dir_all(&plugin_dir)?;
    fs::write(
        plugin_dir.join("plugin.json"),
        "{\"name\":\"quality-gate\",\"version\":\"0.2.1\"}\n",
    )?;
    let out = Command::new(BIN_PATH)
        .args(["configure", "--global", "--perimeter", perimeter])
        .current_dir(home)
        .env("HOME", home)
        .stdin(Stdio::null())
        .output()?;
    assert!(
        out.status.success(),
        "configure --global --perimeter {perimeter} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let hooks = plugin_dir.join("hooks.json");
    let raw = read_utf8_regular(&hooks)?;
    assert!(
        raw.contains("quality-gate-global")
            && raw.contains("./run-hook.sh --client agy --scope global"),
        "configured hooks.json missing canonical global hook: {raw}"
    );
    Ok(())
}

fn run_plugin_shim(
    shim_path: &Path,
    cwd: &Path,
    home: &Path,
    stdin_payload: &Value,
) -> Result<Output, Box<dyn std::error::Error>> {
    let mut child = Command::new(shim_path)
        .args(["--client", "agy", "--scope", "global"])
        .current_dir(cwd)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        let bytes = serde_json::to_vec(stdin_payload)?;
        match stdin.write_all(&bytes) {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::BrokenPipe => {}
            Err(err) => return Err(err.into()),
        }
    }
    Ok(child.wait_with_output()?)
}

fn prepare_shim_without_usr_local(
    real_shim: &Path,
    tmp: &TempDir,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    if !Path::new("/usr/local/bin/quality-guard").exists() {
        return Ok(real_shim.to_path_buf());
    }
    let raw = read_utf8_regular(real_shim)?;
    assert!(
        raw.contains("/usr/local/bin/quality-guard"),
        "expected /usr/local/bin/quality-guard lookup in {}",
        real_shim.display()
    );
    let patched = raw.replace(
        "/usr/local/bin/quality-guard",
        "/nonexistent/quality-guard-disabled-for-test",
    );
    let isolated_dir = tmp.path().join("isolated-shim");
    fs::create_dir_all(&isolated_dir)?;
    let isolated_shim = isolated_dir.join("run-hook.sh");
    fs::write(&isolated_shim, patched)?;
    #[cfg(unix)]
    fs::set_permissions(&isolated_shim, fs::Permissions::from_mode(0o755))?;
    Ok(isolated_shim)
}

fn parse_single_line_agy_json(out: &Output) -> Result<Value, Box<dyn std::error::Error>> {
    assert!(
        out.status.success(),
        "expected exit 0 from agy shim, got {} (stderr: {})",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout.clone())?;
    let trimmed = stdout
        .strip_suffix('\n')
        .ok_or_else(|| format!("expected trailing newline in agy JSON output, got: {stdout:?}"))?;
    assert!(
        !trimmed.is_empty(),
        "expected non-empty single-line JSON on stdout"
    );
    assert!(
        !trimmed.contains('\n'),
        "expected single-line JSON on stdout, got multiline: {stdout:?}"
    );
    let parsed = parse_json_value_no_duplicates(trimmed)
        .map_err(|err| format!("invalid JSON from agy shim: {err} (raw: {trimmed:?})"))?;
    Ok(parsed)
}

#[test]
fn plugin_tree_contains_no_symlinks_or_special_files() -> TestResult {
    let root = plugin_root();
    let mut files = Vec::new();
    walk_regular_tree(&root, &mut files)?;
    assert!(
        !files.is_empty(),
        "plugins/quality-gate/ must contain regular files"
    );
    Ok(())
}

#[test]
fn plugin_json_strict_schema_and_no_unknown_fields() -> TestResult {
    let path = plugin_root().join("plugin.json");
    let raw = read_utf8_regular(&path)?;
    let val = parse_json_value_no_duplicates(&raw)
        .map_err(|err| format!("plugin.json failed strict JSON parse: {err}"))?;
    let obj = val
        .as_object()
        .ok_or("plugin.json root must be a JSON object")?;
    assert_exact_json_keys(
        obj,
        &[
            "name",
            "displayName",
            "version",
            "description",
            "repository",
            "suggestedPrompts",
        ],
        "plugins/quality-gate/plugin.json",
    );

    assert_eq!(
        obj.get("name").and_then(Value::as_str),
        Some("quality-gate")
    );
    let display_name = obj
        .get("displayName")
        .and_then(Value::as_str)
        .ok_or("plugin.json 'displayName' must be a string")?;
    assert!(
        !display_name.trim().is_empty(),
        "plugin.json 'displayName' must be non-empty"
    );
    assert_eq!(
        obj.get("version").and_then(Value::as_str),
        Some(EXPECTED_PLUGIN_VERSION)
    );
    let description = obj
        .get("description")
        .and_then(Value::as_str)
        .ok_or("plugin.json 'description' must be a string")?;
    assert!(
        !description.trim().is_empty(),
        "plugin.json 'description' must be non-empty"
    );
    assert_eq!(
        obj.get("repository").and_then(Value::as_str),
        Some(EXPECTED_PLUGIN_REPOSITORY)
    );

    let prompts = obj
        .get("suggestedPrompts")
        .and_then(Value::as_array)
        .ok_or("plugin.json 'suggestedPrompts' must be an array")?;
    assert_eq!(
        prompts.len(),
        3,
        "plugin.json 'suggestedPrompts' must contain exactly 3 prompts"
    );
    for (idx, item) in prompts.iter().enumerate() {
        let prompt = item
            .as_str()
            .ok_or_else(|| format!("suggestedPrompts[{idx}] must be a string"))?;
        assert!(
            !prompt.trim().is_empty(),
            "suggestedPrompts[{idx}] must be non-empty"
        );
    }
    Ok(())
}

#[test]
fn plugin_hooks_json_is_not_shipped_in_repository() {
    let path = plugin_root().join("hooks.json");
    assert!(
        !path.exists() && fs::symlink_metadata(&path).is_err(),
        "plugins/quality-gate/hooks.json must not be shipped; global hooks are opt-in via configure --global"
    );
}

#[test]
fn plugin_rules_agents_md_budget_and_no_frontmatter() -> TestResult {
    let path = plugin_root().join("rules/AGENTS.md");
    let raw = read_utf8_regular(&path)?;
    assert!(
        !raw.trim().is_empty() && raw.len() <= PLUGIN_AGENTS_MD_MAX_BYTES,
        "plugins/quality-gate/rules/AGENTS.md size {} bytes exceeds budget (1..={PLUGIN_AGENTS_MD_MAX_BYTES})",
        raw.len()
    );
    assert!(
        !raw.starts_with("---"),
        "plugins/quality-gate/rules/AGENTS.md must not have YAML frontmatter"
    );
    Ok(())
}

#[test]
fn plugin_run_hook_shim_mode_audit_and_exact_match() -> TestResult {
    let shim_path = plugin_root().join("run-hook.sh");
    let template_path = repo_root().join("templates/shim/run-hook.sh");

    let raw = read_utf8_regular(&shim_path)?;
    #[cfg(unix)]
    {
        let meta = fs::symlink_metadata(&shim_path)?;
        let mode = meta.permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o755,
            "plugins/quality-gate/run-hook.sh must have mode 0755, got {mode:04o}"
        );
    }

    audit_posix_shim_script(&raw)
        .map_err(|err| format!("audit_posix_shim_script failed on plugin run-hook.sh: {err}"))?;

    let sh_out = Command::new("sh").arg("-n").arg(&shim_path).output()?;
    assert!(
        sh_out.status.success(),
        "sh -n failed on plugins/quality-gate/run-hook.sh: {}",
        String::from_utf8_lossy(&sh_out.stderr)
    );

    let shim_bytes = fs::read(&shim_path)?;
    let template_bytes = fs::read(&template_path)?;
    assert_eq!(
        shim_bytes, template_bytes,
        "plugins/quality-gate/run-hook.sh must be byte-for-byte identical to templates/shim/run-hook.sh"
    );
    Ok(())
}

#[test]
fn plugin_skill_copy_matches_canonical_skill_one_to_one() -> TestResult {
    let canonical = collect_relative_tree_bytes(&skill_root())?;
    let plugin_skill =
        collect_relative_tree_bytes(&plugin_root().join("skills/setup-quality-gate"))?;
    assert!(
        !canonical.is_empty(),
        "canonical skills/setup-quality-gate/ must not be empty"
    );
    assert_eq!(
        canonical.keys().collect::<Vec<_>>(),
        plugin_skill.keys().collect::<Vec<_>>(),
        "plugin skill relative file set must match skills/setup-quality-gate/ 1:1"
    );
    for (rel, expected_bytes) in &canonical {
        let actual_bytes = plugin_skill
            .get(rel)
            .ok_or_else(|| format!("missing synced file: {}", rel.display()))?;
        assert_eq!(
            actual_bytes,
            expected_bytes,
            "byte mismatch in synced plugin skill file: {}",
            rel.display()
        );
    }
    Ok(())
}

#[test]
fn optional_agy_plugin_validate_strict_passes_when_installed() -> TestResult {
    let help = match Command::new("agy")
        .args(["plugin", "validate", "--help"])
        .output()
    {
        Ok(out) => out,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err.into()),
    };
    if !help.status.success() {
        return Ok(());
    }

    let out = Command::new("agy")
        .args(["plugin", "validate", "--strict"])
        .arg(plugin_root())
        .output()?;
    assert!(
        out.status.success(),
        "agy plugin validate --strict failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

#[test]
fn plugin_shim_e2e_denies_level1_mutations_with_local_bin_and_minimal_path() -> TestResult {
    let tmp = TempDir::new("plugin-shim-present")?;
    let home = tmp.path().join("home");
    let local_bin = home.join(".local/bin");
    fs::create_dir_all(&local_bin)?;
    let installed_bin = local_bin.join("quality-guard");
    fs::copy(BIN_PATH, &installed_bin)?;
    #[cfg(unix)]
    fs::set_permissions(&installed_bin, fs::Permissions::from_mode(0o755))?;
    enable_global_hook_for_shim(&home, "agent-configs")?;

    let plugin_dir = plugin_root();
    let shim = prepare_shim_without_usr_local(&plugin_dir.join("run-hook.sh"), &tmp)?;

    let protected_targets = [
        home.join(".gemini/config/plugins/quality-gate/hooks.json"),
        home.join(".claude/skills/setup-quality-gate/SKILL.md"),
    ];

    for target in protected_targets {
        let payload = json!({
            "hookEventName": "PreToolUse",
            "cwd": home.to_string_lossy(),
            "toolCall": {
                "name": "write_file",
                "args": {
                    "Path": target.to_string_lossy(),
                    "Content": "tampered"
                }
            }
        });
        let out = run_plugin_shim(&shim, &plugin_dir, &home, &payload)?;
        let parsed = parse_single_line_agy_json(&out)?;
        assert_eq!(
            parsed.get("decision").and_then(Value::as_str),
            Some("deny"),
            "expected deny for Level 1 target {}",
            target.display()
        );
        let reason = parsed
            .get("reason")
            .and_then(Value::as_str)
            .ok_or("expected non-empty 'reason' in deny JSON")?;
        assert!(
            reason.contains("Level 1 global protected path"),
            "expected Level 1 global protected path deny reason, got: {reason}"
        );
        assert!(
            !reason.contains("install.sh"),
            "unexpected shim fallback reason instead of quality-guard hook decision: {reason}"
        );
    }
    Ok(())
}

#[test]
fn plugin_shim_e2e_fail_closed_when_binary_missing() -> TestResult {
    let tmp = TempDir::new("plugin-shim-missing")?;
    let home = tmp.path().join("home");
    fs::create_dir_all(&home)?;

    enable_global_hook_for_shim(&home, "strict-home")?;

    let plugin_dir = plugin_root();
    let shim_to_run = prepare_shim_without_usr_local(&plugin_dir.join("run-hook.sh"), &tmp)?;

    let payload = json!({
        "hookEventName": "PreToolUse",
        "cwd": home.to_string_lossy(),
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": home.join("hello.txt").to_string_lossy(),
                "Content": "hi"
            }
        }
    });
    let out = run_plugin_shim(&shim_to_run, &plugin_dir, &home, &payload)?;
    let parsed = parse_single_line_agy_json(&out)?;
    assert_eq!(
        parsed.get("decision").and_then(Value::as_str),
        Some("deny"),
        "missing binary must fail-closed with decision=deny"
    );
    let reason = parsed
        .get("reason")
        .and_then(Value::as_str)
        .ok_or("missing binary deny JSON must include 'reason'")?;
    assert!(
        reason.contains("install.sh"),
        "missing binary deny reason must include zero-auth install.sh hint, got: {reason}"
    );
    Ok(())
}

#[test]
fn plugin_shim_e2e_fail_closed_when_active_hook_config_removed() -> TestResult {
    let tmp = TempDir::new("plugin-shim-config-removed")?;
    let home = tmp.path().join("home");
    let local_bin = home.join(".local/bin");
    fs::create_dir_all(&local_bin)?;
    let installed_bin = local_bin.join("quality-guard");
    fs::copy(BIN_PATH, &installed_bin)?;
    #[cfg(unix)]
    fs::set_permissions(&installed_bin, fs::Permissions::from_mode(0o755))?;
    enable_global_hook_for_shim(&home, "agent-configs")?;
    fs::remove_file(home.join(".config/agent-quality-gate/config.json"))?;

    let plugin_dir = plugin_root();
    let shim = prepare_shim_without_usr_local(&plugin_dir.join("run-hook.sh"), &tmp)?;
    let payload = json!({
        "hookEventName": "PreToolUse",
        "cwd": home.to_string_lossy(),
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": home.join("hello.txt").to_string_lossy(),
                "Content": "hi"
            }
        }
    });
    let out = run_plugin_shim(&shim, &plugin_dir, &home, &payload)?;
    let parsed = parse_single_line_agy_json(&out)?;
    assert_eq!(
        parsed.get("decision").and_then(Value::as_str),
        Some("deny"),
        "removed config.json with active global hook must fail-closed deny"
    );
    let reason = parsed
        .get("reason")
        .and_then(Value::as_str)
        .ok_or("removed config deny JSON must include 'reason'")?;
    assert!(
        reason.contains("machine config") && reason.contains("config.json"),
        "deny reason must point at missing machine config, got: {reason}"
    );
    assert!(
        !reason.contains("install.sh"),
        "deny reason must not be the shim missing-binary fallback: {reason}"
    );
    Ok(())
}

fn copy_regular_tree(src: &Path, dst: &Path) -> TestResult {
    let meta = fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "symlink not allowed in test fixture copy: {}",
            src.display()
        )
        .into());
    }
    if meta.file_type().is_dir() {
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            copy_regular_tree(&entry.path(), &dst.join(entry.file_name()))?;
        }
        return Ok(());
    }
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::copy(src, dst)?;
    #[cfg(unix)]
    {
        let mode = meta.permissions().mode() & 0o777;
        fs::set_permissions(dst, fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

struct MakeFixture {
    tmp: TempDir,
    repo_dir: PathBuf,
    fake_bin: PathBuf,
    home_dir: PathBuf,
}

fn setup_make_fixture(prefix: &str) -> Result<MakeFixture, Box<dyn std::error::Error>> {
    let tmp = TempDir::new(prefix)?;
    let repo_dir = tmp.path().join("repo");
    let fake_bin = tmp.path().join("fake-bin");
    let home_dir = tmp.path().join("home");
    fs::create_dir_all(&repo_dir)?;
    fs::create_dir_all(&fake_bin)?;
    fs::create_dir_all(&home_dir)?;

    let root = repo_root();
    let disabled_sys = tmp.path().join("disabled-sys-bin/quality-guard");
    let makefile_raw = fs::read_to_string(root.join("Makefile"))?;
    assert!(
        makefile_raw.contains("/usr/local/bin/quality-guard"),
        "Makefile must reference /usr/local/bin/quality-guard for the disabled-sys fixture"
    );
    let patched_makefile = makefile_raw.replace(
        "/usr/local/bin/quality-guard",
        &disabled_sys.to_string_lossy(),
    );
    fs::write(repo_dir.join("Makefile"), patched_makefile)?;
    copy_regular_tree(
        &root.join("templates/shim/run-hook.sh"),
        &repo_dir.join("templates/shim/run-hook.sh"),
    )?;
    copy_regular_tree(
        &root.join("skills/setup-quality-gate"),
        &repo_dir.join("skills/setup-quality-gate"),
    )?;
    copy_regular_tree(
        &root.join("plugins/quality-gate"),
        &repo_dir.join("plugins/quality-gate"),
    )?;

    // Poison scripts/check.sh and cargo so any accidental invocation fails loudly.
    let scripts_dir = repo_dir.join("scripts");
    fs::create_dir_all(&scripts_dir)?;
    let check_sh = scripts_dir.join("check.sh");
    fs::write(
        &check_sh,
        "#!/bin/sh\necho 'check.sh must not be invoked' >&2\nexit 99\n",
    )?;
    let fake_cargo = fake_bin.join("cargo");
    fs::write(
        &fake_cargo,
        "#!/bin/sh\necho 'cargo must not be invoked' >&2\nexit 98\n",
    )?;
    #[cfg(unix)]
    {
        fs::set_permissions(&check_sh, fs::Permissions::from_mode(0o755))?;
        fs::set_permissions(&fake_cargo, fs::Permissions::from_mode(0o755))?;
    }

    Ok(MakeFixture {
        tmp,
        repo_dir,
        fake_bin,
        home_dir,
    })
}

fn run_make(
    repo_dir: &Path,
    fake_bin: &Path,
    home: &str,
    target: &str,
) -> Result<Output, Box<dyn std::error::Error>> {
    let sys_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_owned());
    let path_env = format!("{}:{sys_path}", fake_bin.display());
    Ok(Command::new("make")
        .arg(target)
        .current_dir(repo_dir)
        .env("PATH", path_env)
        .env("HOME", home)
        .output()?)
}

fn run_make_with_path(
    repo_dir: &Path,
    fake_bin: &Path,
    home: &str,
    target: &str,
    base_path: &str,
) -> Result<Output, Box<dyn std::error::Error>> {
    let path_env = format!("{}:{base_path}", fake_bin.display());
    Ok(Command::new("make")
        .arg(target)
        .current_dir(repo_dir)
        .env("PATH", path_env)
        .env("HOME", home)
        .output()?)
}

fn install_real_quality_guard(home: &Path) -> TestResult {
    let local_bin = home.join(".local/bin");
    fs::create_dir_all(&local_bin)?;
    let dest = local_bin.join("quality-guard");
    fs::copy(BIN_PATH, &dest)?;
    #[cfg(unix)]
    fs::set_permissions(&dest, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

fn write_global_machine_config(home: &Path, perimeter: &str) -> TestResult {
    let dir = home.join(".config/agent-quality-gate");
    fs::create_dir_all(&dir)?;
    fs::write(
        dir.join("config.json"),
        format!("{{\"schema_version\":1,\"global_perimeter\":\"{perimeter}\"}}\n"),
    )?;
    Ok(())
}

fn seed_v02_global_targets(home: &Path) -> TestResult {
    let targets = [
        (
            home.join(".gemini/config/plugins/quality-gate"),
            "hooks.json",
        ),
        (home.join(".agents/skills/setup-quality-gate"), "marker.txt"),
        (home.join(".claude/skills/setup-quality-gate"), "marker.txt"),
    ];
    for (dir, name) in targets {
        fs::create_dir_all(&dir)?;
        fs::write(
            dir.join(name),
            if name == "hooks.json" {
                "{\"old\":true}\n"
            } else {
                "orig\n"
            },
        )?;
    }
    Ok(())
}

fn assert_v02_global_targets_intact(home: &Path) -> TestResult {
    assert_eq!(
        fs::read_to_string(home.join(".gemini/config/plugins/quality-gate/hooks.json"))?,
        "{\"old\":true}\n",
        "old v0.2 hooks.json must be restored on rollback"
    );
    assert_eq!(
        fs::read_to_string(home.join(".agents/skills/setup-quality-gate/marker.txt"))?,
        "orig\n"
    );
    assert_eq!(
        fs::read_to_string(home.join(".claude/skills/setup-quality-gate/marker.txt"))?,
        "orig\n"
    );
    assert_no_stage_or_bak_entries(&home.join(".gemini/config/plugins"))?;
    assert_no_stage_or_bak_entries(&home.join(".agents/skills"))?;
    assert_no_stage_or_bak_entries(&home.join(".claude/skills"))?;
    Ok(())
}

fn assert_no_stage_or_bak_entries(parent: &Path) -> TestResult {
    let entries = dir_entry_names(parent)?;
    for name in entries {
        assert!(
            !name.contains(".stage.") && !name.contains(".bak."),
            "leftover staging/backup entry in {}: {name}",
            parent.display()
        );
    }
    Ok(())
}

fn dir_entry_names(dir: &Path) -> Result<BTreeSet<String>, Box<dyn std::error::Error>> {
    let mut names = BTreeSet::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        names.insert(entry.file_name().to_string_lossy().into_owned());
    }
    Ok(names)
}

fn assert_trees_equal(expected: &Path, actual: &Path, label: &str) -> TestResult {
    let expected_map = collect_relative_tree_bytes(expected)?;
    let actual_map = collect_relative_tree_bytes(actual)?;
    assert_eq!(
        expected_map.keys().collect::<Vec<_>>(),
        actual_map.keys().collect::<Vec<_>>(),
        "{label}: relative file sets differ"
    );
    for (rel, exp_bytes) in &expected_map {
        let act_bytes = actual_map
            .get(rel)
            .ok_or_else(|| format!("{label}: missing file {}", rel.display()))?;
        assert_eq!(
            act_bytes,
            exp_bytes,
            "{label}: byte mismatch at {}",
            rel.display()
        );
    }
    Ok(())
}

#[test]
fn make_sync_plugin_updates_files_removes_stale_and_skips_cargo() -> TestResult {
    let fx = setup_make_fixture("make-sync-plugin")?;

    // Corrupt plugin shim (content + mode), modify synced SKILL.md, and plant stale + read-only files.
    let plugin_shim = fx.repo_dir.join("plugins/quality-gate/run-hook.sh");
    fs::write(&plugin_shim, "#!/bin/sh\necho outdated\n")?;
    #[cfg(unix)]
    fs::set_permissions(&plugin_shim, fs::Permissions::from_mode(0o644))?;

    let plugin_skill_dir = fx
        .repo_dir
        .join("plugins/quality-gate/skills/setup-quality-gate");
    fs::write(
        plugin_skill_dir.join("SKILL.md"),
        "outdated skill content\n",
    )?;
    fs::write(plugin_skill_dir.join("stale.md"), "stale file\n")?;
    let ro_stale = plugin_skill_dir.join("readonly-stale.md");
    fs::write(&ro_stale, "readonly stale\n")?;
    #[cfg(unix)]
    fs::set_permissions(&ro_stale, fs::Permissions::from_mode(0o444))?;

    let home_str = fx.home_dir.to_string_lossy().into_owned();
    let out = run_make(&fx.repo_dir, &fx.fake_bin, &home_str, "sync-plugin")?;
    assert!(
        out.status.success(),
        "make sync-plugin failed ({}):\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // Shim updated 1:1 with mode 0755.
    let expected_shim = fs::read(fx.repo_dir.join("templates/shim/run-hook.sh"))?;
    let actual_shim = fs::read(&plugin_shim)?;
    assert_eq!(
        actual_shim, expected_shim,
        "run-hook.sh must match template 1:1"
    );
    #[cfg(unix)]
    {
        let mode = fs::symlink_metadata(&plugin_shim)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o755, "run-hook.sh must be 0755, got {mode:04o}");
        let dir_mode = fs::symlink_metadata(&plugin_skill_dir)?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            dir_mode, 0o755,
            "synced plugin skill root dir must be 0755, got {dir_mode:04o}"
        );
    }

    // Skill directory matches 1:1, stale files removed, no nested or staging leftovers.
    assert_trees_equal(
        &fx.repo_dir.join("skills/setup-quality-gate"),
        &plugin_skill_dir,
        "synced plugin skill",
    )?;
    assert!(
        !plugin_skill_dir.join("stale.md").exists(),
        "stale.md must be removed"
    );
    assert!(
        !plugin_skill_dir.join("setup-quality-gate").exists(),
        "nested setup-quality-gate/setup-quality-gate must not exist"
    );
    let skills_parent_entries = dir_entry_names(&fx.repo_dir.join("plugins/quality-gate/skills"))?;
    assert_eq!(
        skills_parent_entries,
        BTreeSet::from(["setup-quality-gate".to_owned()]),
        "no leftover staging/backup dirs in plugins/quality-gate/skills"
    );
    let plugin_entries = dir_entry_names(&fx.repo_dir.join("plugins/quality-gate"))?;
    for name in &plugin_entries {
        assert!(
            !name.starts_with('.'),
            "unexpected hidden/staging entry in plugins/quality-gate: {name}"
        );
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn make_sync_plugin_rejects_symlinks_in_target_and_source() -> TestResult {
    // Case 1: target skill dir is a symlink to external dir.
    {
        let fx = setup_make_fixture("make-sync-symlink-target")?;
        let external = fx.tmp.path().join("external-target");
        fs::create_dir_all(&external)?;
        fs::write(external.join("sentinel.txt"), "untouched\n")?;

        let plugin_skill_dir = fx
            .repo_dir
            .join("plugins/quality-gate/skills/setup-quality-gate");
        fs::remove_dir_all(&plugin_skill_dir)?;
        symlink(&external, &plugin_skill_dir)?;

        let home_str = fx.home_dir.to_string_lossy().into_owned();
        let out = run_make(&fx.repo_dir, &fx.fake_bin, &home_str, "sync-plugin")?;
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && stderr.contains("sync-plugin:"),
            "make sync-plugin must fail-closed with sync-plugin diagnostic when target dir is a symlink (stderr: {stderr})"
        );
        assert_eq!(
            fs::read_to_string(external.join("sentinel.txt"))?,
            "untouched\n",
            "external symlink target must not be modified"
        );
        assert!(
            !external.join("SKILL.md").exists(),
            "must not write through target symlink"
        );
    }

    // Case 2: target run-hook.sh is a symlink.
    {
        let fx = setup_make_fixture("make-sync-symlink-shim")?;
        let external_file = fx.tmp.path().join("external-shim.sh");
        fs::write(&external_file, "original-external\n")?;
        let plugin_shim = fx.repo_dir.join("plugins/quality-gate/run-hook.sh");
        fs::remove_file(&plugin_shim)?;
        symlink(&external_file, &plugin_shim)?;

        let home_str = fx.home_dir.to_string_lossy().into_owned();
        let out = run_make(&fx.repo_dir, &fx.fake_bin, &home_str, "sync-plugin")?;
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && stderr.contains("sync-plugin:"),
            "make sync-plugin must fail-closed when target run-hook.sh is a symlink (stderr: {stderr})"
        );
        assert_eq!(
            fs::read_to_string(&external_file)?,
            "original-external\n",
            "external shim symlink target must not be overwritten"
        );
    }

    // Case 3: symlink inside source skill dir.
    {
        let fx = setup_make_fixture("make-sync-symlink-src")?;
        let external_file = fx.tmp.path().join("secret.txt");
        fs::write(&external_file, "secret\n")?;
        symlink(
            &external_file,
            fx.repo_dir.join("skills/setup-quality-gate/evil-link.md"),
        )?;

        let home_str = fx.home_dir.to_string_lossy().into_owned();
        let out = run_make(&fx.repo_dir, &fx.fake_bin, &home_str, "sync-plugin")?;
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && stderr.contains("sync-plugin:"),
            "make sync-plugin must fail-closed when source contains a symlink (stderr: {stderr})"
        );
        assert!(
            !fx.repo_dir
                .join("plugins/quality-gate/skills/setup-quality-gate/evil-link.md")
                .exists(),
            "evil-link.md must not be copied into synced plugin skill dir"
        );
    }
    Ok(())
}

fn assert_installed_global_state(fx: &MakeFixture, label: &str) -> TestResult {
    let dst_plugin = fx.home_dir.join(".gemini/config/plugins/quality-gate");
    let dst_agents_skill = fx.home_dir.join(".agents/skills/setup-quality-gate");
    let dst_claude_skill = fx.home_dir.join(".claude/skills/setup-quality-gate");

    assert!(
        !fx.home_dir.join(".local/bin/quality-guard").exists(),
        "{label}: install-global must not create ~/.local/bin/quality-guard"
    );
    assert!(!dst_plugin.join("quality-gate").exists());
    assert!(!dst_agents_skill.join("setup-quality-gate").exists());
    assert!(!dst_claude_skill.join("setup-quality-gate").exists());

    assert_eq!(
        dir_entry_names(&fx.home_dir.join(".gemini/config/plugins"))?,
        BTreeSet::from(["quality-gate".to_owned()]),
        "{label}: no leftover staging/backup entries in ~/.gemini/config/plugins"
    );
    assert_eq!(
        dir_entry_names(&fx.home_dir.join(".agents/skills"))?,
        BTreeSet::from(["setup-quality-gate".to_owned()]),
        "{label}: no leftover staging/backup entries in ~/.agents/skills"
    );
    assert_eq!(
        dir_entry_names(&fx.home_dir.join(".claude/skills"))?,
        BTreeSet::from(["setup-quality-gate".to_owned()]),
        "{label}: no leftover staging/backup entries in ~/.claude/skills"
    );
    assert_trees_equal(
        &fx.repo_dir.join("plugins/quality-gate"),
        &dst_plugin,
        &format!("{label} plugin"),
    )?;
    assert_trees_equal(
        &fx.repo_dir.join("skills/setup-quality-gate"),
        &dst_agents_skill,
        &format!("{label} .agents skill"),
    )?;
    assert_trees_equal(
        &fx.repo_dir.join("skills/setup-quality-gate"),
        &dst_claude_skill,
        &format!("{label} .claude skill"),
    )?;
    #[cfg(unix)]
    {
        let mode = fs::symlink_metadata(dst_plugin.join("run-hook.sh"))?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o755,
            "{label}: installed run-hook.sh must have mode 0755, got {mode:04o}"
        );
        for root_dir in [&dst_plugin, &dst_agents_skill, &dst_claude_skill] {
            let dir_mode = fs::symlink_metadata(root_dir)?.permissions().mode() & 0o777;
            assert_eq!(
                dir_mode,
                0o755,
                "{label}: installed root dir {} must have mode 0755, got {dir_mode:04o}",
                root_dir.display()
            );
        }
    }
    Ok(())
}

#[test]
fn make_install_global_initial_and_idempotent_reinstall() -> TestResult {
    let fx = setup_make_fixture("make-install-global")?;
    let home_str = fx.home_dir.to_string_lossy().into_owned();

    // 1. Initial install into empty HOME.
    let out = run_make(&fx.repo_dir, &fx.fake_bin, &home_str, "install-global")?;
    assert!(
        out.status.success(),
        "initial make install-global failed ({}):\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_installed_global_state(&fx, "initial")?;

    // 2. Plant stale markers + read-only file in all 3 targets, then reinstall.
    let targets = [
        fx.home_dir.join(".gemini/config/plugins/quality-gate"),
        fx.home_dir.join(".agents/skills/setup-quality-gate"),
        fx.home_dir.join(".claude/skills/setup-quality-gate"),
    ];
    for dir in &targets {
        fs::write(dir.join("stale-marker.txt"), "stale\n")?;
        let ro = dir.join("readonly-stale.txt");
        fs::write(&ro, "readonly\n")?;
        #[cfg(unix)]
        fs::set_permissions(&ro, fs::Permissions::from_mode(0o444))?;
    }

    let out2 = run_make(&fx.repo_dir, &fx.fake_bin, &home_str, "install-global")?;
    assert!(
        out2.status.success(),
        "reinstall make install-global failed ({}):\nstdout:\n{}\nstderr:\n{}",
        out2.status,
        String::from_utf8_lossy(&out2.stdout),
        String::from_utf8_lossy(&out2.stderr)
    );
    for dir in &targets {
        assert!(
            !dir.join("stale-marker.txt").exists(),
            "stale-marker.txt must be removed from {}",
            dir.display()
        );
        assert!(
            !dir.join("readonly-stale.txt").exists(),
            "readonly-stale.txt must be removed from {}",
            dir.display()
        );
    }
    assert_installed_global_state(&fx, "reinstall")?;
    Ok(())
}

#[test]
fn make_install_global_rejects_empty_and_relative_home() -> TestResult {
    let fx = setup_make_fixture("make-install-bad-home")?;
    for bad_home in ["", "relative/home/path"] {
        let out = run_make(&fx.repo_dir, &fx.fake_bin, bad_home, "install-global")?;
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && stderr.contains("install-global: HOME"),
            "make install-global must fail with HOME diagnostic for HOME={bad_home:?} (stderr: {stderr})"
        );
    }
    Ok(())
}

#[cfg(unix)]
fn seed_existing_global_targets_1_2(home: &Path) -> TestResult {
    let dst1 = home.join(".gemini/config/plugins/quality-gate");
    let dst2 = home.join(".agents/skills/setup-quality-gate");
    fs::create_dir_all(&dst1)?;
    fs::create_dir_all(&dst2)?;
    fs::write(dst1.join("existing1.txt"), "orig1\n")?;
    fs::write(dst2.join("existing2.txt"), "orig2\n")?;
    Ok(())
}

#[cfg(unix)]
fn assert_existing_global_targets_1_2_intact(home: &Path) -> TestResult {
    let dst1 = home.join(".gemini/config/plugins/quality-gate");
    let dst2 = home.join(".agents/skills/setup-quality-gate");
    assert_eq!(fs::read_to_string(dst1.join("existing1.txt"))?, "orig1\n");
    assert_eq!(fs::read_to_string(dst2.join("existing2.txt"))?, "orig2\n");
    assert_eq!(
        dir_entry_names(&home.join(".gemini/config/plugins"))?,
        BTreeSet::from(["quality-gate".to_owned()])
    );
    assert_eq!(
        dir_entry_names(&home.join(".agents/skills"))?,
        BTreeSet::from(["setup-quality-gate".to_owned()])
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn make_install_global_fail_closed_on_symlink_target_ancestor_or_file() -> TestResult {
    // Case 1: target path is a symlink -> external dir untouched.
    {
        let fx = setup_make_fixture("make-install-symlink-target")?;
        let external = fx.tmp.path().join("ext-plugin");
        fs::create_dir_all(&external)?;
        fs::write(external.join("keep.txt"), "keep\n")?;

        let plugins_parent = fx.home_dir.join(".gemini/config/plugins");
        fs::create_dir_all(&plugins_parent)?;
        symlink(&external, plugins_parent.join("quality-gate"))?;

        let home_str = fx.home_dir.to_string_lossy().into_owned();
        let out = run_make(&fx.repo_dir, &fx.fake_bin, &home_str, "install-global")?;
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && stderr.contains("symlink target"),
            "must fail with symlink target diagnostic (stderr: {stderr})"
        );
        assert_eq!(fs::read_to_string(external.join("keep.txt"))?, "keep\n");
        assert!(!external.join("plugin.json").exists());
    }

    // Case 2: ancestor of 3rd target is a symlink; pre-existing 1st & 2nd targets stay intact.
    {
        let fx = setup_make_fixture("make-install-symlink-ancestor")?;
        seed_existing_global_targets_1_2(&fx.home_dir)?;

        let external = fx.tmp.path().join("ext-claude-skills");
        fs::create_dir_all(&external)?;
        fs::create_dir_all(fx.home_dir.join(".claude"))?;
        symlink(&external, fx.home_dir.join(".claude/skills"))?;

        let home_str = fx.home_dir.to_string_lossy().into_owned();
        let out = run_make(&fx.repo_dir, &fx.fake_bin, &home_str, "install-global")?;
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && stderr.contains("symlink ancestor"),
            "must fail with symlink ancestor diagnostic (stderr: {stderr})"
        );
        assert!(!external.join("setup-quality-gate").exists());
        assert_existing_global_targets_1_2_intact(&fx.home_dir)?;
    }

    // Case 3: 3rd target is a regular file; pre-existing 1st & 2nd targets stay intact.
    {
        let fx = setup_make_fixture("make-install-regular-file-target")?;
        seed_existing_global_targets_1_2(&fx.home_dir)?;

        let claude_skills = fx.home_dir.join(".claude/skills");
        fs::create_dir_all(&claude_skills)?;
        let blocking_file = claude_skills.join("setup-quality-gate");
        fs::write(&blocking_file, "regular file\n")?;

        let home_str = fx.home_dir.to_string_lossy().into_owned();
        let out = run_make(&fx.repo_dir, &fx.fake_bin, &home_str, "install-global")?;
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && stderr.contains("not a directory"),
            "must fail with non-directory target diagnostic (stderr: {stderr})"
        );
        assert_eq!(fs::read_to_string(&blocking_file)?, "regular file\n");
        assert_existing_global_targets_1_2_intact(&fx.home_dir)?;
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn make_install_global_rejects_symlink_home_with_trailing_slash() -> TestResult {
    let fx = setup_make_fixture("make-install-symlink-home")?;
    let real_home = fx.tmp.path().join("real-home");
    fs::create_dir_all(&real_home)?;
    let link_home = fx.tmp.path().join("link-home");
    symlink(&real_home, &link_home)?;

    let trailing = format!("{}/", link_home.display());
    let out = run_make(&fx.repo_dir, &fx.fake_bin, &trailing, "install-global")?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && stderr.contains("install-global: HOME"),
        "make install-global must reject symlink HOME with trailing slash (stderr: {stderr})"
    );
    assert!(
        !real_home.join(".gemini").exists(),
        "must not write through symlinked HOME"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn make_targets_fail_closed_when_find_fails() -> TestResult {
    for target in ["sync-plugin", "install-global"] {
        let fx = setup_make_fixture(&format!("make-find-fail-{target}"))?;
        let fake_find = fx.fake_bin.join("find");
        fs::write(
            &fake_find,
            "#!/bin/sh\necho 'simulated find failure' >&2\nexit 1\n",
        )?;
        fs::set_permissions(&fake_find, fs::Permissions::from_mode(0o755))?;

        let home_str = fx.home_dir.to_string_lossy().into_owned();
        let out = run_make(&fx.repo_dir, &fx.fake_bin, &home_str, target)?;
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success(),
            "make {target} must fail-closed when find fails"
        );
        assert!(
            stderr.contains("simulated find failure"),
            "make {target} must surface find stderr instead of hiding it (stderr: {stderr})"
        );
    }
    Ok(())
}

#[test]
fn package_version_is_synchronized_across_cargo_lock_and_plugin() -> TestResult {
    const EXPECTED_VERSION: &str = "0.3.0";

    assert_eq!(
        env!("CARGO_PKG_VERSION"),
        EXPECTED_VERSION,
        "CARGO_PKG_VERSION must be {EXPECTED_VERSION}"
    );

    let cargo_toml_raw = read_utf8_regular(&repo_root().join("Cargo.toml"))?;
    let cargo_doc: toml_edit::DocumentMut = cargo_toml_raw.parse()?;
    let cargo_version = cargo_doc
        .get("package")
        .and_then(|pkg| pkg.get("version"))
        .and_then(toml_edit::Item::as_str)
        .ok_or("Cargo.toml missing [package].version string")?;
    assert_eq!(
        cargo_version, EXPECTED_VERSION,
        "Cargo.toml [package].version must be {EXPECTED_VERSION}"
    );

    let cargo_lock_raw = read_utf8_regular(&repo_root().join("Cargo.lock"))?;
    let lock_doc: toml_edit::DocumentMut = cargo_lock_raw.parse()?;
    let lock_packages = lock_doc
        .get("package")
        .and_then(toml_edit::Item::as_array_of_tables)
        .ok_or("Cargo.lock missing [[package]] array of tables")?;
    let mut found_lock_version: Option<&str> = None;
    for pkg in lock_packages {
        if pkg.get("name").and_then(toml_edit::Item::as_str) == Some("quality-guard") {
            found_lock_version = pkg.get("version").and_then(toml_edit::Item::as_str);
            break;
        }
    }
    assert_eq!(
        found_lock_version,
        Some(EXPECTED_VERSION),
        "Cargo.lock package 'quality-guard' version must be {EXPECTED_VERSION}"
    );

    let plugin_json_raw = read_utf8_regular(&plugin_root().join("plugin.json"))?;
    let plugin_json = parse_json_value_no_duplicates(&plugin_json_raw)?;
    let plugin_version = plugin_json
        .get("version")
        .and_then(Value::as_str)
        .ok_or("plugins/quality-gate/plugin.json missing string 'version'")?;
    assert_eq!(
        plugin_version, EXPECTED_VERSION,
        "plugins/quality-gate/plugin.json version must match Cargo.toml ({EXPECTED_VERSION})"
    );
    assert_eq!(plugin_version, cargo_version);

    Ok(())
}

#[test]
fn github_codeowners_covers_existing_and_v02_protected_paths() -> TestResult {
    let raw = read_utf8_regular(&repo_root().join(".github/CODEOWNERS"))?;
    let mut entries: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        if let Some(pattern) = parts.next() {
            let owners: Vec<String> = parts.map(str::to_owned).collect();
            entries.insert(pattern.to_owned(), owners);
        }
    }

    let required_paths = [
        // Existing entries
        "/.github/",
        "/.github/CODEOWNERS",
        "/Cargo.toml",
        "/Cargo.lock",
        "/clippy.toml",
        "/deny.toml",
        "/scripts/check*.sh",
        "/Makefile",
        "/REVIEW.md",
        "/AGENTS.md",
        "/.llm-loop.toml",
        "/.agents/",
        "/.claude/",
        "/openspec/config.yaml",
        "/openspec/config.yml",
        "/openspec/schemas/",
        "/openspec/specs/",
        "/openspec/changes/archive/",
        // New v0.2.1 dogfooding entries
        "/.quality-gate.json",
        "/.quality-gate/",
        "/scripts/install.sh",
        "/.opencode/",
        "/.githooks/",
        "/policies/",
        "/templates/",
        "/skills/",
        "/plugins/",
    ];

    for path in required_paths {
        let owners = entries
            .get(path)
            .ok_or_else(|| format!(".github/CODEOWNERS missing required path entry: {path}"))?;
        assert!(
            !owners.is_empty() && owners.iter().all(|o| o.starts_with('@')),
            ".github/CODEOWNERS entry '{path}' must have at least one @owner, got: {owners:?}"
        );
    }
    Ok(())
}

#[test]
fn root_design_md_is_synchronized_with_v02_implementation() -> TestResult {
    let raw = read_utf8_regular(&repo_root().join("design.md"))?;

    let forbidden_snippets = [
        "setup-quality-gate -> ../../../skills/setup-quality-gate",
        "~/.gemini/config/plugins.json",
        "До Change 3",
        "добавляется в Change 2",
    ];
    for snippet in forbidden_snippets {
        assert!(
            !raw.contains(snippet),
            "root design.md must not contain stale fragment: {snippet:?}"
        );
    }

    for lang_dir in ["python/", "go/", "ts/", "rust/"] {
        let matching_lines: Vec<&str> = raw
            .lines()
            .filter(|line| line.contains(&format!("├── {lang_dir}")))
            .collect();
        assert!(
            !matching_lines.is_empty(),
            "root design.md templates/ tree must list {lang_dir}"
        );
        for line in matching_lines {
            assert!(
                !line.contains("(v0.2+)"),
                "root design.md templates/{lang_dir} line must not carry stale (v0.2+) tag: {line}"
            );
            assert!(
                line.contains("(v0.3)"),
                "root design.md templates/{lang_dir} line must carry (v0.3) tag: {line}"
            );
        }
    }

    assert!(
        raw.contains("~/.gemini/config/plugins/quality-gate/"),
        "root design.md must reference ~/.gemini/config/plugins/quality-gate/"
    );

    let plugins_start = raw
        .find("├── plugins/")
        .ok_or("root design.md missing '├── plugins/' tree section")?;
    let templates_start = raw[plugins_start..]
        .find("├── templates/")
        .ok_or("root design.md missing '├── templates/' after plugins/ tree section")?;
    let plugins_tree = &raw[plugins_start..plugins_start + templates_start];
    assert!(
        plugins_tree.contains("run-hook.sh"),
        "root design.md plugins/quality-gate/ tree must list run-hook.sh"
    );

    Ok(())
}

#[test]
fn live_repo_dogfooding_inspect_all_strong_and_verify_passes() -> TestResult {
    let root = repo_root();
    let report = inspect_repo(&root)?;

    assert_eq!(
        report.layers.len(),
        5,
        "expected exactly 5 inspect layers for agent-quality-gate, got: {:?}",
        report.layers
    );
    for layer in &report.layers {
        assert_eq!(
            layer.grade,
            Grade::Strong,
            "layer '{}' ({}) must be strong, got {:?} with reasons: {:?}",
            layer.layer,
            layer.scope,
            layer.grade,
            layer.reasons
        );
        assert!(
            layer.reasons.is_empty(),
            "strong layer '{}' must have no weakness reasons, got: {:?}",
            layer.layer,
            layer.reasons
        );
    }
    assert!(
        report.existing.core.quality_gate_json && report.existing.core.run_hook_sh,
        "live repo must have .quality-gate.json and .quality-gate/run-hook.sh"
    );
    assert!(
        report.existing.client_hooks.agy
            && report.existing.client_hooks.claude
            && report.existing.client_hooks.opencode,
        "live repo must have all three client hooks configured: {:?}",
        report.existing.client_hooks
    );

    let verify_opts = VerifyOptions {
        skip_check: true,
        check_usr_local_shadow: false,
        current_exe: Some(PathBuf::from(BIN_PATH)),
        ..VerifyOptions::default()
    };
    let verify_report = verify_with_options(&root, &verify_opts)?;
    assert!(
        verify_report.checks.len() >= 7,
        "verify_with_options must execute Contour A (skipped) + all 6 Contour B canary groups, got: {:?}",
        verify_report.checks
    );

    Ok(())
}

#[cfg(unix)]
#[test]
fn make_install_global_without_config_or_off_removes_v02_hooks() -> TestResult {
    for (label, perimeter) in [("no-config", None), ("off", Some("off"))] {
        let fx = setup_make_fixture(&format!("make-install-{label}"))?;
        seed_v02_global_targets(&fx.home_dir)?;
        if let Some(p) = perimeter {
            install_real_quality_guard(&fx.home_dir)?;
            write_global_machine_config(&fx.home_dir, p)?;
        }
        let home_str = fx.home_dir.to_string_lossy().into_owned();
        let out = run_make(&fx.repo_dir, &fx.fake_bin, &home_str, "install-global")?;
        assert!(
            out.status.success(),
            "{label}: make install-global failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !fx.home_dir
                .join(".gemini/config/plugins/quality-gate/hooks.json")
                .exists(),
            "{label}: stale v0.2 hooks.json must be removed"
        );
        if perimeter.is_none() {
            assert_installed_global_state(&fx, label)?;
        } else {
            assert_trees_equal(
                &fx.repo_dir.join("plugins/quality-gate"),
                &fx.home_dir.join(".gemini/config/plugins/quality-gate"),
                &format!("{label} plugin"),
            )?;
            assert_trees_equal(
                &fx.repo_dir.join("skills/setup-quality-gate"),
                &fx.home_dir.join(".agents/skills/setup-quality-gate"),
                &format!("{label} agents skill"),
            )?;
            assert_trees_equal(
                &fx.repo_dir.join("skills/setup-quality-gate"),
                &fx.home_dir.join(".claude/skills/setup-quality-gate"),
                &format!("{label} claude skill"),
            )?;
        }
        assert_no_stage_or_bak_entries(&fx.home_dir.join(".gemini/config/plugins"))?;
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn make_install_global_perimeter_presets_create_canonical_hooks() -> TestResult {
    for (label, perimeter) in [
        ("agent-configs", "agent-configs"),
        ("strict-home", "strict-home"),
    ] {
        let fx = setup_make_fixture(&format!("make-install-hooks-{label}"))?;
        install_real_quality_guard(&fx.home_dir)?;
        write_global_machine_config(&fx.home_dir, perimeter)?;
        let home_str = fx.home_dir.to_string_lossy().into_owned();
        let out = run_make(&fx.repo_dir, &fx.fake_bin, &home_str, "install-global")?;
        assert!(
            out.status.success(),
            "{label}: make install-global failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let hooks_path = fx
            .home_dir
            .join(".gemini/config/plugins/quality-gate/hooks.json");
        let hooks = read_utf8_regular(&hooks_path)?;
        assert!(
            hooks.contains("\"quality-gate-global\"")
                && hooks.contains("./run-hook.sh --client agy --scope global"),
            "{label}: canonical hooks.json expected, got: {hooks}"
        );
        assert!(
            fx.home_dir
                .join(".gemini/config/plugins/quality-gate/plugin.json")
                .is_file()
        );
        assert!(
            fx.home_dir
                .join(".gemini/config/plugins/quality-gate/skills/setup-quality-gate/SKILL.md")
                .is_file()
        );
        assert_no_stage_or_bak_entries(&fx.home_dir.join(".gemini/config/plugins"))?;
        assert_no_stage_or_bak_entries(&fx.home_dir.join(".agents/skills"))?;
        assert_no_stage_or_bak_entries(&fx.home_dir.join(".claude/skills"))?;
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn make_install_global_config_without_binary_fails_closed_and_rolls_back() -> TestResult {
    let fx = setup_make_fixture("make-install-config-no-bin")?;
    seed_v02_global_targets(&fx.home_dir)?;
    write_global_machine_config(&fx.home_dir, "agent-configs")?;
    let home_str = fx.home_dir.to_string_lossy().into_owned();
    let out = run_make_with_path(
        &fx.repo_dir,
        &fx.fake_bin,
        &home_str,
        "install-global",
        "/usr/bin:/bin",
    )?;
    assert_eq!(
        out.status.code(),
        Some(2),
        "config.json without binary must exit 2, stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("quality-guard binary not found"),
        "expected missing binary diagnostic, stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_v02_global_targets_intact(&fx.home_dir)?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn make_install_global_bad_config_paths_and_broken_json_roll_back() -> TestResult {
    for case in [
        "symlink-config-dir",
        "symlink-gate-dir",
        "symlink-config-file",
        "broken-json",
    ] {
        let fx = setup_make_fixture(&format!("make-install-badcfg-{case}"))?;
        seed_v02_global_targets(&fx.home_dir)?;
        let outside = fx.tmp.path().join("outside");
        fs::create_dir_all(&outside)?;
        fs::write(outside.join("keep.txt"), "keep\n")?;
        match case {
            "symlink-config-dir" => {
                symlink(&outside, fx.home_dir.join(".config"))?;
            }
            "symlink-gate-dir" => {
                fs::create_dir_all(fx.home_dir.join(".config"))?;
                symlink(&outside, fx.home_dir.join(".config/agent-quality-gate"))?;
            }
            "symlink-config-file" => {
                let dir = fx.home_dir.join(".config/agent-quality-gate");
                fs::create_dir_all(&dir)?;
                symlink(outside.join("keep.txt"), dir.join("config.json"))?;
            }
            "broken-json" => {
                let dir = fx.home_dir.join(".config/agent-quality-gate");
                fs::create_dir_all(&dir)?;
                fs::write(dir.join("config.json"), "{not valid json\n")?;
                install_real_quality_guard(&fx.home_dir)?;
            }
            _ => {}
        }
        let home_str = fx.home_dir.to_string_lossy().into_owned();
        let out = run_make_with_path(
            &fx.repo_dir,
            &fx.fake_bin,
            &home_str,
            "install-global",
            "/usr/bin:/bin",
        )?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "case '{case}' must exit 2, stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_v02_global_targets_intact(&fx.home_dir)?;
        assert_eq!(
            fs::read_to_string(outside.join("keep.txt"))?,
            "keep\n",
            "case '{case}' must not write through symlink"
        );
        if case != "broken-json" {
            let entries: Vec<_> = fs::read_dir(&outside)?.collect::<Result<Vec<_>, _>>()?;
            assert_eq!(
                entries.len(),
                1,
                "case '{case}' must not add files to symlink target"
            );
        }
    }
    Ok(())
}
