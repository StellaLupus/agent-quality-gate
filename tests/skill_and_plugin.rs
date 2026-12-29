//! Structural, link-integrity, budget, and CLI-accuracy tests for
//! `skills/setup-quality-gate/` (`SKILL.md` and `references/*.md`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use quality_guard::onboarding::workspace::{YamlNode, parse_yaml_bounded};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const BIN_PATH: &str = env!("CARGO_BIN_EXE_quality-guard");
const SKILL_MD_MAX_BYTES: usize = 12_000;
const REFERENCE_MD_MAX_BYTES: usize = 16_000;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn skill_root() -> PathBuf {
    repo_root().join("skills/setup-quality-gate")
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
