//! Fail-closed parser for per-turn Level 2 session unlocks (`LLM_LOOP_UNLOCK`).

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};

use super::env::{GuardEnv, is_truthy_env};
use super::{PolicyError, Scope};

const MAX_TURN_BYTES: usize = 256;
const MAX_UNLOCK_JSON_BYTES: usize = 16 * 1024;
const MAX_UNLOCK_ENTRIES: usize = 128;
const MAX_UNLOCK_ENTRY_BYTES: usize = 512;

/// Parsed and compiled Level 2 session unlocks for the current executor turn.
#[derive(Debug)]
pub(crate) struct SessionUnlocks {
    active: bool,
    set: Option<GlobSet>,
    loose_star_set: Option<GlobSet>,
    subtree_prefixes: Vec<String>,
    raw_patterns: Vec<String>,
}

struct CompiledUnlocks {
    set: GlobSet,
    loose_star_set: Option<GlobSet>,
    subtree_prefixes: Vec<String>,
}

impl SessionUnlocks {
    #[must_use]
    pub(crate) const fn empty() -> Self {
        Self {
            active: false,
            set: None,
            loose_star_set: None,
            subtree_prefixes: Vec::new(),
            raw_patterns: Vec::new(),
        }
    }

    pub(crate) fn from_env(scope: Scope, env: &GuardEnv) -> Result<Self, PolicyError> {
        if scope != Scope::Repo {
            return Ok(Self::empty());
        }
        validate_env_utf8(env)?;
        if !is_executor_turn(env) {
            return Ok(Self::empty());
        }
        let turn_active = validate_and_check_turn(env)?;
        let Some(raw_unlock) = env.llm_loop_unlock.as_deref() else {
            return Ok(Self::empty());
        };
        let patterns = parse_unlock_entries(raw_unlock)?;
        if patterns.is_empty() {
            return Ok(Self::empty());
        }
        let compiled = compile_entries(&patterns)?;
        if !turn_active {
            return Ok(Self::empty());
        }
        Ok(Self {
            active: true,
            set: Some(compiled.set),
            loose_star_set: compiled.loose_star_set,
            subtree_prefixes: compiled.subtree_prefixes,
            raw_patterns: patterns,
        })
    }

    #[must_use]
    pub(crate) const fn is_active(&self) -> bool {
        self.active
    }

    #[must_use]
    pub(crate) fn matches_path(&self, normalized_repo_rel: &str) -> bool {
        if !self.active || !is_clean_repo_rel(normalized_repo_rel) {
            return false;
        }
        self.set
            .as_ref()
            .is_some_and(|set| set.is_match(normalized_repo_rel))
    }

    #[must_use]
    pub(crate) fn matches_subtree(&self, normalized_repo_rel_dir: &str) -> bool {
        if !self.active || !is_clean_repo_rel(normalized_repo_rel_dir) {
            return false;
        }
        let lower = normalized_repo_rel_dir.to_ascii_lowercase();
        self.subtree_prefixes.iter().any(|prefix| {
            let prefix_lower = prefix.to_ascii_lowercase();
            lower == prefix_lower
                || lower
                    .strip_prefix(&prefix_lower)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    }

    #[must_use]
    pub(crate) fn format_deny_suffix(&self, repo_rel: Option<&str>, is_tier1: bool) -> String {
        if !self.active {
            return String::new();
        }
        if is_tier1 {
            return " (Tier 1 self-protection cannot be unlocked via LLM_LOOP_UNLOCK / --unlock)"
                .to_owned();
        }
        let Some(raw_rel) = repo_rel else {
            return String::new();
        };
        let rel = normalize_repo_rel(raw_rel);
        if let Some(hint) = self.exact_path_hint(&rel) {
            return hint;
        }
        if let Some(hint) = self.basename_hint(&rel) {
            return hint;
        }
        if !self.matches_path(&rel)
            && self
                .loose_star_set
                .as_ref()
                .is_some_and(|set| set.is_match(&rel))
        {
            return " ('*' in LLM_LOOP_UNLOCK does not cross '/'; use '**' for subdirectories)"
                .to_owned();
        }
        String::new()
    }

    fn exact_path_hint(&self, rel: &str) -> Option<String> {
        let rel_lower = rel.to_ascii_lowercase();
        for pattern in &self.raw_patterns {
            if !is_literal_pattern(pattern) {
                continue;
            }
            let pattern_lower = pattern.to_ascii_lowercase();
            let matches = rel_lower == pattern_lower
                || rel_lower
                    .strip_prefix(&pattern_lower)
                    .is_some_and(|rest| rest.starts_with('/'));
            if matches {
                return Some(format!(
                    " (LLM_LOOP_UNLOCK entry '{pattern}' matches only that exact path; use '{pattern}/' or '{pattern}/**')"
                ));
            }
        }
        None
    }

    fn basename_hint(&self, rel: &str) -> Option<String> {
        let (_, base) = rel.rsplit_once('/')?;
        for pattern in &self.raw_patterns {
            if pattern.contains('/') || pattern.contains(['*', '?', '[', ']']) {
                continue;
            }
            if base.eq_ignore_ascii_case(pattern) {
                return Some(format!(
                    " (LLM_LOOP_UNLOCK patterns are repo-root-relative; use '{rel}' or '**/{pattern}')"
                ));
            }
        }
        None
    }
}

fn is_clean_repo_rel(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.contains("//")
        && !path
            .split('/')
            .any(|segment| segment == "." || segment == "..")
}

/// Normalizes a repo-relative lookup path (`\` to `/`, strips leading `./` and trailing `/`).
pub(super) fn normalize_repo_rel(raw: &str) -> String {
    let replaced = raw.replace('\\', "/");
    let mut stripped = replaced.as_str();
    while let Some(rest) = stripped.strip_prefix("./") {
        stripped = rest;
    }
    stripped.trim_end_matches('/').to_owned()
}

fn is_literal_pattern(pattern: &str) -> bool {
    !pattern.contains(['*', '?', '[', ']'])
}

fn validate_env_utf8(env: &GuardEnv) -> Result<(), PolicyError> {
    let vars = [
        ("LLM_LOOP_RUN", env.llm_loop_run.as_deref()),
        ("LLM_LOOP_ROLE", env.llm_loop_role.as_deref()),
        ("LLM_LOOP_TURN", env.llm_loop_turn.as_deref()),
        ("LLM_LOOP_UNLOCK", env.llm_loop_unlock.as_deref()),
    ];
    for (name, value) in vars {
        if value.is_some_and(|raw| raw.contains('\u{FFFD}')) {
            return Err(PolicyError::new(format!(
                "environment variable {name} contains invalid UTF-8 (fail-closed)"
            )));
        }
    }
    Ok(())
}

fn is_executor_turn(env: &GuardEnv) -> bool {
    env.llm_loop_run.as_deref().is_some_and(is_truthy_env)
        && env.llm_loop_role.as_deref() == Some("executor")
}

fn validate_and_check_turn(env: &GuardEnv) -> Result<bool, PolicyError> {
    let Some(turn) = env.llm_loop_turn.as_deref() else {
        return Ok(false);
    };
    if turn.len() > MAX_TURN_BYTES || turn.chars().any(char::is_control) {
        return Err(PolicyError::new(format!(
            "LLM_LOOP_TURN is invalid (length > {MAX_TURN_BYTES} or contains control characters; fail-closed)"
        )));
    }
    Ok(!turn.trim().is_empty())
}

fn parse_unlock_entries(raw: &str) -> Result<Vec<String>, PolicyError> {
    if raw.len() > MAX_UNLOCK_JSON_BYTES {
        return Err(PolicyError::new(
            "LLM_LOOP_UNLOCK exceeds 16 KiB (fail-closed)",
        ));
    }
    let entries: Vec<String> = serde_json::from_str(raw).map_err(|err| {
        PolicyError::new(format!(
            "LLM_LOOP_UNLOCK must be a JSON array of strings (fail-closed): {err}"
        ))
    })?;
    if entries.len() > MAX_UNLOCK_ENTRIES {
        return Err(PolicyError::new(
            "LLM_LOOP_UNLOCK exceeds 128 entries (fail-closed)",
        ));
    }
    entries
        .iter()
        .map(|entry| validate_and_normalize_entry(entry))
        .collect()
}

fn validate_entry_basic(entry: &str) -> Result<(), PolicyError> {
    if entry.is_empty() || entry.len() > MAX_UNLOCK_ENTRY_BYTES {
        return Err(PolicyError::new(
            "LLM_LOOP_UNLOCK entry is empty or exceeds 512 bytes (fail-closed)",
        ));
    }
    if entry.trim() != entry {
        return Err(PolicyError::new(
            "LLM_LOOP_UNLOCK entry must not have leading or trailing whitespace (fail-closed)",
        ));
    }
    if entry.chars().any(char::is_control) {
        return Err(PolicyError::new(
            "LLM_LOOP_UNLOCK entry contains control characters (fail-closed)",
        ));
    }
    if entry.contains('{') || entry.contains('}') {
        return Err(PolicyError::new(
            "LLM_LOOP_UNLOCK entry must not contain braces (fail-closed)",
        ));
    }
    Ok(())
}

fn validate_and_normalize_entry(entry: &str) -> Result<String, PolicyError> {
    validate_entry_basic(entry)?;
    let replaced = entry.replace('\\', "/");
    reject_absolute_or_tilde(&replaced)?;
    if replaced.contains("//") || replaced.split('/').any(|segment| segment == "..") {
        return Err(PolicyError::new(
            "LLM_LOOP_UNLOCK entry must not contain '//' or '..' segments (fail-closed)",
        ));
    }
    let mut stripped = replaced.as_str();
    while let Some(rest) = stripped.strip_prefix("./") {
        stripped = rest;
    }
    if stripped.is_empty() || stripped.split('/').any(|segment| segment == ".") {
        return Err(PolicyError::new(
            "LLM_LOOP_UNLOCK entry must not be empty or contain '.' segments (fail-closed)",
        ));
    }
    let normalized = normalize_trailing_slash(stripped)?;
    if !has_required_literal_char(&normalized)? {
        return Err(PolicyError::new(format!(
            "LLM_LOOP_UNLOCK pattern '{normalized}' is overbroad (requires at least one literal [A-Za-z0-9_-] outside [...]; fail-closed)"
        )));
    }
    Ok(normalized)
}

fn reject_absolute_or_tilde(path: &str) -> Result<(), PolicyError> {
    if path.starts_with('/') || path.starts_with('~') || has_windows_drive_prefix(path) {
        return Err(PolicyError::new(
            "LLM_LOOP_UNLOCK entry must be repo-root-relative (absolute, drive, or tilde paths are denied; fail-closed)",
        ));
    }
    Ok(())
}

fn has_windows_drive_prefix(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn normalize_trailing_slash(path: &str) -> Result<String, PolicyError> {
    let Some(prefix) = path.strip_suffix('/') else {
        return Ok(path.to_owned());
    };
    if prefix.is_empty() {
        return Err(PolicyError::new(
            "LLM_LOOP_UNLOCK entry has an empty directory prefix (fail-closed)",
        ));
    }
    Ok(format!("{prefix}/**"))
}

fn has_required_literal_char(pattern: &str) -> Result<bool, PolicyError> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut has_literal = false;
    let mut idx = 0usize;
    while let Some(ch) = chars.get(idx).copied() {
        if ch == '[' {
            idx = skip_char_class(&chars, idx)?;
            continue;
        }
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            has_literal = true;
        }
        idx += 1;
    }
    Ok(has_literal)
}

fn skip_char_class(chars: &[char], open_idx: usize) -> Result<usize, PolicyError> {
    let mut idx = open_idx + 1;
    if matches!(chars.get(idx).copied(), Some('!' | '^')) {
        idx += 1;
    }
    if chars.get(idx).is_none() {
        return Ok(idx);
    }
    reject_posix_class_sequence(chars, idx)?;
    idx += 1;
    while let Some(ch) = chars.get(idx).copied() {
        reject_posix_class_sequence(chars, idx)?;
        if ch == ']' {
            return Ok(idx + 1);
        }
        idx += 1;
    }
    Ok(idx)
}

fn reject_posix_class_sequence(chars: &[char], idx: usize) -> Result<(), PolicyError> {
    if chars.get(idx).copied() == Some('[')
        && matches!(chars.get(idx + 1).copied(), Some(':' | '.' | '='))
    {
        return Err(PolicyError::new(
            "LLM_LOOP_UNLOCK pattern with POSIX character class inside [...] is denied (fail-closed)",
        ));
    }
    Ok(())
}

fn compile_entries(patterns: &[String]) -> Result<CompiledUnlocks, PolicyError> {
    let mut set_builder = GlobSetBuilder::new();
    let mut loose_builder = GlobSetBuilder::new();
    let mut has_loose = false;
    let mut subtree_prefixes = Vec::new();
    for pattern in patterns {
        let glob = build_glob(pattern, true)?;
        set_builder.add(glob);
        if pattern.contains('*') && !pattern.contains("**") {
            loose_builder.add(build_glob(pattern, false)?);
            has_loose = true;
        }
        if let Some(prefix) = subtree_prefix(pattern) {
            subtree_prefixes.push(prefix.to_owned());
        }
    }
    let set = set_builder.build().map_err(|err| {
        PolicyError::new(format!("failed to compile LLM_LOOP_UNLOCK glob set: {err}"))
    })?;
    let loose_star_set = if has_loose {
        Some(loose_builder.build().map_err(|err| {
            PolicyError::new(format!("failed to compile LLM_LOOP_UNLOCK glob set: {err}"))
        })?)
    } else {
        None
    };
    Ok(CompiledUnlocks {
        set,
        loose_star_set,
        subtree_prefixes,
    })
}

fn build_glob(pattern: &str, literal_separator: bool) -> Result<globset::Glob, PolicyError> {
    GlobBuilder::new(pattern)
        .literal_separator(literal_separator)
        .case_insensitive(true)
        .build()
        .map_err(|err| {
            PolicyError::new(format!(
                "invalid LLM_LOOP_UNLOCK pattern '{pattern}': {err}"
            ))
        })
}

fn subtree_prefix(pattern: &str) -> Option<&str> {
    let prefix = pattern.strip_suffix("/**")?;
    if prefix.is_empty() || prefix.contains(['*', '?', '[', ']']) {
        return None;
    }
    Some(prefix)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn executor_env(unlock: &str) -> GuardEnv {
        GuardEnv {
            llm_loop_run: Some("1".to_owned()),
            llm_loop_role: Some("executor".to_owned()),
            llm_loop_turn: Some("turn-1".to_owned()),
            llm_loop_unlock: Some(unlock.to_owned()),
            ..GuardEnv::default()
        }
    }

    #[test]
    fn internal_fields_are_precompiled_and_normalized() -> Result<(), String> {
        let env = executor_env(r#"["Skills/","plugins/**","scripts/*","Makefile"]"#);
        let unlocks = SessionUnlocks::from_env(Scope::Repo, &env).map_err(|err| err.to_string())?;
        assert!(unlocks.is_active());
        assert!(unlocks.set.is_some());
        assert!(unlocks.loose_star_set.is_some());
        assert!(unlocks.subtree_prefixes.iter().any(|p| p == "Skills"));
        assert!(unlocks.subtree_prefixes.iter().any(|p| p == "plugins"));
        assert!(!unlocks.subtree_prefixes.iter().any(|p| p == "plugins/**"));
        assert!(unlocks.raw_patterns.iter().any(|p| p == "Skills/**"));
        assert!(unlocks.raw_patterns.iter().any(|p| p == "scripts/*"));
        assert!(!unlocks.matches_path(""));
        assert!(!unlocks.matches_subtree(""));
        assert!(unlocks.matches_path("Skills/a.md"));
        Ok(())
    }

    #[test]
    fn matches_path_and_subtree_reject_dirty_paths() -> Result<(), String> {
        let env = executor_env(r#"["skills/**","Cargo.toml",".github/**"]"#);
        let unlocks = SessionUnlocks::from_env(Scope::Repo, &env).map_err(|err| err.to_string())?;
        assert!(!unlocks.matches_path("skills/../Cargo.toml"));
        assert!(!unlocks.matches_path("skills/../.github"));
        assert!(!unlocks.matches_subtree("skills/../.github"));
        for dirty in [
            "/skills/a.md",
            "skills//a.md",
            "./skills/a.md",
            "skills/./a.md",
            "skills/../a.md",
        ] {
            assert!(!unlocks.matches_path(dirty), "must reject '{dirty}'");
        }
        assert!(unlocks.matches_path("skills/a.md"));
        assert!(unlocks.matches_subtree("skills"));
        assert!(unlocks.matches_subtree("skills/sub"));
        Ok(())
    }

    #[test]
    fn deny_suffix_hints_cover_tier1_literal_basename_and_loose_star() -> Result<(), String> {
        let env = executor_env(r#"["Makefile","scripts/*"]"#);
        let unlocks = SessionUnlocks::from_env(Scope::Repo, &env).map_err(|err| err.to_string())?;
        assert_eq!(
            unlocks.format_deny_suffix(Some("Makefile"), true),
            " (Tier 1 self-protection cannot be unlocked via LLM_LOOP_UNLOCK / --unlock)"
        );
        assert_eq!(
            unlocks.format_deny_suffix(Some("Makefile"), false),
            " (LLM_LOOP_UNLOCK entry 'Makefile' matches only that exact path; use 'Makefile/' or 'Makefile/**')"
        );
        assert_eq!(
            unlocks.format_deny_suffix(Some("./makefile/sub"), false),
            " (LLM_LOOP_UNLOCK entry 'Makefile' matches only that exact path; use 'Makefile/' or 'Makefile/**')"
        );
        assert_eq!(
            unlocks.format_deny_suffix(Some("sub/Makefile"), false),
            " (LLM_LOOP_UNLOCK patterns are repo-root-relative; use 'sub/Makefile' or '**/Makefile')"
        );
        assert_eq!(
            unlocks.format_deny_suffix(Some("scripts/lib/a.sh"), false),
            " ('*' in LLM_LOOP_UNLOCK does not cross '/'; use '**' for subdirectories)"
        );
        assert_eq!(unlocks.format_deny_suffix(Some("scripts/a.sh"), false), "");
        assert_eq!(unlocks.format_deny_suffix(Some("other.txt"), false), "");

        let empty = SessionUnlocks::empty();
        assert_eq!(empty.format_deny_suffix(Some("Makefile"), true), "");
        Ok(())
    }

    #[test]
    fn literal_char_invariant_rejects_posix_classes_and_overbroad_globs() {
        for ok in [
            "Makefile",
            "skills/**",
            "*.mk",
            ".github/workflows/**",
            "[a-z]foo/**",
        ] {
            assert!(
                matches!(has_required_literal_char(ok), Ok(true)),
                "expected literal char in {ok}"
            );
        }
        for bad in [
            "*",
            "**",
            "**/*",
            "?",
            "[!z]/**",
            "[a-z]*/**",
            "[!]a]*/**",
            "[^]a]*/**",
            "[]a]*/**",
            ".*",
            "*.*",
            "*/",
        ] {
            assert!(
                matches!(has_required_literal_char(bad), Ok(false)),
                "expected rejected overbroad {bad}"
            );
        }
        for posix in ["[[:print:]a]*", "[[:graph:]a]*/**", "[a[:print:]]*"] {
            assert!(
                has_required_literal_char(posix).is_err(),
                "expected POSIX class rejection for {posix}"
            );
        }
    }

    #[test]
    fn normalization_handles_backslash_dot_and_trailing_slash() -> Result<(), String> {
        assert_eq!(
            validate_and_normalize_entry("././dir\\sub/").map_err(|err| err.to_string())?,
            "dir/sub/**"
        );
        assert_eq!(
            validate_and_normalize_entry("Makefile").map_err(|err| err.to_string())?,
            "Makefile"
        );
        assert!(validate_and_normalize_entry("./").is_err());
        assert!(validate_and_normalize_entry("~user/Makefile").is_err());
        Ok(())
    }
}
