//! Native `CODEOWNERS` (GitHub, Forgejo, `GitVerse`), `REVIEW.md`, `AGENTS.md`,
//! `--codeowners` validation, `remote.origin.url` hint parsing, and `--merge-governance`.

use std::fmt::Write as _;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use crate::audit::state_dir::verify_no_symlink_ancestors;
use crate::onboarding::{inspect, workspace};
use crate::policy::Forge;

const HASH_BEGIN: &str = "# BEGIN quality-gate";
const HASH_END: &str = "# END quality-gate";
const MD_BEGIN: &str = "<!-- BEGIN quality-gate -->";
const MD_END: &str = "<!-- END quality-gate -->";
pub(crate) const PLACEHOLDER_OWNER: &str = "@CHANGE-ME-OWNER";

/// Planned file write for a governance document (`CODEOWNERS`, `REVIEW.md`, `AGENTS.md`).
#[derive(Debug, Clone)]
pub(crate) struct GovernancePlan {
    pub(crate) rel_path: String,
    pub(crate) content: Option<Vec<u8>>,
    pub(crate) existed: bool,
}

/// Parses and validates a CSV list of `--codeowners` tokens (`@user`, `@org/team`, or `user@domain`).
///
/// # Errors
///
/// Returns an error if the CSV is empty, contains empty segments, whitespace, control characters,
/// globs (`*`, `?`), comments (`#`), or malformed handle/email tokens.
pub fn parse_codeowners_csv(raw: &str) -> Result<Vec<String>, String> {
    if raw.is_empty() {
        return Err("--codeowners must not be empty (fail-closed)".to_owned());
    }
    let mut owners = Vec::new();
    for seg in raw.split(',') {
        validate_codeowner_token(seg)?;
        if !owners.iter().any(|existing: &String| existing == seg) {
            owners.push(seg.to_owned());
        }
    }
    if owners.is_empty() {
        return Err("--codeowners must contain at least one owner (fail-closed)".to_owned());
    }
    Ok(owners)
}

fn validate_codeowner_token(token: &str) -> Result<(), String> {
    if token.is_empty() {
        return Err("--codeowners contains an empty segment (fail-closed)".to_owned());
    }
    if token
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control() || matches!(ch, '#' | '*' | '?' | '\\'))
    {
        return Err(format!(
            "invalid --codeowners token '{token}': contains forbidden whitespace, control, or glob/comment characters (fail-closed)"
        ));
    }
    if let Some(rest) = token.strip_prefix('@') {
        return validate_handle_body(token, rest);
    }
    validate_email_token(token)
}

fn validate_handle_body(full: &str, body: &str) -> Result<(), String> {
    if body.is_empty() || body.contains('@') {
        return Err(format!(
            "invalid --codeowners handle '{full}' (fail-closed)"
        ));
    }
    let parts: Vec<&str> = body.split('/').collect();
    if parts.is_empty() || parts.len() > 2 {
        return Err(format!(
            "invalid --codeowners handle '{full}': expected @user or @org/team (fail-closed)"
        ));
    }
    for part in parts {
        if !is_valid_ident_segment(part) {
            return Err(format!(
                "invalid --codeowners handle segment in '{full}' (fail-closed)"
            ));
        }
    }
    Ok(())
}

fn validate_email_token(token: &str) -> Result<(), String> {
    let mut parts = token.split('@');
    let (Some(local), Some(domain), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(format!(
            "invalid --codeowners token '{token}': expected @user, @org/team, or user@domain (fail-closed)"
        ));
    };
    if local.is_empty()
        || !local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-'))
    {
        return Err(format!(
            "invalid --codeowners email local part in '{token}' (fail-closed)"
        ));
    }
    if domain.is_empty()
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
    {
        return Err(format!(
            "invalid --codeowners email domain in '{token}' (fail-closed)"
        ));
    }
    for label in domain.split('.') {
        if label.is_empty()
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(format!(
                "invalid --codeowners email domain label in '{token}' (fail-closed)"
            ));
        }
    }
    Ok(())
}

fn is_valid_ident_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg != "."
        && seg != ".."
        && !seg.starts_with('-')
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Strictly parses the repository owner segment from a Git `remote.origin.url`.
///
/// Accepts `ssh://[user@]host[:port]/owner/repo(.git)`, `https?://[user@]host[:port]/owner/repo(.git)`
/// (rejecting `:password@`, `?query`, `#fragment`), and SCP-style `user@host:owner/repo(.git)`
/// (rejecting `file://`, local paths, and ambiguous `host:port/...` without `user@`/`ssh://`).
#[must_use]
pub fn parse_origin_owner(remote_url: &str) -> Option<String> {
    let trimmed = remote_url.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || matches!(ch, '?' | '#'))
    {
        return None;
    }

    let path = if let Some(rest) = trimmed
        .strip_prefix("ssh://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .or_else(|| trimmed.strip_prefix("http://"))
    {
        extract_url_path(rest)?
    } else if trimmed.contains("://") {
        // Reject file:// and any other unsupported scheme.
        return None;
    } else {
        extract_scp_path(trimmed)?
    };

    extract_owner_from_two_segment_path(path)
}

fn extract_url_path(rest: &str) -> Option<&str> {
    let (authority, path) = rest.split_once('/')?;
    if authority.is_empty() {
        return None;
    }
    let host_port = if let Some((userinfo, hp)) = authority.rsplit_once('@') {
        if userinfo.is_empty() || userinfo.contains(':') {
            return None;
        }
        hp
    } else {
        authority
    };
    let host = if let Some((h, port)) = host_port.split_once(':') {
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        h
    } else {
        host_port
    };
    if host.is_empty() {
        return None;
    }
    Some(path)
}

fn extract_scp_path(remote: &str) -> Option<&str> {
    let (left, path) = remote.split_once(':')?;
    let (user, host) = left.split_once('@')?;
    if user.is_empty()
        || host.is_empty()
        || user.contains('/')
        || host.contains('/')
        || host.contains('@')
        || path.starts_with('/')
    {
        return None;
    }
    Some(path)
}

fn extract_owner_from_two_segment_path(raw_path: &str) -> Option<String> {
    let without_git = raw_path.strip_suffix(".git").unwrap_or(raw_path);
    if without_git.is_empty() || without_git.starts_with('/') || without_git.ends_with('/') {
        return None;
    }
    let mut segs = without_git.split('/');
    let (Some(owner), Some(repo), None) = (segs.next(), segs.next(), segs.next()) else {
        return None;
    };
    if is_valid_ident_segment(owner) && is_valid_ident_segment(repo) {
        Some(owner.to_owned())
    } else {
        None
    }
}

/// Resolves the target `CODEOWNERS` path for `forge`, preserving existing root or `docs/CODEOWNERS`
/// on GitHub so `.github/CODEOWNERS` does not silently shadow it.
pub(crate) fn resolve_codeowners_path(repo_root: &Path, forge: Forge) -> &'static str {
    match forge {
        Forge::Github => {
            if path_exists_no_follow(&repo_root.join(".github/CODEOWNERS")) {
                ".github/CODEOWNERS"
            } else if path_exists_no_follow(&repo_root.join("CODEOWNERS")) {
                "CODEOWNERS"
            } else if path_exists_no_follow(&repo_root.join("docs/CODEOWNERS")) {
                "docs/CODEOWNERS"
            } else {
                ".github/CODEOWNERS"
            }
        }
        Forge::Forgejo => ".forgejo/CODEOWNERS",
        Forge::Gitverse => ".gitverse/CODEOWNERS",
    }
}

pub(crate) fn path_exists_no_follow(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(err) => err.kind() != ErrorKind::NotFound,
    }
}

/// Validates existing governance files (including markers and symlink safety) and plans writes.
pub(crate) fn prepare_governance_plans(
    repo_root: &Path,
    forge: Forge,
    has_ui: bool,
    owners: Option<&[String]>,
    merge_governance: bool,
) -> Result<Vec<GovernancePlan>, String> {
    let co_path = resolve_codeowners_path(repo_root, forge);
    let existing_co_owners = if owners.is_none() {
        extract_existing_managed_codeowners(repo_root, co_path)?
    } else {
        None
    };

    let (owner_expr, origin_hint) = if let Some(list) = owners {
        (list.join(" "), None)
    } else if let Some(preserved_owners) = existing_co_owners {
        (preserved_owners, None)
    } else {
        let hint = inspect::read_origin_url(repo_root).and_then(|url| parse_origin_owner(&url));
        (PLACEHOLDER_OWNER.to_owned(), hint)
    };

    let co_block = render_codeowners_block(forge, &owner_expr, origin_hint.as_deref());
    let review_block = render_review_md_block(has_ui);
    let agents_block = render_agents_md_block();

    let plans = vec![
        plan_managed_file(
            repo_root,
            co_path,
            HASH_BEGIN,
            HASH_END,
            &co_block,
            merge_governance,
        )?,
        plan_managed_file(
            repo_root,
            "REVIEW.md",
            MD_BEGIN,
            MD_END,
            &review_block,
            merge_governance,
        )?,
        plan_managed_file(
            repo_root,
            "AGENTS.md",
            MD_BEGIN,
            MD_END,
            &agents_block,
            merge_governance,
        )?,
    ];
    Ok(plans)
}

fn extract_existing_managed_codeowners(
    repo_root: &Path,
    rel_path: &str,
) -> Result<Option<String>, String> {
    let target = repo_root.join(rel_path);
    verify_no_symlink_ancestors(repo_root, &target)?;
    match fs::symlink_metadata(&target) {
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("failed to stat '{rel_path}' (fail-closed): {err}")),
        Ok(_) => {}
    }
    let existing = workspace::read_repo_file_utf8(repo_root, Path::new(rel_path))?;
    let lines: Vec<&str> = existing.lines().collect();
    let (mut begins, mut ends) = (Vec::new(), Vec::new());
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed == HASH_BEGIN {
            begins.push(idx);
        } else if trimmed == HASH_END {
            ends.push(idx);
        }
    }
    let ([b], [e]) = (begins.as_slice(), ends.as_slice()) else {
        return Ok(None);
    };
    if b >= e {
        return Ok(None);
    }
    for line in &lines[(b + 1)..*e] {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let _pattern = parts.next();
        let owners: Vec<&str> = parts.take_while(|tok| !tok.starts_with('#')).collect();
        if !owners.is_empty() {
            let expr = owners.join(" ");
            if expr == PLACEHOLDER_OWNER {
                return Ok(None);
            }
            for owner in &owners {
                validate_codeowner_token(owner)?;
            }
            return Ok(Some(expr));
        }
    }
    Ok(None)
}

fn plan_managed_file(
    repo_root: &Path,
    rel_path: &str,
    begin_marker: &str,
    end_marker: &str,
    block: &str,
    merge_governance: bool,
) -> Result<GovernancePlan, String> {
    let target = repo_root.join(rel_path);
    verify_no_symlink_ancestors(repo_root, &target)?;

    match fs::symlink_metadata(&target) {
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(GovernancePlan {
            rel_path: rel_path.to_owned(),
            content: Some(block.as_bytes().to_vec()),
            existed: false,
        }),
        Ok(_) => {
            let existing = workspace::read_repo_file_utf8(repo_root, Path::new(rel_path))?;
            let merged = merge_managed_block(
                rel_path,
                &existing,
                begin_marker,
                end_marker,
                block,
                merge_governance,
            )?;
            let content = merged
                .filter(|next| next != &existing)
                .map(String::into_bytes);
            Ok(GovernancePlan {
                rel_path: rel_path.to_owned(),
                content,
                existed: true,
            })
        }
        Err(err) => Err(format!("failed to stat '{rel_path}' (fail-closed): {err}")),
    }
}

fn merge_managed_block(
    rel_path: &str,
    existing: &str,
    begin_marker: &str,
    end_marker: &str,
    block: &str,
    merge_governance: bool,
) -> Result<Option<String>, String> {
    let lines: Vec<&str> = existing.lines().collect();
    let mut begin_indices = Vec::new();
    let mut end_indices = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed == begin_marker {
            begin_indices.push(idx);
        } else if trimmed == end_marker {
            end_indices.push(idx);
        }
    }

    match (begin_indices.as_slice(), end_indices.as_slice()) {
        ([], []) => {
            if !merge_governance {
                return Ok(None);
            }
            let mut out = existing.to_owned();
            if !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
            }
            if !out.is_empty() && !out.ends_with("\n\n") {
                out.push('\n');
            }
            out.push_str(block);
            Ok(Some(out))
        }
        ([b], [e]) if b < e => {
            let mut out = String::new();
            for line in &lines[..*b] {
                out.push_str(line);
                out.push('\n');
            }
            out.push_str(block);
            for line in &lines[(*e + 1)..] {
                out.push_str(line);
                out.push('\n');
            }
            Ok(Some(out))
        }
        _ => Err(format!(
            "malformed, unpaired, reversed, or duplicate quality-gate markers in '{rel_path}' (fail-closed)"
        )),
    }
}

fn render_codeowners_block(forge: Forge, owner: &str, origin_hint: Option<&str>) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{HASH_BEGIN}");
    if let Some(hint) = origin_hint {
        let _ = writeln!(
            out,
            "# Hint from origin: @{hint} (re-run: quality-guard init --codeowners @{hint})"
        );
    }
    let patterns: &[&str] = match forge {
        Forge::Github => GITHUB_CODEOWNERS_PATTERNS,
        Forge::Forgejo => FORGEJO_CODEOWNERS_PATTERNS,
        Forge::Gitverse => GITVERSE_CODEOWNERS_PATTERNS,
    };
    for pat in patterns {
        let _ = writeln!(out, "{pat} {owner}");
    }
    let _ = writeln!(out, "{HASH_END}");
    out
}

const GITHUB_CODEOWNERS_PATTERNS: &[&str] = &[
    "/.github/",
    "/.quality-gate.json",
    "/.quality-gate/",
    "/scripts/check*.sh",
    "/scripts/install.sh",
    "**/Makefile",
    "**/GNUmakefile",
    "**/justfile",
    "**/.justfile",
    "**/Taskfile*",
    "**/prek.toml",
    "**/lefthook*",
    "**/.pre-commit-config.yaml",
    "**/.gitleaks.toml",
    "**/CLAUDE.md",
    "**/GEMINI.md",
    "**/SKILL.md",
    "**/build.gradle*",
    "**/gradle.properties",
    "**/detekt*.yml",
    "**/detekt*.yaml",
    "**/checkstyle*.xml",
    "**/pmd*.xml",
    "**/spotbugs*.xml",
    "/.agents/",
    "/.claude/",
    "/.opencode/",
    "/.githooks/",
    "**/REVIEW.md",
    "**/AGENTS.md",
    "**/CODEOWNERS",
    "**/clippy.toml",
    "**/deny.toml",
    "**/ruff.toml",
    "**/.ruff.toml",
    "**/.golangci.yml",
    "**/.golangci.yaml",
    "**/biome.json",
    "**/biome.jsonc",
    "**/eslint.config.*",
    "**/.eslintrc*",
    "**/tsconfig*.json",
    "**/Directory.Build.props",
    "**/Directory.Build.targets",
    "**/Directory.Packages.props",
];

const FORGEJO_CODEOWNERS_PATTERNS: &[&str] = &[
    r"^\.forgejo/",
    r"^\.quality-gate\.json$",
    r"^\.quality-gate/",
    r"(^|/)scripts/check[^/]*\.sh$",
    r"(^|/)scripts/install\.sh$",
    r"(^|/)Makefile$",
    r"(^|/)GNUmakefile$",
    r"(^|/)justfile$",
    r"(^|/)\.justfile$",
    r"(^|/)Taskfile[^/]*$",
    r"(^|/)prek\.toml$",
    r"(^|/)lefthook[^/]*$",
    r"(^|/)\.pre-commit-config\.yaml$",
    r"(^|/)\.gitleaks\.toml$",
    r"(^|/)CLAUDE\.md$",
    r"(^|/)GEMINI\.md$",
    r"(^|/)SKILL\.md$",
    r"(^|/)build\.gradle(\.kts)?$",
    r"(^|/)gradle\.properties$",
    r"(^|/)detekt[^/]*\.ya?ml$",
    r"(^|/)checkstyle[^/]*\.xml$",
    r"(^|/)pmd[^/]*\.xml$",
    r"(^|/)spotbugs[^/]*\.xml$",
    r"^\.agents/",
    r"^\.claude/",
    r"^\.opencode/",
    r"^\.githooks/",
    r"(^|/)REVIEW\.md$",
    r"(^|/)AGENTS\.md$",
    r"(^|/)CODEOWNERS$",
    r"(^|/)clippy\.toml$",
    r"(^|/)deny\.toml$",
    r"(^|/)\.?ruff\.toml$",
    r"(^|/)\.golangci\.ya?ml$",
    r"(^|/)biome\.jsonc?$",
    r"(^|/)eslint\.config\.[^/]+$",
    r"(^|/)\.eslintrc[^/]*$",
    r"(^|/)tsconfig[^/]*\.json$",
    r"(^|/)Directory\.Build\.(props|targets)$",
    r"(^|/)Directory\.Packages\.props$",
];

const GITVERSE_CODEOWNERS_PATTERNS: &[&str] = &[
    ".gitverse/",
    ".quality-gate.json",
    ".quality-gate/",
    "scripts/check*.sh",
    "scripts/install.sh",
    "Makefile",
    "GNUmakefile",
    "justfile",
    ".justfile",
    "Taskfile*",
    "prek.toml",
    "lefthook*",
    ".pre-commit-config.yaml",
    ".gitleaks.toml",
    "CLAUDE.md",
    "GEMINI.md",
    "SKILL.md",
    "build.gradle*",
    "gradle.properties",
    "detekt*.yml",
    "detekt*.yaml",
    "checkstyle*.xml",
    "pmd*.xml",
    "spotbugs*.xml",
    ".agents/",
    ".claude/",
    ".opencode/",
    ".githooks/",
    "REVIEW.md",
    "AGENTS.md",
    "CODEOWNERS",
    "clippy.toml",
    "deny.toml",
    "ruff.toml",
    ".ruff.toml",
    ".golangci.yml",
    ".golangci.yaml",
    "biome.json",
    "biome.jsonc",
    "eslint.config.*",
    ".eslintrc*",
    "tsconfig*.json",
    "Directory.Build.props",
    "Directory.Build.targets",
    "Directory.Packages.props",
];

fn render_review_md_block(has_ui: bool) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{MD_BEGIN}");
    out.push_str(
        "## Quality Gate Review Rules\n\n\
         - Cite concrete locations using `file:line` for every finding.\n\
         - Cap style/minor nits at `Nit <= 5` per review; focus on correctness and architecture.\n\n\
         ### Level 4 Semantic Anti-Slop Gates\n\n\
         1. **Architectural drift & false abstractions**: reject speculative wrappers, pass-through layers, and cross-boundary leaks.\n\
         2. **Duplication & bloat**: flag copy-pasted logic and dead helpers instead of clean reuse.\n\
         3. **Contract bypasses & error suppression**: reject silent fallbacks, broad catch-all blocks, or unapproved lint suppressions.\n\
         4. **Test tampering**: block skipped, focused, weakened, or tautological tests.\n\
         5. **Excessive complexity & size**: keep functions and modules cohesive and within repository complexity/length limits.\n",
    );
    if has_ui {
        out.push_str(
            "\n### ui-design\n\n\
             - Verify accessibility compliance against WCAG 2.2 AA (contrast, keyboard navigation, semantics).\n\
             - Reuse established design tokens instead of ad-hoc magic colors, spacing, or typography values.\n",
        );
    }
    let _ = writeln!(out, "{MD_END}");
    out
}

fn render_agents_md_block() -> String {
    format!(
        "{MD_BEGIN}\n\
         ## Quality Gate Instructions\n\n\
         - Run `./scripts/check.sh` before claiming work is complete.\n\
         - Never weaken `.quality-gate.json`, linter/typechecker configs, hooks, or tests.\n\
         - Follow the semantic review criteria in `REVIEW.md` before finishing changes.\n\
         {MD_END}\n"
    )
}
