//! Path protection and self-protection guard (Level 1 + Level 2 + anti-escape).

mod ancestors;
mod hardlinks;
mod resolve;

use std::fs::{self, File};
use std::io::{ErrorKind, Read as _};
use std::path::{Path, PathBuf};

use globset::GlobSet;

use crate::policy::{PolicyEngine, PolicyError, build_glob_set};
use crate::{Decision, DecisionKind};

pub use resolve::{ResolvedPath, normalize_separators, resolve_path};

use ancestors::{check_destructive_ancestors, is_ancestor_of_any_pattern};
use hardlinks::check_hardlinks;
#[cfg(unix)]
use resolve::resolve_path_literal;
use resolve::{lexical_normalize, path_to_normalized_string, resolve_best_effort};

const MAX_GITDIR_FILE_BYTES: u64 = 64 * 1024;

/// Kind of filesystem operation being evaluated by the path guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathOp {
    /// Creating or modifying a file's contents.
    Write,
    /// Deleting, moving/renaming, or changing permissions on a file or directory.
    DestructiveOrMove,
}

/// Supported mixed manifest types whose protected sections are guarded by `manifests.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MixedManifestKind {
    CargoToml,
    PyprojectToml,
    PackageJson,
}

/// Repository and working directory context for path evaluation.
#[derive(Debug, Clone, Copy)]
pub struct PathContext<'a> {
    pub repo_root: &'a Path,
    pub cwd: Option<&'a Path>,
}

impl<'a> PathContext<'a> {
    /// Creates a new [`PathContext`].
    #[must_use]
    pub const fn new(repo_root: &'a Path, cwd: Option<&'a Path>) -> Self {
        Self { repo_root, cwd }
    }

    /// Returns the effective working directory (`cwd` when provided, otherwise `repo_root`).
    #[must_use]
    pub const fn effective_cwd(&self) -> &'a Path {
        match self.cwd {
            Some(cwd) => cwd,
            None => self.repo_root,
        }
    }
}

/// Classifies a path string as a mixed manifest (`**/Cargo.toml`, `**/pyproject.toml`,
/// `**/package.json`, case-insensitive with `\` normalized to `/`).
#[must_use]
pub fn classify_mixed_manifest(path: &str) -> Option<MixedManifestKind> {
    let normalized = normalize_separators(path);
    let file_name = normalized.rsplit('/').next()?;
    if file_name.eq_ignore_ascii_case("Cargo.toml") {
        Some(MixedManifestKind::CargoToml)
    } else if file_name.eq_ignore_ascii_case("pyproject.toml") {
        Some(MixedManifestKind::PyprojectToml)
    } else if file_name.eq_ignore_ascii_case("package.json") {
        Some(MixedManifestKind::PackageJson)
    } else {
        None
    }
}

/// Evaluates a filesystem path operation against Level 1 self-protection, Level 2 protected
/// globs, parent directory protection (`DestructiveOrMove`), and Unix hardlink aliasing.
#[must_use]
pub fn check_path(
    target: &Path,
    op: PathOp,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> Decision {
    match check_path_inner(target, op, ctx, engine) {
        Ok(decision) => decision,
        Err(err) => err.to_decision(),
    }
}

fn check_path_inner(
    target: &Path,
    op: PathOp,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> Result<Decision, PolicyError> {
    validate_env_roots(engine)?;

    let git_dirs = discover_git_dirs(ctx.repo_root)?;
    let foreign_source_roots = collect_foreign_source_roots(ctx, engine)?;
    let extra_globs = compile_extra_globs(engine)?;

    let resolved = resolve_path(target, ctx)?;
    let mut verdict = check_resolved_path(
        &resolved,
        op,
        ctx,
        &git_dirs,
        &foreign_source_roots,
        extra_globs.as_ref(),
        engine,
    )?;
    if verdict.kind() == DecisionKind::Deny {
        return Ok(verdict);
    }

    #[cfg(unix)]
    if target.to_str().is_some_and(|s| s.contains('\\')) {
        let literal = resolve_path_literal(target, ctx)?;
        let literal_verdict = check_resolved_path(
            &literal,
            op,
            ctx,
            &git_dirs,
            &foreign_source_roots,
            extra_globs.as_ref(),
            engine,
        )?;
        verdict = strictest(verdict, literal_verdict);
    }

    Ok(verdict)
}

fn check_resolved_path(
    resolved: &ResolvedPath,
    op: PathOp,
    ctx: PathContext<'_>,
    git_dirs: &[PathBuf],
    foreign_source_roots: &[PathBuf],
    extra_globs: Option<&GlobSet>,
    engine: &PolicyEngine,
) -> Result<Decision, PolicyError> {
    let level1 = check_level1(resolved, op, git_dirs, foreign_source_roots, engine)?;
    if level1.kind() == DecisionKind::Deny {
        return Ok(level1);
    }

    let mut verdict = check_level2(resolved, extra_globs, engine);
    if verdict.kind() == DecisionKind::Deny {
        return Ok(verdict);
    }

    if op == PathOp::DestructiveOrMove {
        let ancestor_verdict =
            check_destructive_ancestors(resolved, ctx.repo_root, extra_globs, engine)?;
        verdict = strictest(verdict, ancestor_verdict);
        if verdict.kind() == DecisionKind::Deny {
            return Ok(verdict);
        }
    }

    let hardlink_verdict = check_hardlinks(
        resolved,
        ctx,
        git_dirs,
        foreign_source_roots,
        extra_globs,
        engine,
    )?;
    Ok(strictest(verdict, hardlink_verdict))
}

fn validate_env_roots(engine: &PolicyEngine) -> Result<(), PolicyError> {
    let env = engine.env();
    if env.home_dirs.is_empty() {
        return Err(PolicyError::new(
            "cannot determine user home directory for global self-protection (fail-closed)",
        ));
    }
    for home in &env.home_dirs {
        if home.as_os_str().is_empty() || !home.is_absolute() {
            return Err(PolicyError::new(format!(
                "invalid home directory '{}' (fail-closed)",
                home.display()
            )));
        }
    }
    for root in &env.source_roots {
        validate_source_root(root)?;
    }
    Ok(())
}

fn validate_source_root(root: &Path) -> Result<(), PolicyError> {
    if root.as_os_str().is_empty() {
        return Err(PolicyError::new(
            "empty QUALITY_GUARD_SOURCE_ROOT entry (fail-closed)",
        ));
    }
    let Some(text) = root.to_str() else {
        return Err(PolicyError::new(
            "non-UTF-8 QUALITY_GUARD_SOURCE_ROOT entry (fail-closed)",
        ));
    };
    if text.trim().is_empty() || text.contains('\0') || !root.is_absolute() {
        return Err(PolicyError::new(format!(
            "invalid QUALITY_GUARD_SOURCE_ROOT '{text}': must be an absolute path (fail-closed)"
        )));
    }
    Ok(())
}

fn compile_extra_globs(engine: &PolicyEngine) -> Result<Option<GlobSet>, PolicyError> {
    if !engine.is_level2_active() {
        return Ok(None);
    }
    let Some(project) = engine.project() else {
        return Ok(None);
    };
    if project.protect.extra_globs.is_empty() {
        return Ok(None);
    }
    build_glob_set(&project.protect.extra_globs).map(Some)
}

fn check_level1(
    resolved: &ResolvedPath,
    op: PathOp,
    git_dirs: &[PathBuf],
    foreign_source_roots: &[PathBuf],
    engine: &PolicyEngine,
) -> Result<Decision, PolicyError> {
    let global = check_global_level1(resolved, op, engine)?;
    if global.kind() == DecisionKind::Deny {
        return Ok(global);
    }

    let source = check_source_roots_level1(resolved, op, foreign_source_roots);
    if source.kind() == DecisionKind::Deny {
        return Ok(source);
    }

    let git = check_git_dirs_level1(resolved, op, git_dirs);
    if git.kind() == DecisionKind::Deny {
        return Ok(git);
    }

    Ok(check_project_level1(resolved, engine))
}

fn check_global_level1(
    resolved: &ResolvedPath,
    op: PathOp,
    engine: &PolicyEngine,
) -> Result<Decision, PolicyError> {
    let embedded = engine.embedded();
    let env = engine.env();

    for abs_raw in &embedded.hard_invariants.global_absolute_paths {
        let abs = Path::new(abs_raw);
        let abs_canon = resolve_best_effort(abs)?;
        if matches_path_or_ancestor(resolved, op, &[abs, &abs_canon]) {
            return Ok(Decision::deny(format!(
                "modification of Level 1 global protected path '{abs_raw}' is denied"
            )));
        }
    }

    if let Some(exe) = &env.current_exe {
        let exe_lex = lexical_normalize(exe);
        let exe_canon = resolve_best_effort(exe)?;
        if matches_path_or_ancestor(resolved, op, &[&exe_lex, &exe_canon]) {
            return Ok(Decision::deny(
                "modification of quality-guard executable is denied (Level 1)",
            ));
        }
    }

    check_home_globs_level1(resolved, op, engine)
}

fn check_home_globs_level1(
    resolved: &ResolvedPath,
    op: PathOp,
    engine: &PolicyEngine,
) -> Result<Decision, PolicyError> {
    let embedded = engine.embedded();
    let home_set = embedded.global_home_globs_set();

    for home in &engine.env().home_dirs {
        let home_lex = lexical_normalize(home);
        let home_canon = resolve_best_effort(home)?;

        for candidate in [&resolved.lexical, &resolved.canonical] {
            if op == PathOp::DestructiveOrMove
                && (home_lex.starts_with(candidate) || home_canon.starts_with(candidate))
            {
                return Ok(Decision::deny(
                    "destructive/move operation on user home directory is denied (Level 1)",
                ));
            }
            for base in [&home_lex, &home_canon] {
                if let Ok(rel) = candidate.strip_prefix(base) {
                    let rel_str = path_to_normalized_string(rel);
                    if home_set.is_match(&rel_str) {
                        return Ok(Decision::deny(format!(
                            "modification of Level 1 global protected path '~/{rel_str}' is denied"
                        )));
                    }
                    if op == PathOp::DestructiveOrMove
                        && is_ancestor_of_any_pattern(
                            &rel_str,
                            &embedded.hard_invariants.global_home_globs,
                        )
                    {
                        return Ok(Decision::deny(format!(
                            "destructive/move operation on Level 1 home ancestor '~/{rel_str}' is denied"
                        )));
                    }
                }
            }
        }
    }
    Ok(Decision::allow())
}

fn check_source_roots_level1(
    resolved: &ResolvedPath,
    op: PathOp,
    foreign_source_roots: &[PathBuf],
) -> Decision {
    for root in foreign_source_roots {
        for candidate in [&resolved.lexical, &resolved.canonical] {
            if candidate.starts_with(root) {
                return Decision::deny(format!(
                    "modification of agent-quality-gate source root '{}' from foreign workspace is denied (Level 1)",
                    root.display()
                ));
            }
            if op == PathOp::DestructiveOrMove && root.starts_with(candidate) {
                return Decision::deny(format!(
                    "destructive/move operation on ancestor of agent-quality-gate source root '{}' is denied (Level 1)",
                    root.display()
                ));
            }
        }
    }
    Decision::allow()
}

fn check_git_dirs_level1(resolved: &ResolvedPath, op: PathOp, git_dirs: &[PathBuf]) -> Decision {
    for git_dir in git_dirs {
        for candidate in [&resolved.lexical, &resolved.canonical] {
            if candidate.starts_with(git_dir) {
                return Decision::deny(format!(
                    "modification of git metadata directory '{}' is denied (Level 1)",
                    git_dir.display()
                ));
            }
            if op == PathOp::DestructiveOrMove && git_dir.starts_with(candidate) {
                return Decision::deny(format!(
                    "destructive/move operation on ancestor of git metadata directory '{}' is denied (Level 1)",
                    git_dir.display()
                ));
            }
        }
    }
    Decision::allow()
}

fn check_project_level1(resolved: &ResolvedPath, engine: &PolicyEngine) -> Decision {
    let self_set = engine.embedded().project_self_protection_set();
    for rel in [
        resolved.repo_rel_lexical.as_deref(),
        resolved.repo_rel_canonical.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if self_set.is_match(rel) {
            return Decision::deny(format!(
                "modification of Level 1 self-protected project path '{rel}' is denied"
            ));
        }
    }

    // Also match outside-repo absolute paths against project self-protection globs
    // (e.g. targeting another repository's `.git/hooks/*` or `.quality-gate.json`).
    for candidate in [&resolved.lexical, &resolved.canonical] {
        let norm = path_to_normalized_string(candidate);
        let trimmed = norm.trim_start_matches('/');
        if !trimmed.is_empty() && self_set.is_match(trimmed) {
            return Decision::deny(format!(
                "modification of Level 1 self-protected path '{}' is denied",
                candidate.display()
            ));
        }
    }
    Decision::allow()
}

fn check_level2(
    resolved: &ResolvedPath,
    extra_globs: Option<&GlobSet>,
    engine: &PolicyEngine,
) -> Decision {
    if !engine.is_level2_active() {
        return Decision::allow();
    }

    let protected_set = engine.embedded().protected_globs_set();
    for rel in [
        resolved.repo_rel_lexical.as_deref(),
        resolved.repo_rel_canonical.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if protected_set.is_match(rel) {
            return engine.level2_decision(format!(
                "modification of Level 2 protected config '{rel}' requires approval"
            ));
        }
        if extra_globs.is_some_and(|set| set.is_match(rel)) {
            return engine.level2_decision(format!(
                "modification of protect.extra_globs path '{rel}' requires approval"
            ));
        }
    }
    Decision::allow()
}

fn collect_foreign_source_roots(
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> Result<Vec<PathBuf>, PolicyError> {
    let repo_lex = lexical_normalize(ctx.repo_root);
    let repo_canon = resolve_best_effort(ctx.repo_root)?;
    let cwd_lex = lexical_normalize(ctx.effective_cwd());
    let cwd_canon = resolve_best_effort(ctx.effective_cwd())?;

    let mut all_roots = engine.env().source_roots.clone();
    if let Some(compiled) = option_env!("CARGO_MANIFEST_DIR")
        && !compiled.trim().is_empty()
    {
        let compiled_path = PathBuf::from(compiled);
        if !all_roots.contains(&compiled_path) {
            all_roots.push(compiled_path);
        }
    }

    let mut foreign = Vec::new();
    for root in all_roots {
        let root_lex = lexical_normalize(&root);
        let root_canon = resolve_best_effort(&root)?;

        let repo_inside = repo_lex.starts_with(&root_lex)
            || repo_canon.starts_with(&root_canon)
            || repo_canon.starts_with(&root_lex);
        let cwd_inside = cwd_lex.starts_with(&root_lex)
            || cwd_canon.starts_with(&root_canon)
            || cwd_canon.starts_with(&root_lex);

        if !(repo_inside && cwd_inside) {
            push_unique(&mut foreign, root_lex);
            push_unique(&mut foreign, root_canon);
        }
    }
    Ok(foreign)
}

fn discover_git_dirs(repo_root: &Path) -> Result<Vec<PathBuf>, PolicyError> {
    let dot_git = repo_root.join(".git");
    let link_meta = match fs::symlink_metadata(&dot_git) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(PolicyError::new(format!(
                "cannot inspect '{}' (fail-closed): {err}",
                dot_git.display()
            )));
        }
    };
    let is_symlink = link_meta.file_type().is_symlink();
    let meta = if is_symlink {
        fs::metadata(&dot_git).map_err(|err| {
            PolicyError::new(format!(
                "broken or inaccessible .git symlink '{}' (fail-closed): {err}",
                dot_git.display()
            ))
        })?
    } else {
        link_meta
    };

    let mut dirs = Vec::new();
    if meta.file_type().is_file() {
        let content = read_small_text(&dot_git)?;
        let Some(raw_gitdir) = parse_gitdir_pointer(&content) else {
            return Err(PolicyError::new(format!(
                "malformed .git file '{}': missing 'gitdir:' pointer (fail-closed)",
                dot_git.display()
            )));
        };
        let anchored = anchor_relative(repo_root, Path::new(raw_gitdir));
        let lex = lexical_normalize(&anchored);
        let canon = resolve_best_effort(&anchored)?;
        push_unique(&mut dirs, lex);
        push_unique(&mut dirs, canon.clone());
        collect_commondir(&canon, &mut dirs)?;
    } else if meta.file_type().is_dir() {
        let canon = resolve_best_effort(&dot_git)?;
        if is_symlink {
            let raw_target = fs::read_link(&dot_git).map_err(|err| {
                PolicyError::new(format!(
                    "failed to read .git symlink '{}' (fail-closed): {err}",
                    dot_git.display()
                ))
            })?;
            let anchored = anchor_relative(repo_root, &raw_target);
            push_unique(&mut dirs, lexical_normalize(&anchored));
            push_unique(&mut dirs, canon.clone());
        }
        collect_commondir(&canon, &mut dirs)?;
    }
    Ok(dirs)
}

fn collect_commondir(gitdir: &Path, out: &mut Vec<PathBuf>) -> Result<(), PolicyError> {
    let commondir_file = gitdir.join("commondir");
    let link_meta = match fs::symlink_metadata(&commondir_file) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(PolicyError::new(format!(
                "cannot inspect '{}' (fail-closed): {err}",
                commondir_file.display()
            )));
        }
    };
    let meta = if link_meta.file_type().is_symlink() {
        fs::metadata(&commondir_file).map_err(|err| {
            PolicyError::new(format!(
                "broken or inaccessible commondir symlink '{}' (fail-closed): {err}",
                commondir_file.display()
            ))
        })?
    } else {
        link_meta
    };
    if !meta.file_type().is_file() {
        return Err(PolicyError::new(format!(
            "git commondir '{}' is not a regular file (fail-closed)",
            commondir_file.display()
        )));
    }
    let content = read_small_text(&commondir_file)?;
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Err(PolicyError::new(format!(
            "empty git commondir '{}' (fail-closed)",
            commondir_file.display()
        )));
    }
    let anchored = anchor_relative(gitdir, Path::new(trimmed));
    let lex = lexical_normalize(&anchored);
    let canon = resolve_best_effort(&anchored)?;
    push_unique(out, lex);
    push_unique(out, canon);
    Ok(())
}

fn parse_gitdir_pointer(content: &str) -> Option<&str> {
    let line = content.lines().next()?.trim();
    let rest = line.strip_prefix("gitdir:")?.trim();
    if rest.is_empty() { None } else { Some(rest) }
}

fn read_small_text(path: &Path) -> Result<String, PolicyError> {
    let file = File::open(path).map_err(|err| {
        PolicyError::new(format!(
            "failed to open '{}' (fail-closed): {err}",
            path.display()
        ))
    })?;
    let mut buf = Vec::new();
    file.take(MAX_GITDIR_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|err| {
            PolicyError::new(format!(
                "failed to read '{}' (fail-closed): {err}",
                path.display()
            ))
        })?;
    if buf.len() as u64 > MAX_GITDIR_FILE_BYTES {
        return Err(PolicyError::new(format!(
            "git metadata pointer '{}' exceeds size limit (fail-closed)",
            path.display()
        )));
    }
    String::from_utf8(buf).map_err(|err| {
        PolicyError::new(format!(
            "git metadata pointer '{}' is not valid UTF-8 (fail-closed): {err}",
            path.display()
        ))
    })
}

fn anchor_relative(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

fn matches_path_or_ancestor(resolved: &ResolvedPath, op: PathOp, targets: &[&Path]) -> bool {
    for candidate in [&resolved.lexical, &resolved.canonical] {
        for target in targets {
            if candidate == target {
                return true;
            }
            if op == PathOp::DestructiveOrMove && target.starts_with(candidate) {
                return true;
            }
        }
    }
    false
}

fn push_unique(list: &mut Vec<PathBuf>, item: PathBuf) {
    if !list.contains(&item) {
        list.push(item);
    }
}

pub(super) const fn severity(kind: DecisionKind) -> u8 {
    match kind {
        DecisionKind::Allow => 0,
        DecisionKind::Ask => 1,
        DecisionKind::ForceAsk => 2,
        DecisionKind::Deny => 3,
    }
}

pub(super) fn strictest(a: Decision, b: Decision) -> Decision {
    if severity(b.kind()) > severity(a.kind()) {
        b
    } else {
        a
    }
}
