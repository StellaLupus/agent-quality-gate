//! Path protection and self-protection guard (Level 1 + Level 2 + anti-escape).

mod ancestors;
mod hardlinks;
mod resolve;

use std::collections::HashSet;
use std::fs;
use std::io::ErrorKind;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use globset::GlobSet;

use crate::policy::{PolicyEngine, PolicyError, build_glob_set, read_file_utf8_bounded};
use crate::{Decision, DecisionKind};

#[cfg(unix)]
pub(crate) use resolve::resolve_path_literal;
pub use resolve::{ResolvedPath, normalize_separators, resolve_path};

use ancestors::{check_destructive_ancestors, is_ancestor_of_any_pattern};
use hardlinks::check_hardlinks;
use resolve::{
    lexical_normalize, path_starts_with, path_to_normalized_string, paths_equal,
    resolve_best_effort, strip_path_prefix,
};

const MAX_GITDIR_FILE_BYTES: u64 = 64 * 1024;
pub(super) const MAX_HOME_SYMLINK_DIR_VISITS: usize = 64;
pub(super) const MAX_HOME_REGULAR_DIR_VISITS: usize = 4096;

#[cfg(unix)]
type HomeDirKey = (u64, u64);

#[cfg(not(unix))]
type HomeDirKey = PathBuf;

struct HomeScanCtx<'a> {
    resolved: &'a ResolvedPath,
    op: PathOp,
    home_set: &'a GlobSet,
    home_globs: &'a [String],
}

struct HomeScanState {
    visited_dirs: HashSet<HomeDirKey>,
    regular_dir_visits: usize,
    symlink_dir_visits: usize,
}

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
    DotnetProject,
    PomXml,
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
/// `**/package.json`, `**/*.csproj`, `**/*.fsproj`, `**/*.vbproj`, `**/pom.xml`,
/// case-insensitive with `\` normalized to `/`).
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
    } else if is_dotnet_project_filename(file_name) {
        Some(MixedManifestKind::DotnetProject)
    } else if file_name.eq_ignore_ascii_case("pom.xml") {
        Some(MixedManifestKind::PomXml)
    } else {
        None
    }
}

fn is_dotnet_project_filename(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    lower.ends_with(".csproj") || lower.ends_with(".fsproj") || lower.ends_with(".vbproj")
}

/// Structural protection tier for a repository-relative path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepoPathTier {
    /// Not matched by Level 1 self-protection or Level 2 protected rules.
    Clean,
    /// Matched by active Tier 1A/Tier 1B project self-protection (`Class B1`).
    SelfProtection,
    /// Matched by `quality_configs`, `protect.extra_globs`, or mixed manifests (`Class B2`).
    QualityConfig,
    /// Matched by `governance_files` (`Class B2`; allowed in interactive `PreToolUse`).
    GovernanceFile,
}

/// Classifies a repository-relative path purely against policy globs and mixed-manifest
/// rules without accessing the filesystem or `$HOME`.
///
/// Normalizes `\` to `/`, strips leading `./` prefixes and trailing `/` separators.
/// When `check_ancestors` is `true`, also classifies directory paths that are strict
/// ancestors of Level 1 or Level 2 protected patterns.
///
/// # Errors
///
/// Returns [`PolicyError`] if `protect.extra_globs` fails to compile.
pub fn classify_repo_rel_path(
    rel_path: &str,
    check_ancestors: bool,
    engine: &PolicyEngine,
) -> Result<RepoPathTier, PolicyError> {
    classify_repo_rel_path_with_manifests(rel_path, check_ancestors, true, engine)
}

/// Classifies a repository-relative path against Level 1 self-protection globs, Level 2
/// protected globs, `protect.extra_globs`, and optionally mixed-manifest filenames
/// (`include_mixed_manifests`).
///
/// When `include_mixed_manifests` is `false`, Level 1 self-protection, Level 2 protected
/// globs, and `protect.extra_globs` are still enforced (so mixed manifests located inside
/// L1/L2 directories or explicitly matched by `protect.extra_globs` keep their path tier),
/// and only the final `classify_mixed_manifest` fallback is omitted.
///
/// # Errors
///
/// Returns [`PolicyError`] if `protect.extra_globs` fails to compile.
pub fn classify_repo_rel_path_with_manifests(
    rel_path: &str,
    check_ancestors: bool,
    include_mixed_manifests: bool,
    engine: &PolicyEngine,
) -> Result<RepoPathTier, PolicyError> {
    let normalized = normalize_separators(rel_path);
    let mut trimmed = normalized.as_str();
    while let Some(rest) = trimmed.strip_prefix("./") {
        trimmed = rest;
    }
    trimmed = trimmed.trim_end_matches('/');
    if trimmed == "." {
        trimmed = "";
    }

    let embedded = engine.embedded();
    if !trimmed.is_empty()
        && engine
            .active_project_self_protection_set()
            .is_match(trimmed)
    {
        return Ok(RepoPathTier::SelfProtection);
    }
    if check_ancestors {
        let active_project_globs = engine.active_project_globs();
        if is_ancestor_of_any_pattern(trimmed, &active_project_globs) {
            return Ok(RepoPathTier::SelfProtection);
        }
    }

    if !engine.is_level2_active() {
        return Ok(RepoPathTier::Clean);
    }

    let extra_globs = compile_extra_globs(engine)?;
    let extra_match = extra_globs
        .as_ref()
        .is_some_and(|set| set.is_match(trimmed));
    if !trimmed.is_empty()
        && (embedded.quality_configs_set().is_match(trimmed)
            || extra_match
            || (include_mixed_manifests && classify_mixed_manifest(trimmed).is_some()))
    {
        return Ok(RepoPathTier::QualityConfig);
    }
    if check_ancestors {
        let extra_ancestor = engine
            .project()
            .is_some_and(|p| is_ancestor_of_any_pattern(trimmed, &p.protect.extra_globs));
        if extra_ancestor
            || is_ancestor_of_any_pattern(trimmed, &embedded.protected_globs.quality_configs)
        {
            return Ok(RepoPathTier::QualityConfig);
        }
    }
    if !trimmed.is_empty() && embedded.governance_files_set().is_match(trimmed) {
        return Ok(RepoPathTier::GovernanceFile);
    }
    if check_ancestors
        && is_ancestor_of_any_pattern(trimmed, &embedded.protected_globs.governance_files)
    {
        return Ok(RepoPathTier::GovernanceFile);
    }

    Ok(RepoPathTier::Clean)
}

#[derive(Debug, Clone, Copy)]
struct PathCheckOptions {
    include_global_absolute: bool,
    include_current_repo_source_roots: bool,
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
    check_path_with_options(
        target,
        op,
        ctx,
        engine,
        PathCheckOptions {
            include_global_absolute: true,
            include_current_repo_source_roots: false,
        },
    )
}

/// Evaluates a filesystem path against all Level 1 self-protection checks (including
/// `current_exe`, home globs and symlinked home prefixes, all `source_roots` including the
/// current repository, git metadata directories, project self-protection globs, destructive
/// ancestor checks, and Unix hardlinks), excluding direct matches of `global_absolute_paths`
/// (hardlink-alias checks against them are preserved).
#[must_use]
pub(crate) fn check_path_level1_excluding_global_absolute(
    target: &Path,
    op: PathOp,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> Decision {
    check_path_with_options(
        target,
        op,
        ctx,
        engine,
        PathCheckOptions {
            include_global_absolute: false,
            include_current_repo_source_roots: true,
        },
    )
}

/// Evaluates a filesystem path with full Level 1 + Level 2 protection while blocking all
/// `source_roots` (including when the current repository is inside a source root).
#[must_use]
pub(crate) fn check_path_strict_source_roots(
    target: &Path,
    op: PathOp,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> Decision {
    check_path_with_options(
        target,
        op,
        ctx,
        engine,
        PathCheckOptions {
            include_global_absolute: true,
            include_current_repo_source_roots: true,
        },
    )
}

fn check_path_with_options(
    target: &Path,
    op: PathOp,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
    opts: PathCheckOptions,
) -> Decision {
    match check_path_inner(target, op, ctx, engine, opts) {
        Ok(decision) => decision,
        Err(err) => err.to_decision(),
    }
}

struct ResolvedCheckCtx<'a> {
    path_ctx: PathContext<'a>,
    git_dirs: &'a [PathBuf],
    source_roots: &'a [PathBuf],
    extra_globs: Option<&'a GlobSet>,
    opts: PathCheckOptions,
    engine: &'a PolicyEngine,
}

fn check_path_inner(
    target: &Path,
    op: PathOp,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
    opts: PathCheckOptions,
) -> Result<Decision, PolicyError> {
    validate_env_roots(engine)?;

    let git_dirs = discover_git_dirs(ctx.repo_root)?;
    let source_roots = collect_source_roots(ctx, engine, opts.include_current_repo_source_roots)?;
    let extra_globs = compile_extra_globs(engine)?;

    let check_ctx = ResolvedCheckCtx {
        path_ctx: ctx,
        git_dirs: &git_dirs,
        source_roots: &source_roots,
        extra_globs: extra_globs.as_ref(),
        opts,
        engine,
    };

    let resolved = resolve_path(target, ctx)?;
    let mut verdict = check_resolved_path(&resolved, op, &check_ctx)?;
    if verdict.kind() == DecisionKind::Deny {
        return Ok(verdict);
    }

    #[cfg(unix)]
    if target.to_str().is_some_and(|s| s.contains('\\')) {
        let literal = resolve_path_literal(target, ctx)?;
        let literal_verdict = check_resolved_path(&literal, op, &check_ctx)?;
        verdict = strictest(verdict, literal_verdict);
    }

    Ok(verdict)
}

fn check_resolved_path(
    resolved: &ResolvedPath,
    op: PathOp,
    check_ctx: &ResolvedCheckCtx<'_>,
) -> Result<Decision, PolicyError> {
    let level1 = check_level1(
        resolved,
        op,
        check_ctx.git_dirs,
        check_ctx.source_roots,
        check_ctx.opts.include_global_absolute,
        check_ctx.engine,
    )?;
    if level1.kind() == DecisionKind::Deny {
        return Ok(level1);
    }

    let mut verdict = check_level2(resolved, check_ctx.extra_globs, check_ctx.engine);
    if verdict.kind() == DecisionKind::Deny {
        return Ok(verdict);
    }

    if op == PathOp::DestructiveOrMove {
        let ancestor_verdict = check_destructive_ancestors(
            resolved,
            check_ctx.path_ctx,
            check_ctx.git_dirs,
            check_ctx.source_roots,
            check_ctx.extra_globs,
            check_ctx.engine,
        )?;
        verdict = strictest(verdict, ancestor_verdict);
        if verdict.kind() == DecisionKind::Deny {
            return Ok(verdict);
        }
    }

    let hardlink_verdict = check_hardlinks(
        resolved,
        resolved.repo_rel_canonical.as_deref(),
        check_ctx.path_ctx,
        check_ctx.git_dirs,
        check_ctx.source_roots,
        check_ctx.extra_globs,
        check_ctx.engine,
    )?;
    Ok(strictest(verdict, hardlink_verdict))
}

pub(crate) fn validate_env_roots(engine: &PolicyEngine) -> Result<(), PolicyError> {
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
    source_roots: &[PathBuf],
    include_global_absolute: bool,
    engine: &PolicyEngine,
) -> Result<Decision, PolicyError> {
    let decision = check_level1_unsuffixed(
        resolved,
        op,
        git_dirs,
        source_roots,
        include_global_absolute,
        engine,
    )?;
    Ok(append_level1_suffix(decision, resolved, engine))
}

fn check_level1_unsuffixed(
    resolved: &ResolvedPath,
    op: PathOp,
    git_dirs: &[PathBuf],
    source_roots: &[PathBuf],
    include_global_absolute: bool,
    engine: &PolicyEngine,
) -> Result<Decision, PolicyError> {
    let global = check_global_level1(resolved, op, include_global_absolute, engine)?;
    if global.kind() == DecisionKind::Deny {
        return Ok(global);
    }

    let source = check_source_roots_level1(resolved, op, source_roots);
    if source.kind() == DecisionKind::Deny {
        return Ok(source);
    }

    let git = check_git_dirs_level1(resolved, op, git_dirs);
    if git.kind() == DecisionKind::Deny {
        return Ok(git);
    }

    Ok(check_project_level1(resolved, engine))
}

fn append_deny_suffix(decision: Decision, suffix: &str) -> Decision {
    if decision.kind() != DecisionKind::Deny || suffix.is_empty() {
        return decision;
    }
    let reason = decision
        .reason()
        .unwrap_or("denied by policy (fail-closed)");
    Decision::deny(format!("{reason}{suffix}"))
}

fn append_level1_suffix(
    decision: Decision,
    resolved: &ResolvedPath,
    engine: &PolicyEngine,
) -> Decision {
    let rel = resolved
        .repo_rel_canonical
        .as_deref()
        .or(resolved.repo_rel_lexical.as_deref());
    let suffix = engine.format_unlock_deny_suffix(rel, true);
    append_deny_suffix(decision, &suffix)
}

fn check_global_level1(
    resolved: &ResolvedPath,
    op: PathOp,
    include_global_absolute: bool,
    engine: &PolicyEngine,
) -> Result<Decision, PolicyError> {
    let env = engine.env();

    if include_global_absolute {
        for abs_raw in engine.active_global_absolute_paths() {
            let abs = Path::new(&abs_raw);
            let abs_canon = resolve_best_effort(abs)?;
            if matches_path_or_ancestor(resolved, op, &[abs, &abs_canon]) {
                return Ok(Decision::deny(format!(
                    "modification of Level 1 global protected path '{abs_raw}' is denied"
                )));
            }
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
    let home_set = engine.active_home_globs_set();
    let home_globs_owned = engine.active_home_globs();
    let home_globs = &home_globs_owned;
    let prefixes = extract_home_scan_prefixes(home_globs);

    for home in &engine.env().home_dirs {
        let home_lex = lexical_normalize(home);
        let home_canon = resolve_best_effort(home)?;

        let direct =
            check_home_direct_match(resolved, op, &home_lex, &home_canon, home_set, home_globs);
        if direct.kind() == DecisionKind::Deny {
            return Ok(direct);
        }

        let symlinked = check_symlinked_home_prefixes(
            resolved,
            op,
            &home_lex,
            &home_canon,
            &prefixes,
            home_set,
            home_globs,
        )?;
        if symlinked.kind() == DecisionKind::Deny {
            return Ok(symlinked);
        }
    }
    Ok(Decision::allow())
}

fn check_home_direct_match(
    resolved: &ResolvedPath,
    op: PathOp,
    home_lex: &Path,
    home_canon: &Path,
    home_set: &GlobSet,
    home_globs: &[String],
) -> Decision {
    for candidate in [&resolved.lexical, &resolved.canonical] {
        if op == PathOp::DestructiveOrMove
            && (path_starts_with(home_lex, candidate) || path_starts_with(home_canon, candidate))
        {
            return Decision::deny(
                "destructive/move operation on user home directory is denied (Level 1)",
            );
        }
        for base in [home_lex, home_canon] {
            if let Some(rel) = strip_path_prefix(candidate, base) {
                let rel_str = path_to_normalized_string(&rel);
                let verdict = check_home_rel_match(&rel_str, op, home_set, home_globs);
                if verdict.kind() == DecisionKind::Deny {
                    return verdict;
                }
            }
        }
    }
    Decision::allow()
}

fn check_symlinked_home_prefixes(
    resolved: &ResolvedPath,
    op: PathOp,
    home_lex: &Path,
    home_canon: &Path,
    prefixes: &[String],
    home_set: &GlobSet,
    home_globs: &[String],
) -> Result<Decision, PolicyError> {
    for prefix in prefixes {
        let canon_join = home_canon.join(prefix);
        let lex_join = home_lex.join(prefix);
        let mut resolved_targets: Vec<PathBuf> = Vec::new();
        for joined in [&canon_join, &lex_join] {
            let target = resolve_best_effort(joined)?;
            if !paths_equal(&target, &canon_join)
                && !paths_equal(&target, &lex_join)
                && !resolved_targets
                    .iter()
                    .any(|existing| paths_equal(existing, &target))
            {
                resolved_targets.push(target);
            }
        }
        for target_prefix in &resolved_targets {
            for candidate in [&resolved.lexical, &resolved.canonical] {
                if op == PathOp::DestructiveOrMove && path_starts_with(target_prefix, candidate) {
                    return Ok(Decision::deny(format!(
                        "destructive/move operation on symlinked Level 1 home ancestor '~/{prefix}' is denied"
                    )));
                }
                if let Some(rel) = strip_path_prefix(candidate, target_prefix) {
                    let rel_str = path_to_normalized_string(&rel);
                    let virtual_rel = if rel_str.is_empty() {
                        prefix.clone()
                    } else {
                        format!("{prefix}/{rel_str}")
                    };
                    let verdict = check_home_rel_match(&virtual_rel, op, home_set, home_globs);
                    if verdict.kind() == DecisionKind::Deny {
                        return Ok(verdict);
                    }
                }
            }
        }
        let dir_verdict = check_symlinked_home_dir_entries(
            resolved,
            op,
            &canon_join,
            prefix,
            home_set,
            home_globs,
        )?;
        if dir_verdict.kind() == DecisionKind::Deny {
            return Ok(dir_verdict);
        }
    }
    Ok(Decision::allow())
}

fn check_symlinked_home_dir_entries(
    resolved: &ResolvedPath,
    op: PathOp,
    dir: &Path,
    prefix: &str,
    home_set: &GlobSet,
    home_globs: &[String],
) -> Result<Decision, PolicyError> {
    let meta = match fs::metadata(dir) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Decision::allow()),
        Err(err) => {
            return Err(PolicyError::new(format!(
                "failed to inspect home directory '{}' (fail-closed): {err}",
                dir.display()
            )));
        }
    };
    if !meta.file_type().is_dir() {
        return Ok(Decision::allow());
    }
    #[cfg(unix)]
    let root_key = (meta.dev(), meta.ino());
    #[cfg(not(unix))]
    let root_key = resolve_best_effort(dir)?;
    let scan_ctx = HomeScanCtx {
        resolved,
        op,
        home_set,
        home_globs,
    };
    let mut state = HomeScanState {
        visited_dirs: HashSet::from([root_key]),
        regular_dir_visits: 1,
        symlink_dir_visits: 0,
    };
    walk_home_dir_for_symlinks(&scan_ctx, dir, prefix, &mut state)
}

fn walk_home_dir_for_symlinks(
    scan_ctx: &HomeScanCtx<'_>,
    dir: &Path,
    prefix: &str,
    state: &mut HomeScanState,
) -> Result<Decision, PolicyError> {
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Decision::allow()),
        Err(err) => {
            return Err(PolicyError::new(format!(
                "failed to read home directory '{}' (fail-closed): {err}",
                dir.display()
            )));
        }
    };
    for entry_res in entries {
        let entry = entry_res.map_err(|err| {
            PolicyError::new(format!(
                "failed to iterate home directory '{}' (fail-closed): {err}",
                dir.display()
            ))
        })?;
        let entry_path = entry.path();
        let entry_meta = match fs::symlink_metadata(&entry_path) {
            Ok(m) => m,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(PolicyError::new(format!(
                    "failed to stat home entry '{}' (fail-closed): {err}",
                    entry_path.display()
                )));
            }
        };
        let name = path_to_normalized_string(Path::new(&entry.file_name()));
        let virtual_rel = format!("{prefix}/{name}");
        let in_scope = scan_ctx.home_set.is_match(&virtual_rel)
            || is_ancestor_of_any_pattern(&virtual_rel, scan_ctx.home_globs);
        if !in_scope {
            continue;
        }
        if entry_meta.file_type().is_symlink() {
            let verdict = check_home_symlink_target(scan_ctx, &entry_path, &virtual_rel)?;
            if verdict.kind() == DecisionKind::Deny {
                return Ok(verdict);
            }
            let target_meta = match fs::metadata(&entry_path) {
                Ok(m) => m,
                Err(err) if err.kind() == ErrorKind::NotFound => continue,
                Err(err) => {
                    return Err(PolicyError::new(format!(
                        "failed to follow home symlink '{}' (fail-closed): {err}",
                        entry_path.display()
                    )));
                }
            };
            if target_meta.file_type().is_dir() {
                let sub = descend_home_dir(
                    scan_ctx,
                    &entry_path,
                    &virtual_rel,
                    &target_meta,
                    true,
                    state,
                )?;
                if sub.kind() == DecisionKind::Deny {
                    return Ok(sub);
                }
            }
        } else if entry_meta.file_type().is_dir() {
            let sub = descend_home_dir(
                scan_ctx,
                &entry_path,
                &virtual_rel,
                &entry_meta,
                false,
                state,
            )?;
            if sub.kind() == DecisionKind::Deny {
                return Ok(sub);
            }
        }
    }
    Ok(Decision::allow())
}

fn descend_home_dir(
    scan_ctx: &HomeScanCtx<'_>,
    dir: &Path,
    virtual_rel: &str,
    meta: &fs::Metadata,
    is_symlink: bool,
    state: &mut HomeScanState,
) -> Result<Decision, PolicyError> {
    #[cfg(unix)]
    let key = (meta.dev(), meta.ino());
    #[cfg(not(unix))]
    let key = resolve_best_effort(dir)?;
    if !state.visited_dirs.insert(key) {
        return Ok(Decision::allow());
    }
    if is_symlink {
        state.symlink_dir_visits = state.symlink_dir_visits.saturating_add(1);
        if state.symlink_dir_visits > MAX_HOME_SYMLINK_DIR_VISITS {
            return Err(PolicyError::new(format!(
                "home symlink directory traversal limit exceeded at '{}' (fail-closed)",
                dir.display()
            )));
        }
    } else {
        state.regular_dir_visits = state.regular_dir_visits.saturating_add(1);
        if state.regular_dir_visits > MAX_HOME_REGULAR_DIR_VISITS {
            return Err(PolicyError::new(format!(
                "home directory traversal limit exceeded at '{}' (fail-closed)",
                dir.display()
            )));
        }
    }
    walk_home_dir_for_symlinks(scan_ctx, dir, virtual_rel, state)
}

fn check_home_symlink_target(
    scan_ctx: &HomeScanCtx<'_>,
    entry_path: &Path,
    virtual_rel: &str,
) -> Result<Decision, PolicyError> {
    let is_protected = scan_ctx.home_set.is_match(virtual_rel)
        || (scan_ctx.op == PathOp::DestructiveOrMove
            && is_ancestor_of_any_pattern(virtual_rel, scan_ctx.home_globs));
    if !is_protected {
        return Ok(Decision::allow());
    }
    let target = resolve_best_effort(entry_path)?;
    for candidate in [&scan_ctx.resolved.lexical, &scan_ctx.resolved.canonical] {
        if paths_equal(candidate, &target)
            || path_starts_with(candidate, &target)
            || (scan_ctx.op == PathOp::DestructiveOrMove && path_starts_with(&target, candidate))
        {
            return Ok(Decision::deny(format!(
                "modification of symlinked Level 1 global protected path '~/{virtual_rel}' is denied"
            )));
        }
    }
    Ok(Decision::allow())
}

fn check_home_rel_match(
    rel_str: &str,
    op: PathOp,
    home_set: &GlobSet,
    home_globs: &[String],
) -> Decision {
    if home_set.is_match(rel_str) {
        return Decision::deny(format!(
            "modification of Level 1 global protected path '~/{rel_str}' is denied"
        ));
    }
    if op == PathOp::DestructiveOrMove && is_ancestor_of_any_pattern(rel_str, home_globs) {
        return Decision::deny(format!(
            "destructive/move operation on Level 1 home ancestor '~/{rel_str}' is denied"
        ));
    }
    Decision::allow()
}

pub(super) fn extract_home_scan_prefixes(globs: &[String]) -> Vec<String> {
    let mut raw_prefixes = Vec::new();
    for raw in globs {
        let norm = normalize_separators(raw);
        let mut static_parts = Vec::new();
        for seg in norm.split('/') {
            if seg.is_empty() || seg.contains(['*', '?', '[', '{']) {
                break;
            }
            static_parts.push(seg);
        }
        if !static_parts.is_empty() {
            let joined = static_parts.join("/");
            if !raw_prefixes.contains(&joined) {
                raw_prefixes.push(joined);
            }
        }
    }
    raw_prefixes.sort_by_key(|p| (p.split('/').count(), p.len()));
    let mut deduped: Vec<String> = Vec::with_capacity(raw_prefixes.len());
    for candidate in raw_prefixes {
        let covered_by_parent = deduped.iter().any(|parent| {
            candidate
                .strip_prefix(parent.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
        });
        if !covered_by_parent {
            deduped.push(candidate);
        }
    }
    deduped
}

fn check_source_roots_level1(
    resolved: &ResolvedPath,
    op: PathOp,
    foreign_source_roots: &[PathBuf],
) -> Decision {
    for root in foreign_source_roots {
        for candidate in [&resolved.lexical, &resolved.canonical] {
            if path_starts_with(candidate, root) {
                return Decision::deny(format!(
                    "modification of agent-quality-gate source root '{}' from foreign workspace is denied (Level 1)",
                    root.display()
                ));
            }
            if op == PathOp::DestructiveOrMove && path_starts_with(root, candidate) {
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
            if path_starts_with(candidate, git_dir) {
                return Decision::deny(format!(
                    "modification of git metadata directory '{}' is denied (Level 1)",
                    git_dir.display()
                ));
            }
            if op == PathOp::DestructiveOrMove && path_starts_with(git_dir, candidate) {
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
    let self_set = engine.active_project_self_protection_set();
    for (candidate, rel_opt) in [
        (&resolved.lexical, resolved.repo_rel_lexical.as_deref()),
        (&resolved.canonical, resolved.repo_rel_canonical.as_deref()),
    ] {
        if let Some(rel) = rel_opt {
            if self_set.is_match(rel) {
                return Decision::deny(format!(
                    "modification of Level 1 self-protected project path '{rel}' is denied"
                ));
            }
        } else {
            // Also match outside-repo absolute paths against project self-protection globs
            // (e.g. targeting another repository's `.git/hooks/*` or `.quality-gate.json`).
            let norm = path_to_normalized_string(candidate);
            let trimmed = norm.trim_start_matches('/');
            if !trimmed.is_empty() && self_set.is_match(trimmed) {
                return Decision::deny(format!(
                    "modification of Level 1 self-protected path '{}' is denied",
                    candidate.display()
                ));
            }
        }
    }
    Decision::allow()
}

/// Checks whether a repo-relative path is unlocked under Level 2 session unlocks.
///
/// Defense-in-depth on Unix: callers pass `/`-normalized paths alongside
/// [`repo_rel_has_literal_backslash`], but direct calls with raw `\` paths still
/// fail closed instead of matching a slash-separated unlock rule.
pub(crate) fn is_unlocked_repo_rel(rel: &str, engine: &PolicyEngine) -> bool {
    #[cfg(unix)]
    if rel.contains('\\') {
        return false;
    }
    engine.is_level2_path_unlocked(rel)
}

pub(crate) fn is_unlocked_candidate(candidate: &Path, rel: &str, engine: &PolicyEngine) -> bool {
    !repo_rel_has_literal_backslash(candidate, rel) && is_unlocked_repo_rel(rel, engine)
}

#[cfg(unix)]
pub(crate) fn repo_rel_has_literal_backslash(candidate: &Path, rel: &str) -> bool {
    !candidate.to_string_lossy().ends_with(rel)
}

#[cfg(not(unix))]
pub(crate) fn repo_rel_has_literal_backslash(_candidate: &Path, _rel: &str) -> bool {
    false
}

#[cfg(unix)]
pub(super) fn name_has_literal_backslash(name: &std::ffi::OsStr) -> bool {
    name.to_string_lossy().contains('\\')
}

#[cfg(not(unix))]
pub(super) fn name_has_literal_backslash(_name: &std::ffi::OsStr) -> bool {
    false
}

pub(super) fn check_level2_repo_rel(
    rel_path: &str,
    include_mixed_manifest: bool,
    extra_globs: Option<&GlobSet>,
    engine: &PolicyEngine,
    label_prefix: &str,
    literal_backslash: bool,
) -> Decision {
    if !engine.is_level2_active() || (!literal_backslash && is_unlocked_repo_rel(rel_path, engine))
    {
        return Decision::allow();
    }
    let embedded = engine.embedded();
    let suffix = engine.format_unlock_deny_suffix(Some(rel_path), false);
    let quality_config =
        |reason: String| append_deny_suffix(engine.quality_config_decision(reason), &suffix);
    if extra_globs.is_some_and(|set| set.is_match(rel_path)) {
        return quality_config(format!(
            "{label_prefix}protect.extra_globs path '{rel_path}' is denied"
        ));
    }
    if embedded.quality_configs_set().is_match(rel_path) {
        return quality_config(format!(
            "{label_prefix}quality config '{rel_path}' is denied"
        ));
    }
    if include_mixed_manifest && classify_mixed_manifest(rel_path).is_some() {
        return quality_config(format!(
            "{label_prefix}protected mixed manifest '{rel_path}' is denied"
        ));
    }
    if embedded.governance_files_set().is_match(rel_path) {
        return append_deny_suffix(
            engine.governance_decision(format!(
                "{label_prefix}governance file '{rel_path}' is denied in strict mode"
            )),
            &suffix,
        );
    }
    Decision::allow()
}

fn check_level2(
    resolved: &ResolvedPath,
    extra_globs: Option<&GlobSet>,
    engine: &PolicyEngine,
) -> Decision {
    let mut verdict = Decision::allow();
    for (candidate, rel_opt) in [
        (&resolved.lexical, resolved.repo_rel_lexical.as_deref()),
        (&resolved.canonical, resolved.repo_rel_canonical.as_deref()),
    ] {
        let Some(rel) = rel_opt else {
            continue;
        };
        let literal_backslash = repo_rel_has_literal_backslash(candidate, rel);
        let step = check_level2_repo_rel(
            rel,
            false,
            extra_globs,
            engine,
            "modification of ",
            literal_backslash,
        );
        if step.kind() == DecisionKind::Deny {
            return step;
        }
        verdict = strictest(verdict, step);
    }
    verdict
}

/// Checks whether `path` resolves to a protected mixed manifest in Level 2 and
/// applies the session-unlock rules for both lexical and canonical representations.
#[must_use]
pub(crate) fn check_mixed_manifest_path(
    path: &Path,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
    reason_prefix: &str,
) -> Decision {
    if !engine.is_level2_active() {
        return Decision::allow();
    }
    match check_mixed_manifest_path_inner(path, ctx, engine, reason_prefix) {
        Ok(decision) => decision,
        Err(err) => err.to_decision(),
    }
}

fn check_mixed_manifest_path_inner(
    path: &Path,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
    reason_prefix: &str,
) -> Result<Decision, PolicyError> {
    let resolved = resolve_path(path, ctx)?;
    let mut verdict = check_mixed_manifest_resolved(&resolved, engine, reason_prefix);
    if verdict.kind() == DecisionKind::Deny {
        return Ok(verdict);
    }
    #[cfg(unix)]
    if path.to_str().is_some_and(|s| s.contains('\\')) {
        let literal = resolve_path_literal(path, ctx)?;
        verdict = strictest(
            verdict,
            check_mixed_manifest_resolved(&literal, engine, reason_prefix),
        );
    }
    Ok(verdict)
}

fn check_mixed_manifest_resolved(
    resolved: &ResolvedPath,
    engine: &PolicyEngine,
    reason_prefix: &str,
) -> Decision {
    for (cand, rel_opt) in [
        (&resolved.lexical, resolved.repo_rel_lexical.as_deref()),
        (&resolved.canonical, resolved.repo_rel_canonical.as_deref()),
    ] {
        let normalized = path_to_normalized_string(cand);
        if classify_mixed_manifest(&normalized).is_none() {
            continue;
        }
        if rel_opt.is_some_and(|rel| is_unlocked_candidate(cand, rel, engine)) {
            continue;
        }
        let suffix = engine.format_unlock_deny_suffix(rel_opt, false);
        return engine.quality_config_decision(format!(
            "{reason_prefix} '{}' is denied{suffix}",
            cand.display()
        ));
    }
    Decision::allow()
}

fn collect_source_roots(
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
    include_current_repo: bool,
) -> Result<Vec<PathBuf>, PolicyError> {
    if !include_current_repo && !engine.tier_1c_active() {
        return Ok(Vec::new());
    }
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

    let mut selected = Vec::new();
    for root in all_roots {
        let root_lex = lexical_normalize(&root);
        let root_canon = resolve_best_effort(&root)?;

        if include_current_repo {
            push_unique(&mut selected, root_lex);
            push_unique(&mut selected, root_canon);
            continue;
        }

        let repo_inside = path_starts_with(&repo_lex, &root_lex)
            || path_starts_with(&repo_canon, &root_canon)
            || path_starts_with(&repo_canon, &root_lex);
        let cwd_inside = path_starts_with(&cwd_lex, &root_lex)
            || path_starts_with(&cwd_canon, &root_canon)
            || path_starts_with(&cwd_canon, &root_lex);

        if !(repo_inside && cwd_inside) {
            push_unique(&mut selected, root_lex);
            push_unique(&mut selected, root_canon);
        }
    }
    Ok(selected)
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
        collect_gitfile_dirs(&dot_git, repo_root, is_symlink, &mut dirs)?;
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
    } else {
        return Err(PolicyError::new(format!(
            "unexpected non-file/non-directory .git entry '{}' (fail-closed)",
            dot_git.display()
        )));
    }
    Ok(dirs)
}

fn collect_gitfile_dirs(
    dot_git: &Path,
    repo_root: &Path,
    is_symlink: bool,
    dirs: &mut Vec<PathBuf>,
) -> Result<(), PolicyError> {
    let content = read_file_utf8_bounded(dot_git, MAX_GITDIR_FILE_BYTES, "git metadata pointer")?;
    let Some(raw_gitdir) = parse_gitdir_pointer(&content) else {
        return Err(PolicyError::new(format!(
            "malformed .git file '{}': missing 'gitdir:' pointer (fail-closed)",
            dot_git.display()
        )));
    };
    let raw_path = Path::new(raw_gitdir);
    let anchored = anchor_relative(repo_root, raw_path);
    let lex = lexical_normalize(&anchored);
    let canon = resolve_best_effort(&anchored)?;
    push_unique(dirs, lex);
    push_unique(dirs, canon.clone());
    collect_commondir(&canon, dirs)?;

    if is_symlink && !raw_path.is_absolute() {
        let resolved_link = resolve_best_effort(dot_git)?;
        if let Some(link_parent) = resolved_link.parent() {
            let alt_anchored = link_parent.join(raw_path);
            let alt_lex = lexical_normalize(&alt_anchored);
            let alt_canon = resolve_best_effort(&alt_anchored)?;
            push_unique(dirs, alt_lex);
            push_unique(dirs, alt_canon.clone());
            collect_commondir(&alt_canon, dirs)?;
        }
    }
    Ok(())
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
    let content = read_file_utf8_bounded(&commondir_file, MAX_GITDIR_FILE_BYTES, "git commondir")?;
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
            if paths_equal(candidate, target) {
                return true;
            }
            if op == PathOp::DestructiveOrMove && path_starts_with(target, candidate) {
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

/// Checks whether `path` starts with `prefix` component-wise
/// (case-insensitively on macOS/Windows).
#[must_use]
pub(crate) fn path_starts_with_ci(path: &Path, prefix: &Path) -> bool {
    path_starts_with(path, prefix)
}

/// Returns the stricter of two [`Decision`]s (`Deny > ForceAsk > Ask > Allow`).
#[must_use]
pub fn strictest(a: Decision, b: Decision) -> Decision {
    if severity(b.kind()) > severity(a.kind()) {
        b
    } else {
        a
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::GuardEnv;

    #[test]
    fn level1_excluding_global_absolute_denies_destructive_ancestor_of_repo()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = std::env::temp_dir().join(format!("qg-paths-f19-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let parent_dir = tmp.join("workspace");
        let repo_root = parent_dir.join("repo");
        let home_dir = tmp.join("home");
        fs::create_dir_all(&repo_root)?;
        fs::create_dir_all(&home_dir)?;

        let env = GuardEnv {
            home_dirs: vec![home_dir],
            ..GuardEnv::default()
        };
        let engine = PolicyEngine::strict_repo_baseline(&env)?;
        let ctx = PathContext::new(&repo_root, None);

        let decision = check_path_level1_excluding_global_absolute(
            &parent_dir,
            PathOp::DestructiveOrMove,
            ctx,
            &engine,
        );
        let _ = fs::remove_dir_all(&tmp);
        assert_eq!(
            decision.kind(),
            DecisionKind::Deny,
            "destructive op on ancestor of repo_root must be denied: {decision:?}"
        );
        Ok(())
    }
}
