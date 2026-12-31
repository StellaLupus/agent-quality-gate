//! Entry-level evaluation for Git tree/index entries, working-tree entries, and untracked files.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use crate::guards::paths::{RepoPathTier, classify_mixed_manifest};
use crate::guards::suppressions::is_prose_data_or_lock_path;
use crate::guards::suppressions::lexer::lexer_mode_for_path;
use crate::guards::test_tamper::is_java_path;
use crate::policy::PolicyEngine;

use super::Finding;
use super::batch::{CachedBlob, CatFileBatch};
use super::classify::{
    classify_non_manifest_path, is_code_or_infra_path, is_ignored_suppression_path,
    should_skip_body_read,
};
use super::config_eval::{evaluate_config_disk_entry, evaluate_config_git_entry};
use super::content::{
    evaluate_code_guards, evaluate_manifest_text, extract_code_before_text,
    extract_manifest_before_text, read_worktree_file, validate_after_blob,
};
use super::eval::{EvalCtx, ReportBuckets};
use super::plumbing::{DiffStatus, RawDiffEntry, is_zero_oid, ls_tree_entries};
use super::policy_load::{CONFIG_REL_PATH, is_regular_git_mode};
use super::symlink::{
    SymlinkTargetError, TreeSource, evaluate_symlink, is_gitlink_mode, is_symlink_mode,
    read_link_raw_bytes, read_symlink_blob,
};

pub(super) fn evaluate_git_entry(
    ctx: &EvalCtx<'_>,
    entry: &RawDiffEntry,
    batch: &mut CatFileBatch,
    buckets: &mut ReportBuckets,
) {
    let path = entry.effective_path();
    if reject_unsupported_status(entry, path, buckets) {
        return;
    }
    if path == CONFIG_REL_PATH || entry.old_path == CONFIG_REL_PATH {
        if entry.old_path != CONFIG_REL_PATH {
            classify_single_path(&entry.old_path, &ctx.loaded.engine, buckets);
            record_deleted_manifest(&entry.old_path, &ctx.loaded.engine, buckets);
        }
        evaluate_config_git_entry(entry, ctx.loaded, batch, buckets);
        if path == CONFIG_REL_PATH {
            return;
        }
    }

    if handle_gitlink_if_present(entry, &ctx.loaded.engine, buckets) {
        return;
    }

    if is_symlink_mode(&entry.new_mode) {
        handle_git_symlink_entry(ctx, entry, batch, buckets);
        return;
    }

    classify_entry_paths(entry, &ctx.loaded.engine, buckets);
    if entry.status == DiffStatus::Deleted {
        record_deleted_manifest(path, &ctx.loaded.engine, buckets);
        return;
    }
    if matches!(entry.status, DiffStatus::Renamed(_)) {
        record_deleted_manifest(&entry.old_path, &ctx.loaded.engine, buckets);
    }
    if !validate_git_entry_status_and_mode(entry, path, buckets) || should_skip_body_read(path) {
        return;
    }

    let after_blob = match batch.get_blob(&entry.new_oid) {
        Ok(blob) => blob,
        Err(err) => {
            buckets
                .hard
                .push(Finding::new(Some(path.to_owned()), None, "git_error", err));
            return;
        }
    };

    evaluate_entry_after_blob(ctx, entry, &after_blob, batch, buckets);
}

fn reject_unsupported_status(
    entry: &RawDiffEntry,
    path: &str,
    buckets: &mut ReportBuckets,
) -> bool {
    if matches!(entry.status, DiffStatus::Unmerged | DiffStatus::Other(_)) {
        buckets.hard.push(Finding::new(
            Some(path.to_owned()),
            None,
            "git_error",
            format!(
                "unsupported git diff status '{:?}' for '{path}' (fail-closed)",
                entry.status
            ),
        ));
        return true;
    }
    false
}

fn validate_git_entry_status_and_mode(
    entry: &RawDiffEntry,
    path: &str,
    buckets: &mut ReportBuckets,
) -> bool {
    if reject_unsupported_status(entry, path, buckets) {
        return false;
    }
    if !is_regular_git_mode(&entry.new_mode) {
        buckets.hard.push(Finding::new(
            Some(path.to_owned()),
            None,
            "unsupported_git_mode",
            format!(
                "unsupported git file mode '{}' for '{path}' (fail-closed)",
                entry.new_mode
            ),
        ));
        return false;
    }
    true
}

fn handle_gitlink_if_present(
    entry: &RawDiffEntry,
    engine: &PolicyEngine,
    buckets: &mut ReportBuckets,
) -> bool {
    let new_is_gitlink = is_gitlink_mode(&entry.new_mode);
    let old_is_gitlink = is_gitlink_mode(&entry.old_mode);
    if !new_is_gitlink && !old_is_gitlink {
        return false;
    }
    let path = entry.effective_path();
    buckets.protected.push(Finding::new(
        Some(path.to_owned()),
        None,
        "submodule_gitlink",
        format!("submodule/gitlink '{path}' change requires review"),
    ));
    if new_is_gitlink {
        classify_entry_paths(entry, engine, buckets);
        if matches!(entry.status, DiffStatus::Renamed(_)) {
            record_deleted_manifest(&entry.old_path, engine, buckets);
        }
        return true;
    }
    false
}

fn handle_git_symlink_entry(
    ctx: &EvalCtx<'_>,
    entry: &RawDiffEntry,
    batch: &mut CatFileBatch,
    buckets: &mut ReportBuckets,
) {
    let path = entry.effective_path();
    if entry.old_path != path {
        classify_single_path(&entry.old_path, &ctx.loaded.engine, buckets);
        record_deleted_manifest(&entry.old_path, &ctx.loaded.engine, buckets);
    }
    match read_symlink_blob(&entry.new_oid, path, batch) {
        Ok(target_bytes) => evaluate_symlink(
            ctx.repo_root,
            path,
            &target_bytes,
            ctx.source,
            batch,
            &ctx.loaded.engine,
            buckets,
        ),
        Err(SymlinkTargetError::Invalid(err)) => buckets.hard.push(Finding::new(
            Some(path.to_owned()),
            None,
            "invalid_symlink",
            err,
        )),
        Err(SymlinkTargetError::Io(err)) => {
            buckets
                .hard
                .push(Finding::new(Some(path.to_owned()), None, "git_error", err));
        }
    }
}

pub(super) fn evaluate_worktree_entry(
    ctx: &EvalCtx<'_>,
    entry: &RawDiffEntry,
    batch: &mut CatFileBatch,
    buckets: &mut ReportBuckets,
) {
    let path = entry.effective_path();
    if reject_unsupported_status(entry, path, buckets) {
        return;
    }
    if path == CONFIG_REL_PATH || entry.old_path == CONFIG_REL_PATH {
        if entry.old_path != CONFIG_REL_PATH {
            classify_single_path(&entry.old_path, &ctx.loaded.engine, buckets);
            record_deleted_manifest(&entry.old_path, &ctx.loaded.engine, buckets);
        }
        evaluate_config_disk_entry(ctx.repo_root, entry, ctx.loaded, buckets);
        if path == CONFIG_REL_PATH {
            return;
        }
    }

    if handle_gitlink_if_present(entry, &ctx.loaded.engine, buckets) {
        return;
    }

    if entry.status == DiffStatus::Deleted {
        handle_worktree_deleted_entry(ctx, entry, path, buckets);
        return;
    }

    let full = ctx.repo_root.join(path);
    let meta = match fs::symlink_metadata(&full) {
        Ok(m) => m,
        Err(err) => {
            buckets.hard.push(Finding::new(
                Some(path.to_owned()),
                None,
                "worktree_error",
                format!("failed to stat '{path}': {err}"),
            ));
            return;
        }
    };

    if meta.file_type().is_symlink() {
        handle_worktree_symlink_entry(ctx, entry, &full, batch, buckets);
        return;
    }

    classify_entry_paths(entry, &ctx.loaded.engine, buckets);
    if matches!(entry.status, DiffStatus::Renamed(_)) {
        record_deleted_manifest(&entry.old_path, &ctx.loaded.engine, buckets);
    }

    let disk_blob = match read_worktree_file(ctx.repo_root, path, &meta) {
        Ok(Some(blob)) => blob,
        Ok(None) => return,
        Err(err) => {
            buckets.hard.push(Finding::new(
                Some(path.to_owned()),
                None,
                "worktree_error",
                err,
            ));
            return;
        }
    };

    evaluate_entry_after_blob(ctx, entry, &disk_blob, batch, buckets);
}

fn handle_worktree_deleted_entry(
    ctx: &EvalCtx<'_>,
    entry: &RawDiffEntry,
    path: &str,
    buckets: &mut ReportBuckets,
) {
    classify_entry_paths(entry, &ctx.loaded.engine, buckets);
    record_deleted_manifest(path, &ctx.loaded.engine, buckets);
    check_deleted_worktree_path_not_special(ctx.repo_root, path, buckets);
}

pub(super) fn check_deleted_worktree_path_not_special(
    repo_root: &Path,
    path: &str,
    buckets: &mut ReportBuckets,
) {
    match fs::symlink_metadata(repo_root.join(path)) {
        Ok(meta)
            if !meta.file_type().is_file()
                && !meta.file_type().is_symlink()
                && !meta.file_type().is_dir() =>
        {
            buckets.hard.push(Finding::new(
                Some(path.to_owned()),
                None,
                "worktree_error",
                format!("unsupported special file '{path}' in working tree (fail-closed)"),
            ));
        }
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            buckets.hard.push(Finding::new(
                Some(path.to_owned()),
                None,
                "worktree_error",
                format!("failed to stat deleted path '{path}' (fail-closed): {err}"),
            ));
        }
    }
}

fn handle_worktree_symlink_entry(
    ctx: &EvalCtx<'_>,
    entry: &RawDiffEntry,
    full: &Path,
    batch: &mut CatFileBatch,
    buckets: &mut ReportBuckets,
) {
    let path = entry.effective_path();
    if entry.old_path != path {
        classify_single_path(&entry.old_path, &ctx.loaded.engine, buckets);
        record_deleted_manifest(&entry.old_path, &ctx.loaded.engine, buckets);
    }
    evaluate_worktree_symlink_path(ctx, path, full, batch, buckets);
}

fn evaluate_worktree_symlink_path(
    ctx: &EvalCtx<'_>,
    rel_path: &str,
    full: &Path,
    batch: &mut CatFileBatch,
    buckets: &mut ReportBuckets,
) {
    match read_link_raw_bytes(full, rel_path) {
        Ok(target_bytes) => evaluate_symlink(
            ctx.repo_root,
            rel_path,
            &target_bytes,
            TreeSource::WorkingTree,
            batch,
            &ctx.loaded.engine,
            buckets,
        ),
        Err(SymlinkTargetError::Invalid(err)) => buckets.hard.push(Finding::new(
            Some(rel_path.to_owned()),
            None,
            "invalid_symlink",
            err,
        )),
        Err(SymlinkTargetError::Io(err)) => buckets.hard.push(Finding::new(
            Some(rel_path.to_owned()),
            None,
            "worktree_error",
            err,
        )),
    }
}

fn evaluate_entry_after_blob(
    ctx: &EvalCtx<'_>,
    entry: &RawDiffEntry,
    after_blob: &CachedBlob,
    batch: &mut CatFileBatch,
    buckets: &mut ReportBuckets,
) {
    let path = entry.effective_path();
    let is_manifest = classify_mixed_manifest(path).is_some();
    let is_code = is_code_or_infra_path(path);

    let Some(after_text) = validate_after_blob(path, after_blob, is_manifest, is_code, buckets)
    else {
        return;
    };

    let before_blob = load_entry_before_blob(entry, path, batch, buckets);
    let mut base_manifest_failed = false;

    if is_manifest {
        let renamed_manifest_before = if entry.old_path == path {
            Ok(before_blob.clone())
        } else {
            load_base_manifest_blob(ctx.repo_root, ctx.base_treeish, path, batch)
        };
        match renamed_manifest_before {
            Ok(before_opt) => {
                if let Ok(manifest_before_text) =
                    extract_manifest_before_text(path, before_opt.as_ref(), buckets)
                {
                    evaluate_manifest_text(
                        path,
                        manifest_before_text,
                        after_text,
                        &ctx.loaded.engine,
                        buckets,
                    );
                }
            }
            Err(err) => {
                base_manifest_failed = true;
                buckets
                    .hard
                    .push(Finding::new(Some(path.to_owned()), None, "git_error", err));
            }
        }
    }

    let code_before = if base_manifest_failed || should_reset_code_before(entry, &ctx.loaded.engine)
    {
        None
    } else {
        extract_code_before_text(before_blob.as_ref())
    };
    evaluate_code_guards(ctx, path, code_before, after_text, buckets);
}

fn load_entry_before_blob(
    entry: &RawDiffEntry,
    path: &str,
    batch: &mut CatFileBatch,
    buckets: &mut ReportBuckets,
) -> Option<CachedBlob> {
    if entry.status == DiffStatus::Added
        || entry.status == DiffStatus::TypeChanged
        || is_zero_oid(&entry.old_oid)
        || !is_regular_git_mode(&entry.old_mode)
    {
        return None;
    }
    match batch.get_blob(&entry.old_oid) {
        Ok(blob) => Some(blob),
        Err(err) => {
            buckets
                .hard
                .push(Finding::new(Some(path.to_owned()), None, "git_error", err));
            None
        }
    }
}

fn load_base_manifest_blob(
    repo_root: &Path,
    base_treeish: &str,
    path: &str,
    batch: &mut CatFileBatch,
) -> Result<Option<CachedBlob>, String> {
    let entries = ls_tree_entries(repo_root, base_treeish, &[path])?;
    let Some(entry) = entries.get(path) else {
        return Ok(None);
    };
    if !is_regular_git_mode(&entry.mode) || entry.object_type != "blob" {
        return Ok(None);
    }
    batch.get_blob(&entry.oid).map(Some)
}

fn should_reset_code_before(entry: &RawDiffEntry, engine: &PolicyEngine) -> bool {
    if entry.status == DiffStatus::Added
        || entry.status == DiffStatus::TypeChanged
        || is_zero_oid(&entry.old_oid)
        || !is_regular_git_mode(&entry.old_mode)
    {
        return true;
    }
    let path = entry.effective_path();
    if entry.old_path == path {
        return false;
    }
    let old_p = Path::new(&entry.old_path);
    let new_p = Path::new(path);
    if is_prose_data_or_lock_path(old_p) != is_prose_data_or_lock_path(new_p) {
        return true;
    }
    if lexer_mode_for_path(old_p) != lexer_mode_for_path(new_p)
        || is_java_path(old_p) != is_java_path(new_p)
    {
        return true;
    }
    if let Some(project) = engine.project() {
        let ignore = &project.protect.ignore_suppression_paths;
        if is_ignored_suppression_path(&entry.old_path, ignore)
            && !is_ignored_suppression_path(path, ignore)
        {
            return true;
        }
    }
    false
}

pub(super) fn evaluate_untracked_file(
    ctx: &EvalCtx<'_>,
    rel_path: &str,
    batch: &mut CatFileBatch,
    buckets: &mut ReportBuckets,
) {
    if rel_path == CONFIG_REL_PATH {
        return;
    }
    let full = ctx.repo_root.join(rel_path);
    let meta = match fs::symlink_metadata(&full) {
        Ok(m) => m,
        Err(err) => {
            buckets.hard.push(Finding::new(
                Some(rel_path.to_owned()),
                None,
                "worktree_error",
                format!("failed to stat '{rel_path}': {err}"),
            ));
            return;
        }
    };
    if meta.file_type().is_symlink() {
        evaluate_worktree_symlink_path(ctx, rel_path, &full, batch, buckets);
        return;
    }
    if !meta.file_type().is_file() {
        buckets.hard.push(Finding::new(
            Some(rel_path.to_owned()),
            None,
            "worktree_error",
            format!("unsupported special file '{rel_path}' in working tree (fail-closed)"),
        ));
        return;
    }

    classify_single_path(rel_path, &ctx.loaded.engine, buckets);
    if should_skip_body_read(rel_path) {
        return;
    }
    match read_worktree_file(ctx.repo_root, rel_path, &meta) {
        Ok(Some(blob)) => {
            let is_manifest = classify_mixed_manifest(rel_path).is_some();
            let is_code = is_code_or_infra_path(rel_path);
            if let Some(after_text) =
                validate_after_blob(rel_path, &blob, is_manifest, is_code, buckets)
            {
                if is_manifest {
                    evaluate_manifest_text(rel_path, None, after_text, &ctx.loaded.engine, buckets);
                }
                evaluate_code_guards(ctx, rel_path, None, after_text, buckets);
            }
        }
        Ok(None) => {}
        Err(err) => buckets.hard.push(Finding::new(
            Some(rel_path.to_owned()),
            None,
            "worktree_error",
            err,
        )),
    }
}

fn record_deleted_manifest(path: &str, engine: &PolicyEngine, buckets: &mut ReportBuckets) {
    if classify_mixed_manifest(path).is_none() {
        return;
    }
    // If `path` is already classified as Level 1 (`SelfProtection`) or Level 2 (`Protected`)
    // by `classify_non_manifest_path`, `classify_single_path` / `classify_entry_paths` has
    // already recorded the appropriate B1/B2 finding without duplicating a B2 entry.
    if !matches!(
        classify_non_manifest_path(path, engine),
        Ok(RepoPathTier::Clean)
    ) {
        return;
    }
    buckets.protected.push(Finding::new(
        Some(path.to_owned()),
        None,
        "mixed_manifest",
        format!("deletion of mixed manifest '{path}' requires review"),
    ));
}

fn classify_entry_paths(entry: &RawDiffEntry, engine: &PolicyEngine, buckets: &mut ReportBuckets) {
    classify_single_path(&entry.old_path, engine, buckets);
    if let Some(new_path) = entry.new_path.as_deref() {
        classify_single_path(new_path, engine, buckets);
    }
}

fn classify_single_path(path: &str, engine: &PolicyEngine, buckets: &mut ReportBuckets) {
    match classify_non_manifest_path(path, engine) {
        Ok(RepoPathTier::Clean) => {}
        Ok(RepoPathTier::SelfProtection) => buckets.self_protection.push(Finding::new(
            Some(path.to_owned()),
            None,
            "self_protection_path",
            format!("modification of Level 1 self-protected path '{path}' requires review"),
        )),
        Ok(RepoPathTier::QualityConfig) => buckets.protected.push(Finding::new(
            Some(path.to_owned()),
            None,
            "quality_config_path",
            format!("modification of quality config '{path}' requires review"),
        )),
        Ok(RepoPathTier::GovernanceFile) => buckets.protected.push(Finding::new(
            Some(path.to_owned()),
            None,
            "governance_file_path",
            format!("modification of governance file '{path}' requires review"),
        )),
        Err(err) => buckets.hard.push(Finding::new(
            Some(path.to_owned()),
            None,
            "policy_error",
            err,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_git_entry_rejects_nonstandard_mode_and_unmerged_or_other_status() {
        let mut buckets = ReportBuckets::default();
        let entry_100664 = RawDiffEntry {
            old_mode: "000000".to_owned(),
            new_mode: "100664".to_owned(),
            old_oid: "0".repeat(40),
            new_oid: "a".repeat(40),
            status: DiffStatus::Added,
            old_path: "src/evil.py".to_owned(),
            new_path: None,
        };
        assert!(!validate_git_entry_status_and_mode(
            &entry_100664,
            "src/evil.py",
            &mut buckets
        ));
        assert!(
            buckets
                .hard
                .iter()
                .any(|f| f.rule == "unsupported_git_mode"
                    && f.path.as_deref() == Some("src/evil.py"))
        );

        buckets.hard.clear();
        let entry_unmerged = RawDiffEntry {
            old_mode: "100644".to_owned(),
            new_mode: "100644".to_owned(),
            old_oid: "a".repeat(40),
            new_oid: "b".repeat(40),
            status: DiffStatus::Unmerged,
            old_path: "src/conflict.py".to_owned(),
            new_path: None,
        };
        assert!(!validate_git_entry_status_and_mode(
            &entry_unmerged,
            "src/conflict.py",
            &mut buckets
        ));
        assert!(
            buckets
                .hard
                .iter()
                .any(|f| f.rule == "git_error" && f.path.as_deref() == Some("src/conflict.py"))
        );

        buckets.hard.clear();
        let entry_other = RawDiffEntry {
            old_mode: "100644".to_owned(),
            new_mode: "100644".to_owned(),
            old_oid: "a".repeat(40),
            new_oid: "b".repeat(40),
            status: DiffStatus::Other("X".to_owned()),
            old_path: "src/unknown.py".to_owned(),
            new_path: None,
        };
        assert!(!validate_git_entry_status_and_mode(
            &entry_other,
            "src/unknown.py",
            &mut buckets
        ));
        assert!(
            buckets
                .hard
                .iter()
                .any(|f| f.rule == "git_error" && f.path.as_deref() == Some("src/unknown.py"))
        );
    }

    #[test]
    fn reject_unsupported_status_catches_unmerged_gitlink_before_b2() {
        let mut buckets = ReportBuckets::default();
        let entry_unmerged_gitlink = RawDiffEntry {
            old_mode: "160000".to_owned(),
            new_mode: "160000".to_owned(),
            old_oid: "a".repeat(40),
            new_oid: "b".repeat(40),
            status: DiffStatus::Unmerged,
            old_path: "deps/sub".to_owned(),
            new_path: None,
        };
        assert!(reject_unsupported_status(
            &entry_unmerged_gitlink,
            "deps/sub",
            &mut buckets
        ));
        assert!(
            buckets
                .hard
                .iter()
                .any(|f| f.rule == "git_error" && f.path.as_deref() == Some("deps/sub"))
        );
        assert_eq!(buckets.protected.len(), 0);
    }
}
