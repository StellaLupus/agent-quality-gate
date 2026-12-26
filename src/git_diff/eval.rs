//! Core evaluation pipeline connecting Git plumbing, policy loading, and content guards.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{ErrorKind, Read as _};
use std::path::Path;
use std::sync::Arc;

use crate::DecisionKind;
use crate::guards::manifests::check_manifest_diff_optional;
use crate::guards::paths::{RepoPathTier, classify_mixed_manifest};
use crate::guards::suppressions::lexer::lexer_mode_for_path;
use crate::guards::suppressions::{
    ScopedSuppressionFinding, is_prose_data_or_lock_path, scan_suppression_ratchet,
};
use crate::guards::test_tamper::scan_test_tampering;
use crate::policy::{GuardEnv, PolicyEngine, read_file_utf8_bounded};

use super::batch::{BINARY_SNIFF_BYTES, CachedBlob, CatFileBatch, MAX_SOURCE_BLOB_BYTES};
use super::classify::{
    classify_non_manifest_path, is_code_or_infra_path, is_ignored_suppression_path,
    should_skip_body_read,
};
use super::plumbing::{
    DiffStatus, HeadState, RawDiffEntry, TreeEntry, check_index_flags, diff_raw_entries,
    find_repo_root, head_or_empty_tree, is_zero_oid, list_untracked, load_merge_heads,
    ls_tree_entries, merge_base, resolve_commit, scan_base_commits_for_ci_skip, validate_base_ref,
};
use super::policy_load::{
    CONFIG_REL_PATH, LoadedPolicy, MAX_CONFIG_BYTES, is_regular_git_mode, load_policy_for_base,
    load_policy_for_staged, load_policy_for_working_tree, validate_target_config_bytes,
};
use super::symlink::{
    TreeSource, evaluate_symlink, has_symlink_ancestor, is_gitlink_mode, is_symlink_mode,
    read_link_raw_bytes, read_symlink_blob,
};
use super::{DiffMode, DiffReport, Finding};

#[derive(Default)]
pub(super) struct ReportBuckets {
    pub(super) hard: Vec<Finding>,
    pub(super) self_protection: Vec<Finding>,
    pub(super) protected: Vec<Finding>,
    index_scoped_excess: HashMap<String, Vec<ScopedSuppressionFinding>>,
    worktree_scoped_excess: HashMap<String, Vec<ScopedSuppressionFinding>>,
}

struct EvalCtx<'a> {
    repo_root: &'a Path,
    base_treeish: &'a str,
    source: TreeSource<'a>,
    loaded: &'a LoadedPolicy,
}

struct MergeParentTrees {
    head: HashMap<String, TreeEntry>,
    merge_parents: Vec<HashMap<String, TreeEntry>>,
}

impl MergeParentTrees {
    fn load(
        repo_root: &Path,
        head_state: &HeadState,
        merge_heads: &[String],
        paths: &[&str],
    ) -> Result<Self, String> {
        let head = match head_state.commit_sha() {
            Some(sha) => ls_tree_entries(repo_root, sha, paths)?,
            None => HashMap::new(),
        };
        let mut merge_parents = Vec::with_capacity(merge_heads.len());
        for parent_sha in merge_heads {
            merge_parents.push(ls_tree_entries(repo_root, parent_sha, paths)?);
        }
        Ok(Self {
            head,
            merge_parents,
        })
    }

    fn entry_matches_any_parent(&self, entry: &RawDiffEntry) -> bool {
        let path = entry.effective_path();
        if entry.status == DiffStatus::Deleted {
            if path == CONFIG_REL_PATH {
                return false;
            }
            return self
                .merge_parents
                .iter()
                .any(|tree| !tree.contains_key(path));
        }
        if is_zero_oid(&entry.new_oid) {
            return false;
        }
        let matches_target = |tree: &HashMap<String, TreeEntry>| {
            tree.get(path)
                .is_some_and(|te| te.mode == entry.new_mode && te.oid == entry.new_oid)
        };
        if matches!(entry.status, DiffStatus::Renamed(_)) {
            if entry.old_path == CONFIG_REL_PATH {
                return false;
            }
            return self
                .merge_parents
                .iter()
                .any(|tree| !tree.contains_key(&entry.old_path) && matches_target(tree));
        }
        matches_target(&self.head) || self.merge_parents.iter().any(matches_target)
    }
}

pub(super) fn run_check_diff(cwd: &Path, mode: &DiffMode, env: &GuardEnv) -> DiffReport {
    let repo_root = match find_repo_root(cwd) {
        Ok(root) => root,
        Err(err) => return DiffReport::hard_error("git_error", err),
    };
    let mut batch = match CatFileBatch::spawn(&repo_root) {
        Ok(b) => b,
        Err(err) => return DiffReport::hard_error("git_error", err),
    };

    match mode {
        DiffMode::Base(raw_ref) => run_base_mode(&repo_root, raw_ref, &mut batch, env),
        DiffMode::Staged => run_staged_mode(&repo_root, &mut batch, env),
        DiffMode::WorkingTree => run_working_tree_mode(&repo_root, &mut batch, env),
    }
}

fn run_base_mode(
    repo_root: &Path,
    raw_ref: &str,
    batch: &mut CatFileBatch,
    env: &GuardEnv,
) -> DiffReport {
    if let Err(err) = validate_base_ref(raw_ref) {
        return DiffReport::hard_error("invalid_base_ref", err);
    }
    let base_sha = match resolve_commit(repo_root, raw_ref) {
        Ok(sha) => sha,
        Err(err) => return DiffReport::hard_error("git_error", err),
    };
    let head_sha = match resolve_commit(repo_root, "HEAD") {
        Ok(sha) => sha,
        Err(err) => return DiffReport::hard_error("git_error", err),
    };
    let mb_sha = match merge_base(repo_root, &base_sha, &head_sha) {
        Ok(sha) => sha,
        Err(err) => return DiffReport::hard_error("git_error", err),
    };

    let loaded = match load_policy_for_base(repo_root, &base_sha, &head_sha, batch, env) {
        Ok(policy) => policy,
        Err(err) => return DiffReport::hard_error("policy_error", err),
    };

    let mut buckets = ReportBuckets::default();
    record_bootstrap_if_needed(&loaded, &mut buckets);

    let markers = &loaded.engine.embedded().hard_invariants.ci_skip_markers;
    match scan_base_commits_for_ci_skip(repo_root, &mb_sha, &head_sha, markers) {
        Ok(hits) => {
            for (sha, marker) in hits {
                buckets.hard.push(Finding::new(
                    None,
                    None,
                    "ci_skip_commit",
                    format!("commit {sha} contains forbidden CI-skip marker '{marker}'"),
                ));
            }
        }
        Err(err) => buckets
            .hard
            .push(Finding::new(None, None, "git_error", err)),
    }

    let ctx = EvalCtx {
        repo_root,
        base_treeish: &mb_sha,
        source: TreeSource::Commit(&head_sha),
        loaded: &loaded,
    };
    let range = format!("{mb_sha}..{head_sha}");
    match diff_raw_entries(repo_root, &[&range]) {
        Ok(entries) => {
            for entry in &entries {
                evaluate_git_entry(&ctx, entry, batch, &mut buckets);
            }
        }
        Err(err) => buckets
            .hard
            .push(Finding::new(None, None, "git_error", err)),
    }

    finalize_report(&loaded, buckets)
}

fn run_staged_mode(repo_root: &Path, batch: &mut CatFileBatch, env: &GuardEnv) -> DiffReport {
    let mut buckets = ReportBuckets::default();
    collect_index_flag_violations(repo_root, &mut buckets);

    let head_state = match head_or_empty_tree(repo_root) {
        Ok(state) => state,
        Err(err) => return DiffReport::hard_error("git_error", err),
    };
    let loaded = match load_policy_for_staged(repo_root, &head_state, batch, env) {
        Ok(policy) => policy,
        Err(err) => return DiffReport::hard_error("policy_error", err),
    };
    record_bootstrap_if_needed(&loaded, &mut buckets);

    let merge_heads = match load_merge_heads(repo_root) {
        Ok(mh) => mh,
        Err(err) => {
            buckets
                .hard
                .push(Finding::new(None, None, "merge_head", err));
            return finalize_report(&loaded, buckets);
        }
    };

    let entries = match diff_raw_entries(repo_root, &["--cached", head_state.treeish()]) {
        Ok(e) => e,
        Err(err) => {
            buckets
                .hard
                .push(Finding::new(None, None, "git_error", err));
            return finalize_report(&loaded, buckets);
        }
    };

    let parent_trees = load_parent_trees_if_merging(
        repo_root,
        &head_state,
        merge_heads.as_deref(),
        &entries,
        &mut buckets,
    );
    let ctx = EvalCtx {
        repo_root,
        base_treeish: head_state.treeish(),
        source: TreeSource::Index,
        loaded: &loaded,
    };
    for entry in &entries {
        if parent_trees
            .as_ref()
            .is_some_and(|trees| trees.entry_matches_any_parent(entry))
        {
            continue;
        }
        evaluate_git_entry(&ctx, entry, batch, &mut buckets);
    }

    finalize_report(&loaded, buckets)
}

fn run_working_tree_mode(repo_root: &Path, batch: &mut CatFileBatch, env: &GuardEnv) -> DiffReport {
    let mut buckets = ReportBuckets::default();
    collect_index_flag_violations(repo_root, &mut buckets);

    let head_state = match head_or_empty_tree(repo_root) {
        Ok(state) => state,
        Err(err) => return DiffReport::hard_error("git_error", err),
    };
    let loaded = match load_policy_for_working_tree(repo_root, &head_state, batch, env) {
        Ok(policy) => policy,
        Err(err) => return DiffReport::hard_error("policy_error", err),
    };
    record_bootstrap_if_needed(&loaded, &mut buckets);

    let merge_heads = match load_merge_heads(repo_root) {
        Ok(mh) => mh,
        Err(err) => {
            buckets
                .hard
                .push(Finding::new(None, None, "merge_head", err));
            return finalize_report(&loaded, buckets);
        }
    };

    let staged_entries = match diff_raw_entries(repo_root, &["--cached", head_state.treeish()]) {
        Ok(e) => e,
        Err(err) => {
            buckets
                .hard
                .push(Finding::new(None, None, "git_error", err));
            return finalize_report(&loaded, buckets);
        }
    };

    let parent_trees = load_parent_trees_if_merging(
        repo_root,
        &head_state,
        merge_heads.as_deref(),
        &staged_entries,
        &mut buckets,
    );

    let idx_ctx = EvalCtx {
        repo_root,
        base_treeish: head_state.treeish(),
        source: TreeSource::Index,
        loaded: &loaded,
    };
    let mut staged_paths: HashSet<String> = HashSet::new();
    for entry in &staged_entries {
        staged_paths.insert(entry.effective_path().to_owned());
        if parent_trees
            .as_ref()
            .is_some_and(|trees| trees.entry_matches_any_parent(entry))
        {
            continue;
        }
        evaluate_git_entry(&idx_ctx, entry, batch, &mut buckets);
    }

    evaluate_working_tree_pass(
        repo_root,
        &head_state,
        &staged_paths,
        &loaded,
        batch,
        &mut buckets,
    );

    finalize_report(&loaded, buckets)
}

fn evaluate_working_tree_pass(
    repo_root: &Path,
    head_state: &HeadState,
    staged_paths: &HashSet<String>,
    loaded: &LoadedPolicy,
    batch: &mut CatFileBatch,
    buckets: &mut ReportBuckets,
) {
    let mut dirty_paths: HashSet<String> = HashSet::new();
    match diff_raw_entries(repo_root, &[]) {
        Ok(entries) => {
            for e in entries {
                dirty_paths.insert(e.effective_path().to_owned());
                dirty_paths.insert(e.old_path);
            }
        }
        Err(err) => {
            buckets
                .hard
                .push(Finding::new(None, None, "git_error", err));
            return;
        }
    }

    let wt_ctx = EvalCtx {
        repo_root,
        base_treeish: head_state.treeish(),
        source: TreeSource::WorkingTree,
        loaded,
    };
    match diff_raw_entries(repo_root, &[head_state.treeish()]) {
        Ok(wt_entries) => {
            for entry in &wt_entries {
                let path = entry.effective_path();
                if !dirty_paths.contains(path)
                    && !dirty_paths.contains(&entry.old_path)
                    && staged_paths.contains(path)
                {
                    continue;
                }
                evaluate_worktree_entry(&wt_ctx, entry, batch, buckets);
            }
        }
        Err(err) => buckets
            .hard
            .push(Finding::new(None, None, "git_error", err)),
    }

    match list_untracked(repo_root) {
        Ok(untracked) => {
            for rel_path in untracked {
                evaluate_untracked_file(&wt_ctx, &rel_path, batch, buckets);
            }
        }
        Err(err) => buckets
            .hard
            .push(Finding::new(None, None, "git_error", err)),
    }
}

fn load_parent_trees_if_merging(
    repo_root: &Path,
    head_state: &HeadState,
    merge_heads: Option<&[String]>,
    entries: &[RawDiffEntry],
    buckets: &mut ReportBuckets,
) -> Option<MergeParentTrees> {
    let parents = merge_heads?;
    let mut paths: Vec<&str> = Vec::with_capacity(entries.len());
    for entry in entries {
        paths.push(entry.effective_path());
        if entry.new_path.is_some() {
            paths.push(entry.old_path.as_str());
        }
    }
    match MergeParentTrees::load(repo_root, head_state, parents, &paths) {
        Ok(trees) => Some(trees),
        Err(err) => {
            buckets
                .hard
                .push(Finding::new(None, None, "merge_head", err));
            None
        }
    }
}

fn collect_index_flag_violations(repo_root: &Path, buckets: &mut ReportBuckets) {
    match check_index_flags(repo_root) {
        Ok(violations) => {
            for (path, reason) in violations {
                buckets
                    .hard
                    .push(Finding::new(Some(path), None, "index_flag", reason));
            }
        }
        Err(err) => buckets
            .hard
            .push(Finding::new(None, None, "git_error", err)),
    }
}

fn record_bootstrap_if_needed(loaded: &LoadedPolicy, buckets: &mut ReportBuckets) {
    if loaded.bootstrap_init {
        buckets.self_protection.push(Finding::new(
            Some(CONFIG_REL_PATH.to_owned()),
            None,
            "bootstrap_init",
            "initial .quality-gate.json onboarding requires review (bootstrap_init)",
        ));
    }
}

fn finalize_report(loaded: &LoadedPolicy, mut buckets: ReportBuckets) -> DiffReport {
    apply_suppression_budget(loaded, &mut buckets);
    DiffReport::from_buckets(
        loaded.bootstrap_init,
        buckets.hard,
        buckets.self_protection,
        buckets.protected,
    )
}

fn apply_suppression_budget(loaded: &LoadedPolicy, buckets: &mut ReportBuckets) {
    let Some(project) = loaded.engine.project() else {
        return;
    };
    let all_paths: BTreeSet<&str> = buckets
        .index_scoped_excess
        .keys()
        .chain(buckets.worktree_scoped_excess.keys())
        .map(String::as_str)
        .collect();

    let mut per_path: Vec<(String, Vec<ScopedSuppressionFinding>)> = Vec::new();
    let mut total_excess = 0usize;

    for path in all_paths {
        let idx_items = buckets.index_scoped_excess.get(path);
        let wt_items = buckets.worktree_scoped_excess.get(path);
        let idx_len = idx_items.map_or(0, Vec::len);
        let wt_len = wt_items.map_or(0, Vec::len);
        let chosen = if wt_len >= idx_len {
            wt_items
        } else {
            idx_items
        };
        if let Some(items) = chosen
            && !items.is_empty()
        {
            total_excess += items.len();
            per_path.push((path.to_owned(), items.clone()));
        }
    }

    if total_excess > project.protect.max_new_suppressions {
        for (path, items) in per_path {
            for item in items {
                buckets.hard.push(Finding::new(
                    Some(path.clone()),
                    Some(item.line),
                    "suppression_budget_exceeded",
                    format!(
                        "new scoped suppression '{}:{}' exceeds protect.max_new_suppressions ({total_excess} total > {})",
                        item.tool, item.rule, project.protect.max_new_suppressions
                    ),
                ));
            }
        }
    }
}

fn evaluate_git_entry(
    ctx: &EvalCtx<'_>,
    entry: &RawDiffEntry,
    batch: &mut CatFileBatch,
    buckets: &mut ReportBuckets,
) {
    let path = entry.effective_path();
    if path == CONFIG_REL_PATH || entry.old_path == CONFIG_REL_PATH {
        if entry.old_path != CONFIG_REL_PATH {
            classify_single_path(&entry.old_path, &ctx.loaded.engine, buckets);
            record_deleted_manifest(&entry.old_path, buckets);
        }
        evaluate_config_git_entry(entry, ctx.loaded, batch, buckets);
        return;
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
        record_deleted_manifest(path, buckets);
        return;
    }
    if matches!(entry.status, DiffStatus::Renamed(_)) {
        record_deleted_manifest(&entry.old_path, buckets);
    }
    if !is_regular_git_mode(&entry.new_mode) || should_skip_body_read(path) {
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
            record_deleted_manifest(&entry.old_path, buckets);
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
        record_deleted_manifest(&entry.old_path, buckets);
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
        Err(err) => buckets
            .hard
            .push(Finding::new(Some(path.to_owned()), None, "git_error", err)),
    }
}

fn evaluate_worktree_entry(
    ctx: &EvalCtx<'_>,
    entry: &RawDiffEntry,
    batch: &mut CatFileBatch,
    buckets: &mut ReportBuckets,
) {
    let path = entry.effective_path();
    if path == CONFIG_REL_PATH || entry.old_path == CONFIG_REL_PATH {
        if entry.old_path != CONFIG_REL_PATH {
            classify_single_path(&entry.old_path, &ctx.loaded.engine, buckets);
            record_deleted_manifest(&entry.old_path, buckets);
        }
        evaluate_config_disk_entry(ctx.repo_root, entry, ctx.loaded, buckets);
        return;
    }

    if handle_gitlink_if_present(entry, &ctx.loaded.engine, buckets) {
        return;
    }

    if entry.status == DiffStatus::Deleted {
        classify_entry_paths(entry, &ctx.loaded.engine, buckets);
        record_deleted_manifest(path, buckets);
        match fs::symlink_metadata(ctx.repo_root.join(path)) {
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
        record_deleted_manifest(&entry.old_path, buckets);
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
        record_deleted_manifest(&entry.old_path, buckets);
    }
    match read_link_raw_bytes(full) {
        Ok(target_bytes) => evaluate_symlink(
            ctx.repo_root,
            path,
            &target_bytes,
            TreeSource::WorkingTree,
            batch,
            &ctx.loaded.engine,
            buckets,
        ),
        Err(err) => buckets.hard.push(Finding::new(
            Some(path.to_owned()),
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

    if is_manifest {
        let renamed_manifest_before = if entry.old_path == path {
            before_blob.clone()
        } else {
            match load_base_manifest_blob(ctx.repo_root, ctx.base_treeish, path, batch) {
                Ok(blob) => blob,
                Err(err) => {
                    buckets
                        .hard
                        .push(Finding::new(Some(path.to_owned()), None, "git_error", err));
                    return;
                }
            }
        };
        let manifest_before_text = extract_before_text(renamed_manifest_before.as_ref(), true);
        evaluate_manifest_text(
            path,
            manifest_before_text,
            after_text,
            &ctx.loaded.engine,
            buckets,
        );
    }

    let code_before = if should_reset_code_before(entry, &ctx.loaded.engine) {
        None
    } else {
        extract_before_text(before_blob.as_ref(), false)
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
    if lexer_mode_for_path(old_p) != lexer_mode_for_path(new_p) {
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

fn evaluate_untracked_file(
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
        match read_link_raw_bytes(&full) {
            Ok(target_bytes) => evaluate_symlink(
                ctx.repo_root,
                rel_path,
                &target_bytes,
                TreeSource::WorkingTree,
                batch,
                &ctx.loaded.engine,
                buckets,
            ),
            Err(err) => buckets.hard.push(Finding::new(
                Some(rel_path.to_owned()),
                None,
                "worktree_error",
                err,
            )),
        }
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

fn record_deleted_manifest(path: &str, buckets: &mut ReportBuckets) {
    if classify_mixed_manifest(path).is_some() {
        buckets.protected.push(Finding::new(
            Some(path.to_owned()),
            None,
            "mixed_manifest",
            format!("deletion of mixed manifest '{path}' requires review"),
        ));
    }
}

fn evaluate_config_git_entry(
    entry: &RawDiffEntry,
    loaded: &LoadedPolicy,
    batch: &mut CatFileBatch,
    buckets: &mut ReportBuckets,
) {
    if entry.status == DiffStatus::Deleted || entry.effective_path() != CONFIG_REL_PATH {
        buckets.hard.push(Finding::new(
            Some(CONFIG_REL_PATH.to_owned()),
            None,
            "config_deleted",
            ".quality-gate.json must not be deleted or renamed away (fail-closed)",
        ));
        return;
    }
    if !is_regular_git_mode(&entry.new_mode) {
        buckets.hard.push(Finding::new(
            Some(CONFIG_REL_PATH.to_owned()),
            None,
            "config_invalid_mode",
            format!(
                ".quality-gate.json must be a regular file (got mode {}) (fail-closed)",
                entry.new_mode
            ),
        ));
        return;
    }
    match batch.get_blob(&entry.new_oid) {
        Ok(CachedBlob::Small(bytes)) => {
            validate_and_record_config(&bytes, loaded, buckets);
        }
        Ok(CachedBlob::Oversized { .. }) => {
            buckets.hard.push(Finding::new(
                Some(CONFIG_REL_PATH.to_owned()),
                None,
                "config_invalid",
                ".quality-gate.json exceeds 1 MiB limit (fail-closed)",
            ));
        }
        Err(err) => buckets.hard.push(Finding::new(
            Some(CONFIG_REL_PATH.to_owned()),
            None,
            "git_error",
            err,
        )),
    }
}

fn evaluate_config_disk_entry(
    repo_root: &Path,
    entry: &RawDiffEntry,
    loaded: &LoadedPolicy,
    buckets: &mut ReportBuckets,
) {
    if entry.status == DiffStatus::Deleted || entry.effective_path() != CONFIG_REL_PATH {
        buckets.hard.push(Finding::new(
            Some(CONFIG_REL_PATH.to_owned()),
            None,
            "config_deleted",
            ".quality-gate.json must not be deleted or renamed away (fail-closed)",
        ));
        return;
    }
    let full = repo_root.join(CONFIG_REL_PATH);
    let meta = match fs::symlink_metadata(&full) {
        Ok(m) => m,
        Err(err) => {
            buckets.hard.push(Finding::new(
                Some(CONFIG_REL_PATH.to_owned()),
                None,
                "config_invalid",
                format!("failed to stat .quality-gate.json: {err}"),
            ));
            return;
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        buckets.hard.push(Finding::new(
            Some(CONFIG_REL_PATH.to_owned()),
            None,
            "config_invalid_mode",
            ".quality-gate.json must be a regular file, not a symlink (fail-closed)",
        ));
        return;
    }
    match read_file_utf8_bounded(&full, MAX_CONFIG_BYTES, CONFIG_REL_PATH) {
        Ok(raw) => validate_and_record_config(raw.as_bytes(), loaded, buckets),
        Err(err) => buckets.hard.push(Finding::new(
            Some(CONFIG_REL_PATH.to_owned()),
            None,
            "config_invalid",
            err.to_string(),
        )),
    }
}

fn validate_and_record_config(bytes: &[u8], loaded: &LoadedPolicy, buckets: &mut ReportBuckets) {
    match validate_target_config_bytes(
        bytes,
        loaded.base_min_version.as_deref(),
        loaded.engine.embedded(),
    ) {
        Ok(()) => {
            if !loaded.bootstrap_init {
                buckets.self_protection.push(Finding::new(
                    Some(CONFIG_REL_PATH.to_owned()),
                    None,
                    "self_protection_config",
                    "modification of .quality-gate.json requires review",
                ));
            }
        }
        Err(err) => buckets.hard.push(Finding::new(
            Some(CONFIG_REL_PATH.to_owned()),
            None,
            "config_invalid",
            err,
        )),
    }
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
        Ok(RepoPathTier::Protected) => buckets.protected.push(Finding::new(
            Some(path.to_owned()),
            None,
            "protected_path",
            format!("modification of protected path '{path}' requires review"),
        )),
        Err(err) => buckets.hard.push(Finding::new(
            Some(path.to_owned()),
            None,
            "policy_error",
            err,
        )),
    }
}

fn read_worktree_file(
    repo_root: &Path,
    rel_path: &str,
    meta: &fs::Metadata,
) -> Result<Option<CachedBlob>, String> {
    if !meta.file_type().is_file() {
        return Err(format!(
            "unsupported special file '{rel_path}' in working tree (fail-closed)"
        ));
    }
    if should_skip_body_read(rel_path) {
        return Ok(None);
    }

    let full = repo_root.join(rel_path);
    let mut file =
        File::open(&full).map_err(|err| format!("failed to open '{rel_path}': {err}"))?;
    if meta.len() > MAX_SOURCE_BLOB_BYTES {
        let mut prefix = [0u8; BINARY_SNIFF_BYTES];
        let mut read_total = 0;
        while read_total < prefix.len() {
            match file.read(&mut prefix[read_total..]) {
                Ok(0) => break,
                Ok(n) => read_total += n,
                Err(err) if err.kind() == ErrorKind::Interrupted => {}
                Err(err) => return Err(format!("failed to sniff '{rel_path}': {err}")),
            }
        }
        return Ok(Some(CachedBlob::Oversized {
            has_nul_in_prefix: prefix[..read_total].contains(&0),
            starts_with_shebang: prefix[..read_total].starts_with(b"#!"),
            size: meta.len(),
        }));
    }

    let mut buf = Vec::new();
    file.take(MAX_SOURCE_BLOB_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| format!("failed to read '{rel_path}': {err}"))?;
    if buf.len() as u64 > MAX_SOURCE_BLOB_BYTES {
        let sniff_len = buf.len().min(BINARY_SNIFF_BYTES);
        Ok(Some(CachedBlob::Oversized {
            has_nul_in_prefix: buf[..sniff_len].contains(&0),
            starts_with_shebang: buf[..sniff_len].starts_with(b"#!"),
            size: buf.len() as u64,
        }))
    } else {
        Ok(Some(CachedBlob::Small(Arc::from(buf))))
    }
}

fn validate_after_blob<'a>(
    path: &str,
    after: &'a CachedBlob,
    is_manifest: bool,
    is_code: bool,
    buckets: &mut ReportBuckets,
) -> Option<&'a str> {
    let after_bytes = match after {
        CachedBlob::Oversized {
            has_nul_in_prefix,
            starts_with_shebang,
            size,
        } => {
            if !is_manifest && !is_code && !*starts_with_shebang && *has_nul_in_prefix {
                return None;
            }
            buckets.hard.push(Finding::new(
                Some(path.to_owned()),
                None,
                "blob_size_limit",
                format!("file '{path}' ({size} bytes) exceeds 16 MiB source limit (fail-closed)"),
            ));
            return None;
        }
        CachedBlob::Small(bytes) => bytes,
    };

    let is_strict_text = is_manifest || is_code || after_bytes.starts_with(b"#!");
    if !is_strict_text {
        let sniff_len = after_bytes.len().min(BINARY_SNIFF_BYTES);
        if after_bytes[..sniff_len].contains(&0) {
            return None;
        }
    }

    if after_bytes.contains(&0) {
        buckets.hard.push(Finding::new(
            Some(path.to_owned()),
            None,
            "invalid_encoding",
            format!("file '{path}' contains NUL bytes (fail-closed)"),
        ));
        return None;
    }

    let Ok(after_text) = std::str::from_utf8(after_bytes) else {
        buckets.hard.push(Finding::new(
            Some(path.to_owned()),
            None,
            "invalid_encoding",
            format!("file '{path}' is not valid UTF-8 (fail-closed)"),
        ));
        return None;
    };

    Some(after_text)
}

fn extract_before_text(before: Option<&CachedBlob>, is_manifest: bool) -> Option<&str> {
    let CachedBlob::Small(bytes) = before? else {
        return None;
    };
    if !is_manifest && bytes.contains(&0) {
        return None;
    }
    std::str::from_utf8(bytes).ok()
}

fn evaluate_manifest_text(
    path: &str,
    before: Option<&str>,
    after: &str,
    engine: &PolicyEngine,
    buckets: &mut ReportBuckets,
) {
    let decision = check_manifest_diff_optional(Path::new(path), before, Some(after), engine);
    match decision.kind() {
        DecisionKind::Allow => {}
        DecisionKind::Ask | DecisionKind::ForceAsk => {
            buckets.protected.push(Finding::new(
                Some(path.to_owned()),
                None,
                "mixed_manifest",
                decision
                    .reason()
                    .unwrap_or("mixed manifest modification requires review"),
            ));
        }
        DecisionKind::Deny => {
            let reason = decision
                .reason()
                .unwrap_or("mixed manifest validation failed");
            if reason.ends_with("requires approval") {
                buckets.protected.push(Finding::new(
                    Some(path.to_owned()),
                    None,
                    "mixed_manifest",
                    reason,
                ));
            } else {
                buckets.hard.push(Finding::new(
                    Some(path.to_owned()),
                    None,
                    "mixed_manifest_error",
                    reason,
                ));
            }
        }
    }
}

fn evaluate_code_guards(
    ctx: &EvalCtx<'_>,
    path: &str,
    before: Option<&str>,
    after: &str,
    buckets: &mut ReportBuckets,
) {
    let engine = &ctx.loaded.engine;
    let rel_path = Path::new(path);
    let sup = scan_suppression_ratchet(rel_path, before, after, engine);

    for item in sup.bare_violations {
        buckets.hard.push(Finding::new(
            Some(path.to_owned()),
            Some(item.line),
            "bare_suppression",
            format!("Level 1 bare/file suppression '{}' is denied", item.marker),
        ));
    }
    for item in sup.unjustified_security {
        buckets.hard.push(Finding::new(
            Some(path.to_owned()),
            Some(item.line),
            "unjustified_security_suppression",
            format!(
                "Level 1 security suppression '{}' requires substantive justification",
                item.marker
            ),
        ));
    }
    for item in sup.justified_security {
        buckets.protected.push(Finding::new(
            Some(path.to_owned()),
            Some(item.line),
            "security_suppression",
            format!(
                "justified security suppression '{}' requires review",
                item.marker
            ),
        ));
    }

    record_scoped_excess_if_applicable(ctx, path, sup.scoped_excess, buckets);

    for tamper in scan_test_tampering(rel_path, before, after, engine) {
        buckets.hard.push(Finding::new(
            Some(path.to_owned()),
            Some(tamper.line),
            "test_tampering",
            format!("test-tampering marker '{}' is not allowed", tamper.marker),
        ));
    }
}

fn record_scoped_excess_if_applicable(
    ctx: &EvalCtx<'_>,
    path: &str,
    scoped_excess: Vec<ScopedSuppressionFinding>,
    buckets: &mut ReportBuckets,
) {
    if scoped_excess.is_empty() {
        return;
    }
    let Some(project) = ctx.loaded.engine.project() else {
        return;
    };
    if is_ignored_suppression_path(path, &project.protect.ignore_suppression_paths) {
        match has_symlink_ancestor(ctx.repo_root, path, ctx.source) {
            Ok(false) => return,
            Ok(true) => {}
            Err(err) => {
                buckets
                    .hard
                    .push(Finding::new(Some(path.to_owned()), None, "git_error", err));
            }
        }
    }

    let map = match ctx.source {
        TreeSource::WorkingTree => &mut buckets.worktree_scoped_excess,
        TreeSource::Commit(_) | TreeSource::Index => &mut buckets.index_scoped_excess,
    };
    map.entry(path.to_owned())
        .or_default()
        .extend(scoped_excess);
}
