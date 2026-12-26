//! Core evaluation pipeline connecting Git plumbing, policy loading, and content guards.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;

use globset::GlobSet;

use crate::guards::suppressions::ScopedSuppressionFinding;
use crate::policy::{GuardEnv, build_glob_set};

use super::batch::CatFileBatch;
use super::entry::{
    check_deleted_worktree_path_not_special, evaluate_git_entry, evaluate_untracked_file,
    evaluate_worktree_entry,
};
use super::plumbing::{
    DiffStatus, HeadState, RawDiffEntry, TreeEntry, check_index_flags, diff_raw_entries,
    find_repo_root, head_or_empty_tree, is_zero_oid, list_untracked, load_merge_heads,
    ls_tree_entries, merge_base, resolve_commit, scan_base_commits_for_ci_skip, validate_base_ref,
};
use super::policy_load::{
    CONFIG_REL_PATH, LoadedPolicy, load_policy_for_base, load_policy_for_staged,
    load_policy_for_working_tree,
};
use super::symlink::{SymlinkAncestorCache, TreeSource, is_symlink_mode};
use super::{DiffMode, DiffReport, Finding};

#[derive(Default)]
pub(super) struct ReportBuckets {
    pub(super) hard: Vec<Finding>,
    pub(super) self_protection: Vec<Finding>,
    pub(super) protected: Vec<Finding>,
    pub(super) index_scoped_excess: HashMap<String, Vec<ScopedSuppressionFinding>>,
    pub(super) worktree_scoped_excess: HashMap<String, Vec<ScopedSuppressionFinding>>,
    pub(super) ancestor_cache: SymlinkAncestorCache,
}

pub(super) struct EvalCtx<'a> {
    pub(super) repo_root: &'a Path,
    pub(super) base_treeish: &'a str,
    pub(super) source: TreeSource<'a>,
    pub(super) check_worktree_symlink_ancestors: bool,
    pub(super) loaded: &'a LoadedPolicy,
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
        if path == CONFIG_REL_PATH || entry.old_path == CONFIG_REL_PATH {
            return false;
        }
        if entry.status == DiffStatus::Deleted {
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
        check_worktree_symlink_ancestors: false,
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
        check_worktree_symlink_ancestors: false,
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
        check_worktree_symlink_ancestors: true,
        loaded: &loaded,
    };
    let mut staged_paths: HashSet<String> = HashSet::new();
    let mut merge_skipped_paths: HashSet<String> = HashSet::new();
    for entry in &staged_entries {
        staged_paths.insert(entry.effective_path().to_owned());
        if parent_trees
            .as_ref()
            .is_some_and(|trees| trees.entry_matches_any_parent(entry))
        {
            merge_skipped_paths.insert(entry.effective_path().to_owned());
            continue;
        }
        evaluate_git_entry(&idx_ctx, entry, batch, &mut buckets);
    }

    evaluate_working_tree_pass(
        repo_root,
        &head_state,
        &staged_paths,
        &merge_skipped_paths,
        &loaded,
        batch,
        &mut buckets,
    );

    finalize_report(&loaded, buckets)
}

struct WorktreeDirtyState {
    dirty_paths: HashSet<String>,
    deleted_or_renamed_old_paths: Vec<String>,
}

enum IgnoreSetFilter {
    Empty,
    Compiled(GlobSet),
    FailClosedMatchAll,
}

impl IgnoreSetFilter {
    fn from_policy(loaded: &LoadedPolicy) -> Self {
        let Some(project) = loaded.engine.project() else {
            return Self::Empty;
        };
        let globs = &project.protect.ignore_suppression_paths;
        if globs.is_empty() {
            return Self::Empty;
        }
        build_glob_set(globs).map_or(Self::FailClosedMatchAll, Self::Compiled)
    }

    fn matches(&self, path: &str) -> bool {
        match self {
            Self::Empty => false,
            Self::Compiled(set) => set.is_match(path),
            Self::FailClosedMatchAll => true,
        }
    }
}

fn collect_worktree_dirty_state(repo_root: &Path) -> Result<WorktreeDirtyState, String> {
    let entries = diff_raw_entries(repo_root, &[])?;
    let mut dirty_paths = HashSet::new();
    let mut deleted_or_renamed_old_paths = Vec::new();
    for e in entries {
        if e.status == DiffStatus::Deleted || matches!(e.status, DiffStatus::Renamed(_)) {
            deleted_or_renamed_old_paths.push(e.old_path.clone());
        }
        dirty_paths.insert(e.effective_path().to_owned());
        dirty_paths.insert(e.old_path);
    }
    Ok(WorktreeDirtyState {
        dirty_paths,
        deleted_or_renamed_old_paths,
    })
}

fn should_skip_worktree_entry(
    entry: &RawDiffEntry,
    dirty_paths: &HashSet<String>,
    staged_paths: &HashSet<String>,
    merge_skipped_paths: &HashSet<String>,
    ignore_filter: &IgnoreSetFilter,
) -> bool {
    let path = entry.effective_path();
    !dirty_paths.contains(path)
        && !dirty_paths.contains(&entry.old_path)
        && staged_paths.contains(path)
        && (merge_skipped_paths.contains(path)
            || (!ignore_filter.matches(path) && !is_symlink_mode(&entry.new_mode)))
}

fn evaluate_working_tree_pass(
    repo_root: &Path,
    head_state: &HeadState,
    staged_paths: &HashSet<String>,
    merge_skipped_paths: &HashSet<String>,
    loaded: &LoadedPolicy,
    batch: &mut CatFileBatch,
    buckets: &mut ReportBuckets,
) {
    let dirty_state = match collect_worktree_dirty_state(repo_root) {
        Ok(state) => state,
        Err(err) => {
            buckets
                .hard
                .push(Finding::new(None, None, "git_error", err));
            return;
        }
    };

    let wt_ctx = EvalCtx {
        repo_root,
        base_treeish: head_state.treeish(),
        source: TreeSource::WorkingTree,
        check_worktree_symlink_ancestors: false,
        loaded,
    };
    let ignore_filter = IgnoreSetFilter::from_policy(loaded);
    let mut evaluated_wt_paths: HashSet<String> = HashSet::new();

    match diff_raw_entries(repo_root, &[head_state.treeish()]) {
        Ok(wt_entries) => {
            for entry in &wt_entries {
                let path = entry.effective_path();
                if should_skip_worktree_entry(
                    entry,
                    &dirty_state.dirty_paths,
                    staged_paths,
                    merge_skipped_paths,
                    &ignore_filter,
                ) {
                    if entry.status == DiffStatus::Deleted
                        || matches!(entry.status, DiffStatus::Renamed(_))
                    {
                        check_deleted_worktree_path_not_special(
                            repo_root,
                            &entry.old_path,
                            buckets,
                        );
                    }
                    continue;
                }
                evaluated_wt_paths.insert(path.to_owned());
                evaluated_wt_paths.insert(entry.old_path.clone());
                evaluate_worktree_entry(&wt_ctx, entry, batch, buckets);
            }
        }
        Err(err) => buckets
            .hard
            .push(Finding::new(None, None, "git_error", err)),
    }

    for path in &dirty_state.deleted_or_renamed_old_paths {
        if !evaluated_wt_paths.contains(path) {
            check_deleted_worktree_path_not_special(repo_root, path, buckets);
        }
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
