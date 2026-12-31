//! Evaluation of `.quality-gate.json` entries across Git and working-tree diffs.

use std::fs;
use std::path::Path;

use crate::policy::read_verified_regular_bytes;

use super::Finding;
use super::batch::{CachedBlob, CatFileBatch};
use super::eval::ReportBuckets;
use super::plumbing::{DiffStatus, RawDiffEntry};
use super::policy_load::{
    CONFIG_REL_PATH, LoadedPolicy, MAX_CONFIG_BYTES, is_regular_git_mode,
    validate_target_config_bytes,
};

pub(super) fn evaluate_config_git_entry(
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

pub(super) fn evaluate_config_disk_entry(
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
    match read_verified_regular_bytes(&full, &meta, MAX_CONFIG_BYTES, CONFIG_REL_PATH) {
        Ok(bytes) => validate_and_record_config(&bytes, loaded, buckets),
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
