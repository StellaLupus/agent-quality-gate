//! Blob/worktree reading, encoding validation, manifest diffing, and code-guard evaluation.

use std::fs::{self, File};
use std::io::{ErrorKind, Read as _};
use std::path::Path;
use std::sync::Arc;

use crate::guards::manifests::{ManifestDiffOutcome, classify_manifest_diff_optional};
use crate::guards::suppressions::{ScopedSuppressionFinding, scan_suppression_ratchet};
use crate::guards::test_tamper::scan_test_tampering;
use crate::policy::PolicyEngine;

use super::Finding;
use super::batch::{BINARY_SNIFF_BYTES, CachedBlob, MAX_SOURCE_BLOB_BYTES};
use super::classify::{is_ignored_suppression_path, should_skip_body_read};
use super::eval::{EvalCtx, ReportBuckets};
use super::symlink::{TreeSource, has_symlink_ancestor_cached};

pub(super) fn read_worktree_file(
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

pub(super) fn validate_after_blob<'a>(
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

pub(super) fn extract_manifest_before_text<'a>(
    path: &str,
    before: Option<&'a CachedBlob>,
    buckets: &mut ReportBuckets,
) -> Result<Option<&'a str>, ()> {
    let Some(blob) = before else {
        return Ok(None);
    };
    let bytes = match blob {
        CachedBlob::Oversized { size, .. } => {
            buckets.hard.push(Finding::new(
                Some(path.to_owned()),
                None,
                "blob_size_limit",
                format!(
                    "base manifest '{path}' ({size} bytes) exceeds 16 MiB source limit (fail-closed)"
                ),
            ));
            return Err(());
        }
        CachedBlob::Small(bytes) => bytes,
    };
    if bytes.contains(&0) {
        buckets.hard.push(Finding::new(
            Some(path.to_owned()),
            None,
            "invalid_encoding",
            format!("base manifest '{path}' contains NUL bytes (fail-closed)"),
        ));
        return Err(());
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        buckets.hard.push(Finding::new(
            Some(path.to_owned()),
            None,
            "invalid_encoding",
            format!("base manifest '{path}' is not valid UTF-8 (fail-closed)"),
        ));
        return Err(());
    };
    Ok(Some(text))
}

pub(super) fn extract_code_before_text(before: Option<&CachedBlob>) -> Option<&str> {
    let CachedBlob::Small(bytes) = before? else {
        return None;
    };
    if bytes.contains(&0) {
        return None;
    }
    std::str::from_utf8(bytes).ok()
}

pub(super) fn evaluate_manifest_text(
    path: &str,
    before: Option<&str>,
    after: &str,
    engine: &PolicyEngine,
    buckets: &mut ReportBuckets,
) {
    match classify_manifest_diff_optional(Path::new(path), before, Some(after), engine) {
        ManifestDiffOutcome::Clean => {}
        ManifestDiffOutcome::ProtectedChange(reason) => {
            buckets.protected.push(Finding::new(
                Some(path.to_owned()),
                None,
                "mixed_manifest",
                reason,
            ));
        }
        ManifestDiffOutcome::ParseError(err) => {
            buckets.hard.push(Finding::new(
                Some(path.to_owned()),
                None,
                "mixed_manifest_error",
                err.to_string(),
            ));
        }
    }
}

pub(super) fn evaluate_code_guards(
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
    let self_set = ctx.loaded.engine.embedded().project_self_protection_set();
    if !self_set.is_match(path)
        && is_ignored_suppression_path(path, &project.protect.ignore_suppression_paths)
    {
        let mut symlink_ancestor_found = false;
        match has_symlink_ancestor_cached(
            ctx.repo_root,
            path,
            ctx.source,
            &mut buckets.ancestor_cache,
        ) {
            Ok(true) => symlink_ancestor_found = true,
            Ok(false) => {}
            Err(err) => {
                buckets
                    .hard
                    .push(Finding::new(Some(path.to_owned()), None, "git_error", err));
                symlink_ancestor_found = true;
            }
        }
        if !symlink_ancestor_found && ctx.check_worktree_symlink_ancestors {
            match has_symlink_ancestor_cached(
                ctx.repo_root,
                path,
                TreeSource::WorkingTree,
                &mut buckets.ancestor_cache,
            ) {
                Ok(true) => symlink_ancestor_found = true,
                Ok(false) => {}
                Err(err) => {
                    buckets.hard.push(Finding::new(
                        Some(path.to_owned()),
                        None,
                        "worktree_error",
                        err,
                    ));
                    symlink_ancestor_found = true;
                }
            }
        }
        if !symlink_ancestor_found {
            return;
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
