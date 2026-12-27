//! Shared file-mutation, edit reconstruction, `NotebookEdit`, and `manage_task` evaluators.

use std::fs::{self, File};
use std::io::{ErrorKind, Read as _};
use std::path::Path;

use serde_json::{Map, Value};

use crate::guards::manifests::{apply_replace, check_manifest_diff_by_kind};
use crate::guards::paths::{
    PathContext, PathOp, ResolvedPath, check_path, classify_mixed_manifest, resolve_path, strictest,
};
use crate::guards::shell::check_shell_command;
use crate::guards::suppressions::{
    check_suppressions, check_suppressions_with_lexer_path, is_prose_data_or_lock_path,
};
use crate::guards::test_tamper::check_test_tampering;
use crate::policy::{PolicyEngine, PolicyError};
use crate::{Decision, DecisionKind};

#[cfg(unix)]
use crate::guards::paths::resolve_path_literal;

use super::envelope::{optional_bool_any, require_str, require_str_any, validate_path_str};
use super::mcp::check_manifest_path_tier;

pub(crate) const MAX_FILE_BYTES: usize = 16 * 1024 * 1024;

/// A single sequential replacement step (`Edit` / `MultiEdit` / `edit` / `multiedit`).
#[derive(Debug, Clone)]
pub(crate) struct SeqEdit<'a> {
    pub target: &'a str,
    pub replacement: &'a str,
    pub replace_all: bool,
}

/// Key-name specification for extracting single/multi-edit arguments across clients.
#[derive(Debug, Clone, Copy)]
pub(crate) struct EditKeySpec<'a> {
    pub path: &'a [&'a str],
    pub old: &'a [&'a str],
    pub new: &'a [&'a str],
    pub replace_all: &'a [&'a str],
}

/// Evaluates single-edit tool calls (`claude` `Edit`, `opencode` `edit`).
pub(crate) fn eval_edit_tool(
    args: &Map<String, Value>,
    spec: EditKeySpec<'_>,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> (Option<String>, Decision) {
    let raw_path = match require_str_any(args, spec.path) {
        Ok(p) => p,
        Err(msg) => return (None, Decision::deny(msg)),
    };
    let step = match parse_seq_edit(args, spec) {
        Ok(s) => s,
        Err(msg) => return (Some(raw_path.to_owned()), Decision::deny(msg)),
    };
    (
        Some(raw_path.to_owned()),
        eval_sequential_edits(raw_path, &[step], ctx, engine),
    )
}

/// Evaluates multi-edit tool calls (`claude` `MultiEdit`, `opencode` `multiedit`).
pub(crate) fn eval_multiedit_tool(
    args: &Map<String, Value>,
    spec: EditKeySpec<'_>,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> (Option<String>, Decision) {
    let raw_path = match require_str_any(args, spec.path) {
        Ok(p) => p,
        Err(msg) => return (None, Decision::deny(msg)),
    };
    let Some(items) = args.get("edits").and_then(Value::as_array) else {
        return (
            Some(raw_path.to_owned()),
            Decision::deny("multiedit 'edits' must be a non-empty array (fail-closed)"),
        );
    };
    let mut steps = Vec::with_capacity(items.len());
    for item in items {
        let Some(obj) = item.as_object() else {
            return (
                Some(raw_path.to_owned()),
                Decision::deny("multiedit entry must be an object (fail-closed)"),
            );
        };
        match parse_seq_edit(obj, spec) {
            Ok(step) => steps.push(step),
            Err(msg) => return (Some(raw_path.to_owned()), Decision::deny(msg)),
        }
    }
    (
        Some(raw_path.to_owned()),
        eval_sequential_edits(raw_path, &steps, ctx, engine),
    )
}

fn parse_seq_edit<'a>(
    obj: &'a Map<String, Value>,
    spec: EditKeySpec<'_>,
) -> Result<SeqEdit<'a>, String> {
    let target = require_str_any(obj, spec.old)?;
    let replacement = require_str_any(obj, spec.new)?;
    let replace_all = optional_bool_any(obj, spec.replace_all)?.unwrap_or(false);
    Ok(SeqEdit {
        target,
        replacement,
        replace_all,
    })
}

/// Evaluates `write_file` / `Write` / `write` (with optional `append` mode).
pub(crate) fn eval_file_write(
    raw_path: &str,
    content: &str,
    append: bool,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> Decision {
    if let Err(msg) = validate_path_str(raw_path, "path") {
        return Decision::deny(msg);
    }
    let path = Path::new(raw_path);
    let mut verdict = check_path(path, PathOp::Write, ctx, engine);
    if verdict.kind() == DecisionKind::Deny {
        return verdict;
    }

    let resolved_list = match resolve_unique_paths(path, ctx) {
        Ok(list) => list,
        Err(err) => return err.to_decision(),
    };

    for resolved in &resolved_list {
        let next = eval_file_write_for_resolved(resolved, content, append, ctx, engine);
        verdict = strictest(verdict, next);
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    }
    verdict
}

fn eval_file_write_for_resolved(
    resolved: &ResolvedPath,
    content: &str,
    append: bool,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let require_utf8 = append || is_any_mixed_manifest(resolved);
    let before = match read_optional_before(&resolved.canonical, require_utf8) {
        Ok(val) => val,
        Err(msg) => return Decision::deny(msg),
    };

    let after = if append {
        let before_str = before.as_deref().unwrap_or("");
        if before_str.len().saturating_add(content.len()) > MAX_FILE_BYTES {
            return Decision::deny("file content after append exceeds 16 MiB limit (fail-closed)");
        }
        format!("{before_str}{content}")
    } else {
        if content.len() > MAX_FILE_BYTES {
            return Decision::deny("file content exceeds 16 MiB limit (fail-closed)");
        }
        content.to_owned()
    };

    check_resolved_content(resolved, before.as_deref(), &after, ctx, engine)
}

/// Evaluates sequential edits (`claude` `Edit`/`MultiEdit`, `opencode` `edit`/`multiedit`).
pub(crate) fn eval_sequential_edits(
    raw_path: &str,
    edits: &[SeqEdit<'_>],
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> Decision {
    if let Err(msg) = validate_path_str(raw_path, "path") {
        return Decision::deny(msg);
    }
    if edits.is_empty() {
        return Decision::deny("edits array must not be empty (fail-closed)");
    }
    let path = Path::new(raw_path);
    let mut verdict = check_path(path, PathOp::Write, ctx, engine);
    if verdict.kind() == DecisionKind::Deny {
        return verdict;
    }

    let resolved_list = match resolve_unique_paths(path, ctx) {
        Ok(list) => list,
        Err(err) => return err.to_decision(),
    };

    for resolved in &resolved_list {
        let next = eval_sequential_edits_for_resolved(resolved, edits, ctx, engine);
        verdict = strictest(verdict, next);
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    }
    verdict
}

fn eval_sequential_edits_for_resolved(
    resolved: &ResolvedPath,
    edits: &[SeqEdit<'_>],
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let before = match read_required_before(&resolved.canonical) {
        Ok(text) => text,
        Err(msg) => return Decision::deny(msg),
    };

    let mut after = before.clone();
    for step in edits {
        after = match checked_replace_bounded(
            &after,
            step.target,
            step.replacement,
            step.replace_all,
        ) {
            Ok(next) => next,
            Err(msg) => return Decision::deny(msg),
        };
    }

    check_resolved_content(resolved, Some(&before), &after, ctx, engine)
}

/// Evaluates Antigravity `edit_file` (`Target`+`Replacement` OR parallel non-overlapping `Edits`).
pub(crate) fn eval_agy_edit_file(
    args: &Map<String, Value>,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> (Option<String>, Decision) {
    let raw_path = match require_str(args, "Path").and_then(|p| validate_path_str(p, "Path")) {
        Ok(p) => p,
        Err(msg) => return (None, Decision::deny(msg)),
    };
    let target_opt = Some(raw_path.to_owned());

    let has_single = args.contains_key("Target") || args.contains_key("Replacement");
    let has_edits = args.contains_key("Edits");
    if has_single == has_edits {
        return (
            target_opt,
            Decision::deny(
                "edit_file requires either Target+Replacement or Edits, not both/neither (fail-closed)",
            ),
        );
    }

    let path = Path::new(raw_path);
    let mut verdict = check_path(path, PathOp::Write, ctx, engine);
    if verdict.kind() == DecisionKind::Deny {
        return (target_opt, verdict);
    }

    let resolved_list = match resolve_unique_paths(path, ctx) {
        Ok(list) => list,
        Err(err) => return (target_opt, err.to_decision()),
    };

    for resolved in &resolved_list {
        let next = eval_agy_edit_for_resolved(resolved, has_single, args, ctx, engine);
        verdict = strictest(verdict, next);
        if verdict.kind() == DecisionKind::Deny {
            return (target_opt, verdict);
        }
    }
    (target_opt, verdict)
}

fn eval_agy_edit_for_resolved(
    resolved: &ResolvedPath,
    has_single: bool,
    args: &Map<String, Value>,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let before = match read_required_before(&resolved.canonical) {
        Ok(text) => text,
        Err(msg) => return Decision::deny(msg),
    };

    let after = if has_single {
        match apply_agy_single_edit(&before, args) {
            Ok(text) => text,
            Err(msg) => return Decision::deny(msg),
        }
    } else {
        match apply_agy_parallel_edits(&before, args) {
            Ok(text) => text,
            Err(msg) => return Decision::deny(msg),
        }
    };

    check_resolved_content(resolved, Some(&before), &after, ctx, engine)
}

fn apply_agy_single_edit(before: &str, args: &Map<String, Value>) -> Result<String, String> {
    let target = require_str(args, "Target")?;
    let replacement = require_str(args, "Replacement")?;
    checked_replace_bounded(before, target, replacement, true)
}

fn checked_replace_bounded(
    before: &str,
    target: &str,
    replacement: &str,
    replace_all: bool,
) -> Result<String, String> {
    if target.is_empty() {
        return Err("partial edit target must not be empty (fail-closed)".to_owned());
    }
    let count = before.matches(target).count();
    if count == 0 {
        return Err("partial edit target not found in file (fail-closed)".to_owned());
    }
    if !replace_all && count > 1 {
        return Err(format!(
            "partial edit target matched {count} times in single-replace mode (fail-closed)"
        ));
    }
    let applied = if replace_all { count } else { 1 };
    let removed = applied.saturating_mul(target.len());
    let added = applied.saturating_mul(replacement.len());
    let predicted = before.len().saturating_sub(removed).saturating_add(added);
    if predicted > MAX_FILE_BYTES {
        return Err("edited file exceeds 16 MiB limit (fail-closed)".to_owned());
    }
    apply_replace(before, target, replacement, replace_all).map_err(|err| err.to_string())
}

fn apply_agy_parallel_edits(before: &str, args: &Map<String, Value>) -> Result<String, String> {
    let Some(items) = args.get("Edits").and_then(Value::as_array) else {
        return Err("edit_file 'Edits' must be a non-empty array (fail-closed)".to_owned());
    };
    if items.is_empty() {
        return Err("edit_file 'Edits' must not be empty (fail-closed)".to_owned());
    }

    let mut spans: Vec<(usize, usize, &str)> = Vec::new();
    for item in items {
        let Some(obj) = item.as_object() else {
            return Err(
                "each entry in edit_file 'Edits' must be an object (fail-closed)".to_owned(),
            );
        };
        let target = require_str(obj, "Target")?;
        let replacement = require_str(obj, "Replacement")?;
        if target.is_empty() {
            return Err("edit_file 'Target' must not be empty (fail-closed)".to_owned());
        }
        let mut found = false;
        for (start, matched) in before.match_indices(target) {
            found = true;
            spans.push((start, start + matched.len(), replacement));
        }
        if !found {
            return Err("edit_file 'Target' not found in file (fail-closed)".to_owned());
        }
    }

    spans.sort_by_key(|&(start, end, _)| (start, end));
    for pair in spans.windows(2) {
        if pair[0].1 > pair[1].0 {
            return Err(
                "edit_file 'Edits' contains overlapping replacement ranges (fail-closed)"
                    .to_owned(),
            );
        }
    }

    let mut predicted = before.len();
    for &(start, end, replacement) in &spans {
        predicted = predicted
            .saturating_sub(end - start)
            .saturating_add(replacement.len());
        if predicted > MAX_FILE_BYTES {
            return Err("edited file exceeds 16 MiB limit (fail-closed)".to_owned());
        }
    }

    let mut out = String::with_capacity(predicted);
    let mut cursor = 0;
    for (start, end, replacement) in spans {
        out.push_str(&before[cursor..start]);
        out.push_str(replacement);
        cursor = end;
    }
    out.push_str(&before[cursor..]);
    Ok(out)
}

/// Evaluates Claude Code `NotebookEdit`.
pub(crate) fn eval_notebook_edit(
    args: &Map<String, Value>,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> (Option<String>, Decision) {
    let raw_path = match require_str(args, "notebook_path")
        .and_then(|p| validate_path_str(p, "notebook_path"))
    {
        Ok(p) => p,
        Err(msg) => return (None, Decision::deny(msg)),
    };
    let target_opt = Some(raw_path.to_owned());

    let cell_type = match parse_notebook_cell_type(args) {
        Ok(ct) => ct,
        Err(msg) => return (target_opt, Decision::deny(msg)),
    };
    let edit_mode = match parse_notebook_edit_mode(args) {
        Ok(em) => em,
        Err(msg) => return (target_opt, Decision::deny(msg)),
    };

    let op = if edit_mode == "delete" {
        PathOp::DestructiveOrMove
    } else {
        PathOp::Write
    };
    let notebook_path = Path::new(raw_path);
    let mut verdict = check_path(notebook_path, op, ctx, engine);
    verdict = strictest(
        verdict,
        check_manifest_path_tier(notebook_path, ctx, engine),
    );
    if verdict.kind() == DecisionKind::Deny || edit_mode == "delete" {
        return (target_opt, verdict);
    }

    let sym_verdict = check_non_ipynb_symlink_target(notebook_path, args, ctx, engine);
    verdict = strictest(verdict, sym_verdict);
    if verdict.kind() == DecisionKind::Deny || cell_type == Some("markdown") {
        return (target_opt, verdict);
    }

    let new_source = match require_str(args, "new_source") {
        Ok(src) => src,
        Err(msg) => return (target_opt, Decision::deny(msg)),
    };
    let py_lexer = Path::new("__notebook__.py");
    verdict = strictest(
        verdict,
        check_suppressions_with_lexer_path(notebook_path, py_lexer, None, new_source, ctx, engine),
    );
    verdict = strictest(
        verdict,
        check_test_tampering(py_lexer, None, new_source, engine),
    );
    (target_opt, verdict)
}

fn parse_notebook_cell_type(args: &Map<String, Value>) -> Result<Option<&str>, String> {
    match args.get("cell_type") {
        None => Ok(None),
        Some(Value::String(s)) if matches!(s.as_str(), "code" | "markdown") => Ok(Some(s.as_str())),
        Some(_) => {
            Err("NotebookEdit 'cell_type' must be 'code' or 'markdown' (fail-closed)".to_owned())
        }
    }
}

fn parse_notebook_edit_mode(args: &Map<String, Value>) -> Result<&str, String> {
    match args.get("edit_mode") {
        None => Ok("replace"),
        Some(Value::String(s)) if matches!(s.as_str(), "replace" | "insert" | "delete") => {
            Ok(s.as_str())
        }
        Some(_) => Err(
            "NotebookEdit 'edit_mode' must be 'replace', 'insert', or 'delete' (fail-closed)"
                .to_owned(),
        ),
    }
}

fn check_non_ipynb_symlink_target(
    notebook_path: &Path,
    args: &Map<String, Value>,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let resolved_list = match resolve_unique_paths(notebook_path, ctx) {
        Ok(list) => list,
        Err(err) => return err.to_decision(),
    };
    let mut verdict = Decision::allow();
    for resolved in &resolved_list {
        let is_ipynb = resolved
            .canonical
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("ipynb"));
        if is_ipynb || is_prose_data_or_lock_path(&resolved.canonical) {
            continue;
        }
        let new_source = match require_str(args, "new_source") {
            Ok(src) => src,
            Err(msg) => return Decision::deny(msg),
        };
        verdict = strictest(
            verdict,
            check_suppressions(&resolved.canonical, None, new_source, ctx, engine),
        );
        verdict = strictest(
            verdict,
            check_test_tampering(&resolved.canonical, None, new_source, engine),
        );
    }
    verdict
}

/// Evaluates Antigravity `manage_task` tool calls.
pub(crate) fn eval_manage_task(
    args: &Map<String, Value>,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> (Option<String>, Decision) {
    let action = match require_str(args, "Action") {
        Ok(a) => a,
        Err(msg) => return (None, Decision::deny(msg)),
    };
    match action {
        "list" | "status" | "kill" => (Some(action.to_owned()), Decision::allow()),
        "send_input" => {
            let input = match require_str(args, "Input") {
                Ok(i) => i,
                Err(msg) => return (Some(action.to_owned()), Decision::deny(msg)),
            };
            (
                Some(action.to_owned()),
                check_shell_command(input, ctx, engine),
            )
        }
        other => (
            Some(other.to_owned()),
            Decision::deny(format!(
                "unknown manage_task Action '{other}' (fail-closed)"
            )),
        ),
    }
}

fn resolve_unique_paths(
    path: &Path,
    ctx: PathContext<'_>,
) -> Result<Vec<ResolvedPath>, PolicyError> {
    let primary = resolve_path(path, ctx)?;
    let mut out = vec![primary];
    #[cfg(unix)]
    if path.to_str().is_some_and(|s| s.contains('\\')) {
        let literal = resolve_path_literal(path, ctx)?;
        if literal != out[0] {
            out.push(literal);
        }
    }
    Ok(out)
}

fn check_resolved_content(
    resolved: &ResolvedPath,
    before: Option<&str>,
    after: &str,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let mut verdict = Decision::allow();

    for candidate in [&resolved.canonical, &resolved.lexical] {
        let lossy = candidate.to_string_lossy();
        if let Some(kind) = classify_mixed_manifest(&lossy) {
            verdict = strictest(
                verdict,
                check_manifest_diff_by_kind(kind, before, after, engine),
            );
            if verdict.kind() == DecisionKind::Deny {
                return verdict;
            }
        }
    }

    verdict = strictest(
        verdict,
        check_suppressions(&resolved.canonical, before, after, ctx, engine),
    );
    verdict = strictest(
        verdict,
        check_test_tampering(&resolved.canonical, before, after, engine),
    );
    if resolved.lexical != resolved.canonical {
        verdict = strictest(
            verdict,
            check_suppressions(&resolved.lexical, before, after, ctx, engine),
        );
        verdict = strictest(
            verdict,
            check_test_tampering(&resolved.lexical, before, after, engine),
        );
    }
    verdict
}

fn is_any_mixed_manifest(resolved: &ResolvedPath) -> bool {
    classify_mixed_manifest(&resolved.lexical.to_string_lossy()).is_some()
        || classify_mixed_manifest(&resolved.canonical.to_string_lossy()).is_some()
}

fn read_optional_before(path: &Path, require_utf8: bool) -> Result<Option<String>, String> {
    let link_meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(format!(
                "failed to stat existing file '{}' (fail-closed): {err}",
                path.display()
            ));
        }
    };
    if !link_meta.file_type().is_file() {
        return Err(format!(
            "target '{}' is not a regular file (fail-closed)",
            path.display()
        ));
    }
    if link_meta.len() > MAX_FILE_BYTES as u64 {
        return Err(format!(
            "existing file '{}' exceeds 16 MiB limit (fail-closed)",
            path.display()
        ));
    }
    let bytes = read_bounded_bytes(path, &link_meta)?;
    match String::from_utf8(bytes) {
        Ok(text) => Ok(Some(text)),
        Err(err) if require_utf8 => Err(format!(
            "existing file '{}' is not valid UTF-8 (fail-closed): {err}",
            path.display()
        )),
        Err(_) => Ok(None),
    }
}

fn read_required_before(path: &Path) -> Result<String, String> {
    match read_optional_before(path, true)? {
        Some(text) => Ok(text),
        None => Err(format!(
            "target file '{}' does not exist for partial edit (fail-closed)",
            path.display()
        )),
    }
}

fn read_bounded_bytes(path: &Path, link_meta: &fs::Metadata) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|err| {
        format!(
            "failed to open existing file '{}' (fail-closed): {err}",
            path.display()
        )
    })?;
    let fd_meta = file.metadata().map_err(|err| {
        format!(
            "failed to inspect open file '{}' (fail-closed): {err}",
            path.display()
        )
    })?;
    if !fd_meta.file_type().is_file() {
        return Err(format!(
            "target '{}' is not a regular file (fail-closed)",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if (fd_meta.dev(), fd_meta.ino()) != (link_meta.dev(), link_meta.ino()) {
            return Err(format!(
                "target '{}' changed concurrently during open (fail-closed)",
                path.display()
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = link_meta;
    if fd_meta.len() > MAX_FILE_BYTES as u64 {
        return Err(format!(
            "existing file '{}' exceeds 16 MiB limit (fail-closed)",
            path.display()
        ));
    }
    let mut buf = Vec::new();
    file.take((MAX_FILE_BYTES as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| {
            format!(
                "failed to read existing file '{}' (fail-closed): {err}",
                path.display()
            )
        })?;
    if buf.len() > MAX_FILE_BYTES {
        return Err(format!(
            "existing file '{}' exceeds 16 MiB limit (fail-closed)",
            path.display()
        ));
    }
    Ok(buf)
}
