//! Fail-closed `apply_patch` / `patch` parser and evaluator for `OpenCode`.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use crate::guards::paths::{
    PathContext, PathOp, check_path, is_unlocked_candidate, resolve_path, strictest,
};
use crate::guards::suppressions::check_suppressions;
use crate::guards::test_tamper::check_test_tampering;
use crate::policy::{PolicyEngine, PolicyError};
use crate::{Decision, DecisionKind};

use super::mcp::check_manifest_path_tier;

#[derive(Debug, Clone)]
struct PatchPathEntry {
    raw: String,
    op: PathOp,
    strip_ab_prefix: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum SectionKind {
    #[default]
    Unified,
    ApplyPatch,
}

#[derive(Debug, Default)]
struct PatchFile {
    kind: SectionKind,
    paths: Vec<PatchPathEntry>,
    added_lines: Vec<String>,
    in_hunk: bool,
    seen_triple_minus: bool,
    old_rem: usize,
    new_rem: usize,
}

/// Evaluates `patchText` / `patch` / `diff` from `OpenCode` `apply_patch` or `patch`.
pub(crate) fn eval_patch(
    patch_text: &str,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> (Option<String>, Decision) {
    if patch_text.trim().is_empty() {
        return (None, Decision::deny("empty patch text (fail-closed)"));
    }
    if patch_text.contains('\0') {
        return (
            None,
            Decision::deny("patch text contains NUL byte (fail-closed)"),
        );
    }

    let files = match parse_patch_files(patch_text) {
        Ok(f) => f,
        Err(msg) => return (None, Decision::deny(msg)),
    };

    let total_paths: usize = files.iter().map(|f| f.paths.len()).sum();
    if total_paths == 0 {
        return (
            None,
            Decision::deny("patch contains no recognized file headers (fail-closed)"),
        );
    }

    let first_target = files
        .iter()
        .flat_map(|f| f.paths.iter())
        .next()
        .map(|p| p.raw.clone());

    let mut verdict = Decision::allow();
    for file in &files {
        verdict = strictest(verdict, eval_patch_file(file, ctx, engine));
        if verdict.kind() == DecisionKind::Deny {
            return (first_target, verdict);
        }
    }
    (first_target, verdict)
}

#[derive(Debug, Default)]
struct PatchParserState {
    in_apply_patch: bool,
    seen_apply_patch: bool,
    ended_apply_patch: bool,
}

fn parse_patch_files(patch_text: &str) -> Result<Vec<PatchFile>, String> {
    let mut files: Vec<PatchFile> = Vec::new();
    let mut state = PatchParserState::default();
    for raw_line in patch_text.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        parse_patch_line(line, &mut files, &mut state)?;
    }
    Ok(files)
}

fn parse_patch_line(
    line: &str,
    files: &mut Vec<PatchFile>,
    state: &mut PatchParserState,
) -> Result<(), String> {
    if state.ended_apply_patch {
        if line.is_empty() {
            return Ok(());
        }
        return Err("unexpected content after '*** End Patch' (fail-closed)".to_owned());
    }

    if in_active_unified_hunk(files) {
        return consume_unified_hunk_line(line, files);
    }

    if try_parse_apply_patch_header(line, files, state)? {
        return Ok(());
    }

    if state.in_apply_patch {
        return consume_apply_patch_body_line(line, files);
    }

    if state.seen_apply_patch {
        if line.is_empty() {
            return Ok(());
        }
        return Err("unrecognized or unsupported patch syntax (fail-closed)".to_owned());
    }

    if line.starts_with("***") {
        return Err(format!(
            "unrecognized '***' patch header or context diff line: '{line}' (fail-closed)"
        ));
    }

    if is_binary_patch_marker(line) {
        return Err("binary patches cannot be inspected and are denied (fail-closed)".to_owned());
    }

    if try_parse_git_diff_header(line, files)? || try_parse_unified_header(line, files)? {
        return Ok(());
    }

    if line.starts_with("@@") {
        return start_unified_hunk(line, files);
    }

    if is_allowed_unified_meta_line(line) {
        return Ok(());
    }

    Err("unrecognized or unsupported patch syntax (fail-closed)".to_owned())
}

fn is_allowed_unified_meta_line(line: &str) -> bool {
    line.is_empty()
        || line == "\\ No newline at end of file"
        || line.starts_with("index ")
        || line.starts_with("old mode ")
        || line.starts_with("new mode ")
        || line.starts_with("deleted file mode ")
        || line.starts_with("new file mode ")
        || line.starts_with("similarity index ")
        || line.starts_with("dissimilarity index ")
        || (line.len() >= 3 && line.bytes().all(|b| b == b'='))
}

fn in_active_unified_hunk(files: &[PatchFile]) -> bool {
    files
        .last()
        .is_some_and(|f| f.kind == SectionKind::Unified && (f.old_rem > 0 || f.new_rem > 0))
}

fn consume_unified_hunk_line(line: &str, files: &mut [PatchFile]) -> Result<(), String> {
    let Some(curr) = files.last_mut() else {
        return Err("internal patch parser state error (fail-closed)".to_owned());
    };
    if let Some(added) = line.strip_prefix('+') {
        if curr.new_rem == 0 {
            return Err(
                "unexpected '+' line exceeding unified hunk new-line count (fail-closed)"
                    .to_owned(),
            );
        }
        curr.new_rem -= 1;
        curr.added_lines.push(added.to_owned());
    } else if line.starts_with('-') {
        if curr.old_rem == 0 {
            return Err(
                "unexpected '-' line exceeding unified hunk old-line count (fail-closed)"
                    .to_owned(),
            );
        }
        curr.old_rem -= 1;
    } else if line.starts_with(' ') || line.is_empty() {
        curr.old_rem = curr.old_rem.saturating_sub(1);
        curr.new_rem = curr.new_rem.saturating_sub(1);
    } else if line == "\\ No newline at end of file" {
        // "\ No newline at end of file" does not consume hunk line counts.
    } else {
        return Err(format!(
            "unexpected line inside unified hunk: '{line}' (fail-closed)"
        ));
    }
    Ok(())
}

fn is_binary_patch_marker(line: &str) -> bool {
    line == "GIT binary patch" || line.starts_with("Binary files ")
}

fn consume_apply_patch_body_line(line: &str, files: &mut [PatchFile]) -> Result<(), String> {
    let is_allowed_body_line = line.starts_with("@@")
        || line.starts_with('+')
        || line.starts_with('-')
        || line.starts_with(' ')
        || line.is_empty()
        || line == "\\ No newline at end of file";
    if !is_allowed_body_line {
        return Err(format!(
            "unexpected line inside ApplyPatch section: '{line}' (fail-closed)"
        ));
    }
    let Some(curr) = files.last_mut() else {
        return Err("internal patch parser state error (fail-closed)".to_owned());
    };
    if strip_unified_header_prefix(line, "---").is_some() {
        if !curr.in_hunk {
            return Err(
                "mixed unified diff header '---' inside ApplyPatch section is denied (fail-closed)"
                    .to_owned(),
            );
        }
        curr.seen_triple_minus = true;
        return Ok(());
    }
    if curr.in_hunk && curr.seen_triple_minus && strip_unified_header_prefix(line, "+++").is_some()
    {
        return Err(
            "mixed unified diff header pair '---'/'+++' inside ApplyPatch hunk is denied (fail-closed)"
                .to_owned(),
        );
    }
    if line.starts_with("@@") {
        curr.in_hunk = true;
        return Ok(());
    }
    if let Some(added) = line.strip_prefix('+') {
        curr.in_hunk = true;
        curr.added_lines.push(added.to_owned());
    }
    Ok(())
}

fn strip_unified_header_prefix<'a>(line: &'a str, marker: &str) -> Option<&'a str> {
    let rest = line.strip_prefix(marker)?;
    rest.strip_prefix(' ').or_else(|| rest.strip_prefix('\t'))
}

fn start_unified_hunk(line: &str, files: &mut [PatchFile]) -> Result<(), String> {
    let Some(curr) = files.last_mut() else {
        return Err("patch contains '@@' hunk before any file header (fail-closed)".to_owned());
    };
    if curr.kind == SectionKind::ApplyPatch {
        return Err(
            "patch contains '@@' hunk after closed ApplyPatch section (fail-closed)".to_owned(),
        );
    }
    let (old_count, new_count) = parse_unified_hunk_counts(line)?;
    curr.in_hunk = true;
    curr.old_rem = old_count;
    curr.new_rem = new_count;
    Ok(())
}

fn parse_unified_hunk_counts(line: &str) -> Result<(usize, usize), String> {
    let rest = line
        .strip_prefix("@@ ")
        .ok_or_else(|| format!("malformed unified hunk header '{line}' (fail-closed)"))?;
    let (range_part, _) = rest
        .split_once(" @@")
        .ok_or_else(|| format!("malformed unified hunk header '{line}' (fail-closed)"))?;
    let mut parts = range_part.split_whitespace();
    let old_tok = parts
        .next()
        .and_then(|s| s.strip_prefix('-'))
        .ok_or_else(|| format!("missing old range in hunk header '{line}' (fail-closed)"))?;
    let new_tok = parts
        .next()
        .and_then(|s| s.strip_prefix('+'))
        .ok_or_else(|| format!("missing new range in hunk header '{line}' (fail-closed)"))?;
    let old_count = parse_range_count(old_tok, line)?;
    let new_count = parse_range_count(new_tok, line)?;
    Ok((old_count, new_count))
}

fn parse_range_count(token: &str, line: &str) -> Result<usize, String> {
    if let Some((start, count)) = token.split_once(',') {
        let _ = start
            .parse::<usize>()
            .map_err(|_| format!("invalid hunk start in '{line}' (fail-closed)"))?;
        count
            .parse::<usize>()
            .map_err(|_| format!("invalid hunk count in '{line}' (fail-closed)"))
    } else {
        let _ = token
            .parse::<usize>()
            .map_err(|_| format!("invalid hunk line number in '{line}' (fail-closed)"))?;
        Ok(1)
    }
}

fn try_parse_apply_patch_header(
    line: &str,
    files: &mut Vec<PatchFile>,
    state: &mut PatchParserState,
) -> Result<bool, String> {
    let is_apply_header = matches!(
        line,
        "*** Begin Patch" | "*** End of File" | "*** End Patch"
    ) || line.starts_with("*** Add File:")
        || line.starts_with("*** Update File:")
        || line.starts_with("*** Delete File:")
        || line.starts_with("*** Move to:");
    if !is_apply_header {
        return Ok(false);
    }
    if files.iter().any(|f| f.kind == SectionKind::Unified) {
        return Err(
            "mixing ApplyPatch and unified diff formats is denied (fail-closed)".to_owned(),
        );
    }
    state.seen_apply_patch = true;

    if line == "*** Begin Patch" || line == "*** End of File" {
        return Ok(true);
    }
    if line == "*** End Patch" {
        state.in_apply_patch = false;
        state.ended_apply_patch = true;
        return Ok(true);
    }
    if let Some(rest) = line
        .strip_prefix("*** Add File:")
        .or_else(|| line.strip_prefix("*** Update File:"))
    {
        let path = validate_apply_patch_header_path(rest.trim())?;
        files.push(single_path_file(
            SectionKind::ApplyPatch,
            path,
            PathOp::Write,
            false,
        ));
        state.in_apply_patch = true;
        return Ok(true);
    }
    if let Some(rest) = line.strip_prefix("*** Delete File:") {
        let path = validate_apply_patch_header_path(rest.trim())?;
        files.push(single_path_file(
            SectionKind::ApplyPatch,
            path,
            PathOp::DestructiveOrMove,
            false,
        ));
        state.in_apply_patch = true;
        return Ok(true);
    }
    if let Some(rest) = line.strip_prefix("*** Move to:") {
        let dest = validate_apply_patch_header_path(rest.trim())?;
        let Some(curr) = files.last_mut() else {
            return Err("'*** Move to:' without preceding file header (fail-closed)".to_owned());
        };
        for existing in &mut curr.paths {
            existing.op = PathOp::DestructiveOrMove;
        }
        curr.paths.push(PatchPathEntry {
            raw: dest,
            op: PathOp::Write,
            strip_ab_prefix: false,
        });
        return Ok(true);
    }
    Ok(false)
}

fn try_parse_git_diff_header(line: &str, files: &mut Vec<PatchFile>) -> Result<bool, String> {
    if let Some(rest) = line.strip_prefix("diff --git ") {
        let (p1, p2) = split_diff_git_paths(rest)?;
        let mut file = PatchFile::default();
        file.paths.push(PatchPathEntry {
            raw: p1,
            op: PathOp::Write,
            strip_ab_prefix: true,
        });
        file.paths.push(PatchPathEntry {
            raw: p2,
            op: PathOp::Write,
            strip_ab_prefix: true,
        });
        files.push(file);
        return Ok(true);
    }
    if let Some(rest) = line.strip_prefix("rename from ") {
        let path = validate_header_path(rest.trim())?;
        push_or_attach_path(files, path, PathOp::DestructiveOrMove, false);
        return Ok(true);
    }
    if let Some(rest) = line.strip_prefix("rename to ") {
        let path = validate_header_path(rest.trim())?;
        push_or_attach_path(files, path, PathOp::Write, false);
        return Ok(true);
    }
    if let Some(rest) = line.strip_prefix("copy from ") {
        let _ = validate_header_path(rest.trim())?;
        return Ok(true);
    }
    if let Some(rest) = line.strip_prefix("copy to ") {
        let path = validate_header_path(rest.trim())?;
        push_or_attach_path(files, path, PathOp::Write, false);
        return Ok(true);
    }
    Ok(false)
}

fn try_parse_unified_header(line: &str, files: &mut Vec<PatchFile>) -> Result<bool, String> {
    if let Some(rest) = strip_unified_header_prefix(line, "Index:") {
        let (is_dev_null, paths) = extract_unified_header_paths(rest)?;
        if is_dev_null || paths.is_empty() {
            return Err("invalid 'Index:' path in patch header (fail-closed)".to_owned());
        }
        for path in paths {
            push_or_attach_path(files, path, PathOp::Write, true);
        }
        return Ok(true);
    }
    if let Some(rest) = strip_unified_header_prefix(line, "---") {
        let (_, paths) = extract_unified_header_paths(rest)?;
        let need_new = files
            .last()
            .is_none_or(|f| f.in_hunk || f.kind == SectionKind::ApplyPatch);
        if need_new {
            files.push(PatchFile::default());
        }
        if let Some(curr) = files.last_mut() {
            for path in paths {
                curr.paths.push(PatchPathEntry {
                    raw: path,
                    op: PathOp::Write,
                    strip_ab_prefix: true,
                });
            }
        }
        return Ok(true);
    }
    if let Some(rest) = strip_unified_header_prefix(line, "+++") {
        let (is_dev_null, paths) = extract_unified_header_paths(rest)?;
        if is_dev_null && let Some(curr) = files.last_mut() {
            for existing in &mut curr.paths {
                existing.op = PathOp::DestructiveOrMove;
            }
        }
        for path in paths {
            push_or_attach_path(files, path, PathOp::Write, true);
        }
        return Ok(true);
    }
    Ok(false)
}

fn extract_unified_header_paths(rest: &str) -> Result<(bool, Vec<String>), String> {
    let pre_tab = strip_unified_timestamp(rest);
    let first_ws = pre_tab.split_whitespace().next().unwrap_or("");
    let is_dev_null = pre_tab == "/dev/null" || first_ws == "/dev/null";
    if pre_tab == "/dev/null" {
        return Ok((true, Vec::new()));
    }
    // Intentionally matches `guards::shell::git::extract_single_header_paths` (fail-closed):
    // keeps `pre_tab` (for filenames with spaces) and also checks `first_ws` (for space-separated timestamps).
    let mut paths = vec![validate_header_path(pre_tab)?];
    if !first_ws.is_empty() && first_ws != pre_tab && first_ws != "/dev/null" {
        paths.push(validate_header_path(first_ws)?);
    }
    Ok((is_dev_null, paths))
}

fn split_diff_git_paths(rest: &str) -> Result<(String, String), String> {
    let trimmed = rest.trim();
    if trimmed.contains('"') || trimmed.contains('\\') || trimmed.contains('\0') {
        return Err(
            "quoted or escaped path in 'diff --git' header is denied (fail-closed)".to_owned(),
        );
    }
    if trimmed.starts_with("a/") {
        let b_matches: Vec<(usize, &str)> = trimmed.match_indices(" b/").collect();
        if b_matches.len() > 1 {
            return Err(format!(
                "ambiguous 'diff --git' header with multiple ' b/' segments '{trimmed}' (fail-closed)"
            ));
        }
        if let Some(&(idx, _)) = b_matches.first() {
            let left_raw = &trimmed[..idx];
            if left_raw.trim_end() != left_raw {
                return Err(format!(
                    "ambiguous extra whitespace in 'diff --git' header '{trimmed}' (fail-closed)"
                ));
            }
            let left = validate_header_path(left_raw)?;
            let right = validate_header_path(&trimmed[idx + 1..])?;
            return Ok((left, right));
        }
    }
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if parts.len() != 2 {
        return Err(format!(
            "cannot unambiguously parse 'diff --git' header '{trimmed}' (fail-closed)"
        ));
    }
    Ok((
        validate_header_path(parts[0])?,
        validate_header_path(parts[1])?,
    ))
}

fn strip_unified_timestamp(raw: &str) -> &str {
    raw.split('\t').next().unwrap_or(raw).trim()
}

fn validate_apply_patch_header_path(raw: &str) -> Result<String, String> {
    let path = validate_header_path(raw)?;
    if path.contains(':') {
        return Err(format!(
            "colon-containing path '{path}' in ApplyPatch header is denied (fail-closed)"
        ));
    }
    Ok(path)
}

fn validate_header_path(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err("empty file path in patch header (fail-closed)".to_owned());
    }
    if raw.contains('"')
        || raw.contains('\\')
        || raw
            .chars()
            .any(|ch| ch.is_control() || matches!(ch, '\u{FEFF}' | '\u{180E}'))
    {
        return Err(format!(
            "quoted, backslash-escaped, control, or BOM/special-whitespace path '{raw}' in patch header is denied (fail-closed)"
        ));
    }
    Ok(raw.to_owned())
}

fn single_path_file(
    kind: SectionKind,
    raw: String,
    op: PathOp,
    strip_ab_prefix: bool,
) -> PatchFile {
    PatchFile {
        kind,
        paths: vec![PatchPathEntry {
            raw,
            op,
            strip_ab_prefix,
        }],
        added_lines: Vec::new(),
        in_hunk: false,
        seen_triple_minus: false,
        old_rem: 0,
        new_rem: 0,
    }
}

fn push_or_attach_path(files: &mut Vec<PatchFile>, raw: String, op: PathOp, strip_ab_prefix: bool) {
    if files
        .last()
        .is_none_or(|f| f.in_hunk || f.kind == SectionKind::ApplyPatch)
    {
        files.push(PatchFile::default());
    }
    if let Some(curr) = files.last_mut() {
        curr.paths.push(PatchPathEntry {
            raw,
            op,
            strip_ab_prefix,
        });
    }
}

fn eval_patch_file(file: &PatchFile, ctx: PathContext<'_>, engine: &PolicyEngine) -> Decision {
    let added_text = file.added_lines.join("\n");
    let mut verdict = Decision::allow();

    for entry in &file.paths {
        if let Some(stripped) = ab_stripped_path(entry) {
            match is_synthetic_unlocked_ab_prefix(entry, stripped, ctx, engine) {
                Err(err) => return err.to_decision(),
                Ok(true) => {
                    let tier1 = engine.tier1_only();
                    verdict = strictest(
                        verdict,
                        check_path(Path::new(&entry.raw), entry.op, ctx, &tier1),
                    );
                    if verdict.kind() == DecisionKind::Deny {
                        return verdict;
                    }
                    verdict = strictest(
                        verdict,
                        eval_patch_candidate(stripped, entry.op, &added_text, ctx, engine),
                    );
                    if verdict.kind() == DecisionKind::Deny {
                        return verdict;
                    }
                    continue;
                }
                Ok(false) => {}
            }
        }
        for candidate in candidate_paths(entry) {
            verdict = strictest(
                verdict,
                eval_patch_candidate(candidate, entry.op, &added_text, ctx, engine),
            );
            if verdict.kind() == DecisionKind::Deny {
                return verdict;
            }
        }
    }
    verdict
}

fn ab_stripped_path(entry: &PatchPathEntry) -> Option<&str> {
    if !entry.strip_ab_prefix {
        return None;
    }
    let stripped = entry
        .raw
        .strip_prefix("a/")
        .or_else(|| entry.raw.strip_prefix("b/"))?;
    if stripped.is_empty() {
        None
    } else {
        Some(stripped)
    }
}

fn candidate_paths(entry: &PatchPathEntry) -> Vec<&str> {
    let mut out = vec![entry.raw.as_str()];
    if let Some(stripped) = ab_stripped_path(entry) {
        out.push(stripped);
    }
    out
}

fn path_is_absent(path: &Path) -> Result<bool, PolicyError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(false),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(true),
        Err(err) => Err(PolicyError::new(format!(
            "failed to inspect '{}' (fail-closed): {err}",
            path.display()
        ))),
    }
}

fn is_synthetic_unlocked_ab_prefix(
    entry: &PatchPathEntry,
    stripped: &str,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> Result<bool, PolicyError> {
    if !entry.strip_ab_prefix {
        return Ok(false);
    }
    let prefix_segment = if entry.raw.starts_with("a/") {
        "a"
    } else if entry.raw.starts_with("b/") {
        "b"
    } else {
        return Ok(false);
    };
    if stripped.is_empty()
        || Path::new(stripped).is_absolute()
        || stripped.starts_with('/')
        || stripped.split('/').any(|segment| segment == "..")
    {
        return Ok(false);
    }
    let resolved_stripped = resolve_path(Path::new(stripped), ctx)?;
    let (Some(rel_lex), Some(rel_canon)) = (
        resolved_stripped.repo_rel_lexical.as_deref(),
        resolved_stripped.repo_rel_canonical.as_deref(),
    ) else {
        return Ok(false);
    };
    if !is_unlocked_candidate(&resolved_stripped.lexical, rel_lex, engine)
        || !is_unlocked_candidate(&resolved_stripped.canonical, rel_canon, engine)
    {
        return Ok(false);
    }
    let resolved_raw = resolve_path(Path::new(&entry.raw), ctx)?;
    if !(path_is_absent(&resolved_raw.lexical)? && path_is_absent(&resolved_raw.canonical)?) {
        return Ok(false);
    }
    let prefix_dir = ctx.effective_cwd().join(prefix_segment);
    path_is_absent(&prefix_dir)
}

fn eval_patch_candidate(
    raw_path: &str,
    op: PathOp,
    added_text: &str,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> Decision {
    let path = Path::new(raw_path);
    let mut verdict = check_path(path, op, ctx, engine);
    if verdict.kind() == DecisionKind::Deny {
        return verdict;
    }

    verdict = strictest(verdict, check_manifest_path_tier(path, ctx, engine));
    if verdict.kind() == DecisionKind::Deny || added_text.is_empty() {
        return verdict;
    }

    let resolved = match resolve_path(path, ctx) {
        Ok(r) => r,
        Err(err) => return err.to_decision(),
    };
    verdict = strictest(
        verdict,
        check_suppressions(&resolved.canonical, None, added_text, ctx, engine),
    );
    verdict = strictest(
        verdict,
        check_test_tampering(&resolved.canonical, None, added_text, engine),
    );
    if resolved.lexical != resolved.canonical {
        verdict = strictest(
            verdict,
            check_suppressions(&resolved.lexical, None, added_text, ctx, engine),
        );
        verdict = strictest(
            verdict,
            check_test_tampering(&resolved.lexical, None, added_text, engine),
        );
    }
    verdict
}
