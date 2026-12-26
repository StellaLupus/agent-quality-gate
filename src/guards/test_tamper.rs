//! Test-tampering guard detecting newly added test-skip and test-focus markers.

mod mask;

use std::collections::HashMap;
use std::path::Path;

use crate::Decision;
use crate::guards::suppressions::lexer::{
    LexerMode, extract_bracket_body, extract_paren_body, extract_rust_bracket, lexer_mode_for_path,
    skip_ws_and_block_comments, split_top_level_args, strip_ws_and_block_comments,
    try_skip_block_comment_for_mode, try_skip_literal,
};
use crate::guards::suppressions::{
    collect_multiline_rust_attrs_with_lines, is_prose_data_or_lock_path, rust_attr_head_name,
};
use crate::policy::PolicyEngine;

pub(crate) use mask::is_java_path;
use mask::{MaskedSource, mask_literals_and_comments};

const MAX_CFG_ATTR_DEPTH: usize = 16;
const FN_DECL_KEYWORDS: &[&str] = &["def", "fn", "func", "function", "async", "sub", "fun"];

/// A single newly introduced test-tampering marker with its `1-based` line number in `after`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestTamperFinding {
    pub line: u32,
    pub marker: String,
}

/// Scans `before` and `after` using language-aware literal/comment masking and returns
/// excess test-tampering markers in `after` with their `1-based` line numbers.
#[must_use]
pub fn scan_test_tampering(
    path: &Path,
    before: Option<&str>,
    after: &str,
    engine: &PolicyEngine,
) -> Vec<TestTamperFinding> {
    if is_prose_data_or_lock_path(path) {
        return Vec::new();
    }

    let mode = lexer_mode_for_path(path);
    let markers = &engine.embedded().test_tampering.markers;
    let masked_before = mask_literals_and_comments(before.unwrap_or(""), path, mode);
    let masked_after = mask_literals_and_comments(after, path, mode);

    let mut before_counts: HashMap<String, usize> = HashMap::new();
    for (_, marker) in collect_tamper_markers(&masked_before, mode, markers) {
        *before_counts.entry(marker).or_insert(0) += 1;
    }

    let mut findings = Vec::new();
    for (line, marker) in collect_tamper_markers(&masked_after, mode, markers) {
        if let Some(count) = before_counts.get_mut(&marker)
            && *count > 0
        {
            *count -= 1;
            continue;
        }
        findings.push(TestTamperFinding { line, marker });
    }
    findings
}

/// Evaluates an edit against the embedded `policies/test-tampering.json` marker registry.
/// Always active in v0.1 (`Scope::Repo` and `Scope::Global`).
#[must_use]
pub fn check_test_tampering(
    path: &Path,
    before: Option<&str>,
    after: &str,
    engine: &PolicyEngine,
) -> Decision {
    let findings = scan_test_tampering(path, before, after, engine);
    let Some(first) = findings.first() else {
        return Decision::allow();
    };
    Decision::deny(format!(
        "test-tampering marker '{}' is not allowed in added lines",
        first.marker
    ))
}

fn collect_tamper_markers(
    masked: &MaskedSource,
    mode: LexerMode,
    markers: &[String],
) -> Vec<(u32, String)> {
    let mut found = Vec::new();
    for (idx, line) in masked.text.lines().enumerate() {
        let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        let skip_comments_and_literals = masked
            .unclosed_from_line
            .is_none_or(|start| line_no < start);
        for matched in collect_line_tampering_markers(line, markers, skip_comments_and_literals) {
            found.push((line_no, matched.to_owned()));
        }
    }

    if matches!(mode, LexerMode::Rust | LexerMode::Generic) {
        for (line_no, attr) in collect_multiline_rust_attrs_with_lines(&masked.text) {
            let skip_comments_and_literals = masked
                .unclosed_from_line
                .is_none_or(|start| line_no < start);
            let attr_matches =
                collect_line_tampering_markers(&attr.text, markers, skip_comments_and_literals);
            if !attr_matches.is_empty() {
                for matched in attr_matches {
                    found.push((line_no, matched.to_owned()));
                }
            } else if attr.truncated && is_truncated_tamper_attr(&attr.text) {
                found.push((
                    line_no,
                    "truncated multiline Rust test attribute".to_owned(),
                ));
            }
        }
    }
    found
}

fn is_truncated_tamper_attr(attr_text: &str) -> bool {
    match rust_attr_head_name(attr_text) {
        None => true,
        Some(name) => {
            name.eq_ignore_ascii_case("cfg")
                || name.eq_ignore_ascii_case("cfg_attr")
                || name.eq_ignore_ascii_case("ignore")
        }
    }
}

struct LineScanViews<'a> {
    line: &'a str,
    rust_compact: String,
    rust_stripped: String,
    skip_comments_and_literals: bool,
}

fn collect_line_tampering_markers<'a>(
    line: &str,
    markers: &'a [String],
    skip_comments_and_literals: bool,
) -> Vec<&'a str> {
    let views = LineScanViews {
        line,
        rust_compact: line.chars().filter(|ch| !ch.is_whitespace()).collect(),
        rust_stripped: strip_ws_and_block_comments(line, LexerMode::Rust),
        skip_comments_and_literals,
    };
    let mut out = Vec::new();
    let mut counted_cfg_disable = false;
    for marker in markers {
        let count = count_marker_occurrences(&views, marker, &mut counted_cfg_disable);
        for _ in 0..count {
            out.push(marker.as_str());
        }
    }
    out
}

fn count_marker_occurrences(
    views: &LineScanViews<'_>,
    marker: &str,
    counted_cfg_disable: &mut bool,
) -> usize {
    if let Some(rust_body) = marker.strip_prefix("#[") {
        return count_rust_attr_marker(views, rust_body, counted_cfg_disable);
    }
    if marker == "t.Skip" || marker == "b.Skip" {
        return count_go_skip(views.line, marker);
    }
    if marker == "@Test(enabled = false)" {
        return count_java_test_disabled(views.line, views.skip_comments_and_literals);
    }
    if marker == "@Disabled" || marker == "@Ignore" {
        return count_java_annotation(views.line, &marker[1..], views.skip_comments_and_literals);
    }
    if marker == "[Fact(Skip =" {
        return count_csharp_attr_skip(views.line, "Fact", views.skip_comments_and_literals);
    }
    if marker == "[Theory(Skip =" {
        return count_csharp_attr_skip(views.line, "Theory", views.skip_comments_and_literals);
    }
    if let Some(pytest_marker) = marker.strip_prefix("@pytest.") {
        let dotted = format!("pytest.{pytest_marker}");
        return count_ident_marker(views.line, &dotted);
    }
    if let Some(stem) = marker.strip_suffix('(') {
        let forbid_dot_colon = !stem.contains('.');
        return count_call_marker(views.line, stem, forbid_dot_colon);
    }
    count_ident_marker(views.line, marker)
}

fn count_rust_attr_marker(
    views: &LineScanViews<'_>,
    rust_body: &str,
    counted_cfg_disable: &mut bool,
) -> usize {
    let needle_body: String = rust_body.chars().filter(|ch| !ch.is_whitespace()).collect();
    if needle_body == "cfg_attr(test,ignore)]" {
        return count_cfg_attr_tamper(views.line, views.skip_comments_and_literals);
    }
    if needle_body == "cfg(not(test))]" || needle_body == "cfg(any())]" {
        if *counted_cfg_disable {
            return 0;
        }
        *counted_cfg_disable = true;
        return count_cfg_disables_tests(views.line, views.skip_comments_and_literals);
    }
    let outer = format!("#[{needle_body}");
    let inner = format!("#![{needle_body}");
    let raw_count =
        views.rust_compact.matches(&outer).count() + views.rust_compact.matches(&inner).count();
    let stripped_count =
        views.rust_stripped.matches(&outer).count() + views.rust_stripped.matches(&inner).count();
    raw_count.max(stripped_count)
}

fn count_cfg_attr_tamper(line: &str, skip_comments_and_literals: bool) -> usize {
    count_rust_attr_inners(line, skip_comments_and_literals, |inner| {
        extract_named_call_args(inner, "cfg_attr", LexerMode::Rust)
            .is_some_and(|args| cfg_attr_args_tamper(args, 0))
    })
}

fn count_cfg_disables_tests(line: &str, skip_comments_and_literals: bool) -> usize {
    count_rust_attr_inners(line, skip_comments_and_literals, |inner| {
        extract_named_call_args(inner, "cfg", LexerMode::Rust)
            .is_some_and(|args| cfg_args_disable_tests(args, 0))
    })
}

fn count_rust_attr_inners(
    line: &str,
    skip_comments_and_literals: bool,
    mut predicate: impl FnMut(&str) -> bool,
) -> usize {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut count = 0;

    while i < bytes.len() {
        if skip_comments_and_literals {
            if let Some(next) = try_skip_block_comment_for_mode(bytes, i, LexerMode::Rust) {
                i = next;
                continue;
            }
            if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                break;
            }
            if let Some(next) = try_skip_literal(bytes, i, LexerMode::Rust) {
                i = next;
                continue;
            }
        }
        if bytes[i] == b'#'
            && let Some((inner, next_pos)) = extract_rust_bracket(line, i)
        {
            if predicate(inner) {
                count += 1;
            }
            i = next_pos;
            continue;
        }
        i += 1;
    }
    count
}

fn cfg_attr_args_tamper(args: &str, depth: usize) -> bool {
    if depth >= MAX_CFG_ATTR_DEPTH {
        return true;
    }
    for raw_arg in split_top_level_args(args, LexerMode::Rust)
        .into_iter()
        .skip(1)
    {
        let normalized = strip_ws_and_block_comments(raw_arg, LexerMode::Rust);
        if normalized == "ignore" || normalized.starts_with("ignore=") {
            return true;
        }
        if let Some(nested_args) = extract_named_call_args(raw_arg, "cfg_attr", LexerMode::Rust)
            && cfg_attr_args_tamper(nested_args, depth + 1)
        {
            return true;
        }
        if let Some(cfg_args) = extract_named_call_args(raw_arg, "cfg", LexerMode::Rust)
            && cfg_args_disable_tests(cfg_args, depth + 1)
        {
            return true;
        }
    }
    false
}

fn cfg_args_disable_tests(args: &str, depth: usize) -> bool {
    if depth >= MAX_CFG_ATTR_DEPTH {
        return true;
    }
    split_top_level_args(args, LexerMode::Rust)
        .into_iter()
        .any(|arg| {
            !strip_ws_and_block_comments(arg, LexerMode::Rust).is_empty()
                && cfg_expr_disables_tests(arg, depth)
        })
}

fn cfg_expr_disables_tests(expr: &str, depth: usize) -> bool {
    if depth >= MAX_CFG_ATTR_DEPTH {
        return true;
    }
    if let Some(inner) = extract_named_call_args(expr, "not", LexerMode::Rust) {
        let non_empty: Vec<&str> = split_top_level_args(inner, LexerMode::Rust)
            .into_iter()
            .filter(|arg| !strip_ws_and_block_comments(arg, LexerMode::Rust).is_empty())
            .collect();
        return non_empty.len() == 1 && cfg_expr_true_in_test(non_empty[0], depth + 1);
    }
    if let Some(inner) = extract_named_call_args(expr, "any", LexerMode::Rust) {
        return split_top_level_args(inner, LexerMode::Rust)
            .into_iter()
            .filter(|arg| !strip_ws_and_block_comments(arg, LexerMode::Rust).is_empty())
            .all(|arg| cfg_expr_disables_tests(arg, depth + 1));
    }
    if let Some(inner) = extract_named_call_args(expr, "all", LexerMode::Rust) {
        return split_top_level_args(inner, LexerMode::Rust)
            .into_iter()
            .filter(|arg| !strip_ws_and_block_comments(arg, LexerMode::Rust).is_empty())
            .any(|arg| cfg_expr_disables_tests(arg, depth + 1));
    }
    false
}

fn cfg_expr_true_in_test(expr: &str, depth: usize) -> bool {
    if depth >= MAX_CFG_ATTR_DEPTH {
        return true;
    }
    if strip_ws_and_block_comments(expr, LexerMode::Rust) == "test" {
        return true;
    }
    if let Some(inner) = extract_named_call_args(expr, "all", LexerMode::Rust) {
        return split_top_level_args(inner, LexerMode::Rust)
            .into_iter()
            .filter(|arg| !strip_ws_and_block_comments(arg, LexerMode::Rust).is_empty())
            .all(|arg| cfg_expr_true_in_test(arg, depth + 1));
    }
    if let Some(inner) = extract_named_call_args(expr, "any", LexerMode::Rust) {
        return split_top_level_args(inner, LexerMode::Rust)
            .into_iter()
            .filter(|arg| !strip_ws_and_block_comments(arg, LexerMode::Rust).is_empty())
            .any(|arg| cfg_expr_true_in_test(arg, depth + 1));
    }
    if let Some(inner) = extract_named_call_args(expr, "not", LexerMode::Rust) {
        let non_empty: Vec<&str> = split_top_level_args(inner, LexerMode::Rust)
            .into_iter()
            .filter(|arg| !strip_ws_and_block_comments(arg, LexerMode::Rust).is_empty())
            .collect();
        return non_empty.len() == 1 && cfg_expr_disables_tests(non_empty[0], depth + 1);
    }
    false
}

fn count_java_annotation(line: &str, simple_name: &str, skip_comments_and_literals: bool) -> usize {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut count = 0;

    while i < bytes.len() {
        if skip_comments_and_literals {
            if let Some(next) = try_skip_block_comment_for_mode(bytes, i, LexerMode::Generic) {
                i = next;
                continue;
            }
            if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                break;
            }
            if let Some(next) = try_skip_literal(bytes, i, LexerMode::Generic) {
                i = next;
                continue;
            }
        }
        if bytes[i] == b'@'
            && let Some(end_name) = match_java_annotation_at(line, i, simple_name)
        {
            count += 1;
            i = end_name;
            continue;
        }
        i += 1;
    }
    count
}

fn count_java_test_disabled(line: &str, skip_comments_and_literals: bool) -> usize {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut count = 0;

    while i < bytes.len() {
        if skip_comments_and_literals {
            if let Some(next) = try_skip_block_comment_for_mode(bytes, i, LexerMode::Generic) {
                i = next;
                continue;
            }
            if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                break;
            }
            if let Some(next) = try_skip_literal(bytes, i, LexerMode::Generic) {
                i = next;
                continue;
            }
        }
        if bytes[i] == b'@'
            && let Some(end_name) = match_java_annotation_at(line, i, "Test")
        {
            let after_name = skip_ws_and_block_comments(bytes, end_name, LexerMode::Generic);
            if bytes.get(after_name) == Some(&b'(') {
                let (args, consumed, _) =
                    extract_paren_body(&line[after_name + 1..], LexerMode::Generic);
                if split_top_level_args(args, LexerMode::Generic)
                    .into_iter()
                    .any(|arg| {
                        strip_ws_and_block_comments(arg, LexerMode::Generic) == "enabled=false"
                    })
                {
                    count += 1;
                }
                i = after_name + 1 + consumed;
                continue;
            }
        }
        i += 1;
    }
    count
}

fn match_java_annotation_at(line: &str, at_idx: usize, simple_name: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    if bytes.get(at_idx) != Some(&b'@') || !has_ident_leading_boundary(line, at_idx) {
        return None;
    }
    let mut i = skip_ws_and_block_comments(bytes, at_idx + 1, LexerMode::Generic);

    loop {
        let seg_start = i;
        let seg_end = scan_java_ident_end(line, seg_start);
        if seg_end == seg_start {
            return None;
        }
        let segment = line.get(seg_start..seg_end)?;
        let after_seg = skip_ws_and_block_comments(bytes, seg_end, LexerMode::Generic);
        if bytes.get(after_seg) == Some(&b'.') {
            i = skip_ws_and_block_comments(bytes, after_seg + 1, LexerMode::Generic);
        } else {
            return (segment == simple_name && has_ident_trailing_boundary(line, seg_end))
                .then_some(seg_end);
        }
    }
}

fn scan_java_ident_end(line: &str, start: usize) -> usize {
    let mut end = start;
    if let Some(slice) = line.get(start..) {
        for ch in slice.chars() {
            if ch.is_alphanumeric() || ch == '_' || ch == '$' {
                end += ch.len_utf8();
            } else {
                break;
            }
        }
    }
    end
}

fn count_csharp_attr_skip(line: &str, attr_name: &str, skip_comments_and_literals: bool) -> usize {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut count = 0;

    while i < bytes.len() {
        if skip_comments_and_literals {
            if let Some(next) = try_skip_block_comment_for_mode(bytes, i, LexerMode::CSharp) {
                i = next;
                continue;
            }
            if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                break;
            }
            if let Some(next) = try_skip_literal(bytes, i, LexerMode::CSharp) {
                i = next;
                continue;
            }
        }
        if bytes[i] == b'[' {
            let (inner, next_pos) = extract_bracket_body(line, i, LexerMode::CSharp);
            count += count_csharp_attr_list_skip(inner, attr_name);
            i = next_pos;
            continue;
        }
        i += 1;
    }
    count
}

fn count_csharp_attr_list_skip(bracket_inner: &str, attr_name: &str) -> usize {
    let without_target = strip_csharp_target_prefix(bracket_inner);
    let mut count = 0;
    for raw_attr in split_top_level_args(without_target, LexerMode::CSharp) {
        let Some(args) = extract_csharp_attr_call_args(raw_attr, attr_name) else {
            continue;
        };
        if split_top_level_args(args, LexerMode::CSharp)
            .into_iter()
            .any(|arg| {
                let compact = strip_ws_and_block_comments(arg, LexerMode::CSharp);
                let param = compact.strip_prefix('@').unwrap_or(&compact);
                param.starts_with("Skip=")
            })
        {
            count += 1;
        }
    }
    count
}

fn extract_csharp_attr_call_args<'a>(raw_attr: &'a str, attr_name: &str) -> Option<&'a str> {
    let bytes = raw_attr.as_bytes();
    let mut i = 0;
    let mut open_idx = None;
    while i < bytes.len() {
        if let Some(next) = try_skip_block_comment_for_mode(bytes, i, LexerMode::CSharp) {
            i = next;
            continue;
        }
        if bytes[i] == b'(' {
            open_idx = Some(i);
            break;
        }
        i += 1;
    }
    let open_idx = open_idx?;
    let compact_name = strip_ws_and_block_comments(&raw_attr[..open_idx], LexerMode::CSharp);
    let after_dot = compact_name.rsplit('.').next().unwrap_or(&compact_name);
    let simple_name = after_dot.rsplit("::").next().unwrap_or(after_dot);
    let without_verbatim = simple_name.strip_prefix('@').unwrap_or(simple_name);
    let base_name = without_verbatim
        .strip_suffix("Attribute")
        .unwrap_or(without_verbatim);
    if base_name != attr_name {
        return None;
    }
    let (body, _, _) = extract_paren_body(&raw_attr[open_idx + 1..], LexerMode::CSharp);
    Some(body)
}

fn strip_csharp_target_prefix(text: &str) -> &str {
    let bytes = text.as_bytes();
    let start = skip_ws_and_block_comments(bytes, 0, LexerMode::CSharp);
    let mut i = start;
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
        i += 1;
    }
    if i == start {
        return text;
    }
    let after_ident = skip_ws_and_block_comments(bytes, i, LexerMode::CSharp);
    if bytes.get(after_ident) == Some(&b':') && bytes.get(after_ident + 1) != Some(&b':') {
        &text[after_ident + 1..]
    } else {
        text
    }
}

fn extract_named_call_args<'a>(text: &'a str, name: &str, mode: LexerMode) -> Option<&'a str> {
    let bytes = text.as_bytes();
    let start = skip_ws_and_block_comments(bytes, 0, mode);
    if !bytes[start..].starts_with(name.as_bytes()) {
        return None;
    }
    let after_name = skip_ws_and_block_comments(bytes, start + name.len(), mode);
    if bytes.get(after_name) != Some(&b'(') {
        return None;
    }
    let (body, _, _) = extract_paren_body(&text[after_name + 1..], mode);
    Some(body)
}

fn count_go_skip(line: &str, marker: &str) -> usize {
    let segments: Vec<&str> = marker.split('.').collect();
    let Some(&first) = segments.first() else {
        return 0;
    };
    let bytes = line.as_bytes();
    let mut from = 0;
    let mut count = 0;
    while let Some(rel) = line[from..].find(first) {
        let start = from + rel;
        if has_ident_leading_boundary(line, start)
            && let Some(end) = find_dotted_match_end(line, start, &segments)
        {
            let after = &line[end..];
            for suffix in ["", "f", "Now"] {
                if after.starts_with(suffix) {
                    let paren_idx =
                        skip_ws_and_block_comments(bytes, end + suffix.len(), LexerMode::Generic);
                    if bytes.get(paren_idx) == Some(&b'(') {
                        count += 1;
                        break;
                    }
                }
            }
        }
        from = start + first.len();
    }
    count
}

fn count_call_marker(line: &str, stem: &str, forbid_dot_colon: bool) -> usize {
    let segments: Vec<&str> = stem.split('.').collect();
    let Some(&first) = segments.first() else {
        return 0;
    };
    let bytes = line.as_bytes();
    let mut from = 0;
    let mut count = 0;
    while let Some(rel) = line[from..].find(first) {
        let start = from + rel;
        let leading_ok = if forbid_dot_colon {
            has_call_leading_boundary(line, start, stem)
        } else {
            has_ident_leading_boundary(line, start)
        };
        if leading_ok && let Some(end) = find_dotted_match_end(line, start, &segments) {
            let paren_idx = skip_ws_and_block_comments(bytes, end, LexerMode::Generic);
            if bytes.get(paren_idx) == Some(&b'(') {
                count += 1;
            }
        }
        from = start + first.len();
    }
    count
}

fn count_ident_marker(line: &str, marker: &str) -> usize {
    let segments: Vec<&str> = marker.split('.').collect();
    let Some(&first) = segments.first() else {
        return 0;
    };
    let mut from = 0;
    let mut count = 0;
    while let Some(rel) = line[from..].find(first) {
        let start = from + rel;
        if has_ident_leading_boundary(line, start)
            && let Some(end) = find_dotted_match_end(line, start, &segments)
            && has_ident_trailing_boundary(line, end)
        {
            count += 1;
        }
        from = start + first.len();
    }
    count
}

fn find_dotted_match_end(line: &str, start: usize, segments: &[&str]) -> Option<usize> {
    let first = *segments.first()?;
    if !line.get(start..)?.starts_with(first) {
        return None;
    }
    let bytes = line.as_bytes();
    let mut pos = start + first.len();
    for seg in &segments[1..] {
        pos = skip_ws_and_block_comments(bytes, pos, LexerMode::Generic);
        if bytes.get(pos) != Some(&b'.') {
            return None;
        }
        pos = skip_ws_and_block_comments(bytes, pos + 1, LexerMode::Generic);
        if !line.get(pos..)?.starts_with(seg) {
            return None;
        }
        pos += seg.len();
    }
    Some(pos)
}

fn has_call_leading_boundary(line: &str, idx: usize, stem: &str) -> bool {
    if idx == 0 {
        return true;
    }
    let boundary_ok = line
        .get(..idx)
        .and_then(|s| s.chars().next_back())
        .is_none_or(|ch| !ch.is_alphanumeric() && !matches!(ch, '_' | '.' | ':'));
    if !boundary_ok {
        return false;
    }
    if stem == "fit" && is_preceded_by_fn_decl_keyword(line, idx) {
        return false;
    }
    true
}

fn is_preceded_by_fn_decl_keyword(line: &str, idx: usize) -> bool {
    let Some(prefix) = line.get(..idx) else {
        return false;
    };
    let trimmed = prefix.trim_end();
    let mut start = trimmed.len();
    for (byte_idx, ch) in trimmed.char_indices().rev() {
        if ch.is_alphanumeric() || ch == '_' {
            start = byte_idx;
        } else {
            break;
        }
    }
    let token = &trimmed[start..];
    FN_DECL_KEYWORDS.contains(&token)
}

fn has_ident_leading_boundary(line: &str, idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    line.get(..idx)
        .and_then(|s| s.chars().next_back())
        .is_none_or(|ch| !ch.is_alphanumeric() && ch != '_')
}

fn has_ident_trailing_boundary(line: &str, idx: usize) -> bool {
    if idx >= line.len() {
        return true;
    }
    line.get(idx..)
        .and_then(|s| s.chars().next())
        .is_none_or(|ch| !ch.is_alphanumeric() && ch != '_')
}
