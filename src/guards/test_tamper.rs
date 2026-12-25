//! Test-tampering guard detecting newly added test-skip and test-focus markers.

use crate::Decision;
use crate::guards::suppressions::lexer::{
    LexerMode, extract_bracket_body, extract_paren_body, extract_rust_bracket,
    skip_ws_and_block_comments, split_top_level_args, strip_ws_and_block_comments,
    try_skip_block_comment_for_mode, try_skip_literal,
};
use crate::guards::suppressions::{
    extract_added_lines, extract_added_multiline_rust_attrs, rust_attr_head_name,
};
use crate::policy::PolicyEngine;

const MAX_CFG_ATTR_DEPTH: usize = 16;
const FN_DECL_KEYWORDS: &[&str] = &["def", "fn", "func", "function", "async", "sub", "fun"];

/// Evaluates added lines in an edit against the embedded `policies/test-tampering.json`
/// marker registry. Always active in v0.1 (`Scope::Repo` and `Scope::Global`).
#[must_use]
pub fn check_test_tampering(before: Option<&str>, after: &str, engine: &PolicyEngine) -> Decision {
    let before_text = before.unwrap_or("");
    let added_lines = extract_added_lines(before_text, after);

    let markers = &engine.embedded().test_tampering.markers;
    for line in added_lines {
        if let Some(matched) = find_tampering_marker(line, markers) {
            return Decision::deny(format!(
                "test-tampering marker '{matched}' is not allowed in added lines"
            ));
        }
    }

    for multiline_attr in extract_added_multiline_rust_attrs(before_text, after) {
        if let Some(matched) = find_tampering_marker(&multiline_attr.text, markers) {
            return Decision::deny(format!(
                "test-tampering marker '{matched}' is not allowed in added lines"
            ));
        }
        if multiline_attr.truncated && is_truncated_tamper_attr(&multiline_attr.text) {
            return Decision::deny("truncated multiline Rust test attribute is not allowed");
        }
    }

    Decision::allow()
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

fn find_tampering_marker<'a>(line: &str, markers: &'a [String]) -> Option<&'a str> {
    let rust_compact = strip_ws_and_block_comments(line, LexerMode::Rust);
    for marker in markers {
        if matches_marker(line, &rust_compact, marker) {
            return Some(marker.as_str());
        }
    }
    None
}

fn matches_marker(line: &str, rust_compact: &str, marker: &str) -> bool {
    if let Some(rust_body) = marker.strip_prefix("#[") {
        return matches_rust_attr_marker(line, rust_compact, rust_body);
    }
    if marker == "t.Skip" || marker == "b.Skip" {
        return matches_go_skip(line, marker);
    }
    if marker == "@Test(enabled = false)" {
        return matches_java_test_disabled(line);
    }
    if marker == "@Disabled" || marker == "@Ignore" {
        return matches_java_annotation(line, &marker[1..]);
    }
    if marker == "[Fact(Skip =" {
        return matches_csharp_attr_skip(line, "Fact");
    }
    if marker == "[Theory(Skip =" {
        return matches_csharp_attr_skip(line, "Theory");
    }
    if let Some(pytest_marker) = marker.strip_prefix("@pytest.") {
        let dotted = format!("pytest.{pytest_marker}");
        return matches_ident_marker(line, &dotted);
    }
    if let Some(stem) = marker.strip_suffix('(') {
        let forbid_dot_colon = !stem.contains('.');
        return matches_call_marker(line, stem, forbid_dot_colon);
    }
    matches_ident_marker(line, marker)
}

fn matches_rust_attr_marker(line: &str, rust_compact: &str, rust_body: &str) -> bool {
    let needle_body: String = rust_body.chars().filter(|ch| !ch.is_whitespace()).collect();
    if needle_body == "cfg_attr(test,ignore)]" {
        return matches_cfg_attr_tamper(line);
    }
    if needle_body == "cfg(not(test))]" || needle_body == "cfg(any())]" {
        return matches_cfg_disables_tests(line);
    }
    let outer = format!("#[{needle_body}");
    let inner = format!("#![{needle_body}");
    rust_compact.contains(&outer) || rust_compact.contains(&inner)
}

fn matches_cfg_attr_tamper(line: &str) -> bool {
    scan_rust_attr_inners(line, |inner| {
        extract_named_call_args(inner, "cfg_attr", LexerMode::Rust)
            .is_some_and(|args| cfg_attr_args_tamper(args, 0))
    })
}

fn matches_cfg_disables_tests(line: &str) -> bool {
    scan_rust_attr_inners(line, |inner| {
        extract_named_call_args(inner, "cfg", LexerMode::Rust)
            .is_some_and(|args| cfg_args_disable_tests(args, 0))
    })
}

fn scan_rust_attr_inners(line: &str, mut predicate: impl FnMut(&str) -> bool) -> bool {
    let bytes = line.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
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
        if bytes[i] == b'#'
            && let Some((inner, next_pos)) = extract_rust_bracket(line, i)
        {
            if predicate(inner) {
                return true;
            }
            i = next_pos;
            continue;
        }
        i += 1;
    }
    false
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

fn matches_java_annotation(line: &str, simple_name: &str) -> bool {
    let bytes = line.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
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
        if bytes[i] == b'@' && match_java_annotation_at(line, i, simple_name).is_some() {
            return true;
        }
        i += 1;
    }
    false
}

fn matches_java_test_disabled(line: &str) -> bool {
    let bytes = line.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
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
                    return true;
                }
                i = after_name + 1 + consumed;
                continue;
            }
        }
        i += 1;
    }
    false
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

fn matches_csharp_attr_skip(line: &str, attr_name: &str) -> bool {
    let bytes = line.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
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
        if bytes[i] == b'[' {
            let (inner, next_pos) = extract_bracket_body(line, i, LexerMode::CSharp);
            if csharp_attr_list_has_skip(inner, attr_name) {
                return true;
            }
            i = next_pos;
            continue;
        }
        i += 1;
    }
    false
}

fn csharp_attr_list_has_skip(bracket_inner: &str, attr_name: &str) -> bool {
    let without_target = strip_csharp_target_prefix(bracket_inner);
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
            return true;
        }
    }
    false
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

fn matches_go_skip(line: &str, marker: &str) -> bool {
    let segments: Vec<&str> = marker.split('.').collect();
    let Some(&first) = segments.first() else {
        return false;
    };
    let bytes = line.as_bytes();
    let mut from = 0;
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
                        return true;
                    }
                }
            }
        }
        from = start + first.len();
    }
    false
}

fn matches_call_marker(line: &str, stem: &str, forbid_dot_colon: bool) -> bool {
    let segments: Vec<&str> = stem.split('.').collect();
    let Some(&first) = segments.first() else {
        return false;
    };
    let bytes = line.as_bytes();
    let mut from = 0;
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
                return true;
            }
        }
        from = start + first.len();
    }
    false
}

fn matches_ident_marker(line: &str, marker: &str) -> bool {
    let segments: Vec<&str> = marker.split('.').collect();
    let Some(&first) = segments.first() else {
        return false;
    };
    let mut from = 0;
    while let Some(rel) = line[from..].find(first) {
        let start = from + rel;
        if has_ident_leading_boundary(line, start)
            && let Some(end) = find_dotted_match_end(line, start, &segments)
            && has_ident_trailing_boundary(line, end)
        {
            return true;
        }
        from = start + first.len();
    }
    false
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
