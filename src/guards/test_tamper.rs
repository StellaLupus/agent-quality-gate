//! Test-tampering guard detecting newly added test-skip and test-focus markers.

use crate::Decision;
use crate::guards::suppressions::extract_added_lines;
use crate::guards::suppressions::lexer::{
    LexerMode, extract_bracket_body, extract_paren_body, extract_rust_bracket,
    skip_ws_and_block_comments, split_top_level_args, strip_ws_and_block_comments,
    try_skip_block_comment_for_mode, try_skip_literal,
};
use crate::policy::PolicyEngine;

const MAX_CFG_ATTR_DEPTH: usize = 16;

/// Evaluates added lines in an edit against the embedded `policies/test-tampering.json`
/// marker registry. Always active in v0.1 (`Scope::Repo` and `Scope::Global`).
#[must_use]
pub fn check_test_tampering(before: Option<&str>, after: &str, engine: &PolicyEngine) -> Decision {
    let added_lines = extract_added_lines(before.unwrap_or(""), after);
    if added_lines.is_empty() {
        return Decision::allow();
    }

    let markers = &engine.embedded().test_tampering.markers;
    for line in added_lines {
        if let Some(matched) = find_tampering_marker(line, markers) {
            return Decision::deny(format!(
                "test-tampering marker '{matched}' is not allowed in added lines"
            ));
        }
    }

    Decision::allow()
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
    if marker == "[Fact(Skip =" {
        return matches_csharp_attr_skip(line, "Fact");
    }
    if marker == "[Theory(Skip =" {
        return matches_csharp_attr_skip(line, "Theory");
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
        return matches_cfg_attr_ignore(line);
    }
    let outer = format!("#[{needle_body}");
    let inner = format!("#![{needle_body}");
    rust_compact.contains(&outer) || rust_compact.contains(&inner)
}

fn matches_cfg_attr_ignore(line: &str) -> bool {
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
            if let Some(args) = extract_named_call_args(inner, "cfg_attr", LexerMode::Rust)
                && cfg_attr_args_have_ignore(args, 0)
            {
                return true;
            }
            i = next_pos;
            continue;
        }
        i += 1;
    }
    false
}

fn cfg_attr_args_have_ignore(args: &str, depth: usize) -> bool {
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
            && cfg_attr_args_have_ignore(nested_args, depth + 1)
        {
            return true;
        }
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
        if bytes[i..].starts_with(b"@Test") && has_ident_leading_boundary(line, i) {
            let after_name =
                skip_ws_and_block_comments(bytes, i + "@Test".len(), LexerMode::Generic);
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
            .any(|arg| strip_ws_and_block_comments(arg, LexerMode::CSharp).starts_with("Skip="))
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
    let base_name = simple_name.strip_suffix("Attribute").unwrap_or(simple_name);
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
    let mut from = 0;
    while let Some(rel) = line[from..].find(marker) {
        let start = from + rel;
        let end = start + marker.len();
        if has_ident_leading_boundary(line, start) {
            let after = &line[end..];
            for suffix in ["", "f", "Now"] {
                if let Some(rest) = after.strip_prefix(suffix)
                    && rest.trim_start().starts_with('(')
                {
                    return true;
                }
            }
        }
        from = end;
    }
    false
}

fn matches_call_marker(line: &str, stem: &str, forbid_dot_colon: bool) -> bool {
    let mut from = 0;
    while let Some(rel) = line[from..].find(stem) {
        let start = from + rel;
        let end = start + stem.len();
        let leading_ok = if forbid_dot_colon {
            has_call_leading_boundary(line, start)
        } else {
            has_ident_leading_boundary(line, start)
        };
        if leading_ok && line[end..].trim_start().starts_with('(') {
            return true;
        }
        from = end;
    }
    false
}

fn matches_ident_marker(line: &str, marker: &str) -> bool {
    let mut from = 0;
    while let Some(rel) = line[from..].find(marker) {
        let start = from + rel;
        let end = start + marker.len();
        if has_ident_leading_boundary(line, start) && has_ident_trailing_boundary(line, end) {
            return true;
        }
        from = end;
    }
    false
}

fn has_call_leading_boundary(line: &str, idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    line[..idx]
        .chars()
        .next_back()
        .is_none_or(|ch| !ch.is_ascii_alphanumeric() && !matches!(ch, '_' | '.' | ':'))
}

fn has_ident_leading_boundary(line: &str, idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    line[..idx]
        .chars()
        .next_back()
        .is_none_or(|ch| !ch.is_ascii_alphanumeric() && ch != '_')
}

fn has_ident_trailing_boundary(line: &str, idx: usize) -> bool {
    if idx >= line.len() {
        return true;
    }
    line[idx..]
        .chars()
        .next()
        .is_none_or(|ch| !ch.is_ascii_alphanumeric() && ch != '_')
}
