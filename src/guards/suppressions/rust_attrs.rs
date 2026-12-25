//! Rust attribute scanner (`#[allow(...)]`, `#![expect(...)]`, `#[cfg_attr(...)]`, `#[rustfmt::skip]`).

use crate::policy::SuppressionRules;

use super::lexer::{
    LexerMode, extract_paren_body, extract_rust_bracket, split_top_level_args,
    strip_ws_and_block_comments, try_skip_block_comment_for_mode, try_skip_literal,
};
use super::{Directive, is_forbidden_exact_for_tool, is_global_forbidden, strip_ascii_prefix};

const MAX_CFG_ATTR_DEPTH: usize = 16;

/// Scans a single added line for all Rust suppression attributes.
pub(super) fn scan_rust_attributes(line: &str, rules: &SuppressionRules) -> Vec<Directive> {
    let mut directives = Vec::new();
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
            parse_rust_attr_inner(inner, rules, &mut directives);
            i = next_pos;
            continue;
        }
        i += 1;
    }

    directives
}

fn parse_rust_attr_inner(inner: &str, rules: &SuppressionRules, out: &mut Vec<Directive>) {
    let trimmed = inner.trim();
    if compact_path(trimmed).eq_ignore_ascii_case("rustfmt::skip") {
        out.push(Directive::Level1Bare("#[rustfmt::skip]".to_owned()));
        return;
    }

    if let Some((name, args_opt)) = split_attr_call(trimmed) {
        let name_compact = compact_path(name);
        if name_compact.eq_ignore_ascii_case("allow") || name_compact.eq_ignore_ascii_case("expect")
        {
            handle_allow_or_expect(&name_compact, args_opt, rules, out);
        } else if name_compact.eq_ignore_ascii_case("cfg_attr")
            && let Some(args) = args_opt
        {
            handle_cfg_attr(args, rules, 0, out);
        }
    }
}

fn handle_allow_or_expect(
    directive_name: &str,
    args_opt: Option<&str>,
    rules: &SuppressionRules,
    out: &mut Vec<Directive>,
) {
    let Some(args) = args_opt else {
        out.push(Directive::Level1Bare(format!("#[{directive_name}(...)]")));
        return;
    };

    let items = split_top_level_args(args, LexerMode::Rust);
    let mut scoped_codes = Vec::new();
    for raw_item in items {
        let item = raw_item.trim();
        if item.is_empty() || is_reason_meta_item(item) {
            continue;
        }
        let compact = compact_path(item);
        let (tool, normalized_rule) = if let Some(rest) = strip_ascii_prefix(&compact, "clippy::") {
            ("clippy", rest)
        } else {
            ("rust", compact.as_str())
        };

        if normalized_rule.is_empty()
            || is_global_forbidden(&compact, rules)
            || is_global_forbidden(normalized_rule, rules)
            || is_forbidden_exact_for_tool("rust", normalized_rule, rules)
            || is_forbidden_exact_for_tool("clippy", normalized_rule, rules)
        {
            out.push(Directive::Level1Bare(format!(
                "#[{directive_name}({compact})]"
            )));
            return;
        }
        scoped_codes.push((tool.to_owned(), normalized_rule.to_owned()));
    }

    if scoped_codes.is_empty() {
        out.push(Directive::Level1Bare(format!("#[{directive_name}()]")));
    } else {
        out.push(Directive::Scoped(scoped_codes));
    }
}

fn handle_cfg_attr(args: &str, rules: &SuppressionRules, depth: usize, out: &mut Vec<Directive>) {
    if depth >= MAX_CFG_ATTR_DEPTH {
        out.push(Directive::Level1Bare("#[cfg_attr(...)]".to_owned()));
        return;
    }

    let items = split_top_level_args(args, LexerMode::Rust);
    for attr in items.into_iter().skip(1) {
        let trimmed = attr.trim();
        if compact_path(trimmed).eq_ignore_ascii_case("rustfmt::skip") {
            out.push(Directive::Level1Bare(
                "#[cfg_attr(..., rustfmt::skip)]".to_owned(),
            ));
            return;
        }
        let Some((name, nested_args)) = split_attr_call(trimmed) else {
            continue;
        };
        let name_compact = compact_path(name);
        if rules
            .cfg_attr_directives
            .iter()
            .any(|dir| dir.eq_ignore_ascii_case(&name_compact))
        {
            out.push(Directive::Level1Bare(format!(
                "#[cfg_attr(..., {name_compact}(...))]"
            )));
            return;
        }
        if name_compact.eq_ignore_ascii_case("cfg_attr")
            && let Some(inner_args) = nested_args
        {
            handle_cfg_attr(inner_args, rules, depth + 1, out);
        }
    }
}

fn split_attr_call(text: &str) -> Option<(&str, Option<&str>)> {
    let bytes = text.as_bytes();
    let mut idx = 0;
    let mut open_idx = None;
    while idx < bytes.len() {
        if let Some(next) = try_skip_block_comment_for_mode(bytes, idx, LexerMode::Rust) {
            idx = next;
            continue;
        }
        if bytes[idx] == b'(' {
            open_idx = Some(idx);
            break;
        }
        idx += 1;
    }
    let open_idx = open_idx?;
    let name = text[..open_idx].trim();
    if name.is_empty() {
        return None;
    }
    let (body, _, closed) = extract_paren_body(&text[open_idx + 1..], LexerMode::Rust);
    if closed {
        Some((name, Some(body)))
    } else {
        Some((name, None))
    }
}

fn is_reason_meta_item(item: &str) -> bool {
    let compact = compact_path(item);
    let Some(rest) = strip_ascii_prefix(&compact, "reason") else {
        return false;
    };
    rest.starts_with('=')
}

fn compact_path(text: &str) -> String {
    strip_ws_and_block_comments(text, LexerMode::Rust)
}
