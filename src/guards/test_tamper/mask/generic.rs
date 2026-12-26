//! Generic and C-comment-family literal/comment masker for `test_tamper`.

use std::path::Path;

use crate::guards::suppressions::lexer::{LexerMode, try_skip_block_comment_for_mode};

use super::{
    SingleLineQuoteMode, find_single_line_escaped_quote_end, line_end, line_number_at, mask_range,
};

// Must match `MAX_MULTILINE_RUST_ATTR_LINES` in `guards::suppressions::rust_attrs`.
const MAX_MULTILINE_RUST_ATTR_LINES: usize = 32;

#[derive(Clone, Copy)]
pub(super) struct GenericCommentStyle {
    slash_slash: bool,
    block: bool,
    hash: bool,
}

/// Selects comment rules for extensions handled by `LexerMode::Generic`.
pub(super) fn generic_comment_style(path: &Path) -> GenericCommentStyle {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return GenericCommentStyle {
            slash_slash: false,
            block: false,
            hash: true,
        };
    };
    match ext.to_ascii_lowercase().as_str() {
        "css" => GenericCommentStyle {
            slash_slash: false,
            block: true,
            hash: false,
        },
        "zig" => GenericCommentStyle {
            slash_slash: true,
            block: false,
            hash: false,
        },
        "java" | "kt" | "kts" | "scala" | "groovy" | "gradle" | "c" | "h" | "cc" | "cpp"
        | "cxx" | "hh" | "hpp" | "hxx" | "m" | "mm" | "swift" | "dart" | "php" | "v" | "proto"
        | "scss" | "sass" | "less" => GenericCommentStyle {
            slash_slash: true,
            block: true,
            hash: false,
        },
        _ => GenericCommentStyle {
            slash_slash: false,
            block: false,
            hash: true,
        },
    }
}

pub(super) fn mask_generic(
    bytes: &[u8],
    style: GenericCommentStyle,
    out: &mut [u8],
) -> Option<u32> {
    let mut i = 0;
    while i < bytes.len() {
        if style.slash_slash && bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            let end = line_end(bytes, i);
            mask_range(out, i, end);
            i = end;
            continue;
        }
        if style.block && bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            if let Some(end) = try_skip_block_comment_for_mode(bytes, i, LexerMode::Generic) {
                mask_range(out, i, end);
                i = end;
            } else {
                return Some(line_number_at(bytes, i));
            }
            continue;
        }
        if style.hash && bytes[i] == b'#' && !is_generic_rust_attr_hash(bytes, i) {
            let end = line_end(bytes, i);
            mask_range(out, i, end);
            i = end;
            continue;
        }
        if matches!(bytes[i], b'"' | b'\'') {
            if let Some(end) =
                find_single_line_escaped_quote_end(bytes, i, bytes[i], SingleLineQuoteMode::Strict)
            {
                mask_range(out, i, end);
                i = end;
            } else {
                i += 1;
            }
            continue;
        }
        i += 1;
    }
    None
}

/// Mirrors `guards::suppressions::rust_attrs::find_multiline_attr_open` so `mask_generic`
/// never masks `#` when a single-line, multi-line, or truncated Rust attribute can match.
fn is_generic_rust_attr_hash(bytes: &[u8], hash_idx: usize) -> bool {
    let mut i = hash_idx + 1;
    let mut lines_used: usize = 0;
    let mut block_depth: usize = 0;
    let mut is_inner = false;

    while i < bytes.len() {
        if bytes[i] == b'\n' {
            lines_used += 1;
            if lines_used >= MAX_MULTILINE_RUST_ATTR_LINES {
                let rest = &bytes[i + 1..];
                let has_bracket = rest.contains(&b'[');
                let can_close = block_depth == 0 || rest.windows(2).any(|w| w == b"*/");
                return has_bracket && can_close;
            }
            i += 1;
            continue;
        }
        if block_depth > 0 {
            i = advance_nested_rust_block_comment(bytes, i, &mut block_depth);
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i = skip_to_lf(bytes, i);
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            block_depth = 1;
            i += 2;
            continue;
        }
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if !is_inner && bytes[i] == b'!' {
            is_inner = true;
            i += 1;
            continue;
        }
        return bytes[i] == b'[';
    }
    false
}

fn advance_nested_rust_block_comment(bytes: &[u8], i: usize, depth: &mut usize) -> usize {
    if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
        *depth += 1;
        i + 2
    } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
        *depth -= 1;
        i + 2
    } else {
        i + 1
    }
}

fn skip_to_lf(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i] != b'\n' {
        i += 1;
    }
    i
}
