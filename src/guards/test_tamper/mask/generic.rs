//! Generic and C-comment-family literal/comment masker for `test_tamper`.

use std::path::Path;

use crate::guards::suppressions::lexer::{LexerMode, try_skip_block_comment_for_mode};
use crate::guards::suppressions::{MAX_MULTILINE_RUST_ATTR_LINES, advance_nested_block_comment};

use super::{
    SingleLineQuoteMode, find_single_line_escaped_quote_end, line_end, line_number_at, mask_range,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum CommentFamily {
    SlashSlashAndBlock,
    BlockOnly,
    SlashSlashOnly,
    HashOnly,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SingleQuoteEscape {
    /// `\` does not escape `'` (YAML, TOML, SQL).
    NoEscape,
    /// `\` does not escape `'`, except ANSI-C `$'...'` (POSIX shell, extensionless).
    ShellNoEscape,
    /// `\'` escapes `'` (C-family, CSS, Zig, etc.).
    BackslashEscape,
    /// Unknown extensions: fail-closed when `\'` appears inside `'...'`.
    FailClosedOnBackslashQuote,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TripleQuoteMode {
    /// Java: backslash escapes, no interpolation.
    Java,
    /// Kotlin / Scala: raw (no backslash escapes), `${` interpolation fails closed.
    RawDollarInterp,
    /// Groovy / Gradle: backslash escapes, `${` interpolation fails closed.
    EscapedDollarInterp,
    /// Dart: `r"""`/`R"""` is raw; non-raw has backslash escapes and `${` fails closed.
    Dart,
    /// Swift: backslash escapes, `\(` interpolation (and `#"""` raw prefix) fails closed.
    Swift,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SpecialLiteral {
    None,
    TripleDoubleQuote(TripleQuoteMode),
    CppRawString,
    PhpHeredoc,
}

#[derive(Clone, Copy)]
pub(super) struct GenericCommentStyle {
    comments: CommentFamily,
    single_quote: SingleQuoteEscape,
    special: SpecialLiteral,
    mask_double_quotes: bool,
}

impl GenericCommentStyle {
    const fn has_slash_slash(self) -> bool {
        matches!(
            self.comments,
            CommentFamily::SlashSlashAndBlock | CommentFamily::SlashSlashOnly
        )
    }

    const fn has_block(self) -> bool {
        matches!(
            self.comments,
            CommentFamily::SlashSlashAndBlock | CommentFamily::BlockOnly
        )
    }

    const fn has_hash(self) -> bool {
        matches!(self.comments, CommentFamily::HashOnly)
    }
}

const fn style(
    comments: CommentFamily,
    single_quote: SingleQuoteEscape,
    special: SpecialLiteral,
    mask_double_quotes: bool,
) -> GenericCommentStyle {
    GenericCommentStyle {
        comments,
        single_quote,
        special,
        mask_double_quotes,
    }
}

const fn c_style(special: SpecialLiteral) -> GenericCommentStyle {
    style(
        CommentFamily::SlashSlashAndBlock,
        SingleQuoteEscape::BackslashEscape,
        special,
        true,
    )
}

const fn hash_style(
    single_quote: SingleQuoteEscape,
    mask_double_quotes: bool,
) -> GenericCommentStyle {
    style(
        CommentFamily::HashOnly,
        single_quote,
        SpecialLiteral::None,
        mask_double_quotes,
    )
}

/// Selects comment and string-literal rules for extensions handled by `LexerMode::Generic`.
pub(super) fn generic_comment_style(path: &Path) -> GenericCommentStyle {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return hash_style(SingleQuoteEscape::ShellNoEscape, false);
    };
    match ext.to_ascii_lowercase().as_str() {
        "css" | "scss" | "sass" | "less" => style(
            CommentFamily::BlockOnly,
            SingleQuoteEscape::BackslashEscape,
            SpecialLiteral::None,
            true,
        ),
        "zig" => style(
            CommentFamily::SlashSlashOnly,
            SingleQuoteEscape::BackslashEscape,
            SpecialLiteral::None,
            true,
        ),
        "java" => c_style(SpecialLiteral::TripleDoubleQuote(TripleQuoteMode::Java)),
        "kt" | "kts" | "scala" => c_style(SpecialLiteral::TripleDoubleQuote(
            TripleQuoteMode::RawDollarInterp,
        )),
        "groovy" | "gradle" => c_style(SpecialLiteral::TripleDoubleQuote(
            TripleQuoteMode::EscapedDollarInterp,
        )),
        "dart" => c_style(SpecialLiteral::TripleDoubleQuote(TripleQuoteMode::Dart)),
        "swift" => c_style(SpecialLiteral::TripleDoubleQuote(TripleQuoteMode::Swift)),
        "c" | "h" | "cc" | "cpp" | "cxx" | "hh" | "hpp" | "hxx" | "m" | "mm" => {
            c_style(SpecialLiteral::CppRawString)
        }
        "php" => c_style(SpecialLiteral::PhpHeredoc),
        "v" | "proto" => c_style(SpecialLiteral::None),
        "sh" | "bash" | "zsh" | "fish" | "ksh" => {
            hash_style(SingleQuoteEscape::ShellNoEscape, false)
        }
        "yml" | "yaml" => hash_style(SingleQuoteEscape::NoEscape, false),
        "toml" | "sql" => hash_style(SingleQuoteEscape::NoEscape, true),
        _ => hash_style(SingleQuoteEscape::FailClosedOnBackslashQuote, true),
    }
}

pub(super) fn mask_generic(
    bytes: &[u8],
    style: GenericCommentStyle,
    out: &mut [u8],
) -> Option<u32> {
    let mut i = 0;
    while i < bytes.len() {
        if style.has_slash_slash() && bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            let end = line_end(bytes, i);
            mask_range(out, i, end);
            i = end;
            continue;
        }
        if style.has_block() && bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let Some(end) = try_skip_block_comment_for_mode(bytes, i, LexerMode::Generic) else {
                return Some(line_number_at(bytes, i));
            };
            mask_range(out, i, end);
            i = end;
            continue;
        }
        if style.has_hash() && bytes[i] == b'#' && !is_generic_rust_attr_hash(bytes, i) {
            let end = line_end(bytes, i);
            mask_range(out, i, end);
            i = end;
            continue;
        }
        if style.special == SpecialLiteral::PhpHeredoc && bytes[i..].starts_with(b"<<<") {
            return Some(line_number_at(bytes, i));
        }
        if style.special == SpecialLiteral::CppRawString && is_cpp_raw_string_start(bytes, i) {
            let Some(end) = find_cpp_raw_string_end(bytes, i) else {
                return Some(line_number_at(bytes, i));
            };
            mask_range(out, i, end);
            i = end;
            continue;
        }
        if let SpecialLiteral::TripleDoubleQuote(mode) = style.special
            && bytes[i..].starts_with(b"\"\"\"")
        {
            let Some(end) = find_triple_double_quote_end(bytes, i, mode) else {
                return Some(line_number_at(bytes, i));
            };
            mask_range(out, i, end);
            i = end;
            continue;
        }
        if matches!(bytes[i], b'"' | b'\'') {
            let Some(end) = scan_generic_quote(bytes, i, style) else {
                return Some(line_number_at(bytes, i));
            };
            if bytes[i] != b'"' || style.mask_double_quotes {
                mask_range(out, i, end);
            }
            i = end;
            continue;
        }
        i += 1;
    }
    None
}

fn scan_generic_quote(bytes: &[u8], i: usize, style: GenericCommentStyle) -> Option<usize> {
    if bytes[i] == b'"' {
        return find_single_line_escaped_quote_end(bytes, i, b'"', SingleLineQuoteMode::Strict);
    }
    match style.single_quote {
        SingleQuoteEscape::BackslashEscape => {
            find_single_line_escaped_quote_end(bytes, i, b'\'', SingleLineQuoteMode::Strict)
        }
        SingleQuoteEscape::ShellNoEscape if i > 0 && bytes[i - 1] == b'$' => {
            find_single_line_fail_closed_quote_end(bytes, i, b'\'')
        }
        SingleQuoteEscape::NoEscape | SingleQuoteEscape::ShellNoEscape => {
            find_single_line_no_escape_quote_end(bytes, i, b'\'')
        }
        SingleQuoteEscape::FailClosedOnBackslashQuote => {
            find_single_line_fail_closed_quote_end(bytes, i, b'\'')
        }
    }
}

fn find_single_line_no_escape_quote_end(bytes: &[u8], start: usize, quote: u8) -> Option<usize> {
    let mut i = start + 1;
    while i < bytes.len() {
        if matches!(bytes[i], b'\n' | b'\r') {
            return None;
        }
        if bytes[i] == quote {
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

fn find_single_line_fail_closed_quote_end(bytes: &[u8], start: usize, quote: u8) -> Option<usize> {
    let mut i = start + 1;
    while i < bytes.len() {
        if matches!(bytes[i], b'\n' | b'\r') {
            return None;
        }
        if bytes[i] == b'\\' {
            match bytes.get(i + 1) {
                Some(&b) if b == quote => return None,
                Some(&b'\\') => {
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        if bytes[i] == quote {
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

fn find_triple_double_quote_end(
    bytes: &[u8],
    start: usize,
    mode: TripleQuoteMode,
) -> Option<usize> {
    if mode == TripleQuoteMode::Swift && start > 0 && bytes[start - 1] == b'#' {
        return None;
    }
    let dart_prefix_boundary =
        start > 0 && (start < 2 || (!is_ident_byte(bytes[start - 2]) && bytes[start - 2] != b'$'));
    let dart_no_escape = mode == TripleQuoteMode::Dart
        && dart_prefix_boundary
        && matches!(bytes[start - 1], b'r' | b'R');
    let dart_raw_no_interp =
        mode == TripleQuoteMode::Dart && dart_prefix_boundary && bytes[start - 1] == b'r';
    let backslash_escape = !dart_no_escape && mode != TripleQuoteMode::RawDollarInterp;
    let reject_dollar_brace = !dart_raw_no_interp
        && matches!(
            mode,
            TripleQuoteMode::RawDollarInterp
                | TripleQuoteMode::EscapedDollarInterp
                | TripleQuoteMode::Dart
        );
    let reject_backslash_paren = mode == TripleQuoteMode::Swift;

    let mut i = start + 3;
    while i < bytes.len() {
        if reject_backslash_paren && bytes[i] == b'\\' && bytes.get(i + 1) == Some(&b'(') {
            return None;
        }
        if backslash_escape && bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if reject_dollar_brace && bytes[i] == b'$' && bytes.get(i + 1) == Some(&b'{') {
            return None;
        }
        if bytes[i..].starts_with(b"\"\"\"") {
            return Some(i + 3);
        }
        i += 1;
    }
    None
}

fn is_cpp_raw_string_start(bytes: &[u8], i: usize) -> bool {
    if bytes.get(i) != Some(&b'R') || bytes.get(i + 1) != Some(&b'"') {
        return false;
    }
    if i == 0 || !is_ident_byte(bytes[i - 1]) {
        return true;
    }
    if matches!(bytes[i - 1], b'L' | b'u' | b'U') && (i < 2 || !is_ident_byte(bytes[i - 2])) {
        return true;
    }
    i >= 2
        && bytes[i - 2] == b'u'
        && bytes[i - 1] == b'8'
        && (i < 3 || !is_ident_byte(bytes[i - 3]))
}

const fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn find_cpp_raw_string_end(bytes: &[u8], start: usize) -> Option<usize> {
    let delim_start = start + 2;
    let mut open_paren = delim_start;
    while open_paren < bytes.len() && bytes[open_paren] != b'(' {
        let b = bytes[open_paren];
        if open_paren - delim_start > 16 || b.is_ascii_whitespace() || matches!(b, b')' | b'\\') {
            return None;
        }
        open_paren += 1;
    }
    if bytes.get(open_paren) != Some(&b'(') {
        return None;
    }
    let delim = &bytes[delim_start..open_paren];
    let mut i = open_paren + 1;
    while i < bytes.len() {
        if bytes[i] == b')'
            && bytes.get(i + 1..i + 1 + delim.len()) == Some(delim)
            && bytes.get(i + 1 + delim.len()) == Some(&b'"')
        {
            return Some(i + 2 + delim.len());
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
            i = advance_nested_block_comment(bytes, i, &mut block_depth);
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

fn skip_to_lf(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i] != b'\n' {
        i += 1;
    }
    i
}
