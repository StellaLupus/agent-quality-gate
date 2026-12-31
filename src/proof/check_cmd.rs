//! Strict single-line AST matching for `proof_of_done.check_cmd_patterns` via `brush-parser`.

use std::io::Cursor;
use std::path::Path;

use brush_parser::ast::{
    self, AndOr, Command, CommandPrefixOrSuffixItem, IoFileRedirectKind, IoFileRedirectTarget,
    IoRedirect, SimpleCommand,
};
use brush_parser::word::{self, WordPiece, WordPieceWithSource};
use brush_parser::{Parser, ParserOptions};

use crate::guards::paths::PathContext;
use crate::guards::shell::check_shell_command;
use crate::policy::PolicyEngine;

/// Default check command patterns used when `proof_of_done.check_cmd_patterns` is empty.
pub const DEFAULT_CHECK_CMD_PATTERNS: [&str; 2] = ["./scripts/check.sh", "bash scripts/check.sh"];

struct ParsedSegment {
    has_assignments: bool,
    argv: Vec<String>,
}

/// Returns `true` iff `cmd` is a safe, single-line `&&`-only shell command that executes
/// one of `patterns` (or [`DEFAULT_CHECK_CMD_PATTERNS`] if empty) without masking exit codes,
/// changing directories, mutating environment variables, redirecting files, or mutating state
/// after the check command.
#[must_use]
pub fn matches_check_cmd(
    cmd: &str,
    patterns: &[String],
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> bool {
    if !check_shell_command(cmd, ctx, engine).is_allow() {
        return false;
    }
    let trimmed = cmd.trim();
    if trimmed.is_empty() || trimmed.contains(['\n', '\r']) {
        return false;
    }
    let Some(segments) = parse_strict_and_chain(trimmed) else {
        return false;
    };
    let normalized_patterns = normalize_patterns(patterns);
    if normalized_patterns.is_empty() {
        return false;
    }

    let Some(match_idx) = segments.iter().rposition(|seg| {
        !seg.has_assignments && matches_any_pattern(&seg.argv, &normalized_patterns)
    }) else {
        return false;
    };

    for seg in &segments[..=match_idx] {
        if seg.has_assignments || is_forbidden_pre_or_check_cmd(&seg.argv) {
            return false;
        }
    }
    for seg in &segments[(match_idx + 1)..] {
        if seg.has_assignments || !is_allowed_readonly_tail(&seg.argv) {
            return false;
        }
    }
    true
}

/// Returns `true` iff `cmd` is a single-line `&&`-only shell command where every segment
/// belongs to the strict read-only allowlist without assignments, redirects, or dynamic words.
#[must_use]
pub(crate) fn is_readonly_shell_command(
    cmd: &str,
    ctx: PathContext<'_>,
    engine: &PolicyEngine,
) -> bool {
    if !check_shell_command(cmd, ctx, engine).is_allow() {
        return false;
    }
    let trimmed = cmd.trim();
    if trimmed.is_empty() || trimmed.contains(['\n', '\r']) {
        return false;
    }
    let Some(segments) = parse_strict_and_chain(trimmed) else {
        return false;
    };
    !segments.is_empty()
        && segments
            .iter()
            .all(|seg| !seg.has_assignments && is_allowed_readonly_tail(&seg.argv))
}

fn parse_strict_and_chain(cmd: &str) -> Option<Vec<ParsedSegment>> {
    let options = ParserOptions::default();
    let mut parser = Parser::new(Cursor::new(cmd.as_bytes()), &options);
    let program = parser.parse_program().ok()?;
    if program.complete_commands.len() != 1 {
        return None;
    }
    let list = &program.complete_commands[0];
    if list.0.len() != 1 {
        return None;
    }
    let item = &list.0[0];
    if matches!(item.1, ast::SeparatorOperator::Async) {
        return None;
    }

    let mut pipelines = vec![&item.0.first];
    for next in &item.0.additional {
        match next {
            AndOr::And(pipeline) => pipelines.push(pipeline),
            AndOr::Or(_) => return None,
        }
    }

    let mut segments = Vec::with_capacity(pipelines.len());
    for pipeline in pipelines {
        if pipeline.bang || pipeline.seq.len() != 1 {
            return None;
        }
        let Command::Simple(simple) = &pipeline.seq[0] else {
            return None;
        };
        segments.push(extract_simple_segment(simple, &options)?);
    }
    Some(segments)
}

fn extract_simple_segment(
    simple: &SimpleCommand,
    options: &ParserOptions,
) -> Option<ParsedSegment> {
    let mut has_assignments = false;
    let mut argv = Vec::new();

    if let Some(prefix) = &simple.prefix {
        for item in &prefix.0 {
            process_item(item, &mut has_assignments, &mut argv, options)?;
        }
    }
    if let Some(word) = &simple.word_or_name {
        argv.push(eval_static_word(&word.value, options)?);
    }
    if let Some(suffix) = &simple.suffix {
        for item in &suffix.0 {
            process_item(item, &mut has_assignments, &mut argv, options)?;
        }
    }

    if argv.is_empty() {
        return None;
    }
    Some(ParsedSegment {
        has_assignments,
        argv,
    })
}

fn process_item(
    item: &CommandPrefixOrSuffixItem,
    has_assignments: &mut bool,
    argv: &mut Vec<String>,
    options: &ParserOptions,
) -> Option<()> {
    match item {
        CommandPrefixOrSuffixItem::IoRedirect(redir) => {
            if is_allowed_fd_dup(redir) {
                Some(())
            } else {
                None
            }
        }
        CommandPrefixOrSuffixItem::AssignmentWord(_, _) => {
            *has_assignments = true;
            Some(())
        }
        CommandPrefixOrSuffixItem::Word(word) => {
            argv.push(eval_static_word(&word.value, options)?);
            Some(())
        }
        CommandPrefixOrSuffixItem::ProcessSubstitution(_, _) => None,
    }
}

fn is_allowed_fd_dup(redir: &IoRedirect) -> bool {
    let IoRedirect::File(fd, IoFileRedirectKind::DuplicateOutput, target) = redir else {
        return false;
    };
    let dst = match target {
        IoFileRedirectTarget::Fd(n) => Some(*n),
        IoFileRedirectTarget::Duplicate(word) => word.value.parse::<i32>().ok(),
        _ => None,
    };
    matches!((*fd, dst), (Some(2), Some(1)) | (Some(1) | None, Some(2)))
}

fn eval_static_word(raw: &str, options: &ParserOptions) -> Option<String> {
    let pieces = word::parse(raw, options).ok()?;
    let mut out = String::new();
    collect_static_pieces(&pieces, false, &mut out)?;
    Some(out)
}

fn collect_static_pieces(
    pieces: &[WordPieceWithSource],
    in_double_quotes: bool,
    out: &mut String,
) -> Option<()> {
    for (idx, piece_with_src) in pieces.iter().enumerate() {
        match &piece_with_src.piece {
            WordPiece::Text(text) => {
                if text.ends_with('$')
                    && pieces.get(idx + 1).is_some_and(
                        |next| matches!(&next.piece, WordPiece::Text(s) if s.starts_with('{')),
                    )
                {
                    return None;
                }
                out.push_str(text);
            }
            WordPiece::SingleQuotedText(text) => out.push_str(text),
            WordPiece::EscapeSequence(seq) => {
                if let Some(escaped) = seq.strip_prefix('\\') {
                    if escaped == "\n" {
                        // Bash line continuation (`\<newline>`) expands to nothing.
                    } else if !in_double_quotes || matches!(escaped, "$" | "`" | "\"" | "\\") {
                        out.push_str(escaped);
                    } else {
                        out.push_str(seq);
                    }
                } else {
                    out.push_str(seq);
                }
            }
            WordPiece::DoubleQuotedSequence(inner) => {
                collect_static_pieces(inner, true, out)?;
            }
            _ => return None,
        }
    }
    Some(())
}

fn normalize_patterns(patterns: &[String]) -> Vec<Vec<String>> {
    let raw_list: Vec<&str> = if patterns.is_empty() {
        DEFAULT_CHECK_CMD_PATTERNS.to_vec()
    } else {
        patterns.iter().map(String::as_str).collect()
    };

    let mut normalized = Vec::new();
    for raw in raw_list {
        let Some(segs) = parse_strict_and_chain(raw.trim()) else {
            continue;
        };
        if segs.len() == 1 && !segs[0].has_assignments {
            normalized.push(normalize_check_argv(&segs[0].argv));
        }
    }
    normalized
}

fn matches_any_pattern(argv: &[String], patterns: &[Vec<String>]) -> bool {
    let norm = normalize_check_argv(argv);
    patterns.contains(&norm)
}

fn normalize_check_argv(argv: &[String]) -> Vec<String> {
    let mut out = argv.to_vec();
    if let Some(first) = out.first_mut() {
        *first = strip_leading_dot_slash_if_nested(first);
    }
    if out
        .first()
        .is_some_and(|cmd| matches!(cmd.as_str(), "sh" | "bash"))
        && let Some(second) = out.get_mut(1)
    {
        *second = strip_leading_dot_slash_any(second);
    }
    out
}

fn strip_leading_dot_slash_if_nested(token: &str) -> String {
    let stripped = strip_leading_dot_slash_any(token);
    if stripped.contains('/') {
        stripped
    } else {
        token.to_owned()
    }
}

fn strip_leading_dot_slash_any(token: &str) -> String {
    let mut cur = token;
    while let Some(rest) = cur.strip_prefix("./") {
        if rest.is_empty() {
            break;
        }
        cur = rest;
    }
    cur.to_owned()
}

fn cmd_basename(cmd: &str) -> &str {
    Path::new(cmd)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(cmd)
}

fn is_forbidden_pre_or_check_cmd(argv: &[String]) -> bool {
    let Some(first) = argv.first() else {
        return true;
    };
    if cmd_basename(first) == "git" {
        return !is_allowed_readonly_git(&argv[1..]);
    }
    matches!(
        cmd_basename(first),
        "cd" | "pushd"
            | "popd"
            | "export"
            | "declare"
            | "typeset"
            | "unset"
            | "env"
            | "alias"
            | "unalias"
            | "eval"
            | "source"
            | "."
            | "set"
            | "shopt"
            | "exec"
            | "builtin"
            | "command"
            | "readonly"
            | "local"
            | "printf"
            | "read"
            | "mapfile"
            | "readarray"
            | "let"
            | "hash"
            | "enable"
            | "trap"
            | "umask"
            | "ulimit"
    )
}

fn is_allowed_readonly_tail(argv: &[String]) -> bool {
    let Some(first) = argv.first() else {
        return false;
    };
    match first.as_str() {
        "true" | "pwd" | "echo" => true,
        "date" => is_allowed_readonly_date(&argv[1..]),
        "printf" => !argv[1..].iter().any(|a| a == "-v" || a.starts_with("-v")),
        "git" => is_allowed_readonly_git(&argv[1..]),
        _ => false,
    }
}

fn is_allowed_readonly_date(args: &[String]) -> bool {
    for arg in args {
        if arg == "--" {
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            continue;
        }
        if arg.starts_with("--s") {
            return false;
        }
        if !arg.starts_with("--") && arg[1..].contains('s') {
            return false;
        }
    }
    true
}

fn is_allowed_readonly_git(args: &[String]) -> bool {
    let Some(subcmd) = args.first() else {
        return false;
    };
    if !matches!(
        subcmd.as_str(),
        "status" | "diff" | "log" | "show" | "rev-parse"
    ) {
        return false;
    }
    for arg in &args[1..] {
        if arg == "--output"
            || arg.starts_with("--output=")
            || arg == "--ext-diff"
            || arg == "--textconv"
            || arg == "--no-index"
        {
            return false;
        }
    }
    true
}
