//! Strict POSIX `sh` AST auditor for `.quality-gate/run-hook.sh` shims.
//!
//! Rejects parse errors, bashisms (`local`, `declare`, `typeset`, `shopt`,
//! `set -o pipefail`, arrays, process substitution, `&>`, `<<<`, `[[`, `((`,
//! arithmetic `for`, `coproc`), and network utilities (`curl`, `wget`, `nc`,
//! `ncat`, `netcat`, `fetch`, `ssh`, `scp`, `ftp`, `sftp`, `telnet`, `socat`).

use std::io::Cursor;
use std::path::Path;

use brush_parser::ast::{
    self, AndOr, AssignmentValue, Command as AstCommand, CommandPrefixOrSuffixItem,
    CompoundCommand, CompoundList, IoFileRedirectTarget, IoRedirect, Pipeline, RedirectList,
    SimpleCommand,
};
use brush_parser::word::{self, ParameterExpr, WordPiece, WordPieceWithSource};
use brush_parser::{Parser, ParserOptions};

const FORBIDDEN_AST_CMDS: &[&str] = &[
    "local", "declare", "typeset", "shopt", "curl", "wget", "nc", "ncat", "netcat", "fetch", "ssh",
    "scp", "ftp", "sftp", "telnet", "socat",
];

/// Audits a POSIX `sh` hook shim script using `brush-parser` in strict `posix_mode + sh_mode`.
///
/// # Errors
///
/// Returns an error describing all detected POSIX syntax errors, bashisms, or forbidden
/// network commands.
pub fn audit_posix_shim_script(source: &str) -> Result<(), String> {
    let options = ParserOptions {
        enable_extended_globbing: false,
        posix_mode: true,
        sh_mode: true,
        ..Default::default()
    };
    let mut violations = Vec::new();
    audit_script_ast(source, &options, &mut violations);
    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations.join("; "))
    }
}

fn audit_script_ast(src: &str, options: &ParserOptions, violations: &mut Vec<String>) {
    let mut parser = Parser::new(Cursor::new(src.as_bytes()), options);
    match parser.parse_program() {
        Ok(program) => {
            for complete in &program.complete_commands {
                audit_compound_list(complete, options, violations);
            }
        }
        Err(err) => violations.push(format!("POSIX parse error: {err}")),
    }
}

fn audit_param_expr(expr: &ParameterExpr, options: &ParserOptions, violations: &mut Vec<String>) {
    if let ParameterExpr::Substring { offset, length, .. } = expr {
        audit_raw_word(&offset.value, options, violations);
        if let Some(len) = length {
            audit_raw_word(&len.value, options, violations);
        }
        return;
    }
    if let ParameterExpr::ReplaceSubstring {
        pattern,
        replacement,
        ..
    } = expr
    {
        audit_raw_word(pattern, options, violations);
        if let Some(rep) = replacement {
            audit_raw_word(rep, options, violations);
        }
        return;
    }
    let nested = match expr {
        ParameterExpr::UseDefaultValues { default_value, .. }
        | ParameterExpr::AssignDefaultValues { default_value, .. } => default_value.as_deref(),
        ParameterExpr::IndicateErrorIfNullOrUnset { error_message, .. } => error_message.as_deref(),
        ParameterExpr::UseAlternativeValue {
            alternative_value, ..
        } => alternative_value.as_deref(),
        ParameterExpr::RemoveSmallestSuffixPattern { pattern, .. }
        | ParameterExpr::RemoveLargestSuffixPattern { pattern, .. }
        | ParameterExpr::RemoveSmallestPrefixPattern { pattern, .. }
        | ParameterExpr::RemoveLargestPrefixPattern { pattern, .. }
        | ParameterExpr::UppercaseFirstChar { pattern, .. }
        | ParameterExpr::UppercasePattern { pattern, .. }
        | ParameterExpr::LowercaseFirstChar { pattern, .. }
        | ParameterExpr::LowercasePattern { pattern, .. } => pattern.as_deref(),
        _ => None,
    };
    if let Some(sub) = nested {
        audit_raw_word(sub, options, violations);
    }
}

fn audit_word_pieces(
    pieces: &[WordPieceWithSource],
    options: &ParserOptions,
    violations: &mut Vec<String>,
) {
    for piece_with_src in pieces {
        match &piece_with_src.piece {
            WordPiece::DoubleQuotedSequence(inner)
            | WordPiece::GettextDoubleQuotedSequence(inner) => {
                audit_word_pieces(inner, options, violations);
            }
            WordPiece::CommandSubstitution(cmd) | WordPiece::BackquotedCommandSubstitution(cmd) => {
                audit_script_ast(cmd, options, violations);
            }
            WordPiece::ArithmeticExpression(expr) => {
                audit_raw_word(&expr.value, options, violations);
            }
            WordPiece::ParameterExpansion(pe) => audit_param_expr(pe, options, violations),
            _ => {}
        }
    }
}

fn audit_raw_word(raw: &str, options: &ParserOptions, violations: &mut Vec<String>) {
    match word::parse(raw, options) {
        Ok(pieces) => audit_word_pieces(&pieces, options, violations),
        Err(err) => violations.push(format!("failed to parse word `{raw}`: {err}")),
    }
}

fn audit_redirect(redir: &IoRedirect, options: &ParserOptions, violations: &mut Vec<String>) {
    match redir {
        IoRedirect::File(_, _, target) => match target {
            IoFileRedirectTarget::Filename(w) | IoFileRedirectTarget::Duplicate(w) => {
                audit_raw_word(&w.value, options, violations);
            }
            IoFileRedirectTarget::ProcessSubstitution(_, sub) => {
                violations.push("bashism: process substitution in redirect".to_owned());
                audit_compound_list(&sub.list, options, violations);
            }
            IoFileRedirectTarget::Fd(_) => {}
        },
        IoRedirect::OutputAndError(w, _) => {
            violations.push("bashism: &> redirect".to_owned());
            audit_raw_word(&w.value, options, violations);
        }
        IoRedirect::HereDocument(_, doc) => {
            if doc.requires_expansion {
                match word::parse_heredoc(&doc.doc.value, options) {
                    Ok(pieces) => audit_word_pieces(&pieces, options, violations),
                    Err(err) => violations.push(format!("failed to parse heredoc: {err}")),
                }
            }
        }
        IoRedirect::HereString(_, w) => {
            violations.push("bashism: here-string <<<".to_owned());
            audit_raw_word(&w.value, options, violations);
        }
    }
}

fn audit_redirect_list(
    redirects: Option<&RedirectList>,
    options: &ParserOptions,
    violations: &mut Vec<String>,
) {
    if let Some(list) = redirects {
        for redir in &list.0 {
            audit_redirect(redir, options, violations);
        }
    }
}

fn audit_compound_list(list: &CompoundList, options: &ParserOptions, violations: &mut Vec<String>) {
    for item in &list.0 {
        audit_and_or(&item.0, options, violations);
    }
}

fn audit_and_or(and_or: &ast::AndOrList, options: &ParserOptions, violations: &mut Vec<String>) {
    audit_pipeline(&and_or.first, options, violations);
    for next in &and_or.additional {
        let pipe = match next {
            AndOr::And(p) | AndOr::Or(p) => p,
        };
        audit_pipeline(pipe, options, violations);
    }
}

fn audit_pipeline(pipeline: &Pipeline, options: &ParserOptions, violations: &mut Vec<String>) {
    for cmd in &pipeline.seq {
        audit_command(cmd, options, violations);
    }
}

fn audit_command(cmd: &AstCommand, options: &ParserOptions, violations: &mut Vec<String>) {
    match cmd {
        AstCommand::Simple(simple) => audit_simple_command(simple, options, violations),
        AstCommand::Compound(compound, redirects) => {
            audit_redirect_list(redirects.as_ref(), options, violations);
            audit_compound_command(compound, options, violations);
        }
        AstCommand::Function(func_def) => {
            audit_redirect_list(func_def.body.1.as_ref(), options, violations);
            audit_compound_command(&func_def.body.0, options, violations);
        }
    }
}

fn audit_compound_command(
    compound: &CompoundCommand,
    options: &ParserOptions,
    violations: &mut Vec<String>,
) {
    match compound {
        CompoundCommand::BraceGroup(bg) => audit_compound_list(&bg.list, options, violations),
        CompoundCommand::Subshell(sub) => audit_compound_list(&sub.list, options, violations),
        CompoundCommand::IfClause(ic) => audit_if_clause(ic, options, violations),
        CompoundCommand::WhileClause(c) | CompoundCommand::UntilClause(c) => {
            audit_compound_list(&c.0, options, violations);
            audit_compound_list(&c.1.list, options, violations);
        }
        CompoundCommand::ForClause(fc) => {
            audit_compound_list(&fc.body.list, options, violations);
        }
        CompoundCommand::CaseClause(cc) => {
            for case_item in &cc.cases {
                if let Some(body) = &case_item.cmd {
                    audit_compound_list(body, options, violations);
                }
            }
        }
        CompoundCommand::ExtendedTest(_)
        | CompoundCommand::Arithmetic(_)
        | CompoundCommand::ArithmeticForClause(_)
        | CompoundCommand::Coprocess(_) => {
            violations.push(format!("non-POSIX compound command: {compound:?}"));
        }
    }
}

fn audit_if_clause(
    ic: &ast::IfClauseCommand,
    options: &ParserOptions,
    violations: &mut Vec<String>,
) {
    audit_compound_list(&ic.condition, options, violations);
    audit_compound_list(&ic.then, options, violations);
    if let Some(elses) = &ic.elses {
        for clause in elses {
            if let Some(cond) = &clause.condition {
                audit_compound_list(cond, options, violations);
            }
            audit_compound_list(&clause.body, options, violations);
        }
    }
}

fn cmd_basename(word: &str) -> &str {
    Path::new(word)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(word)
}

fn audit_prefix_or_suffix_item<'a>(
    item: &'a CommandPrefixOrSuffixItem,
    collect_word: bool,
    words: &mut Vec<&'a str>,
    options: &ParserOptions,
    violations: &mut Vec<String>,
) {
    match item {
        CommandPrefixOrSuffixItem::AssignmentWord(assign, _) => match &assign.value {
            AssignmentValue::Scalar(w) => audit_raw_word(&w.value, options, violations),
            AssignmentValue::Array(_) => {
                violations.push("bashism: array assignment".to_owned());
            }
        },
        CommandPrefixOrSuffixItem::Word(w) => {
            audit_raw_word(&w.value, options, violations);
            if collect_word {
                words.push(w.value.as_str());
            }
        }
        CommandPrefixOrSuffixItem::IoRedirect(r) => audit_redirect(r, options, violations),
        CommandPrefixOrSuffixItem::ProcessSubstitution(_, sub) => {
            violations.push("bashism: process substitution".to_owned());
            audit_compound_list(&sub.list, options, violations);
        }
    }
}

fn skip_command_flags(words: &[&str]) -> usize {
    let mut idx = 1;
    while idx < words.len() && words[idx].starts_with('-') {
        let flag = words[idx];
        idx += 1;
        if flag == "--" {
            break;
        }
    }
    idx
}

fn skip_exec_flags(words: &[&str]) -> usize {
    let mut idx = 1;
    while idx < words.len() && words[idx].starts_with('-') {
        let flag = words[idx];
        idx += 1;
        if flag == "--" {
            break;
        }
        if flag == "-a" && idx < words.len() {
            idx += 1;
        }
    }
    idx
}

fn skip_env_flags(words: &[&str]) -> usize {
    let mut idx = 1;
    while idx < words.len() {
        let tok = words[idx];
        if tok == "--" {
            idx += 1;
            break;
        }
        if matches!(tok, "-u" | "-C" | "-S" | "--unset" | "--chdir") {
            idx += usize::from(idx + 1 < words.len()) + 1;
        } else if tok.starts_with('-') || tok.contains('=') {
            idx += 1;
        } else {
            break;
        }
    }
    idx
}

fn unwrap_command_slice<'a>(mut words: &'a [&'a str]) -> &'a [&'a str] {
    loop {
        let Some(&first) = words.first() else {
            return words;
        };
        let idx = match cmd_basename(first) {
            "command" => skip_command_flags(words),
            "exec" => skip_exec_flags(words),
            "env" => skip_env_flags(words),
            _ => return words,
        };
        words = &words[idx..];
    }
}

fn audit_simple_command(
    simple: &SimpleCommand,
    options: &ParserOptions,
    violations: &mut Vec<String>,
) {
    let mut words: Vec<&str> = Vec::new();
    if let Some(prefix) = &simple.prefix {
        for item in &prefix.0 {
            audit_prefix_or_suffix_item(item, false, &mut words, options, violations);
        }
    }
    if let Some(name) = &simple.word_or_name {
        audit_raw_word(&name.value, options, violations);
        words.push(name.value.as_str());
    }
    if let Some(suffix) = &simple.suffix {
        for item in &suffix.0 {
            audit_prefix_or_suffix_item(item, true, &mut words, options, violations);
        }
    }
    let resolved = unwrap_command_slice(&words);
    let Some(&first) = resolved.first() else {
        return;
    };
    let base = cmd_basename(first);
    if FORBIDDEN_AST_CMDS.contains(&base) {
        violations.push(format!("forbidden command invoked: {first}"));
    }
    if base == "set" && resolved.iter().any(|w| w.contains("pipefail")) {
        violations.push("bashism: set -o pipefail".to_owned());
    }
}
