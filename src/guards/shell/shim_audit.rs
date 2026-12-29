//! Strict POSIX `sh` AST auditor for `.quality-gate/run-hook.sh` shims.
//!
//! Rejects parse errors, bashisms (`local`, `declare`, `typeset`, `shopt`,
//! `set -o pipefail`, arrays, process substitution, `&>`, `<<<`, `[[`, `((`,
//! arithmetic `for`, `coproc`), and network utilities (`curl`, `wget`, `nc`,
//! `ncat`, `netcat`, `fetch`, `ssh`, `scp`, `ftp`, `sftp`, `telnet`, `socat`).

use std::io::Cursor;

use brush_parser::ast::{
    self, AndOr, AssignmentName, AssignmentValue, Command as AstCommand, CommandPrefixOrSuffixItem,
    CompoundCommand, CompoundList, IoFileRedirectTarget, IoRedirect, Pipeline, RedirectList,
    SimpleCommand,
};
use brush_parser::word::{self, Parameter, ParameterExpr, WordPiece, WordPieceWithSource};
use brush_parser::{Parser, ParserOptions};

use super::mutators::cmd_basename;
use super::preparse::{MAX_AST_DEPTH, MAX_SHELL_NESTING, check_preparse_limits};
use super::words::decode_escape_sequence;

const FORBIDDEN_AST_CMDS: &[&str] = &[
    "[[", "function", "local", "declare", "typeset", "shopt", "eval", "sh", "bash", "dash", "zsh",
    "ksh", "python", "python3", "perl", "ruby", "node", "nohup", "timeout", "curl", "wget", "nc",
    "ncat", "netcat", "fetch", "ssh", "scp", "ftp", "sftp", "telnet", "socat",
];

struct AuditCtx<'a> {
    options: &'a ParserOptions,
    allow_curl: bool,
    violations: Vec<String>,
}

#[derive(Clone, Copy, Default)]
struct AuditDepth {
    ast: usize,
    shell: usize,
}

impl AuditDepth {
    const fn next_ast(self) -> Self {
        Self {
            ast: self.ast.saturating_add(1),
            shell: self.shell,
        }
    }

    const fn next_shell(self) -> Self {
        Self {
            ast: self.ast.saturating_add(1),
            shell: self.shell.saturating_add(1),
        }
    }
}

/// Audits a POSIX `sh` hook shim script using `brush-parser` in strict `posix_mode + sh_mode`.
///
/// # Errors
///
/// Returns an error describing all detected POSIX syntax errors, bashisms, or forbidden
/// network commands.
pub fn audit_posix_shim_script(source: &str) -> Result<(), String> {
    audit_posix_script_inner(source, false)
}

/// Audits a POSIX `sh` script (such as `scripts/install.sh`) using `brush-parser` in strict
/// `posix_mode + sh_mode`.
///
/// Rejects syntax errors, bashisms, `eval`, nested shells, interpreters, `nohup`, `timeout`,
/// and non-`curl` network tools while permitting `curl`.
///
/// # Errors
///
/// Returns an error describing all detected POSIX syntax errors, bashisms, or forbidden commands.
pub fn audit_posix_shell_script(source: &str) -> Result<(), String> {
    audit_posix_script_inner(source, true)
}

fn audit_posix_script_inner(source: &str, allow_curl: bool) -> Result<(), String> {
    if let Err(decision) = check_preparse_limits(source) {
        let reason = decision
            .reason()
            .unwrap_or("shim script exceeded pre-parse limits (fail-closed)");
        return Err(reason.to_owned());
    }
    let options = ParserOptions {
        enable_extended_globbing: false,
        posix_mode: true,
        sh_mode: true,
        ..Default::default()
    };
    let mut ctx = AuditCtx {
        options: &options,
        allow_curl,
        violations: Vec::new(),
    };
    audit_script_ast(source, &mut ctx, AuditDepth::default());
    if ctx.violations.is_empty() {
        let bash_options = ParserOptions::default();
        if let Ok(program) =
            Parser::new(Cursor::new(source.as_bytes()), &bash_options).parse_program()
        {
            let mut bash_ctx = AuditCtx {
                options: &bash_options,
                allow_curl,
                violations: Vec::new(),
            };
            for complete in &program.complete_commands {
                audit_compound_list(complete, &mut bash_ctx, AuditDepth::default());
            }
            ctx.violations.extend(bash_ctx.violations);
        }
    }
    if ctx.violations.is_empty() {
        Ok(())
    } else {
        Err(ctx.violations.join("; "))
    }
}

fn check_depth(ctx: &mut AuditCtx<'_>, depth: AuditDepth) -> bool {
    if depth.shell > MAX_SHELL_NESTING {
        ctx.violations.push(format!(
            "shell nesting depth exceeds maximum limit of {MAX_SHELL_NESTING}"
        ));
        return false;
    }
    if depth.ast > MAX_AST_DEPTH {
        ctx.violations.push(format!(
            "AST nesting depth exceeds maximum limit of {MAX_AST_DEPTH}"
        ));
        return false;
    }
    true
}

fn audit_script_ast(src: &str, ctx: &mut AuditCtx<'_>, depth: AuditDepth) {
    if !check_depth(ctx, depth) {
        return;
    }
    if depth.shell > 0
        && let Err(decision) = check_preparse_limits(src)
    {
        let reason = decision
            .reason()
            .unwrap_or("nested shim script exceeded pre-parse limits (fail-closed)");
        ctx.violations.push(reason.to_owned());
        return;
    }
    let mut parser = Parser::new(Cursor::new(src.as_bytes()), ctx.options);
    match parser.parse_program() {
        Ok(program) => {
            for complete in &program.complete_commands {
                audit_compound_list(complete, ctx, depth);
            }
        }
        Err(err) => ctx.violations.push(format!("POSIX parse error: {err}")),
    }
}

fn audit_parameter(param: &Parameter, ctx: &mut AuditCtx<'_>, depth: AuditDepth) {
    match param {
        Parameter::NamedWithIndex { index, .. } => {
            ctx.violations
                .push("bashism: array subscript in parameter expansion".to_owned());
            let _ = audit_raw_word(index, ctx, depth);
        }
        Parameter::NamedWithAllIndices { .. } => {
            ctx.violations
                .push("bashism: array expansion in parameter expansion".to_owned());
        }
        Parameter::Named(_) | Parameter::Positional(_) | Parameter::Special(_) => {}
    }
}

fn param_expr_parameter(expr: &ParameterExpr) -> Option<(&Parameter, bool)> {
    match expr {
        ParameterExpr::Parameter {
            parameter,
            indirect,
        }
        | ParameterExpr::UseDefaultValues {
            parameter,
            indirect,
            ..
        }
        | ParameterExpr::AssignDefaultValues {
            parameter,
            indirect,
            ..
        }
        | ParameterExpr::IndicateErrorIfNullOrUnset {
            parameter,
            indirect,
            ..
        }
        | ParameterExpr::UseAlternativeValue {
            parameter,
            indirect,
            ..
        }
        | ParameterExpr::ParameterLength {
            parameter,
            indirect,
        }
        | ParameterExpr::RemoveSmallestSuffixPattern {
            parameter,
            indirect,
            ..
        }
        | ParameterExpr::RemoveLargestSuffixPattern {
            parameter,
            indirect,
            ..
        }
        | ParameterExpr::RemoveSmallestPrefixPattern {
            parameter,
            indirect,
            ..
        }
        | ParameterExpr::RemoveLargestPrefixPattern {
            parameter,
            indirect,
            ..
        } => Some((parameter, *indirect)),
        other => bash_param_expr_parameter(other),
    }
}

fn bash_param_expr_parameter(expr: &ParameterExpr) -> Option<(&Parameter, bool)> {
    match expr {
        ParameterExpr::Substring {
            parameter,
            indirect,
            ..
        }
        | ParameterExpr::Transform {
            parameter,
            indirect,
            ..
        }
        | ParameterExpr::UppercaseFirstChar {
            parameter,
            indirect,
            ..
        }
        | ParameterExpr::UppercasePattern {
            parameter,
            indirect,
            ..
        }
        | ParameterExpr::LowercaseFirstChar {
            parameter,
            indirect,
            ..
        }
        | ParameterExpr::LowercasePattern {
            parameter,
            indirect,
            ..
        }
        | ParameterExpr::ReplaceSubstring {
            parameter,
            indirect,
            ..
        } => Some((parameter, *indirect)),
        _ => None,
    }
}

fn audit_param_expr(expr: &ParameterExpr, ctx: &mut AuditCtx<'_>, depth: AuditDepth) {
    if !check_depth(ctx, depth) {
        return;
    }
    let next = depth.next_ast();
    if let Some((param, indirect)) = param_expr_parameter(expr) {
        if indirect {
            ctx.violations
                .push("bashism: indirect parameter expansion ${!var}".to_owned());
        }
        audit_parameter(param, ctx, next);
    }
    match expr {
        ParameterExpr::Substring { offset, length, .. } => {
            ctx.violations
                .push("bashism: substring parameter expansion".to_owned());
            let _ = audit_raw_word(&offset.value, ctx, next);
            if let Some(len) = length {
                let _ = audit_raw_word(&len.value, ctx, next);
            }
            return;
        }
        ParameterExpr::ReplaceSubstring {
            pattern,
            replacement,
            ..
        } => {
            ctx.violations
                .push("bashism: pattern replacement parameter expansion".to_owned());
            let _ = audit_raw_word(pattern, ctx, next);
            if let Some(rep) = replacement {
                let _ = audit_raw_word(rep, ctx, next);
            }
            return;
        }
        ParameterExpr::UppercaseFirstChar { .. }
        | ParameterExpr::UppercasePattern { .. }
        | ParameterExpr::LowercaseFirstChar { .. }
        | ParameterExpr::LowercasePattern { .. }
        | ParameterExpr::Transform { .. }
        | ParameterExpr::VariableNames { .. }
        | ParameterExpr::MemberKeys { .. } => {
            ctx.violations
                .push("bashism: non-POSIX parameter expansion".to_owned());
        }
        _ => {}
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
        let _ = audit_raw_word(sub, ctx, next);
    }
}

fn audit_word_pieces(
    pieces: &[WordPieceWithSource],
    ctx: &mut AuditCtx<'_>,
    depth: AuditDepth,
    literal: &mut String,
) {
    if !check_depth(ctx, depth) {
        return;
    }
    let next = depth.next_ast();
    for piece_with_src in pieces {
        match &piece_with_src.piece {
            WordPiece::Text(text) | WordPiece::SingleQuotedText(text) => {
                literal.push_str(text);
            }
            WordPiece::EscapeSequence(seq) => {
                literal.push_str(decode_escape_sequence(seq));
            }
            WordPiece::AnsiCQuotedText(_) => {
                ctx.violations
                    .push("bashism: ANSI-C quoting $'...'".to_owned());
            }
            WordPiece::DoubleQuotedSequence(inner) => {
                audit_word_pieces(inner, ctx, next, literal);
            }
            WordPiece::GettextDoubleQuotedSequence(inner) => {
                ctx.violations
                    .push("bashism: gettext quoting $\"...\"".to_owned());
                audit_word_pieces(inner, ctx, next, literal);
            }
            WordPiece::CommandSubstitution(cmd) | WordPiece::BackquotedCommandSubstitution(cmd) => {
                audit_script_ast(cmd, ctx, depth.next_shell());
            }
            WordPiece::ArithmeticExpression(expr) => {
                let _ = audit_raw_word(&expr.value, ctx, next);
            }
            WordPiece::ParameterExpansion(pe) => audit_param_expr(pe, ctx, next),
            WordPiece::TildeExpansion(_) => {}
        }
    }
}

fn audit_raw_word(raw: &str, ctx: &mut AuditCtx<'_>, depth: AuditDepth) -> String {
    if !check_depth(ctx, depth) {
        return String::new();
    }
    let mut literal = String::with_capacity(raw.len());
    if let Err(err) = word::parse(raw, ctx.options) {
        ctx.violations
            .push(format!("failed to parse word `{raw}`: {err}"));
        literal.push_str(raw);
        return literal;
    }
    let bash_opts = ParserOptions::default();
    match word::parse(raw, &bash_opts) {
        Ok(pieces) => audit_word_pieces(&pieces, ctx, depth.next_ast(), &mut literal),
        Err(err) => {
            ctx.violations
                .push(format!("failed to parse word `{raw}`: {err}"));
            literal.push_str(raw);
        }
    }
    literal
}

fn audit_redirect(redir: &IoRedirect, ctx: &mut AuditCtx<'_>, depth: AuditDepth) {
    match redir {
        IoRedirect::File(_, _, target) => match target {
            IoFileRedirectTarget::Filename(w) | IoFileRedirectTarget::Duplicate(w) => {
                let target_lit = audit_raw_word(&w.value, ctx, depth);
                if target_lit.starts_with("/dev/tcp/") || target_lit.starts_with("/dev/udp/") {
                    ctx.violations
                        .push(format!("forbidden network redirect: {target_lit}"));
                }
            }
            IoFileRedirectTarget::ProcessSubstitution(_, sub) => {
                ctx.violations
                    .push("bashism: process substitution in redirect".to_owned());
                audit_compound_list(&sub.list, ctx, depth.next_ast());
            }
            IoFileRedirectTarget::Fd(_) => {}
        },
        IoRedirect::OutputAndError(w, _) => {
            ctx.violations.push("bashism: &> redirect".to_owned());
            let _ = audit_raw_word(&w.value, ctx, depth);
        }
        IoRedirect::HereDocument(_, doc) => {
            if doc.requires_expansion {
                let bash_opts = ParserOptions::default();
                match word::parse_heredoc(&doc.doc.value, &bash_opts) {
                    Ok(pieces) => {
                        let mut ignored = String::new();
                        audit_word_pieces(&pieces, ctx, depth.next_ast(), &mut ignored);
                    }
                    Err(err) => ctx
                        .violations
                        .push(format!("failed to parse heredoc: {err}")),
                }
            }
        }
        IoRedirect::HereString(_, w) => {
            ctx.violations.push("bashism: here-string <<<".to_owned());
            let _ = audit_raw_word(&w.value, ctx, depth);
        }
    }
}

fn audit_redirect_list(
    redirects: Option<&RedirectList>,
    ctx: &mut AuditCtx<'_>,
    depth: AuditDepth,
) {
    if let Some(list) = redirects {
        for redir in &list.0 {
            audit_redirect(redir, ctx, depth);
        }
    }
}

fn audit_compound_list(list: &CompoundList, ctx: &mut AuditCtx<'_>, depth: AuditDepth) {
    for item in &list.0 {
        audit_and_or(&item.0, ctx, depth);
    }
}

fn audit_and_or(and_or: &ast::AndOrList, ctx: &mut AuditCtx<'_>, depth: AuditDepth) {
    audit_pipeline(&and_or.first, ctx, depth);
    for next in &and_or.additional {
        let pipe = match next {
            AndOr::And(p) | AndOr::Or(p) => p,
        };
        audit_pipeline(pipe, ctx, depth);
    }
}

fn audit_pipeline(pipeline: &Pipeline, ctx: &mut AuditCtx<'_>, depth: AuditDepth) {
    for cmd in &pipeline.seq {
        audit_command(cmd, ctx, depth);
    }
}

fn audit_command(cmd: &AstCommand, ctx: &mut AuditCtx<'_>, depth: AuditDepth) {
    match cmd {
        AstCommand::Simple(simple) => audit_simple_command(simple, ctx, depth),
        AstCommand::Compound(compound, redirects) => {
            audit_redirect_list(redirects.as_ref(), ctx, depth);
            audit_compound_command(compound, ctx, depth);
        }
        AstCommand::Function(func_def) => {
            audit_redirect_list(func_def.body.1.as_ref(), ctx, depth);
            audit_compound_command(&func_def.body.0, ctx, depth);
        }
    }
}

fn audit_compound_command(compound: &CompoundCommand, ctx: &mut AuditCtx<'_>, depth: AuditDepth) {
    if !check_depth(ctx, depth) {
        return;
    }
    let next = depth.next_ast();
    match compound {
        CompoundCommand::BraceGroup(bg) => audit_compound_list(&bg.list, ctx, next),
        CompoundCommand::Subshell(sub) => audit_compound_list(&sub.list, ctx, next),
        CompoundCommand::IfClause(ic) => audit_if_clause(ic, ctx, next),
        CompoundCommand::WhileClause(c) | CompoundCommand::UntilClause(c) => {
            audit_compound_list(&c.0, ctx, next);
            audit_compound_list(&c.1.list, ctx, next);
        }
        CompoundCommand::ForClause(fc) => {
            if let Some(values) = &fc.values {
                for val in values {
                    let _ = audit_raw_word(&val.value, ctx, next);
                }
            }
            audit_compound_list(&fc.body.list, ctx, next);
        }
        CompoundCommand::CaseClause(cc) => {
            let _ = audit_raw_word(&cc.value.value, ctx, next);
            for case_item in &cc.cases {
                for pat in &case_item.patterns {
                    let _ = audit_raw_word(&pat.value, ctx, next);
                }
                if let Some(body) = &case_item.cmd {
                    audit_compound_list(body, ctx, next);
                }
            }
        }
        CompoundCommand::ExtendedTest(_)
        | CompoundCommand::Arithmetic(_)
        | CompoundCommand::ArithmeticForClause(_)
        | CompoundCommand::Coprocess(_) => {
            ctx.violations
                .push(format!("non-POSIX compound command: {compound:?}"));
        }
    }
}

fn audit_if_clause(ic: &ast::IfClauseCommand, ctx: &mut AuditCtx<'_>, depth: AuditDepth) {
    audit_compound_list(&ic.condition, ctx, depth);
    audit_compound_list(&ic.then, ctx, depth);
    if let Some(elses) = &ic.elses {
        for clause in elses {
            if let Some(cond) = &clause.condition {
                audit_compound_list(cond, ctx, depth);
            }
            audit_compound_list(&clause.body, ctx, depth);
        }
    }
}

fn audit_prefix_or_suffix_item(
    item: &CommandPrefixOrSuffixItem,
    collect_word: bool,
    words: &mut Vec<String>,
    ctx: &mut AuditCtx<'_>,
    depth: AuditDepth,
) {
    match item {
        CommandPrefixOrSuffixItem::AssignmentWord(assign, _) => {
            if assign.append {
                ctx.violations
                    .push("bashism: append assignment (+=)".to_owned());
            }
            if let AssignmentName::ArrayElementName(_, subscript) = &assign.name {
                ctx.violations
                    .push("bashism: array element assignment".to_owned());
                let _ = audit_raw_word(subscript, ctx, depth);
            }
            match &assign.value {
                AssignmentValue::Scalar(w) => {
                    let _ = audit_raw_word(&w.value, ctx, depth);
                }
                AssignmentValue::Array(_) => {
                    ctx.violations.push("bashism: array assignment".to_owned());
                }
            }
        }
        CommandPrefixOrSuffixItem::Word(w) => {
            let decoded = audit_raw_word(&w.value, ctx, depth);
            if collect_word {
                words.push(decoded);
            }
        }
        CommandPrefixOrSuffixItem::IoRedirect(r) => audit_redirect(r, ctx, depth),
        CommandPrefixOrSuffixItem::ProcessSubstitution(_, sub) => {
            ctx.violations
                .push("bashism: process substitution".to_owned());
            audit_compound_list(&sub.list, ctx, depth.next_ast());
        }
    }
}

fn skip_command_flags(words: &[String]) -> usize {
    let mut idx = 1;
    while idx < words.len() && words[idx].starts_with('-') {
        let flag = words[idx].as_str();
        idx += 1;
        if flag == "--" {
            break;
        }
    }
    idx
}

fn skip_exec_flags(words: &[String], violations: &mut Vec<String>) -> usize {
    let mut idx = 1;
    while idx < words.len() {
        let flag = words[idx].as_str();
        if flag == "--" {
            idx += 1;
            break;
        }
        if !flag.starts_with('-') || flag == "-" {
            break;
        }
        idx += 1;
        if flag.starts_with("--") {
            violations.push(format!("non-POSIX exec flag `{flag}` is forbidden"));
            continue;
        }
        let cluster = &flag[1..];
        for (pos, ch) in cluster.char_indices() {
            let rest = &cluster[pos + ch.len_utf8()..];
            match ch {
                'a' => {
                    if rest.is_empty() && idx < words.len() {
                        idx += 1;
                    }
                    break;
                }
                'c' | 'l' => {}
                _ => {
                    violations.push(format!("unknown exec flag `{flag}` is forbidden"));
                    break;
                }
            }
        }
    }
    idx
}

fn parse_env_short_flags(
    flag: &str,
    idx: &mut usize,
    words_len: usize,
    violations: &mut Vec<String>,
) {
    let cluster = &flag[1..];
    for (pos, ch) in cluster.char_indices() {
        let rest = &cluster[pos + ch.len_utf8()..];
        match ch {
            'i' | '0' | 'v' => {}
            'u' | 'C' | 'a' => {
                if rest.is_empty() && *idx < words_len {
                    *idx += 1;
                }
                break;
            }
            'S' => {
                violations.push(format!(
                    "non-POSIX env flag `{flag}` (-S/--split-string) is forbidden"
                ));
                break;
            }
            _ => {
                violations.push(format!("non-POSIX env flag `{flag}` is forbidden"));
                break;
            }
        }
    }
}

fn skip_env_flags(words: &[String], violations: &mut Vec<String>) -> usize {
    let mut idx = 1;
    let mut after_dash = false;
    let mut saw_assignment = false;
    while idx < words.len() {
        let tok = words[idx].as_str();
        if after_dash {
            if !saw_assignment && tok == "-" {
                idx += 1;
                continue;
            }
            if tok.contains('=') {
                saw_assignment = true;
                idx += 1;
                continue;
            }
            break;
        }
        if tok == "--" {
            after_dash = true;
            idx += 1;
            continue;
        }
        if !saw_assignment && tok == "-" {
            idx += 1;
            continue;
        }
        if tok.contains('=') && !tok.starts_with('-') {
            saw_assignment = true;
            idx += 1;
            continue;
        }
        if tok.starts_with("--") {
            violations.push(format!("non-POSIX env long flag `{tok}` is forbidden"));
            idx += 1;
            continue;
        }
        if tok.starts_with('-') {
            idx += 1;
            parse_env_short_flags(tok, &mut idx, words.len(), violations);
            continue;
        }
        break;
    }
    idx
}

fn unwrap_command_slice<'a>(mut words: &'a [String], violations: &mut Vec<String>) -> &'a [String] {
    loop {
        let Some(first) = words.first() else {
            return words;
        };
        let idx = match cmd_basename(first) {
            "command" => skip_command_flags(words),
            "exec" => skip_exec_flags(words, violations),
            "env" => skip_env_flags(words, violations),
            _ => return words,
        };
        words = &words[idx..];
    }
}

fn audit_simple_command(simple: &SimpleCommand, ctx: &mut AuditCtx<'_>, depth: AuditDepth) {
    let mut words: Vec<String> = Vec::new();
    if let Some(prefix) = &simple.prefix {
        for item in &prefix.0 {
            audit_prefix_or_suffix_item(item, false, &mut words, ctx, depth);
        }
    }
    if let Some(name) = &simple.word_or_name {
        let decoded = audit_raw_word(&name.value, ctx, depth);
        words.push(decoded);
    }
    if let Some(suffix) = &simple.suffix {
        for item in &suffix.0 {
            audit_prefix_or_suffix_item(item, true, &mut words, ctx, depth);
        }
    }
    let resolved = unwrap_command_slice(&words, &mut ctx.violations);
    let Some(first) = resolved.first() else {
        return;
    };
    let base = cmd_basename(first);
    if FORBIDDEN_AST_CMDS.contains(&base) && !(ctx.allow_curl && base == "curl") {
        ctx.violations
            .push(format!("forbidden command invoked: {first}"));
    }
    if base == "set" && resolved.iter().any(|w| w.contains("pipefail")) {
        ctx.violations.push("bashism: set -o pipefail".to_owned());
    }
}
