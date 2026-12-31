//! Word parsing, escape/ANSI-C decoding, arithmetic inspection, and recursive `WordPiece` walks.

use brush_parser::ParserOptions;
use brush_parser::ast::{ArithmeticExpr, ArithmeticTarget};
use brush_parser::word::{
    self, DoubleQuotedTextKind, Parameter, ParameterExpr, TildeExpr, WordPiece, WordPieceWithSource,
};

use crate::guards::paths::strictest;
use crate::policy::PolicyEngine;
use crate::{Decision, DecisionKind};

use super::env_vars::check_env_var_name;
use super::preparse::MAX_AST_DEPTH;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WordContext {
    Unquoted,
    DoubleQuoted,
    Heredoc,
}

/// Unquoted glob and brace/extglob syntax flags for an evaluated shell word.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct WordGlobFlags {
    pub has_unquoted_glob: bool,
    pub has_brace_or_extglob: bool,
}

/// Result of statically evaluating a shell word or heredoc body.
#[derive(Debug, Clone, Default)]
pub(super) struct EvaluatedWord {
    pub literal: String,
    pub glob_pattern: String,
    pub has_dynamic: bool,
    pub basename_has_dynamic: bool,
    pub glob_flags: WordGlobFlags,
    pub embedded_commands: Vec<String>,
    pub path_mutated: bool,
}

impl EvaluatedWord {
    /// Creates an `EvaluatedWord` from a static literal string (escaping glob metacharacters).
    pub(super) fn from_static_literal(literal: String) -> Self {
        let mut glob_pattern = String::with_capacity(literal.len());
        push_escaped_glob_literal(&literal, &mut glob_pattern);
        Self {
            literal,
            glob_pattern,
            has_dynamic: false,
            basename_has_dynamic: false,
            glob_flags: WordGlobFlags::default(),
            embedded_commands: Vec::new(),
            path_mutated: false,
        }
    }

    /// Creates an `EvaluatedWord` representing a dynamic process substitution descriptor.
    pub(super) fn dynamic_procsub() -> Self {
        Self {
            literal: "/dev/fd/procsub".to_owned(),
            glob_pattern: "/dev/fd/procsub".to_owned(),
            has_dynamic: true,
            basename_has_dynamic: false,
            glob_flags: WordGlobFlags::default(),
            embedded_commands: Vec::new(),
            path_mutated: false,
        }
    }

    /// Returns a copy with `repl` replaced by static literal `rec` (used by `xargs -I`).
    pub(super) fn replace_literal(&self, repl: &str, rec: &str) -> Self {
        let mut escaped_repl = String::with_capacity(repl.len());
        push_escaped_glob_literal(repl, &mut escaped_repl);
        let mut escaped_rec = String::with_capacity(rec.len());
        push_escaped_glob_literal(rec, &mut escaped_rec);

        let glob_pattern =
            replace_glob_pattern_single_pass(&self.glob_pattern, &escaped_repl, repl, &escaped_rec);
        Self {
            literal: self.literal.replace(repl, rec),
            glob_pattern,
            has_dynamic: self.has_dynamic,
            basename_has_dynamic: self.basename_has_dynamic,
            glob_flags: self.glob_flags,
            embedded_commands: Vec::new(),
            path_mutated: self.path_mutated,
        }
    }
}

fn replace_glob_pattern_single_pass(
    src: &str,
    escaped_repl: &str,
    raw_repl: &str,
    escaped_rec: &str,
) -> String {
    if raw_repl.is_empty() {
        return src.to_owned();
    }
    if escaped_repl == raw_repl {
        return src.replace(raw_repl, escaped_rec);
    }
    let mut out = String::with_capacity(src.len());
    let mut rest = src;
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix(escaped_repl) {
            out.push_str(escaped_rec);
            rest = after;
        } else if let Some(after) = rest.strip_prefix(raw_repl) {
            out.push_str(escaped_rec);
            rest = after;
        } else if let Some(ch) = rest.chars().next() {
            out.push(ch);
            rest = &rest[ch.len_utf8()..];
        } else {
            break;
        }
    }
    out
}

pub(super) fn push_escaped_glob_literal(s: &str, out: &mut String) {
    for ch in s.chars() {
        if matches!(ch, '*' | '?' | '[' | '\\') {
            out.push('\\');
        }
        out.push(ch);
    }
}

fn has_brace_or_extglob_syntax(s: &str) -> bool {
    s.contains('{')
        || s.contains('}')
        || s.contains("@(")
        || s.contains("+(")
        || s.contains("!(")
        || s.contains("?(")
        || s.contains("*(")
}

fn push_literal_text(s: &str, is_unquoted: bool, out: &mut EvaluatedWord) {
    out.literal.push_str(s);
    if s.contains(['/', '\\']) {
        out.basename_has_dynamic = false;
    }
    if is_unquoted {
        out.glob_pattern.push_str(s);
        if s.contains(['*', '?', '[']) {
            out.glob_flags.has_unquoted_glob = true;
        }
        if has_brace_or_extglob_syntax(s) {
            out.glob_flags.has_brace_or_extglob = true;
        }
    } else {
        push_escaped_glob_literal(s, &mut out.glob_pattern);
    }
}

fn mark_dynamic(out: &mut EvaluatedWord) {
    out.has_dynamic = true;
    out.basename_has_dynamic = true;
    if !out.glob_pattern.ends_with('*') {
        out.glob_pattern.push('*');
    }
}

/// Parses and recursively inspects a shell word via `brush_parser::word::parse`.
pub(super) fn evaluate_word(
    raw: &str,
    options: &ParserOptions,
    engine: &PolicyEngine,
) -> Result<EvaluatedWord, Decision> {
    evaluate_word_with_args(raw, &[], options, engine)
}

/// Parses and inspects a shell word with optional static positional parameters (`$0`, `$1..`, `$@`).
pub(super) fn evaluate_word_with_args(
    raw: &str,
    positional_args: &[EvaluatedWord],
    options: &ParserOptions,
    engine: &PolicyEngine,
) -> Result<EvaluatedWord, Decision> {
    evaluate_word_with_depth(
        raw,
        WordContext::Unquoted,
        positional_args,
        options,
        engine,
        0,
    )
}

fn evaluate_word_with_depth(
    raw: &str,
    ctx: WordContext,
    positional_args: &[EvaluatedWord],
    options: &ParserOptions,
    engine: &PolicyEngine,
    depth: usize,
) -> Result<EvaluatedWord, Decision> {
    if depth > MAX_AST_DEPTH {
        return Err(Decision::deny(format!(
            "shell word nesting depth exceeds maximum limit of {MAX_AST_DEPTH} (fail-closed)"
        )));
    }
    let pieces = match ctx {
        WordContext::Unquoted => word::parse(raw, options),
        WordContext::DoubleQuoted => {
            word::parse_double_quoted_text(raw, DoubleQuotedTextKind::WordInDoubleQuotes, options)
        }
        WordContext::Heredoc => word::parse_double_quoted_text(
            raw,
            DoubleQuotedTextKind::WordInHereDocOrPrompt,
            options,
        ),
    }
    .map_err(|err| {
        Decision::deny(format!(
            "failed to parse shell word '{raw}' (fail-closed): {err}"
        ))
    })?;
    let mut out = EvaluatedWord::default();
    walk_pieces(
        &pieces,
        ctx,
        positional_args,
        options,
        engine,
        depth + 1,
        &mut out,
    )?;
    Ok(out)
}

/// Parses and inspects a heredoc body, evaluating embedded expansions when unquoted.
pub(super) fn evaluate_heredoc(
    raw: &str,
    requires_expansion: bool,
    options: &ParserOptions,
    engine: &PolicyEngine,
) -> Result<EvaluatedWord, Decision> {
    if !requires_expansion {
        return Ok(EvaluatedWord::from_static_literal(raw.to_owned()));
    }
    let pieces = word::parse_heredoc(raw, options).map_err(|err| {
        Decision::deny(format!(
            "failed to parse shell heredoc (fail-closed): {err}"
        ))
    })?;
    let mut out = EvaluatedWord::default();
    walk_pieces(
        &pieces,
        WordContext::Heredoc,
        &[],
        options,
        engine,
        1,
        &mut out,
    )?;
    Ok(out)
}

fn walk_pieces(
    pieces: &[WordPieceWithSource],
    ctx: WordContext,
    positional_args: &[EvaluatedWord],
    options: &ParserOptions,
    engine: &PolicyEngine,
    depth: usize,
    out: &mut EvaluatedWord,
) -> Result<(), Decision> {
    if depth > MAX_AST_DEPTH {
        return Err(Decision::deny(format!(
            "shell word piece depth exceeds maximum limit of {MAX_AST_DEPTH} (fail-closed)"
        )));
    }
    for (idx, piece_with_src) in pieces.iter().enumerate() {
        match &piece_with_src.piece {
            WordPiece::Text(text) => {
                if text.ends_with('$')
                    && pieces.get(idx + 1).is_some_and(
                        |n| matches!(&n.piece, WordPiece::Text(s) if s.starts_with('{')),
                    )
                {
                    return Err(Decision::deny(
                        "unparsed '${...}' expansion or command substitution (fail-closed)",
                    ));
                }
                push_literal_text(text, ctx == WordContext::Unquoted, out);
            }
            WordPiece::SingleQuotedText(text) => {
                push_literal_text(text, false, out);
            }
            WordPiece::AnsiCQuotedText(raw) => {
                let decoded = decode_ansi_c(raw)?;
                push_literal_text(&decoded, false, out);
            }
            WordPiece::EscapeSequence(seq) => {
                push_literal_text(decode_escape_sequence(seq), false, out);
            }
            WordPiece::DoubleQuotedSequence(inner)
            | WordPiece::GettextDoubleQuotedSequence(inner) => {
                walk_pieces(
                    inner,
                    WordContext::DoubleQuoted,
                    positional_args,
                    options,
                    engine,
                    depth + 1,
                    out,
                )?;
            }
            WordPiece::TildeExpansion(tilde) => {
                expand_tilde(tilde, engine, out);
            }
            WordPiece::CommandSubstitution(cmd) | WordPiece::BackquotedCommandSubstitution(cmd) => {
                mark_dynamic(out);
                out.embedded_commands.push(cmd.clone());
            }
            WordPiece::ArithmeticExpression(expr) => {
                mark_dynamic(out);
                inspect_arith_word(&expr.value, ctx, options, engine, depth + 1, out)?;
            }
            WordPiece::ParameterExpansion(param_expr) => {
                if !try_expand_positional(param_expr, ctx, positional_args, out) {
                    mark_dynamic(out);
                }
                walk_parameter_expr(param_expr, ctx, options, engine, depth + 1, out)?;
            }
        }
    }
    Ok(())
}

fn try_expand_positional(
    expr: &ParameterExpr,
    ctx: WordContext,
    positional_args: &[EvaluatedWord],
    out: &mut EvaluatedWord,
) -> bool {
    if positional_args.is_empty() {
        return false;
    }
    let ParameterExpr::Parameter { parameter, .. } = expr else {
        return false;
    };
    match parameter {
        Parameter::Positional(n) => {
            let Some(bound) = positional_args.get(*n as usize) else {
                return false;
            };
            push_literal_text(&bound.literal, ctx == WordContext::Unquoted, out);
            !bound.has_dynamic
        }
        Parameter::Special(word::SpecialParameter::AllPositionalParameters { .. }) => {
            let rest = positional_args.get(1..).unwrap_or(&[]);
            if rest.is_empty() {
                return false;
            }
            let joined = rest
                .iter()
                .map(|w| w.literal.as_str())
                .collect::<Vec<_>>()
                .join(" ");
            push_literal_text(&joined, ctx == WordContext::Unquoted, out);
            !rest.iter().any(|w| w.has_dynamic)
        }
        _ => false,
    }
}

fn expand_tilde(tilde: &TildeExpr, engine: &PolicyEngine, out: &mut EvaluatedWord) {
    match tilde {
        TildeExpr::Home => {
            if let Some(home) = engine.env().home_dirs.first() {
                let home_str = home.to_string_lossy();
                push_literal_text(&home_str, false, out);
            } else {
                push_literal_text("~", false, out);
            }
        }
        TildeExpr::UserHome(user) => {
            out.literal.push('~');
            out.literal.push_str(user);
            mark_dynamic(out);
        }
        TildeExpr::WorkingDir
        | TildeExpr::OldWorkingDir
        | TildeExpr::NthDirFromTopOfDirStack { .. }
        | TildeExpr::NthDirFromBottomOfDirStack { .. } => {
            out.literal.push('~');
            mark_dynamic(out);
        }
    }
}

fn inspect_parameter(
    parameter: &Parameter,
    check_assign: bool,
    ctx: WordContext,
    options: &ParserOptions,
    engine: &PolicyEngine,
    depth: usize,
    out: &mut EvaluatedWord,
) -> Result<(), Decision> {
    match parameter {
        Parameter::Named(name) => {
            if check_assign {
                if name == "PATH" {
                    out.path_mutated = true;
                }
                let d = check_env_var_name(name, engine);
                if d.kind() == DecisionKind::Deny {
                    return Err(d);
                }
            }
        }
        Parameter::NamedWithIndex { name, index } => {
            if check_assign {
                if name == "PATH" {
                    out.path_mutated = true;
                }
                let d = check_env_var_name(name, engine);
                if d.kind() == DecisionKind::Deny {
                    return Err(d);
                }
            }
            inspect_arith_word(index, ctx, options, engine, depth + 1, out)?;
        }
        Parameter::Positional(_)
        | Parameter::Special(_)
        | Parameter::NamedWithAllIndices { .. } => {}
    }
    Ok(())
}

fn extract_parameter_ref(expr: &ParameterExpr) -> Option<(&Parameter, bool)> {
    match expr {
        ParameterExpr::AssignDefaultValues { parameter, .. } => Some((parameter, true)),
        ParameterExpr::Parameter { parameter, .. }
        | ParameterExpr::UseDefaultValues { parameter, .. }
        | ParameterExpr::IndicateErrorIfNullOrUnset { parameter, .. }
        | ParameterExpr::UseAlternativeValue { parameter, .. }
        | ParameterExpr::ParameterLength { parameter, .. }
        | ParameterExpr::RemoveSmallestSuffixPattern { parameter, .. }
        | ParameterExpr::RemoveLargestSuffixPattern { parameter, .. }
        | ParameterExpr::RemoveSmallestPrefixPattern { parameter, .. }
        | ParameterExpr::RemoveLargestPrefixPattern { parameter, .. }
        | ParameterExpr::Substring { parameter, .. }
        | ParameterExpr::Transform { parameter, .. }
        | ParameterExpr::UppercaseFirstChar { parameter, .. }
        | ParameterExpr::UppercasePattern { parameter, .. }
        | ParameterExpr::LowercaseFirstChar { parameter, .. }
        | ParameterExpr::LowercasePattern { parameter, .. }
        | ParameterExpr::ReplaceSubstring { parameter, .. } => Some((parameter, false)),
        ParameterExpr::VariableNames { .. } | ParameterExpr::MemberKeys { .. } => None,
    }
}

fn walk_parameter_expr(
    expr: &ParameterExpr,
    ctx: WordContext,
    options: &ParserOptions,
    engine: &PolicyEngine,
    depth: usize,
    out: &mut EvaluatedWord,
) -> Result<(), Decision> {
    if let Some((parameter, is_assign)) = extract_parameter_ref(expr) {
        inspect_parameter(parameter, is_assign, ctx, options, engine, depth, out)?;
    }

    if let ParameterExpr::Substring { offset, length, .. } = expr {
        inspect_arith_word(&offset.value, ctx, options, engine, depth + 1, out)?;
        if let Some(len) = length {
            inspect_arith_word(&len.value, ctx, options, engine, depth + 1, out)?;
        }
        return Ok(());
    }

    let nested_str = match expr {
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
        ParameterExpr::ReplaceSubstring {
            pattern,
            replacement,
            ..
        } => {
            inspect_nested_word(pattern, ctx, options, engine, depth + 1, out)?;
            replacement.as_deref()
        }
        ParameterExpr::Parameter { .. }
        | ParameterExpr::ParameterLength { .. }
        | ParameterExpr::Transform { .. }
        | ParameterExpr::VariableNames { .. }
        | ParameterExpr::MemberKeys { .. }
        | ParameterExpr::Substring { .. } => None,
    };

    if let Some(sub) = nested_str {
        inspect_nested_word(sub, ctx, options, engine, depth + 1, out)?;
    }
    Ok(())
}

fn inspect_arith_word(
    raw: &str,
    ctx: WordContext,
    options: &ParserOptions,
    engine: &PolicyEngine,
    depth: usize,
    out: &mut EvaluatedWord,
) -> Result<(), Decision> {
    let d_raw = check_arithmetic_expr(raw, engine, &mut out.path_mutated);
    if d_raw.kind() == DecisionKind::Deny {
        return Err(d_raw);
    }
    let decoded = inspect_nested_word(raw, ctx, options, engine, depth, out)?;
    if decoded != raw {
        let d_dec = check_arithmetic_expr(&decoded, engine, &mut out.path_mutated);
        if d_dec.kind() == DecisionKind::Deny {
            return Err(d_dec);
        }
    }
    Ok(())
}

fn inspect_nested_word(
    raw: &str,
    ctx: WordContext,
    options: &ParserOptions,
    engine: &PolicyEngine,
    depth: usize,
    out: &mut EvaluatedWord,
) -> Result<String, Decision> {
    if raw.is_empty() {
        return Ok(String::new());
    }
    let nested = evaluate_word_with_depth(raw, ctx, &[], options, engine, depth)?;
    out.path_mutated |= nested.path_mutated;
    out.embedded_commands.extend(nested.embedded_commands);
    Ok(nested.literal)
}

/// Checks an arithmetic expression for assignments (`=`, `+=`, `++`, `--`, etc.) to protected
/// environment variables, and records `PATH` mutation in a single traversal.
pub(super) fn check_arithmetic_expr(
    expr: &str,
    engine: &PolicyEngine,
    path_mutated: &mut bool,
) -> Decision {
    if expr.trim().is_empty() {
        return Decision::allow();
    }
    let normalized: std::borrow::Cow<'_, str> = if expr.contains("\\\n") {
        std::borrow::Cow::Owned(expr.replace("\\\n", ""))
    } else {
        std::borrow::Cow::Borrowed(expr)
    };
    if let Err(d) = check_arith_preparse_depth(&normalized) {
        *path_mutated = true;
        return d;
    }
    match brush_parser::arithmetic::parse(&normalized) {
        Ok(ast_expr) => walk_arith_expr(&ast_expr, engine, path_mutated, 0),
        Err(_) => scan_arith_assignments_fallback(&normalized, engine, path_mutated),
    }
}

fn check_arith_preparse_depth(expr: &str) -> Result<(), Decision> {
    let mut depth: usize = 0;
    for b in expr.bytes() {
        match b {
            b'(' | b'[' => {
                depth = depth.saturating_add(1);
                if depth > MAX_AST_DEPTH {
                    return Err(Decision::deny(format!(
                        "arithmetic expression nesting depth exceeds maximum limit of {MAX_AST_DEPTH} (fail-closed)"
                    )));
                }
            }
            b')' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    Ok(())
}

fn walk_arith_expr(
    expr: &ArithmeticExpr,
    engine: &PolicyEngine,
    path_mutated: &mut bool,
    depth: usize,
) -> Decision {
    if depth > MAX_AST_DEPTH {
        *path_mutated = true;
        return Decision::deny(format!(
            "arithmetic expression nesting depth exceeds maximum limit of {MAX_AST_DEPTH} (fail-closed)"
        ));
    }
    match expr {
        ArithmeticExpr::Literal(_) => Decision::allow(),
        ArithmeticExpr::Reference(target) => match target {
            ArithmeticTarget::Variable(_) => Decision::allow(),
            ArithmeticTarget::ArrayElement(_, idx) => {
                walk_arith_expr(idx, engine, path_mutated, depth + 1)
            }
        },
        ArithmeticExpr::UnaryOp(_, inner) => {
            walk_arith_expr(inner, engine, path_mutated, depth + 1)
        }
        ArithmeticExpr::BinaryOp(_, lhs, rhs) => strictest(
            walk_arith_expr(lhs, engine, path_mutated, depth + 1),
            walk_arith_expr(rhs, engine, path_mutated, depth + 1),
        ),
        ArithmeticExpr::Conditional(cond, then_e, else_e) => {
            let d = strictest(
                walk_arith_expr(cond, engine, path_mutated, depth + 1),
                walk_arith_expr(then_e, engine, path_mutated, depth + 1),
            );
            strictest(d, walk_arith_expr(else_e, engine, path_mutated, depth + 1))
        }
        ArithmeticExpr::Assignment(target, rhs)
        | ArithmeticExpr::BinaryAssignment(_, target, rhs) => strictest(
            check_arith_target(target, engine, path_mutated, depth + 1),
            walk_arith_expr(rhs, engine, path_mutated, depth + 1),
        ),
        ArithmeticExpr::UnaryAssignment(_, target) => {
            check_arith_target(target, engine, path_mutated, depth + 1)
        }
    }
}

fn check_arith_target(
    target: &ArithmeticTarget,
    engine: &PolicyEngine,
    path_mutated: &mut bool,
    depth: usize,
) -> Decision {
    match target {
        ArithmeticTarget::Variable(name) => {
            if name == "PATH" {
                *path_mutated = true;
            }
            check_env_var_name(name, engine)
        }
        ArithmeticTarget::ArrayElement(name, idx) => {
            if name == "PATH" {
                *path_mutated = true;
            }
            strictest(
                check_env_var_name(name, engine),
                walk_arith_expr(idx, engine, path_mutated, depth + 1),
            )
        }
    }
}

/// Conservative identifier scanner for arithmetic expressions that fail static parsing
/// (e.g. containing `$var` or `$(...)`).
fn scan_arith_assignments_fallback(
    expr: &str,
    engine: &PolicyEngine,
    path_mutated: &mut bool,
) -> Decision {
    let mut denied: Option<Decision> = None;
    let result = visit_arith_assignment_names(expr, |name| {
        if name == "PATH" {
            *path_mutated = true;
        }
        if denied.is_none() {
            let d = check_env_var_name(name, engine);
            if d.kind() == DecisionKind::Deny {
                denied = Some(d);
            }
        }
    });
    if let Err(d) = result {
        *path_mutated = true;
        return d;
    }
    match denied {
        Some(d) => d,
        None => Decision::allow(),
    }
}

fn visit_arith_assignment_names(expr: &str, mut visit: impl FnMut(&str)) -> Result<(), Decision> {
    let bytes = expr.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if !(bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            i += 1;
        }
        let name = &expr[start..i];
        let mut after = i;
        if bytes.get(after) == Some(&b'[') {
            after = skip_balanced_brackets(bytes, after)?;
        }
        if has_prefix_inc_dec(bytes, start) || has_assign_or_postfix_op(bytes, after) {
            visit(name);
        }
    }
    Ok(())
}

fn skip_balanced_brackets(bytes: &[u8], mut i: usize) -> Result<usize, Decision> {
    let mut depth: usize = 0;
    while i < bytes.len() {
        if bytes[i] == b'[' {
            depth = depth.saturating_add(1);
            if depth > MAX_AST_DEPTH {
                return Err(Decision::deny(format!(
                    "arithmetic bracket nesting depth exceeds maximum limit of {MAX_AST_DEPTH} (fail-closed)"
                )));
            }
        } else if bytes[i] == b']' {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Ok(i + 1);
            }
        }
        i += 1;
    }
    Ok(i)
}

fn has_prefix_inc_dec(bytes: &[u8], ident_start: usize) -> bool {
    let mut j = ident_start;
    while j > 0 && matches!(bytes[j - 1], b' ' | b'\t' | b'\n' | b'\r') {
        j -= 1;
    }
    j >= 2
        && ((bytes[j - 1] == b'+' && bytes[j - 2] == b'+')
            || (bytes[j - 1] == b'-' && bytes[j - 2] == b'-'))
}

fn has_assign_or_postfix_op(bytes: &[u8], mut i: usize) -> bool {
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r') {
        i += 1;
    }
    match bytes.get(i) {
        Some(&b'=') => bytes.get(i + 1) != Some(&b'='),
        Some(&b'+') => matches!(bytes.get(i + 1), Some(&b'+' | &b'=')),
        Some(&b'-') => matches!(bytes.get(i + 1), Some(&b'-' | &b'=')),
        Some(&b'*' | &b'/' | &b'%' | &b'&' | &b'^' | &b'|') => bytes.get(i + 1) == Some(&b'='),
        Some(&b'<') => bytes.get(i + 1) == Some(&b'<') && bytes.get(i + 2) == Some(&b'='),
        Some(&b'>') => bytes.get(i + 1) == Some(&b'>') && bytes.get(i + 2) == Some(&b'='),
        _ => false,
    }
}

pub(super) fn decode_escape_sequence(seq: &str) -> &str {
    let Some(rest) = seq.strip_prefix('\\') else {
        return seq;
    };
    if rest == "\n" { "" } else { rest }
}

fn decode_ansi_c(raw: &str) -> Result<String, Decision> {
    let mut out = String::with_capacity(raw.len());
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\0' {
            return Err(nul_escape_deny());
        }
        if chars[i] != '\\' || i + 1 >= chars.len() {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        i += 1;
        decode_ansi_c_escape(&chars, &mut i, &mut out)?;
    }
    Ok(out)
}

fn decode_ansi_c_escape(chars: &[char], i: &mut usize, out: &mut String) -> Result<(), Decision> {
    match chars[*i] {
        'a' => out.push('\x07'),
        'b' => out.push('\x08'),
        'e' | 'E' => out.push('\x1b'),
        'f' => out.push('\x0c'),
        'n' => out.push('\n'),
        'r' => out.push('\r'),
        't' => out.push('\t'),
        'v' => out.push('\x0b'),
        '\\' => out.push('\\'),
        '\'' => out.push('\''),
        '"' => out.push('"'),
        '?' => out.push('?'),
        'c' => {
            decode_ansi_c_ctrl(chars, i, out)?;
            return Ok(());
        }
        esc @ ('x' | 'u' | 'U') => {
            let max_digits = match esc {
                'x' => 2,
                'u' => 4,
                _ => 8,
            };
            *i += 1;
            decode_ansi_c_hex(chars, i, esc, max_digits, out)?;
            return Ok(());
        }
        '0'..='7' => {
            let val = parse_octal_escape(chars, i);
            if val == 0 {
                return Err(nul_escape_deny());
            }
            out.push(char::from(val));
            return Ok(());
        }
        other => {
            out.push('\\');
            out.push(other);
        }
    }
    *i += 1;
    Ok(())
}

fn decode_ansi_c_ctrl(chars: &[char], i: &mut usize, out: &mut String) -> Result<(), Decision> {
    *i += 1;
    if *i >= chars.len() {
        out.push_str("\\c");
        return Ok(());
    }
    let ch = chars[*i];
    *i += 1;
    if ch == '\\' && chars.get(*i) == Some(&'\\') {
        *i += 1;
    }
    if ch.is_ascii() {
        let ctrl = if ch == '?' { 0x7f } else { (ch as u8) & 0x1f };
        if ctrl == 0 {
            return Err(nul_escape_deny());
        }
        out.push(char::from(ctrl));
    } else {
        out.push(ch);
    }
    Ok(())
}

fn decode_ansi_c_hex(
    chars: &[char],
    i: &mut usize,
    esc: char,
    max_digits: usize,
    out: &mut String,
) -> Result<(), Decision> {
    let mut value: u32 = 0;
    let mut count = 0;
    while count < max_digits && *i < chars.len() {
        let Some(digit) = chars[*i].to_digit(16) else {
            break;
        };
        value = value.saturating_mul(16).saturating_add(digit);
        *i += 1;
        count += 1;
    }
    if count == 0 {
        out.push('\\');
        out.push(esc);
        return Ok(());
    }
    if value == 0 {
        return Err(nul_escape_deny());
    }
    if let Some(ch) = char::from_u32(value) {
        out.push(ch);
    }
    Ok(())
}

fn parse_octal_escape(chars: &[char], idx: &mut usize) -> u8 {
    let mut value: u32 = 0;
    let mut count = 0;
    while count < 3 && *idx < chars.len() {
        let Some(digit) = chars[*idx].to_digit(8) else {
            break;
        };
        value = value.saturating_mul(8).saturating_add(digit);
        *idx += 1;
        count += 1;
    }
    (value & 0xff) as u8
}

fn nul_escape_deny() -> Decision {
    Decision::deny("ANSI-C escape sequence produces NUL byte (fail-closed)")
}
