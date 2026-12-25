//! Word parsing, escape/ANSI-C decoding, and recursive `WordPiece` inspection.

use brush_parser::ParserOptions;
use brush_parser::word::{
    self, Parameter, ParameterExpr, TildeExpr, WordPiece, WordPieceWithSource,
};

use crate::policy::PolicyEngine;
use crate::{Decision, DecisionKind};

use super::env_vars::check_env_var_name;
use super::preparse::MAX_AST_DEPTH;

/// Result of statically evaluating a shell word or heredoc body.
#[derive(Debug, Clone, Default)]
pub(super) struct EvaluatedWord {
    pub literal: String,
    pub has_dynamic: bool,
    pub embedded_commands: Vec<String>,
}

/// Parses and recursively inspects a shell word via `brush_parser::word::parse`.
pub(super) fn evaluate_word(
    raw: &str,
    options: &ParserOptions,
    engine: &PolicyEngine,
) -> Result<EvaluatedWord, Decision> {
    evaluate_word_with_depth(raw, options, engine, 0)
}

fn evaluate_word_with_depth(
    raw: &str,
    options: &ParserOptions,
    engine: &PolicyEngine,
    depth: usize,
) -> Result<EvaluatedWord, Decision> {
    if depth > MAX_AST_DEPTH {
        return Err(Decision::deny(format!(
            "shell word nesting depth exceeds maximum limit of {MAX_AST_DEPTH} (fail-closed)"
        )));
    }
    let pieces = word::parse(raw, options).map_err(|err| {
        Decision::deny(format!(
            "failed to parse shell word '{raw}' (fail-closed): {err}"
        ))
    })?;
    let mut out = EvaluatedWord::default();
    walk_pieces(&pieces, options, engine, depth + 1, &mut out)?;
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
        return Ok(EvaluatedWord {
            literal: raw.to_owned(),
            has_dynamic: false,
            embedded_commands: Vec::new(),
        });
    }
    let pieces = word::parse_heredoc(raw, options).map_err(|err| {
        Decision::deny(format!(
            "failed to parse shell heredoc (fail-closed): {err}"
        ))
    })?;
    let mut out = EvaluatedWord::default();
    walk_pieces(&pieces, options, engine, 1, &mut out)?;
    Ok(out)
}

fn walk_pieces(
    pieces: &[WordPieceWithSource],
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
    for piece_with_src in pieces {
        match &piece_with_src.piece {
            WordPiece::Text(text) | WordPiece::SingleQuotedText(text) => {
                out.literal.push_str(text);
            }
            WordPiece::AnsiCQuotedText(raw) => {
                out.literal.push_str(&decode_ansi_c(raw));
            }
            WordPiece::EscapeSequence(seq) => {
                out.literal.push_str(decode_escape_sequence(seq));
            }
            WordPiece::DoubleQuotedSequence(inner)
            | WordPiece::GettextDoubleQuotedSequence(inner) => {
                walk_pieces(inner, options, engine, depth + 1, out)?;
            }
            WordPiece::TildeExpansion(tilde) => {
                expand_tilde(tilde, engine, out);
            }
            WordPiece::CommandSubstitution(cmd) | WordPiece::BackquotedCommandSubstitution(cmd) => {
                out.has_dynamic = true;
                out.embedded_commands.push(cmd.clone());
            }
            WordPiece::ArithmeticExpression(expr) => {
                out.has_dynamic = true;
                inspect_nested_word(&expr.value, options, engine, depth + 1, out)?;
            }
            WordPiece::ParameterExpansion(param_expr) => {
                out.has_dynamic = true;
                walk_parameter_expr(param_expr, options, engine, depth + 1, out)?;
            }
        }
    }
    Ok(())
}

fn expand_tilde(tilde: &TildeExpr, engine: &PolicyEngine, out: &mut EvaluatedWord) {
    match tilde {
        TildeExpr::Home => {
            if let Some(home) = engine.env().home_dirs.first() {
                out.literal.push_str(&home.to_string_lossy());
            } else {
                out.literal.push('~');
            }
        }
        TildeExpr::UserHome(user) => {
            out.has_dynamic = true;
            out.literal.push('~');
            out.literal.push_str(user);
        }
        TildeExpr::WorkingDir
        | TildeExpr::OldWorkingDir
        | TildeExpr::NthDirFromTopOfDirStack { .. }
        | TildeExpr::NthDirFromBottomOfDirStack { .. } => {
            out.has_dynamic = true;
            out.literal.push('~');
        }
    }
}

fn inspect_parameter(
    parameter: &Parameter,
    check_assign: bool,
    options: &ParserOptions,
    engine: &PolicyEngine,
    depth: usize,
    out: &mut EvaluatedWord,
) -> Result<(), Decision> {
    match parameter {
        Parameter::Named(name) => {
            if check_assign {
                let d = check_env_var_name(name, engine);
                if d.kind() == DecisionKind::Deny {
                    return Err(d);
                }
            }
        }
        Parameter::NamedWithIndex { name, index } => {
            if check_assign {
                let d = check_env_var_name(name, engine);
                if d.kind() == DecisionKind::Deny {
                    return Err(d);
                }
            }
            inspect_nested_word(index, options, engine, depth + 1, out)?;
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
    options: &ParserOptions,
    engine: &PolicyEngine,
    depth: usize,
    out: &mut EvaluatedWord,
) -> Result<(), Decision> {
    if let Some((parameter, is_assign)) = extract_parameter_ref(expr) {
        inspect_parameter(parameter, is_assign, options, engine, depth, out)?;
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
            inspect_nested_word(pattern, options, engine, depth + 1, out)?;
            replacement.as_deref()
        }
        ParameterExpr::Substring { offset, length, .. } => {
            inspect_nested_word(&offset.value, options, engine, depth + 1, out)?;
            length.as_ref().map(|l| l.value.as_str())
        }
        ParameterExpr::Parameter { .. }
        | ParameterExpr::ParameterLength { .. }
        | ParameterExpr::Transform { .. }
        | ParameterExpr::VariableNames { .. }
        | ParameterExpr::MemberKeys { .. } => None,
    };

    if let Some(sub) = nested_str {
        inspect_nested_word(sub, options, engine, depth + 1, out)?;
    }
    Ok(())
}

fn inspect_nested_word(
    raw: &str,
    options: &ParserOptions,
    engine: &PolicyEngine,
    depth: usize,
    out: &mut EvaluatedWord,
) -> Result<(), Decision> {
    if raw.is_empty() {
        return Ok(());
    }
    let nested = evaluate_word_with_depth(raw, options, engine, depth)?;
    out.embedded_commands.extend(nested.embedded_commands);
    Ok(())
}

fn decode_escape_sequence(seq: &str) -> &str {
    let Some(rest) = seq.strip_prefix('\\') else {
        return seq;
    };
    if rest == "\n" { "" } else { rest }
}

fn decode_ansi_c(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] != '\\' || i + 1 >= chars.len() {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        i += 1;
        match chars[i] {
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
            'x' => {
                i += 1;
                if let Some(ch) = parse_hex_escape(&chars, &mut i, 2) {
                    out.push(ch);
                }
                continue;
            }
            'u' => {
                i += 1;
                if let Some(ch) = parse_hex_escape(&chars, &mut i, 4) {
                    out.push(ch);
                }
                continue;
            }
            'U' => {
                i += 1;
                if let Some(ch) = parse_hex_escape(&chars, &mut i, 8) {
                    out.push(ch);
                }
                continue;
            }
            '0'..='7' => {
                if let Some(ch) = parse_octal_escape(&chars, &mut i) {
                    out.push(ch);
                }
                continue;
            }
            other => {
                out.push('\\');
                out.push(other);
            }
        }
        i += 1;
    }
    out
}

fn parse_hex_escape(chars: &[char], idx: &mut usize, max_digits: usize) -> Option<char> {
    let mut value: u32 = 0;
    let mut count = 0;
    while count < max_digits && *idx < chars.len() {
        let Some(digit) = chars[*idx].to_digit(16) else {
            break;
        };
        value = value.saturating_mul(16).saturating_add(digit);
        *idx += 1;
        count += 1;
    }
    if count == 0 {
        None
    } else {
        char::from_u32(value)
    }
}

fn parse_octal_escape(chars: &[char], idx: &mut usize) -> Option<char> {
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
    if count == 0 {
        None
    } else {
        char::from_u32(value & 0xff)
    }
}
