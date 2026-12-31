//! Level 1 checks for protected environment variable overrides and unsets.

use crate::guards::paths::strictest;
use crate::policy::PolicyEngine;
use crate::{Decision, DecisionKind};

use super::EvalState;
use super::words::{EvaluatedWord, check_arithmetic_expr};

/// Returns `true` if `name` matches any pattern in `hard_invariants.protected_env_vars`.
pub(super) fn is_protected_env_var(name: &str, engine: &PolicyEngine) -> bool {
    engine
        .embedded()
        .hard_invariants
        .protected_env_vars
        .iter()
        .any(|pattern| wildcard_match(pattern, name))
}

pub(super) fn mark_path_env_var(name: &str, state: &mut EvalState<'_>) {
    if name == "PATH" {
        state.path_mutated = true;
    }
}

/// Returns `true` when `name` is one of the monotonic truthy opt-in variables.
pub(super) fn is_monotonic_env_var(name: &str) -> bool {
    matches!(name, "CI" | "LLM_LOOP_RUN" | "AGY_AUTONOMOUS")
}

/// Returns `true` for the statically accepted truthy values (`1`/`true`/`yes`/`on`).
pub(super) fn is_static_truthy_value(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed.eq_ignore_ascii_case("1")
        || trimmed.eq_ignore_ascii_case("true")
        || trimmed.eq_ignore_ascii_case("yes")
        || trimmed.eq_ignore_ascii_case("on")
}

/// Checks an environment assignment, allowing only simple static truthy `=` for monotonic
/// opt-in variables.
pub(super) fn check_env_assignment(
    name: &str,
    rhs: Option<&str>,
    is_append: bool,
    is_dynamic: bool,
    engine: &PolicyEngine,
) -> Decision {
    if is_monotonic_env_var(name)
        && !is_append
        && !is_dynamic
        && rhs.is_some_and(|v| !v.starts_with('(') && is_static_truthy_value(v))
    {
        return Decision::allow();
    }
    check_env_var_name(name, engine)
}

/// Checks a variable assignment or unset targeting `name`.
pub(super) fn check_env_var_name(name: &str, engine: &PolicyEngine) -> Decision {
    if is_protected_env_var(name, engine) {
        Decision::deny(format!(
            "overriding or unsetting protected environment variable '{name}' is denied (Level 1)"
        ))
    } else {
        Decision::allow()
    }
}

/// Checks shell builtins (`export`, `declare`, `typeset`, `local`, `readonly`, `unset`,
/// `printf`, `read`, `mapfile`, `readarray`, `let`).
pub(super) fn check_env_builtin(
    cmd_name: &str,
    args: &[EvaluatedWord],
    engine: &PolicyEngine,
    path_mutated: &mut bool,
) -> Option<Decision> {
    match cmd_name {
        "export" | "readonly" => Some(check_declare_like(args, false, engine, path_mutated)),
        "declare" | "typeset" | "local" => {
            Some(check_declare_like(args, true, engine, path_mutated))
        }
        "unset" => Some(check_unset(args, engine, path_mutated)),
        "printf" => Some(check_printf(args, engine, path_mutated)),
        "read" => Some(check_read(args, engine, path_mutated)),
        "mapfile" | "readarray" => Some(check_mapfile(args, engine, path_mutated)),
        "let" => Some(check_let(args, engine, path_mutated)),
        _ => None,
    }
}

fn mark_path_target(raw: &str, path_mutated: &mut bool) {
    let lhs = raw.split_once('=').map_or(raw, |(lhs, _)| lhs);
    let lhs = lhs.strip_suffix('+').unwrap_or(lhs);
    let base = lhs.split_once('[').map_or(lhs, |(base, _)| base);
    if base == "PATH" {
        *path_mutated = true;
    }
}

fn check_declare_like(
    args: &[EvaluatedWord],
    supports_nameref_and_int: bool,
    engine: &PolicyEngine,
    path_mutated: &mut bool,
) -> Decision {
    let mut has_nameref = false;
    let mut has_integer = false;
    let mut has_blocking_flag = false;
    let mut end_of_flags = false;
    let mut before_assignment = true;
    let mut verdict = Decision::allow();

    for arg in args {
        let s = arg.literal.as_str();
        if !end_of_flags && !arg.has_dynamic && !arg.glob_flags.has_brace_or_extglob && s == "--" {
            end_of_flags = true;
            before_assignment = false;
            continue;
        }
        if !end_of_flags
            && before_assignment
            && (arg.has_dynamic
                || arg.glob_flags.has_brace_or_extglob
                || arg.glob_flags.has_unquoted_glob)
            && could_be_declare_flag(arg)
        {
            if supports_nameref_and_int {
                return Decision::deny(
                    "dynamic flag to declare/typeset/local is denied (fail-closed)",
                );
            }
            has_blocking_flag = true;
        }
        if !end_of_flags && (s.starts_with('-') || s.starts_with('+')) && s.len() > 1 {
            if s.starts_with('+')
                || (s.starts_with('-')
                    && s[1..].chars().any(|ch| matches!(ch, 'n' | 'a' | 'A' | 'f')))
            {
                has_blocking_flag = true;
            }
            if supports_nameref_and_int && s.starts_with('-') {
                has_nameref |= s[1..].contains('n');
                has_integer |= s[1..].contains('i');
            }
            continue;
        }
        if s.contains('=') {
            before_assignment = false;
        }
        let d = check_declare_assignment(
            arg,
            has_nameref,
            has_integer,
            has_blocking_flag,
            engine,
            path_mutated,
        );
        verdict = strictest(verdict, d);
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    }
    verdict
}

fn could_be_declare_flag(arg: &EvaluatedWord) -> bool {
    let s = arg.literal.as_str();
    !s.contains('=')
        || s.starts_with(['-', '+'])
        || arg.glob_pattern.starts_with(['*', '?', '[', '{', '-', '+'])
        || arg.glob_pattern.starts_with("@(")
        || arg.glob_pattern.starts_with("!(")
}

pub(super) fn has_dynamic_assignment_lhs(arg: &EvaluatedWord) -> bool {
    if !arg.has_dynamic {
        return false;
    }
    let lhs_glob = match arg.glob_pattern.split_once('=') {
        Some((lhs, _)) => lhs,
        None => arg.glob_pattern.as_str(),
    };
    let mut escaped = false;
    for ch in lhs_glob.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '*' {
            return true;
        }
    }
    let (raw_lhs, _) = split_assignment_outside_brackets(&arg.literal);
    raw_lhs.trim_end_matches('+').is_empty()
}

fn check_declare_assignment(
    arg: &EvaluatedWord,
    has_nameref: bool,
    has_integer: bool,
    has_blocking_flag: bool,
    engine: &PolicyEngine,
    path_mutated: &mut bool,
) -> Decision {
    if has_dynamic_assignment_lhs(arg) {
        *path_mutated = true;
        return Decision::deny(
            "dynamic variable name in declare/export/readonly is denied (fail-closed)",
        );
    }
    let s = arg.literal.as_str();
    let (raw_lhs, rhs) = split_assignment_outside_brackets(s);
    let is_append = raw_lhs.ends_with('+');
    let lhs_raw = raw_lhs.strip_suffix('+').unwrap_or(raw_lhs);
    mark_path_target(lhs_raw, path_mutated);
    let target_decision =
        if is_monotonic_env_var(lhs_raw) && !has_nameref && !has_integer && !has_blocking_flag {
            check_env_assignment(lhs_raw, rhs, is_append, arg.has_dynamic, engine)
        } else {
            check_var_target(lhs_raw, engine, path_mutated)
        };
    let mut verdict = target_decision;

    if has_nameref {
        let nr_decision = match rhs {
            Some(target) if !arg.has_dynamic && !target.is_empty() => {
                mark_path_target(target, path_mutated);
                check_var_target(target, engine, path_mutated)
            }
            _ => Decision::deny("dynamic or unbound nameref declaration is denied (fail-closed)"),
        };
        verdict = strictest(verdict, nr_decision);
    }
    if has_integer && let Some(expr) = rhs {
        verdict = strictest(verdict, check_arithmetic_expr(expr, engine, path_mutated));
    }
    if let Some(val) = rhs
        && val.starts_with('(')
    {
        verdict = strictest(
            verdict,
            check_compound_array_subscripts(val, engine, path_mutated),
        );
    }
    verdict
}

fn check_unset(args: &[EvaluatedWord], engine: &PolicyEngine, path_mutated: &mut bool) -> Decision {
    let mut end_of_flags = false;
    for arg in args {
        let s = arg.literal.as_str();
        if !end_of_flags && !arg.has_dynamic && s == "--" {
            end_of_flags = true;
            continue;
        }
        if !end_of_flags && s.starts_with('-') {
            if arg.has_dynamic {
                *path_mutated = true;
                return Decision::deny("dynamic unset flag is denied (fail-closed)");
            }
            continue;
        }
        if arg.has_dynamic {
            *path_mutated = true;
            return Decision::deny("dynamic variable name in unset is denied (fail-closed)");
        }
        mark_path_target(s, path_mutated);
        let d = check_var_target(s, engine, path_mutated);
        if d.kind() == DecisionKind::Deny {
            return d;
        }
    }
    Decision::allow()
}

fn check_printf(
    args: &[EvaluatedWord],
    engine: &PolicyEngine,
    path_mutated: &mut bool,
) -> Decision {
    let mut i = 0;
    while i < args.len() {
        let s = args[i].literal.as_str();
        if s == "--" && !args[i].has_dynamic {
            break;
        }
        if !s.starts_with('-') {
            break;
        }
        if args[i].has_dynamic {
            *path_mutated = true;
            return Decision::deny("dynamic printf flag or -v target is denied (fail-closed)");
        }
        if s == "-" {
            break;
        }
        if s == "-v" {
            if let Some(target) = args.get(i + 1) {
                if target.has_dynamic {
                    *path_mutated = true;
                    return Decision::deny("dynamic printf -v target is denied (fail-closed)");
                }
                mark_path_target(&target.literal, path_mutated);
                let d = check_var_target(&target.literal, engine, path_mutated);
                if d.kind() == DecisionKind::Deny {
                    return d;
                }
            }
            i += 2;
            continue;
        }
        if let Some(inline_target) = s.strip_prefix("-v") {
            mark_path_target(inline_target, path_mutated);
            let d = check_var_target(inline_target, engine, path_mutated);
            if d.kind() == DecisionKind::Deny {
                return d;
            }
        }
        i += 1;
    }
    Decision::allow()
}

fn check_read(args: &[EvaluatedWord], engine: &PolicyEngine, path_mutated: &mut bool) -> Decision {
    let mut i = 0;
    let mut end_of_flags = false;
    while i < args.len() {
        let s = args[i].literal.as_str();
        if !end_of_flags && !args[i].has_dynamic && s == "--" {
            end_of_flags = true;
            i += 1;
            continue;
        }
        if !end_of_flags && s.starts_with('-') {
            if args[i].has_dynamic {
                *path_mutated = true;
                return Decision::deny("dynamic read flag is denied (fail-closed)");
            }
            if s.len() > 1 {
                if let Some(decision) = inspect_read_flag(args, &mut i, engine, path_mutated)
                    && decision.kind() == DecisionKind::Deny
                {
                    return decision;
                }
                i += 1;
                continue;
            }
        }
        if args[i].has_dynamic {
            *path_mutated = true;
            return Decision::deny("dynamic variable name in read is denied (fail-closed)");
        }
        mark_path_target(s, path_mutated);
        let d = check_var_target(s, engine, path_mutated);
        if d.kind() == DecisionKind::Deny {
            return d;
        }
        i += 1;
    }
    Decision::allow()
}

fn inspect_read_flag(
    args: &[EvaluatedWord],
    i: &mut usize,
    engine: &PolicyEngine,
    path_mutated: &mut bool,
) -> Option<Decision> {
    let bytes = args[*i].literal.as_bytes();
    let mut j = 1;
    while j < bytes.len() {
        match bytes[j] {
            b'a' => {
                let target = if j + 1 < bytes.len() {
                    &args[*i].literal[j + 1..]
                } else {
                    *i += 1;
                    if let Some(next) = args.get(*i) {
                        if next.has_dynamic {
                            *path_mutated = true;
                            return Some(Decision::deny(
                                "dynamic read -a target is denied (fail-closed)",
                            ));
                        }
                        next.literal.as_str()
                    } else {
                        ""
                    }
                };
                mark_path_target(target, path_mutated);
                return Some(check_var_target(target, engine, path_mutated));
            }
            b'd' | b'i' | b'n' | b'N' | b'p' | b't' | b'u' => {
                if j + 1 == bytes.len() {
                    *i += 1;
                }
                return None;
            }
            _ => j += 1,
        }
    }
    None
}

fn check_mapfile(
    args: &[EvaluatedWord],
    engine: &PolicyEngine,
    path_mutated: &mut bool,
) -> Decision {
    let mut i = 0;
    let mut end_of_flags = false;
    while i < args.len() {
        let s = args[i].literal.as_str();
        if !end_of_flags && !args[i].has_dynamic && s == "--" {
            end_of_flags = true;
            i += 1;
            continue;
        }
        if !end_of_flags && s.starts_with('-') {
            if args[i].has_dynamic {
                *path_mutated = true;
                return Decision::deny("dynamic mapfile flag is denied (fail-closed)");
            }
            if s.len() > 1 {
                let bytes = s.as_bytes();
                let mut j = 1;
                while j < bytes.len() {
                    if matches!(bytes[j], b'd' | b'n' | b'O' | b's' | b'u' | b'C' | b'c') {
                        if j + 1 == bytes.len() {
                            i += 1;
                        }
                        break;
                    }
                    j += 1;
                }
                i += 1;
                continue;
            }
        }
        if args[i].has_dynamic {
            *path_mutated = true;
            return Decision::deny("dynamic variable name in mapfile is denied (fail-closed)");
        }
        mark_path_target(s, path_mutated);
        let d = check_var_target(s, engine, path_mutated);
        if d.kind() == DecisionKind::Deny {
            return d;
        }
        i += 1;
    }
    Decision::allow()
}

fn check_let(args: &[EvaluatedWord], engine: &PolicyEngine, path_mutated: &mut bool) -> Decision {
    let mut verdict = Decision::allow();
    for (idx, arg) in args.iter().enumerate() {
        if idx == 0 && arg.literal == "--" {
            continue;
        }
        verdict = strictest(
            verdict,
            check_arithmetic_expr(&arg.literal, engine, path_mutated),
        );
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    }
    verdict
}

fn check_compound_array_subscripts(
    rhs: &str,
    engine: &PolicyEngine,
    path_mutated: &mut bool,
) -> Decision {
    let after_open = rhs.strip_prefix('(').unwrap_or(rhs);
    let inner = after_open.strip_suffix(')').unwrap_or(after_open);
    let bytes = inner.as_bytes();
    let mut open_brackets: Vec<usize> = Vec::new();
    let mut verdict = Decision::allow();

    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'[' => open_brackets.push(i + 1),
            b']' => {
                if let Some(start) = open_brackets.pop() {
                    let is_assign = bytes.get(i + 1) == Some(&b'=')
                        || (bytes.get(i + 1) == Some(&b'+') && bytes.get(i + 2) == Some(&b'='));
                    if is_assign && start <= i {
                        verdict = strictest(
                            verdict,
                            check_arithmetic_expr(&inner[start..i], engine, path_mutated),
                        );
                        if verdict.kind() == DecisionKind::Deny {
                            return verdict;
                        }
                    }
                }
            }
            _ => {}
        }
    }

    if !open_brackets.is_empty() {
        return Decision::deny("unbalanced '[' in compound array declaration (fail-closed)");
    }
    verdict
}

fn split_assignment_outside_brackets(s: &str) -> (&str, Option<&str>) {
    let mut bracket_depth: usize = 0;
    for (idx, b) in s.bytes().enumerate() {
        match b {
            b'[' => bracket_depth = bracket_depth.saturating_add(1),
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            b'=' if bracket_depth == 0 => return (&s[..idx], Some(&s[idx + 1..])),
            _ => {}
        }
    }
    (s, None)
}

fn check_var_target(raw: &str, engine: &PolicyEngine, path_mutated: &mut bool) -> Decision {
    let Some((base, rest)) = raw.split_once('[') else {
        return check_env_var_name(raw, engine);
    };
    let d = check_env_var_name(base, engine);
    if d.kind() == DecisionKind::Deny {
        return d;
    }
    let idx = rest.strip_suffix(']').unwrap_or(rest);
    check_arithmetic_expr(idx, engine, path_mutated)
}

/// Simple deterministic `*`-wildcard matcher (no regex needed).
fn wildcard_match(pattern: &str, text: &str) -> bool {
    if !pattern.contains('*') {
        return pattern == text;
    }
    let parts: Vec<&str> = pattern.split('*').collect();
    let mut remainder = text;
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if idx == 0 {
            let Some(after) = remainder.strip_prefix(part) else {
                return false;
            };
            remainder = after;
        } else if idx + 1 == parts.len() {
            return remainder.ends_with(part);
        } else if let Some(pos) = remainder.find(part) {
            remainder = &remainder[pos + part.len()..];
        } else {
            return false;
        }
    }
    true
}
