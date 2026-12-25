//! Level 1 checks for protected environment variable overrides and unsets.

use crate::guards::paths::strictest;
use crate::policy::PolicyEngine;
use crate::{Decision, DecisionKind};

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
) -> Option<Decision> {
    match cmd_name {
        "export" | "readonly" => Some(check_declare_like(args, false, engine)),
        "declare" | "typeset" | "local" => Some(check_declare_like(args, true, engine)),
        "unset" => Some(check_unset(args, engine)),
        "printf" => Some(check_printf(args, engine)),
        "read" => Some(check_read(args, engine)),
        "mapfile" | "readarray" => Some(check_mapfile(args, engine)),
        "let" => Some(check_let(args, engine)),
        _ => None,
    }
}

fn check_declare_like(
    args: &[EvaluatedWord],
    supports_nameref_and_int: bool,
    engine: &PolicyEngine,
) -> Decision {
    let mut has_nameref = false;
    let mut has_integer = false;
    let mut end_of_flags = false;
    let mut verdict = Decision::allow();

    for arg in args {
        let s = arg.literal.as_str();
        if !end_of_flags && s == "--" {
            end_of_flags = true;
            continue;
        }
        if !end_of_flags && (s.starts_with('-') || s.starts_with('+')) && s.len() > 1 {
            if supports_nameref_and_int && s.starts_with('-') {
                if s[1..].contains('n') {
                    has_nameref = true;
                }
                if s[1..].contains('i') {
                    has_integer = true;
                }
            }
            continue;
        }

        let (raw_lhs, rhs) = split_assignment_outside_brackets(s);
        let lhs_raw = raw_lhs.strip_suffix('+').unwrap_or(raw_lhs);
        verdict = strictest(verdict, check_var_target(lhs_raw, engine));

        if has_nameref {
            let nr_decision = match rhs {
                Some(target) if !arg.has_dynamic && !target.is_empty() => {
                    check_var_target(target, engine)
                }
                _ => {
                    Decision::deny("dynamic or unbound nameref declaration is denied (fail-closed)")
                }
            };
            verdict = strictest(verdict, nr_decision);
        }

        if has_integer && let Some(expr) = rhs {
            verdict = strictest(verdict, check_arithmetic_expr(expr, engine));
        }

        if let Some(val) = rhs
            && val.starts_with('(')
        {
            verdict = strictest(verdict, check_compound_array_subscripts(val, engine));
        }

        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    }
    verdict
}

fn check_unset(args: &[EvaluatedWord], engine: &PolicyEngine) -> Decision {
    let mut end_of_flags = false;
    for arg in args {
        let s = arg.literal.as_str();
        if !end_of_flags && s == "--" {
            end_of_flags = true;
            continue;
        }
        if !end_of_flags && s.starts_with('-') {
            continue;
        }
        let d = check_var_target(s, engine);
        if d.kind() == DecisionKind::Deny {
            return d;
        }
    }
    Decision::allow()
}

fn check_printf(args: &[EvaluatedWord], engine: &PolicyEngine) -> Decision {
    let mut i = 0;
    while i < args.len() {
        let s = args[i].literal.as_str();
        if s == "--" || !s.starts_with('-') || s == "-" {
            break;
        }
        if s == "-v" {
            if let Some(target) = args.get(i + 1) {
                let d = check_var_target(&target.literal, engine);
                if d.kind() == DecisionKind::Deny {
                    return d;
                }
            }
            i += 2;
            continue;
        }
        if let Some(inline_target) = s.strip_prefix("-v") {
            let d = check_var_target(inline_target, engine);
            if d.kind() == DecisionKind::Deny {
                return d;
            }
        }
        i += 1;
    }
    Decision::allow()
}

fn check_read(args: &[EvaluatedWord], engine: &PolicyEngine) -> Decision {
    let mut i = 0;
    let mut end_of_flags = false;
    while i < args.len() {
        let s = args[i].literal.as_str();
        if !end_of_flags && s == "--" {
            end_of_flags = true;
            i += 1;
            continue;
        }
        if !end_of_flags && s.starts_with('-') && s.len() > 1 {
            if let Some(decision) = inspect_read_flag(args, &mut i, engine)
                && decision.kind() == DecisionKind::Deny
            {
                return decision;
            }
            i += 1;
            continue;
        }
        let d = check_var_target(s, engine);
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
                    args.get(*i).map_or("", |w| w.literal.as_str())
                };
                return Some(check_var_target(target, engine));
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

fn check_mapfile(args: &[EvaluatedWord], engine: &PolicyEngine) -> Decision {
    let mut i = 0;
    let mut end_of_flags = false;
    while i < args.len() {
        let s = args[i].literal.as_str();
        if !end_of_flags && s == "--" {
            end_of_flags = true;
            i += 1;
            continue;
        }
        if !end_of_flags && s.starts_with('-') && s.len() > 1 {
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
        let d = check_var_target(s, engine);
        if d.kind() == DecisionKind::Deny {
            return d;
        }
        i += 1;
    }
    Decision::allow()
}

fn check_let(args: &[EvaluatedWord], engine: &PolicyEngine) -> Decision {
    let mut verdict = Decision::allow();
    for (idx, arg) in args.iter().enumerate() {
        if idx == 0 && arg.literal == "--" {
            continue;
        }
        verdict = strictest(verdict, check_arithmetic_expr(&arg.literal, engine));
        if verdict.kind() == DecisionKind::Deny {
            return verdict;
        }
    }
    verdict
}

fn check_compound_array_subscripts(rhs: &str, engine: &PolicyEngine) -> Decision {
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
                        verdict =
                            strictest(verdict, check_arithmetic_expr(&inner[start..i], engine));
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

fn check_var_target(raw: &str, engine: &PolicyEngine) -> Decision {
    let Some((base, rest)) = raw.split_once('[') else {
        return check_env_var_name(raw, engine);
    };
    let d = check_env_var_name(base, engine);
    if d.kind() == DecisionKind::Deny {
        return d;
    }
    let idx = rest.strip_suffix(']').unwrap_or(rest);
    check_arithmetic_expr(idx, engine)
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
