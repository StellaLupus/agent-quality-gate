//! Level 1 checks for protected environment variable overrides and unsets.

use crate::Decision;
use crate::policy::PolicyEngine;

use super::words::EvaluatedWord;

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

/// Checks shell builtins (`export`, `declare`, `typeset`, `local`, `readonly`, `unset`).
pub(super) fn check_env_builtin(
    cmd_name: &str,
    args: &[EvaluatedWord],
    engine: &PolicyEngine,
) -> Option<Decision> {
    match cmd_name {
        "export" | "declare" | "typeset" | "local" | "readonly" => {
            for arg in args {
                if arg.literal.starts_with('-') || arg.literal.starts_with('+') {
                    continue;
                }
                let raw_name = arg
                    .literal
                    .split_once('=')
                    .map_or(arg.literal.as_str(), |(lhs, _)| lhs);
                let name = raw_name.strip_suffix('+').unwrap_or(raw_name);
                let base_name = name.split_once('[').map_or(name, |(lhs, _)| lhs);
                let decision = check_env_var_name(base_name, engine);
                if decision.kind() == crate::DecisionKind::Deny {
                    return Some(decision);
                }
            }
            Some(Decision::allow())
        }
        "unset" => {
            for arg in args {
                if arg.literal.starts_with('-') {
                    continue;
                }
                let base_name = arg
                    .literal
                    .split_once('[')
                    .map_or(arg.literal.as_str(), |(lhs, _)| lhs);
                let decision = check_env_var_name(base_name, engine);
                if decision.kind() == crate::DecisionKind::Deny {
                    return Some(decision);
                }
            }
            Some(Decision::allow())
        }
        _ => None,
    }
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
