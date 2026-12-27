//! Core fail-closed primitives for `quality-guard`.

pub mod audit;
pub mod clients;
pub mod decision;
pub mod git_diff;
pub mod guards;
pub mod policy;
pub mod proof;

use std::fmt::Write as _;
use std::panic::{AssertUnwindSafe, catch_unwind};

pub use decision::{Client, ClientCapabilities, Decision, DecisionKind};

/// Formats a [`Decision`] as a single-line JSON document for the Google Antigravity hook contract.
#[must_use]
pub fn format_agy_json(decision: &Decision) -> String {
    let degraded = decision.degrade_for(Client::Agy.capabilities());
    let kind = degraded.kind().as_str();
    match degraded.reason() {
        Some(reason) => {
            let escaped = escape_json_string(reason);
            format!("{{\"decision\":\"{kind}\",\"reason\":\"{escaped}\"}}\n")
        }
        None => format!("{{\"decision\":\"{kind}\"}}\n"),
    }
}

/// Evaluates raw stdin bytes from a hook invocation using fail-closed rules.
#[must_use]
pub fn evaluate_hook_payload(input: &[u8]) -> Decision {
    if input.is_empty() {
        return Decision::deny("empty hook input (fail-closed)");
    }
    let Ok(text) = std::str::from_utf8(input) else {
        return Decision::deny("hook input is not valid UTF-8 (fail-closed)");
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Decision::deny("empty hook input (fail-closed)");
    }
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return Decision::deny("invalid JSON hook input: expected object (fail-closed)");
    }
    Decision::deny("hook policy engine is not yet implemented (fail-closed)")
}

/// Runs a hook operation inside `catch_unwind`, converting any panic into a `Deny` decision.
pub fn run_fail_closed<F>(operation: F) -> Decision
where
    F: FnOnce() -> Decision,
{
    catch_unwind(AssertUnwindSafe(operation))
        .unwrap_or_else(|_| Decision::deny("internal panic intercepted (fail-closed)"))
}

pub(crate) fn escape_json_string(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c @ '\x00'..='\x1f' => {
                let code = u32::from(c);
                let _ = write!(out, "\\u{code:04x}");
            }
            c => out.push(c),
        }
    }
    out
}
