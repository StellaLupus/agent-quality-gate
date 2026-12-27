//! Client hook adapters for Google Antigravity (`agy`), Claude Code (`claude`),
//! and `OpenCode` (`opencode`).

mod agy;
mod claude;
mod envelope;
mod eval;
pub(crate) mod mcp;
mod opencode;
mod patch;

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;

use crate::audit::{AuditEvent, current_timestamp_ms};
use crate::policy::{GuardEnv, Scope};
use crate::{Client, Decision, format_agy_json};

pub const EXIT_CLAUDE_DENY: u8 = 2;
pub const EXIT_OPENCODE_DENY: u8 = 1;

/// Structured audit metadata extracted during hook evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditMetadata {
    pub event: String,
    pub tool: Option<String>,
    pub target: Option<String>,
    pub decision: String,
    pub reason: Option<String>,
}

impl AuditMetadata {
    /// Converts this metadata into a timestamped [`AuditEvent`] ready for `audit.jsonl`.
    #[must_use]
    pub fn into_audit_event(self, client: Client, scope: Scope) -> AuditEvent {
        AuditEvent {
            timestamp_ms: current_timestamp_ms(),
            client: client_name(client).to_owned(),
            scope: scope_name(scope).to_owned(),
            event: self.event,
            tool: self.tool,
            target: self.target,
            decision: self.decision,
            reason: self.reason,
        }
    }
}

/// Wire-protocol response produced by a client hook adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookResponse {
    pub exit_code: u8,
    pub stdout: String,
    pub stderr: String,
    pub audit: AuditMetadata,
}

/// Evaluates a hook payload from `stdin_bytes` for the specified `client` and `scope`.
#[must_use]
pub fn handle_hook(
    client: Client,
    scope: Scope,
    stdin_bytes: &[u8],
    process_cwd: &Path,
    env: &GuardEnv,
) -> HookResponse {
    match client {
        Client::Agy => agy::handle_agy(scope, stdin_bytes, process_cwd, env),
        Client::Claude => claude::handle_claude(scope, stdin_bytes, process_cwd, env),
        Client::OpenCode => opencode::handle_opencode(scope, stdin_bytes, process_cwd, env),
    }
}

/// Evaluates a hook payload inside `catch_unwind`, converting any panic into a
/// fail-closed [`HookResponse`] in the client's wire protocol.
#[must_use]
pub fn handle_hook_fail_closed(
    client: Client,
    scope: Scope,
    stdin_bytes: &[u8],
    process_cwd: &Path,
    env: &GuardEnv,
) -> HookResponse {
    catch_unwind(AssertUnwindSafe(|| {
        handle_hook(client, scope, stdin_bytes, process_cwd, env)
    }))
    .unwrap_or_else(|_| {
        fail_closed_response(
            client,
            "internal",
            "internal panic intercepted (fail-closed)",
        )
    })
}

/// Builds a fail-closed protocol response for `client` with the given error reason.
#[must_use]
pub fn fail_closed_response(client: Client, event: &str, reason: &str) -> HookResponse {
    let decision = Decision::deny(reason);
    let reason_str = decision
        .reason()
        .unwrap_or("denied by policy (fail-closed)")
        .to_owned();
    let audit = AuditMetadata {
        event: event.to_owned(),
        tool: None,
        target: None,
        decision: "deny".to_owned(),
        reason: Some(reason_str.clone()),
    };
    match client {
        Client::Agy => HookResponse {
            exit_code: 0,
            stdout: format_agy_json(&decision),
            stderr: String::new(),
            audit,
        },
        Client::Claude => HookResponse {
            exit_code: EXIT_CLAUDE_DENY,
            stdout: String::new(),
            stderr: format!("{reason_str}\n"),
            audit,
        },
        Client::OpenCode => HookResponse {
            exit_code: EXIT_OPENCODE_DENY,
            stdout: String::new(),
            stderr: format!("{reason_str}\n"),
            audit,
        },
    }
}

pub(crate) const fn client_name(client: Client) -> &'static str {
    match client {
        Client::Agy => "agy",
        Client::Claude => "claude",
        Client::OpenCode => "opencode",
    }
}

pub(crate) const fn scope_name(scope: Scope) -> &'static str {
    match scope {
        Scope::Repo => "repo",
        Scope::Global => "global",
    }
}
