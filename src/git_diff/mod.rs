//! Offline Git diff and commit-message guard (`check-diff` and `check-commit-msg`).

pub mod batch;
mod classify;
pub mod commit_msg;
mod config_eval;
mod content;
mod entry;
mod eval;
pub mod plumbing;
mod policy_load;
pub mod report;
mod symlink;

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;

use serde::Serialize;

use crate::policy::GuardEnv;

pub(crate) use classify::{is_code_or_infra_path, should_skip_body_read};
pub use commit_msg::check_commit_msg_file;
pub use report::{MAX_TEXT_FINDINGS, format_json_report, format_text_report};

/// Selection mode for [`check_diff`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiffMode {
    /// Check both `HEAD -> index` and `HEAD -> working-tree` (including untracked files).
    WorkingTree,
    /// Check only `HEAD -> index` (`--staged`).
    Staged,
    /// Check `merge-base(<ref>, HEAD)..HEAD` (`--base <ref>`).
    Base(String),
}

/// Structural three-tier exit status for `check-diff`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitStatus {
    /// No findings (`exit 0`).
    Clean = 0,
    /// Unconditional Class A violation or fail-closed error (`exit 2`).
    HardFail = 2,
    /// Class B1 (`self_protection_changes`) or Class B2 (`protected_changes`) (`exit 3`).
    ReviewRequired = 3,
}

impl ExitStatus {
    /// Returns the canonical JSON status string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::HardFail => "hard_fail",
            Self::ReviewRequired => "review_required",
        }
    }

    /// Returns the process exit code (`0`, `2`, or `3`).
    #[must_use]
    pub const fn exit_code(self) -> i32 {
        self as i32
    }
}

/// A single structured finding reported by `check-diff`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Finding {
    pub path: Option<String>,
    pub line: Option<u32>,
    pub rule: String,
    pub message: String,
}

impl Finding {
    /// Creates a new [`Finding`].
    #[must_use]
    pub fn new(
        path: Option<String>,
        line: Option<u32>,
        rule: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            path,
            line,
            rule: rule.into(),
            message: message.into(),
        }
    }
}

/// Structured evaluation report returned by [`check_diff`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiffReport {
    pub status: &'static str,
    pub exit_code: i32,
    pub bootstrap_init: bool,
    pub hard_violations: Vec<Finding>,
    pub self_protection_changes: Vec<Finding>,
    pub protected_changes: Vec<Finding>,
}

impl DiffReport {
    /// Constructs a normalized [`DiffReport`] with deduplicated, sorted findings and
    /// computed [`ExitStatus`].
    #[must_use]
    pub fn from_buckets(
        bootstrap_init: bool,
        mut hard_violations: Vec<Finding>,
        mut self_protection_changes: Vec<Finding>,
        mut protected_changes: Vec<Finding>,
    ) -> Self {
        if bootstrap_init && self_protection_changes.is_empty() {
            self_protection_changes.push(Finding::new(
                Some(policy_load::CONFIG_REL_PATH.to_owned()),
                None,
                "bootstrap_init",
                "initial .quality-gate.json onboarding requires review (bootstrap_init)",
            ));
        }

        normalize_findings(&mut hard_violations);
        normalize_findings(&mut self_protection_changes);
        normalize_findings(&mut protected_changes);

        let status = if !hard_violations.is_empty() {
            ExitStatus::HardFail
        } else if bootstrap_init
            || !self_protection_changes.is_empty()
            || !protected_changes.is_empty()
        {
            ExitStatus::ReviewRequired
        } else {
            ExitStatus::Clean
        };

        Self {
            status: status.as_str(),
            exit_code: status.exit_code(),
            bootstrap_init,
            hard_violations,
            self_protection_changes,
            protected_changes,
        }
    }

    /// Constructs a single-finding fail-closed [`DiffReport`] (`HardFail`).
    #[must_use]
    pub fn hard_error(rule: impl Into<String>, message: impl Into<String>) -> Self {
        Self::from_buckets(
            false,
            vec![Finding::new(None, None, rule, message)],
            Vec::new(),
            Vec::new(),
        )
    }

    /// Returns the typed [`ExitStatus`] for this report.
    #[must_use]
    pub const fn exit_status(&self) -> ExitStatus {
        match self.exit_code {
            0 => ExitStatus::Clean,
            3 => ExitStatus::ReviewRequired,
            _ => ExitStatus::HardFail,
        }
    }
}

fn normalize_findings(findings: &mut Vec<Finding>) {
    findings.sort();
    findings.dedup();
}

/// Runs a diff evaluation inside `catch_unwind`, converting any panic into a
/// fail-closed `HardFail` [`DiffReport`] with rule `"internal_panic"`.
#[must_use]
pub fn run_diff_fail_closed<F>(operation: F) -> DiffReport
where
    F: FnOnce() -> DiffReport,
{
    catch_unwind(AssertUnwindSafe(operation)).unwrap_or_else(|_| {
        DiffReport::hard_error("internal_panic", "internal panic intercepted (fail-closed)")
    })
}

/// Evaluates Git repository changes strictly offline and fail-closed.
///
/// Does not require `$HOME` (`env.home_dirs` may be empty).
#[must_use]
pub fn check_diff(cwd: &Path, mode: &DiffMode, env: &GuardEnv) -> DiffReport {
    run_diff_fail_closed(|| eval::run_check_diff(cwd, mode, env))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_buckets_enforces_bootstrap_init_non_clean_invariant() {
        let report = DiffReport::from_buckets(true, Vec::new(), Vec::new(), Vec::new());
        assert_eq!(report.exit_status(), ExitStatus::ReviewRequired);
        assert_eq!(report.exit_code, 3);
        assert_eq!(report.status, "review_required");
        assert!(report.bootstrap_init);
        assert_eq!(report.self_protection_changes.len(), 1);
        assert_eq!(report.self_protection_changes[0].rule, "bootstrap_init");
        assert_eq!(
            report.self_protection_changes[0].path.as_deref(),
            Some(".quality-gate.json")
        );
    }
}
