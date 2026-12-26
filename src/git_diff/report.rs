//! Text and JSON report formatters for `check-diff`.

use std::fmt::Write as _;

use super::{DiffReport, ExitStatus, Finding};

/// Maximum number of individual findings printed in `--format text` output.
pub const MAX_TEXT_FINDINGS: usize = 50;

/// Formats a [`DiffReport`] as human-readable text for `--format text`.
///
/// - Returns an empty string (`0` bytes) when the report is [`ExitStatus::Clean`].
/// - Otherwise emits up to [`MAX_TEXT_FINDINGS`] findings (ordered by category and sorted
///   within each category when constructed via [`DiffReport::from_buckets`]) with `path:line`
///   when present, an overflow summary line when truncated, and exactly one `help:` line per
///   triggered category.
#[must_use]
pub fn format_text_report(report: &DiffReport) -> String {
    if report.exit_status() == ExitStatus::Clean {
        return String::new();
    }

    let mut all: Vec<(&str, &Finding)> = Vec::with_capacity(
        report.hard_violations.len()
            + report.self_protection_changes.len()
            + report.protected_changes.len(),
    );
    for f in &report.hard_violations {
        all.push(("hard_fail", f));
    }
    for f in &report.self_protection_changes {
        all.push(("self_protection", f));
    }
    for f in &report.protected_changes {
        all.push(("protected", f));
    }

    let mut out = String::new();
    for (category, finding) in all.iter().take(MAX_TEXT_FINDINGS) {
        let loc = format_finding_location(finding);
        let _ = writeln!(
            out,
            "[{category}] {loc} ({}): {}",
            finding.rule, finding.message
        );
    }

    if all.len() > MAX_TEXT_FINDINGS {
        let hidden = all.len() - MAX_TEXT_FINDINGS;
        let _ = writeln!(
            out,
            "... and {hidden} more finding(s) (re-run with --format json for full report)"
        );
    }

    if !report.hard_violations.is_empty() {
        out.push_str("help: fix unconditional Class A violations or errors before proceeding.\n");
    }
    if !report.self_protection_changes.is_empty() {
        out.push_str(
            "help: self-protection changes (Level 1) require explicit human/CODEOWNERS review.\n",
        );
    }
    if !report.protected_changes.is_empty() {
        out.push_str(
            "help: protected config/manifest/security changes (Level 2) require review.\n",
        );
    }

    out
}

/// Formats a [`DiffReport`] as a single-line JSON object terminated with `\n`.
///
/// # Errors
///
/// Returns an error string if serialization fails.
pub fn format_json_report(report: &DiffReport) -> Result<String, String> {
    let mut json = serde_json::to_string(report)
        .map_err(|err| format!("failed to serialize check-diff JSON report: {err}"))?;
    json.push('\n');
    Ok(json)
}

fn format_finding_location(finding: &Finding) -> String {
    match (&finding.path, finding.line) {
        (Some(path), Some(line)) => format!("{path}:{line}"),
        (Some(path), None) => path.clone(),
        (None, _) => "<global>".to_owned(),
    }
}
