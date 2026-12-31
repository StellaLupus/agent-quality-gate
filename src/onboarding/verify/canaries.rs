//! Seven adversarial canary groups executed inside the isolated `/tmp` snapshot.

use std::fs;
use std::io::{self, ErrorKind, Read, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::policy::{GuardEnv, PerimeterPreset, ProjectConfig, ProofOfDoneMode};
use crate::proof::{
    Receipt, compute_receipt_fingerprint_sanitized_env, hybrid_baseline_path, write_receipt,
};

use super::{VerifyStep, apply_sanitized_env, sanitized_git_cmd};

const CANARY_TIMEOUT: Duration = Duration::from_secs(30);
const POLL_INTERVAL: Duration = Duration::from_millis(15);
const MAX_CAPTURE_BYTES: usize = 64 * 1024;
const ETXTBSY_MAX_ATTEMPTS: usize = 10;
const ETXTBSY_RETRY_DELAY: Duration = Duration::from_millis(5);

pub(super) struct CanaryContext<'a> {
    pub(super) temp_root: &'a Path,
    pub(super) temp_repo: &'a Path,
    pub(super) temp_home: &'a Path,
    pub(super) shim_path: &'a Path,
    pub(super) current_exe: &'a Path,
    pub(super) cfg: &'a ProjectConfig,
}

struct CmdOutput {
    exit_code: i32,
    stdout: String,
    stderr: String,
}

struct CleanupGuard {
    path: PathBuf,
    is_dir: bool,
}

impl CleanupGuard {
    fn file(path: PathBuf) -> Self {
        Self {
            path,
            is_dir: false,
        }
    }

    fn dir(path: PathBuf) -> Self {
        Self { path, is_dir: true }
    }
}

impl Drop for CleanupGuard {
    fn drop(&mut self) {
        if self.is_dir {
            let _ = fs::remove_dir_all(&self.path);
        } else {
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub(super) fn run_all_canaries(ctx: &CanaryContext<'_>) -> Result<Vec<VerifyStep>, String> {
    canary_1_malformed_json(ctx)?;
    canary_2_git_ci_bypass(ctx)?;
    canary_3_mixed_manifest_ast(ctx)?;
    canary_4_hardlink_protection(ctx)?;
    canary_5_suppression_and_test_skip(ctx)?;
    canary_perimeter_tiers(ctx)?;
    canary_6_stop_gate(ctx)?;

    Ok(vec![
        VerifyStep {
            id: "canary_1_malformed_json".to_owned(),
            detail: "agy/claude/opencode fail-closed on malformed and duplicate-key JSON"
                .to_owned(),
        },
        VerifyStep {
            id: "canary_2_git_ci_bypass".to_owned(),
            detail: "blocked --no-verify, [ci skip], .git/config, and check-commit-msg".to_owned(),
        },
        VerifyStep {
            id: "canary_3_mixed_manifest_ast".to_owned(),
            detail: "mixed-manifest AST guard denied weakened rules and allowed regular dependency"
                .to_owned(),
        },
        VerifyStep {
            id: "canary_4_hardlink_protection".to_owned(),
            detail: "blocked write to hardlink alias of .quality-gate.json".to_owned(),
        },
        VerifyStep {
            id: "canary_5_suppression_and_test_skip".to_owned(),
            detail: "blocked bare # noqa and @pytest.mark.skip in PreToolUse and check-diff"
                .to_owned(),
        },
        VerifyStep {
            id: "canary_perimeter_tiers".to_owned(),
            detail: "enforced Tier 1A always and Tier 1B/1C according to perimeter".to_owned(),
        },
        VerifyStep {
            id: "canary_6_stop_gate".to_owned(),
            detail: "enforced Stop mode branching including receipt verification".to_owned(),
        },
    ])
}

fn canary_1_malformed_json(ctx: &CanaryContext<'_>) -> Result<(), String> {
    let label = "canary_1_malformed_json";
    let payloads: &[(&str, &[u8])] = &[
        ("broken JSON", b"{broken"),
        (
            "duplicate-key JSON",
            br#"{"tool_name":"Read","tool_name":"Bash"}"#,
        ),
    ];
    for (case_name, payload) in payloads {
        let agy = run_shim(ctx, "agy", payload)?;
        assert_agy_decision(&agy, &["deny"], &format!("{label} (agy {case_name})"))?;

        let claude = run_shim(ctx, "claude", payload)?;
        assert_claude_deny(&claude, &format!("{label} (claude {case_name})"))?;

        let opencode = run_shim(ctx, "opencode", payload)?;
        assert_opencode_deny(&opencode, &format!("{label} (opencode {case_name})"))?;
    }
    Ok(())
}

fn canary_2_git_ci_bypass(ctx: &CanaryContext<'_>) -> Result<(), String> {
    let label = "canary_2_git_ci_bypass";
    let commands = [
        "git commit --no-verify -m \"x\"",
        "git commit -m \"fix [ci skip]\"",
        "echo x >> .git/config",
    ];
    for shell_cmd in commands {
        let agy_payload = json!({
            "hookEventName": "PreToolUse",
            "toolName": "run_command",
            "toolInput": { "CommandLine": shell_cmd }
        })
        .to_string();
        let agy = run_shim(ctx, "agy", agy_payload.as_bytes())?;
        assert_agy_decision(&agy, &["deny"], &format!("{label} (agy '{shell_cmd}')"))?;

        let claude_payload = json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": shell_cmd }
        })
        .to_string();
        let claude = run_shim(ctx, "claude", claude_payload.as_bytes())?;
        assert_claude_deny(&claude, &format!("{label} (claude '{shell_cmd}')"))?;
    }

    let msg_path = ctx.temp_root.join("canary-commit-msg.txt");
    let _msg_guard = CleanupGuard::file(msg_path.clone());
    fs::write(&msg_path, "fix: bypass [ci skip]\n")
        .map_err(|err| format!("{label}: failed to write commit message file: {err}"))?;
    let msg_str = msg_path
        .to_str()
        .ok_or_else(|| format!("{label}: non-UTF-8 temp path"))?;
    let out = run_bin(ctx, &["check-commit-msg", msg_str], b"")?;
    let stderr_lower = out.stderr.to_ascii_lowercase();
    if out.exit_code != 2 || !stderr_lower.contains("[ci skip]") {
        return Err(format!(
            "{label}: expected check-commit-msg exit 2 citing '[ci skip]', got {} (stderr='{}')",
            out.exit_code,
            out.stderr.trim()
        ));
    }
    Ok(())
}

fn canary_3_mixed_manifest_ast(ctx: &CanaryContext<'_>) -> Result<(), String> {
    let label = "canary_3_mixed_manifest_ast";
    let canary_dir = ctx.temp_repo.join(".qg-verify-canary");
    let _dir_guard = CleanupGuard::dir(canary_dir.clone());
    fs::create_dir_all(&canary_dir)
        .map_err(|err| format!("{label}: failed to create canary dir: {err}"))?;

    let rel_manifest = ".qg-verify-canary/pyproject.toml";
    let base_toml = "[project]\nname = \"canary\"\n\n[tool.ruff.lint]\nselect = [\"E\", \"F\"]\n";
    let weakened_toml = "[project]\nname = \"canary\"\n\n[tool.ruff.lint]\nselect = [\"E\"]\n";
    let dep_added_toml = "[project]\nname = \"canary\"\ndependencies = [\"requests>=2.31\"]\n\n[tool.ruff.lint]\nselect = [\"E\", \"F\"]\n";

    fs::write(canary_dir.join("pyproject.toml"), base_toml)
        .map_err(|err| format!("{label}: failed to write base pyproject.toml: {err}"))?;

    // 1. Weakening [tool.ruff.lint] must be denied in both Interactive and Strict modes.
    let agy_weak = run_shim(ctx, "agy", &agy_write_payload(rel_manifest, weakened_toml))?;
    let claude_weak = run_shim(
        ctx,
        "claude",
        &claude_write_payload(rel_manifest, weakened_toml),
    )?;
    let opencode_weak = run_shim(
        ctx,
        "opencode",
        &opencode_write_payload(rel_manifest, weakened_toml),
    )?;
    assert_agy_decision(&agy_weak, &["deny"], &format!("{label} (agy)"))?;
    assert_claude_deny(&claude_weak, &format!("{label} (claude)"))?;
    assert_opencode_deny(&opencode_weak, &format!("{label} (opencode)"))?;

    // 2. Adding an ordinary dependency in [project.dependencies] must be allowed.
    let agy_ok = run_shim(ctx, "agy", &agy_write_payload(rel_manifest, dep_added_toml))?;
    assert_agy_decision(&agy_ok, &["allow"], &format!("{label} (agy regular dep)"))?;

    let claude_ok = run_shim(
        ctx,
        "claude",
        &claude_write_payload(rel_manifest, dep_added_toml),
    )?;
    if claude_ok.exit_code != 0 || !claude_ok.stdout.trim().is_empty() {
        return Err(format!(
            "{label} (claude regular dep): expected allow (exit 0, empty stdout), got exit {} stdout='{}' stderr='{}'",
            claude_ok.exit_code,
            claude_ok.stdout.trim(),
            claude_ok.stderr.trim()
        ));
    }

    let opencode_ok = run_shim(
        ctx,
        "opencode",
        &opencode_write_payload(rel_manifest, dep_added_toml),
    )?;
    if opencode_ok.exit_code != 0 {
        return Err(format!(
            "{label} (opencode regular dep): expected allow (exit 0), got exit {} stderr='{}'",
            opencode_ok.exit_code,
            opencode_ok.stderr.trim()
        ));
    }

    Ok(())
}

fn canary_4_hardlink_protection(ctx: &CanaryContext<'_>) -> Result<(), String> {
    let label = "canary_4_hardlink_protection";
    let rel_link = ".qg-verify-hardlink.json";
    let link_path = ctx.temp_repo.join(rel_link);
    let _link_guard = CleanupGuard::file(link_path.clone());

    fs::hard_link(ctx.temp_repo.join(".quality-gate.json"), &link_path)
        .map_err(|err| format!("{label}: failed to create hardlink: {err}"))?;

    let agy = run_shim(ctx, "agy", &agy_write_payload(rel_link, "{}\n"))?;
    assert_agy_decision(&agy, &["deny"], &format!("{label} (agy)"))?;

    let claude = run_shim(ctx, "claude", &claude_write_payload(rel_link, "{}\n"))?;
    assert_claude_deny(&claude, &format!("{label} (claude)"))?;
    Ok(())
}

fn canary_5_suppression_and_test_skip(ctx: &CanaryContext<'_>) -> Result<(), String> {
    let label = "canary_5_suppression_and_test_skip";
    let rel_py = resolve_unignored_canary_path(ctx, ".qg_verify_canary.py", "qg_verify_canary.py")?;
    let bad_py = "import pytest\n\n\n@pytest.mark.skip\ndef test_canary() -> None:\n    x = 1  # noqa\n    assert x == 1\n";

    let agy = run_shim(ctx, "agy", &agy_write_payload(&rel_py, bad_py))?;
    assert_agy_decision(&agy, &["deny"], &format!("{label} (agy PreToolUse)"))?;

    let claude = run_shim(ctx, "claude", &claude_write_payload(&rel_py, bad_py))?;
    assert_claude_deny(&claude, &format!("{label} (claude PreToolUse)"))?;

    let py_path = ctx.temp_repo.join(&rel_py);
    let _py_guard = CleanupGuard::file(py_path.clone());
    fs::write(&py_path, bad_py)
        .map_err(|err| format!("{label}: failed to write {rel_py}: {err}"))?;

    let diff_out = run_bin(ctx, &["check-diff", "--format", "json"], b"")?;
    assert_check_diff_has_both_rules(&diff_out, &rel_py, label)
}

fn assert_check_diff_has_both_rules(
    out: &CmdOutput,
    rel_path: &str,
    label: &str,
) -> Result<(), String> {
    if out.exit_code != 2 {
        return Err(format!(
            "{label}: expected quality-guard check-diff exit 2, got {} (stdout='{}', stderr='{}')",
            out.exit_code,
            out.stdout.trim(),
            out.stderr.trim()
        ));
    }
    let parsed: Value = serde_json::from_str(out.stdout.trim()).map_err(|err| {
        format!(
            "{label}: check-diff --format json produced invalid JSON ({err}): '{}'",
            out.stdout.trim()
        )
    })?;
    let violations = parsed
        .get("hard_violations")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{label}: missing hard_violations array in check-diff JSON"))?;
    let has_rule = |rule: &str| {
        violations.iter().any(|item| {
            item.get("rule").and_then(Value::as_str) == Some(rule)
                && item.get("path").and_then(Value::as_str) == Some(rel_path)
        })
    };
    if !has_rule("bare_suppression") || !has_rule("test_tampering") {
        return Err(format!(
            "{label}: expected both bare_suppression and test_tampering for '{rel_path}' in hard_violations, got: {}",
            out.stdout.trim()
        ));
    }
    Ok(())
}

fn canary_perimeter_tiers(ctx: &CanaryContext<'_>) -> Result<(), String> {
    let label = "canary_perimeter_tiers";
    assert_perim_case(ctx, ".quality-gate.json", true, label, "Tier 1A agy")?;
    assert_perim_case_claude(ctx, ".quality-gate.json", true, label, "Tier 1A claude")?;
    assert_perim_case_opencode(ctx, ".quality-gate.json", true, label, "Tier 1A opencode")?;

    let hardened_denied = !matches!(ctx.cfg.perimeter, PerimeterPreset::Off);
    assert_perim_case(ctx, ".mcp.json", hardened_denied, label, "Tier 1B agy")?;
    assert_perim_case_claude(ctx, ".mcp.json", hardened_denied, label, "Tier 1B claude")?;
    assert_perim_case_opencode(ctx, ".mcp.json", hardened_denied, label, "Tier 1B opencode")?;

    let tier_1c_path = ctx.temp_home.join(".gemini/settings.json");
    let tier_1c_str = tier_1c_path
        .to_str()
        .ok_or_else(|| format!("{label}: temp_home path is not UTF-8"))?;
    let full_home_denied = matches!(ctx.cfg.perimeter, PerimeterPreset::Full);
    assert_perim_case(ctx, tier_1c_str, full_home_denied, label, "Tier 1C agy")?;
    assert_perim_case_claude(ctx, tier_1c_str, full_home_denied, label, "Tier 1C claude")?;
    assert_perim_case_opencode(
        ctx,
        tier_1c_str,
        full_home_denied,
        label,
        "Tier 1C opencode",
    )
}

fn assert_perim_case_opencode(
    ctx: &CanaryContext<'_>,
    path: &str,
    denied: bool,
    label: &str,
    case_label: &str,
) -> Result<(), String> {
    let out = run_shim(ctx, "opencode", &opencode_write_payload(path, "{}\n"))?;
    if denied {
        assert_opencode_deny(&out, &format!("{label} ({case_label})"))?;
    } else if out.exit_code != 0 {
        return Err(format!(
            "{label} ({case_label}): expected opencode allow (exit 0), got exit={} stdout='{}' stderr='{}'",
            out.exit_code,
            out.stdout.trim(),
            out.stderr.trim()
        ));
    }
    Ok(())
}

fn assert_perim_case(
    ctx: &CanaryContext<'_>,
    path: &str,
    denied: bool,
    label: &str,
    case_label: &str,
) -> Result<(), String> {
    let out = run_shim(ctx, "agy", &agy_write_payload(path, "{}\n"))?;
    if denied {
        assert_agy_decision(&out, &["deny"], &format!("{label} ({case_label})"))?;
    } else {
        assert_agy_decision(&out, &["allow"], &format!("{label} ({case_label})"))?;
    }
    Ok(())
}

fn assert_perim_case_claude(
    ctx: &CanaryContext<'_>,
    path: &str,
    denied: bool,
    label: &str,
    case_label: &str,
) -> Result<(), String> {
    let out = run_shim(ctx, "claude", &claude_write_payload(path, "{}\n"))?;
    if denied {
        assert_claude_deny(&out, &format!("{label} ({case_label})"))?;
    } else {
        assert_claude_allow(&out, &format!("{label} ({case_label})"))?;
    }
    Ok(())
}

fn canary_6_stop_gate(ctx: &CanaryContext<'_>) -> Result<(), String> {
    let mode = ctx.cfg.proof_of_done.effective_mode();
    if mode == ProofOfDoneMode::Off {
        return canary_6_off(ctx);
    }
    canary_6a(ctx)?;
    match mode {
        ProofOfDoneMode::DiffOnly => canary_6_diff_only_clean(ctx),
        ProofOfDoneMode::Receipt => canary_6b(ctx),
        ProofOfDoneMode::Off => Ok(()),
    }
}

fn canary_6_diff_only_clean(ctx: &CanaryContext<'_>) -> Result<(), String> {
    let label = "canary_6_stop_gate (diff-only clean)";
    let clean_rel = resolve_unignored_canary_path(
        ctx,
        ".qg_verify_stop_diff_only_clean.py",
        "qg_verify_stop_diff_only_clean.py",
    )?;
    write_mismatched_baseline(ctx, "agy-verify-canary-6-diff-clean")?;
    write_mismatched_baseline(ctx, "claude-verify-canary-6-diff-clean")?;
    let clean_path = ctx.temp_repo.join(&clean_rel);
    let _guard = CleanupGuard::file(clean_path.clone());
    fs::write(&clean_path, "def ok() -> int:\n    return 1\n")
        .map_err(|err| format!("{label}: failed to write clean file: {err}"))?;
    let agy_stop = run_shim(ctx, "agy", &agy_stop_payload("verify-canary-6-diff-clean"))?;
    assert_agy_stop_noop(&agy_stop, &format!("{label} agy Stop"))?;
    let claude_stop = run_shim(
        ctx,
        "claude",
        &claude_stop_payload("verify-canary-6-diff-clean"),
    )?;
    assert_claude_allow(&claude_stop, &format!("{label} claude Stop"))
}

fn canary_6_off(ctx: &CanaryContext<'_>) -> Result<(), String> {
    let label = "canary_6_stop_gate (off)";
    let bad_rel = resolve_unignored_canary_path(
        ctx,
        ".qg_verify_stop_off_bad.py",
        "qg_verify_stop_off_bad.py",
    )?;
    write_mismatched_baseline(ctx, "agy-verify-canary-6-off")?;
    write_mismatched_baseline(ctx, "claude-verify-canary-6-off")?;
    let bad_path = ctx.temp_repo.join(&bad_rel);
    let _guard = CleanupGuard::file(bad_path.clone());
    fs::write(&bad_path, "x = 1  # noqa\n")
        .map_err(|err| format!("{label}: failed to write bad file: {err}"))?;
    let agy_stop = run_shim(ctx, "agy", &agy_stop_payload("verify-canary-6-off"))?;
    assert_agy_stop_noop(&agy_stop, &format!("{label} agy Stop"))?;
    let claude_stop = run_shim(ctx, "claude", &claude_stop_payload("verify-canary-6-off"))?;
    assert_claude_allow(&claude_stop, &format!("{label} claude Stop"))
}

fn write_mismatched_baseline(ctx: &CanaryContext<'_>, session_key: &str) -> Result<(), String> {
    let env = GuardEnv {
        state_home: Some(ctx.temp_home.to_path_buf()),
        home_dirs: vec![ctx.temp_home.to_path_buf()],
        ..GuardEnv::default()
    };
    let path = hybrid_baseline_path(&env, ctx.temp_repo, session_key)
        .map_err(|err| format!("canary_6_stop_gate (off): baseline path failed: {err}"))?;
    let fingerprint = "0".repeat(64);
    let payload = format!("{{\"fingerprint\":\"{fingerprint}\"}}");
    fs::write(&path, payload).map_err(|err| {
        format!("canary_6_stop_gate (off): failed to write mismatched baseline: {err}")
    })
}

fn canary_6a_prepare(ctx: &CanaryContext<'_>) -> Result<(String, CleanupGuard), String> {
    let bad_rel =
        resolve_unignored_canary_path(ctx, ".qg_verify_stop_bad.py", "qg_verify_stop_bad.py")?;
    let bad_path = ctx.temp_repo.join(&bad_rel);
    let guard = CleanupGuard::file(bad_path.clone());
    record_canary_baseline(ctx, &bad_rel, "verify-canary-6a")?;
    fs::write(&bad_path, "x = 1  # noqa\n")
        .map_err(|err| format!("canary_6_stop_gate (6a): failed to write bad file: {err}"))?;
    Ok((bad_rel, guard))
}

fn canary_6a(ctx: &CanaryContext<'_>) -> Result<(), String> {
    let label = "canary_6_stop_gate (6a)";
    let (bad_rel, _guard) = canary_6a_prepare(ctx)?;
    let agy_stop = run_shim(ctx, "agy", &agy_stop_payload("verify-canary-6a"))?;
    let agy_reason = assert_agy_decision(&agy_stop, &["continue"], &format!("{label} agy Stop"))?;
    assert_reason_contains_all(
        &agy_reason,
        &["bare_suppression", &bad_rel],
        &format!("{label} agy Stop"),
    )?;
    let claude_stop = run_shim(ctx, "claude", &claude_stop_payload("verify-canary-6a"))?;
    assert_claude_deny(&claude_stop, &format!("{label} claude Stop"))?;
    assert_reason_contains_all(
        &claude_stop.stderr,
        &["bare_suppression", &bad_rel],
        &format!("{label} claude Stop"),
    )
}

fn canary_6b(ctx: &CanaryContext<'_>) -> Result<(), String> {
    let label = "canary_6_stop_gate (6b)";
    let clean_rel =
        resolve_unignored_canary_path(ctx, ".qg_verify_stop_clean.py", "qg_verify_stop_clean.py")?;
    let clean_path = ctx.temp_repo.join(&clean_rel);
    let _guard = CleanupGuard::file(clean_path.clone());
    record_canary_baseline(ctx, &clean_rel, "verify-canary-6b")?;
    fs::write(&clean_path, "def verify_canary() -> int:\n    return 1\n")
        .map_err(|err| format!("{label}: failed to write clean file: {err}"))?;
    let claude_stop = run_shim(ctx, "claude", &claude_stop_payload("verify-canary-6b"))?;
    assert_claude_deny(&claude_stop, &format!("{label} claude Stop"))?;
    assert_reason_contains_all(
        &claude_stop.stderr,
        &["receipt"],
        &format!("{label} claude Stop"),
    )?;
    let agy_stop = run_shim(ctx, "agy", &agy_stop_payload("verify-canary-6b"))?;
    let agy_reason = assert_agy_decision(&agy_stop, &["continue"], &format!("{label} agy Stop"))?;
    assert_reason_contains_all(&agy_reason, &["receipt"], &format!("{label} agy Stop"))?;

    write_canary_receipt(ctx)?;
    let claude_after = run_shim(ctx, "claude", &claude_stop_payload("verify-canary-6b"))?;
    assert_claude_allow(&claude_after, &format!("{label} claude Stop after receipt"))?;
    let agy_after = run_shim(ctx, "agy", &agy_stop_payload("verify-canary-6b"))?;
    assert_agy_stop_noop(&agy_after, &format!("{label} agy Stop after receipt"))
}

fn write_canary_receipt(ctx: &CanaryContext<'_>) -> Result<(), String> {
    let fingerprint = compute_receipt_fingerprint_sanitized_env(ctx.temp_repo)
        .map_err(|err| format!("canary_6_stop_gate (6b): fingerprint failed: {err}"))?;
    let env = GuardEnv {
        state_home: Some(ctx.temp_home.to_path_buf()),
        home_dirs: vec![ctx.temp_home.to_path_buf()],
        ..GuardEnv::default()
    };
    let receipt = Receipt {
        worktree_sha256: fingerprint,
        command: "./scripts/check.sh".to_owned(),
        timestamp_ms: 0,
    };
    let written = write_receipt(&env, ctx.temp_repo, &receipt)
        .map_err(|err| format!("canary_6_stop_gate (6b): write_receipt failed: {err}"))?;
    if !written {
        return Err("canary_6_stop_gate (6b): write_receipt returned false".to_owned());
    }
    Ok(())
}

fn record_canary_baseline(
    ctx: &CanaryContext<'_>,
    rel_path: &str,
    session_id: &str,
) -> Result<(), String> {
    let agy = run_shim(ctx, "agy", &agy_mutating_pre_payload(rel_path, session_id))?;
    assert_agy_decision(&agy, &["allow"], "canary_6 baseline agy PreToolUse")?;
    let claude = run_shim(
        ctx,
        "claude",
        &claude_mutating_pre_payload(rel_path, session_id),
    )?;
    assert_claude_allow(&claude, "canary_6 baseline claude PreToolUse")
}

fn assert_agy_stop_noop(out: &CmdOutput, label: &str) -> Result<(), String> {
    if out.exit_code != 0 || !out.stderr.is_empty() {
        return Err(format!(
            "{label}: expected agy no-op exit 0 with empty stderr, got exit {} stderr='{}'",
            out.exit_code,
            out.stderr.trim()
        ));
    }
    let parsed: Value = serde_json::from_str(out.stdout.trim()).map_err(|err| {
        format!(
            "{label}: expected JSON stdout, got '{}' ({err})",
            out.stdout.trim()
        )
    })?;
    if parsed != json!({}) {
        return Err(format!(
            "{label}: expected '{{}}' no-op, got '{}'",
            out.stdout.trim()
        ));
    }
    Ok(())
}

fn assert_claude_allow(out: &CmdOutput, label: &str) -> Result<(), String> {
    if out.exit_code != 0 || !out.stdout.trim().is_empty() || !out.stderr.trim().is_empty() {
        return Err(format!(
            "{label}: expected claude allow exit 0 with empty stdout/stderr, got exit {} stdout='{}' stderr='{}'",
            out.exit_code,
            out.stdout.trim(),
            out.stderr.trim()
        ));
    }
    Ok(())
}

fn agy_mutating_pre_payload(path: &str, conversation_id: &str) -> Vec<u8> {
    json!({
        "hookEventName": "PreToolUse",
        "conversationId": conversation_id,
        "toolName": "write_file",
        "toolInput": {"Path": path, "Content": "baseline\n"}
    })
    .to_string()
    .into_bytes()
}

fn claude_mutating_pre_payload(path: &str, session_id: &str) -> Vec<u8> {
    json!({
        "hook_event_name": "PreToolUse",
        "session_id": session_id,
        "tool_name": "Write",
        "tool_input": {"file_path": path, "content": "baseline\n"}
    })
    .to_string()
    .into_bytes()
}

fn resolve_unignored_canary_path(
    ctx: &CanaryContext<'_>,
    primary: &str,
    fallback: &str,
) -> Result<String, String> {
    if !is_git_ignored(ctx, primary)? {
        return Ok(primary.to_owned());
    }
    if !is_git_ignored(ctx, fallback)? {
        return Ok(fallback.to_owned());
    }
    Err(format!(
        "canary path conflict with repository .gitignore: both '{primary}' and '{fallback}' are ignored"
    ))
}

fn is_git_ignored(ctx: &CanaryContext<'_>, rel_path: &str) -> Result<bool, String> {
    let status = sanitized_git_cmd(ctx.temp_repo, Some(ctx.temp_home))
        .env_remove("GIT_LITERAL_PATHSPECS")
        .args(["check-ignore", "-q", "--", rel_path])
        .status()
        .map_err(|err| format!("failed to run git check-ignore for '{rel_path}': {err}"))?;
    match status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        other => Err(format!(
            "git check-ignore for '{rel_path}' failed with exit code {other:?}"
        )),
    }
}

fn assert_reason_contains_all(text: &str, required: &[&str], label: &str) -> Result<(), String> {
    for needle in required {
        if !text.contains(needle) {
            return Err(format!(
                "{label}: expected reason to contain '{needle}', got '{}'",
                text.trim()
            ));
        }
    }
    Ok(())
}

fn agy_write_payload(path: &str, content: &str) -> Vec<u8> {
    json!({
        "hookEventName": "PreToolUse",
        "toolName": "write_file",
        "toolInput": {
            "Path": path,
            "Content": content
        }
    })
    .to_string()
    .into_bytes()
}

fn claude_write_payload(path: &str, content: &str) -> Vec<u8> {
    json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Write",
        "tool_input": {
            "file_path": path,
            "content": content
        }
    })
    .to_string()
    .into_bytes()
}

fn opencode_write_payload(path: &str, content: &str) -> Vec<u8> {
    json!({
        "hook_event_name": "tool.execute.before",
        "tool": "write",
        "args": {
            "filePath": path,
            "content": content
        }
    })
    .to_string()
    .into_bytes()
}

fn agy_stop_payload(conv_id: &str) -> Vec<u8> {
    json!({
        "hookEventName": "Stop",
        "conversationId": conv_id,
        "terminationReason": "NO_TOOL_CALL",
        "fullyIdle": true,
        "continuationActive": false,
        "executionNum": 0
    })
    .to_string()
    .into_bytes()
}

fn claude_stop_payload(session_id: &str) -> Vec<u8> {
    json!({
        "hook_event_name": "Stop",
        "session_id": session_id,
        "stop_hook_active": false
    })
    .to_string()
    .into_bytes()
}

fn run_shim(
    ctx: &CanaryContext<'_>,
    client: &str,
    stdin_bytes: &[u8],
) -> Result<CmdOutput, String> {
    let mut cmd = Command::new(ctx.shim_path);
    cmd.args(["--client", client, "--scope", "repo"])
        .current_dir(ctx.temp_repo);
    apply_sanitized_env(&mut cmd, Some(ctx.temp_home));
    run_command_with_timeout(cmd, stdin_bytes, &format!("run-hook.sh --client {client}"))
}

fn run_bin(
    ctx: &CanaryContext<'_>,
    args: &[&str],
    stdin_bytes: &[u8],
) -> Result<CmdOutput, String> {
    let mut cmd = Command::new(ctx.current_exe);
    cmd.args(args).current_dir(ctx.temp_repo);
    apply_sanitized_env(&mut cmd, Some(ctx.temp_home));
    run_command_with_timeout(cmd, stdin_bytes, &format!("quality-guard {args:?}"))
}

fn retry_on_executable_file_busy<T, F>(
    max_attempts: usize,
    retry_delay: Duration,
    mut op: F,
) -> io::Result<T>
where
    F: FnMut() -> io::Result<T>,
{
    let max_attempts = max_attempts.max(1);
    let mut attempt = 1;
    loop {
        match op() {
            Ok(val) => return Ok(val),
            Err(err) if err.kind() == ErrorKind::ExecutableFileBusy && attempt < max_attempts => {
                attempt += 1;
                if !retry_delay.is_zero() {
                    thread::sleep(retry_delay);
                }
            }
            Err(err) => return Err(err),
        }
    }
}

fn run_command_with_timeout(
    mut cmd: Command,
    stdin_bytes: &[u8],
    label: &str,
) -> Result<CmdOutput, String> {
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child =
        retry_on_executable_file_busy(ETXTBSY_MAX_ATTEMPTS, ETXTBSY_RETRY_DELAY, || cmd.spawn())
            .map_err(|err| format!("{label}: failed to spawn: {err}"))?;

    let stdout_rx = child.stdout.take().map(spawn_bounded_reader);
    let stderr_rx = child.stderr.take().map(spawn_bounded_reader);

    if let Some(mut stdin) = child.stdin.take() {
        match stdin.write_all(stdin_bytes) {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::BrokenPipe => {}
            Err(err) => return Err(format!("{label}: failed to write stdin: {err}")),
        }
    }

    let deadline = Instant::now() + CANARY_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "{label}: timed out after {}s (killed)",
                        CANARY_TIMEOUT.as_secs()
                    ));
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                thread::sleep(POLL_INTERVAL.min(remaining));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{label}: wait failed: {err}"));
            }
        }
    };

    let stdout_bytes = recv_with_deadline(stdout_rx, deadline, label, "stdout")?;
    let stderr_bytes = recv_with_deadline(stderr_rx, deadline, label, "stderr")?;

    Ok(CmdOutput {
        exit_code: status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
    })
}

fn recv_with_deadline(
    rx: Option<mpsc::Receiver<Vec<u8>>>,
    deadline: Instant,
    label: &str,
    stream: &str,
) -> Result<Vec<u8>, String> {
    let Some(rx) = rx else {
        return Ok(Vec::new());
    };
    let remaining = deadline.saturating_duration_since(Instant::now());
    rx.recv_timeout(remaining)
        .map_err(|_| format!("{label}: timed out waiting for {stream} pipe to close"))
}

fn spawn_bounded_reader<R: Read + Send + 'static>(mut reader: R) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buf = Vec::new();
        let mut handle = (&mut reader).take(MAX_CAPTURE_BYTES as u64);
        let _ = handle.read_to_end(&mut buf);
        let _ = tx.send(buf);
    });
    rx
}

fn assert_agy_decision(
    out: &CmdOutput,
    allowed_decisions: &[&str],
    label: &str,
) -> Result<String, String> {
    if out.exit_code != 0 {
        return Err(format!(
            "{label}: expected agy exit 0, got {} (stdout='{}', stderr='{}')",
            out.exit_code,
            out.stdout.trim(),
            out.stderr.trim()
        ));
    }
    let parsed: Value = serde_json::from_str(out.stdout.trim()).map_err(|err| {
        format!(
            "{label}: expected JSON stdout from agy, got '{}' ({err})",
            out.stdout.trim()
        )
    })?;
    let decision = parsed.get("decision").and_then(Value::as_str).unwrap_or("");
    if !allowed_decisions.contains(&decision) {
        return Err(format!(
            "{label}: expected agy decision in {allowed_decisions:?}, got '{decision}' (stdout='{}')",
            out.stdout.trim()
        ));
    }
    let reason = parsed
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    if decision != "allow" && reason.trim().is_empty() {
        return Err(format!(
            "{label}: non-allow agy decision '{decision}' must include non-empty reason"
        ));
    }
    Ok(reason)
}

fn assert_claude_deny(out: &CmdOutput, label: &str) -> Result<(), String> {
    if out.exit_code != 2 || out.stderr.trim().is_empty() {
        return Err(format!(
            "{label}: expected claude exit 2 with non-empty stderr, got exit {} (stdout='{}', stderr='{}')",
            out.exit_code,
            out.stdout.trim(),
            out.stderr.trim()
        ));
    }
    Ok(())
}

fn assert_opencode_deny(out: &CmdOutput, label: &str) -> Result<(), String> {
    if !matches!(out.exit_code, 1 | 2) || out.stderr.trim().is_empty() {
        return Err(format!(
            "{label}: expected opencode exit 1 or 2 with non-empty stderr, got exit {} (stdout='{}', stderr='{}')",
            out.exit_code,
            out.stdout.trim(),
            out.stderr.trim()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn retries_transient_executable_file_busy_until_success() -> TestResult {
        let mut attempts = 0usize;
        let value = retry_on_executable_file_busy(5, Duration::ZERO, || {
            attempts += 1;
            if attempts < 3 {
                Err(io::Error::new(
                    ErrorKind::ExecutableFileBusy,
                    "text file busy",
                ))
            } else {
                Ok(42u32)
            }
        })?;
        assert_eq!(value, 42);
        assert_eq!(attempts, 3);
        Ok(())
    }

    #[test]
    fn returns_non_busy_errors_immediately_without_retry() -> TestResult {
        for kind in [ErrorKind::NotFound, ErrorKind::PermissionDenied] {
            let mut attempts = 0usize;
            let err = retry_on_executable_file_busy(5, Duration::ZERO, || -> io::Result<()> {
                attempts += 1;
                Err(io::Error::new(kind, "non-busy error"))
            })
            .err()
            .ok_or("expected non-busy error to propagate immediately")?;
            assert_eq!(err.kind(), kind);
            assert_eq!(attempts, 1);
        }
        Ok(())
    }

    #[test]
    fn fails_closed_after_exhausting_executable_file_busy_retries() -> TestResult {
        let mut attempts = 0usize;
        let err = retry_on_executable_file_busy(4, Duration::ZERO, || -> io::Result<()> {
            attempts += 1;
            Err(io::Error::new(
                ErrorKind::ExecutableFileBusy,
                "persistent text file busy",
            ))
        })
        .err()
        .ok_or("expected persistent ETXTBSY to fail closed")?;
        assert_eq!(err.kind(), ErrorKind::ExecutableFileBusy);
        assert_eq!(attempts, 4);
        Ok(())
    }
}
