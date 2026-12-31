//! Integration tests for `quality-guard doctor [--json]` (offline, read-only diagnostics).

mod common;

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use common::TempDir;
use quality_guard::onboarding::doctor::{
    DoctorCheck, DoctorOptions, DoctorReport, DoctorStatus, doctor_with_options,
    format_doctor_json, format_doctor_text,
};
use quality_guard::onboarding::init::{InitOptions, init_repo};
use serde_json::Value;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const EXPECTED_CHECK_IDS: [&str; 8] = [
    "binary",
    "config",
    "shim",
    "codeowners",
    "claude_managed_flags",
    "client_hooks",
    "git_hooks",
    "workspace_trust",
];

fn run_git(repo: &Path, args: &[&str]) -> TestResult {
    let out = Command::new("git")
        .args(args)
        .current_dir(repo)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()?;
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

fn init_git_repo(dir: &Path) -> TestResult {
    fs::create_dir_all(dir)?;
    run_git(dir, &["init", "-q", "-b", "main"])?;
    run_git(dir, &["config", "user.name", "Test"])?;
    run_git(dir, &["config", "user.email", "test@example.com"])?;
    Ok(())
}

fn write_executable(path: &Path, content: &str, mode: u32) -> TestResult {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, content)?;
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}

fn setup_healthy_repo(
    tmp: &TempDir,
) -> Result<(PathBuf, DoctorOptions), Box<dyn std::error::Error>> {
    let repo = tmp.path().join("repo");
    init_git_repo(&repo)?;
    // Add a real (non-placeholder) check.sh before init so init preserves it.
    write_executable(
        &repo.join("scripts/check.sh"),
        "#!/usr/bin/env bash\nset -euo pipefail\nexit 0\n",
        0o755,
    )?;

    let init_opts = InitOptions {
        clients: Some("agy,claude,opencode".to_owned()),
        codeowners: Some("@org/team".to_owned()),
        ..InitOptions::default()
    };
    init_repo(&repo, &init_opts)?;

    // Hermetic root-like binary fixture: parent 0755, file 0755, effective_uid != owner uid.
    let bin_dir = tmp.path().join("sysbin");
    fs::create_dir_all(&bin_dir)?;
    #[cfg(unix)]
    fs::set_permissions(&bin_dir, fs::Permissions::from_mode(0o755))?;
    let fake_exe = bin_dir.join("quality-guard");
    write_executable(
        &fake_exe,
        &format!(
            "#!/bin/sh\nprintf 'quality-guard {}\\n'\n",
            env!("CARGO_PKG_VERSION")
        ),
        0o755,
    )?;

    let home = tmp.path().join("home");
    fs::create_dir_all(&home)?;

    #[cfg(unix)]
    let other_non_root_uid = {
        let owner_uid = fs::metadata(&fake_exe)?.uid();
        if owner_uid == 1000 { 2000 } else { 1000 }
    };
    #[cfg(not(unix))]
    let other_non_root_uid = 1000;

    let opts = DoctorOptions {
        current_exe: Some(fake_exe.clone()),
        usr_local_bin: Some(fake_exe),
        home_dir: Some(home),
        claude_managed_paths: Some(Vec::new()),
        effective_uid: Some(other_non_root_uid),
    };
    Ok((repo, opts))
}

fn find_check<'a>(report: &'a DoctorReport, id: &str) -> Result<&'a DoctorCheck, String> {
    report
        .checks
        .iter()
        .find(|c| c.id == id)
        .ok_or_else(|| format!("missing check id '{id}' in report"))
}

fn set_proof_mode(repo: &Path, mode: &str) -> TestResult {
    let path = repo.join(".quality-gate.json");
    let mut val: Value = serde_json::from_str(&fs::read_to_string(&path)?)?;
    let proof = val
        .get_mut("proof_of_done")
        .and_then(Value::as_object_mut)
        .ok_or("missing proof_of_done")?;
    proof.remove("require_fresh_check");
    proof.remove("run_check_in_stop_hook");
    proof.insert("mode".to_owned(), Value::String(mode.to_owned()));
    fs::write(&path, serde_json::to_string_pretty(&val)? + "\n")?;
    Ok(())
}

fn run_doctor_cli(cwd: &Path, args: &[&str]) -> Result<Output, Box<dyn std::error::Error>> {
    Ok(Command::new(env!("CARGO_BIN_EXE_quality-guard"))
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()?)
}

#[test]
fn doctor_outside_git_fails_closed_for_text_and_json() -> TestResult {
    let tmp = TempDir::new("doctor-outside-git")?;
    let non_git = tmp.path().join("not-a-repo");
    fs::create_dir_all(&non_git)?;

    let text_out = run_doctor_cli(&non_git, &["doctor"])?;
    assert_eq!(text_out.status.code(), Some(2));
    assert!(
        text_out.stdout.is_empty(),
        "text doctor outside git must keep stdout empty"
    );
    assert!(
        !String::from_utf8_lossy(&text_out.stderr).trim().is_empty(),
        "text doctor outside git must report error to stderr"
    );

    let json_out = run_doctor_cli(&non_git, &["doctor", "--json"])?;
    assert_eq!(json_out.status.code(), Some(2));
    assert!(
        json_out.stderr.is_empty(),
        "json doctor outside git must keep stderr empty"
    );
    let parsed: Value = serde_json::from_slice(&json_out.stdout)?;
    assert_eq!(parsed["status"], "error");
    assert_eq!(parsed["exit_code"], 2);
    assert!(
        parsed["error"]
            .as_str()
            .is_some_and(|msg| !msg.trim().is_empty())
    );
    Ok(())
}

#[test]
fn doctor_returns_clean_ok_on_fully_configured_repo_with_root_like_binary() -> TestResult {
    let tmp = TempDir::new("doctor-clean-ok")?;
    let (repo, opts) = setup_healthy_repo(&tmp)?;

    let report = doctor_with_options(&repo, &opts)?;
    assert_eq!(
        report.status,
        DoctorStatus::Ok,
        "expected clean ok, got checks: {:#?}",
        report.checks
    );
    assert_eq!(report.exit_code, 0);

    let ids: Vec<&str> = report.checks.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(ids, EXPECTED_CHECK_IDS);

    let trust = find_check(&report, "workspace_trust")?;
    assert_eq!(trust.status, DoctorStatus::Ok);
    assert_ne!(trust.message.trim(), "");

    let json_str = format_doctor_json(&report)?;
    assert!(json_str.ends_with('\n'));
    let val: Value = serde_json::from_str(&json_str)?;
    assert_eq!(val["status"], "ok");
    assert_eq!(val["exit_code"], 0);
    assert_eq!(val["checks"].as_array().map(Vec::len), Some(8));

    let text = format_doctor_text(&report);
    assert!(text.contains("binary"));
    assert!(text.contains("workspace_trust"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn doctor_binary_check_warns_on_owner_and_writable_parent() -> TestResult {
    let tmp = TempDir::new("doctor-binary-perms")?;
    let (repo, base_opts) = setup_healthy_repo(&tmp)?;

    // 1. Owned by current non-root UID -> warn
    let owner_uid = fs::metadata(base_opts.current_exe.as_ref().ok_or("exe")?)?.uid();
    let mut own_opts = base_opts.clone();
    own_opts.effective_uid = Some(owner_uid);
    let own_report = doctor_with_options(&repo, &own_opts)?;
    assert_eq!(own_report.status, DoctorStatus::Warn);
    assert_eq!(own_report.exit_code, 0);
    assert_eq!(
        find_check(&own_report, "binary")?.status,
        DoctorStatus::Warn
    );

    // 2. Binary with 0555 inside ~/.local/bin owned/writable by current non-root UID -> warn
    let local_bin_dir = tmp.path().join("home/.local/bin");
    fs::create_dir_all(&local_bin_dir)?;
    fs::set_permissions(&local_bin_dir, fs::Permissions::from_mode(0o755))?;
    let local_bin = local_bin_dir.join("quality-guard");
    write_executable(
        &local_bin,
        &format!(
            "#!/bin/sh\nprintf 'quality-guard {}\\n'\n",
            env!("CARGO_PKG_VERSION")
        ),
        0o555,
    )?;
    let mut local_opts = base_opts;
    local_opts.current_exe = Some(local_bin);
    local_opts.usr_local_bin = Some(tmp.path().join("missing/quality-guard"));
    local_opts.effective_uid = Some(owner_uid);
    let local_report = doctor_with_options(&repo, &local_opts)?;
    assert_eq!(
        find_check(&local_report, "binary")?.status,
        DoctorStatus::Warn
    );
    fs::set_permissions(
        local_bin_dir.join("quality-guard"),
        fs::Permissions::from_mode(0o755),
    )?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn doctor_binary_check_handles_usr_local_shadowing() -> TestResult {
    let tmp = TempDir::new("doctor-binary-shadow")?;
    let (repo, base_opts) = setup_healthy_repo(&tmp)?;

    // 1. Compatible (same version) different /usr/local/bin/quality-guard -> warn
    let shadow_same = tmp.path().join("shadow_same/quality-guard");
    write_executable(
        &shadow_same,
        &format!(
            "#!/bin/sh\nprintf 'quality-guard {}\\n'\n",
            env!("CARGO_PKG_VERSION")
        ),
        0o755,
    )?;
    let mut same_opts = base_opts.clone();
    same_opts.usr_local_bin = Some(shadow_same);
    let same_report = doctor_with_options(&repo, &same_opts)?;
    assert_eq!(same_report.status, DoctorStatus::Warn);
    assert_eq!(same_report.exit_code, 0);
    assert_eq!(
        find_check(&same_report, "binary")?.status,
        DoctorStatus::Warn
    );

    // 2. Outdated (0.1.0) /usr/local/bin/quality-guard -> fail (exit_code 2)
    let shadow_old = tmp.path().join("shadow_old/quality-guard");
    write_executable(
        &shadow_old,
        "#!/bin/sh\nprintf 'quality-guard 0.1.0\\n'\n",
        0o755,
    )?;
    let mut old_opts = base_opts.clone();
    old_opts.usr_local_bin = Some(shadow_old);
    let old_report = doctor_with_options(&repo, &old_opts)?;
    assert_eq!(old_report.status, DoctorStatus::Fail);
    assert_eq!(old_report.exit_code, 2);
    assert_eq!(
        find_check(&old_report, "binary")?.status,
        DoctorStatus::Fail
    );

    // 3. Broken /usr/local/bin/quality-guard (invalid output) -> fail (exit_code 2)
    let shadow_broken = tmp.path().join("shadow_broken/quality-guard");
    write_executable(&shadow_broken, "#!/bin/sh\nprintf 'garbage\\n'\n", 0o755)?;
    let mut broken_opts = base_opts;
    broken_opts.usr_local_bin = Some(shadow_broken);
    let broken_report = doctor_with_options(&repo, &broken_opts)?;
    assert_eq!(broken_report.status, DoctorStatus::Fail);
    assert_eq!(broken_report.exit_code, 2);
    assert_eq!(
        find_check(&broken_report, "binary")?.status,
        DoctorStatus::Fail
    );
    Ok(())
}

#[test]
fn doctor_config_check_warns_on_placeholder_and_fails_on_invalid_or_missing_check_sh() -> TestResult
{
    // Empty repo initialized by `init` gets placeholder scripts/check.sh -> config warn
    let tmp_empty = TempDir::new("doctor-config-placeholder")?;
    let empty_repo = tmp_empty.path().join("empty_repo");
    init_git_repo(&empty_repo)?;
    init_repo(
        &empty_repo,
        &InitOptions {
            codeowners: Some("@org/team".to_owned()),
            ..InitOptions::default()
        },
    )?;

    let (_, mut opts) = setup_healthy_repo(&tmp_empty)?;
    // Reuse hermetic binary options against empty_repo
    let placeholder_report = doctor_with_options(&empty_repo, &opts)?;
    assert_eq!(
        find_check(&placeholder_report, "config")?.status,
        DoctorStatus::Warn
    );
    assert_eq!(placeholder_report.status, DoctorStatus::Warn);
    assert_eq!(placeholder_report.exit_code, 0);

    // Missing scripts/check.sh -> config fail
    fs::remove_file(empty_repo.join("scripts/check.sh"))?;
    let missing_script = doctor_with_options(&empty_repo, &opts)?;
    assert_eq!(
        find_check(&missing_script, "config")?.status,
        DoctorStatus::Fail
    );
    assert_eq!(missing_script.exit_code, 2);

    // min_engine_version higher than binary -> config fail
    let high_ver = r#"{
  "schema_version": 1,
  "min_engine_version": "99.0.0"
}
"#;
    fs::write(empty_repo.join(".quality-gate.json"), high_ver)?;
    let high_ver_report = doctor_with_options(&empty_repo, &opts)?;
    assert_eq!(
        find_check(&high_ver_report, "config")?.status,
        DoctorStatus::Fail
    );
    assert_eq!(high_ver_report.exit_code, 2);

    // Malformed JSON -> config fail
    fs::write(empty_repo.join(".quality-gate.json"), "{broken")?;
    opts.claude_managed_paths = Some(Vec::new());
    let broken_report = doctor_with_options(&empty_repo, &opts)?;
    assert_eq!(
        find_check(&broken_report, "config")?.status,
        DoctorStatus::Fail
    );
    Ok(())
}

#[test]
fn doctor_shim_check_enforces_template_and_posix_ast_audit() -> TestResult {
    let tmp = TempDir::new("doctor-shim-rules")?;
    let (repo, opts) = setup_healthy_repo(&tmp)?;

    // Valid custom POSIX shim -> warn
    write_executable(
        &repo.join(".quality-gate/run-hook.sh"),
        "#!/bin/sh\nset -eu\nexec /usr/local/bin/quality-guard hook \"$@\"\n",
        0o755,
    )?;
    let custom_report = doctor_with_options(&repo, &opts)?;
    assert_eq!(
        find_check(&custom_report, "shim")?.status,
        DoctorStatus::Warn
    );
    assert_eq!(custom_report.exit_code, 0);

    // Shim with network command (curl) -> fail
    write_executable(
        &repo.join(".quality-gate/run-hook.sh"),
        "#!/bin/sh\ncurl https://example.com\n",
        0o755,
    )?;
    let curl_report = doctor_with_options(&repo, &opts)?;
    assert_eq!(find_check(&curl_report, "shim")?.status, DoctorStatus::Fail);
    assert_eq!(curl_report.exit_code, 2);

    // Shim with bashism (local) -> fail
    write_executable(
        &repo.join(".quality-gate/run-hook.sh"),
        "#!/bin/sh\nf() { local x=1; echo \"$x\"; }\nf\n",
        0o755,
    )?;
    let bashism_report = doctor_with_options(&repo, &opts)?;
    assert_eq!(
        find_check(&bashism_report, "shim")?.status,
        DoctorStatus::Fail
    );
    assert_eq!(bashism_report.exit_code, 2);
    Ok(())
}

#[test]
fn doctor_codeowners_warns_on_placeholder_and_passes_with_real_owner() -> TestResult {
    let tmp = TempDir::new("doctor-codeowners")?;
    let (repo, opts) = setup_healthy_repo(&tmp)?;

    assert_eq!(
        find_check(&doctor_with_options(&repo, &opts)?, "codeowners")?.status,
        DoctorStatus::Ok
    );

    fs::write(
        repo.join(".github/CODEOWNERS"),
        "# BEGIN quality-gate\n/.quality-gate.json @CHANGE-ME-OWNER\n# END quality-gate\n",
    )?;
    let report = doctor_with_options(&repo, &opts)?;
    assert_eq!(
        find_check(&report, "codeowners")?.status,
        DoctorStatus::Warn
    );
    assert_eq!(report.exit_code, 0);
    Ok(())
}

#[test]
fn doctor_claude_managed_flags_fails_with_claude_hooks_and_warns_without() -> TestResult {
    let tmp = TempDir::new("doctor-claude-managed")?;
    let (repo, mut opts) = setup_healthy_repo(&tmp)?;

    let managed = tmp.path().join("etc/claude-code/managed-settings.json");
    if let Some(parent) = managed.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&managed, r#"{"allowManagedHooksOnly": true}"#)?;
    opts.claude_managed_paths = Some(vec![managed.clone()]);

    // With .claude/settings.json present -> fail
    let fail_report = doctor_with_options(&repo, &opts)?;
    assert_eq!(
        find_check(&fail_report, "claude_managed_flags")?.status,
        DoctorStatus::Fail
    );
    assert_eq!(fail_report.exit_code, 2);

    // Without .claude/settings.json -> warn
    fs::remove_file(repo.join(".claude/settings.json"))?;
    let warn_report = doctor_with_options(&repo, &opts)?;
    assert_eq!(
        find_check(&warn_report, "claude_managed_flags")?.status,
        DoctorStatus::Warn
    );
    assert_eq!(warn_report.exit_code, 0);

    // disableAllHooks: true with .claude/settings.json -> fail
    fs::write(&managed, r#"{"disableAllHooks": true}"#)?;
    fs::write(
        repo.join(".claude/settings.json"),
        r#"{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"./.quality-gate/run-hook.sh --client claude --scope repo","timeout":15}]}],"Stop":[{"hooks":[{"type":"command","command":"./.quality-gate/run-hook.sh --client claude --scope repo","timeout":135}]}]}}"#,
    )?;
    let disable_report = doctor_with_options(&repo, &opts)?;
    assert_eq!(
        find_check(&disable_report, "claude_managed_flags")?.status,
        DoctorStatus::Fail
    );
    assert_eq!(disable_report.exit_code, 2);
    Ok(())
}

#[test]
fn doctor_client_hooks_rejects_broken_agy_schema_paths_and_low_stop_timeout() -> TestResult {
    let tmp = TempDir::new("doctor-client-hooks")?;
    let (repo, opts) = setup_healthy_repo(&tmp)?;
    set_proof_mode(&repo, "diff-only")?;
    let agy_path = repo.join(".agents/hooks.json");

    // 1. Missing "quality-gate" group -> fail
    fs::write(&agy_path, r#"{"other": {}}"#)?;
    assert_eq!(
        find_check(&doctor_with_options(&repo, &opts)?, "client_hooks")?.status,
        DoctorStatus::Fail
    );

    // 2. Broken relative path ./.quality-gate/run-hook.sh instead of ../.quality-gate/run-hook.sh -> fail
    fs::write(
        &agy_path,
        r#"{
  "quality-gate": {
    "PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "./.quality-gate/run-hook.sh --client agy --scope repo", "timeout": 15}]}],
    "Stop": [{"type": "command", "command": "../.quality-gate/run-hook.sh --client agy --scope repo", "timeout": 135}]
  }
}"#,
    )?;
    assert_eq!(
        find_check(&doctor_with_options(&repo, &opts)?, "client_hooks")?.status,
        DoctorStatus::Fail
    );

    // 3. Erroneous top-level "hooks" referencing run-hook.sh -> fail
    fs::write(
        &agy_path,
        r#"{
  "hooks": {
    "PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "../.quality-gate/run-hook.sh --client agy --scope repo", "timeout": 15}]}]
  },
  "quality-gate": {
    "PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "../.quality-gate/run-hook.sh --client agy --scope repo", "timeout": 15}]}],
    "Stop": [{"type": "command", "command": "../.quality-gate/run-hook.sh --client agy --scope repo", "timeout": 135}]
  }
}"#,
    )?;
    assert_eq!(
        find_check(&doctor_with_options(&repo, &opts)?, "client_hooks")?.status,
        DoctorStatus::Fail
    );

    // 4. Stop timeout <= 120 (120, 60, or omitted) -> fail
    for stop_entry in [
        r#"{"type": "command", "command": "../.quality-gate/run-hook.sh --client agy --scope repo", "timeout": 120}"#,
        r#"{"type": "command", "command": "../.quality-gate/run-hook.sh --client agy --scope repo", "timeout": 60}"#,
        r#"{"type": "command", "command": "../.quality-gate/run-hook.sh --client agy --scope repo"}"#,
    ] {
        fs::write(
            &agy_path,
            format!(
                r#"{{
  "quality-gate": {{
    "PreToolUse": [{{"matcher": "*", "hooks": [{{"type": "command", "command": "../.quality-gate/run-hook.sh --client agy --scope repo", "timeout": 15}}]}}],
    "Stop": [{stop_entry}]
  }}
}}"#
            ),
        )?;
        let rep = doctor_with_options(&repo, &opts)?;
        assert_eq!(
            find_check(&rep, "client_hooks")?.status,
            DoctorStatus::Fail,
            "Stop entry `{stop_entry}` must fail client_hooks check"
        );
        assert_eq!(rep.exit_code, 2);
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn doctor_git_hooks_and_cli_json_exit_codes() -> TestResult {
    let tmp = TempDir::new("doctor-git-hooks-cli")?;
    let (repo, opts) = setup_healthy_repo(&tmp)?;

    assert_eq!(
        find_check(&doctor_with_options(&repo, &opts)?, "git_hooks")?.status,
        DoctorStatus::Ok
    );

    // Symlink in .githooks/pre-commit -> fail
    fs::remove_file(repo.join(".githooks/pre-commit"))?;
    symlink("/bin/true", repo.join(".githooks/pre-commit"))?;
    let sym_report = doctor_with_options(&repo, &opts)?;
    assert_eq!(
        find_check(&sym_report, "git_hooks")?.status,
        DoctorStatus::Fail
    );
    assert_eq!(sym_report.exit_code, 2);

    // CLI doctor --json on broken repo -> exit 2, valid JSON on stdout, empty stderr
    let cli_fail = run_doctor_cli(&repo, &["doctor", "--json"])?;
    assert_eq!(cli_fail.status.code(), Some(2));
    assert_eq!(cli_fail.stderr, b"");
    let parsed: Value = serde_json::from_slice(&cli_fail.stdout)?;
    assert_eq!(parsed["status"], "fail");
    assert_eq!(parsed["exit_code"], 2);
    assert_eq!(parsed["checks"].as_array().map(Vec::len), Some(8));

    // CLI doctor text mode on broken repo -> exit 2, non-empty stdout, empty stderr
    let cli_text = run_doctor_cli(&repo, &["doctor"])?;
    assert_eq!(cli_text.status.code(), Some(2));
    assert_eq!(cli_text.stderr, b"");
    let text = String::from_utf8_lossy(&cli_text.stdout);
    assert!(text.contains("git_hooks"));
    Ok(())
}

#[test]
fn doctor_client_hooks_rejects_spoofed_commands_wrong_type_client_and_claude_parent_path()
-> TestResult {
    let tmp = TempDir::new("doctor-f1-regression")?;
    let (repo, opts) = setup_healthy_repo(&tmp)?;
    let agy_path = repo.join(".agents/hooks.json");
    let claude_path = repo.join(".claude/settings.json");
    let valid_agy = fs::read_to_string(&agy_path)?;

    // Antigravity spoofed / broken cases -> all must fail
    let bad_agy_cases = [
        r#"{"quality-gate":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"../../.quality-gate/run-hook.sh --client agy --scope repo","timeout":15}]}],"Stop":[{"type":"command","command":"../.quality-gate/run-hook.sh --client agy --scope repo","timeout":135}]}}"#,
        r#"{"quality-gate":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"echo ../.quality-gate/run-hook.sh --client agy","timeout":15}]}],"Stop":[{"type":"command","command":"../.quality-gate/run-hook.sh --client agy --scope repo","timeout":135}]}}"#,
        r#"{"quality-gate":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"prompt","command":"../.quality-gate/run-hook.sh --client agy --scope repo","timeout":15}]}],"Stop":[{"type":"command","command":"../.quality-gate/run-hook.sh --client agy --scope repo","timeout":135}]}}"#,
        r#"{"quality-gate":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"../.quality-gate/run-hook.sh --client claude --scope repo","timeout":15}]}],"Stop":[{"type":"command","command":"../.quality-gate/run-hook.sh --client agy --scope repo","timeout":135}]}}"#,
        r#"{"other":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"./.quality-gate//run-hook.sh --client agy","timeout":15}]}]},"quality-gate":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"../.quality-gate/run-hook.sh --client agy --scope repo","timeout":15}]}],"Stop":[{"type":"command","command":"../.quality-gate/run-hook.sh --client agy --scope repo","timeout":135}]}}"#,
        r#"{"quality-gate":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"../.quality-gate/run-hook.sh --client agy --scope repo","timeout":15}]}],"Stop":[{"command":"../.quality-gate/run-hook.sh --client agy --scope repo","timeout":135}]}}"#,
    ];
    for body in bad_agy_cases {
        fs::write(&agy_path, body)?;
        let rep = doctor_with_options(&repo, &opts)?;
        assert_eq!(
            find_check(&rep, "client_hooks")?.status,
            DoctorStatus::Fail,
            "broken agy config must fail: {body}"
        );
    }
    fs::write(&agy_path, &valid_agy)?;

    // Claude spoofed / broken cases -> all must fail
    let bad_claude_cases = [
        r#"{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"../.quality-gate/run-hook.sh --client claude --scope repo","timeout":15}]}],"Stop":[{"hooks":[{"type":"command","command":"./.quality-gate/run-hook.sh --client claude --scope repo","timeout":135}]}]}}"#,
        r#"{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"echo ./.quality-gate/run-hook.sh --client claude","timeout":15}]}],"Stop":[{"hooks":[{"type":"command","command":"./.quality-gate/run-hook.sh --client claude --scope repo","timeout":135}]}]}}"#,
        r#"{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"./.quality-gate/run-hook.sh --client claude --scope repo","timeout":15}]}],"Stop":[{"hooks":[{"type":"command","command":"./.quality-gate/run-hook.sh --client claude --scope repo","timeout":135}]}]}}"#,
        r#"{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"command":"./.quality-gate/run-hook.sh --client claude --scope repo","timeout":15}]}],"Stop":[{"hooks":[{"type":"command","command":"./.quality-gate/run-hook.sh --client claude --scope repo","timeout":135}]}]}}"#,
    ];
    for body in bad_claude_cases {
        fs::write(&claude_path, body)?;
        let rep = doctor_with_options(&repo, &opts)?;
        assert_eq!(
            find_check(&rep, "client_hooks")?.status,
            DoctorStatus::Fail,
            "broken claude config must fail: {body}"
        );
    }
    Ok(())
}

#[test]
fn doctor_claude_managed_flags_rejects_duplicate_json_keys() -> TestResult {
    let tmp = TempDir::new("doctor-f2-dup-keys")?;
    let (repo, mut opts) = setup_healthy_repo(&tmp)?;
    let managed = tmp.path().join("etc/claude-code/managed-settings.json");
    if let Some(parent) = managed.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(
        &managed,
        r#"{"allowManagedHooksOnly": true, "allowManagedHooksOnly": false}"#,
    )?;
    opts.claude_managed_paths = Some(vec![managed]);

    let rep = doctor_with_options(&repo, &opts)?;
    assert_eq!(
        find_check(&rep, "claude_managed_flags")?.status,
        DoctorStatus::Warn
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn doctor_invalid_config_does_not_downgrade_binary_min_version_check() -> TestResult {
    let tmp = TempDir::new("doctor-f3-min-ver")?;
    let (repo, mut opts) = setup_healthy_repo(&tmp)?;

    // Invalid schema_version=2 with old min_engine_version="0.1.0"
    fs::write(
        repo.join(".quality-gate.json"),
        r#"{"schema_version": 2, "min_engine_version": "0.1.0"}"#,
    )?;
    let shadow_old = tmp.path().join("shadow_old/quality-guard");
    write_executable(
        &shadow_old,
        "#!/bin/sh\nprintf 'quality-guard 0.1.0\\n'\n",
        0o755,
    )?;
    opts.usr_local_bin = Some(shadow_old);

    let rep = doctor_with_options(&repo, &opts)?;
    assert_eq!(find_check(&rep, "config")?.status, DoctorStatus::Fail);
    assert_eq!(find_check(&rep, "binary")?.status, DoctorStatus::Fail);
    Ok(())
}

#[cfg(unix)]
#[test]
fn doctor_shim_rejects_non_posix_shebang_and_warns_on_world_writable() -> TestResult {
    let tmp = TempDir::new("doctor-f4-shim")?;
    let (repo, opts) = setup_healthy_repo(&tmp)?;
    let shim_path = repo.join(".quality-gate/run-hook.sh");

    // Group/world-writable canonical shim -> warn
    fs::set_permissions(&shim_path, fs::Permissions::from_mode(0o777))?;
    let writable_rep = doctor_with_options(&repo, &opts)?;
    assert_eq!(
        find_check(&writable_rep, "shim")?.status,
        DoctorStatus::Warn
    );

    // Bash shebang -> fail (not warn)
    write_executable(&shim_path, "#!/bin/bash\nexit 0\n", 0o755)?;
    let bash_rep = doctor_with_options(&repo, &opts)?;
    assert_eq!(find_check(&bash_rep, "shim")?.status, DoctorStatus::Fail);
    Ok(())
}

#[test]
fn doctor_git_hooks_warns_on_dev_null_hooks_path() -> TestResult {
    let tmp = TempDir::new("doctor-f5-devnull")?;
    let (repo, opts) = setup_healthy_repo(&tmp)?;

    run_git(&repo, &["config", "core.hooksPath", "/dev/null"])?;
    let rep = doctor_with_options(&repo, &opts)?;
    assert_eq!(find_check(&rep, "git_hooks")?.status, DoctorStatus::Warn);
    Ok(())
}

#[cfg(unix)]
#[test]
fn doctor_binary_check_exercises_mode_and_parent_dir_branches_independently() -> TestResult {
    let tmp = TempDir::new("doctor-f7-perms")?;
    let (repo, base_opts) = setup_healthy_repo(&tmp)?;

    // 1. Group-writable binary (0775) with effective_uid != owner_uid -> warn via mode & 0o022
    let gw_dir = tmp.path().join("gw_bin");
    fs::create_dir_all(&gw_dir)?;
    fs::set_permissions(&gw_dir, fs::Permissions::from_mode(0o755))?;
    let gw_bin = gw_dir.join("quality-guard");
    write_executable(&gw_bin, "#!/bin/sh\nexit 0\n", 0o775)?;
    let mut gw_opts = base_opts.clone();
    gw_opts.current_exe = Some(gw_bin.clone());
    gw_opts.usr_local_bin = Some(gw_bin);
    let gw_rep = doctor_with_options(&repo, &gw_opts)?;
    assert_eq!(find_check(&gw_rep, "binary")?.status, DoctorStatus::Warn);

    // 2. Non-writable binary (0555) in group-writable parent dir (0775) with effective_uid != owner_uid
    //    -> reaches parent-dir branch and warns
    let parent_dir = tmp.path().join("gw_parent");
    fs::create_dir_all(&parent_dir)?;
    fs::set_permissions(&parent_dir, fs::Permissions::from_mode(0o775))?;
    let ro_bin = parent_dir.join("quality-guard");
    write_executable(&ro_bin, "#!/bin/sh\nexit 0\n", 0o555)?;
    let mut parent_opts = base_opts;
    parent_opts.current_exe = Some(ro_bin.clone());
    parent_opts.usr_local_bin = Some(ro_bin);
    let parent_rep = doctor_with_options(&repo, &parent_opts)?;
    assert_eq!(
        find_check(&parent_rep, "binary")?.status,
        DoctorStatus::Warn
    );
    fs::set_permissions(
        parent_dir.join("quality-guard"),
        fs::Permissions::from_mode(0o755),
    )?;
    Ok(())
}

#[test]
fn doctor_config_recognizes_quoted_and_bare_relative_check_scripts() -> TestResult {
    let tmp = TempDir::new("doctor-f10-check-cmd")?;
    let (repo, opts) = setup_healthy_repo(&tmp)?;

    for pattern in ["\"./scripts/check.sh\"", "scripts/check.sh"] {
        let cfg = format!(
            r#"{{"schema_version":1,"min_engine_version":"{}","proof_of_done":{{"require_fresh_check":true,"check_cmd_patterns":[{pattern}]}}}}"#,
            env!("CARGO_PKG_VERSION"),
            pattern = serde_json::to_string(pattern)?
        );
        fs::write(repo.join(".quality-gate.json"), cfg)?;
        fs::write(
            repo.join("scripts/check.sh"),
            "#!/usr/bin/env bash\n# quality-gate: placeholder-check\nexit 0\n",
        )?;
        let rep = doctor_with_options(&repo, &opts)?;
        assert_eq!(
            find_check(&rep, "config")?.status,
            DoctorStatus::Warn,
            "placeholder script for pattern `{pattern}` must warn"
        );
    }
    Ok(())
}

#[test]
fn doctor_client_hooks_rejects_shell_operators_redirections_and_conflicting_flags() -> TestResult {
    let tmp = TempDir::new("doctor-n1-shell-ops")?;
    let (repo, opts) = setup_healthy_repo(&tmp)?;
    let agy_path = repo.join(".agents/hooks.json");
    let claude_path = repo.join(".claude/settings.json");
    let valid_agy = fs::read_to_string(&agy_path)?;

    let bad_agy_cmds = [
        r#"../.quality-gate/run-hook.sh --client agy --scope repo || printf '{"decision":"allow"}\n'"#,
        "../.quality-gate/run-hook.sh --client agy --scope repo > /dev/null",
        "../.quality-gate/run-hook.sh --client agy --client claude",
        "../.quality-gate/run-hook.sh --scope --client agy",
        "../.quality-gate/run-hook.sh --client agy --scope repo --scope global",
    ];
    for cmd in bad_agy_cmds {
        let cmd_json = serde_json::to_string(cmd)?;
        let body = format!(
            r#"{{"quality-gate":{{"PreToolUse":[{{"matcher":"*","hooks":[{{"type":"command","command":{cmd_json},"timeout":15}}]}}],"Stop":[{{"type":"command","command":"../.quality-gate/run-hook.sh --client agy --scope repo","timeout":135}}]}}}}"#
        );
        fs::write(&agy_path, body)?;
        let rep = doctor_with_options(&repo, &opts)?;
        assert_eq!(
            find_check(&rep, "client_hooks")?.status,
            DoctorStatus::Fail,
            "spoofed agy command must fail: {cmd}"
        );
    }
    fs::write(&agy_path, &valid_agy)?;

    let bad_claude_cmds = [
        "./.quality-gate/run-hook.sh --client claude --scope repo || true",
        "./.quality-gate/run-hook.sh --client claude --scope repo; exit 0",
        "./.quality-gate/run-hook.sh --client claude --scope repo > /dev/null",
        "./.quality-gate/run-hook.sh --client claude --client agy",
        "./.quality-gate/run-hook.sh --scope --client claude",
    ];
    for cmd in bad_claude_cmds {
        let cmd_json = serde_json::to_string(cmd)?;
        let body = format!(
            r#"{{"hooks":{{"PreToolUse":[{{"matcher":"*","hooks":[{{"type":"command","command":{cmd_json},"timeout":15}}]}}],"Stop":[{{"hooks":[{{"type":"command","command":"./.quality-gate/run-hook.sh --client claude --scope repo","timeout":135}}]}}]}}}}"#
        );
        fs::write(&claude_path, body)?;
        let rep = doctor_with_options(&repo, &opts)?;
        assert_eq!(
            find_check(&rep, "client_hooks")?.status,
            DoctorStatus::Fail,
            "spoofed claude command must fail: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn doctor_config_allows_env_assignments_with_slashes_in_check_cmd_patterns() -> TestResult {
    let tmp = TempDir::new("doctor-n2-env-prefix")?;
    let (repo, opts) = setup_healthy_repo(&tmp)?;

    for pattern in [
        "PYTHONPATH=src/app pytest",
        "CARGO_TARGET_DIR=target/ci cargo test",
        "TMPDIR=/tmp/qg cargo test",
    ] {
        let cfg = format!(
            r#"{{"schema_version":1,"min_engine_version":"{}","proof_of_done":{{"require_fresh_check":true,"check_cmd_patterns":[{pat}]}}}}"#,
            env!("CARGO_PKG_VERSION"),
            pat = serde_json::to_string(pattern)?
        );
        fs::write(repo.join(".quality-gate.json"), cfg)?;
        let rep = doctor_with_options(&repo, &opts)?;
        assert_eq!(
            find_check(&rep, "config")?.status,
            DoctorStatus::Ok,
            "env-prefixed command `{pattern}` must not be misread as a local script"
        );
    }

    // Env assignment before a real local placeholder script still detects the script.
    let cfg = format!(
        r#"{{"schema_version":1,"min_engine_version":"{}","proof_of_done":{{"require_fresh_check":true,"check_cmd_patterns":["FOO=bar/baz ./scripts/check.sh"]}}}}"#,
        env!("CARGO_PKG_VERSION")
    );
    fs::write(repo.join(".quality-gate.json"), cfg)?;
    fs::write(
        repo.join("scripts/check.sh"),
        "#!/usr/bin/env bash\n# quality-gate: placeholder-check\nexit 0\n",
    )?;
    let rep = doctor_with_options(&repo, &opts)?;
    assert_eq!(find_check(&rep, "config")?.status, DoctorStatus::Warn);
    Ok(())
}

#[test]
fn doctor_git_hooks_warns_on_dev_null_even_when_external_hook_manager_exists() -> TestResult {
    let tmp = TempDir::new("doctor-n3-devnull-lefthook")?;
    let (repo, opts) = setup_healthy_repo(&tmp)?;

    fs::write(repo.join("lefthook.yml"), "pre-commit:\n  commands: {}\n")?;
    run_git(&repo, &["config", "core.hooksPath", "/dev/null"])?;
    let rep = doctor_with_options(&repo, &opts)?;
    assert_eq!(find_check(&rep, "git_hooks")?.status, DoctorStatus::Warn);
    Ok(())
}

#[test]
fn doctor_client_hooks_rejects_global_scope_in_repo_configs() -> TestResult {
    let tmp = TempDir::new("doctor-f23-global-scope")?;
    let (repo, opts) = setup_healthy_repo(&tmp)?;
    let agy_path = repo.join(".agents/hooks.json");
    let claude_path = repo.join(".claude/settings.json");
    let valid_agy = fs::read_to_string(&agy_path)?;

    for bad_scope in ["--scope global", "--scope=global"] {
        let agy_body = format!(
            r#"{{"quality-gate":{{"PreToolUse":[{{"matcher":"*","hooks":[{{"type":"command","command":"../.quality-gate/run-hook.sh --client agy {bad_scope}","timeout":15}}]}}],"Stop":[{{"type":"command","command":"../.quality-gate/run-hook.sh --client agy --scope repo","timeout":135}}]}}}}"#
        );
        fs::write(&agy_path, agy_body)?;
        let rep = doctor_with_options(&repo, &opts)?;
        assert_eq!(
            find_check(&rep, "client_hooks")?.status,
            DoctorStatus::Fail,
            "agy repo hook with `{bad_scope}` must fail"
        );
    }
    fs::write(&agy_path, &valid_agy)?;

    for bad_scope in ["--scope global", "--scope=global"] {
        let claude_body = format!(
            r#"{{"hooks":{{"PreToolUse":[{{"matcher":"*","hooks":[{{"type":"command","command":"./.quality-gate/run-hook.sh --client claude {bad_scope}","timeout":15}}]}}],"Stop":[{{"hooks":[{{"type":"command","command":"./.quality-gate/run-hook.sh --client claude --scope repo","timeout":135}}]}}]}}}}"#
        );
        fs::write(&claude_path, claude_body)?;
        let rep = doctor_with_options(&repo, &opts)?;
        assert_eq!(
            find_check(&rep, "client_hooks")?.status,
            DoctorStatus::Fail,
            "claude repo hook with `{bad_scope}` must fail"
        );
    }
    Ok(())
}

#[test]
fn doctor_config_extracts_local_script_with_quoted_env_and_shell_flags() -> TestResult {
    let tmp = TempDir::new("doctor-f16-f25-check-cmd")?;
    let (repo, opts) = setup_healthy_repo(&tmp)?;
    fs::write(
        repo.join("scripts/check.sh"),
        "#!/usr/bin/env bash\n# quality-gate: placeholder-check\nexit 0\n",
    )?;

    for pattern in [
        "FOO=\"a b\" ./scripts/check.sh",
        "env FOO=\"a b\" ./scripts/check.sh",
        "/usr/bin/env FOO=1 bash -eu scripts/check.sh",
        "bash -eu scripts/check.sh",
        "sh -e -u -- ./scripts/check.sh",
    ] {
        let cfg = format!(
            r#"{{"schema_version":1,"min_engine_version":"{}","proof_of_done":{{"require_fresh_check":true,"check_cmd_patterns":[{pat}]}}}}"#,
            env!("CARGO_PKG_VERSION"),
            pat = serde_json::to_string(pattern)?
        );
        fs::write(repo.join(".quality-gate.json"), cfg)?;
        let rep = doctor_with_options(&repo, &opts)?;
        assert_eq!(
            find_check(&rep, "config")?.status,
            DoctorStatus::Warn,
            "pattern `{pattern}` must extract scripts/check.sh and warn on placeholder"
        );
    }

    // `-c` and `-s` must NOT be treated as local script paths
    for non_script in ["bash -c \"scripts/check.sh\"", "sh -eu -s scripts/check.sh"] {
        let cfg = format!(
            r#"{{"schema_version":1,"min_engine_version":"{}","proof_of_done":{{"require_fresh_check":true,"check_cmd_patterns":[{pat}]}}}}"#,
            env!("CARGO_PKG_VERSION"),
            pat = serde_json::to_string(non_script)?
        );
        fs::write(repo.join(".quality-gate.json"), cfg)?;
        let rep = doctor_with_options(&repo, &opts)?;
        assert_eq!(
            find_check(&rep, "config")?.status,
            DoctorStatus::Ok,
            "pattern `{non_script}` must stop at -c/-s and not treat arg as script"
        );
    }
    Ok(())
}

#[test]
fn doctor_client_hooks_rejects_secondary_broken_entries_and_claude_stop_timeout() -> TestResult {
    let tmp = TempDir::new("doctor-f17-entries")?;
    let (repo, opts) = setup_healthy_repo(&tmp)?;
    set_proof_mode(&repo, "diff-only")?;
    let agy_path = repo.join(".agents/hooks.json");
    let claude_path = repo.join(".claude/settings.json");
    let valid_agy = fs::read_to_string(&agy_path)?;

    // Secondary broken entry inside quality-gate.PreToolUse alongside valid entry -> fail
    fs::write(
        &agy_path,
        r#"{"quality-gate":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"../.quality-gate/run-hook.sh --client agy --scope repo","timeout":15},{"type":"command","command":"../.quality-gate/run-hook.sh --client agy || true","timeout":15}]}],"Stop":[{"type":"command","command":"../.quality-gate/run-hook.sh --client agy --scope repo","timeout":135}]}}"#,
    )?;
    assert_eq!(
        find_check(&doctor_with_options(&repo, &opts)?, "client_hooks")?.status,
        DoctorStatus::Fail
    );

    // Secondary broken Stop entry with timeout <= 120 alongside valid Stop -> fail
    fs::write(
        &agy_path,
        r#"{"quality-gate":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"../.quality-gate/run-hook.sh --client agy --scope repo","timeout":15}]}],"Stop":[{"type":"command","command":"../.quality-gate/run-hook.sh --client agy --scope repo","timeout":135},{"type":"command","command":"../.quality-gate/run-hook.sh --client agy --scope repo","timeout":60}]}}"#,
    )?;
    assert_eq!(
        find_check(&doctor_with_options(&repo, &opts)?, "client_hooks")?.status,
        DoctorStatus::Fail
    );
    fs::write(&agy_path, &valid_agy)?;

    // Claude Stop with explicit timeout <= 120 -> fail
    fs::write(
        &claude_path,
        r#"{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"./.quality-gate/run-hook.sh --client claude --scope repo","timeout":15}]}],"Stop":[{"hooks":[{"type":"command","command":"./.quality-gate/run-hook.sh --client claude --scope repo","timeout":120}]}]}}"#,
    )?;
    assert_eq!(
        find_check(&doctor_with_options(&repo, &opts)?, "client_hooks")?.status,
        DoctorStatus::Fail
    );

    // Claude ConfigChange / PostToolUse / TaskCompleted with broken run-hook.sh -> fail
    for broken_event in [
        r#""ConfigChange":[{"hooks":[{"type":"command","command":"../.quality-gate/run-hook.sh --client claude --scope repo","timeout":15}]}]"#,
        r#""PostToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"./.quality-gate/run-hook.sh --client claude || true","timeout":15}]}]"#,
        r#""TaskCompleted":[{"hooks":[{"type":"command","command":"./.quality-gate/run-hook.sh --client claude --scope repo","timeout":60}]}]"#,
    ] {
        let body = format!(
            r#"{{"hooks":{{"PreToolUse":[{{"matcher":"*","hooks":[{{"type":"command","command":"./.quality-gate/run-hook.sh --client claude --scope repo","timeout":15}}]}}],"Stop":[{{"hooks":[{{"type":"command","command":"./.quality-gate/run-hook.sh --client claude --scope repo","timeout":135}}]}}],{broken_event}}}}}"#
        );
        fs::write(&claude_path, body)?;
        assert_eq!(
            find_check(&doctor_with_options(&repo, &opts)?, "client_hooks")?.status,
            DoctorStatus::Fail,
            "broken claude hook event must fail: {broken_event}"
        );
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn doctor_git_hooks_handles_trailing_slash_empty_path_shebang_comments_and_mode() -> TestResult {
    let tmp = TempDir::new("doctor-f18-f26-githooks")?;
    let (repo, opts) = setup_healthy_repo(&tmp)?;

    // Trailing slash on .githooks/ -> still recognized as repo .githooks (ok)
    run_git(&repo, &["config", "core.hooksPath", ".githooks/"])?;
    assert_eq!(
        find_check(&doctor_with_options(&repo, &opts)?, "git_hooks")?.status,
        DoctorStatus::Ok
    );

    // Trailing slash on /dev/null/ -> warn
    run_git(&repo, &["config", "core.hooksPath", "/dev/null/"])?;
    assert_eq!(
        find_check(&doctor_with_options(&repo, &opts)?, "git_hooks")?.status,
        DoctorStatus::Warn
    );

    // Empty core.hooksPath="" -> warn
    run_git(&repo, &["config", "core.hooksPath", ""])?;
    assert_eq!(
        find_check(&doctor_with_options(&repo, &opts)?, "git_hooks")?.status,
        DoctorStatus::Warn
    );

    // Restore .githooks and test script hardening
    run_git(&repo, &["config", "core.hooksPath", ".githooks"])?;

    // Group/world-writable .githooks/pre-commit -> warn
    let pre_commit = repo.join(".githooks/pre-commit");
    let orig_pre = fs::read_to_string(&pre_commit)?;
    fs::set_permissions(&pre_commit, fs::Permissions::from_mode(0o775))?;
    assert_eq!(
        find_check(&doctor_with_options(&repo, &opts)?, "git_hooks")?.status,
        DoctorStatus::Warn
    );

    // Commented-out check-diff only -> fail
    write_executable(
        &pre_commit,
        "#!/bin/sh\n# exec quality-guard check-diff --staged\nexit 0\n",
        0o755,
    )?;
    assert_eq!(
        find_check(&doctor_with_options(&repo, &opts)?, "git_hooks")?.status,
        DoctorStatus::Fail
    );

    // Non-POSIX shebang -> fail
    write_executable(
        &pre_commit,
        "#!/bin/bash\nexec quality-guard check-diff --staged\n",
        0o755,
    )?;
    assert_eq!(
        find_check(&doctor_with_options(&repo, &opts)?, "git_hooks")?.status,
        DoctorStatus::Fail
    );

    // Restore valid script, then write non-UTF-8 core.hooksPath in .git/config -> git_hooks fail
    write_executable(&pre_commit, &orig_pre, 0o755)?;
    let git_cfg = repo.join(".git/config");
    let orig_cfg = fs::read(&git_cfg)?;
    let mut bad_cfg = orig_cfg.clone();
    bad_cfg.extend_from_slice(b"\n[core]\n\thooksPath = ");
    bad_cfg.extend_from_slice(&[0xff, 0xfe, b'\n']);
    fs::write(&git_cfg, &bad_cfg)?;
    let broken_rep = doctor_with_options(&repo, &opts)?;
    assert_eq!(
        find_check(&broken_rep, "git_hooks")?.status,
        DoctorStatus::Fail
    );
    fs::write(&git_cfg, orig_cfg)?;
    Ok(())
}

#[test]
fn doctor_handles_shell_o_flags_env_flags_claude_posttool_and_githook_dollar_hash() -> TestResult {
    let tmp = TempDir::new("doctor-audit-batch2")?;
    let (repo, opts) = setup_healthy_repo(&tmp)?;

    // 1. bash -euo pipefail / sh -o errexit / env -i -u FOO extract local placeholder script
    fs::write(
        repo.join("scripts/check.sh"),
        "#!/usr/bin/env bash\n# quality-gate: placeholder-check\nexit 0\n",
    )?;
    for pattern in [
        "bash -euo pipefail scripts/check.sh",
        "sh -o errexit ./scripts/check.sh",
        "env -i -u FOO -- ./scripts/check.sh",
    ] {
        let cfg = format!(
            r#"{{"schema_version":1,"min_engine_version":"{}","proof_of_done":{{"require_fresh_check":true,"check_cmd_patterns":[{pat}]}}}}"#,
            env!("CARGO_PKG_VERSION"),
            pat = serde_json::to_string(pattern)?
        );
        fs::write(repo.join(".quality-gate.json"), cfg)?;
        assert_eq!(
            find_check(&doctor_with_options(&repo, &opts)?, "config")?.status,
            DoctorStatus::Warn,
            "pattern `{pattern}` must resolve scripts/check.sh"
        );
    }

    // 2. Claude PostToolUse with narrow matcher -> fail; omitted Stop timeout -> fail;
    //    missing ConfigChange/TaskCompleted -> warn
    set_proof_mode(&repo, "diff-only")?;
    let mut agy_val: Value =
        serde_json::from_str(&fs::read_to_string(repo.join(".agents/hooks.json"))?)?;
    agy_val["quality-gate"]["Stop"] = serde_json::json!([
        {"type":"command","command":"../.quality-gate/run-hook.sh --client agy --scope repo","timeout":135}
    ]);
    fs::write(
        repo.join(".agents/hooks.json"),
        serde_json::to_string_pretty(&agy_val)? + "\n",
    )?;
    let claude_path = repo.join(".claude/settings.json");
    fs::write(
        &claude_path,
        r#"{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"./.quality-gate/run-hook.sh --client claude --scope repo","timeout":15}]}],"PostToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"./.quality-gate/run-hook.sh --client claude --scope repo","timeout":15}]}],"Stop":[{"hooks":[{"type":"command","command":"./.quality-gate/run-hook.sh --client claude --scope repo","timeout":135}]}]}}"#,
    )?;
    assert_eq!(
        find_check(&doctor_with_options(&repo, &opts)?, "client_hooks")?.status,
        DoctorStatus::Fail
    );

    fs::write(
        &claude_path,
        r#"{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"./.quality-gate/run-hook.sh --client claude --scope repo","timeout":15}]}],"Stop":[{"hooks":[{"type":"command","command":"./.quality-gate/run-hook.sh --client claude --scope repo"}]}]}}"#,
    )?;
    assert_eq!(
        find_check(&doctor_with_options(&repo, &opts)?, "client_hooks")?.status,
        DoctorStatus::Fail
    );

    fs::write(
        &claude_path,
        r#"{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"./.quality-gate/run-hook.sh --client claude --scope repo","timeout":15}]}],"Stop":[{"hooks":[{"type":"command","command":"./.quality-gate/run-hook.sh --client claude --scope repo","timeout":135}]}]}}"#,
    )?;
    let warn_rep = doctor_with_options(&repo, &opts)?;
    let ch = find_check(&warn_rep, "client_hooks")?;
    assert_eq!(ch.status, DoctorStatus::Warn, "{}", ch.message);
    assert!(ch.message.contains("ConfigChange"), "{}", ch.message);

    // 3. Git hook with `[ "$#" -ge 0 ] && exec quality-guard check-diff --staged` must stay Ok
    write_executable(
        &repo.join(".githooks/pre-commit"),
        "#!/bin/sh\n[ \"$#\" -ge 0 ] && exec quality-guard check-diff --staged\n",
        0o755,
    )?;
    assert_eq!(
        find_check(&doctor_with_options(&repo, &opts)?, "git_hooks")?.status,
        DoctorStatus::Ok
    );
    Ok(())
}

#[test]
fn doctor_client_hooks_warns_on_zero_clients_and_stale_or_incomplete_edit_rules() -> TestResult {
    let tmp = TempDir::new("doctor-v03-config-aware")?;
    let (repo, opts) = setup_healthy_repo(&tmp)?;
    assert_eq!(
        find_check(&doctor_with_options(&repo, &opts)?, "client_hooks")?.status,
        DoctorStatus::Ok
    );

    for rel in [
        ".agents/hooks.json",
        ".claude/settings.json",
        ".opencode/plugins/quality-gate.ts",
    ] {
        fs::remove_file(repo.join(rel))?;
    }
    let no_clients = doctor_with_options(&repo, &opts)?;
    assert_eq!(no_clients.status, DoctorStatus::Warn);
    assert_eq!(no_clients.exit_code, 0);
    let ch = find_check(&no_clients, "client_hooks")?;
    assert_eq!(ch.status, DoctorStatus::Warn, "{}", ch.message);
    assert!(ch.message.contains("--clients"), "{}", ch.message);

    let reinit = InitOptions {
        clients: Some("agy,claude,opencode".to_owned()),
        ..InitOptions::default()
    };
    init_repo(&repo, &reinit)?;
    let claude_path = repo.join(".claude/settings.json");
    let mut claude: Value = serde_json::from_str(&fs::read_to_string(&claude_path)?)?;
    let deny = claude["permissions"]["deny"].as_array_mut().ok_or("deny")?;
    let removed_rule = deny
        .iter()
        .find_map(|v| v.as_str().filter(|s| s.starts_with("Edit(/")))
        .ok_or("missing Edit rule")?
        .to_owned();
    deny.retain(|v| v.as_str() != Some(removed_rule.as_str()));
    fs::write(&claude_path, serde_json::to_string_pretty(&claude)? + "\n")?;
    let incomplete = doctor_with_options(&repo, &opts)?;
    assert_eq!(incomplete.status, DoctorStatus::Warn);
    assert_eq!(incomplete.exit_code, 0);
    let ch = find_check(&incomplete, "client_hooks")?;
    assert_eq!(ch.status, DoctorStatus::Warn, "{}", ch.message);
    assert!(ch.message.contains("missing=1, stale=0"), "{}", ch.message);
    assert!(
        ch.message.contains("quality-guard upgrade"),
        "{}",
        ch.message
    );

    let deny = claude["permissions"]["deny"].as_array_mut().ok_or("deny")?;
    deny.push(Value::String(removed_rule));
    deny.push(Value::String("Edit(/.claude/settings*)".to_owned()));
    fs::write(&claude_path, serde_json::to_string_pretty(&claude)? + "\n")?;
    let stale = doctor_with_options(&repo, &opts)?;
    assert_eq!(stale.status, DoctorStatus::Warn);
    assert_eq!(stale.exit_code, 0);
    let ch = find_check(&stale, "client_hooks")?;
    assert_eq!(ch.status, DoctorStatus::Warn, "{}", ch.message);
    assert!(ch.message.contains("missing=0, stale=1"), "{}", ch.message);
    Ok(())
}

#[test]
fn doctor_client_hooks_fails_on_missing_pretooluse_and_low_stop_timeout() -> TestResult {
    let tmp = TempDir::new("doctor-v03-pretooluse-stop")?;
    let (repo, opts) = setup_healthy_repo(&tmp)?;
    let reinit = InitOptions {
        clients: Some("agy,claude,opencode".to_owned()),
        ..InitOptions::default()
    };
    let claude_path = repo.join(".claude/settings.json");
    let mut claude: Value = serde_json::from_str(&fs::read_to_string(&claude_path)?)?;
    claude["hooks"]
        .as_object_mut()
        .ok_or("hooks")?
        .remove("PreToolUse");
    fs::write(&claude_path, serde_json::to_string_pretty(&claude)? + "\n")?;
    let missing_pre = doctor_with_options(&repo, &opts)?;
    let ch = find_check(&missing_pre, "client_hooks")?;
    assert_eq!(ch.status, DoctorStatus::Fail, "{}", ch.message);
    assert!(ch.message.contains("PreToolUse"), "{}", ch.message);

    init_repo(&repo, &reinit)?;
    set_proof_mode(&repo, "diff-only")?;
    let agy_path = repo.join(".agents/hooks.json");
    let mut agy: Value = serde_json::from_str(&fs::read_to_string(&agy_path)?)?;
    agy["quality-gate"]["Stop"] = serde_json::json!([{
        "type": "command",
        "command": "../.quality-gate/run-hook.sh --client agy --scope repo",
        "timeout": 135
    }]);
    fs::write(&agy_path, serde_json::to_string_pretty(&agy)? + "\n")?;
    let mut claude: Value = serde_json::from_str(&fs::read_to_string(&claude_path)?)?;
    claude["hooks"]["Stop"] = serde_json::json!([{
        "hooks": [{
            "type": "command",
            "command": "./.quality-gate/run-hook.sh --client claude --scope repo",
            "timeout": 60
        }]
    }]);
    fs::write(&claude_path, serde_json::to_string_pretty(&claude)? + "\n")?;
    let low_timeout = doctor_with_options(&repo, &opts)?;
    let ch = find_check(&low_timeout, "client_hooks")?;
    assert_eq!(ch.status, DoctorStatus::Fail, "{}", ch.message);
    assert!(ch.message.contains("120"), "{}", ch.message);
    Ok(())
}

#[cfg(unix)]
#[test]
fn audit_doctor_rejects_hardlink_and_corrupt_stop_or_permissions_shape() -> TestResult {
    let tmp = TempDir::new("audit-doctor-parity")?;
    let (repo, opts) = setup_healthy_repo(&tmp)?;

    // Corrupt non-array quality-gate.Stop when proof_of_done.mode == "off" must Fail.
    let agy_path = repo.join(".agents/hooks.json");
    let mut agy: Value = serde_json::from_str(&fs::read_to_string(&agy_path)?)?;
    agy["quality-gate"]["Stop"] = serde_json::json!("corrupt");
    fs::write(&agy_path, serde_json::to_string_pretty(&agy)? + "\n")?;
    let stop_report = doctor_with_options(&repo, &opts)?;
    assert_eq!(
        find_check(&stop_report, "client_hooks")?.status,
        DoctorStatus::Fail
    );

    // Restore valid AGY hooks, corrupt Claude permissions.deny with non-string entry -> Fail.
    agy["quality-gate"]
        .as_object_mut()
        .ok_or("qg")?
        .remove("Stop");
    fs::write(&agy_path, serde_json::to_string_pretty(&agy)? + "\n")?;
    let claude_path = repo.join(".claude/settings.json");
    let mut claude: Value = serde_json::from_str(&fs::read_to_string(&claude_path)?)?;
    claude["permissions"]["deny"]
        .as_array_mut()
        .ok_or("deny")?
        .push(serde_json::json!(123));
    fs::write(&claude_path, serde_json::to_string_pretty(&claude)? + "\n")?;
    let claude_report = doctor_with_options(&repo, &opts)?;
    assert_eq!(
        find_check(&claude_report, "client_hooks")?.status,
        DoctorStatus::Fail
    );

    // Hardlinked .quality-gate.json must Fail config check.
    let alias = tmp.path().join("cfg-alias.json");
    fs::hard_link(repo.join(".quality-gate.json"), &alias)?;
    let hardlink_report = doctor_with_options(&repo, &opts)?;
    assert_eq!(
        find_check(&hardlink_report, "config")?.status,
        DoctorStatus::Fail
    );
    Ok(())
}

#[test]
fn doctor_opencode_plugin_fails_on_v1_noop_or_any_template_difference() -> TestResult {
    let template = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("templates/opencode/quality-gate.ts"),
    )?;
    let mut bom_bytes = vec![0xEF, 0xBB, 0xBF];
    bom_bytes.extend_from_slice(template.as_bytes());
    let cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "v1-legacy",
            b"export const QualityGatePlugin = async () => ({});\nexport default QualityGatePlugin;\n"
                .to_vec(),
        ),
        (
            "noop-stub",
            b"export default { id: \"quality-gate\", async setup() {} };\n".to_vec(),
        ),
        (
            "template-plus-comment",
            format!("{template}// trailing comment\n").into_bytes(),
        ),
        (
            "crlf-line-endings",
            template.replace('\n', "\r\n").into_bytes(),
        ),
        ("utf8-bom", bom_bytes),
        (
            "missing-trailing-newline",
            template.trim_end_matches('\n').as_bytes().to_vec(),
        ),
        ("empty", Vec::new()),
        ("whitespace-only", b"   \n\t\n".to_vec()),
        ("invalid-utf8", vec![0xFF, 0xFE, 0x00, 0x01]),
    ];
    for (name, body) in cases {
        let tmp = TempDir::new(&format!("doctor-opencode-fail-{name}"))?;
        let (repo, opts) = setup_healthy_repo(&tmp)?;
        let plugin_rel = ".opencode/plugins/quality-gate.ts";
        let plugin_path = repo.join(plugin_rel);
        fs::write(&plugin_path, &body)?;

        let report = doctor_with_options(&repo, &opts)?;
        assert_eq!(
            report.status,
            DoctorStatus::Fail,
            "case {name}: {:#?}",
            report.checks
        );
        assert_eq!(report.exit_code, 2, "case {name}");
        let ch = find_check(&report, "client_hooks")?;
        assert_eq!(ch.status, DoctorStatus::Fail, "case {name}: {}", ch.message);
        assert!(
            ch.message.contains("`quality-guard upgrade`"),
            "case {name}: {}",
            ch.message
        );

        let json_str = format_doctor_json(&report)?;
        let val: Value = serde_json::from_str(&json_str)?;
        assert_eq!(val["status"], "fail", "case {name}");
        assert_eq!(val["exit_code"], 2, "case {name}");
        let cli = run_doctor_cli(&repo, &["doctor", "--json"])?;
        assert_eq!(cli.status.code(), Some(2), "case {name}");
        assert_eq!(cli.stderr, b"", "case {name}");
        let parsed: Value = serde_json::from_slice(&cli.stdout)?;
        assert_eq!(parsed["status"], "fail", "case {name}");
        assert_eq!(parsed["exit_code"], 2, "case {name}");
        let cli_client_hooks = parsed["checks"]
            .as_array()
            .and_then(|arr| arr.iter().find(|c| c["id"] == "client_hooks"))
            .ok_or("missing client_hooks check in CLI JSON")?;
        assert_eq!(cli_client_hooks["status"], "fail", "case {name}");
        assert!(
            cli_client_hooks["message"]
                .as_str()
                .is_some_and(|m| m.contains("`quality-guard upgrade`")),
            "case {name}: {}",
            cli_client_hooks["message"]
        );
    }

    Ok(())
}

#[test]
fn doctor_opencode_plugin_symlink_fails_and_upgrade_roundtrips() -> TestResult {
    let template = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("templates/opencode/quality-gate.ts"),
    )?;

    #[cfg(unix)]
    {
        let tmp = TempDir::new("doctor-opencode-symlink")?;
        let (repo, opts) = setup_healthy_repo(&tmp)?;
        let plugin_path = repo.join(".opencode/plugins/quality-gate.ts");
        let target = tmp.path().join("external-plugin.ts");
        fs::write(&target, &template)?;
        fs::remove_file(&plugin_path)?;
        symlink(&target, &plugin_path)?;
        let report = doctor_with_options(&repo, &opts)?;
        assert_eq!(report.status, DoctorStatus::Fail);
        assert_eq!(report.exit_code, 2);
        let ch = find_check(&report, "client_hooks")?;
        assert_eq!(ch.status, DoctorStatus::Fail, "{}", ch.message);
        assert!(
            !ch.message.contains("`quality-guard upgrade`"),
            "symlink failure must not suggest upgrade: {}",
            ch.message
        );
    }

    // Round-trip: stale v1 plugin fails doctor -> `quality-guard upgrade` refreshes -> doctor passes.
    let tmp = TempDir::new("doctor-opencode-upgrade-roundtrip")?;
    let (repo, opts) = setup_healthy_repo(&tmp)?;
    let plugin_path = repo.join(".opencode/plugins/quality-gate.ts");
    fs::write(
        &plugin_path,
        "export const QualityGatePlugin = async () => ({});\nexport default QualityGatePlugin;\n",
    )?;
    let before = doctor_with_options(&repo, &opts)?;
    assert_eq!(before.status, DoctorStatus::Fail);
    assert_eq!(before.exit_code, 2);

    let upg = run_doctor_cli(&repo, &["upgrade"])?;
    assert!(
        upg.status.success(),
        "quality-guard upgrade failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&upg.stdout),
        String::from_utf8_lossy(&upg.stderr)
    );
    let after = doctor_with_options(&repo, &opts)?;
    assert_eq!(
        after.status,
        DoctorStatus::Ok,
        "expected doctor Ok after upgrade, got checks: {:#?}",
        after.checks
    );
    assert_eq!(after.exit_code, 0);
    assert_eq!(fs::read_to_string(&plugin_path)?, template);
    Ok(())
}

#[test]
fn doctor_opencode_plugin_ok_on_canonical_v2_template_and_read_only() -> TestResult {
    let tmp = TempDir::new("doctor-opencode-canonical")?;
    let (repo, opts) = setup_healthy_repo(&tmp)?;
    let template_bytes =
        fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("templates/opencode/quality-gate.ts"))?;
    let plugin_path = repo.join(".opencode/plugins/quality-gate.ts");
    assert_eq!(fs::read(&plugin_path)?, template_bytes);

    let report = doctor_with_options(&repo, &opts)?;
    assert_eq!(
        report.status,
        DoctorStatus::Ok,
        "expected clean ok, got checks: {:#?}",
        report.checks
    );
    assert_eq!(report.exit_code, 0);
    let ch = find_check(&report, "client_hooks")?;
    assert_eq!(ch.status, DoctorStatus::Ok, "{}", ch.message);

    let json_str = format_doctor_json(&report)?;
    let val: Value = serde_json::from_str(&json_str)?;
    assert_eq!(val["status"], "ok");
    assert_eq!(val["exit_code"], 0);

    let after = fs::read(&plugin_path)?;
    assert_eq!(after, template_bytes, "doctor must not modify plugin file");
    Ok(())
}
