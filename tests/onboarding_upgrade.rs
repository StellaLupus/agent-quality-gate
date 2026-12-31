//! Integration tests for offline repository upgrade (`quality-guard upgrade [--dry-run] [--json]`).

mod common;

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use common::TempDir;
use quality_guard::onboarding::doctor::{DoctorOptions, DoctorStatus, doctor_with_options};
use quality_guard::onboarding::init::ci::{MANAGED_CI_MARKER, render_ci_workflow};
use quality_guard::onboarding::init::{
    InitOptions, OPENCODE_PLUGIN_TEMPLATE, RUN_HOOK_SH_TEMPLATE, init_repo,
};
use quality_guard::onboarding::upgrade::{
    UpgradeReport, format_upgrade_json, format_upgrade_text, upgrade_repo,
};
use quality_guard::policy::Forge;
use serde_json::Value;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const CURRENT_VER: &str = env!("CARGO_PKG_VERSION");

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

fn write_file_mode(path: &Path, content: &[u8], mode: u32) -> TestResult {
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

fn run_upgrade_cli_bin(cwd: &Path, args: &[&str]) -> Result<Output, Box<dyn std::error::Error>> {
    Ok(Command::new(env!("CARGO_BIN_EXE_quality-guard"))
        .args(args)
        .current_dir(cwd)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()?)
}

fn setup_initialized_repo(
    tmp: &TempDir,
    name: &str,
    opts: &InitOptions,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let repo = tmp.path().join(name);
    init_git_repo(&repo)?;
    write_file_mode(
        &repo.join("scripts/check.sh"),
        b"#!/usr/bin/env bash\nset -euo pipefail\nexit 0\n",
        0o755,
    )?;
    let mut effective_opts = opts.clone();
    if effective_opts.clients.is_none() {
        effective_opts.clients = Some("agy,claude,opencode".to_owned());
    }
    init_repo(&repo, &effective_opts)?;
    Ok(repo)
}

fn make_hermetic_doctor_opts(tmp: &TempDir) -> Result<DoctorOptions, Box<dyn std::error::Error>> {
    let bin_dir = tmp.path().join("sysbin");
    fs::create_dir_all(&bin_dir)?;
    #[cfg(unix)]
    fs::set_permissions(&bin_dir, fs::Permissions::from_mode(0o755))?;
    let fake_exe = bin_dir.join("quality-guard");
    write_file_mode(
        &fake_exe,
        format!("#!/bin/sh\nprintf 'quality-guard {CURRENT_VER}\\n'\n").as_bytes(),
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

    Ok(DoctorOptions {
        current_exe: Some(fake_exe.clone()),
        usr_local_bin: Some(fake_exe),
        home_dir: Some(home),
        claude_managed_paths: Some(Vec::new()),
        effective_uid: Some(other_non_root_uid),
    })
}

fn assert_json_error_exit_2(output: &Output, label: &str) -> TestResult {
    assert_eq!(output.status.code(), Some(2), "{label}: expected exit 2");
    assert!(
        output.stderr.is_empty(),
        "{label}: stderr must be empty with --json, got {:?}",
        String::from_utf8_lossy(&output.stderr)
    );
    let parsed: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(parsed["status"], "error", "{label}: status must be error");
    assert_eq!(parsed["exit_code"], 2, "{label}: exit_code must be 2");
    assert!(
        parsed["error"]
            .as_str()
            .is_some_and(|s| !s.trim().is_empty()),
        "{label}: error message must be non-empty"
    );
    Ok(())
}

#[test]
fn upgrade_fails_closed_outside_git_and_on_missing_or_invalid_config() -> TestResult {
    let tmp = TempDir::new("upgrade-fail-closed")?;

    // 1. Outside Git repo
    let non_git = tmp.path().join("not-a-repo");
    fs::create_dir_all(&non_git)?;
    let text_out = run_upgrade_cli_bin(&non_git, &["upgrade"])?;
    assert_eq!(text_out.status.code(), Some(2));
    assert_eq!(text_out.stdout, b"");
    assert_ne!(String::from_utf8_lossy(&text_out.stderr).trim(), "");
    let json_out = run_upgrade_cli_bin(&non_git, &["upgrade", "--json"])?;
    assert_json_error_exit_2(&json_out, "outside git")?;

    // 2. Git repo without .quality-gate.json
    let no_cfg = tmp.path().join("no-cfg");
    init_git_repo(&no_cfg)?;
    let no_cfg_out = run_upgrade_cli_bin(&no_cfg, &["upgrade", "--json"])?;
    assert_json_error_exit_2(&no_cfg_out, "missing .quality-gate.json")?;

    // 3. Broken JSON and duplicate keys
    fs::write(no_cfg.join(".quality-gate.json"), "{broken")?;
    assert!(upgrade_repo(&no_cfg, false).is_err());

    fs::write(
        no_cfg.join(".quality-gate.json"),
        r#"{"schema_version":1,"min_engine_version":"0.1.0","min_engine_version":"0.2.0"}"#,
    )?;
    assert!(upgrade_repo(&no_cfg, false).is_err());

    // 4. min_engine_version higher than current binary -> exit 2 before any writes
    let repo = setup_initialized_repo(
        &tmp,
        "future-ver",
        &InitOptions {
            codeowners: Some("@org/team".to_owned()),
            ..InitOptions::default()
        },
    )?;
    let old_shim = b"#!/bin/sh\n# stale shim\nexit 2\n";
    write_file_mode(&repo.join(".quality-gate/run-hook.sh"), old_shim, 0o755)?;
    let future_cfg = r#"{
  "schema_version": 1,
  "min_engine_version": "99.0.0"
}
"#;
    fs::write(repo.join(".quality-gate.json"), future_cfg)?;
    let future_out = run_upgrade_cli_bin(&repo, &["upgrade", "--json"])?;
    assert_json_error_exit_2(&future_out, "min_engine_version 99.0.0")?;
    assert_eq!(
        fs::read(repo.join(".quality-gate/run-hook.sh"))?,
        old_shim,
        "failed preflight must not touch run-hook.sh"
    );

    // 5. Symlink and hardlink .quality-gate.json (Unix)
    #[cfg(unix)]
    {
        let real_cfg = tmp.path().join("external-cfg.json");
        fs::write(
            &real_cfg,
            r#"{"schema_version":1,"min_engine_version":"0.1.0"}"#,
        )?;
        fs::remove_file(repo.join(".quality-gate.json"))?;
        symlink(&real_cfg, repo.join(".quality-gate.json"))?;
        assert!(upgrade_repo(&repo, false).is_err());
        assert_eq!(fs::read(repo.join(".quality-gate/run-hook.sh"))?, old_shim);

        fs::remove_file(repo.join(".quality-gate.json"))?;
        fs::hard_link(&real_cfg, repo.join(".quality-gate.json"))?;
        assert!(upgrade_repo(&repo, false).is_err());
        assert_eq!(fs::read(repo.join(".quality-gate/run-hook.sh"))?, old_shim);
    }

    Ok(())
}

#[test]
fn upgrade_dry_run_makes_zero_disk_writes_and_emits_fixed_json_schema() -> TestResult {
    let tmp = TempDir::new("upgrade-dry-run")?;
    let repo = setup_initialized_repo(
        &tmp,
        "repo",
        &InitOptions {
            codeowners: Some("@org/team".to_owned()),
            ..InitOptions::default()
        },
    )?;

    let stale_cfg =
        fs::read_to_string(repo.join(".quality-gate.json"))?.replace(CURRENT_VER, "0.1.0");
    fs::write(repo.join(".quality-gate.json"), &stale_cfg)?;
    let stale_shim = b"#!/bin/sh\n# old shim\nexit 2\n";
    write_file_mode(&repo.join(".quality-gate/run-hook.sh"), stale_shim, 0o755)?;
    let stale_ci = format!("{MANAGED_CI_MARKER}\nname: Old\n");
    fs::write(repo.join(".github/workflows/quality-gate.yml"), &stale_ci)?;

    let out = run_upgrade_cli_bin(&repo, &["upgrade", "--dry-run", "--json"])?;
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stderr, b"");

    let parsed: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(parsed["status"], "dry_run");
    assert_eq!(parsed["exit_code"], 0);
    assert_eq!(parsed["dry_run"], true);
    assert_eq!(parsed["min_engine_version"], CURRENT_VER);
    assert!(parsed["created"].is_array());
    assert!(parsed["preserved"].is_array());
    assert!(parsed["warnings"].is_array());
    let updated: Vec<&str> = parsed["updated"]
        .as_array()
        .ok_or("updated must be array")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(updated.contains(&".quality-gate.json"));
    assert!(updated.contains(&".quality-gate/run-hook.sh"));
    assert!(updated.contains(&".github/workflows/quality-gate.yml"));

    // Zero writes to disk!
    assert_eq!(
        fs::read_to_string(repo.join(".quality-gate.json"))?,
        stale_cfg
    );
    assert_eq!(
        fs::read(repo.join(".quality-gate/run-hook.sh"))?,
        stale_shim
    );
    assert_eq!(
        fs::read_to_string(repo.join(".github/workflows/quality-gate.yml"))?,
        stale_ci
    );

    // Text mode dry-run
    let text_out = run_upgrade_cli_bin(&repo, &["upgrade", "--dry-run"])?;
    assert_eq!(text_out.status.code(), Some(0));
    assert_eq!(text_out.stderr, b"");
    let text = String::from_utf8(text_out.stdout)?;
    assert!(text.contains("dry-run") || text.contains("dry_run"));
    assert!(text.contains(CURRENT_VER));
    Ok(())
}

#[test]
fn upgrade_patches_top_level_min_engine_version_preserving_key_order_and_unicode_escape()
-> TestResult {
    let tmp = TempDir::new("upgrade-json-patch")?;
    let repo = setup_initialized_repo(
        &tmp,
        "repo",
        &InitOptions {
            codeowners: Some("@org/team".to_owned()),
            ..InitOptions::default()
        },
    )?;

    // Deliberately non-alphabetical key order, custom spacing, and nested mentions of "min_engine_version"
    let custom_cfg = r#"{
  "proof_of_done": {
    "require_fresh_check": true,
    "check_cmd_patterns": [
      "./scripts/check.sh",
      "echo \"min_engine_version\": \"0.1.0\""
    ],
    "run_check_in_stop_hook": false
  },
  "protect": {
    "extra_globs": [
      "docs/min_engine_version.txt"
    ],
    "extra_mixed_manifests": [],
    "test_tamper_guard": "strict",
    "max_new_suppressions": 0,
    "ignore_suppression_paths": [],
    "allowed_suppressions": []
  },
  "min_engine_version"  :  "0.1.0",
  "schema_version": 1,
  "mode": "interactive",
  "forge": "github"
}
"#;
    fs::write(repo.join(".quality-gate.json"), custom_cfg)?;

    let report: UpgradeReport = upgrade_repo(&repo, false)?;
    assert_eq!(report.status, "ok");
    assert_eq!(report.exit_code, 0);
    assert!(!report.dry_run);
    assert!(report.updated.contains(&".quality-gate.json".to_owned()));

    let patched = fs::read_to_string(repo.join(".quality-gate.json"))?;
    let expected = custom_cfg.replace(
        r#""min_engine_version"  :  "0.1.0""#,
        &format!(r#""min_engine_version"  :  "{CURRENT_VER}""#),
    );
    assert_eq!(
        patched, expected,
        "must preserve exact key order, whitespace, and nested strings"
    );

    // Repeating upgrade when version already matches leaves file byte-for-byte untouched
    let second = upgrade_repo(&repo, false)?;
    assert!(second.preserved.contains(&".quality-gate.json".to_owned()));
    assert!(!second.updated.contains(&".quality-gate.json".to_owned()));
    assert_eq!(
        fs::read_to_string(repo.join(".quality-gate.json"))?,
        expected
    );

    // \uXXXX-escaped top-level key name ("min_engine_\u0076ersion")
    let escaped_cfg = r#"{
  "schema_version": 1,
  "min_engine_\u0076ersion": "0.1.0",
  "forge": "github"
}
"#;
    fs::write(repo.join(".quality-gate.json"), escaped_cfg)?;
    let escaped_report = upgrade_repo(&repo, false)?;
    assert!(
        escaped_report
            .updated
            .contains(&".quality-gate.json".to_owned())
    );
    let escaped_patched = fs::read_to_string(repo.join(".quality-gate.json"))?;
    assert_eq!(
        escaped_patched,
        escaped_cfg.replace("\"0.1.0\"", &format!("\"{CURRENT_VER}\""))
    );

    // Verify format helpers
    let json_text = format_upgrade_json(&escaped_report)?;
    assert!(json_text.ends_with('\n'));
    let human_text = format_upgrade_text(&escaped_report);
    assert!(human_text.contains(CURRENT_VER));
    Ok(())
}

#[test]
fn upgrade_handles_forge_fallback_and_crlf_managed_ci_workflow() -> TestResult {
    let tmp = TempDir::new("upgrade-ci-forge")?;

    let forgejo_repo = setup_initialized_repo(
        &tmp,
        "forgejo-repo",
        &InitOptions {
            forge: Some(Forge::Forgejo),
            codeowners: Some("@org/team".to_owned()),
            ..InitOptions::default()
        },
    )?;
    fs::write(
        forgejo_repo.join(".quality-gate.json"),
        "{\n  \"schema_version\": 1,\n  \"min_engine_version\": \"0.1.0\"\n}\n",
    )?;
    fs::write(
        forgejo_repo.join(".forgejo/workflows/quality-gate.yml"),
        format!("{MANAGED_CI_MARKER}\r\nname: Old Forgejo\r\n"),
    )?;
    let rep = upgrade_repo(&forgejo_repo, false)?;
    assert!(
        rep.updated
            .contains(&".forgejo/workflows/quality-gate.yml".to_owned())
    );
    let upgraded_wf = fs::read_to_string(forgejo_repo.join(".forgejo/workflows/quality-gate.yml"))?;
    assert_eq!(
        upgraded_wf,
        render_ci_workflow(Forge::Forgejo, CURRENT_VER, false)
    );
    Ok(())
}

#[test]
fn upgrade_handles_external_ci_gate_unmanaged_and_missing_ci_workflow() -> TestResult {
    let tmp = TempDir::new("upgrade-ci-ext")?;

    let gh_repo = setup_initialized_repo(
        &tmp,
        "gh-ext-ci",
        &InitOptions {
            forge: Some(Forge::Github),
            codeowners: Some("@org/team".to_owned()),
            ..InitOptions::default()
        },
    )?;
    fs::write(
        gh_repo.join(".github/workflows/ci.yml"),
        "name: CI\non: [push]\njobs:\n  build:\n    name: ci-gate\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
    )?;
    fs::write(
        gh_repo.join(".github/workflows/quality-gate.yml"),
        format!("{MANAGED_CI_MARKER}\nname: Stale\n"),
    )?;
    let ext_rep = upgrade_repo(&gh_repo, false)?;
    assert!(
        ext_rep
            .updated
            .contains(&".github/workflows/quality-gate.yml".to_owned())
    );
    assert!(
        ext_rep.warnings.iter().any(|w| w.contains("quality-gate")),
        "expected external ci-gate collision warning, got {:?}",
        ext_rep.warnings
    );
    let ext_wf = fs::read_to_string(gh_repo.join(".github/workflows/quality-gate.yml"))?;
    assert_eq!(ext_wf, render_ci_workflow(Forge::Github, CURRENT_VER, true));

    let custom_wf = "name: Custom Quality Gate\non: [push]\njobs:\n  lint:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n";
    fs::write(
        gh_repo.join(".github/workflows/quality-gate.yml"),
        custom_wf,
    )?;
    let custom_rep = upgrade_repo(&gh_repo, false)?;
    assert!(
        custom_rep
            .preserved
            .contains(&".github/workflows/quality-gate.yml".to_owned())
    );
    assert!(
        custom_rep
            .warnings
            .iter()
            .any(|w| w.contains(MANAGED_CI_MARKER))
    );
    assert_eq!(
        fs::read_to_string(gh_repo.join(".github/workflows/quality-gate.yml"))?,
        custom_wf
    );

    fs::remove_file(gh_repo.join(".github/workflows/quality-gate.yml"))?;
    let missing_rep = upgrade_repo(&gh_repo, false)?;
    assert!(!gh_repo.join(".github/workflows/quality-gate.yml").exists());
    assert!(
        !missing_rep
            .created
            .contains(&".github/workflows/quality-gate.yml".to_owned())
    );
    Ok(())
}

#[test]
fn upgrade_syncs_githooks_restores_missing_script_and_preserves_custom_scripts() -> TestResult {
    let tmp = TempDir::new("upgrade-githooks")?;
    let repo = setup_initialized_repo(
        &tmp,
        "repo",
        &InitOptions {
            codeowners: Some("@org/team".to_owned()),
            ..InitOptions::default()
        },
    )?;

    // Outdated managed pre-commit + missing commit-msg -> updates pre-commit & recreates commit-msg
    write_file_mode(
        &repo.join(".githooks/pre-commit"),
        b"#!/bin/sh\n# Offline POSIX sh pre-commit hook (stale)\nexit 2\n",
        0o755,
    )?;
    fs::remove_file(repo.join(".githooks/commit-msg"))?;

    let rep = upgrade_repo(&repo, false)?;
    assert!(rep.updated.contains(&".githooks/pre-commit".to_owned()));
    assert!(rep.created.contains(&".githooks/commit-msg".to_owned()));
    assert!(repo.join(".githooks/commit-msg").exists());
    assert!(fs::read_to_string(repo.join(".githooks/pre-commit"))?.contains("check-diff --staged"));
    assert!(fs::read_to_string(repo.join(".githooks/commit-msg"))?.contains("check-commit-msg"));

    // Custom pre-commit without "# Offline POSIX sh" -> preserved byte-for-byte + warning
    let custom_pre = b"#!/bin/sh\necho custom pre-commit\n";
    write_file_mode(&repo.join(".githooks/pre-commit"), custom_pre, 0o755)?;
    let custom_rep = upgrade_repo(&repo, false)?;
    assert!(
        custom_rep
            .preserved
            .contains(&".githooks/pre-commit".to_owned())
    );
    assert!(
        !custom_rep
            .updated
            .contains(&".githooks/pre-commit".to_owned())
    );
    assert!(
        custom_rep
            .warnings
            .iter()
            .any(|w| w.contains(".githooks/pre-commit")),
        "expected warning for custom .githooks/pre-commit, got {:?}",
        custom_rep.warnings
    );
    assert_eq!(fs::read(repo.join(".githooks/pre-commit"))?, custom_pre);

    // External hook manager present (prek.toml) -> .githooks/* untouched
    fs::write(repo.join("prek.toml"), "# prek\n")?;
    let stale_msg = b"#!/bin/sh\n# Offline POSIX sh commit-msg hook (stale)\nexit 2\n";
    write_file_mode(&repo.join(".githooks/commit-msg"), stale_msg, 0o755)?;
    let ext_mgr_rep = upgrade_repo(&repo, false)?;
    assert!(
        !ext_mgr_rep
            .updated
            .contains(&".githooks/commit-msg".to_owned())
    );
    assert_eq!(fs::read(repo.join(".githooks/commit-msg"))?, stale_msg);
    Ok(())
}

#[test]
fn upgrade_preflight_fails_closed_before_writes_on_broken_or_symlinked_client_configs() -> TestResult
{
    let tmp = TempDir::new("upgrade-client-preflight")?;
    let repo = setup_initialized_repo(
        &tmp,
        "repo",
        &InitOptions {
            clients: Some("agy".to_owned()),
            codeowners: Some("@org/team".to_owned()),
            ..InitOptions::default()
        },
    )?;

    let stale_cfg =
        fs::read_to_string(repo.join(".quality-gate.json"))?.replace(CURRENT_VER, "0.1.0");
    fs::write(repo.join(".quality-gate.json"), &stale_cfg)?;
    let stale_shim = b"#!/bin/sh\n# old\nexit 2\n";
    write_file_mode(&repo.join(".quality-gate/run-hook.sh"), stale_shim, 0o755)?;

    // Broken .claude/settings.json even though claude is NOT connected -> fail-closed with zero writes
    fs::create_dir_all(repo.join(".claude"))?;
    fs::write(repo.join(".claude/settings.json"), "{not-valid-json")?;
    let out = run_upgrade_cli_bin(&repo, &["upgrade", "--json"])?;
    assert_json_error_exit_2(&out, "broken .claude/settings.json")?;
    assert_eq!(
        fs::read_to_string(repo.join(".quality-gate.json"))?,
        stale_cfg
    );
    assert_eq!(
        fs::read(repo.join(".quality-gate/run-hook.sh"))?,
        stale_shim
    );

    // Clean up claude, break .agents/hooks.json
    fs::remove_file(repo.join(".claude/settings.json"))?;
    let valid_agy = fs::read_to_string(repo.join(".agents/hooks.json"))?;
    fs::write(repo.join(".agents/hooks.json"), r#"{"a":1,"a":2}"#)?;
    assert!(upgrade_repo(&repo, false).is_err());
    assert_eq!(
        fs::read_to_string(repo.join(".quality-gate.json"))?,
        stale_cfg
    );
    fs::write(repo.join(".agents/hooks.json"), &valid_agy)?;

    // Symlinked client configs (Unix)
    #[cfg(unix)]
    {
        let external = tmp.path().join("external.json");
        fs::write(&external, "{}")?;
        symlink(&external, repo.join(".claude/settings.json"))?;
        assert!(upgrade_repo(&repo, false).is_err());
        assert_eq!(
            fs::read_to_string(repo.join(".quality-gate.json"))?,
            stale_cfg
        );
        fs::remove_file(repo.join(".claude/settings.json"))?;

        fs::create_dir_all(repo.join(".opencode/plugins"))?;
        symlink(&external, repo.join(".opencode/plugins/quality-gate.ts"))?;
        assert!(upgrade_repo(&repo, false).is_err());
        assert_eq!(
            fs::read_to_string(repo.join(".quality-gate.json"))?,
            stale_cfg
        );
    }

    Ok(())
}

const UNCONNECTED_CLAUDE_JSON: &str = r#"{
  "permissions": {
    "deny": ["Read(.env)"]
  },
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "command": "echo ./.quality-gate/run-hook.sh --client claude",
            "timeout": 10
          }
        ]
      }
    ]
  }
}
"#;

#[test]
fn upgrade_partial_client_preserves_unconnected_clients_and_project_files() -> TestResult {
    let tmp = TempDir::new("upgrade-partial-client")?;
    let repo = setup_initialized_repo(
        &tmp,
        "repo",
        &InitOptions {
            clients: Some("agy".to_owned()),
            codeowners: Some("@org/team".to_owned()),
            ..InitOptions::default()
        },
    )?;

    fs::create_dir_all(repo.join(".claude"))?;
    fs::write(repo.join(".claude/settings.json"), UNCONNECTED_CLAUDE_JSON)?;

    let custom_check = b"#!/usr/bin/env bash\n# custom project check\nexit 0\n";
    let custom_codeowners = b"* @my-custom-owner\n";
    let custom_review = b"# Custom Review Guide\n";
    let custom_agents = b"# Custom Agents Instructions\n";
    write_file_mode(&repo.join("scripts/check.sh"), custom_check, 0o755)?;
    fs::write(repo.join(".github/CODEOWNERS"), custom_codeowners)?;
    fs::write(repo.join("REVIEW.md"), custom_review)?;
    fs::write(repo.join("AGENTS.md"), custom_agents)?;

    let stale_cfg =
        fs::read_to_string(repo.join(".quality-gate.json"))?.replace(CURRENT_VER, "0.1.0");
    fs::write(repo.join(".quality-gate.json"), stale_cfg)?;
    write_file_mode(
        &repo.join(".quality-gate/run-hook.sh"),
        b"#!/bin/sh\n# old shim\nexit 2\n",
        0o755,
    )?;
    fs::write(
        repo.join(".agents/hooks.json"),
        r#"{"quality-gate":{"PreToolUse":[],"Stop":[]},"custom-group":{"Stop":[]}}"#,
    )?;

    let rep = upgrade_repo(&repo, false)?;
    assert!(rep.updated.contains(&".quality-gate.json".to_owned()));
    assert!(
        rep.updated
            .contains(&".quality-gate/run-hook.sh".to_owned())
    );
    assert!(rep.updated.contains(&".agents/hooks.json".to_owned()));
    assert!(!rep.updated.contains(&".claude/settings.json".to_owned()));
    assert!(
        !rep.created
            .contains(&".opencode/plugins/quality-gate.ts".to_owned())
    );

    assert_eq!(
        fs::read_to_string(repo.join(".claude/settings.json"))?,
        UNCONNECTED_CLAUDE_JSON
    );
    assert!(!repo.join(".opencode/plugins/quality-gate.ts").exists());

    let agy_val: Value =
        serde_json::from_str(&fs::read_to_string(repo.join(".agents/hooks.json"))?)?;
    assert!(agy_val.get("custom-group").is_some());
    assert!(
        agy_val["quality-gate"]["PreToolUse"]
            .as_array()
            .is_some_and(|a| !a.is_empty())
    );

    assert_eq!(fs::read(repo.join("scripts/check.sh"))?, custom_check);
    assert_eq!(
        fs::read(repo.join(".github/CODEOWNERS"))?,
        custom_codeowners
    );
    assert_eq!(fs::read(repo.join("REVIEW.md"))?, custom_review);
    assert_eq!(fs::read(repo.join("AGENTS.md"))?, custom_agents);
    Ok(())
}

#[test]
fn upgrade_full_repo_is_idempotent_and_passes_doctor_ok() -> TestResult {
    let tmp = TempDir::new("upgrade-idempotent-doctor")?;
    let repo = setup_initialized_repo(
        &tmp,
        "repo",
        &InitOptions {
            codeowners: Some("@org/team".to_owned()),
            ..InitOptions::default()
        },
    )?;

    // Downgrade all engine-owned files
    let stale_cfg =
        fs::read_to_string(repo.join(".quality-gate.json"))?.replace(CURRENT_VER, "0.1.0");
    fs::write(repo.join(".quality-gate.json"), stale_cfg)?;
    write_file_mode(
        &repo.join(".quality-gate/run-hook.sh"),
        b"#!/bin/sh\n# stale shim\nexit 2\n",
        0o644,
    )?;
    fs::write(
        repo.join(".github/workflows/quality-gate.yml"),
        format!("{MANAGED_CI_MARKER}\nname: Stale\n"),
    )?;
    write_file_mode(
        &repo.join(".githooks/pre-commit"),
        b"#!/bin/sh\n# Offline POSIX sh pre-commit stale\nexit 2\n",
        0o755,
    )?;
    fs::write(
        repo.join(".opencode/plugins/quality-gate.ts"),
        "// stale opencode plugin\n",
    )?;
    fs::write(
        repo.join(".agents/hooks.json"),
        r#"{"quality-gate":{"PreToolUse":[],"Stop":[]}}"#,
    )?;
    fs::write(
        repo.join(".claude/settings.json"),
        r#"{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"./.quality-gate/run-hook.sh --client claude --scope repo","timeout":5}]}]}}"#,
    )?;

    // First upgrade via CLI --json
    let out1 = run_upgrade_cli_bin(&repo, &["upgrade", "--json"])?;
    assert_eq!(out1.status.code(), Some(0));
    assert_eq!(out1.stderr, b"");
    let val1: Value = serde_json::from_slice(&out1.stdout)?;
    assert_eq!(val1["status"], "ok");
    assert_eq!(val1["exit_code"], 0);
    assert_eq!(val1["dry_run"], false);
    assert_eq!(val1["min_engine_version"], CURRENT_VER);

    assert_eq!(
        fs::read_to_string(repo.join(".quality-gate/run-hook.sh"))?,
        RUN_HOOK_SH_TEMPLATE
    );
    #[cfg(unix)]
    {
        let mode = fs::metadata(repo.join(".quality-gate/run-hook.sh"))?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o755);
    }
    assert_eq!(
        fs::read_to_string(repo.join(".opencode/plugins/quality-gate.ts"))?,
        OPENCODE_PLUGIN_TEMPLATE
    );

    // Second upgrade -> zero diff!
    let out2 = run_upgrade_cli_bin(&repo, &["upgrade", "--json"])?;
    assert_eq!(out2.status.code(), Some(0));
    assert_eq!(out2.stderr, b"");
    let val2: Value = serde_json::from_slice(&out2.stdout)?;
    assert_eq!(val2["status"], "ok");
    assert_eq!(val2["created"].as_array().map(Vec::len), Some(0));
    assert_eq!(val2["updated"].as_array().map(Vec::len), Some(0));

    // Doctor returns clean Ok!
    let doctor_opts = make_hermetic_doctor_opts(&tmp)?;
    let doctor_rep = doctor_with_options(&repo, &doctor_opts)?;
    assert_eq!(
        doctor_rep.status,
        DoctorStatus::Ok,
        "doctor after upgrade must be Ok, got checks: {:#?}",
        doctor_rep.checks
    );
    assert_eq!(doctor_rep.exit_code, 0);
    Ok(())
}

fn run_configure_cli(
    cwd: &Path,
    home: &Path,
    args: &[&str],
) -> Result<Output, Box<dyn std::error::Error>> {
    Ok(Command::new(env!("CARGO_BIN_EXE_quality-guard"))
        .args(args)
        .current_dir(cwd)
        .env("HOME", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()?)
}

fn parse_configure_ok(output: &Output, label: &str) -> Result<Value, Box<dyn std::error::Error>> {
    assert_eq!(
        output.status.code(),
        Some(0),
        "{label}: {:?}",
        output.status
    );
    assert!(
        output.stderr.is_empty(),
        "{label}: stderr must be empty, got {:?}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(serde_json::from_slice(&output.stdout)?)
}

fn claude_has_qg_event(parsed: &Value, event: &str) -> bool {
    parsed["hooks"][event].as_array().is_some_and(|entries| {
        entries.iter().any(|entry| {
            entry["hooks"].as_array().is_some_and(|hooks| {
                hooks.iter().any(|h| {
                    h["command"]
                        .as_str()
                        .is_some_and(|c| c.contains(".quality-gate/run-hook.sh --client claude"))
                })
            })
        })
    })
}

#[test]
fn configure_repo_updates_config_and_syncs_connected_clients() -> TestResult {
    let tmp = TempDir::new("configure-repo-sync")?;
    let home = tmp.path().join("home");
    fs::create_dir_all(&home)?;
    let repo = setup_initialized_repo(
        &tmp,
        "repo",
        &InitOptions {
            codeowners: Some("@org/team".to_owned()),
            ..InitOptions::default()
        },
    )?;
    fs::write(repo.join(".opencode/plugins/quality-gate.ts"), "// stale\n")?;
    let out = run_configure_cli(
        &repo,
        &home,
        &[
            "configure",
            "--perimeter",
            "repo-hardened",
            "--proof-of-done",
            "receipt",
            "--json",
        ],
    )?;
    let val = parse_configure_ok(&out, "configure repo")?;
    assert_eq!(val["status"], "ok");
    assert_eq!(val["exit_code"], 0);
    assert_eq!(val["scope"], "repo");
    assert_eq!(val["perimeter"], "repo-hardened");
    assert_eq!(val["proof_of_done"], "receipt");
    for path in [
        ".quality-gate.json",
        ".claude/settings.json",
        ".opencode/plugins/quality-gate.ts",
    ] {
        assert!(
            val["updated"]
                .as_array()
                .is_some_and(|a| a.iter().any(|v| v == path)),
            "expected {path} in updated: {val}"
        );
    }
    assert_repo_configured_state(&repo)
}

fn assert_repo_configured_state(repo: &Path) -> TestResult {
    let cfg: Value = serde_json::from_str(&fs::read_to_string(repo.join(".quality-gate.json"))?)?;
    assert_eq!(cfg["perimeter"], "repo-hardened");
    assert_eq!(cfg["proof_of_done"]["mode"], "receipt");
    assert_eq!(cfg["min_engine_version"], CURRENT_VER);
    assert!(cfg["proof_of_done"].get("require_fresh_check").is_none());
    assert!(cfg["proof_of_done"].get("run_check_in_stop_hook").is_none());
    let agy: Value = serde_json::from_str(&fs::read_to_string(repo.join(".agents/hooks.json"))?)?;
    assert!(agy["quality-gate"]["PreToolUse"].is_array());
    assert!(agy["quality-gate"]["Stop"].is_array());
    let claude: Value =
        serde_json::from_str(&fs::read_to_string(repo.join(".claude/settings.json"))?)?;
    for event in ["PreToolUse", "ConfigChange", "Stop", "TaskCompleted"] {
        assert!(claude_has_qg_event(&claude, event), "missing qg {event}");
    }
    assert!(!claude_has_qg_event(&claude, "PostToolUse"));
    let deny: Vec<&str> = claude["permissions"]["deny"]
        .as_array()
        .ok_or("missing deny")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        deny.contains(&"Edit(/.gitattributes)"),
        "missing Tier 1B deny: {deny:?}"
    );
    assert!(
        deny.contains(&"Edit(/.mcp.json)"),
        "missing Tier 1B deny: {deny:?}"
    );
    assert!(
        deny.contains(&"Edit(/.quality-gate.json)"),
        "missing Tier 1A deny: {deny:?}"
    );
    assert!(
        !deny.contains(&"Edit(/.claude/settings*)"),
        "deprecated rule kept: {deny:?}"
    );
    assert!(
        !deny.contains(&"Edit(/.git/info/**)"),
        "deprecated rule kept: {deny:?}"
    );
    assert_eq!(
        fs::read_to_string(repo.join(".opencode/plugins/quality-gate.ts"))?,
        OPENCODE_PLUGIN_TEMPLATE
    );
    Ok(())
}

fn seed_user_claude_entries(repo: &Path) -> TestResult {
    let mut claude: Value =
        serde_json::from_str(&fs::read_to_string(repo.join(".claude/settings.json"))?)?;
    let deny = claude["permissions"]["deny"].as_array_mut().ok_or("deny")?;
    deny.push(Value::String("Bash(custom-safe:*)".to_owned()));
    deny.push(Value::String("Edit(/.claude/settings*)".to_owned()));
    let hooks = claude["hooks"].as_object_mut().ok_or("hooks")?;
    for event in ["Stop", "PostToolUse"] {
        if !hooks.get(event).is_some_and(Value::is_array) {
            hooks.insert(event.to_owned(), serde_json::json!([]));
        }
    }
    claude["hooks"]["Stop"].as_array_mut().ok_or("stop")?.push(
        serde_json::json!({"hooks":[{"type":"command","command":"echo user-stop","timeout":5}]}),
    );
    claude["hooks"]["PostToolUse"]
        .as_array_mut()
        .ok_or("post")?
        .push(serde_json::json!({"hooks":[{"type":"command","command":"echo user-post","timeout":5}]}));
    fs::write(
        repo.join(".claude/settings.json"),
        serde_json::to_string_pretty(&claude)? + "\n",
    )?;
    Ok(())
}

#[test]
fn configure_repo_switching_off_cleans_hooks_and_preserves_user_entries() -> TestResult {
    let tmp = TempDir::new("configure-repo-off")?;
    let home = tmp.path().join("home");
    fs::create_dir_all(&home)?;
    let repo = setup_initialized_repo(&tmp, "repo", &InitOptions::default())?;
    seed_user_claude_entries(&repo)?;
    let first = run_configure_cli(
        &repo,
        &home,
        &[
            "configure",
            "--perimeter",
            "repo-hardened",
            "--proof-of-done",
            "receipt",
            "--json",
        ],
    )?;
    parse_configure_ok(&first, "first configure")?;
    let claude_first: Value =
        serde_json::from_str(&fs::read_to_string(repo.join(".claude/settings.json"))?)?;
    assert!(!claude_has_qg_event(&claude_first, "PostToolUse"));
    assert!(fs::read_to_string(repo.join(".claude/settings.json"))?.contains("echo user-post"));
    let mut agy: Value =
        serde_json::from_str(&fs::read_to_string(repo.join(".agents/hooks.json"))?)?;
    agy["custom-group"] = serde_json::json!({"Stop":[]});
    fs::write(
        repo.join(".agents/hooks.json"),
        serde_json::to_string_pretty(&agy)? + "\n",
    )?;
    let out = run_configure_cli(
        &repo,
        &home,
        &[
            "configure",
            "--perimeter",
            "off",
            "--proof-of-done",
            "off",
            "--json",
        ],
    )?;
    let val = parse_configure_ok(&out, "switch off")?;
    assert_eq!(val["perimeter"], "off");
    assert_eq!(val["proof_of_done"], "off");
    let claude_after: Value =
        serde_json::from_str(&fs::read_to_string(repo.join(".claude/settings.json"))?)?;
    for event in ["PreToolUse", "ConfigChange"] {
        assert!(claude_has_qg_event(&claude_after, event));
    }
    for event in ["Stop", "TaskCompleted", "PostToolUse"] {
        assert!(
            !claude_has_qg_event(&claude_after, event),
            "qg {event} must be removed"
        );
    }
    let hooks_text = fs::read_to_string(repo.join(".claude/settings.json"))?;
    assert!(hooks_text.contains("echo user-stop"));
    assert!(hooks_text.contains("echo user-post"));
    let deny: Vec<&str> = claude_after["permissions"]["deny"]
        .as_array()
        .ok_or("deny")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(deny.contains(&"Bash(custom-safe:*)"));
    assert!(deny.contains(&"Edit(/.quality-gate.json)"));
    assert!(!deny.contains(&"Edit(/.claude/settings*)"));
    assert!(!deny.contains(&"Edit(/.gitattributes)"));
    assert!(!deny.contains(&"Edit(/.git/info/attributes)"));
    let agy_after: Value =
        serde_json::from_str(&fs::read_to_string(repo.join(".agents/hooks.json"))?)?;
    assert!(agy_after.get("custom-group").is_some());
    assert!(agy_after["quality-gate"]["PreToolUse"].is_array());
    assert!(agy_after["quality-gate"].get("Stop").is_none());
    Ok(())
}

#[test]
fn configure_repo_preserves_legacy_effective_mode_and_min_version() -> TestResult {
    let tmp = TempDir::new("configure-repo-legacy")?;
    let home = tmp.path().join("home");
    fs::create_dir_all(&home)?;
    let repo = tmp.path().join("repo");
    init_git_repo(&repo)?;
    let legacy = r#"{
  "schema_version": 1,
  "min_engine_version": "0.1.0",
  "proof_of_done": {
    "require_fresh_check": true,
    "run_check_in_stop_hook": false,
    "check_cmd_patterns": ["./scripts/check.sh"]
  }
}"#;
    fs::write(repo.join(".quality-gate.json"), legacy)?;
    fs::create_dir_all(repo.join(".agents"))?;
    fs::write(
        repo.join(".agents/hooks.json"),
        r#"{"quality-gate":{"PreToolUse":[],"Stop":[]}}"#,
    )?;
    let out = run_configure_cli(
        &repo,
        &home,
        &["configure", "--perimeter", "repo-hardened", "--json"],
    )?;
    let val = parse_configure_ok(&out, "legacy repo")?;
    assert_eq!(val["perimeter"], "repo-hardened");
    assert_eq!(val["proof_of_done"], "receipt");
    let cfg: Value = serde_json::from_str(&fs::read_to_string(repo.join(".quality-gate.json"))?)?;
    assert_eq!(cfg["perimeter"], "repo-hardened");
    assert_eq!(cfg["proof_of_done"]["mode"], "receipt");
    assert!(cfg["proof_of_done"].get("require_fresh_check").is_none());
    assert!(cfg["proof_of_done"].get("run_check_in_stop_hook").is_none());
    assert_eq!(
        cfg["proof_of_done"]["check_cmd_patterns"][0],
        "./scripts/check.sh"
    );
    assert_eq!(cfg["min_engine_version"], CURRENT_VER);
    let legacy_off = r#"{"schema_version":1,"min_engine_version":"0.1.0","proof_of_done":{"require_fresh_check":false,"check_cmd_patterns":["./scripts/check.sh"]}}"#;
    fs::write(repo.join(".quality-gate.json"), legacy_off)?;
    let out_off = run_configure_cli(
        &repo,
        &home,
        &["configure", "--proof-of-done", "diff-only", "--json"],
    )?;
    let val_off = parse_configure_ok(&out_off, "legacy false explicit mode")?;
    assert_eq!(val_off["proof_of_done"], "diff-only");
    fs::write(repo.join(".quality-gate.json"), legacy_off)?;
    let out_legacy_preserved =
        run_configure_cli(&repo, &home, &["configure", "--perimeter", "off", "--json"])?;
    assert_eq!(
        parse_configure_ok(&out_legacy_preserved, "legacy false")?["proof_of_done"],
        "off"
    );
    let cfg_eff: Value =
        serde_json::from_str(&fs::read_to_string(repo.join(".quality-gate.json"))?)?;
    assert_eq!(cfg_eff["proof_of_done"]["mode"], "off");
    Ok(())
}

#[test]
fn configure_repo_syncs_only_connected_and_preserves_project_files() -> TestResult {
    let tmp = TempDir::new("configure-repo-connected")?;
    let home = tmp.path().join("home");
    fs::create_dir_all(&home)?;
    let repo = setup_initialized_repo(
        &tmp,
        "repo",
        &InitOptions {
            clients: Some("agy".to_owned()),
            codeowners: Some("@org/team".to_owned()),
            ..InitOptions::default()
        },
    )?;
    fs::write(
        repo.join(".agents/hooks.json"),
        r#"{"quality-gate":{"PreToolUse":[]},"custom-group":{"Stop":[]}}"#,
    )?;
    let check_sh = fs::read(repo.join("scripts/check.sh"))?;
    let codeowners = fs::read(repo.join(".github/CODEOWNERS"))?;
    let review = fs::read(repo.join("REVIEW.md"))?;
    let agents = fs::read(repo.join("AGENTS.md"))?;
    let pre_commit = fs::read(repo.join(".githooks/pre-commit"))?;
    let out = run_configure_cli(
        &repo,
        &home,
        &[
            "configure",
            "--perimeter",
            "repo-hardened",
            "--proof-of-done",
            "receipt",
            "--json",
        ],
    )?;
    let val = parse_configure_ok(&out, "connected only")?;
    let updated = val["updated"].as_array().ok_or("updated")?;
    assert!(updated.iter().any(|v| v == ".agents/hooks.json"));
    assert!(updated.iter().any(|v| v == ".quality-gate.json"));
    assert!(!updated.iter().any(|v| v == ".claude/settings.json"));
    assert!(!repo.join(".claude/settings.json").exists());
    assert!(!repo.join(".opencode/plugins/quality-gate.ts").exists());
    assert_eq!(fs::read(repo.join("scripts/check.sh"))?, check_sh);
    assert_eq!(fs::read(repo.join(".github/CODEOWNERS"))?, codeowners);
    assert_eq!(fs::read(repo.join("REVIEW.md"))?, review);
    assert_eq!(fs::read(repo.join("AGENTS.md"))?, agents);
    assert_eq!(fs::read(repo.join(".githooks/pre-commit"))?, pre_commit);
    Ok(())
}

#[cfg(unix)]
#[test]
fn configure_repo_rejects_hardlinked_client_configs_before_writes() -> TestResult {
    for (label, rel) in [
        ("claude", ".claude/settings.json"),
        ("agy", ".agents/hooks.json"),
    ] {
        let tmp = TempDir::new(&format!("configure-hardlink-{label}"))?;
        let home = tmp.path().join("home");
        fs::create_dir_all(&home)?;
        let repo = setup_initialized_repo(
            &tmp,
            "repo",
            &InitOptions {
                codeowners: Some("@org/team".to_owned()),
                ..InitOptions::default()
            },
        )?;
        let original = fs::read(repo.join(rel))?;
        let external = tmp.path().join("external.json");
        fs::write(&external, &original)?;
        fs::remove_file(repo.join(rel))?;
        fs::hard_link(&external, repo.join(rel))?;
        let before_cfg = fs::read_to_string(repo.join(".quality-gate.json"))?;
        let out = run_configure_cli(
            &repo,
            &home,
            &[
                "configure",
                "--perimeter",
                "repo-hardened",
                "--proof-of-done",
                "receipt",
                "--json",
            ],
        )?;
        assert_json_error_exit_2(&out, label)?;
        assert_eq!(
            fs::read_to_string(repo.join(".quality-gate.json"))?,
            before_cfg
        );
        assert_eq!(fs::read(repo.join(rel))?, original);
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn configure_global_off_rejects_symlink_and_hardlink_hooks_json() -> TestResult {
    for kind in ["symlink", "hardlink"] {
        let tmp = TempDir::new(&format!("configure-global-hooks-{kind}"))?;
        let home = tmp.path().join("home");
        let plugin_dir = home.join(".gemini/config/plugins/quality-gate");
        fs::create_dir_all(&plugin_dir)?;
        let hooks_path = plugin_dir.join("hooks.json");
        let external = tmp.path().join("external-hooks.json");
        fs::write(&external, "{}")?;
        if kind == "symlink" {
            symlink(&external, &hooks_path)?;
        } else {
            fs::hard_link(&external, &hooks_path)?;
        }
        let out = run_configure_cli(
            tmp.path(),
            &home,
            &["configure", "--global", "--perimeter", "off", "--json"],
        )?;
        assert_json_error_exit_2(&out, kind)?;
        assert!(fs::symlink_metadata(&hooks_path).is_ok());
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn configure_repo_preserves_private_config_mode_and_is_idempotent() -> TestResult {
    let tmp = TempDir::new("configure-repo-mode")?;
    let home = tmp.path().join("home");
    fs::create_dir_all(&home)?;
    let repo = setup_initialized_repo(&tmp, "repo", &InitOptions::default())?;
    let cfg_path = repo.join(".quality-gate.json");
    fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600))?;
    let args = [
        "configure",
        "--perimeter",
        "repo-hardened",
        "--proof-of-done",
        "receipt",
        "--json",
    ];
    let first = run_configure_cli(&repo, &home, &args)?;
    parse_configure_ok(&first, "first configure")?;
    assert_eq!(fs::metadata(&cfg_path)?.permissions().mode() & 0o777, 0o600);
    let content_after_first = fs::read(&cfg_path)?;
    let second = run_configure_cli(&repo, &home, &args)?;
    let val = parse_configure_ok(&second, "second configure")?;
    assert_eq!(val["updated"].as_array().map(Vec::len), Some(0));
    assert_eq!(fs::metadata(&cfg_path)?.permissions().mode() & 0o777, 0o600);
    assert_eq!(fs::read(&cfg_path)?, content_after_first);
    Ok(())
}

#[test]
fn upgrade_preserves_legacy_effective_mode_and_cleans_hooks_and_rules() -> TestResult {
    let tmp = TempDir::new("upgrade-v03-mode")?;
    let repo = setup_initialized_repo(
        &tmp,
        "repo",
        &InitOptions {
            clients: Some("agy,claude,opencode".to_owned()),
            codeowners: Some("@org/team".to_owned()),
            ..InitOptions::default()
        },
    )?;

    // Seed a legacy v0.2 config whose effective proof-of-done mode is `receipt`.
    let cfg_path = repo.join(".quality-gate.json");
    let mut cfg: Value = serde_json::from_str(&fs::read_to_string(&cfg_path)?)?;
    let proof = cfg["proof_of_done"].as_object_mut().ok_or("proof")?;
    proof.remove("mode");
    proof.remove("run_check_in_stop_hook");
    proof.insert("require_fresh_check".to_owned(), Value::Bool(true));
    fs::write(&cfg_path, serde_json::to_string_pretty(&cfg)? + "\n")?;

    let claude_path = repo.join(".claude/settings.json");
    let mut claude: Value = serde_json::from_str(&fs::read_to_string(&claude_path)?)?;
    let hooks = claude["hooks"].as_object_mut().ok_or("hooks")?;
    let qg_entry = |event: &str| -> Value {
        serde_json::json!([{
            "hooks": [{
                "type": "command",
                "command": "./.quality-gate/run-hook.sh --client claude --scope repo",
                "timeout": if event == "PreToolUse" { 15 } else { 135 }
            }]
        }])
    };
    hooks.insert("Stop".to_owned(), qg_entry("Stop"));
    hooks.insert("TaskCompleted".to_owned(), qg_entry("TaskCompleted"));
    hooks.insert("PostToolUse".to_owned(), qg_entry("PostToolUse"));
    let deny = claude["permissions"]["deny"].as_array_mut().ok_or("deny")?;
    for stale in [
        "Edit(/.claude/settings*)",
        "Edit(/.git/info/**)",
        "Edit(/.mcp.json)",
    ] {
        deny.push(Value::String(stale.to_owned()));
    }
    fs::write(&claude_path, serde_json::to_string_pretty(&claude)? + "\n")?;

    upgrade_repo(&repo, false)?;

    let cfg_after: Value = serde_json::from_str(&fs::read_to_string(&cfg_path)?)?;
    assert_eq!(cfg_after["proof_of_done"]["mode"].as_str(), None);
    assert_eq!(
        cfg_after["proof_of_done"]["require_fresh_check"].as_bool(),
        Some(true)
    );
    let claude_after: Value = serde_json::from_str(&fs::read_to_string(&claude_path)?)?;
    assert!(
        !claude_has_qg_event(&claude_after, "PostToolUse"),
        "PostToolUse must always be removed"
    );
    assert!(
        claude_has_qg_event(&claude_after, "Stop"),
        "legacy receipt mode must keep Stop"
    );
    assert!(
        claude_has_qg_event(&claude_after, "TaskCompleted"),
        "legacy receipt mode must keep TaskCompleted"
    );
    let deny_after: Vec<&str> = claude_after["permissions"]["deny"]
        .as_array()
        .ok_or("deny after")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for stale in [
        "Edit(/.claude/settings*)",
        "Edit(/.git/info/**)",
        "Edit(/.mcp.json)",
    ] {
        assert!(
            !deny_after.contains(&stale),
            "stale rule {stale} must be removed, deny={deny_after:?}"
        );
    }

    // Switching the effective mode to `off` removes Stop/TaskCompleted/PostToolUse entirely.
    let mut cfg_off: Value = serde_json::from_str(&fs::read_to_string(&cfg_path)?)?;
    let proof_off = cfg_off["proof_of_done"]
        .as_object_mut()
        .ok_or("proof off")?;
    proof_off.remove("require_fresh_check");
    proof_off.remove("run_check_in_stop_hook");
    proof_off.insert("mode".to_owned(), Value::String("off".to_owned()));
    fs::write(&cfg_path, serde_json::to_string_pretty(&cfg_off)? + "\n")?;

    let agy_path = repo.join(".agents/hooks.json");
    let mut agy: Value = serde_json::from_str(&fs::read_to_string(&agy_path)?)?;
    agy["quality-gate"]["Stop"] = serde_json::json!([{
        "type": "command",
        "command": "../.quality-gate/run-hook.sh --client agy --scope repo",
        "timeout": 135
    }]);
    fs::write(&agy_path, serde_json::to_string_pretty(&agy)? + "\n")?;

    upgrade_repo(&repo, false)?;
    let claude_off: Value = serde_json::from_str(&fs::read_to_string(&claude_path)?)?;
    assert!(!claude_has_qg_event(&claude_off, "Stop"));
    assert!(!claude_has_qg_event(&claude_off, "TaskCompleted"));
    assert!(!claude_has_qg_event(&claude_off, "PostToolUse"));
    let agy_off: Value = serde_json::from_str(&fs::read_to_string(&agy_path)?)?;
    assert!(agy_off["quality-gate"].get("Stop").is_none());

    let second = upgrade_repo(&repo, false)?;
    assert!(
        second.updated.is_empty(),
        "repeat upgrade must update nothing, got {:?}",
        second.updated
    );
    let doc_rep = doctor_with_options(&repo, &make_hermetic_doctor_opts(&tmp)?)?;
    assert_eq!(
        doc_rep.status,
        DoctorStatus::Ok,
        "doctor after upgrade must be Ok, got checks: {:#?}",
        doc_rep.checks
    );
    assert_eq!(doc_rep.exit_code, 0);
    Ok(())
}

#[cfg(unix)]
#[test]
fn configure_rejects_hardlinked_claude_settings_with_duplicate_keys_before_json_parse() -> TestResult
{
    let tmp = TempDir::new("configure-hardlink-duplicate")?;
    let home = tmp.path().join("home");
    fs::create_dir_all(&home)?;
    let repo = setup_initialized_repo(
        &tmp,
        "repo",
        &InitOptions {
            clients: Some("claude".to_owned()),
            ..InitOptions::default()
        },
    )?;
    let external = tmp.path().join("external.json");
    fs::write(&external, r#"{"hooks":{},"hooks":{}}"#)?;
    let target = repo.join(".claude/settings.json");
    fs::remove_file(&target)?;
    fs::hard_link(&external, &target)?;
    let out = run_configure_cli(
        &repo,
        &home,
        &["configure", "--perimeter", "repo-hardened", "--json"],
    )?;
    assert_json_error_exit_2(&out, "hardlink duplicate")?;
    let parsed: Value = serde_json::from_slice(&out.stdout)?;
    let error = parsed["error"].as_str().ok_or("missing error string")?;
    assert!(
        error.contains("hardlink"),
        "expected hardlink error, got: {error}"
    );
    assert!(
        !error.to_ascii_lowercase().contains("duplicate"),
        "hardlink must be rejected before JSON parsing, got: {error}"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn audit_configure_global_rollback_idempotency_and_upgrade_mode_preserve() -> TestResult {
    let tmp = TempDir::new("audit-cfg-rollback")?;
    let home = tmp.path().join("home");
    let plugin_dir = home.join(".gemini/config/plugins/quality-gate");
    fs::create_dir_all(&plugin_dir)?;
    fs::write(plugin_dir.join("plugin.json"), r#"{"name":"quality-gate"}"#)?;

    let args = [
        "configure",
        "--global",
        "--perimeter",
        "agent-configs",
        "--json",
    ];
    let first = run_configure_cli(tmp.path(), &home, &args)?;
    parse_configure_ok(&first, "first global")?;
    // Repeat with identical preset must be idempotent (0 updated).
    let repeat = run_configure_cli(tmp.path(), &home, &args)?;
    let repeat_val = parse_configure_ok(&repeat, "repeat global")?;
    assert_eq!(repeat_val["updated"].as_array().map(Vec::len), Some(0));

    // Read-only plugin dir causes sync_global_hooks to fail; config.json must roll back to agent-configs.
    fs::set_permissions(&plugin_dir, fs::Permissions::from_mode(0o555))?;
    let fail = run_configure_cli(
        tmp.path(),
        &home,
        &["configure", "--global", "--perimeter", "off", "--json"],
    )?;
    fs::set_permissions(&plugin_dir, fs::Permissions::from_mode(0o755))?;
    assert_json_error_exit_2(&fail, "readonly plugin rollback")?;
    let cfg_text = fs::read_to_string(home.join(".config/agent-quality-gate/config.json"))?;
    assert!(
        cfg_text.contains("agent-configs"),
        "config.json must be rolled back on hooks sync failure, got: {cfg_text}"
    );

    // Upgrade must preserve 0o600 mode on .quality-gate.json.
    let repo = setup_initialized_repo(&tmp, "repo", &InitOptions::default())?;
    let cfg_path = repo.join(".quality-gate.json");
    let raw = fs::read_to_string(&cfg_path)?.replace(CURRENT_VER, "0.2.0");
    fs::write(&cfg_path, raw)?;
    fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600))?;
    upgrade_repo(&repo, false)?;
    assert_eq!(fs::metadata(&cfg_path)?.permissions().mode() & 0o777, 0o600);
    Ok(())
}
