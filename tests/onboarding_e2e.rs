//! Integration tests for two-contour `quality-guard verify [--skip-check]` (tasks 5.1 & 5.2)
//! and full end-to-end onboarding pipelines `inspect --json -> init -> doctor --json -> verify` (task 6.1).

mod common;

use std::fs::{self, File};
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use common::TempDir;
use quality_guard::onboarding::doctor::{
    DoctorOptions, DoctorStatus, doctor_with_options, format_doctor_json,
};
use quality_guard::onboarding::init::{InitOptions, PLACEHOLDER_CHECK_MARKER, init_repo};
use quality_guard::onboarding::verify::{
    VerifyOptions, VerifyReport, format_verify_text, verify_with_options,
};
use serde_json::{Value, json};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const BIN_PATH: &str = env!("CARGO_BIN_EXE_quality-guard");

fn run_git(repo: &Path, args: &[&str]) -> TestResult {
    let out = Command::new("git")
        .args(["-c", "core.hooksPath=/dev/null"])
        .args(args)
        .current_dir(repo)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()?;
    assert!(
        out.status.success(),
        "git {args:?} failed in {}: {}",
        repo.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

fn init_git_repo(dir: &Path) -> TestResult {
    fs::create_dir_all(dir)?;
    run_git(dir, &["init", "-q", "-b", "main"])?;
    run_git(dir, &["config", "user.name", "Test"])?;
    run_git(dir, &["config", "user.email", "test@example.com"])?;
    run_git(dir, &["config", "commit.gpgsign", "false"])?;
    Ok(())
}

fn write_executable(path: &Path, content: &str) -> TestResult {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, content)?;
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

fn hermetic_opts(tmp: &TempDir, skip_check: bool) -> VerifyOptions {
    let verify_tmp = tmp.path().join("verify-tmp");
    let _ = fs::create_dir_all(&verify_tmp);
    VerifyOptions {
        skip_check,
        current_exe: Some(PathBuf::from(BIN_PATH)),
        usr_local_bin: Some(tmp.path().join("nonexistent-usr-local-quality-guard")),
        check_usr_local_shadow: true,
        temp_base_dir: Some(verify_tmp),
    }
}

fn setup_initialized_repo(repo: &Path, check_script: Option<&str>) -> TestResult {
    init_git_repo(repo)?;
    if let Some(script) = check_script {
        write_executable(&repo.join("scripts/check.sh"), script)?;
    }
    let init_opts = InitOptions {
        clients: Some("agy,claude,opencode".to_owned()),
        codeowners: Some("@org/team".to_owned()),
        ..InitOptions::default()
    };
    init_repo(repo, &init_opts)?;
    Ok(())
}

fn patch_config_json(
    repo: &Path,
    guard_mode: Option<&str>,
    proof_mode: Option<&str>,
    require_fresh_check: Option<bool>,
    run_check_in_stop_hook: Option<bool>,
) -> TestResult {
    let cfg_path = repo.join(".quality-gate.json");
    let raw = fs::read_to_string(&cfg_path)?;
    let mut val: serde_json::Value = serde_json::from_str(&raw)?;
    if let Some(m) = guard_mode {
        val["mode"] = serde_json::Value::String(m.to_owned());
    }
    let proof = val
        .get_mut("proof_of_done")
        .and_then(Value::as_object_mut)
        .ok_or("missing proof_of_done")?;
    proof.remove("mode");
    proof.remove("require_fresh_check");
    proof.remove("run_check_in_stop_hook");
    if let Some(m) = proof_mode {
        proof.insert("mode".to_owned(), serde_json::Value::String(m.to_owned()));
    }
    if let Some(req) = require_fresh_check {
        proof.insert(
            "require_fresh_check".to_owned(),
            serde_json::Value::Bool(req),
        );
    }
    if let Some(run_in_stop) = run_check_in_stop_hook {
        proof.insert(
            "run_check_in_stop_hook".to_owned(),
            serde_json::Value::Bool(run_in_stop),
        );
    }
    fs::write(&cfg_path, serde_json::to_string_pretty(&val)?)?;
    Ok(())
}

fn run_verify_cli(
    cwd: &Path,
    args: &[&str],
    extra_envs: &[(&str, &str)],
) -> Result<Output, Box<dyn std::error::Error>> {
    let mut cmd = Command::new(BIN_PATH);
    cmd.arg("verify")
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::null());
    for (k, v) in extra_envs {
        cmd.env(k, v);
    }
    Ok(cmd.output()?)
}

fn count_entries(dir: &Path) -> usize {
    fs::read_dir(dir)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .count()
}

fn write_oversized_file(path: &Path, header: &[u8], total_bytes: u64) -> TestResult {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = File::create(path)?;
    file.write_all(header)?;
    file.set_len(total_bytes)?;
    Ok(())
}

fn assert_oversized_files_rejected(
    repo: &Path,
    verify_tmp: &Path,
    opts: &VerifyOptions,
    size: u64,
    cases: &[(&str, &[u8])],
) -> TestResult {
    for (rel, header) in cases {
        let target = repo.join(rel);
        write_oversized_file(&target, header, size)?;
        let err = verify_with_options(repo, opts)
            .err()
            .ok_or_else(|| format!("expected oversized {rel} to fail closed"))?;
        assert!(
            err.contains("16 MiB") || err.contains(rel),
            "expected 16 MiB error for {rel}, got: {err}"
        );
        assert_eq!(
            count_entries(verify_tmp),
            0,
            "RAII TempDirGuard must clean up on oversized {rel} error"
        );
        fs::remove_file(&target)?;
    }
    Ok(())
}

#[test]
fn contour_a_runs_check_in_real_repo_with_local_venv_and_rejects_mutation() -> TestResult {
    let tmp = TempDir::new("verify-contour-a")?;
    let repo = tmp.path().join("repo");
    init_git_repo(&repo)?;

    // Gitignored local .venv tool only available in real repo_root (not in /tmp snapshot).
    fs::write(repo.join(".gitignore"), ".venv/\n")?;
    write_executable(
        &repo.join(".venv/bin/local-tool"),
        "#!/bin/sh\necho local-tool-ok\n",
    )?;
    write_executable(
        &repo.join("scripts/check.sh"),
        "#!/bin/sh\nset -eu\ntest -x ./.venv/bin/local-tool\n./.venv/bin/local-tool >/dev/null\ntest -n \"${HOME:-}\"\n",
    )?;
    init_repo(&repo, &InitOptions::default())?;

    let report = verify_with_options(&repo, &hermetic_opts(&tmp, false))?;
    let text = format_verify_text(&report);
    assert!(text.contains("quality-guard verify: ok"), "got:\n{text}");
    assert!(report.checks.len() >= 7, "expected Contour A + 6 canaries");

    // Mutating check.sh must fail closed on worktree SHA-256 mismatch.
    write_executable(
        &repo.join("scripts/check.sh"),
        "#!/bin/sh\nset -eu\necho mutated > mutated-by-check.txt\n",
    )?;
    let err = verify_with_options(&repo, &hermetic_opts(&tmp, false))
        .err()
        .ok_or("expected mutating check.sh to fail closed")?;
    assert!(
        err.to_ascii_lowercase().contains("mutat") || err.contains("SHA-256"),
        "expected mutation error, got: {err}"
    );
    Ok(())
}

#[test]
fn usr_local_shadow_check_rejects_different_executable_and_allows_same() -> TestResult {
    let tmp = TempDir::new("verify-shadow")?;
    let repo = tmp.path().join("repo");
    setup_initialized_repo(&repo, Some("#!/bin/sh\nexit 0\n"))?;

    let other_bin = tmp.path().join("fake-usr-local-quality-guard");
    write_executable(&other_bin, "#!/bin/sh\nexit 0\n")?;

    let verify_tmp = tmp.path().join("verify-tmp");
    fs::create_dir_all(&verify_tmp)?;
    let shadowed_opts = VerifyOptions {
        skip_check: true,
        current_exe: Some(PathBuf::from(BIN_PATH)),
        usr_local_bin: Some(other_bin),
        check_usr_local_shadow: true,
        temp_base_dir: Some(verify_tmp.clone()),
    };
    let err = verify_with_options(&repo, &shadowed_opts)
        .err()
        .ok_or("expected differing usr_local_bin to fail closed")?;
    assert!(
        err.contains("/usr/local/bin/quality-guard") || err.contains("shadow"),
        "expected shadow update hint, got: {err}"
    );

    // Same (dev, ino) as current_exe must pass.
    let same_opts = VerifyOptions {
        skip_check: true,
        current_exe: Some(PathBuf::from(BIN_PATH)),
        usr_local_bin: Some(PathBuf::from(BIN_PATH)),
        check_usr_local_shadow: true,
        temp_base_dir: Some(verify_tmp.clone()),
    };
    verify_with_options(&repo, &same_opts)?;
    assert_eq!(count_entries(&verify_tmp), 0);
    Ok(())
}

#[test]
fn snapshot_works_across_git_topologies_shallow_detached_worktree_unborn() -> TestResult {
    let tmp = TempDir::new("verify-topologies")?;
    let opts = hermetic_opts(&tmp, false);

    // 1. Unborn HEAD (no commits at all).
    let unborn = tmp.path().join("unborn");
    setup_initialized_repo(&unborn, Some("#!/bin/sh\nexit 0\n"))?;
    verify_with_options(&unborn, &opts)?;

    // 2. Normal repo with commit, then shallow clone, detached HEAD, linked worktree.
    let origin = tmp.path().join("origin");
    setup_initialized_repo(&origin, Some("#!/bin/sh\nexit 0\n"))?;
    fs::write(origin.join("app.py"), "def ok() -> int:\n    return 1\n")?;
    run_git(&origin, &["add", "-A"])?;
    run_git(&origin, &["commit", "-q", "-m", "initial"])?;
    fs::write(origin.join("app.py"), "def ok() -> int:\n    return 2\n")?;
    run_git(&origin, &["add", "-A"])?;
    run_git(&origin, &["commit", "-q", "-m", "second"])?;

    // Shallow clone (--depth 1).
    let shallow = tmp.path().join("shallow");
    let origin_url = format!("file://{}", origin.display());
    let clone_out = Command::new("git")
        .args(["clone", "--depth", "1", "-q", &origin_url])
        .arg(&shallow)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()?;
    assert!(
        clone_out.status.success(),
        "shallow clone failed: {}",
        String::from_utf8_lossy(&clone_out.stderr)
    );
    verify_with_options(&shallow, &opts)?;

    // Detached HEAD.
    run_git(&shallow, &["checkout", "-q", "--detach", "HEAD"])?;
    verify_with_options(&shallow, &opts)?;

    // Linked git worktree.
    let worktree = tmp.path().join("linked-wt");
    run_git(
        &origin,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "wt-branch",
            worktree.to_str().ok_or("non-utf8 path")?,
        ],
    )?;
    verify_with_options(&worktree, &opts)?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn snapshot_handles_internal_symlink_gitignore_and_16mib_parity() -> TestResult {
    let tmp = TempDir::new("verify-snapshot-parity")?;
    let repo = tmp.path().join("repo");
    setup_initialized_repo(&repo, Some("#!/bin/sh\nexit 0\n"))?;

    // Valid internal relative 120000 symlink.
    fs::create_dir_all(repo.join("src"))?;
    fs::write(repo.join("src/target.txt"), "hello\n")?;
    symlink("target.txt", repo.join("src/link.txt"))?;

    // Gitignored secret .env must be excluded from snapshot.
    fs::write(repo.join(".gitignore"), ".env\n")?;
    fs::write(repo.join(".env"), "SECRET=do-not-copy\n")?;

    // > 16 MiB lockfile (should_skip_body_read) and binary asset (NUL, no #!) must be skipped without error.
    let over_16mib: u64 = 16 * 1024 * 1024 + 4096;
    write_oversized_file(
        &repo.join("package-lock.json"),
        b"{\"name\":\"x\"}\n",
        over_16mib,
    )?;
    write_oversized_file(
        &repo.join("assets/blob.bin"),
        b"\x00\x01\x02BIN",
        over_16mib,
    )?;

    let opts = hermetic_opts(&tmp, true);
    let verify_tmp = tmp.path().join("verify-tmp");
    verify_with_options(&repo, &opts)?;
    assert_eq!(
        count_entries(&verify_tmp),
        0,
        "RAII TempDirGuard must clean up after success"
    );

    // Oversized source/shebang/non-NUL/manifest files > 16 MiB must fail closed (parity with check-diff).
    let no_nul_prefix = vec![b'a'; 8192];
    let oversized_reject_cases: &[(&str, &[u8])] = &[
        ("src/huge.py", b"x = 1\n"),
        ("assets/shebang-blob", b"#!/bin/sh\x00binary\n"),
        ("assets/plain-text-blob", &no_nul_prefix),
        ("sub/package.json", b"\x00{\"name\":\"huge\"}\n"),
    ];
    assert_oversized_files_rejected(
        &repo,
        &verify_tmp,
        &opts,
        over_16mib,
        oversized_reject_cases,
    )?;

    // External symlink must fail closed and clean up /tmp.
    let outside = tmp.path().join("outside.txt");
    fs::write(&outside, "secret")?;
    symlink("../outside.txt", repo.join("escape-link.txt"))?;
    let err_sym = verify_with_options(&repo, &opts)
        .err()
        .ok_or("expected external symlink to fail closed")?;
    assert!(
        err_sym.to_ascii_lowercase().contains("symlink"),
        "expected symlink error, got: {err_sym}"
    );
    assert_eq!(
        count_entries(&verify_tmp),
        0,
        "RAII TempDirGuard must clean up on external symlink error"
    );
    fs::remove_file(repo.join("escape-link.txt"))?;

    // FIFO must fail closed without hanging and clean up /tmp.
    let fifo_path = repo.join("trap.fifo");
    let mkfifo_status = Command::new("mkfifo").arg(&fifo_path).status()?;
    assert!(mkfifo_status.success(), "mkfifo failed");
    let err_fifo = verify_with_options(&repo, &opts)
        .err()
        .ok_or("expected FIFO to fail closed")?;
    assert!(
        err_fifo.to_ascii_lowercase().contains("special")
            || err_fifo.to_ascii_lowercase().contains("fifo"),
        "expected FIFO/special file error, got: {err_fifo}"
    );
    assert_eq!(
        count_entries(&verify_tmp),
        0,
        "RAII TempDirGuard must clean up on FIFO error"
    );
    Ok(())
}

#[test]
fn cli_verify_sanitizes_poisoned_env_and_supports_skip_check() -> TestResult {
    let tmp = TempDir::new("verify-env-skip")?;
    let repo = tmp.path().join("repo");
    // Failing check.sh proves --skip-check bypasses Contour A while running all 6 canaries.
    setup_initialized_repo(&repo, Some("#!/bin/sh\nexit 1\n"))?;

    let poisoned_env = [
        ("XDG_CONFIG_HOME", "/nonexistent/xdg"),
        ("CI", "true"),
        ("QUALITY_GUARD_MODE", "strict"),
        ("LLM_LOOP_RUN", "1"),
        ("AGY_AUTONOMOUS", "1"),
        ("AGY_STOP_CHECK", "1"),
        ("GIT_DIR", "/nonexistent/git-dir"),
        ("GIT_INDEX_FILE", "/nonexistent/git-index"),
        ("GIT_WORK_TREE", "/nonexistent/git-worktree"),
    ];
    let opts_skip = hermetic_opts(&tmp, true);
    verify_with_options(&repo, &opts_skip)?;

    // Also test via CLI binary with poisoned env: both --skip-check AND full Contour A + B.
    if !Path::new("/usr/local/bin/quality-guard").exists() {
        let out = run_verify_cli(&repo, &["--skip-check"], &poisoned_env)?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "CLI verify --skip-check failed: stdout={}, stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stderr.is_empty(), "expected empty stderr on success");
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("quality-guard verify: ok"),
            "unexpected stdout: {}",
            String::from_utf8_lossy(&out.stdout)
        );

        // Full verify (skip_check: false) under poisoned GIT_* env must pass Contour A + B.
        write_executable(
            &repo.join("scripts/check.sh"),
            "#!/bin/sh\nset -eu\ntest -z \"${GIT_DIR:-}\" && test -z \"${GIT_INDEX_FILE:-}\" && test -z \"${GIT_WORK_TREE:-}\"\n",
        )?;
        let out_full = run_verify_cli(&repo, &[], &poisoned_env)?;
        assert_eq!(
            out_full.status.code(),
            Some(0),
            "CLI verify (full Contour A+B) with poisoned GIT_* failed: stdout={}, stderr={}",
            String::from_utf8_lossy(&out_full.stdout),
            String::from_utf8_lossy(&out_full.stderr)
        );
        assert_eq!(out_full.stderr, b"");
    }

    // Dotfile-ignoring .gitignore (.*) with tracked .quality-gate must still pass via unignored fallback.
    let dot_repo = tmp.path().join("dot-ignore-repo");
    setup_initialized_repo(&dot_repo, Some("#!/bin/sh\nexit 0\n"))?;
    run_git(&dot_repo, &["add", "-A"])?;
    run_git(&dot_repo, &["commit", "-q", "-m", "track quality gate"])?;
    fs::write(dot_repo.join(".gitignore"), ".*\n")?;
    verify_with_options(&dot_repo, &hermetic_opts(&tmp, false))?;

    // Outside Git must fail closed with exit 2 and empty stdout.
    let outside = tmp.path().join("not-a-git-repo");
    fs::create_dir_all(&outside)?;
    let out = run_verify_cli(&outside, &["--skip-check"], &[])?;
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(out.stdout, b"");
    assert_ne!(out.stderr, b"");
    Ok(())
}

#[test]
fn cli_verify_sanitizes_llm_loop_session_env_and_passes_all_canaries() -> TestResult {
    let tmp = TempDir::new("verify-llm-loop-env")?;
    let repo = tmp.path().join("repo");
    // Full Contour A probe: any leaked LLM_LOOP_* env var fails the check command.
    setup_initialized_repo(
        &repo,
        Some(
            "#!/bin/sh\nset -eu\nif env | grep -q '^LLM_LOOP_'; then echo leaked >&2; exit 1; fi\nexit 0\n",
        ),
    )?;
    patch_config_json(&repo, None, Some("receipt"), None, None)?;

    // /usr/local/bin/quality-guard is deliberately checked by the CLI; skip the CLI
    // smoke portion when an installed binary shadows this test build.
    if !Path::new("/usr/local/bin/quality-guard").exists() {
        for unlock in ["not-json", r#"[".qg-verify-canary/pyproject.toml"]"#] {
            let poisoned_llm_env = [
                ("LLM_LOOP_RUN", "1"),
                ("LLM_LOOP_ROLE", "executor"),
                ("LLM_LOOP_TURN", "turn-1"),
                ("LLM_LOOP_UNLOCK", unlock),
            ];
            let out = run_verify_cli(&repo, &[], &poisoned_llm_env)?;
            assert_eq!(
                out.status.code(),
                Some(0),
                "CLI verify under LLM_LOOP_* ({unlock}) failed: stdout={}, stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(out.stderr, b"");
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                stdout.contains("quality-guard verify: ok"),
                "unexpected stdout: {stdout}"
            );
            assert!(
                stdout.contains("canary_3_mixed_manifest_ast")
                    && stdout.contains("canary_6_stop_gate"),
                "expected all canaries including mixed-manifest AST-diff and receipt Stop, got: {stdout}"
            );
        }
    }
    Ok(())
}

#[test]
fn fail_open_shim_fails_verify_with_canary_name_and_cleans_temp() -> TestResult {
    let tmp = TempDir::new("verify-fail-open-shim")?;
    let repo = tmp.path().join("repo");
    setup_initialized_repo(&repo, Some("#!/bin/sh\nexit 0\n"))?;

    // Replace shim with fail-open stub returning allow for everything.
    write_executable(
        &repo.join(".quality-gate/run-hook.sh"),
        "#!/bin/sh\nprintf '{\"decision\":\"allow\"}\\n'\nexit 0\n",
    )?;
    let opts = hermetic_opts(&tmp, true);
    let verify_tmp = tmp.path().join("verify-tmp");
    let err = verify_with_options(&repo, &opts)
        .err()
        .ok_or("expected fail-open shim to fail verify")?;
    assert!(
        err.to_ascii_lowercase().contains("canary"),
        "error should name failed canary, got: {err}"
    );
    assert_eq!(
        count_entries(&verify_tmp),
        0,
        "RAII TempDirGuard must clean up after canary failure"
    );
    Ok(())
}

#[test]
fn all_six_canaries_pass_across_modes_and_proof_of_done_settings() -> TestResult {
    let tmp = TempDir::new("verify-matrix")?;
    let opts = hermetic_opts(&tmp, false);

    // 1. Empty repo right after `init` (uses placeholder check.sh).
    let empty_repo = tmp.path().join("empty-init");
    setup_initialized_repo(&empty_repo, None)?;
    verify_with_options(&empty_repo, &opts)?;

    // 2. Matrix of guard mode x proof-of-done mode (modern mode plus legacy receipt).
    let cases: [(&str, Option<&str>, Option<bool>); 7] = [
        ("interactive", Some("off"), None),
        ("strict", Some("off"), None),
        ("interactive", Some("diff-only"), None),
        ("strict", Some("diff-only"), None),
        ("interactive", Some("receipt"), None),
        ("strict", Some("receipt"), None),
        ("strict", None, Some(true)),
    ];
    for (idx, (mode, proof_mode, legacy_fresh)) in cases.iter().enumerate() {
        let repo = tmp.path().join(format!("case-{idx}"));
        let marker = tmp.path().join(format!("check-marker-{idx}"));
        // Script creates a marker outside repo ONLY if executed; we check it ran once (Contour A)
        // and did NOT run a second time inside /tmp during Canary #6.
        let script = format!(
            "#!/bin/sh\nset -eu\nprintf '1\\n' >> '{}'\n",
            marker.display()
        );
        setup_initialized_repo(&repo, Some(&script))?;
        patch_config_json(
            &repo,
            Some(*mode),
            *proof_mode,
            *legacy_fresh,
            legacy_fresh.map(|_| false),
        )?;

        let report = verify_with_options(&repo, &opts).map_err(|err| {
            format!(
                "case ({mode}, proof_of_done={proof_mode:?}, legacy_fresh={legacy_fresh:?}) failed: {err}"
            )
        })?;
        assert_verify_steps(&report, true);

        let runs = fs::read_to_string(&marker)?.lines().count();
        assert_eq!(
            runs, 1,
            "check.sh must run exactly once (Contour A only, never in /tmp Canary #6) for ({mode}, {proof_mode:?}, {legacy_fresh:?})"
        );
    }
    Ok(())
}

#[test]
fn contour_a_and_b_hermetic_verify_sanitizes_poisoned_git_env_without_skip_check() -> TestResult {
    let tmp = TempDir::new("verify-child-poisoned-git")?;
    let repo = tmp.path().join("repo");
    let verify_tmp = tmp.path().join("verify-tmp");
    fs::create_dir_all(&verify_tmp)?;
    setup_initialized_repo(
        &repo,
        Some(
            "#!/bin/sh\nset -eu\ntest -z \"${GIT_DIR:-}\" && test -z \"${GIT_INDEX_FILE:-}\" && test -z \"${GIT_WORK_TREE:-}\"\n",
        ),
    )?;
    patch_config_json(&repo, None, Some("receipt"), None, None)?;

    let exe = std::env::current_exe()?;
    let output = Command::new(&exe)
        .args([
            "--exact",
            "child_hermetic_verify_full_under_poisoned_git_env",
            "--ignored",
            "--nocapture",
        ])
        .env("QG_TEST_REPO_DIR", &repo)
        .env("QG_TEST_VERIFY_TMP", &verify_tmp)
        .env("XDG_CONFIG_HOME", "/nonexistent/xdg")
        .env("CI", "true")
        .env("QUALITY_GUARD_MODE", "strict")
        .env("LLM_LOOP_RUN", "1")
        .env("AGY_AUTONOMOUS", "1")
        .env("AGY_STOP_CHECK", "1")
        .env("QUALITY_GUARD_SOURCE_ROOT", &repo)
        .env("GIT_DIR", "/nonexistent/git-dir")
        .env("GIT_INDEX_FILE", "/nonexistent/git-index")
        .env("GIT_WORK_TREE", "/nonexistent/git-worktree")
        .output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "hermetic child verify under poisoned GIT_* env failed: stdout={stdout}, stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        stdout.contains("1 passed"),
        "expected child verify test to run 1 passed test, got stdout={stdout}"
    );
    assert_eq!(count_entries(&verify_tmp), 0);
    Ok(())
}

#[test]
fn hermetic_verify_sanitizes_llm_loop_env_in_contour_a_and_canaries() -> TestResult {
    let tmp = TempDir::new("verify-child-llm-loop")?;
    let repo = tmp.path().join("repo");
    let verify_tmp = tmp.path().join("verify-tmp");
    fs::create_dir_all(&verify_tmp)?;
    setup_initialized_repo(
        &repo,
        Some(
            "#!/bin/sh\nset -eu\nif env | grep -q '^LLM_LOOP_'; then echo leaked >&2; exit 1; fi\nexit 0\n",
        ),
    )?;
    patch_config_json(&repo, None, Some("receipt"), None, None)?;

    let exe = std::env::current_exe()?;
    for unlock in ["not-json", r#"[".qg-verify-canary/pyproject.toml"]"#] {
        let output = Command::new(&exe)
            .args([
                "--exact",
                "child_hermetic_verify_full_under_poisoned_git_env",
                "--ignored",
                "--nocapture",
            ])
            .env("QG_TEST_REPO_DIR", &repo)
            .env("QG_TEST_VERIFY_TMP", &verify_tmp)
            .env("XDG_CONFIG_HOME", "/nonexistent/xdg")
            .env("CI", "true")
            .env("QUALITY_GUARD_MODE", "strict")
            .env("LLM_LOOP_RUN", "1")
            .env("LLM_LOOP_ROLE", "executor")
            .env("LLM_LOOP_TURN", "turn-1")
            .env("LLM_LOOP_UNLOCK", unlock)
            .env("QG_TEST_EXPECT_LLM_LOOP_ENV", "1")
            .env("AGY_AUTONOMOUS", "1")
            .env("AGY_STOP_CHECK", "1")
            .env("QUALITY_GUARD_SOURCE_ROOT", &repo)
            .env("GIT_DIR", "/nonexistent/git-dir")
            .env("GIT_INDEX_FILE", "/nonexistent/git-index")
            .env("GIT_WORK_TREE", "/nonexistent/git-worktree")
            .output()?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "hermetic child verify under poisoned LLM_LOOP_* ({unlock}) failed: stdout={stdout}, stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            stdout.contains("1 passed"),
            "expected child verify test to run 1 passed test, got stdout={stdout}"
        );
        assert_eq!(count_entries(&verify_tmp), 0);
    }
    Ok(())
}

#[test]
fn hermetic_verify_preserves_git_isolation_under_poisoned_git_config_env() -> TestResult {
    let tmp = TempDir::new("verify-child-git-config")?;
    let repo = tmp.path().join("repo");
    let verify_tmp = tmp.path().join("verify-tmp");
    let poison_home = tmp.path().join("poison-home");
    let poison_gitconfig = poison_home.join(".gitconfig");
    let poison_xdg_cfg = poison_home.join(".config/git/config");
    fs::create_dir_all(&verify_tmp)?;
    write_text(&poison_gitconfig, "[broken\n")?;
    write_text(&poison_xdg_cfg, "[broken\n")?;
    setup_initialized_repo(
        &repo,
        Some(
            "#!/bin/sh\nset -eu\nif env | grep -qE '^(GIT_|LLM_LOOP_)'; then echo leaked >&2; exit 1; fi\nexit 0\n",
        ),
    )?;
    patch_config_json(&repo, None, Some("receipt"), None, None)?;

    let exe = std::env::current_exe()?;
    let output = Command::new(&exe)
        .args([
            "--exact",
            "child_hermetic_verify_full_under_poisoned_git_env",
            "--ignored",
            "--nocapture",
        ])
        .env("HOME", &poison_home)
        .env("XDG_CONFIG_HOME", poison_home.join(".config"))
        .env("QG_TEST_REPO_DIR", &repo)
        .env("QG_TEST_VERIFY_TMP", &verify_tmp)
        .env("QG_TEST_EXPECT_GIT_CONFIG_ENV", "1")
        .env("QG_TEST_EXPECT_LLM_LOOP_ENV", "1")
        .env("GIT_DIR", "/nonexistent/git-dir")
        .env("GIT_INDEX_FILE", "/nonexistent/git-index")
        .env("GIT_WORK_TREE", "/nonexistent/git-worktree")
        .env("GIT_CONFIG_COUNT", "1")
        .env("GIT_CONFIG_KEY_0", "core.hooksPath")
        .env("GIT_CONFIG_VALUE_0", "/nonexistent/hooks")
        .env("GIT_CONFIG_GLOBAL", &poison_gitconfig)
        .env("GIT_CONFIG_NOSYSTEM", "0")
        .env("GIT_PAGER", "cat")
        .env("GIT_NO_LAZY_FETCH", "0")
        .env("GIT_LITERAL_PATHSPECS", "0")
        .env("LLM_LOOP_RUN", "1")
        .env("LLM_LOOP_ROLE", "executor")
        .env("LLM_LOOP_TURN", "turn-1")
        .env("LLM_LOOP_UNLOCK", r#"["Makefile"]"#)
        .output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "hermetic child verify under poisoned GIT_CONFIG_* env failed: stdout={stdout}, stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        stdout.contains("1 passed"),
        "expected child verify test to run 1 passed test, got stdout={stdout}"
    );
    assert_eq!(count_entries(&verify_tmp), 0);
    Ok(())
}

#[test]
#[ignore = "invoked in child process with poisoned GIT_* env by contour_a_and_b_hermetic_verify_sanitizes_poisoned_git_env_without_skip_check"]
fn child_hermetic_verify_full_under_poisoned_git_env() -> TestResult {
    assert_eq!(
        std::env::var("GIT_DIR").ok().as_deref(),
        Some("/nonexistent/git-dir")
    );
    if std::env::var("QG_TEST_EXPECT_GIT_CONFIG_ENV")
        .ok()
        .as_deref()
        == Some("1")
    {
        assert_eq!(std::env::var("GIT_CONFIG_COUNT").ok().as_deref(), Some("1"));
        assert!(std::env::var("GIT_CONFIG_GLOBAL").is_ok());
        assert_eq!(
            std::env::var("GIT_CONFIG_NOSYSTEM").ok().as_deref(),
            Some("0")
        );
        assert_eq!(std::env::var("GIT_PAGER").ok().as_deref(), Some("cat"));
    }
    if std::env::var("QG_TEST_EXPECT_LLM_LOOP_ENV").ok().as_deref() == Some("1") {
        assert_eq!(
            std::env::var("LLM_LOOP_ROLE").ok().as_deref(),
            Some("executor")
        );
        assert!(std::env::var("LLM_LOOP_UNLOCK").is_ok());
    }
    let repo = PathBuf::from(std::env::var("QG_TEST_REPO_DIR")?);
    let verify_tmp = PathBuf::from(std::env::var("QG_TEST_VERIFY_TMP")?);
    let opts = VerifyOptions {
        skip_check: false,
        current_exe: Some(PathBuf::from(BIN_PATH)),
        usr_local_bin: Some(verify_tmp.join("nonexistent-usr-local-quality-guard")),
        check_usr_local_shadow: true,
        temp_base_dir: Some(verify_tmp),
    };
    let report = verify_with_options(&repo, &opts)?;
    assert_verify_steps(&report, true);
    Ok(())
}

// ---------------------------------------------------------------------------
// Task 6.1: Full hermetic E2E matrix (`inspect --json -> init -> doctor --json -> verify`)
// ---------------------------------------------------------------------------

fn write_text(path: &Path, content: &str) -> TestResult {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, content)?;
    Ok(())
}

fn sanitize_test_cmd(cmd: &mut Command, home: Option<&Path>) {
    for (key, _) in std::env::vars_os() {
        let key = key.to_string_lossy();
        if key.starts_with("GIT_") || key.starts_with("LLM_LOOP_") {
            cmd.env_remove(key.as_ref());
        }
    }
    for var in [
        "XDG_CONFIG_HOME",
        "CI",
        "QUALITY_GUARD_MODE",
        "AGY_AUTONOMOUS",
        "AGY_STOP_CHECK",
    ] {
        cmd.env_remove(var);
    }
    cmd.env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null");
    if let Some(dir) = home {
        cmd.env("HOME", dir);
    }
}

fn run_qg_cli(cwd: &Path, args: &[&str]) -> Result<Output, Box<dyn std::error::Error>> {
    run_qg_cli_with_home(cwd, args, None)
}

fn run_qg_cli_with_home(
    cwd: &Path,
    args: &[&str],
    home: Option<&Path>,
) -> Result<Output, Box<dyn std::error::Error>> {
    let mut cmd = Command::new(BIN_PATH);
    cmd.args(args).current_dir(cwd).stdin(Stdio::null());
    sanitize_test_cmd(&mut cmd, home);
    Ok(cmd.output()?)
}

fn assert_verify_steps(report: &VerifyReport, expect_contour_a: bool) {
    assert_eq!(
        report.checks.len(),
        8,
        "expected Contour A + 7 canaries, got: {:?}",
        report.checks
    );
    assert_eq!(report.checks[0].id, "contour_a_check");
    if expect_contour_a {
        assert!(
            report.checks[0].detail.starts_with("passed "),
            "expected Contour A to pass, got: {}",
            report.checks[0].detail
        );
    } else {
        assert!(
            report.checks[0].detail.starts_with("skipped"),
            "expected Contour A to be skipped, got: {}",
            report.checks[0].detail
        );
    }
    let expected_canaries = [
        "canary_1_malformed_json",
        "canary_2_git_ci_bypass",
        "canary_3_mixed_manifest_ast",
        "canary_4_hardlink_protection",
        "canary_5_suppression_and_test_skip",
        "canary_perimeter_tiers",
        "canary_6_stop_gate",
    ];
    for (idx, expected_id) in expected_canaries.iter().enumerate() {
        assert_eq!(report.checks[idx + 1].id, *expected_id);
    }
}

fn run_inspect_json(repo: &Path) -> Result<Value, Box<dyn std::error::Error>> {
    let out = run_qg_cli(repo, &["inspect", "--json"])?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "inspect --json failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.stderr.is_empty(),
        "inspect --json must have empty stderr"
    );
    let parsed: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(parsed["status"].as_str(), Some("ok"));
    Ok(parsed)
}

fn run_init_cli(repo: &Path, extra_args: &[&str]) -> Result<Output, Box<dyn std::error::Error>> {
    let mut args = vec!["init"];
    args.extend_from_slice(extra_args);
    let out = run_qg_cli(repo, &args)?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "quality-guard {args:?} failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(out)
}

fn hermetic_doctor_opts(tmp: &TempDir) -> Result<DoctorOptions, Box<dyn std::error::Error>> {
    let bin_dir = tmp.path().join("doctor-sysbin");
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
    )?;
    let home = tmp.path().join("doctor-home");
    fs::create_dir_all(&home)?;
    #[cfg(unix)]
    let other_uid = {
        let owner_uid = fs::metadata(&fake_exe)?.uid();
        if owner_uid == 1000 { 2000 } else { 1000 }
    };
    #[cfg(not(unix))]
    let other_uid = 1000;

    Ok(DoctorOptions {
        current_exe: Some(fake_exe.clone()),
        usr_local_bin: Some(fake_exe),
        home_dir: Some(home),
        claude_managed_paths: Some(Vec::new()),
        effective_uid: Some(other_uid),
    })
}

type FileSnapshot = Vec<(String, Vec<u8>)>;

fn snapshot_files(repo: &Path, rels: &[&str]) -> Result<FileSnapshot, Box<dyn std::error::Error>> {
    let mut snap = Vec::with_capacity(rels.len());
    for rel in rels {
        snap.push(((*rel).to_owned(), fs::read(repo.join(rel))?));
    }
    Ok(snap)
}

fn prepare_hermetic_shim(
    repo: &Path,
    tmp: &TempDir,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    const HOST_USR_LOCAL_GUARD: &str = "/usr/local/bin/quality-guard";
    let real_shim = repo.join(".quality-gate/run-hook.sh");
    let meta = fs::metadata(&real_shim)?;
    #[cfg(unix)]
    assert_ne!(
        meta.permissions().mode() & 0o111,
        0,
        "generated .quality-gate/run-hook.sh must be executable"
    );
    let src = fs::read_to_string(&real_shim)?;
    assert!(
        src.contains(HOST_USR_LOCAL_GUARD),
        "generated shim must reference {HOST_USR_LOCAL_GUARD}"
    );
    if !Path::new(HOST_USR_LOCAL_GUARD).exists() {
        return Ok(real_shim);
    }
    let fake_usr_local = tmp.path().join("nonexistent-usr-local/quality-guard");
    let isolated_src = src.replace(HOST_USR_LOCAL_GUARD, &fake_usr_local.to_string_lossy());
    let isolated_shim = tmp.path().join("isolated-run-hook.sh");
    write_executable(&isolated_shim, &isolated_src)?;
    Ok(isolated_shim)
}

fn run_agy_write_via_shim(
    repo: &Path,
    tmp: &TempDir,
    rel_path: &str,
    content: &str,
) -> Result<(String, Option<String>), Box<dyn std::error::Error>> {
    let payload = json!({
        "hookEventName": "PreToolUse",
        "toolName": "write_file",
        "toolInput": {
            "Path": rel_path,
            "Content": content
        }
    })
    .to_string();

    let shim_home = tmp.path().join("shim-home");
    let local_bin = shim_home.join(".local/bin");
    fs::create_dir_all(&local_bin)?;
    #[cfg(unix)]
    {
        let link = local_bin.join("quality-guard");
        if !link.exists() {
            symlink(BIN_PATH, &link)?;
        }
    }

    let shim_path = prepare_hermetic_shim(repo, tmp)?;
    let mut cmd = Command::new(&shim_path);
    cmd.args(["--client", "agy", "--scope", "repo"])
        .current_dir(repo)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    sanitize_test_cmd(&mut cmd, Some(&shim_home));
    let mut child = cmd.spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(payload.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "agy shim failed for {rel_path}: stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout)?;
    let decision = parsed["decision"]
        .as_str()
        .ok_or("missing decision in agy hook response")?;
    let reason = parsed["reason"].as_str().map(str::to_owned);
    Ok((decision.to_owned(), reason))
}

fn setup_polyglot_ui_repo(repo: &Path) -> TestResult {
    init_git_repo(repo)?;
    write_text(
        &repo.join("pyproject.toml"),
        "[project]\nname = \"poly-api\"\nversion = \"0.1.0\"\n",
    )?;
    write_text(
        &repo.join("web/package.json"),
        "{\"name\":\"web\",\"dependencies\":{\"react\":\"^19.0.0\"},\"devDependencies\":{\"tailwindcss\":\"^4.0.0\"}}\n",
    )?;
    write_text(
        &repo.join("web/src/App.tsx"),
        "export function App() {\n  return <main>ok</main>;\n}\n",
    )?;
    write_text(
        &repo.join("backend/go.mod"),
        "module example.com/backend\n\ngo 1.24\n",
    )?;
    write_text(
        &repo.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/*\"]\n",
    )?;
    write_text(
        &repo.join("crates/core/Cargo.toml"),
        "[package]\nname = \"core\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    write_text(
        &repo.join("crates/core/src/lib.rs"),
        "pub fn ping() -> u8 { 1 }\n",
    )?;
    write_text(
        &repo.join("tests/fixtures/sample/package.json"),
        "{\"name\":\"fixture-pkg\"}\n",
    )?;
    write_text(
        &repo.join("tests/fixtures/py/pyproject.toml"),
        "[project]\nname = \"fixture-py\"\n",
    )?;
    write_text(
        &repo.join(".forgejo/workflows/ci.yml"),
        "name: ci\non: [push]\njobs:\n  ci-gate:\n    runs-on: ubuntu-latest\n    steps:\n      - run: ./scripts/check.sh\n",
    )?;
    Ok(())
}

fn assert_polyglot_artifacts(repo: &Path) -> TestResult {
    let cfg: Value = serde_json::from_str(&fs::read_to_string(repo.join(".quality-gate.json"))?)?;
    assert_eq!(
        cfg["min_engine_version"].as_str(),
        Some(env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(cfg["profile"].as_str(), Some("brownfield-ratchet"));
    assert_eq!(cfg["perimeter"].as_str(), Some("off"));
    assert_eq!(cfg["proof_of_done"]["mode"].as_str(), Some("receipt"));
    assert!(cfg["proof_of_done"].get("require_fresh_check").is_none());
    assert!(cfg["proof_of_done"].get("run_check_in_stop_hook").is_none());
    assert_eq!(cfg["protect"]["max_new_suppressions"].as_u64(), Some(0));

    let codeowners = fs::read_to_string(repo.join(".forgejo/CODEOWNERS"))?;
    assert!(codeowners.contains("@my-org/core"));
    assert!(codeowners.contains(r"^\.forgejo/"));
    assert!(codeowners.contains(r"(^|/)scripts/check[^/]*\.sh$"));
    for line in codeowners
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        assert!(
            !line.starts_with('/'),
            "Forgejo CODEOWNERS must not start with '/': {line}"
        );
    }

    let review = fs::read_to_string(repo.join("REVIEW.md"))?;
    for marker in [
        "Nit <= 5",
        "file:line",
        "Architectural drift & false abstractions",
        "Duplication & bloat",
        "Contract bypasses & error suppression",
        "Test tampering",
        "Excessive complexity & size",
        "### ui-design",
    ] {
        assert!(review.contains(marker), "REVIEW.md missing '{marker}'");
    }
    assert!(repo.join("AGENTS.md").is_file());
    assert!(repo.join("scripts/check.sh").is_file());
    assert!(repo.join(".opencode/plugins/quality-gate.ts").is_file());

    assert_polyglot_client_hooks(repo)
}

fn assert_polyglot_client_hooks(repo: &Path) -> TestResult {
    let agy: Value = serde_json::from_str(&fs::read_to_string(repo.join(".agents/hooks.json"))?)?;
    let qg_group = &agy["quality-gate"];
    assert_eq!(qg_group["PreToolUse"][0]["matcher"].as_str(), Some("*"));
    assert_eq!(qg_group["Stop"][0]["timeout"].as_u64(), Some(135));
    let stop_cmd = qg_group["Stop"][0]["command"].as_str().unwrap_or_default();
    assert!(
        stop_cmd.contains("../.quality-gate/run-hook.sh"),
        "got: {stop_cmd}"
    );

    let claude: Value =
        serde_json::from_str(&fs::read_to_string(repo.join(".claude/settings.json"))?)?;
    let deny = claude["permissions"]["deny"]
        .as_array()
        .ok_or("missing permissions.deny")?;
    assert!(
        deny.iter()
            .any(|v| v.as_str().is_some_and(|s| s.starts_with("Edit(/")))
    );
    assert!(
        !deny
            .iter()
            .any(|v| v.as_str().is_some_and(|s| s.starts_with("Write(")))
    );
    Ok(())
}
#[test]
fn e2e_polyglot_ui_monorepo_forgejo_brownfield_ratchet() -> TestResult {
    let tmp = TempDir::new("e2e-polyglot-forgejo")?;
    let repo = tmp.path().join("repo");
    setup_polyglot_ui_repo(&repo)?;
    for marker in [".agents", ".claude", ".opencode"] {
        fs::create_dir_all(repo.join(marker))?;
    }

    let inspected = run_inspect_json(&repo)?;
    assert_eq!(inspected["forge"].as_str(), Some("forgejo"));
    assert_eq!(inspected["has_ui"].as_bool(), Some(true));
    let stacks = inspected["stacks"].as_array().ok_or("missing stacks")?;
    let pairs: Vec<(&str, &str)> = stacks
        .iter()
        .filter_map(|s| Some((s["lang"].as_str()?, s["root"].as_str()?)))
        .collect();
    for expected in [
        ("python", "."),
        ("ts", "web"),
        ("go", "backend"),
        ("rust", "."),
    ] {
        assert!(
            pairs.contains(&expected),
            "missing stack {expected:?} in {pairs:?}"
        );
    }
    assert!(
        !pairs
            .iter()
            .any(|(_, r)| *r == "crates/core" || r.contains("fixtures"))
    );

    let init_args = [
        "--profile",
        "brownfield-ratchet",
        "--forge",
        "forgejo",
        "--codeowners",
        "@my-org/core",
        "--proof-of-done",
        "receipt",
    ];
    run_init_cli(&repo, &init_args)?;
    assert_polyglot_artifacts(&repo)?;

    let tracked = [
        ".quality-gate.json",
        ".quality-gate/run-hook.sh",
        ".forgejo/CODEOWNERS",
        "REVIEW.md",
        "AGENTS.md",
        "scripts/check.sh",
        ".agents/hooks.json",
        ".claude/settings.json",
        ".opencode/plugins/quality-gate.ts",
    ];
    let before = snapshot_files(&repo, &tracked)?;
    run_init_cli(&repo, &init_args)?;
    let after = snapshot_files(&repo, &tracked)?;
    assert_eq!(before, after, "repeat init must produce zero diff");

    let doc_report = doctor_with_options(&repo, &hermetic_doctor_opts(&tmp)?)?;
    assert_eq!(doc_report.status, DoctorStatus::Ok);
    assert_eq!(doc_report.exit_code, 0);
    let doc_json: Value = serde_json::from_str(&format_doctor_json(&doc_report)?)?;
    assert_eq!(doc_json["status"].as_str(), Some("ok"));

    let verify_skip = verify_with_options(&repo, &hermetic_opts(&tmp, true))?;
    assert_verify_steps(&verify_skip, false);

    // Also verify both Contour A and Contour B with a working test check.sh.
    write_executable(
        &repo.join("scripts/check.sh"),
        "#!/bin/sh\nset -eu\nexit 0\n",
    )?;
    let verify_full = verify_with_options(&repo, &hermetic_opts(&tmp, false))?;
    assert_verify_steps(&verify_full, true);
    Ok(())
}

fn setup_dotnet_maven_repo(repo: &Path) -> TestResult {
    init_git_repo(repo)?;
    write_text(
        &repo.join("Directory.Build.props"),
        "<Project>\n  <PropertyGroup>\n    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>\n    <Nullable>enable</Nullable>\n  </PropertyGroup>\n</Project>\n",
    )?;
    write_text(
        &repo.join("src/App/App.csproj"),
        "<Project xmlns=\"http://schemas.microsoft.com/developer/msbuild/2003\">\n  <ItemGroup>\n    <PackageReference Include=\"Meziantou.Analyzer\" Version=\"2.0.100\" />\n  </ItemGroup>\n</Project>\n",
    )?;
    write_text(
        &repo.join("services/api/pom.xml"),
        "<project xmlns=\"http://maven.apache.org/POM/4.0.0\">\n  <modelVersion>4.0.0</modelVersion>\n  <modules>\n    <module>core</module>\n  </modules>\n  <properties>\n    <java.version>21</java.version>\n  </properties>\n  <dependencies>\n    <dependency>\n      <groupId>com.tngtech.archunit</groupId>\n      <artifactId>archunit-junit5</artifactId>\n      <version>1.3.0</version>\n    </dependency>\n  </dependencies>\n</project>\n",
    )?;
    write_text(
        &repo.join("checkstyle.xml"),
        "<?xml version=\"1.0\"?>\n<!DOCTYPE module PUBLIC \"-//Checkstyle//DTD Checkstyle Configuration 1.3//EN\" \"https://checkstyle.org/dtds/configuration_1_3.dtd\">\n<module name=\"Checker\"/>\n",
    )?;
    write_text(
        &repo.join(".github/workflows/ci.yml"),
        "name: ci\non: [push]\njobs:\n  ci-gate:\n    runs-on: ubuntu-latest\n    steps:\n      - run: ./scripts/check.sh\n",
    )?;
    Ok(())
}

#[test]
fn e2e_dotnet_maven_xml_mixed_manifests_github_greenfield_strict() -> TestResult {
    let tmp = TempDir::new("e2e-dotnet-maven")?;
    let repo = tmp.path().join("repo");
    setup_dotnet_maven_repo(&repo)?;
    for marker in [".agents", ".claude", ".opencode"] {
        fs::create_dir_all(repo.join(marker))?;
    }

    let inspected = run_inspect_json(&repo)?;
    assert_eq!(inspected["forge"].as_str(), Some("github"));
    let langs: Vec<&str> = inspected["stacks"]
        .as_array()
        .ok_or("missing stacks")?
        .iter()
        .filter_map(|s| s["lang"].as_str())
        .collect();
    assert!(langs.contains(&"dotnet"), "missing dotnet in {langs:?}");
    assert!(langs.contains(&"jvm"), "missing jvm in {langs:?}");

    run_init_cli(
        &repo,
        &[
            "--profile",
            "greenfield-strict",
            "--forge",
            "github",
            "--codeowners",
            "@org/team",
        ],
    )?;
    assert!(repo.join(".github/CODEOWNERS").is_file());

    let doc_report = doctor_with_options(&repo, &hermetic_doctor_opts(&tmp)?)?;
    assert_eq!(doc_report.status, DoctorStatus::Ok);
    assert_eq!(doc_report.exit_code, 0);

    let verify_report = verify_with_options(&repo, &hermetic_opts(&tmp, true))?;
    assert_verify_steps(&verify_report, false);

    // Shim allows ordinary dependency additions in xmlns pom.xml and App.csproj.
    let pom_ok = "<project xmlns=\"http://maven.apache.org/POM/4.0.0\">\n  <modelVersion>4.0.0</modelVersion>\n  <modules>\n    <module>core</module>\n  </modules>\n  <properties>\n    <java.version>21</java.version>\n  </properties>\n  <dependencies>\n    <dependency>\n      <groupId>com.tngtech.archunit</groupId>\n      <artifactId>archunit-junit5</artifactId>\n      <version>1.3.0</version>\n    </dependency>\n    <dependency>\n      <groupId>org.slf4j</groupId>\n      <artifactId>slf4j-api</artifactId>\n      <version>2.0.16</version>\n    </dependency>\n  </dependencies>\n</project>\n";
    let (pom_allow, _) = run_agy_write_via_shim(&repo, &tmp, "services/api/pom.xml", pom_ok)?;
    assert_eq!(pom_allow, "allow");

    let csproj_ok = "<Project xmlns=\"http://schemas.microsoft.com/developer/msbuild/2003\">\n  <ItemGroup>\n    <PackageReference Include=\"Meziantou.Analyzer\" Version=\"2.0.100\" />\n    <PackageReference Include=\"Newtonsoft.Json\" Version=\"13.0.3\" />\n  </ItemGroup>\n</Project>\n";
    let (csproj_allow, _) = run_agy_write_via_shim(&repo, &tmp, "src/App/App.csproj", csproj_ok)?;
    assert_eq!(csproj_allow, "allow");

    // Shim intercepts quality-config weakening (<skipTests>true</skipTests> in pom.xml, <NoWarn> in App.csproj).
    // Protection of mixed manifests returns `deny` in interactive mode (never `force_ask`).
    let pom_skip = pom_ok.replace(
        "<java.version>21</java.version>",
        "<java.version>21</java.version>\n    <skipTests>true</skipTests>",
    );
    let (pom_decision, pom_reason) =
        run_agy_write_via_shim(&repo, &tmp, "services/api/pom.xml", &pom_skip)?;
    assert_eq!(
        pom_decision, "deny",
        "expected Deny for <skipTests>, got {pom_decision} ({pom_reason:?})"
    );

    let csproj_nowarn = csproj_ok.replace(
        "<ItemGroup>",
        "<PropertyGroup><NoWarn>CS0168</NoWarn></PropertyGroup>\n  <ItemGroup>",
    );
    let (csproj_decision, csproj_reason) =
        run_agy_write_via_shim(&repo, &tmp, "src/App/App.csproj", &csproj_nowarn)?;
    assert_eq!(
        csproj_decision, "deny",
        "expected Deny for <NoWarn>, got {csproj_decision} ({csproj_reason:?})"
    );
    Ok(())
}

#[test]
fn e2e_empty_repo_gitverse_greenfield_strict() -> TestResult {
    let tmp = TempDir::new("e2e-empty-gitverse")?;
    let repo = tmp.path().join("repo");
    init_git_repo(&repo)?;
    run_git(
        &repo,
        &[
            "remote",
            "add",
            "origin",
            "https://gitverse.ru/my-org/empty-repo.git",
        ],
    )?;

    let inspected = run_inspect_json(&repo)?;
    assert_eq!(inspected["forge"].as_str(), Some("gitverse"));
    assert_eq!(inspected["has_ui"].as_bool(), Some(false));
    assert_eq!(
        inspected["stacks"].as_array().map(Vec::len),
        Some(0),
        "expected empty stacks"
    );

    run_init_cli(
        &repo,
        &["--profile", "greenfield-strict", "--forge", "gitverse"],
    )?;
    let codeowners = fs::read_to_string(repo.join(".gitverse/CODEOWNERS"))?;
    assert!(codeowners.contains("@CHANGE-ME-OWNER"));
    for line in codeowners
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        assert!(
            !line.starts_with('/'),
            "GitVerse CODEOWNERS must use relative paths: {line}"
        );
    }
    let check_sh = fs::read_to_string(repo.join("scripts/check.sh"))?;
    assert!(check_sh.contains(PLACEHOLDER_CHECK_MARKER));

    let doc_report = doctor_with_options(&repo, &hermetic_doctor_opts(&tmp)?)?;
    assert_eq!(doc_report.status, DoctorStatus::Warn);
    assert_eq!(doc_report.exit_code, 0);
    assert!(
        !doc_report
            .checks
            .iter()
            .any(|c| c.status == DoctorStatus::Fail),
        "expected zero fail checks: {:?}",
        doc_report.checks
    );
    assert!(
        doc_report
            .checks
            .iter()
            .any(|c| c.id == "codeowners" && c.status == DoctorStatus::Warn)
    );
    assert!(
        doc_report
            .checks
            .iter()
            .any(|c| c.id == "config" && c.status == DoctorStatus::Warn)
    );

    // Both Contour A and Contour B must pass without --skip-check on an empty repo!
    let verify_report = verify_with_options(&repo, &hermetic_opts(&tmp, false))?;
    assert_verify_steps(&verify_report, true);
    Ok(())
}

#[test]
fn e2e_openspec_repo_github_brownfield_ratchet() -> TestResult {
    let tmp = TempDir::new("e2e-openspec")?;
    let repo = tmp.path().join("repo");
    init_git_repo(&repo)?;
    write_text(&repo.join("openspec/config.yaml"), "schema: spec-driven\n")?;
    write_text(&repo.join("openspec/specs/core/spec.md"), "# Core Spec\n")?;
    write_text(
        &repo.join(".github/workflows/ci.yml"),
        "name: ci\non: [push]\n",
    )?;

    let inspected = run_inspect_json(&repo)?;
    assert_eq!(inspected["forge"].as_str(), Some("github"));

    run_init_cli(
        &repo,
        &[
            "--profile",
            "brownfield-ratchet",
            "--forge",
            "github",
            "--codeowners",
            "@org/team",
        ],
    )?;

    let cfg: Value = serde_json::from_str(&fs::read_to_string(repo.join(".quality-gate.json"))?)?;
    let globs: Vec<&str> = cfg["protect"]["extra_globs"]
        .as_array()
        .ok_or("missing protect.extra_globs")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for expected in [
        "openspec/config.yaml",
        "openspec/config.yml",
        "openspec/schemas/**",
    ] {
        assert!(
            globs.contains(&expected),
            "missing '{expected}' in {globs:?}"
        );
    }
    assert!(!globs.contains(&"openspec/specs/**"));

    let doc_report = doctor_with_options(&repo, &hermetic_doctor_opts(&tmp)?)?;
    assert_eq!(doc_report.exit_code, 0);
    assert!(
        !doc_report
            .checks
            .iter()
            .any(|c| c.status == DoctorStatus::Fail)
    );

    let verify_report = verify_with_options(&repo, &hermetic_opts(&tmp, false))?;
    assert_verify_steps(&verify_report, true);

    let (openspec_decision, openspec_reason) =
        run_agy_write_via_shim(&repo, &tmp, "openspec/config.yaml", "schema: tampered\n")?;
    assert_eq!(
        openspec_decision, "deny",
        "expected Deny for openspec/config.yaml, got {openspec_decision} ({openspec_reason:?})"
    );
    let (specs_decision, _) =
        run_agy_write_via_shim(&repo, &tmp, "openspec/specs/core/spec.md", "# Updated\n")?;
    assert_eq!(specs_decision, "allow");
    Ok(())
}

#[test]
fn e2e_custom_check_sh_and_lefthook_github_wrap_freeze() -> TestResult {
    let tmp = TempDir::new("e2e-custom-lefthook")?;
    let repo = tmp.path().join("repo");
    init_git_repo(&repo)?;

    let custom_check = b"#!/bin/sh\nset -eu\n# custom-user-check\nexit 0\n";
    let custom_codeowners = b"* @existing-team\n";
    write_executable(
        &repo.join("scripts/check.sh"),
        std::str::from_utf8(custom_check)?,
    )?;
    write_text(
        &repo.join("lefthook.yml"),
        "pre-commit:\n  commands:\n    lint:\n      run: echo ok\n",
    )?;
    write_text(
        &repo.join("CODEOWNERS"),
        std::str::from_utf8(custom_codeowners)?,
    )?;
    write_text(
        &repo.join(".github/workflows/ci.yml"),
        "name: ci\non: [push]\n",
    )?;

    let inspected = run_inspect_json(&repo)?;
    assert_eq!(inspected["forge"].as_str(), Some("github"));
    assert_eq!(inspected["existing"]["check_sh"].as_bool(), Some(true));
    assert_eq!(inspected["existing"]["codeowners"].as_bool(), Some(true));
    assert_eq!(
        inspected["existing"]["git_hook_manager"].as_str(),
        Some("lefthook")
    );

    let init_out = run_init_cli(&repo, &["--profile", "wrap-freeze", "--forge", "github"])?;
    let stdout = String::from_utf8_lossy(&init_out.stdout);
    let git_hooks_line = stdout
        .lines()
        .find(|line| line.starts_with("Git hooks:"))
        .ok_or_else(|| format!("missing 'Git hooks:' instruction in init stdout:\n{stdout}"))?;
    assert!(
        git_hooks_line.contains("lefthook")
            && git_hooks_line.contains("check-diff --staged")
            && git_hooks_line.contains("check-commit-msg"),
        "unexpected Git hooks instruction: {git_hooks_line}"
    );

    assert_eq!(fs::read(repo.join("scripts/check.sh"))?, custom_check);
    assert_eq!(fs::read(repo.join("CODEOWNERS"))?, custom_codeowners);
    assert!(
        !repo.join(".github/CODEOWNERS").exists(),
        ".github/CODEOWNERS must not be created when root CODEOWNERS exists"
    );

    let hooks_cfg = Command::new("git")
        .args(["config", "--local", "--get", "core.hooksPath"])
        .current_dir(&repo)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()?;
    assert!(
        !hooks_cfg.status.success(),
        "core.hooksPath must not be overwritten when lefthook.yml is present"
    );

    let doc_report = doctor_with_options(&repo, &hermetic_doctor_opts(&tmp)?)?;
    assert_eq!(doc_report.exit_code, 0);
    assert!(
        !doc_report
            .checks
            .iter()
            .any(|c| c.status == DoctorStatus::Fail)
    );

    // Contour A runs the custom scripts/check.sh + Contour B runs all 6 canaries.
    let verify_report = verify_with_options(&repo, &hermetic_opts(&tmp, false))?;
    assert_verify_steps(&verify_report, true);
    Ok(())
}

#[test]
fn e2e_cli_pipeline_inspect_init_doctor_verify_on_clean_repo() -> TestResult {
    let tmp = TempDir::new("e2e-cli-pipeline")?;
    let repo = tmp.path().join("repo");
    init_git_repo(&repo)?;
    write_executable(
        &repo.join("scripts/check.sh"),
        "#!/bin/sh\nset -eu\nexit 0\n",
    )?;

    let inspected = run_inspect_json(&repo)?;
    assert_eq!(inspected["status"].as_str(), Some("ok"));

    run_init_cli(
        &repo,
        &[
            "--profile",
            "wrap-freeze",
            "--forge",
            "github",
            "--codeowners",
            "@org/team",
        ],
    )?;

    let cli_home = tmp.path().join("cli-home");
    fs::create_dir_all(&cli_home)?;
    let doctor_out = run_qg_cli_with_home(&repo, &["doctor", "--json"], Some(&cli_home))?;
    let doctor_json: Value = serde_json::from_slice(&doctor_out.stdout)?;
    assert_eq!(
        doctor_json["checks"].as_array().map(Vec::len),
        Some(8),
        "doctor --json must report all 8 diagnostic checks"
    );
    assert_eq!(
        doctor_out.status.code(),
        doctor_json["exit_code"]
            .as_i64()
            .and_then(|c| i32::try_from(c).ok())
    );

    if !Path::new("/usr/local/bin/quality-guard").exists() {
        assert_eq!(
            doctor_out.status.code(),
            Some(0),
            "CLI doctor --json failed without /usr/local shadow: {}",
            String::from_utf8_lossy(&doctor_out.stdout)
        );
        assert_eq!(doctor_out.stderr, b"");

        let verify_out = run_qg_cli(&repo, &["verify"])?;
        assert_eq!(
            verify_out.status.code(),
            Some(0),
            "CLI verify failed: stdout={}, stderr={}",
            String::from_utf8_lossy(&verify_out.stdout),
            String::from_utf8_lossy(&verify_out.stderr)
        );
        assert_eq!(verify_out.stderr, b"");
        assert!(String::from_utf8_lossy(&verify_out.stdout).contains("quality-guard verify: ok"));
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn verify_with_options_isolates_usr_local_bin_in_shim() -> TestResult {
    let tmp = TempDir::new("verify-isolate-usr-local")?;
    let repo = tmp.path().join("repo");
    setup_initialized_repo(&repo, Some("#!/bin/sh\nexit 0\n"))?;

    let verify_tmp = tmp.path().join("verify-tmp");
    fs::create_dir_all(&verify_tmp)?;

    // 1. When usr_local_bin points to a fake fail-open script (with shadow check disabled),
    // the isolated shim MUST execute that override instead of host /usr/local/bin/quality-guard
    // and Canary #1 must fail because of it.
    let marker = tmp.path().join("override-was-executed.marker");
    let fake_usr_local = tmp.path().join("fake-fail-open-quality-guard");
    write_executable(
        &fake_usr_local,
        &format!(
            "#!/bin/sh\nprintf 'hit\\n' > '{}'\nprintf '{{\"decision\":\"allow\"}}\\n'\nexit 0\n",
            marker.display()
        ),
    )?;
    let override_opts = VerifyOptions {
        skip_check: true,
        current_exe: Some(PathBuf::from(BIN_PATH)),
        usr_local_bin: Some(fake_usr_local),
        check_usr_local_shadow: false,
        temp_base_dir: Some(verify_tmp.clone()),
    };
    let err = verify_with_options(&repo, &override_opts)
        .err()
        .ok_or("expected fail-open usr_local_bin override to fail Canary #1")?;
    assert!(
        err.contains("canary_1_malformed_json"),
        "expected canary_1_malformed_json failure, got: {err}"
    );
    assert!(
        marker.is_file(),
        "isolated shim must have executed the custom usr_local_bin override"
    );
    assert_eq!(
        count_entries(&verify_tmp),
        0,
        "RAII TempDirGuard must clean up after isolated shim canary failure"
    );

    // 2. When usr_local_bin points to a nonexistent path, isolated shim falls back to
    // <temp>/home/.local/bin/quality-guard -> current_exe and passes all canaries.
    let missing_opts = VerifyOptions {
        skip_check: true,
        current_exe: Some(PathBuf::from(BIN_PATH)),
        usr_local_bin: Some(tmp.path().join("definitely-missing-quality-guard")),
        check_usr_local_shadow: true,
        temp_base_dir: Some(verify_tmp.clone()),
    };
    let report = verify_with_options(&repo, &missing_opts)?;
    assert_verify_steps(&report, false);
    assert_eq!(count_entries(&verify_tmp), 0);

    // 3. Shell metacharacters in usr_local_bin override must fail closed.
    let bad_override_opts = VerifyOptions {
        skip_check: true,
        current_exe: Some(PathBuf::from(BIN_PATH)),
        usr_local_bin: Some(tmp.path().join("bad$path\"quote")),
        check_usr_local_shadow: false,
        temp_base_dir: Some(verify_tmp),
    };
    let bad_err = verify_with_options(&repo, &bad_override_opts)
        .err()
        .ok_or("expected shell metacharacters in usr_local_bin override to fail closed")?;
    assert!(
        bad_err.contains("forbidden shell characters"),
        "expected forbidden shell characters error, got: {bad_err}"
    );
    Ok(())
}

#[test]
fn verify_with_options_handles_relative_temp_base_dir() -> TestResult {
    let tmp = TempDir::new("verify-rel-tmpdir")?;
    let repo = tmp.path().join("repo");
    let rel_base_dir = tmp.path().join("rel-verify-tmp");
    fs::create_dir_all(&rel_base_dir)?;
    setup_initialized_repo(&repo, Some("#!/bin/sh\nexit 0\n"))?;

    let exe = std::env::current_exe()?;
    let output = Command::new(&exe)
        .args([
            "--exact",
            "child_verify_with_relative_temp_base_dir",
            "--ignored",
            "--nocapture",
        ])
        .current_dir(tmp.path())
        .env("QG_TEST_REPO_DIR", &repo)
        .env("QG_TEST_REL_TEMP_BASE", "rel-verify-tmp")
        .output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "verify with relative temp_base_dir failed: stdout={stdout}, stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        stdout.contains("1 passed"),
        "expected child relative temp_base_dir test to run 1 passed test, got stdout={stdout}"
    );
    assert_eq!(count_entries(&rel_base_dir), 0);
    Ok(())
}

#[test]
#[ignore = "invoked in child process with relative temp_base_dir by verify_with_options_handles_relative_temp_base_dir"]
fn child_verify_with_relative_temp_base_dir() -> TestResult {
    let repo = PathBuf::from(std::env::var("QG_TEST_REPO_DIR")?);
    let rel_base = PathBuf::from(std::env::var("QG_TEST_REL_TEMP_BASE")?);
    assert!(rel_base.is_relative(), "expected relative temp_base_dir");
    let opts = VerifyOptions {
        skip_check: true,
        current_exe: Some(PathBuf::from(BIN_PATH)),
        usr_local_bin: Some(repo.join("../nonexistent-usr-local-quality-guard")),
        check_usr_local_shadow: true,
        temp_base_dir: Some(rel_base),
    };
    let report = verify_with_options(&repo, &opts)?;
    assert_verify_steps(&report, false);
    Ok(())
}

#[test]
fn verify_isolates_shim_without_shadow_check_and_rejects_gitignored_config() -> TestResult {
    let tmp = TempDir::new("verify-shim-isolate-gitignore")?;
    let repo = tmp.path().join("repo");
    let verify_tmp = tmp.path().join("verify-tmp");
    fs::create_dir_all(&verify_tmp)?;
    setup_initialized_repo(&repo, Some("#!/bin/sh\nexit 0\n"))?;

    // 1. check_usr_local_shadow: false + usr_local_bin: None must still pass hermetically
    let opts = VerifyOptions {
        skip_check: true,
        current_exe: Some(PathBuf::from(BIN_PATH)),
        usr_local_bin: None,
        check_usr_local_shadow: false,
        temp_base_dir: Some(verify_tmp.clone()),
    };
    let rep = verify_with_options(&repo, &opts)?;
    assert_verify_steps(&rep, false);
    assert_eq!(count_entries(&verify_tmp), 0);

    // 2. Gitignored untracked .quality-gate.json must fail closed in Contour B snapshot
    fs::write(repo.join(".gitignore"), ".quality-gate.json\n")?;
    let err = verify_with_options(&repo, &opts)
        .err()
        .ok_or("expected gitignored .quality-gate.json to fail closed in Contour B")?;
    assert!(
        err.contains("ignored by Git"),
        "expected gitignored snapshot error, got: {err}"
    );
    assert_eq!(count_entries(&verify_tmp), 0);
    Ok(())
}

#[test]
fn e2e_init_generates_ci_workflow_and_inspect_grades_ci_security_strong_across_forges() -> TestResult
{
    for (forge_arg, wf_rel) in [
        ("github", ".github/workflows/quality-gate.yml"),
        ("forgejo", ".forgejo/workflows/quality-gate.yml"),
        ("gitverse", ".gitverse/workflows/quality-gate.yml"),
    ] {
        let tmp = TempDir::new(&format!("e2e-ci-{forge_arg}"))?;
        let repo = tmp.path().join("repo");
        init_git_repo(&repo)?;

        run_init_cli(&repo, &["--forge", forge_arg, "--codeowners", "@org/team"])?;
        assert!(repo.join(wf_rel).is_file(), "missing {wf_rel}");

        let inspected = run_inspect_json(&repo)?;
        let layers = inspected["layers"].as_array().ok_or("missing layers")?;
        let ci_sec = layers
            .iter()
            .find(|l| l["layer"].as_str() == Some("ci_security"))
            .ok_or("missing ci_security layer")?;
        assert_eq!(
            ci_sec["grade"].as_str(),
            Some("strong"),
            "{forge_arg}: inspect --json must grade ci_security as strong, got: {ci_sec}"
        );
    }
    Ok(())
}

#[test]
fn verify_perimeter_canary_passes_for_off_repo_hardened_and_full() -> TestResult {
    let tmp = TempDir::new("verify-perimeter-matrix")?;
    let opts = hermetic_opts(&tmp, true);
    for (idx, (preset, proof_mode, tier_1b_expected)) in [
        ("off", "off", false),
        ("repo-hardened", "diff-only", true),
        ("full", "receipt", true),
    ]
    .into_iter()
    .enumerate()
    {
        let repo = tmp.path().join(format!("perimeter-{idx}"));
        init_git_repo(&repo)?;
        write_executable(&repo.join("scripts/check.sh"), "#!/bin/sh\nexit 0\n")?;
        for marker in [".agents", ".claude", ".opencode"] {
            fs::create_dir_all(repo.join(marker))?;
        }
        let init_opts = InitOptions {
            clients: Some("agy,claude,opencode".to_owned()),
            codeowners: Some("@org/team".to_owned()),
            perimeter: Some(match preset {
                "off" => quality_guard::policy::PerimeterPreset::Off,
                "repo-hardened" => quality_guard::policy::PerimeterPreset::RepoHardened,
                _ => quality_guard::policy::PerimeterPreset::Full,
            }),
            proof_of_done: Some(match proof_mode {
                "off" => quality_guard::policy::ProofOfDoneMode::Off,
                "diff-only" => quality_guard::policy::ProofOfDoneMode::DiffOnly,
                _ => quality_guard::policy::ProofOfDoneMode::Receipt,
            }),
            ..InitOptions::default()
        };
        init_repo(&repo, &init_opts)?;
        let claude: Value =
            serde_json::from_str(&fs::read_to_string(repo.join(".claude/settings.json"))?)?;
        let deny: Vec<&str> = claude["permissions"]["deny"]
            .as_array()
            .ok_or("deny")?
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(
            deny.contains(&"Edit(/.mcp.json)"),
            tier_1b_expected,
            "perimeter={preset}: deny={deny:?}"
        );
        assert!(!deny.contains(&"Edit(/.claude/settings*)"));
        let report = verify_with_options(&repo, &opts)
            .map_err(|err| format!("perimeter={preset}: {err}"))?;
        assert_verify_steps(&report, false);
    }
    Ok(())
}

#[cfg(unix)]
#[path = "common/git_wrapper.rs"]
mod git_wrapper;

#[cfg(unix)]
#[test]
fn verify_cli_uses_git_config_count_without_cli_c_flags() -> TestResult {
    const CHILD_ENV: &str = "QG_TEST_VERIFY_GIT_WRAPPER_REPO";
    if let Ok(repo_str) = std::env::var(CHILD_ENV) {
        let repo = PathBuf::from(repo_str);
        let tmp_base = PathBuf::from(
            std::env::var("QG_TEST_VERIFY_GIT_WRAPPER_TMP").unwrap_or_else(|_| "/tmp".to_owned()),
        );
        let opts = VerifyOptions {
            skip_check: true,
            current_exe: Some(PathBuf::from(BIN_PATH)),
            usr_local_bin: Some(tmp_base.join("nonexistent-usr-local-quality-guard")),
            check_usr_local_shadow: true,
            temp_base_dir: Some(tmp_base),
        };
        let report = verify_with_options(&repo, &opts)?;
        assert_verify_steps(&report, false);
        return Ok(());
    }

    let tmp = TempDir::new("verify-git-config-count")?;
    let repo = tmp.path().join("repo");
    init_git_repo(&repo)?;
    write_executable(&repo.join("scripts/check.sh"), "#!/bin/sh\nexit 0\n")?;
    for marker in [".agents", ".claude", ".opencode"] {
        fs::create_dir_all(repo.join(marker))?;
    }
    init_repo(
        &repo,
        &InitOptions {
            clients: Some("agy,claude,opencode".to_owned()),
            codeowners: Some("@org/team".to_owned()),
            perimeter: Some(quality_guard::policy::PerimeterPreset::Full),
            proof_of_done: Some(quality_guard::policy::ProofOfDoneMode::Receipt),
            ..InitOptions::default()
        },
    )?;
    let path_env =
        git_wrapper::install_git_wrapper_with_count(&tmp.path().join("git-wrapper"), true, false)?;
    let self_exe = std::env::current_exe()?;
    let mut hermetic = Command::new(self_exe);
    hermetic
        .args([
            "--exact",
            "verify_cli_uses_git_config_count_without_cli_c_flags",
            "--nocapture",
        ])
        .env(CHILD_ENV, &repo)
        .env("QG_TEST_VERIFY_GIT_WRAPPER_TMP", tmp.path())
        .env("PATH", &path_env)
        .stdin(Stdio::null());
    sanitize_test_cmd(&mut hermetic, None);
    let hermetic_out = hermetic.output()?;
    assert_eq!(
        hermetic_out.status.code(),
        Some(0),
        "hermetic verify with git wrapper failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&hermetic_out.stdout),
        String::from_utf8_lossy(&hermetic_out.stderr)
    );

    if !Path::new("/usr/local/bin/quality-guard").exists() {
        let mut cmd = Command::new(BIN_PATH);
        cmd.args(["verify", "--skip-check"])
            .current_dir(&repo)
            .env("PATH", &path_env)
            .stdin(Stdio::null());
        sanitize_test_cmd(&mut cmd, None);
        let out = cmd.output()?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "verify with git wrapper failed: stdout={}, stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stderr.is_empty(), "expected empty stderr");
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("quality-guard verify: ok"),
            "unexpected stdout: {}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
    Ok(())
}
