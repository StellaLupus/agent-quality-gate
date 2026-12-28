//! Integration tests for two-contour `quality-guard verify [--skip-check]` (tasks 5.1 & 5.2).

mod common;

use std::fs::{self, File};
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use common::TempDir;
use quality_guard::onboarding::init::{InitOptions, init_repo};
use quality_guard::onboarding::verify::{VerifyOptions, format_verify_text, verify_with_options};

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
        codeowners: Some("@org/team".to_owned()),
        ..InitOptions::default()
    };
    init_repo(repo, &init_opts)?;
    Ok(())
}

fn patch_config_json(
    repo: &Path,
    mode: Option<&str>,
    require_fresh_check: Option<bool>,
    run_check_in_stop_hook: Option<bool>,
) -> TestResult {
    let cfg_path = repo.join(".quality-gate.json");
    let raw = fs::read_to_string(&cfg_path)?;
    let mut val: serde_json::Value = serde_json::from_str(&raw)?;
    if let Some(m) = mode {
        val["mode"] = serde_json::Value::String(m.to_owned());
    }
    if let Some(req) = require_fresh_check {
        val["proof_of_done"]["require_fresh_check"] = serde_json::Value::Bool(req);
    }
    if let Some(run_in_stop) = run_check_in_stop_hook {
        val["proof_of_done"]["run_check_in_stop_hook"] = serde_json::Value::Bool(run_in_stop);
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

    // 2. Matrix of mode x require_fresh_check x run_check_in_stop_hook.
    let cases = [
        ("interactive", true, false),
        ("strict", true, false),
        ("interactive", false, false),
        ("strict", false, false),
        ("interactive", true, true),
        ("strict", true, true),
    ];
    for (idx, (mode, require_fresh, run_in_stop)) in cases.iter().enumerate() {
        let repo = tmp.path().join(format!("case-{idx}"));
        let marker = tmp.path().join(format!("check-marker-{idx}"));
        // Script creates a marker outside repo ONLY if executed; we check it ran once (Contour A)
        // and did NOT run a second time inside /tmp during Canary #6 when run_check_in_stop_hook=true.
        let script = format!(
            "#!/bin/sh\nset -eu\nprintf '1\\n' >> '{}'\n",
            marker.display()
        );
        setup_initialized_repo(&repo, Some(&script))?;
        patch_config_json(&repo, Some(mode), Some(*require_fresh), Some(*run_in_stop))?;

        verify_with_options(&repo, &opts).map_err(|err| {
            format!(
                "case ({mode}, require_fresh={require_fresh}, run_in_stop={run_in_stop}) failed: {err}"
            )
        })?;

        let runs = fs::read_to_string(&marker)?.lines().count();
        assert_eq!(
            runs, 1,
            "check.sh must run exactly once (Contour A only, never in /tmp Canary #6) for ({mode}, {require_fresh}, {run_in_stop})"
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
        .env("GIT_DIR", "/nonexistent/git-dir")
        .env("GIT_INDEX_FILE", "/nonexistent/git-index")
        .env("GIT_WORK_TREE", "/nonexistent/git-worktree")
        .output()?;
    assert!(
        output.status.success(),
        "hermetic child verify under poisoned GIT_* env failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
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
    assert!(report.checks.len() >= 7);
    Ok(())
}
