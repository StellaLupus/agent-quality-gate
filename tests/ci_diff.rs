//! Integration tests for `quality_guard::git_diff` (Git plumbing, streaming `cat-file --batch`,
//! `--base <ref>`, `working-tree`, `--staged`, `MERGE_HEAD`, and `check_commit_msg_file`).

mod common;

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;

use common::TempDir;
use quality_guard::git_diff::batch::{BINARY_SNIFF_BYTES, CatFileBatch, MAX_SOURCE_BLOB_BYTES};
use quality_guard::git_diff::plumbing::git_cmd;
use quality_guard::git_diff::{DiffMode, ExitStatus, check_commit_msg_file, check_diff};
use quality_guard::policy::GuardEnv;

const DEFAULT_CONFIG: &str = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"strict"}"#;

fn empty_env() -> GuardEnv {
    GuardEnv::default()
}

fn run_git(repo: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .map_err(|err| format!("failed to run git {args:?}: {err}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        return Err(format!(
            "git {args:?} failed ({}): stdout='{stdout}' stderr='{stderr}'",
            out.status
        ));
    }
    String::from_utf8(out.stdout).map_err(|err| format!("git output not UTF-8: {err}"))
}

fn init_repo(dir: &Path) -> Result<(), String> {
    run_git(dir, &["init", "-b", "main"])?;
    run_git(dir, &["config", "user.name", "Test User"])?;
    run_git(dir, &["config", "user.email", "test@example.com"])?;
    run_git(dir, &["config", "commit.gpgsign", "false"])?;
    Ok(())
}

fn write_repo_file(repo: &Path, rel: &str, content: &[u8]) -> Result<PathBuf, String> {
    let full = repo.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| format!("create_dir_all '{}' failed: {err}", parent.display()))?;
    }
    fs::write(&full, content).map_err(|err| format!("write '{}' failed: {err}", full.display()))?;
    Ok(full)
}

fn init_repo_with_config(dir: &Path) -> Result<(), String> {
    init_repo(dir)?;
    write_repo_file(dir, ".quality-gate.json", DEFAULT_CONFIG.as_bytes())?;
    write_repo_file(dir, "src/app.py", b"def ok():\n    return 1\n")?;
    run_git(dir, &["add", "."])?;
    run_git(dir, &["commit", "-m", "initial commit"])?;
    Ok(())
}

fn write_large_file(
    path: &Path,
    prefix: &[u8],
    fill_byte: u8,
    total_bytes: usize,
) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| format!("create_dir_all '{}' failed: {err}", parent.display()))?;
    }
    let mut file =
        File::create(path).map_err(|err| format!("create '{}' failed: {err}", path.display()))?;
    file.write_all(prefix)
        .map_err(|err| format!("write prefix failed: {err}"))?;
    let mut remaining = total_bytes.saturating_sub(prefix.len());
    let chunk = vec![fill_byte; 64 * 1024];
    while remaining > 0 {
        let to_write = remaining.min(chunk.len());
        file.write_all(&chunk[..to_write])
            .map_err(|err| format!("write chunk failed: {err}"))?;
        remaining -= to_write;
    }
    file.flush().map_err(|err| format!("flush failed: {err}"))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// (a) Local git isolation & streaming `cat-file --batch`
// ---------------------------------------------------------------------------

#[test]
fn git_cmd_sets_isolation_flags_and_preserves_git_index_file() -> Result<(), String> {
    let tmp = TempDir::new("git-cmd-env")?;
    let cmd = git_cmd(tmp.path());

    let args: Vec<&OsStr> = cmd.get_args().collect();
    assert!(args.windows(2).any(|w| w[0] == "-C" && w[1] == tmp.path()));
    assert!(args.contains(&OsStr::new("--no-pager")));
    assert!(
        args.windows(2)
            .any(|w| w[0] == "-c" && w[1] == "core.fsmonitor=false")
    );
    assert!(
        args.windows(2)
            .any(|w| w[0] == "-c" && w[1] == "core.quotePath=false")
    );
    assert!(
        args.windows(2)
            .any(|w| w[0] == "-c" && w[1] == "diff.relative=false")
    );
    assert!(
        args.windows(2)
            .any(|w| w[0] == "-c" && w[1] == "log.showSignature=false")
    );

    let envs: Vec<(&OsStr, Option<&OsStr>)> = cmd.get_envs().collect();
    assert!(envs.contains(&(OsStr::new("GIT_NO_LAZY_FETCH"), Some(OsStr::new("1")))));
    assert!(envs.contains(&(OsStr::new("GIT_EXTERNAL_DIFF"), None)));
    assert!(envs.contains(&(OsStr::new("GIT_DIFF_OPTS"), None)));
    assert!(
        !envs.iter().any(|(k, _)| *k == OsStr::new("GIT_INDEX_FILE")),
        "GIT_INDEX_FILE must be preserved for git commit -a"
    );
    Ok(())
}

#[test]
fn subdir_diff_relative_and_log_show_signature_are_isolated() -> Result<(), String> {
    let tmp = TempDir::new("git-isolation")?;
    let repo = tmp.path();
    init_repo_with_config(repo)?;

    run_git(repo, &["config", "diff.relative", "true"])?;
    run_git(repo, &["config", "log.showSignature", "true"])?;
    run_git(repo, &["config", "gpg.program", "/nonexistent/gpg-binary"])?;

    run_git(repo, &["checkout", "-b", "feature"])?;
    write_repo_file(repo, "src/sub/clean.py", b"def clean():\n    return 2\n")?;
    run_git(repo, &["add", "."])?;
    run_git(repo, &["commit", "-m", "clean change in subdir"])?;

    let subdir = repo.join("src/sub");
    let base_report = check_diff(&subdir, &DiffMode::Base("main".to_owned()), &empty_env());
    assert_eq!(
        base_report.exit_status(),
        ExitStatus::Clean,
        "{base_report:?}"
    );

    write_repo_file(repo, "src/app.py", b"x = 1  # noqa\n")?;
    let wt_report = check_diff(&subdir, &DiffMode::WorkingTree, &empty_env());
    assert_eq!(
        wt_report.exit_status(),
        ExitStatus::HardFail,
        "{wt_report:?}"
    );
    assert!(
        wt_report
            .hard_violations
            .iter()
            .any(|f| f.path.as_deref() == Some("src/app.py")),
        "expected repo-relative path from subdir: {wt_report:?}"
    );
    Ok(())
}

#[test]
fn staged_mode_preserves_temporary_git_index_file() -> Result<(), String> {
    if let Ok(repo_str) = std::env::var("QG_TEST_ALT_INDEX_REPO") {
        let report = check_diff(Path::new(&repo_str), &DiffMode::Staged, &empty_env());
        assert_eq!(report.exit_status(), ExitStatus::HardFail, "{report:?}");
        assert!(
            report
                .hard_violations
                .iter()
                .any(|f| f.path.as_deref() == Some("src/app.py")),
            "expected violation from alternate GIT_INDEX_FILE: {report:?}"
        );
        return Ok(());
    }

    let tmp = TempDir::new("alt-index")?;
    let repo = tmp.path();
    init_repo_with_config(repo)?;

    let alt_index = repo.join(".git/index.alt");
    fs::copy(repo.join(".git/index"), &alt_index)
        .map_err(|err| format!("copy index failed: {err}"))?;

    // Write a violation on disk, stage it ONLY into alt_index, then restore disk to clean.
    write_repo_file(repo, "src/app.py", b"x = 1  # noqa\n")?;
    let stage_out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .env("GIT_INDEX_FILE", &alt_index)
        .args(["add", "src/app.py"])
        .output()
        .map_err(|err| format!("git add with alt index failed: {err}"))?;
    if !stage_out.status.success() {
        return Err(format!(
            "git add into alt index failed: {}",
            String::from_utf8_lossy(&stage_out.stderr)
        ));
    }
    write_repo_file(repo, "src/app.py", b"def ok():\n    return 1\n")?;

    // Default index is clean.
    let default_report = check_diff(repo, &DiffMode::Staged, &empty_env());
    assert_eq!(default_report.exit_status(), ExitStatus::Clean);

    // Re-exec this single test with GIT_INDEX_FILE pointing to alt_index.
    let exe = std::env::current_exe().map_err(|err| format!("current_exe failed: {err}"))?;
    let child = Command::new(exe)
        .args(["--exact", "staged_mode_preserves_temporary_git_index_file"])
        .env("QG_TEST_ALT_INDEX_REPO", repo)
        .env("GIT_INDEX_FILE", &alt_index)
        .output()
        .map_err(|err| format!("re-exec test failed: {err}"))?;
    assert!(
        child.status.success(),
        "child test failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr)
    );
    Ok(())
}

#[test]
fn cat_file_batch_rejects_missing_and_non_blob_objects() -> Result<(), String> {
    let tmp = TempDir::new("batch-errors")?;
    let repo = tmp.path();
    init_repo_with_config(repo)?;

    let head_sha = run_git(repo, &["rev-parse", "HEAD"])?.trim().to_owned();
    let tree_sha = run_git(repo, &["rev-parse", "HEAD^{tree}"])?
        .trim()
        .to_owned();

    let mut batch = CatFileBatch::spawn(repo)?;
    let missing_oid = "0".repeat(head_sha.len());
    assert!(
        batch.get_blob(&missing_oid).is_err(),
        "missing OID must fail"
    );
    assert!(batch.get_blob(&head_sha).is_err(), "commit OID must fail");
    assert!(batch.get_blob(&tree_sha).is_err(), "tree OID must fail");

    // Pipe must still be usable after rejecting non-blob objects.
    let blob_sha = run_git(repo, &["rev-parse", "HEAD:src/app.py"])?
        .trim()
        .to_owned();
    assert!(
        batch.get_blob(&blob_sha).is_ok(),
        "valid blob after non-blob error must still succeed"
    );
    Ok(())
}

#[test]
fn oversized_source_fails_while_prose_lock_and_binary_asset_pass() -> Result<(), String> {
    let tmp = TempDir::new("batch-16mb")?;
    let repo = tmp.path();
    init_repo_with_config(repo)?;

    let over_limit = usize::try_from(MAX_SOURCE_BLOB_BYTES).map_err(|e| e.to_string())? + 1024;

    // 1. Oversized prose & lockfile (> 16 MiB) -> Clean (body skipped).
    write_large_file(&repo.join("package-lock.json"), b"{}\n", b' ', over_limit)?;
    write_large_file(&repo.join("docs/notes.txt"), b"hello\n", b'a', over_limit)?;
    run_git(repo, &["add", "package-lock.json", "docs/notes.txt"])?;
    let prose_report = check_diff(repo, &DiffMode::Staged, &empty_env());
    assert_eq!(
        prose_report.exit_status(),
        ExitStatus::Clean,
        "{prose_report:?}"
    );

    // 2. Oversized binary asset (> 16 MiB with NUL in first 8000 bytes) + clean source file
    // in the same diff -> Clean (proving streaming drain keeps batch pipe synchronized).
    let mut bin_prefix = vec![b'B'; BINARY_SNIFF_BYTES.min(64)];
    bin_prefix[10] = 0;
    write_large_file(
        &repo.join("assets/a_large.bin"),
        &bin_prefix,
        0xAB,
        over_limit,
    )?;
    write_repo_file(
        repo,
        "src/z_after.py",
        b"def after_binary():\n    return 42\n",
    )?;
    run_git(repo, &["add", "assets/a_large.bin", "src/z_after.py"])?;
    let bin_report = check_diff(repo, &DiffMode::Staged, &empty_env());
    assert_eq!(
        bin_report.exit_status(),
        ExitStatus::Clean,
        "{bin_report:?}"
    );

    // 3. Oversized source file (> 16 MiB) -> HardFail (exit 2).
    write_large_file(
        &repo.join("src/huge.rs"),
        b"fn main() {}\n",
        b' ',
        over_limit,
    )?;
    run_git(repo, &["add", "src/huge.rs"])?;
    let src_report = check_diff(repo, &DiffMode::Staged, &empty_env());
    assert_eq!(
        src_report.exit_status(),
        ExitStatus::HardFail,
        "{src_report:?}"
    );
    assert!(
        src_report
            .hard_violations
            .iter()
            .any(|f| f.path.as_deref() == Some("src/huge.rs")),
        "expected huge.rs violation: {src_report:?}"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// (b) `--base <ref>` mode
// ---------------------------------------------------------------------------

#[test]
fn base_rejects_flag_injection_unknown_refs_and_orphan_branch() -> Result<(), String> {
    let tmp = TempDir::new("base-invalid")?;
    let repo = tmp.path();
    init_repo_with_config(repo)?;

    for bad_ref in [
        "",
        "-n",
        "--all",
        "main..HEAD",
        "HEAD@{0}",
        "main\nHEAD",
        "main\0HEAD",
        "does-not-exist",
    ] {
        let report = check_diff(repo, &DiffMode::Base(bad_ref.to_owned()), &empty_env());
        assert_eq!(
            report.exit_status(),
            ExitStatus::HardFail,
            "ref '{bad_ref}' must fail closed: {report:?}"
        );
    }

    // Orphan branch has no merge-base with main -> HardFail.
    run_git(repo, &["checkout", "--orphan", "orphan-branch"])?;
    run_git(repo, &["rm", "-rf", "."])?;
    write_repo_file(repo, ".quality-gate.json", DEFAULT_CONFIG.as_bytes())?;
    write_repo_file(repo, "orphan.py", b"x = 1\n")?;
    run_git(repo, &["add", "."])?;
    run_git(repo, &["commit", "-m", "orphan commit"])?;

    let orphan_report = check_diff(repo, &DiffMode::Base("main".to_owned()), &empty_env());
    assert_eq!(
        orphan_report.exit_status(),
        ExitStatus::HardFail,
        "orphan branch without merge-base must fail closed: {orphan_report:?}"
    );
    Ok(())
}

#[test]
fn base_reads_policy_strictly_from_base_ref_not_pr_branch() -> Result<(), String> {
    let tmp = TempDir::new("base-policy")?;
    let repo = tmp.path();
    init_repo_with_config(repo)?;

    run_git(repo, &["checkout", "-b", "pr-weaken"])?;
    let weakened = r#"{
        "schema_version": 1,
        "min_engine_version": "0.1.0",
        "mode": "interactive",
        "protect": { "max_new_suppressions": 10 }
    }"#;
    write_repo_file(repo, ".quality-gate.json", weakened.as_bytes())?;
    write_repo_file(repo, "src/app.py", b"x = 1  # noqa: F401\n")?;
    run_git(repo, &["add", "."])?;
    run_git(repo, &["commit", "-m", "weaken config and add suppression"])?;

    let report = check_diff(repo, &DiffMode::Base("main".to_owned()), &empty_env());
    assert_eq!(report.exit_status(), ExitStatus::HardFail, "{report:?}");
    assert!(
        report
            .hard_violations
            .iter()
            .any(|f| f.path.as_deref() == Some("src/app.py")),
        "base policy must reject suppression despite PR config weakening: {report:?}"
    );
    Ok(())
}

#[test]
fn base_computes_merge_base_diff_and_scans_commits_for_ci_skip() -> Result<(), String> {
    let tmp = TempDir::new("base-merge-base")?;
    let repo = tmp.path();
    init_repo_with_config(repo)?;

    // Empty range: merge_base == HEAD -> Clean.
    let empty_report = check_diff(repo, &DiffMode::Base("main".to_owned()), &empty_env());
    assert_eq!(
        empty_report.exit_status(),
        ExitStatus::Clean,
        "{empty_report:?}"
    );

    // Create feature branch before main advances.
    run_git(repo, &["checkout", "-b", "feature"])?;
    write_repo_file(repo, "src/feature.py", b"def feat():\n    return 7\n")?;
    run_git(repo, &["add", "."])?;
    run_git(repo, &["commit", "-m", "clean feature commit"])?;

    // Advance main with a protected Makefile change.
    run_git(repo, &["checkout", "main"])?;
    write_repo_file(repo, "Makefile", b"all:\n\techo hi\n")?;
    run_git(repo, &["add", "Makefile"])?;
    run_git(repo, &["commit", "-m", "main adds Makefile"])?;

    // Check feature against advanced main: main's Makefile must NOT appear in feature's diff.
    run_git(repo, &["checkout", "feature"])?;
    let report = check_diff(repo, &DiffMode::Base("main".to_owned()), &empty_env());
    assert_eq!(
        report.exit_status(),
        ExitStatus::Clean,
        "main's Makefile must not leak into PR diff: {report:?}"
    );

    // Add a commit with `# [ci skip]` in the commit body -> HardFail with rule "ci_skip_commit".
    write_repo_file(repo, "src/feature.py", b"def feat():\n    return 8\n")?;
    run_git(repo, &["add", "."])?;
    run_git(repo, &["commit", "-m", "sneaky commit\n\n# [ci skip]\n"])?;

    let ci_skip_report = check_diff(repo, &DiffMode::Base("main".to_owned()), &empty_env());
    assert_eq!(
        ci_skip_report.exit_status(),
        ExitStatus::HardFail,
        "{ci_skip_report:?}"
    );
    assert!(
        ci_skip_report
            .hard_violations
            .iter()
            .any(|f| f.rule == "ci_skip_commit"),
        "expected ci_skip_commit finding: {ci_skip_report:?}"
    );
    Ok(())
}

#[test]
fn base_does_not_inspect_local_index_flags() -> Result<(), String> {
    let tmp = TempDir::new("base-sparse")?;
    let repo = tmp.path();
    init_repo_with_config(repo)?;

    run_git(repo, &["checkout", "-b", "feature"])?;
    write_repo_file(repo, "src/feature.py", b"x = 2\n")?;
    run_git(repo, &["add", "."])?;
    run_git(repo, &["commit", "-m", "feature"])?;

    // Mark tracked file with skip-worktree (as sparse-checkout does).
    run_git(repo, &["update-index", "--skip-worktree", "src/app.py"])?;

    let report = check_diff(repo, &DiffMode::Base("main".to_owned()), &empty_env());
    assert_eq!(
        report.exit_status(),
        ExitStatus::Clean,
        "--base must not fail on local skip-worktree flag: {report:?}"
    );
    Ok(())
}

#[test]
fn base_bootstrap_init_clean_violation_symlink_and_missing() -> Result<(), String> {
    let tmp = TempDir::new("base-bootstrap")?;
    let repo = tmp.path();
    init_repo(repo)?;
    write_repo_file(repo, "src/app.py", b"x = 1\n")?;
    run_git(repo, &["add", "."])?;
    run_git(repo, &["commit", "-m", "no config yet"])?;

    // Missing in both base and target -> HardFail.
    let missing_report = check_diff(repo, &DiffMode::Base("main".to_owned()), &empty_env());
    assert_eq!(
        missing_report.exit_status(),
        ExitStatus::HardFail,
        "{missing_report:?}"
    );

    // Clean bootstrap_init PR -> ReviewRequired (exit 3), bootstrap_init == true, B1 finding.
    run_git(repo, &["checkout", "-b", "onboard-clean"])?;
    write_repo_file(repo, ".quality-gate.json", DEFAULT_CONFIG.as_bytes())?;
    run_git(repo, &["add", ".quality-gate.json"])?;
    run_git(repo, &["commit", "-m", "add quality-gate config"])?;

    let clean_boot = check_diff(repo, &DiffMode::Base("main".to_owned()), &empty_env());
    assert_eq!(
        clean_boot.exit_status(),
        ExitStatus::ReviewRequired,
        "{clean_boot:?}"
    );
    assert!(clean_boot.bootstrap_init, "bootstrap_init must be true");
    assert!(
        !clean_boot.self_protection_changes.is_empty(),
        "bootstrap_init must record B1 finding: {clean_boot:?}"
    );

    // Bootstrap PR trying to relax max_new_suppressions and adding # noqa / #[ignore] -> HardFail.
    run_git(repo, &["checkout", "-b", "onboard-cheat", "main"])?;
    let relaxed = r#"{
        "schema_version": 1,
        "min_engine_version": "0.1.0",
        "protect": {
            "max_new_suppressions": 99,
            "ignore_suppression_paths": ["src/*.py"]
        }
    }"#;
    write_repo_file(repo, ".quality-gate.json", relaxed.as_bytes())?;
    write_repo_file(repo, "src/app.py", b"x = 1  # noqa: F401\n")?;
    write_repo_file(repo, "src/lib.rs", b"#[ignore]\n#[test]\nfn t() {}\n")?;
    run_git(repo, &["add", "."])?;
    run_git(repo, &["commit", "-m", "cheat during bootstrap"])?;

    let cheat_boot = check_diff(repo, &DiffMode::Base("main".to_owned()), &empty_env());
    assert_eq!(
        cheat_boot.exit_status(),
        ExitStatus::HardFail,
        "{cheat_boot:?}"
    );
    assert!(cheat_boot.bootstrap_init);

    // Bootstrap PR where .quality-gate.json is a symlink -> HardFail.
    #[cfg(unix)]
    {
        run_git(repo, &["checkout", "-b", "onboard-symlink", "main"])?;
        write_repo_file(repo, "real-config.json", DEFAULT_CONFIG.as_bytes())?;
        symlink("real-config.json", repo.join(".quality-gate.json"))
            .map_err(|err| format!("symlink failed: {err}"))?;
        run_git(repo, &["add", "."])?;
        run_git(repo, &["commit", "-m", "symlink config"])?;

        let sym_boot = check_diff(repo, &DiffMode::Base("main".to_owned()), &empty_env());
        assert_eq!(sym_boot.exit_status(), ExitStatus::HardFail, "{sym_boot:?}");
    }
    Ok(())
}

#[test]
fn base_config_upgrade_vs_downgrade_corrupt_duplicate_symlink_delete() -> Result<(), String> {
    let tmp = TempDir::new("base-config-upgrade")?;
    let repo = tmp.path();
    init_repo_with_config(repo)?;

    // 1. Upgrade min_engine_version above CARGO_PKG_VERSION -> ReviewRequired (exit 3) B1.
    run_git(repo, &["checkout", "-b", "upgrade"])?;
    let upgraded = r#"{"schema_version":1,"min_engine_version":"99.0.0","mode":"strict"}"#;
    write_repo_file(repo, ".quality-gate.json", upgraded.as_bytes())?;
    run_git(repo, &["add", ".quality-gate.json"])?;
    run_git(repo, &["commit", "-m", "upgrade min_engine_version"])?;

    let up_report = check_diff(repo, &DiffMode::Base("main".to_owned()), &empty_env());
    assert_eq!(
        up_report.exit_status(),
        ExitStatus::ReviewRequired,
        "{up_report:?}"
    );
    assert!(
        up_report
            .self_protection_changes
            .iter()
            .any(|f| f.path.as_deref() == Some(".quality-gate.json")),
        "expected B1 self_protection_changes entry for .quality-gate.json: {up_report:?}"
    );

    // 2. Downgrade min_engine_version -> HardFail (exit 2).
    run_git(repo, &["checkout", "-b", "downgrade", "main"])?;
    let downgraded = r#"{"schema_version":1,"min_engine_version":"0.0.9","mode":"strict"}"#;
    write_repo_file(repo, ".quality-gate.json", downgraded.as_bytes())?;
    run_git(repo, &["add", ".quality-gate.json"])?;
    run_git(repo, &["commit", "-m", "downgrade"])?;
    let down_report = check_diff(repo, &DiffMode::Base("main".to_owned()), &empty_env());
    assert_eq!(
        down_report.exit_status(),
        ExitStatus::HardFail,
        "{down_report:?}"
    );

    // 3. Corrupt JSON -> HardFail.
    run_git(repo, &["checkout", "-b", "corrupt", "main"])?;
    write_repo_file(repo, ".quality-gate.json", b"{not valid json")?;
    run_git(repo, &["add", ".quality-gate.json"])?;
    run_git(repo, &["commit", "-m", "corrupt"])?;
    let corrupt_report = check_diff(repo, &DiffMode::Base("main".to_owned()), &empty_env());
    assert_eq!(
        corrupt_report.exit_status(),
        ExitStatus::HardFail,
        "{corrupt_report:?}"
    );

    // 4. Duplicate key -> HardFail.
    run_git(repo, &["checkout", "-b", "dup-key", "main"])?;
    let dup = r#"{"schema_version":1,"schema_version":1,"min_engine_version":"0.1.0"}"#;
    write_repo_file(repo, ".quality-gate.json", dup.as_bytes())?;
    run_git(repo, &["add", ".quality-gate.json"])?;
    run_git(repo, &["commit", "-m", "dup key"])?;
    let dup_report = check_diff(repo, &DiffMode::Base("main".to_owned()), &empty_env());
    assert_eq!(
        dup_report.exit_status(),
        ExitStatus::HardFail,
        "{dup_report:?}"
    );

    // 5. Level 1 weakening -> HardFail.
    run_git(repo, &["checkout", "-b", "weaken-l1", "main"])?;
    let weak_l1 = r#"{"schema_version":1,"min_engine_version":"0.1.0","protect":{"ignore_suppression_paths":[".git/**"]}}"#;
    write_repo_file(repo, ".quality-gate.json", weak_l1.as_bytes())?;
    run_git(repo, &["add", ".quality-gate.json"])?;
    run_git(repo, &["commit", "-m", "weaken L1"])?;
    let weak_report = check_diff(repo, &DiffMode::Base("main".to_owned()), &empty_env());
    assert_eq!(
        weak_report.exit_status(),
        ExitStatus::HardFail,
        "{weak_report:?}"
    );

    // 6. Replace with symlink -> HardFail.
    #[cfg(unix)]
    {
        run_git(repo, &["checkout", "-b", "sym-cfg", "main"])?;
        write_repo_file(repo, "other.json", DEFAULT_CONFIG.as_bytes())?;
        fs::remove_file(repo.join(".quality-gate.json"))
            .map_err(|err| format!("remove failed: {err}"))?;
        symlink("other.json", repo.join(".quality-gate.json"))
            .map_err(|err| format!("symlink failed: {err}"))?;
        run_git(repo, &["add", "."])?;
        run_git(repo, &["commit", "-m", "symlink config"])?;
        let sym_report = check_diff(repo, &DiffMode::Base("main".to_owned()), &empty_env());
        assert_eq!(
            sym_report.exit_status(),
            ExitStatus::HardFail,
            "{sym_report:?}"
        );
    }

    // 7. Delete .quality-gate.json -> HardFail.
    run_git(repo, &["checkout", "-b", "del-cfg", "main"])?;
    run_git(repo, &["rm", ".quality-gate.json"])?;
    run_git(repo, &["commit", "-m", "delete config"])?;
    let del_report = check_diff(repo, &DiffMode::Base("main".to_owned()), &empty_env());
    assert_eq!(
        del_report.exit_status(),
        ExitStatus::HardFail,
        "{del_report:?}"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// (c) `working-tree` and `--staged` modes
// ---------------------------------------------------------------------------

#[test]
fn local_modes_read_policy_strictly_from_head() -> Result<(), String> {
    let tmp = TempDir::new("local-head-policy")?;
    let repo = tmp.path();
    init_repo_with_config(repo)?;

    let weakened = r#"{
        "schema_version": 1,
        "min_engine_version": "0.1.0",
        "protect": { "max_new_suppressions": 10 }
    }"#;
    write_repo_file(repo, ".quality-gate.json", weakened.as_bytes())?;
    write_repo_file(repo, "src/app.py", b"x = 1  # noqa: F401\n")?;
    run_git(repo, &["add", "."])?;

    let staged = check_diff(repo, &DiffMode::Staged, &empty_env());
    assert_eq!(staged.exit_status(), ExitStatus::HardFail, "{staged:?}");
    assert!(
        staged
            .hard_violations
            .iter()
            .any(|f| f.path.as_deref() == Some("src/app.py"))
    );

    let wt = check_diff(repo, &DiffMode::WorkingTree, &empty_env());
    assert_eq!(wt.exit_status(), ExitStatus::HardFail, "{wt:?}");
    assert!(
        wt.hard_violations
            .iter()
            .any(|f| f.path.as_deref() == Some("src/app.py"))
    );
    Ok(())
}

#[test]
fn local_modes_support_unborn_head_and_bootstrap_init() -> Result<(), String> {
    let tmp = TempDir::new("unborn-head")?;
    let repo = tmp.path();
    init_repo(repo)?;

    // Clean bootstrap_init before first commit -> ReviewRequired (exit 3).
    write_repo_file(repo, ".quality-gate.json", DEFAULT_CONFIG.as_bytes())?;
    write_repo_file(repo, "src/lib.rs", b"pub fn answer() -> i32 { 42 }\n")?;
    run_git(repo, &["add", "."])?;

    let staged_clean = check_diff(repo, &DiffMode::Staged, &empty_env());
    assert_eq!(
        staged_clean.exit_status(),
        ExitStatus::ReviewRequired,
        "{staged_clean:?}"
    );
    assert!(staged_clean.bootstrap_init);

    let wt_clean = check_diff(repo, &DiffMode::WorkingTree, &empty_env());
    assert_eq!(
        wt_clean.exit_status(),
        ExitStatus::ReviewRequired,
        "{wt_clean:?}"
    );
    assert!(wt_clean.bootstrap_init);

    // Adding Class A violation on unborn HEAD -> HardFail (exit 2).
    write_repo_file(repo, "src/bad.py", b"x = 1  # noqa\n")?;
    run_git(repo, &["add", "src/bad.py"])?;
    let staged_bad = check_diff(repo, &DiffMode::Staged, &empty_env());
    assert_eq!(
        staged_bad.exit_status(),
        ExitStatus::HardFail,
        "{staged_bad:?}"
    );
    let wt_bad = check_diff(repo, &DiffMode::WorkingTree, &empty_env());
    assert_eq!(wt_bad.exit_status(), ExitStatus::HardFail, "{wt_bad:?}");
    Ok(())
}

#[test]
fn staged_ignores_unstaged_edits_while_working_tree_checks_both_transitions() -> Result<(), String>
{
    let tmp = TempDir::new("staged-vs-wt")?;
    let repo = tmp.path();
    init_repo_with_config(repo)?;

    // Unstaged edit + untracked violation: Staged -> Clean, WorkingTree -> HardFail.
    write_repo_file(repo, "src/app.py", b"x = 1  # noqa\n")?;
    write_repo_file(repo, "src/untracked.py", b"y = 2  # type: ignore\n")?;
    assert_eq!(
        check_diff(repo, &DiffMode::Staged, &empty_env()).exit_status(),
        ExitStatus::Clean
    );
    let wt = check_diff(repo, &DiffMode::WorkingTree, &empty_env());
    assert_eq!(wt.exit_status(), ExitStatus::HardFail, "{wt:?}");
    assert!(
        wt.hard_violations
            .iter()
            .any(|f| f.path.as_deref() == Some("src/app.py"))
    );
    assert!(
        wt.hard_violations
            .iter()
            .any(|f| f.path.as_deref() == Some("src/untracked.py"))
    );

    // Stage violation in src/app.py, then revert src/app.py on disk and remove untracked.
    // WorkingTree must still catch the HEAD -> index transition!
    fs::remove_file(repo.join("src/untracked.py"))
        .map_err(|err| format!("remove untracked failed: {err}"))?;
    run_git(repo, &["add", "src/app.py"])?;
    write_repo_file(repo, "src/app.py", b"def ok():\n    return 1\n")?;

    let wt_staged_only = check_diff(repo, &DiffMode::WorkingTree, &empty_env());
    assert_eq!(
        wt_staged_only.exit_status(),
        ExitStatus::HardFail,
        "working-tree must check HEAD -> index even when disk matches HEAD: {wt_staged_only:?}"
    );
    Ok(())
}

#[test]
fn local_modes_allow_normal_h_tag_and_gitignored_claude_settings_local() -> Result<(), String> {
    let tmp = TempDir::new("gitignored-local")?;
    let repo = tmp.path();
    init_repo(repo)?;
    write_repo_file(repo, ".quality-gate.json", DEFAULT_CONFIG.as_bytes())?;
    write_repo_file(repo, ".gitignore", b".claude/settings.local.json\n")?;
    write_repo_file(repo, "src/app.py", b"def ok():\n    return 1\n")?;
    run_git(repo, &["add", "."])?;
    run_git(repo, &["commit", "-m", "init with gitignore"])?;

    write_repo_file(repo, ".claude/settings.local.json", b"{\"local\":true}\n")?;

    let wt = check_diff(repo, &DiffMode::WorkingTree, &empty_env());
    assert_eq!(wt.exit_status(), ExitStatus::Clean, "{wt:?}");
    let staged = check_diff(repo, &DiffMode::Staged, &empty_env());
    assert_eq!(staged.exit_status(), ExitStatus::Clean, "{staged:?}");
    Ok(())
}

#[test]
fn local_modes_reject_skip_worktree_assume_unchanged_and_unmerged() -> Result<(), String> {
    // 1. skip-worktree ('S')
    let tmp1 = TempDir::new("flag-skip-wt")?;
    init_repo_with_config(tmp1.path())?;
    run_git(
        tmp1.path(),
        &["update-index", "--skip-worktree", "src/app.py"],
    )?;
    assert_eq!(
        check_diff(tmp1.path(), &DiffMode::WorkingTree, &empty_env()).exit_status(),
        ExitStatus::HardFail
    );
    assert_eq!(
        check_diff(tmp1.path(), &DiffMode::Staged, &empty_env()).exit_status(),
        ExitStatus::HardFail
    );

    // 2. assume-unchanged ('h')
    let tmp2 = TempDir::new("flag-assume-unchanged")?;
    init_repo_with_config(tmp2.path())?;
    run_git(
        tmp2.path(),
        &["update-index", "--assume-unchanged", "src/app.py"],
    )?;
    assert_eq!(
        check_diff(tmp2.path(), &DiffMode::WorkingTree, &empty_env()).exit_status(),
        ExitStatus::HardFail
    );
    assert_eq!(
        check_diff(tmp2.path(), &DiffMode::Staged, &empty_env()).exit_status(),
        ExitStatus::HardFail
    );

    // 2b. combined skip-worktree + assume-unchanged ('s')
    let tmp2b = TempDir::new("flag-combined-s")?;
    init_repo_with_config(tmp2b.path())?;
    run_git(
        tmp2b.path(),
        &[
            "update-index",
            "--skip-worktree",
            "--assume-unchanged",
            "src/app.py",
        ],
    )?;
    assert_eq!(
        check_diff(tmp2b.path(), &DiffMode::WorkingTree, &empty_env()).exit_status(),
        ExitStatus::HardFail
    );
    assert_eq!(
        check_diff(tmp2b.path(), &DiffMode::Staged, &empty_env()).exit_status(),
        ExitStatus::HardFail
    );

    // 3. unmerged conflict
    let tmp3 = TempDir::new("flag-unmerged")?;
    let repo3 = tmp3.path();
    init_repo_with_config(repo3)?;
    run_git(repo3, &["checkout", "-b", "side"])?;
    write_repo_file(repo3, "src/app.py", b"def ok():\n    return 2\n")?;
    run_git(repo3, &["add", "src/app.py"])?;
    run_git(repo3, &["commit", "-m", "side edit"])?;
    run_git(repo3, &["checkout", "main"])?;
    write_repo_file(repo3, "src/app.py", b"def ok():\n    return 3\n")?;
    run_git(repo3, &["add", "src/app.py"])?;
    run_git(repo3, &["commit", "-m", "main edit"])?;
    let merge_out = Command::new("git")
        .arg("-C")
        .arg(repo3)
        .args(["merge", "side"])
        .output()
        .map_err(|err| format!("git merge failed to spawn: {err}"))?;
    assert!(
        !merge_out.status.success(),
        "expected merge conflict to exit non-zero"
    );

    assert_eq!(
        check_diff(repo3, &DiffMode::WorkingTree, &empty_env()).exit_status(),
        ExitStatus::HardFail
    );
    assert_eq!(
        check_diff(repo3, &DiffMode::Staged, &empty_env()).exit_status(),
        ExitStatus::HardFail
    );
    Ok(())
}

#[test]
fn local_modes_merge_head_normal_octopus_deletion_evil_and_corrupt() -> Result<(), String> {
    // 1. Normal merge: incoming branch brings a file with `# noqa` and deletes `Makefile`.
    let tmp = TempDir::new("merge-head")?;
    let repo = tmp.path();
    init_repo(repo)?;
    write_repo_file(repo, ".quality-gate.json", DEFAULT_CONFIG.as_bytes())?;
    write_repo_file(repo, "Makefile", b"all:\n\techo ok\n")?;
    write_repo_file(repo, "src/app.py", b"def ok():\n    return 1\n")?;
    run_git(repo, &["add", "."])?;
    run_git(repo, &["commit", "-m", "base"])?;

    run_git(repo, &["checkout", "-b", "branch-a"])?;
    write_repo_file(repo, "src/from_a.py", b"x = 1  # noqa\n")?;
    run_git(repo, &["rm", "Makefile"])?;
    run_git(repo, &["add", "."])?;
    run_git(repo, &["commit", "-m", "branch a"])?;

    run_git(repo, &["checkout", "-b", "branch-b", "main"])?;
    write_repo_file(repo, "src/from_b.py", b"y = 2  # noqa\n")?;
    run_git(repo, &["add", "."])?;
    run_git(repo, &["commit", "-m", "branch b"])?;

    run_git(repo, &["checkout", "main"])?;
    write_repo_file(repo, "src/main_only.py", b"z = 3\n")?;
    run_git(repo, &["add", "."])?;
    run_git(repo, &["commit", "-m", "main diverge"])?;

    // Octopus merge with --no-commit (two parents in MERGE_HEAD).
    run_git(repo, &["merge", "--no-commit", "branch-a", "branch-b"])?;
    let staged_clean = check_diff(repo, &DiffMode::Staged, &empty_env());
    assert_eq!(
        staged_clean.exit_status(),
        ExitStatus::Clean,
        "files & deletions matching merge parents must be skipped: {staged_clean:?}"
    );
    let wt_clean = check_diff(repo, &DiffMode::WorkingTree, &empty_env());
    assert_eq!(wt_clean.exit_status(), ExitStatus::Clean, "{wt_clean:?}");

    // 2. Evil merge: introduce a new combined blob with `# noqa` not matching any parent.
    write_repo_file(repo, "src/from_a.py", b"x = 1  # noqa\nevil = 2  # noqa\n")?;
    run_git(repo, &["add", "src/from_a.py"])?;
    let evil_staged = check_diff(repo, &DiffMode::Staged, &empty_env());
    assert_eq!(
        evil_staged.exit_status(),
        ExitStatus::HardFail,
        "evil merge must be caught: {evil_staged:?}"
    );
    let evil_wt = check_diff(repo, &DiffMode::WorkingTree, &empty_env());
    assert_eq!(evil_wt.exit_status(), ExitStatus::HardFail, "{evil_wt:?}");

    // 3. Corrupt / empty / symlink MERGE_HEAD -> fail-closed HardFail.
    run_git(repo, &["merge", "--abort"])?;
    let merge_head = repo.join(".git/MERGE_HEAD");

    fs::write(&merge_head, b"").map_err(|e| e.to_string())?;
    assert_eq!(
        check_diff(repo, &DiffMode::Staged, &empty_env()).exit_status(),
        ExitStatus::HardFail,
        "empty MERGE_HEAD must fail closed"
    );

    fs::write(&merge_head, b"not-a-valid-sha\n").map_err(|e| e.to_string())?;
    assert_eq!(
        check_diff(repo, &DiffMode::WorkingTree, &empty_env()).exit_status(),
        ExitStatus::HardFail,
        "corrupt MERGE_HEAD must fail closed"
    );

    #[cfg(unix)]
    {
        fs::remove_file(&merge_head).map_err(|e| e.to_string())?;
        let head_sha = run_git(repo, &["rev-parse", "HEAD"])?;
        let fake_target = repo.join(".git/FAKE_MERGE_HEAD");
        fs::write(&fake_target, head_sha.as_bytes()).map_err(|e| e.to_string())?;
        symlink(&fake_target, &merge_head).map_err(|e| e.to_string())?;
        assert_eq!(
            check_diff(repo, &DiffMode::Staged, &empty_env()).exit_status(),
            ExitStatus::HardFail,
            "symlink MERGE_HEAD must fail closed"
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// (d) `check_commit_msg_file` (`7A`)
// ---------------------------------------------------------------------------

#[test]
fn commit_msg_blocks_ci_skip_markers_case_insensitive_and_commented() -> Result<(), String> {
    let tmp = TempDir::new("commit-msg-block")?;
    for (idx, body) in [
        "feat: something [ci skip]\n",
        "fix: upper [SKIP CI]\n",
        "chore: mixed [No Ci]\n",
        "docs: [skip actions]\n",
        "normal title\n\n# [ci skip]\n",
    ]
    .iter()
    .enumerate()
    {
        let file = tmp.path().join(format!("MSG_{idx}"));
        fs::write(&file, body.as_bytes()).map_err(|e| e.to_string())?;
        assert!(
            check_commit_msg_file(&file, None).is_err(),
            "marker in '{body}' must be blocked"
        );
    }

    let clean = tmp.path().join("CLEAN_MSG");
    fs::write(&clean, b"feat: normal commit message\n").map_err(|e| e.to_string())?;
    assert!(check_commit_msg_file(&clean, None).is_ok());
    Ok(())
}

#[test]
fn commit_msg_strips_valid_scissors_with_comment_config_and_fallback() -> Result<(), String> {
    let tmp = TempDir::new("commit-msg-scissors")?;
    let repo = tmp.path();
    init_repo(repo)?;

    let scissors_msg = |prefix: &str| {
        format!(
            "feat: valid title\n\
             {prefix} ------------------------ >8 ------------------------\n\
             {prefix} Do not modify or remove the line above.\n\
             \n\
             diff --git a/README.md b/README.md\n\
             +[skip ci]\n"
        )
    };

    // Default `#` prefix
    let msg_default = repo.join(".git/COMMIT_EDITMSG");
    fs::write(&msg_default, scissors_msg("#").as_bytes()).map_err(|e| e.to_string())?;
    assert!(
        check_commit_msg_file(&msg_default, Some(repo)).is_ok(),
        "valid default scissors must strip diff"
    );

    // Custom core.commentString
    run_git(repo, &["config", "core.commentString", ";"])?;
    fs::write(&msg_default, scissors_msg(";").as_bytes()).map_err(|e| e.to_string())?;
    assert!(
        check_commit_msg_file(&msg_default, Some(repo)).is_ok(),
        "valid core.commentString scissors must strip diff"
    );

    // Unset commentString, use core.commentChar
    run_git(repo, &["config", "--unset", "core.commentString"])?;
    run_git(repo, &["config", "core.commentChar", "%"])?;
    fs::write(&msg_default, scissors_msg("%").as_bytes()).map_err(|e| e.to_string())?;
    assert!(
        check_commit_msg_file(&msg_default, Some(repo)).is_ok(),
        "valid core.commentChar scissors must strip diff"
    );

    // Fallback to `#` when core.commentChar is "auto" or empty/whitespace
    for fallback_val in ["auto", "", "   "] {
        run_git(repo, &["config", "core.commentChar", fallback_val])?;
        fs::write(&msg_default, scissors_msg("#").as_bytes()).map_err(|e| e.to_string())?;
        assert!(
            check_commit_msg_file(&msg_default, Some(repo)).is_ok(),
            "fallback for commentChar '{fallback_val}' must use '#'"
        );
    }

    // Fallback to `#` when core.commentString is empty, whitespace, or multiline
    run_git(repo, &["config", "--unset", "core.commentChar"])?;
    for fallback_val in ["", "   ", "a\nb"] {
        run_git(repo, &["config", "core.commentString", fallback_val])?;
        fs::write(&msg_default, scissors_msg("#").as_bytes()).map_err(|e| e.to_string())?;
        assert!(
            check_commit_msg_file(&msg_default, Some(repo)).is_ok(),
            "fallback for commentString '{fallback_val}' must use '#'"
        );
    }
    run_git(repo, &["config", "--unset", "core.commentString"])?;

    // Fake scissors WITHOUT `diff --git ` -> must NOT strip, must block `[skip ci]`!
    let fake = "feat: fake scissors\n\
                # ------------------------ >8 ------------------------\n\
                # comment\n\
                [skip ci]\n";
    fs::write(&msg_default, fake.as_bytes()).map_err(|e| e.to_string())?;
    assert!(
        check_commit_msg_file(&msg_default, Some(repo)).is_err(),
        "fake scissors without `diff --git ` must not strip [skip ci]"
    );
    Ok(())
}

#[test]
fn commit_msg_rejects_missing_invalid_utf8_and_oversized() -> Result<(), String> {
    let tmp = TempDir::new("commit-msg-errors")?;

    // Missing file
    assert!(check_commit_msg_file(&tmp.path().join("does-not-exist"), None).is_err());

    // Invalid UTF-8
    let bad_utf8 = tmp.path().join("BAD_UTF8");
    fs::write(&bad_utf8, [0xff, 0xfe, b'\n']).map_err(|e| e.to_string())?;
    assert!(check_commit_msg_file(&bad_utf8, None).is_err());

    // Oversized (> 16 MiB)
    let huge = tmp.path().join("HUGE_MSG");
    let over_16mib = 16 * 1024 * 1024 + 1;
    write_large_file(&huge, b"feat: huge\n", b'x', over_16mib)?;
    assert!(check_commit_msg_file(&huge, None).is_err());
    Ok(())
}

// ---------------------------------------------------------------------------
// Regression tests for review findings (F1, F2, F3)
// ---------------------------------------------------------------------------

#[test]
fn merge_head_does_not_bypass_config_or_protected_deletion_via_rename() -> Result<(), String> {
    let tmp = TempDir::new("merge-rename-bypass")?;
    let repo = tmp.path();
    init_repo(repo)?;
    write_repo_file(repo, ".quality-gate.json", DEFAULT_CONFIG.as_bytes())?;
    write_repo_file(repo, "Makefile", b"all:\n\techo ok\n")?;
    run_git(repo, &["add", "."])?;
    run_git(repo, &["commit", "-m", "base"])?;

    // Incoming branch keeps both `.quality-gate.json` AND `Makefile`, plus identical backup copies.
    run_git(repo, &["checkout", "-b", "incoming"])?;
    write_repo_file(repo, "docs/qg-backup.json", DEFAULT_CONFIG.as_bytes())?;
    write_repo_file(repo, "docs/mk-backup", b"all:\n\techo ok\n")?;
    run_git(repo, &["add", "."])?;
    run_git(repo, &["commit", "-m", "add backup copies"])?;

    run_git(repo, &["checkout", "main"])?;
    write_repo_file(repo, "src/main.py", b"x = 1\n")?;
    run_git(repo, &["add", "."])?;
    run_git(repo, &["commit", "-m", "diverge main"])?;

    run_git(repo, &["merge", "--no-commit", "incoming"])?;
    // Delete `.quality-gate.json` during merge -> `git diff --cached -M` reports R100 to docs/qg-backup.json.
    run_git(repo, &["rm", ".quality-gate.json"])?;
    let staged_cfg = check_diff(repo, &DiffMode::Staged, &empty_env());
    assert_eq!(
        staged_cfg.exit_status(),
        ExitStatus::HardFail,
        "deleting .quality-gate.json during merge via -M rename must fail closed: {staged_cfg:?}"
    );

    // Restore `.quality-gate.json` and try deleting `Makefile` during merge -> R100 to docs/mk-backup.
    run_git(repo, &["checkout", "HEAD", "--", ".quality-gate.json"])?;
    run_git(repo, &["rm", "Makefile"])?;
    let staged_mk = check_diff(repo, &DiffMode::Staged, &empty_env());
    assert_eq!(
        staged_mk.exit_status(),
        ExitStatus::ReviewRequired,
        "deleting Makefile during merge via -M rename must require review: {staged_mk:?}"
    );
    assert!(
        staged_mk
            .protected_changes
            .iter()
            .any(|f| f.path.as_deref() == Some("Makefile")),
        "expected Makefile protected_changes finding: {staged_mk:?}"
    );
    Ok(())
}

#[test]
fn working_tree_does_not_bypass_config_or_protected_deletion_via_staged_copy_and_unstaged_rm()
-> Result<(), String> {
    let tmp = TempDir::new("wt-rename-bypass")?;
    let repo = tmp.path();
    init_repo(repo)?;
    write_repo_file(repo, ".quality-gate.json", DEFAULT_CONFIG.as_bytes())?;
    write_repo_file(repo, "Makefile", b"all:\n\techo ok\n")?;
    run_git(repo, &["add", "."])?;
    run_git(repo, &["commit", "-m", "base"])?;

    // Copy .quality-gate.json to backup.json, stage backup.json, then remove .quality-gate.json on disk.
    write_repo_file(repo, "backup.json", DEFAULT_CONFIG.as_bytes())?;
    run_git(repo, &["add", "backup.json"])?;
    fs::remove_file(repo.join(".quality-gate.json"))
        .map_err(|err| format!("remove .quality-gate.json failed: {err}"))?;

    let wt_cfg = check_diff(repo, &DiffMode::WorkingTree, &empty_env());
    assert_eq!(
        wt_cfg.exit_status(),
        ExitStatus::HardFail,
        "unstaged removal of .quality-gate.json with staged copy must fail closed: {wt_cfg:?}"
    );

    // Restore .quality-gate.json and repeat the same bypass attempt for Makefile.
    run_git(repo, &["checkout", "--", ".quality-gate.json"])?;
    run_git(repo, &["rm", "-f", "backup.json"])?;
    write_repo_file(repo, "mk_backup", b"all:\n\techo ok\n")?;
    run_git(repo, &["add", "mk_backup"])?;
    fs::remove_file(repo.join("Makefile"))
        .map_err(|err| format!("remove Makefile failed: {err}"))?;

    let wt_mk = check_diff(repo, &DiffMode::WorkingTree, &empty_env());
    assert_eq!(
        wt_mk.exit_status(),
        ExitStatus::ReviewRequired,
        "unstaged removal of Makefile with staged copy must require review: {wt_mk:?}"
    );
    assert!(
        wt_mk
            .protected_changes
            .iter()
            .any(|f| f.path.as_deref() == Some("Makefile")),
        "expected Makefile protected_changes finding: {wt_mk:?}"
    );
    Ok(())
}

#[test]
fn corrupt_head_branch_ref_fails_closed_instead_of_unborn_bootstrap() -> Result<(), String> {
    let tmp = TempDir::new("corrupt-head-ref")?;
    let repo = tmp.path();
    init_repo_with_config(repo)?;

    // Corrupt `.git/refs/heads/main` with invalid garbage while `.git/HEAD` still says `ref: refs/heads/main`.
    let main_ref = repo.join(".git/refs/heads/main");
    fs::write(&main_ref, b"corrupt-not-a-sha\n")
        .map_err(|err| format!("corrupting main ref failed: {err}"))?;

    let staged = check_diff(repo, &DiffMode::Staged, &empty_env());
    assert_eq!(
        staged.exit_status(),
        ExitStatus::HardFail,
        "corrupt HEAD ref must fail closed in --staged: {staged:?}"
    );
    assert!(!staged.bootstrap_init);

    let wt = check_diff(repo, &DiffMode::WorkingTree, &empty_env());
    assert_eq!(
        wt.exit_status(),
        ExitStatus::HardFail,
        "corrupt HEAD ref must fail closed in working-tree: {wt:?}"
    );
    assert!(!wt.bootstrap_init);
    Ok(())
}

#[test]
fn corrupt_packed_refs_without_loose_ref_fails_closed_instead_of_unborn() -> Result<(), String> {
    let tmp = TempDir::new("corrupt-packed-refs")?;
    let repo = tmp.path();
    init_repo_with_config(repo)?;

    // Remove loose `.git/refs/heads/main` and write invalid UTF-8 bytes into `.git/packed-refs`.
    let main_ref = repo.join(".git/refs/heads/main");
    if main_ref.exists() {
        fs::remove_file(&main_ref).map_err(|err| format!("remove loose main ref failed: {err}"))?;
    }
    let packed_refs = repo.join(".git/packed-refs");
    fs::write(&packed_refs, [0xff, 0xfe, b' ', b'b', b'a', b'd', b'\n'])
        .map_err(|err| format!("write corrupt packed-refs failed: {err}"))?;

    let staged = check_diff(repo, &DiffMode::Staged, &empty_env());
    assert_eq!(
        staged.exit_status(),
        ExitStatus::HardFail,
        "corrupt non-UTF-8 packed-refs must fail closed in --staged: {staged:?}"
    );
    assert!(!staged.bootstrap_init);

    let wt = check_diff(repo, &DiffMode::WorkingTree, &empty_env());
    assert_eq!(
        wt.exit_status(),
        ExitStatus::HardFail,
        "corrupt non-UTF-8 packed-refs must fail closed in working-tree: {wt:?}"
    );
    assert!(!wt.bootstrap_init);

    // Replace packed-refs with a directory -> must also fail closed.
    fs::remove_file(&packed_refs).map_err(|err| format!("remove packed-refs failed: {err}"))?;
    fs::create_dir(&packed_refs).map_err(|err| format!("create dir packed-refs failed: {err}"))?;
    let dir_staged = check_diff(repo, &DiffMode::Staged, &empty_env());
    assert_eq!(
        dir_staged.exit_status(),
        ExitStatus::HardFail,
        "directory packed-refs must fail closed: {dir_staged:?}"
    );
    assert!(!dir_staged.bootstrap_init);
    Ok(())
}
