//! Integration tests for `quality_guard::git_diff` (Git plumbing, streaming `cat-file --batch`,
//! `--base <ref>`, `working-tree`, `--staged`, `MERGE_HEAD`, and `check_commit_msg_file`).

mod common;
#[path = "common/git_wrapper.rs"]
mod git_wrapper;

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;

use common::TempDir;
use quality_guard::git_diff::batch::{BINARY_SNIFF_BYTES, CatFileBatch, MAX_SOURCE_BLOB_BYTES};
use quality_guard::git_diff::plumbing::{find_repo_root, git_cmd};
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

fn set_repo_perimeter(repo: &Path, perimeter: &str) -> Result<(), String> {
    let raw = format!(
        r#"{{"schema_version":1,"min_engine_version":"0.1.0","mode":"strict","perimeter":"{perimeter}"}}"#
    );
    write_repo_file(repo, ".quality-gate.json", raw.as_bytes())?;
    run_git(repo, &["add", ".quality-gate.json"])?;
    run_git(repo, &["commit", "-m", "set repo perimeter"])?;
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
    assert!(
        !args
            .iter()
            .any(|a| matches!(a.to_str(), Some("-c" | "-C" | "--no-pager"))),
        "git_cmd must not pass CLI -c/-C/--no-pager for git-ro compatibility: {args:?}"
    );
    assert_eq!(
        cmd.get_current_dir(),
        Some(tmp.path()),
        "git_cmd must pin repo_root via current_dir"
    );

    let envs: Vec<(&OsStr, Option<&OsStr>)> = cmd.get_envs().collect();
    assert!(envs.contains(&(OsStr::new("GIT_PAGER"), Some(OsStr::new("cat")))));
    assert!(envs.contains(&(OsStr::new("GIT_CONFIG_COUNT"), Some(OsStr::new("4")))));
    assert!(envs.contains(&(
        OsStr::new("GIT_CONFIG_KEY_0"),
        Some(OsStr::new("core.fsmonitor"))
    )));
    assert!(envs.contains(&(OsStr::new("GIT_CONFIG_VALUE_0"), Some(OsStr::new("false")))));
    assert!(envs.contains(&(
        OsStr::new("GIT_CONFIG_KEY_1"),
        Some(OsStr::new("core.quotePath"))
    )));
    assert!(envs.contains(&(OsStr::new("GIT_CONFIG_VALUE_1"), Some(OsStr::new("false")))));
    assert!(envs.contains(&(
        OsStr::new("GIT_CONFIG_KEY_2"),
        Some(OsStr::new("diff.relative"))
    )));
    assert!(envs.contains(&(OsStr::new("GIT_CONFIG_VALUE_2"), Some(OsStr::new("false")))));
    assert!(envs.contains(&(
        OsStr::new("GIT_CONFIG_KEY_3"),
        Some(OsStr::new("log.showSignature"))
    )));
    assert!(envs.contains(&(OsStr::new("GIT_CONFIG_VALUE_3"), Some(OsStr::new("false")))));
    assert!(envs.contains(&(OsStr::new("GIT_NO_LAZY_FETCH"), Some(OsStr::new("1")))));
    assert!(envs.contains(&(OsStr::new("GIT_LITERAL_PATHSPECS"), Some(OsStr::new("1")))));
    assert!(envs.contains(&(OsStr::new("GIT_GLOB_PATHSPECS"), None)));
    assert!(envs.contains(&(OsStr::new("GIT_NOGLOB_PATHSPECS"), None)));
    assert!(envs.contains(&(OsStr::new("GIT_ICASE_PATHSPECS"), None)));
    assert!(envs.contains(&(OsStr::new("GIT_EXTERNAL_DIFF"), None)));
    assert!(envs.contains(&(OsStr::new("GIT_DIFF_OPTS"), None)));
    assert!(
        !envs.iter().any(|(k, _)| *k == OsStr::new("GIT_INDEX_FILE")),
        "GIT_INDEX_FILE must be preserved for git commit -a"
    );
    Ok(())
}

#[test]
fn git_cmd_clears_inherited_git_config_env() -> Result<(), String> {
    if let Ok(repo) = std::env::var("QG_TEST_GIT_CONFIG_CHILD_REPO") {
        let cmd = git_cmd(Path::new(&repo));
        let envs: Vec<(&OsStr, Option<&OsStr>)> = cmd.get_envs().collect();
        assert!(envs.contains(&(OsStr::new("GIT_CONFIG_COUNT"), Some(OsStr::new("4")))));
        assert!(envs.contains(&(
            OsStr::new("GIT_CONFIG_KEY_0"),
            Some(OsStr::new("core.fsmonitor"))
        )));
        assert!(envs.contains(&(OsStr::new("GIT_CONFIG_VALUE_0"), Some(OsStr::new("false")))));
        for bad in [
            "GIT_CONFIG_PARAMETERS",
            "GIT_CONFIG_KEY_9",
            "GIT_CONFIG_VALUE_9",
        ] {
            let key = OsStr::new(bad);
            assert!(
                envs.contains(&(key, None)),
                "inherited {bad} must be explicitly removed"
            );
        }
        assert!(
            !envs.iter().any(|(k, _)| *k == OsStr::new("GIT_INDEX_FILE")),
            "GIT_INDEX_FILE must be preserved"
        );
        return Ok(());
    }

    let tmp = TempDir::new("git-cmd-config-env")?;
    let repo = tmp.path();
    init_repo_with_config(repo)?;
    let exe = std::env::current_exe().map_err(|err| format!("current_exe failed: {err}"))?;
    let child = Command::new(exe)
        .args(["--exact", "git_cmd_clears_inherited_git_config_env"])
        .env("QG_TEST_GIT_CONFIG_CHILD_REPO", repo)
        .env(
            "GIT_CONFIG_PARAMETERS",
            "'diff.relative=true' 'core.quotePath=true'",
        )
        .env("GIT_CONFIG_COUNT", "1")
        .env("GIT_CONFIG_KEY_0", "diff.relative")
        .env("GIT_CONFIG_VALUE_0", "true")
        .env("GIT_CONFIG_KEY_9", "core.fsmonitor")
        .env("GIT_CONFIG_VALUE_9", "true")
        .env("GIT_INDEX_FILE", repo.join(".git/index.alt"))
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
fn find_repo_root_normal_subdir_and_symlinked_cwd() -> Result<(), String> {
    let tmp = TempDir::new("pure-root-normal")?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).map_err(|err| err.to_string())?;
    init_repo(&repo)?;
    let nested = repo.join("a/b");
    fs::create_dir_all(&nested).map_err(|err| err.to_string())?;
    assert_eq!(
        find_repo_root(&nested)?,
        fs::canonicalize(&repo).map_err(|e| e.to_string())?
    );
    // A normal worktree subdir with HEAD/objects/refs but non-bare HEAD must not block ascent.
    let fake_bare_like = repo.join("fake_bare_like");
    fs::create_dir_all(fake_bare_like.join("objects")).map_err(|e| e.to_string())?;
    fs::create_dir_all(fake_bare_like.join("refs")).map_err(|e| e.to_string())?;
    fs::write(fake_bare_like.join("HEAD"), "not a git head\n").map_err(|e| e.to_string())?;
    assert_eq!(
        find_repo_root(&fake_bare_like)?,
        fs::canonicalize(&repo).map_err(|e| e.to_string())?
    );
    #[cfg(unix)]
    {
        let link = tmp.path().join("link_to_nested");
        symlink(&nested, &link).map_err(|err| err.to_string())?;
        assert_eq!(
            find_repo_root(&link)?,
            fs::canonicalize(&repo).map_err(|e| e.to_string())?
        );
    }
    Ok(())
}

#[test]
fn find_repo_root_rejects_broken_symlink_or_nonordinary_dotgit_immediately() -> Result<(), String> {
    let tmp = TempDir::new("pure-root-bad-dotgit")?;
    let parent = tmp.path().join("parent");
    fs::create_dir_all(&parent).map_err(|err| err.to_string())?;
    init_repo(&parent)?;

    let broken = parent.join("broken");
    fs::create_dir_all(&broken).map_err(|err| err.to_string())?;
    fs::write(broken.join(".git"), "gitdir: /nonexistent/worktree\n").map_err(|e| e.to_string())?;
    assert!(
        find_repo_root(&broken).is_err(),
        "broken .git must fail without climbing"
    );

    let empty = parent.join("empty");
    fs::create_dir_all(&empty).map_err(|err| err.to_string())?;
    fs::write(empty.join(".git"), "").map_err(|e| e.to_string())?;
    assert!(
        find_repo_root(&empty).is_err(),
        "empty .git must fail without climbing"
    );

    let empty_dir = parent.join("empty_dir");
    fs::create_dir_all(empty_dir.join(".git")).map_err(|err| err.to_string())?;
    assert!(
        find_repo_root(&empty_dir).is_err(),
        "invalid .git dir must fail"
    );

    #[cfg(unix)]
    {
        let linked = parent.join("symlink_dotgit");
        fs::create_dir_all(&linked).map_err(|err| err.to_string())?;
        symlink(parent.join(".git"), linked.join(".git")).map_err(|err| err.to_string())?;
        assert!(
            find_repo_root(&linked).is_err(),
            "symlink .git must fail without climbing"
        );

        let fifo = parent.join("fifo_dotgit");
        fs::create_dir_all(&fifo).map_err(|err| err.to_string())?;
        let status = Command::new("mkfifo")
            .arg(fifo.join(".git"))
            .status()
            .map_err(|e| e.to_string())?;
        assert!(status.success());
        assert!(
            find_repo_root(&fifo).is_err(),
            "FIFO .git must fail without climbing"
        );
    }
    Ok(())
}

#[test]
fn find_repo_root_rejects_bare_inside_git_missing_cwd_and_separate_git_dir() -> Result<(), String> {
    let tmp = TempDir::new("pure-root-reject")?;
    let bare2 = tmp.path().join("bare2");
    let out_bare = Command::new("git")
        .args(["init", "--bare", "-q"])
        .arg(&bare2)
        .output()
        .map_err(|e| e.to_string())?;
    assert!(
        out_bare.status.success(),
        "bare init failed: {}",
        String::from_utf8_lossy(&out_bare.stderr)
    );
    assert!(find_repo_root(&bare2).is_err(), "bare repo must fail");
    assert!(
        find_repo_root(&bare2.join("objects")).is_err(),
        "cwd inside bare repo must fail"
    );

    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).map_err(|e| e.to_string())?;
    init_repo(&repo)?;
    assert!(
        find_repo_root(&repo.join(".git")).is_err(),
        "inside .git must fail"
    );
    assert!(
        find_repo_root(&repo.join(".git/hooks")).is_err(),
        "inside .git/hooks must fail"
    );

    let sep_wt = tmp.path().join("sep_wt");
    let sep_git = tmp.path().join("sep_git");
    let out = Command::new("git")
        .args(["init", "-q", "--separate-git-dir"])
        .arg(&sep_git)
        .arg(&sep_wt)
        .output()
        .map_err(|e| e.to_string())?;
    assert!(
        out.status.success(),
        "separate-git-dir init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        find_repo_root(&sep_wt).is_err(),
        "arbitrary --separate-git-dir must fail"
    );

    assert!(
        find_repo_root(&tmp.path().join("missing-cwd")).is_err(),
        "nonexistent cwd must fail"
    );
    Ok(())
}

#[test]
fn find_repo_root_accepts_linked_worktree_and_submodule_layout() -> Result<(), String> {
    let tmp = TempDir::new("pure-root-wt-sub")?;
    let main = tmp.path().join("main");
    fs::create_dir_all(&main).map_err(|e| e.to_string())?;
    init_repo(&main)?;
    write_repo_file(&main, "README.md", b"hello\n")?;
    run_git(&main, &["add", "."])?;
    run_git(&main, &["commit", "-q", "-m", "init"])?;

    let wt = tmp.path().join("linked");
    let wt_str = wt.to_string_lossy().into_owned();
    run_git(
        &main,
        &["worktree", "add", "-q", "-b", "wt-branch", &wt_str],
    )?;
    assert_eq!(
        find_repo_root(&wt)?,
        fs::canonicalize(&wt).map_err(|e| e.to_string())?
    );

    let modules_sub = main.join(".git/modules/sub");
    fs::create_dir_all(modules_sub.join("objects")).map_err(|e| e.to_string())?;
    fs::write(modules_sub.join("HEAD"), "ref: refs/heads/main\n").map_err(|e| e.to_string())?;
    let sub = main.join("sub");
    fs::create_dir_all(&sub).map_err(|e| e.to_string())?;
    fs::write(sub.join(".git"), "gitdir: ../.git/modules/sub\n").map_err(|e| e.to_string())?;
    assert_eq!(
        find_repo_root(&sub)?,
        fs::canonicalize(&sub).map_err(|e| e.to_string())?
    );

    // Linked worktree target without reverse `gitdir` pointer must be rejected.
    let fake_wt = tmp.path().join("fake_wt");
    fs::create_dir_all(&fake_wt).map_err(|e| e.to_string())?;
    let fake_gitdir = main.join(".git/worktrees/fake");
    fs::create_dir_all(&fake_gitdir).map_err(|e| e.to_string())?;
    fs::write(fake_gitdir.join("commondir"), "../..\n").map_err(|e| e.to_string())?;
    fs::write(fake_gitdir.join("HEAD"), "ref: refs/heads/main\n").map_err(|e| e.to_string())?;
    fs::write(
        fake_wt.join(".git"),
        "gitdir: ../main/.git/worktrees/fake\n",
    )
    .map_err(|e| e.to_string())?;
    assert!(
        find_repo_root(&fake_wt).is_err(),
        "worktree without reverse gitdir must fail"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn find_repo_root_does_not_invoke_git() -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt as _;
    if let Ok(repo) = std::env::var("QG_TEST_PURE_ROOT_REPO") {
        let root = find_repo_root(Path::new(&repo))?;
        assert_eq!(root, fs::canonicalize(&repo).map_err(|e| e.to_string())?);
        return Ok(());
    }
    let tmp = TempDir::new("pure-root-no-git")?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).map_err(|e| e.to_string())?;
    init_repo(&repo)?;
    let fake_bin = tmp.path().join("fake_bin");
    fs::create_dir_all(&fake_bin).map_err(|e| e.to_string())?;
    let fake_git = fake_bin.join("git");
    fs::write(&fake_git, "#!/bin/sh\nexit 99\n").map_err(|e| e.to_string())?;
    fs::set_permissions(&fake_git, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
    let path = format!(
        "{}:{}",
        fake_bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let exe = std::env::current_exe().map_err(|err| format!("current_exe failed: {err}"))?;
    let child = Command::new(exe)
        .args(["--exact", "find_repo_root_does_not_invoke_git"])
        .env("QG_TEST_PURE_ROOT_REPO", &repo)
        .env("PATH", path)
        .output()
        .map_err(|err| format!("re-exec test failed: {err}"))?;
    assert!(
        child.status.success(),
        "find_repo_root must not invoke git:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr)
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn e2e_check_diff_and_base_work_with_git_ro_and_git_config_parameters() -> Result<(), String> {
    let tmp = TempDir::new("e2e-git-ro-cfg")?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).map_err(|e| e.to_string())?;
    init_repo_with_config(&repo)?;
    let wrapper_dir = tmp.path().join("wrapper_bin");
    let path_env = git_wrapper::install_git_wrapper_with_count(&wrapper_dir, true, true)?;
    let evil_env = [
        ("PATH", path_env.as_str()),
        (
            "GIT_CONFIG_PARAMETERS",
            "'diff.relative=true' 'core.quotePath=true'",
        ),
        ("GIT_CONFIG_COUNT", "1"),
        ("GIT_CONFIG_KEY_0", "diff.relative"),
        ("GIT_CONFIG_VALUE_0", "true"),
        ("GIT_CONFIG_KEY_9", "core.fsmonitor"),
        ("GIT_CONFIG_VALUE_9", "true"),
    ];

    run_git(&repo, &["checkout", "-b", "feature"])?;
    write_repo_file(&repo, "src/feature.py", b"def feature():\n    return 1\n")?;
    run_git(&repo, &["add", "."])?;
    run_git(&repo, &["commit", "-q", "-m", "feature clean"])?;
    let clean = run_qg_bin(
        &repo,
        &["check-diff", "--base", "main", "--format", "json"],
        &evil_env,
        &[],
    )?;
    assert_eq!(
        clean.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&clean.stderr)
    );

    write_repo_file(&repo, "src/app.py", b"x = 1  # noqa\n")?;
    run_git(&repo, &["add", "."])?;
    run_git(&repo, &["commit", "-q", "-m", "feature violation"])?;
    let base_out = run_qg_bin(
        &repo,
        &["check-diff", "--base", "main", "--format", "json"],
        &evil_env,
        &[],
    )?;
    assert_eq!(
        base_out.status.code(),
        Some(2),
        "base diff must catch violation: {}",
        String::from_utf8_lossy(&base_out.stderr)
    );
    assert!(!String::from_utf8_lossy(&base_out.stderr).contains("git-ro rejects"));

    write_repo_file(&repo, "src/feature.py", b"x = 2  # noqa\n")?;
    let wt_out = run_qg_bin(&repo, &["check-diff", "--format", "json"], &evil_env, &[])?;
    assert_eq!(
        wt_out.status.code(),
        Some(2),
        "working-tree diff must catch violation: {}",
        String::from_utf8_lossy(&wt_out.stderr)
    );
    assert!(!String::from_utf8_lossy(&wt_out.stderr).contains("git-ro rejects"));
    assert!(!String::from_utf8_lossy(&base_out.stdout).contains("git-ro rejects"));
    Ok(())
}

#[test]
fn find_repo_root_rejects_linked_worktree_with_broken_commondir_even_with_objects()
-> Result<(), String> {
    let tmp = TempDir::new("pure-root-bad-commondir")?;
    let main = tmp.path().join("main");
    fs::create_dir_all(&main).map_err(|e| e.to_string())?;
    init_repo(&main)?;
    let fake_wt = tmp.path().join("fake_wt");
    fs::create_dir_all(&fake_wt).map_err(|e| e.to_string())?;
    let fake_gitdir = main.join(".git/worktrees/fake");
    fs::create_dir_all(fake_gitdir.join("objects")).map_err(|e| e.to_string())?;
    fs::write(fake_gitdir.join("HEAD"), "ref: refs/heads/main\n").map_err(|e| e.to_string())?;
    fs::write(fake_gitdir.join("commondir"), "../missing\n").map_err(|e| e.to_string())?;
    let dotgit = fake_wt.join(".git");
    fs::write(&dotgit, format!("gitdir: {}\n", fake_gitdir.display()))
        .map_err(|e| e.to_string())?;
    fs::write(
        fake_gitdir.join("gitdir"),
        format!("{}\n", dotgit.display()),
    )
    .map_err(|e| e.to_string())?;
    assert!(
        find_repo_root(&fake_wt).is_err(),
        "linked worktree with broken commondir must fail even when objects/ exists"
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

// ---------------------------------------------------------------------------
// Package 5 E2E tests (`quality-guard` binary)
// ---------------------------------------------------------------------------

fn run_qg_bin(
    cwd: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
    remove_env: &[&str],
) -> Result<std::process::Output, String> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_quality-guard"));
    cmd.current_dir(cwd).args(args);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    for k in remove_env {
        cmd.env_remove(k);
    }
    cmd.output()
        .map_err(|err| format!("failed to run quality-guard {args:?}: {err}"))
}

fn parse_json_stdout(out: &std::process::Output) -> Result<serde_json::Value, String> {
    assert!(
        out.stderr.is_empty(),
        "--format json must keep stderr empty, got: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout =
        std::str::from_utf8(&out.stdout).map_err(|err| format!("stdout not UTF-8: {err}"))?;
    assert!(
        stdout.ends_with('\n'),
        "--format json stdout must end with newline"
    );
    serde_json::from_str(stdout).map_err(|err| format!("invalid JSON stdout: {err}\n{stdout}"))
}

fn stage_git_symlink(repo: &Path, path: &str, target_bytes: &[u8]) -> Result<(), String> {
    let mut child = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["hash-object", "-w", "--stdin"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|err| format!("spawn git hash-object failed: {err}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(target_bytes)
            .map_err(|err| format!("write symlink bytes failed: {err}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|err| format!("wait git hash-object failed: {err}"))?;
    if !out.status.success() {
        return Err(format!(
            "git hash-object failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let oid = String::from_utf8(out.stdout)
        .map_err(|err| format!("hash-object stdout not UTF-8: {err}"))?;
    let oid = oid.trim();
    run_git(
        repo,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("120000,{oid},{path}"),
        ],
    )?;
    Ok(())
}

fn assert_finding_schema(val: &serde_json::Value) -> Result<(), String> {
    let obj = val
        .as_object()
        .ok_or_else(|| format!("finding must be object: {val}"))?;
    assert_eq!(obj.len(), 4, "finding must have exactly 4 keys: {val}");
    assert!(
        obj.get("path")
            .is_some_and(|v| v.is_null() || v.is_string())
    );
    assert!(obj.get("line").is_some_and(|v| v.is_null() || v.is_u64()));
    assert!(obj.get("rule").is_some_and(serde_json::Value::is_string));
    assert!(obj.get("message").is_some_and(serde_json::Value::is_string));
    Ok(())
}

// --- (b) Structural 0 / 2 / 3 stability & no $HOME ---

#[test]
fn e2e_class_a_dominates_class_b_and_scans_all_files() -> Result<(), String> {
    let tmp = TempDir::new("e2e-class-a-dominates")?;
    let repo = tmp.path();
    init_repo_with_config(repo)?;

    // Simultaneously introduce Class A (bare suppression), Class B1 (.agents/hooks.json),
    // and Class B2 (Makefile).
    write_repo_file(repo, "src/app.py", b"x = 1  # noqa\n")?;
    write_repo_file(repo, ".agents/hooks.json", b"{}\n")?;
    write_repo_file(repo, "Makefile", b"all:\n\techo hi\n")?;
    run_git(repo, &["add", "."])?;

    let out = run_qg_bin(
        repo,
        &["check-diff", "--staged", "--format", "json"],
        &[],
        &[],
    )?;
    assert_eq!(out.status.code(), Some(2));
    let json = parse_json_stdout(&out)?;
    assert_eq!(json["status"], "hard_fail");
    assert_eq!(json["exit_code"], 2);
    assert!(
        json["hard_violations"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "expected hard_violations: {json}"
    );
    assert!(
        json["self_protection_changes"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "expected self_protection_changes alongside hard_violations: {json}"
    );
    assert!(
        json["protected_changes"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "expected protected_changes alongside hard_violations: {json}"
    );
    Ok(())
}

#[test]
fn e2e_b1_and_b2_return_exit_3_even_under_ci_true_and_strict_mode() -> Result<(), String> {
    let tmp = TempDir::new("e2e-b1-b2-exit-3")?;
    let repo = tmp.path();
    init_repo(repo)?;
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"strict","protect":{"extra_globs":["ops/**"]}}"#;
    write_repo_file(repo, ".quality-gate.json", cfg.as_bytes())?;
    write_repo_file(
        repo,
        "Cargo.toml",
        b"[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    write_repo_file(repo, "src/app.py", b"def ok():\n    return 1\n")?;
    run_git(repo, &["add", "."])?;
    run_git(repo, &["commit", "-m", "init"])?;

    let ci_env = &[("CI", "true")];

    // B1: .agents/hooks.json
    write_repo_file(repo, ".agents/hooks.json", b"{}\n")?;
    run_git(repo, &["add", ".agents/hooks.json"])?;
    let b1_out = run_qg_bin(
        repo,
        &["check-diff", "--staged", "--format", "json"],
        ci_env,
        &[],
    )?;
    assert_eq!(b1_out.status.code(), Some(3));
    let b1_json = parse_json_stdout(&b1_out)?;
    assert_eq!(b1_json["status"], "review_required");
    assert_eq!(b1_json["exit_code"], 3);
    assert!(
        b1_json["self_protection_changes"]
            .as_array()
            .is_some_and(|a| !a.is_empty())
    );
    run_git(repo, &["reset", "--hard", "HEAD"])?;
    let _ = fs::remove_dir_all(repo.join(".agents"));

    // B1: .quality-gate.json upgrade
    let upgraded = r#"{"schema_version":1,"min_engine_version":"0.2.0","mode":"strict","protect":{"extra_globs":["ops/**"]}}"#;
    write_repo_file(repo, ".quality-gate.json", upgraded.as_bytes())?;
    run_git(repo, &["add", ".quality-gate.json"])?;
    let up_out = run_qg_bin(
        repo,
        &["check-diff", "--staged", "--format", "json"],
        ci_env,
        &[],
    )?;
    assert_eq!(up_out.status.code(), Some(3));
    run_git(repo, &["reset", "--hard", "HEAD"])?;

    // B2: Makefile, extra_globs, protected Cargo.toml section, justified # nosec
    write_repo_file(repo, "Makefile", b"all:\n\techo ok\n")?;
    write_repo_file(repo, "ops/deploy.sh", b"echo deploy\n")?;
    write_repo_file(
        repo,
        "Cargo.toml",
        b"[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\nautotests = false\n",
    )?;
    write_repo_file(
        repo,
        "src/app.py",
        b"x = render(tpl)  # nosec # reason: verified template\n",
    )?;
    run_git(repo, &["add", "."])?;
    let b2_out = run_qg_bin(
        repo,
        &["check-diff", "--staged", "--format", "json"],
        ci_env,
        &[],
    )?;
    assert_eq!(b2_out.status.code(), Some(3));
    let b2_json = parse_json_stdout(&b2_out)?;
    assert_eq!(b2_json["status"], "review_required");
    assert_eq!(b2_json["exit_code"], 3);
    assert!(
        b2_json["hard_violations"]
            .as_array()
            .is_some_and(Vec::is_empty)
    );
    assert!(
        b2_json["protected_changes"]
            .as_array()
            .is_some_and(|a| a.len() >= 4),
        "expected Makefile + ops/deploy.sh + Cargo.toml + justified nosec: {b2_json}"
    );
    Ok(())
}

#[test]
fn e2e_check_diff_works_without_home_env_var() -> Result<(), String> {
    let tmp = TempDir::new("e2e-no-home")?;
    let repo = tmp.path();
    init_repo_with_config(repo)?;

    let clean = run_qg_bin(repo, &["check-diff"], &[], &["HOME"])?;
    assert_eq!(
        clean.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&clean.stderr)
    );
    assert_eq!(clean.stdout, b"");
    assert_eq!(clean.stderr, b"");

    write_repo_file(repo, "Makefile", b"all:\n\techo hi\n")?;
    let mk = run_qg_bin(repo, &["check-diff"], &[], &["HOME"])?;
    assert_eq!(
        mk.status.code(),
        Some(3),
        "stderr: {}",
        String::from_utf8_lossy(&mk.stderr)
    );
    Ok(())
}

// --- (c) Renames -M, symlinks 120000, type changes T, submodules 160000 ---

#[test]
fn e2e_renames_reset_before_from_ignored_paths_or_type_change() -> Result<(), String> {
    let tmp = TempDir::new("e2e-renames-reset")?;
    let repo = tmp.path();
    init_repo(repo)?;
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"strict","protect":{"ignore_suppression_paths":["gen/**/*.pb.go"]}}"#;
    write_repo_file(repo, ".quality-gate.json", cfg.as_bytes())?;
    write_repo_file(
        repo,
        "gen/foo.pb.go",
        b"package gen\nfunc f() {\n\tdoWork() //nolint:errcheck\n}\n",
    )?;
    write_repo_file(repo, "README.md", b"Example: x = 1  # noqa\n")?;
    write_repo_file(repo, "src/py_orig.py", b"/* #[allow(unused)] */\nx = 1\n")?;
    run_git(repo, &["add", "."])?;
    run_git(repo, &["commit", "-m", "init"])?;

    // 1. R100 from ignore_suppression_paths outward -> before = None -> exit 2
    run_git(repo, &["mv", "gen/foo.pb.go", "src/foo.go"])?;
    let out1 = run_qg_bin(repo, &["check-diff", "--staged"], &[], &[])?;
    assert_eq!(
        out1.status.code(),
        Some(2),
        "R100 out of ignore_suppression_paths must fail closed, stderr: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    run_git(repo, &["reset", "--hard", "HEAD"])?;

    // 2. Rename prose -> code (README.md -> src/app.py) -> before = None -> exit 2
    run_git(repo, &["mv", "README.md", "src/app.py"])?;
    let out2 = run_qg_bin(repo, &["check-diff", "--staged"], &[], &[])?;
    assert_eq!(
        out2.status.code(),
        Some(2),
        "rename README.md -> src/app.py must reset before and fail closed, stderr: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    run_git(repo, &["reset", "--hard", "HEAD"])?;

    // 3. Rename changing LexerMode (src/py_orig.py -> src/rs_dest.js) -> before = None -> exit 2
    write_repo_file(
        repo,
        "src/py_orig.py",
        b"x = 1  # noqa: F401\n// eslint-disable-next-line no-console\n",
    )?;
    run_git(repo, &["add", "src/py_orig.py"])?;
    run_git(repo, &["commit", "-m", "add python file with js comment"])?;
    run_git(repo, &["mv", "src/py_orig.py", "src/rs_dest.js"])?;
    let out3 = run_qg_bin(repo, &["check-diff", "--staged"], &[], &[])?;
    assert_eq!(
        out3.status.code(),
        Some(2),
        "rename changing LexerMode (.py -> .js) must reset before, stderr: {}",
        String::from_utf8_lossy(&out3.stderr)
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn e2e_ignore_suppression_paths_blocks_symlink_ancestor_and_ignores_live_disk_in_staged()
-> Result<(), String> {
    let tmp = TempDir::new("e2e-ignore-symlink-ancestor")?;
    let repo = tmp.path();
    init_repo(repo)?;
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"strict","protect":{"ignore_suppression_paths":["gen/**/*.py"]}}"#;
    write_repo_file(repo, ".quality-gate.json", cfg.as_bytes())?;
    write_repo_file(repo, "real_src/a.py", b"x = 1\n")?;
    run_git(repo, &["add", "."])?;
    run_git(repo, &["commit", "-m", "init"])?;

    // Case 1: In working-tree, a disk symlink `gen -> real_src` does not grant `ignore_suppression_paths` to `real_src/a.py`.
    symlink("real_src", repo.join("gen"))
        .map_err(|err| format!("symlink gen -> real_src failed: {err}"))?;
    write_repo_file(repo, "real_src/a.py", b"x = 1  # noqa: F401\n")?;
    let wt_out = run_qg_bin(repo, &["check-diff", "--format", "json"], &[], &[])?;
    assert_eq!(
        wt_out.status.code(),
        Some(2),
        "symlink ancestor in working-tree must not bypass suppression check"
    );
    let wt_json = parse_json_stdout(&wt_out)?;
    assert!(
        wt_json["hard_violations"]
            .as_array()
            .is_some_and(|a| a.iter().any(|f| f["rule"] == "suppression_budget_exceeded")),
        "expected suppression_budget_exceeded, got: {wt_json}"
    );

    // Case 2: In --staged, a real directory `gen/ok.py` staged in index MUST still honor
    // ignore_suppression_paths even if on the live disk `gen` is replaced with a symlink!
    fs::remove_file(repo.join("gen")).map_err(|err| format!("rm gen symlink failed: {err}"))?;
    write_repo_file(repo, "real_src/a.py", b"x = 1\n")?;
    write_repo_file(repo, "gen/ok.py", b"x = 1  # noqa: F401\n")?;
    run_git(repo, &["add", "gen/ok.py"])?;
    // Replace live disk `gen` with symlink after staging.
    fs::remove_dir_all(repo.join("gen")).map_err(|err| format!("rm gen dir failed: {err}"))?;
    symlink("real_src", repo.join("gen"))
        .map_err(|err| format!("symlink gen -> real_src failed: {err}"))?;

    let staged_out = run_qg_bin(repo, &["check-diff", "--staged"], &[], &[])?;
    assert_eq!(
        staged_out.status.code(),
        Some(0),
        "live disk symlink must not affect --staged tree check, stderr: {}",
        String::from_utf8_lossy(&staged_out.stderr)
    );

    // Case 3: In --staged, staging symlink `gen -> real_src` alongside `real_src/a.py`
    // does not grant `ignore_suppression_paths` to `real_src/a.py`.
    run_git(repo, &["reset", "--hard", "HEAD"])?;
    let _ = fs::remove_file(repo.join("gen"));
    stage_git_symlink(repo, "gen", b"real_src")?;
    write_repo_file(repo, "real_src/a.py", b"x = 1  # noqa: F401\n")?;
    run_git(repo, &["add", "real_src/a.py"])?;
    let staged_sym_out = run_qg_bin(
        repo,
        &["check-diff", "--staged", "--format", "json"],
        &[],
        &[],
    )?;
    assert_eq!(staged_sym_out.status.code(), Some(2));
    let staged_sym_json = parse_json_stdout(&staged_sym_out)?;
    assert!(
        staged_sym_json["hard_violations"]
            .as_array()
            .is_some_and(|a| a.iter().any(|f| f["rule"] == "suppression_budget_exceeded")),
        "expected suppression_budget_exceeded with symlink in index: {staged_sym_json}"
    );
    Ok(())
}

#[test]
fn e2e_mixed_manifest_delete_rename_and_overwrite() -> Result<(), String> {
    let tmp = TempDir::new("e2e-manifest-ops")?;
    let repo = tmp.path();
    init_repo_with_config(repo)?;
    write_repo_file(
        repo,
        "Cargo.toml",
        b"[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    write_repo_file(
        repo,
        "plain.txt",
        b"[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    run_git(repo, &["add", "."])?;
    run_git(repo, &["commit", "-m", "add Cargo.toml and plain.txt"])?;

    // 1. Delete Cargo.toml -> B2 (exit 3)
    run_git(repo, &["rm", "Cargo.toml"])?;
    let del_out = run_qg_bin(repo, &["check-diff", "--staged"], &[], &[])?;
    assert_eq!(del_out.status.code(), Some(3));
    run_git(repo, &["reset", "--hard", "HEAD"])?;

    // 2. Rename Cargo.toml -> old_Cargo.toml -> B2 (exit 3)
    run_git(repo, &["mv", "Cargo.toml", "old_Cargo.toml"])?;
    let mv_out = run_qg_bin(repo, &["check-diff", "--staged"], &[], &[])?;
    assert_eq!(mv_out.status.code(), Some(3));
    run_git(repo, &["reset", "--hard", "HEAD"])?;

    // 3. Rename plain.txt over Cargo.toml (with protected section) -> B2 (exit 3)
    write_repo_file(
        repo,
        "plain.txt",
        b"[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\nautotests = false\n",
    )?;
    run_git(repo, &["add", "plain.txt"])?;
    run_git(repo, &["commit", "-m", "update plain.txt"])?;
    run_git(repo, &["mv", "-f", "plain.txt", "Cargo.toml"])?;
    let over_out = run_qg_bin(repo, &["check-diff", "--staged"], &[], &[])?;
    assert_eq!(
        over_out.status.code(),
        Some(3),
        "overwriting Cargo.toml via rename must trigger B2, stderr: {}",
        String::from_utf8_lossy(&over_out.stderr)
    );
    Ok(())
}

#[test]
fn e2e_symlinks_hard_fail_vectors_in_staged_mode() -> Result<(), String> {
    let bad_targets: &[(&str, &str, &[u8])] = &[
        ("empty", "link_empty", b""),
        ("non_utf8", "link_non_utf8", &[0xff, 0xfe, b'a']),
        ("nul_byte", "link_nul", b"src/a\0b"),
        ("backslash", "link_bs", br"src\app.py"),
        ("abs_unix", "link_abs", b"/etc/passwd"),
        ("abs_win", "link_win", b"C:/foo"),
        ("escape_root", "link_escape", b"../outside"),
        ("dot_git", "link_git", b".git"),
        ("sub_dot_git", "link_sub_git", b"sub/.git"),
        ("dot_git_cfg", "link_git_cfg", b".git/config"),
    ];

    for (label, path, target) in bad_targets {
        let tmp = TempDir::new(&format!("e2e-sym-bad-{label}"))?;
        let repo = tmp.path();
        init_repo_with_config(repo)?;
        stage_git_symlink(repo, path, target)?;

        let out = run_qg_bin(repo, &["check-diff", "--staged"], &[], &[])?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "symlink case '{label}' must HardFail (exit 2), stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Cycle (a -> b, b -> a) -> exit 2
    let tmp_cyc = TempDir::new("e2e-sym-cycle")?;
    let repo_cyc = tmp_cyc.path();
    init_repo_with_config(repo_cyc)?;
    stage_git_symlink(repo_cyc, "a", b"b")?;
    stage_git_symlink(repo_cyc, "b", b"a")?;
    let cyc_out = run_qg_bin(repo_cyc, &["check-diff", "--staged"], &[], &[])?;
    assert_eq!(cyc_out.status.code(), Some(2), "symlink cycle must exit 2");

    // Chain depth > 16 -> exit 2
    let tmp_chain = TempDir::new("e2e-sym-chain")?;
    let repo_chain = tmp_chain.path();
    init_repo_with_config(repo_chain)?;
    for i in 0..18 {
        let name = format!("s{i}");
        let target = if i == 17 {
            "src/app.py".to_owned()
        } else {
            format!("s{}", i + 1)
        };
        stage_git_symlink(repo_chain, &name, target.as_bytes())?;
    }
    let chain_out = run_qg_bin(repo_chain, &["check-diff", "--staged"], &[], &[])?;
    assert_eq!(
        chain_out.status.code(),
        Some(2),
        "symlink chain depth > 16 must exit 2"
    );
    Ok(())
}

#[test]
fn e2e_symlinks_tier_classification_l1_and_l2() -> Result<(), String> {
    // L1 target/ancestor & replacing L1 file -> B1 (exit 3)
    for (label, link_path, target) in [
        ("dir_agents", "d", ".agents"),
        ("dir_claude", "d", ".claude"),
        ("hooks_file", "link", ".agents/hooks.json"),
        ("replace_l1", ".agents/hooks.json", "src/app.py"),
    ] {
        let tmp = TempDir::new(&format!("e2e-sym-l1-{label}"))?;
        let repo = tmp.path();
        init_repo_with_config(repo)?;
        stage_git_symlink(repo, link_path, target.as_bytes())?;
        let out = run_qg_bin(
            repo,
            &["check-diff", "--staged", "--format", "json"],
            &[],
            &[],
        )?;
        assert_eq!(
            out.status.code(),
            Some(3),
            "L1 symlink '{label}' must exit 3"
        );
        let json = parse_json_stdout(&out)?;
        assert!(
            json["self_protection_changes"]
                .as_array()
                .is_some_and(|a| !a.is_empty()),
            "L1 symlink '{label}' must be in self_protection_changes: {json}"
        );
    }

    // L2 target/ancestor & replacing L2 file -> B2 (exit 3)
    for (label, link_path, target) in [
        ("dir_github", "d", ".github"),
        ("dir_scripts", "d", "scripts"),
        ("makefile", "link", "Makefile"),
        ("cargo_toml", "link", "Cargo.toml"),
        ("replace_l2", "Makefile", "src/app.py"),
    ] {
        let tmp = TempDir::new(&format!("e2e-sym-l2-{label}"))?;
        let repo = tmp.path();
        init_repo_with_config(repo)?;
        stage_git_symlink(repo, link_path, target.as_bytes())?;
        let out = run_qg_bin(
            repo,
            &["check-diff", "--staged", "--format", "json"],
            &[],
            &[],
        )?;
        assert_eq!(
            out.status.code(),
            Some(3),
            "L2 symlink '{label}' must exit 3"
        );
        let json = parse_json_stdout(&out)?;
        assert!(
            json["protected_changes"]
                .as_array()
                .is_some_and(|a| !a.is_empty()),
            "L2 symlink '{label}' must be in protected_changes: {json}"
        );
    }
    Ok(())
}

#[test]
fn e2e_symlinks_clean_and_type_change_resets_before() -> Result<(), String> {
    // Clean internal symlink -> exit 0
    let tmp_clean = TempDir::new("e2e-sym-clean")?;
    let repo_clean = tmp_clean.path();
    init_repo_with_config(repo_clean)?;
    stage_git_symlink(repo_clean, "link", b"src/app.py")?;
    let clean_out = run_qg_bin(repo_clean, &["check-diff", "--staged"], &[], &[])?;
    assert_eq!(
        clean_out.status.code(),
        Some(0),
        "clean internal symlink must exit 0, stderr: {}",
        String::from_utf8_lossy(&clean_out.stderr)
    );

    // Type change T: 120000 -> 100644 resets before = None
    let tmp_t = TempDir::new("e2e-sym-typechange")?;
    let repo_t = tmp_t.path();
    init_repo_with_config(repo_t)?;
    // Commit a symlink whose target text happens to contain `# noqa` (valid relative name).
    stage_git_symlink(repo_t, "src/t.py", b"x = 1  # noqa")?;
    run_git(repo_t, &["commit", "-m", "add symlink"])?;
    // Replace symlink with regular file containing `# noqa` -> must NOT treat symlink text as before!
    write_repo_file(repo_t, "src/t.py", b"x = 1  # noqa\n")?;
    run_git(repo_t, &["add", "src/t.py"])?;
    let t_out = run_qg_bin(repo_t, &["check-diff", "--staged"], &[], &[])?;
    assert_eq!(
        t_out.status.code(),
        Some(2),
        "type change 120000 -> 100644 must reset before = None and catch # noqa"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn e2e_working_tree_symlink_read_link_and_fifo_fail_closed() -> Result<(), String> {
    let tmp = TempDir::new("e2e-wt-symlink-fifo")?;
    let repo = tmp.path();
    init_repo_with_config(repo)?;

    // Working-tree symlink pointing outside repo -> exit 2 (read via read_link, not followed)
    symlink("/etc/passwd", repo.join("bad_link"))
        .map_err(|err| format!("symlink bad_link failed: {err}"))?;
    let link_out = run_qg_bin(repo, &["check-diff"], &[], &[])?;
    assert_eq!(
        link_out.status.code(),
        Some(2),
        "working-tree symlink to /etc/passwd must exit 2"
    );
    fs::remove_file(repo.join("bad_link")).map_err(|err| format!("rm bad_link failed: {err}"))?;

    // Working-tree FIFO special file replacing tracked file -> exit 2
    let fifo_path = repo.join("src/app.py");
    fs::remove_file(&fifo_path).map_err(|err| format!("rm src/app.py failed: {err}"))?;
    let mkfifo = Command::new("mkfifo")
        .arg(&fifo_path)
        .output()
        .map_err(|err| format!("mkfifo failed: {err}"))?;
    assert!(mkfifo.status.success(), "mkfifo failed");
    let fifo_out = run_qg_bin(repo, &["check-diff", "--format", "json"], &[], &[])?;
    assert_eq!(
        fifo_out.status.code(),
        Some(2),
        "working-tree FIFO must exit 2, stderr: {}",
        String::from_utf8_lossy(&fifo_out.stderr)
    );
    let fifo_json = parse_json_stdout(&fifo_out)?;
    assert!(
        fifo_json["hard_violations"]
            .as_array()
            .is_some_and(|a| a.iter().any(|f| f["rule"] == "worktree_error")),
        "expected worktree_error for FIFO: {fifo_json}"
    );
    Ok(())
}

#[test]
fn e2e_submodule_gitlink_160000_triggers_b2_exit_3() -> Result<(), String> {
    let tmp = TempDir::new("e2e-gitlink-160000")?;
    let repo = tmp.path();
    init_repo_with_config(repo)?;

    let head_sha = run_git(repo, &["rev-parse", "HEAD"])?.trim().to_owned();
    run_git(
        repo,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{head_sha},vendor/sub"),
        ],
    )?;

    let out = run_qg_bin(
        repo,
        &["check-diff", "--staged", "--format", "json"],
        &[],
        &[],
    )?;
    assert_eq!(out.status.code(), Some(3));
    let json = parse_json_stdout(&out)?;
    assert_eq!(json["status"], "review_required");
    assert!(
        json["protected_changes"]
            .as_array()
            .is_some_and(|a| a.iter().any(|f| f["path"] == "vendor/sub")),
        "expected gitlink 160000 in protected_changes: {json}"
    );
    Ok(())
}

// --- (d) Code/infra registry & encoding 4A ---

#[test]
fn e2e_code_infra_encoding_registry_4a() -> Result<(), String> {
    let tmp = TempDir::new("e2e-encoding-4a")?;
    let repo = tmp.path();
    init_repo_with_config(repo)?;
    // Commit a broken non-UTF-8 source file so we can test repairing it.
    write_repo_file(repo, "src/broken.rs", &[0xff, 0xfe, b'x', b'\n'])?;
    run_git(repo, &["add", "src/broken.rs"])?;
    run_git(repo, &["commit", "-m", "add broken non-utf8 file"])?;

    // 1. Dockerfile with NUL -> exit 2
    write_repo_file(repo, "Dockerfile", b"FROM alpine\0\n")?;
    let df_out = run_qg_bin(repo, &["check-diff"], &[], &[])?;
    assert_eq!(
        df_out.status.code(),
        Some(2),
        "Dockerfile with NUL must exit 2"
    );
    fs::remove_file(repo.join("Dockerfile")).map_err(|err| format!("rm Dockerfile: {err}"))?;

    // 2. Non-prose shebang script `bin/tool` with NUL -> exit 2
    write_repo_file(repo, "bin/tool", b"#!/bin/sh\necho hi\0\n")?;
    let sh_out = run_qg_bin(repo, &["check-diff"], &[], &[])?;
    assert_eq!(
        sh_out.status.code(),
        Some(2),
        "shebang script with NUL must exit 2, stderr: {}",
        String::from_utf8_lossy(&sh_out.stderr)
    );
    fs::remove_file(repo.join("bin/tool")).map_err(|err| format!("rm bin/tool: {err}"))?;

    // 3. Source file with invalid UTF-8 -> exit 2
    write_repo_file(repo, "src/bad.rs", &[b'f', b'n', b' ', 0xff, b'\n'])?;
    let rs_out = run_qg_bin(repo, &["check-diff"], &[], &[])?;
    assert_eq!(
        rs_out.status.code(),
        Some(2),
        "src/bad.rs non-UTF-8 must exit 2"
    );
    fs::remove_file(repo.join("src/bad.rs")).map_err(|err| format!("rm src/bad.rs: {err}"))?;

    // 4. Unknown text file without NUL in first 8000 bytes, with NUL after byte 8000 -> exit 2
    let mut custom = vec![b'a'; BINARY_SNIFF_BYTES + 16];
    custom[BINARY_SNIFF_BYTES + 4] = 0;
    write_repo_file(repo, "notes.custom", &custom)?;
    let cust_out = run_qg_bin(repo, &["check-diff"], &[], &[])?;
    assert_eq!(
        cust_out.status.code(),
        Some(2),
        "notes.custom with NUL after 8000 bytes must exit 2"
    );
    fs::remove_file(repo.join("notes.custom")).map_err(|err| format!("rm notes.custom: {err}"))?;

    // 5. Repairing broken non-UTF-8 before -> valid UTF-8 after -> exit 0
    write_repo_file(repo, "src/broken.rs", b"pub fn fixed() {}\n")?;
    // 6. Regular binary asset logo.png with NUL in first 8000 bytes -> exit 0
    write_repo_file(repo, "assets/logo.png", b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR")?;
    let clean_out = run_qg_bin(repo, &["check-diff"], &[], &[])?;
    assert_eq!(
        clean_out.status.code(),
        Some(0),
        "repairing non-UTF-8 + binary .png must exit 0, stderr: {}",
        String::from_utf8_lossy(&clean_out.stderr)
    );
    Ok(())
}

// --- (e) Cross-file and working-tree max_new_suppressions aggregation ---

#[test]
fn e2e_cross_file_and_working_tree_suppression_budget_aggregation() -> Result<(), String> {
    let tmp = TempDir::new("e2e-budget-agg")?;
    let repo = tmp.path();
    init_repo(repo)?;
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"strict","protect":{"max_new_suppressions":1}}"#;
    write_repo_file(repo, ".quality-gate.json", cfg.as_bytes())?;
    write_repo_file(repo, "src/a.py", b"x = 1\n")?;
    write_repo_file(repo, "src/b.py", b"y = 2\n")?;
    run_git(repo, &["add", "."])?;
    run_git(repo, &["commit", "-m", "init"])?;

    // 1. Single file a.py with 1 new suppression staged AND identical in working-tree:
    // max(1, 1) == 1 <= 1 -> Clean (exit 0), NO double counting!
    write_repo_file(repo, "src/a.py", b"x = 1  # noqa: F401\n")?;
    run_git(repo, &["add", "src/a.py"])?;
    let single_wt = run_qg_bin(repo, &["check-diff"], &[], &[])?;
    assert_eq!(
        single_wt.status.code(),
        Some(0),
        "staged+identical working-tree file must not double-count, stderr: {}",
        String::from_utf8_lossy(&single_wt.stderr)
    );

    // 2. Add 1 suppression in b.py in working-tree -> sum(max(index, wt)) = 1 + 1 = 2 > 1 -> exit 2
    write_repo_file(repo, "src/b.py", b"y = 2  # noqa: F841\n")?;
    let two_files = run_qg_bin(repo, &["check-diff"], &[], &[])?;
    assert_eq!(
        two_files.status.code(),
        Some(2),
        "cross-file total 2 > max_new_suppressions(1) must exit 2"
    );

    // Also in --staged when both files are staged -> 2 > 1 -> exit 2
    run_git(repo, &["add", "src/b.py"])?;
    let two_staged = run_qg_bin(repo, &["check-diff", "--staged"], &[], &[])?;
    assert_eq!(
        two_staged.status.code(),
        Some(2),
        "staged cross-file total 2 > 1 must exit 2"
    );
    Ok(())
}

// --- (f) Output format contracts: --format text (50 cap) & --format json ---

#[test]
fn e2e_output_formats_clean_and_error_json() -> Result<(), String> {
    let tmp = TempDir::new("e2e-formats-clean")?;
    let repo = tmp.path();
    init_repo_with_config(repo)?;

    // Clean diff: --format text produces 0 bytes stdout & stderr; --format json produces valid JSON.
    let clean_text = run_qg_bin(repo, &["check-diff"], &[], &[])?;
    assert_eq!(clean_text.status.code(), Some(0));
    assert_eq!(clean_text.stdout, b"");
    assert_eq!(clean_text.stderr, b"");

    let clean_json_out = run_qg_bin(repo, &["check-diff", "--format", "json"], &[], &[])?;
    assert_eq!(clean_json_out.status.code(), Some(0));
    let clean_json = parse_json_stdout(&clean_json_out)?;
    assert_eq!(clean_json["status"], "clean");
    assert_eq!(clean_json["exit_code"], 0);
    assert_eq!(clean_json["bootstrap_init"], false);

    // Invalid --base -n with --format json: empty stderr, valid JSON in stdout, exit 2.
    let err_json_out = run_qg_bin(
        repo,
        &["check-diff", "--base", "-n", "--format", "json"],
        &[],
        &[],
    )?;
    assert_eq!(err_json_out.status.code(), Some(2));
    let err_json = parse_json_stdout(&err_json_out)?;
    assert_eq!(err_json["status"], "hard_fail");
    assert_eq!(err_json["exit_code"], 2);
    let err_findings = err_json["hard_violations"]
        .as_array()
        .ok_or("hard_violations must be array")?;
    assert_ne!(err_findings.len(), 0);
    assert_finding_schema(&err_findings[0])?;
    Ok(())
}

#[test]
fn e2e_output_formats_text_truncation_50_and_json_schema() -> Result<(), String> {
    let tmp = TempDir::new("e2e-formats")?;
    let repo = tmp.path();
    init_repo_with_config(repo)?;

    // > 50 findings (55 bare suppressions + 1 B1 + 1 B2 = 57 total):
    let mut big_py = String::new();
    for i in 0..55 {
        let _ = writeln!(big_py, "v_{i} = {i}  # noqa");
    }
    write_repo_file(repo, "src/big.py", big_py.as_bytes())?;
    write_repo_file(repo, ".agents/hooks.json", b"{}\n")?;
    write_repo_file(repo, "Makefile", b"all:\n\techo ok\n")?;
    run_git(repo, &["add", "."])?;

    // --format text: empty stdout, truncated to 50 findings + overflow line + 1 help: per category
    let text_out = run_qg_bin(repo, &["check-diff", "--staged"], &[], &[])?;
    assert_eq!(text_out.status.code(), Some(2));
    assert_eq!(text_out.stdout, b"");
    let stderr =
        std::str::from_utf8(&text_out.stderr).map_err(|err| format!("stderr not UTF-8: {err}"))?;
    let finding_lines = stderr.lines().filter(|l| l.starts_with('[')).count();
    assert_eq!(
        finding_lines, 50,
        "expected exactly 50 finding lines in text output, got {finding_lines}:\n{stderr}"
    );
    assert!(
        stderr.contains("... and 7 more finding(s) (re-run with --format json for full report)"),
        "expected overflow line for 57 - 50 = 7 hidden findings, got:\n{stderr}"
    );
    let help_lines: Vec<&str> = stderr.lines().filter(|l| l.starts_with("help:")).collect();
    assert_eq!(
        help_lines.len(),
        3,
        "expected exactly 1 help: line per triggered category (3), got:\n{stderr}"
    );

    // --format json: full untruncated 55 + 1 + 1 findings, strict Finding schema
    let full_json_out = run_qg_bin(
        repo,
        &["check-diff", "--staged", "--format", "json"],
        &[],
        &[],
    )?;
    assert_eq!(full_json_out.status.code(), Some(2));
    let full_json = parse_json_stdout(&full_json_out)?;
    let hard = full_json["hard_violations"]
        .as_array()
        .ok_or("hard_violations array")?;
    assert_eq!(hard.len(), 55, "JSON must not truncate > 50 findings");
    for item in hard {
        assert_finding_schema(item)?;
    }
    Ok(())
}

#[test]
fn e2e_symlink_target_through_existing_ancestor_symlink_and_dir_with_child_symlink()
-> Result<(), String> {
    // F1 (--staged): pre-existing symlink `a -> .agents`, diff adds `link -> a/hooks.json` -> B1 (exit 3)
    let tmp1 = TempDir::new("e2e-sym-anc-staged-l1")?;
    let repo1 = tmp1.path();
    init_repo_with_config(repo1)?;
    stage_git_symlink(repo1, "a", b".agents")?;
    run_git(
        repo1,
        &["commit", "-m", "pre-existing symlink a -> .agents"],
    )?;
    stage_git_symlink(repo1, "link", b"a/hooks.json")?;
    let out1 = run_qg_bin(
        repo1,
        &["check-diff", "--staged", "--format", "json"],
        &[],
        &[],
    )?;
    assert_eq!(out1.status.code(), Some(3));
    let json1 = parse_json_stdout(&out1)?;
    assert!(
        json1["self_protection_changes"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "link -> a/hooks.json via a -> .agents must trigger B1: {json1}"
    );

    // F1 (--staged): pre-existing symlink `a -> /etc`, diff adds `link -> a/passwd` -> HardFail (exit 2)
    let tmp2 = TempDir::new("e2e-sym-anc-staged-abs")?;
    let repo2 = tmp2.path();
    init_repo_with_config(repo2)?;
    stage_git_symlink(repo2, "a", b"/etc")?;
    run_git(repo2, &["commit", "-m", "pre-existing symlink a -> /etc"])?;
    stage_git_symlink(repo2, "link", b"a/passwd")?;
    let out2 = run_qg_bin(repo2, &["check-diff", "--staged"], &[], &[])?;
    assert_eq!(
        out2.status.code(),
        Some(2),
        "link -> a/passwd via a -> /etc must HardFail (exit 2)"
    );

    // F2 (--staged): real dir `gen/` containing child symlink `gen/a_link -> ../src/app.py`
    // plus clean symlink `link -> gen` -> must exit 0 (not confuse child symlink with `gen`)
    let tmp3 = TempDir::new("e2e-sym-dir-child")?;
    let repo3 = tmp3.path();
    init_repo_with_config(repo3)?;
    stage_git_symlink(repo3, "gen/a_link", b"../src/app.py")?;
    stage_git_symlink(repo3, "link", b"gen")?;
    let out3 = run_qg_bin(repo3, &["check-diff", "--staged"], &[], &[])?;
    assert_eq!(
        out3.status.code(),
        Some(0),
        "link -> gen with child symlink gen/a_link must exit 0, stderr: {}",
        String::from_utf8_lossy(&out3.stderr)
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn e2e_working_tree_symlink_target_through_existing_ancestor_symlink() -> Result<(), String> {
    // F1 (working-tree): pre-existing symlink `a -> .agents`, new `link -> a/hooks.json` -> B1 (exit 3)
    let tmp1 = TempDir::new("e2e-sym-anc-wt-l1")?;
    let repo1 = tmp1.path();
    init_repo_with_config(repo1)?;
    symlink(".agents", repo1.join("a")).map_err(|err| err.to_string())?;
    run_git(repo1, &["add", "a"])?;
    run_git(repo1, &["commit", "-m", "pre-existing a -> .agents"])?;
    symlink("a/hooks.json", repo1.join("link")).map_err(|err| err.to_string())?;
    let out1 = run_qg_bin(repo1, &["check-diff", "--format", "json"], &[], &[])?;
    assert_eq!(out1.status.code(), Some(3));
    let json1 = parse_json_stdout(&out1)?;
    assert!(
        json1["self_protection_changes"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "working-tree link -> a/hooks.json must trigger B1: {json1}"
    );

    // F1 (working-tree): pre-existing symlink `a -> /etc`, new `link -> a/passwd` -> HardFail (exit 2)
    let tmp2 = TempDir::new("e2e-sym-anc-wt-abs")?;
    let repo2 = tmp2.path();
    init_repo_with_config(repo2)?;
    symlink("/etc", repo2.join("a")).map_err(|err| err.to_string())?;
    run_git(repo2, &["add", "a"])?;
    run_git(repo2, &["commit", "-m", "pre-existing a -> /etc"])?;
    symlink("a/passwd", repo2.join("link")).map_err(|err| err.to_string())?;
    let out2 = run_qg_bin(repo2, &["check-diff"], &[], &[])?;
    assert_eq!(
        out2.status.code(),
        Some(2),
        "working-tree link -> a/passwd via a -> /etc must HardFail (exit 2)"
    );
    Ok(())
}

#[test]
fn e2e_symlink_dotdot_through_existing_symlink_cannot_bypass_staged() -> Result<(), String> {
    // 1. Pre-existing `a -> .agents/sub`, diff adds `link -> a/../hooks.json` -> B1 (exit 3)
    let tmp1 = TempDir::new("e2e-sym-dd-staged-l1")?;
    let repo1 = tmp1.path();
    init_repo_with_config(repo1)?;
    stage_git_symlink(repo1, "a", b".agents/sub")?;
    run_git(repo1, &["commit", "-m", "pre-existing a -> .agents/sub"])?;
    stage_git_symlink(repo1, "link", b"a/../hooks.json")?;
    let out1 = run_qg_bin(
        repo1,
        &["check-diff", "--staged", "--format", "json"],
        &[],
        &[],
    )?;
    assert_eq!(
        out1.status.code(),
        Some(3),
        "link -> a/../hooks.json via a -> .agents/sub must trigger B1"
    );
    let json1 = parse_json_stdout(&out1)?;
    assert!(
        json1["self_protection_changes"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "expected self_protection_changes: {json1}"
    );

    // 2. Pre-existing `d/a -> /etc/ssl`, diff adds `link -> d/a/../passwd` -> HardFail (exit 2)
    let tmp2 = TempDir::new("e2e-sym-dd-staged-abs")?;
    let repo2 = tmp2.path();
    init_repo_with_config(repo2)?;
    stage_git_symlink(repo2, "d/a", b"/etc/ssl")?;
    run_git(repo2, &["commit", "-m", "pre-existing d/a -> /etc/ssl"])?;
    stage_git_symlink(repo2, "link", b"d/a/../passwd")?;
    let out2 = run_qg_bin(repo2, &["check-diff", "--staged"], &[], &[])?;
    assert_eq!(
        out2.status.code(),
        Some(2),
        "link -> d/a/../passwd via d/a -> /etc/ssl must HardFail (exit 2)"
    );

    // 3. Pre-existing `d/a -> ../..`, diff adds `link -> d/a/../passwd` -> HardFail (exit 2)
    let tmp3 = TempDir::new("e2e-sym-dd-staged-esc")?;
    let repo3 = tmp3.path();
    init_repo_with_config(repo3)?;
    stage_git_symlink(repo3, "d/a", b"../..")?;
    run_git(repo3, &["commit", "-m", "pre-existing d/a -> ../.."])?;
    stage_git_symlink(repo3, "link", b"d/a/../passwd")?;
    let out3 = run_qg_bin(repo3, &["check-diff", "--staged"], &[], &[])?;
    assert_eq!(
        out3.status.code(),
        Some(2),
        "link -> d/a/../passwd via d/a -> ../.. must HardFail (exit 2)"
    );

    // 4. Pre-existing `a -> .git/hooks`, diff adds `link -> a/../config` -> HardFail (exit 2)
    let tmp4 = TempDir::new("e2e-sym-dd-staged-git")?;
    let repo4 = tmp4.path();
    init_repo_with_config(repo4)?;
    stage_git_symlink(repo4, "a", b".git/hooks")?;
    run_git(repo4, &["commit", "-m", "pre-existing a -> .git/hooks"])?;
    stage_git_symlink(repo4, "link", b"a/../config")?;
    let out4 = run_qg_bin(repo4, &["check-diff", "--staged"], &[], &[])?;
    assert_eq!(
        out4.status.code(),
        Some(2),
        "link -> a/../config via a -> .git/hooks must HardFail (exit 2)"
    );
    Ok(())
}

#[test]
fn e2e_symlink_glob_named_ancestor_in_staged_triggers_b1() -> Result<(), String> {
    // Pre-existing glob-named symlink `a[0] -> .agents/sub`, diff adds `link -> a[0]/../hooks.json` -> B1 (exit 3)
    let tmp = TempDir::new("e2e-sym-dd-staged-glob-name")?;
    let repo = tmp.path();
    init_repo_with_config(repo)?;
    stage_git_symlink(repo, "a[0]", b".agents/sub")?;
    run_git(repo, &["commit", "-m", "pre-existing a[0] -> .agents/sub"])?;
    stage_git_symlink(repo, "link", b"a[0]/../hooks.json")?;
    let out = run_qg_bin(
        repo,
        &["check-diff", "--staged", "--format", "json"],
        &[],
        &[],
    )?;
    assert_eq!(
        out.status.code(),
        Some(3),
        "link -> a[0]/../hooks.json via glob-named symlink a[0] -> .agents/sub must trigger B1"
    );
    let json = parse_json_stdout(&out)?;
    assert!(
        json["self_protection_changes"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "expected self_protection_changes for glob-named symlink ancestor: {json}"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn e2e_symlink_dotdot_through_existing_symlink_cannot_bypass_working_tree() -> Result<(), String> {
    // 1. Pre-existing `a -> .agents/sub`, working-tree `link -> a/../hooks.json` -> B1 (exit 3)
    let tmp1 = TempDir::new("e2e-sym-dd-wt-l1")?;
    let repo1 = tmp1.path();
    init_repo_with_config(repo1)?;
    symlink(".agents/sub", repo1.join("a")).map_err(|err| err.to_string())?;
    run_git(repo1, &["add", "a"])?;
    run_git(repo1, &["commit", "-m", "pre-existing a -> .agents/sub"])?;
    symlink("a/../hooks.json", repo1.join("link")).map_err(|err| err.to_string())?;
    let out1 = run_qg_bin(repo1, &["check-diff", "--format", "json"], &[], &[])?;
    assert_eq!(
        out1.status.code(),
        Some(3),
        "working-tree link -> a/../hooks.json must trigger B1"
    );
    let json1 = parse_json_stdout(&out1)?;
    assert!(
        json1["self_protection_changes"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "expected self_protection_changes: {json1}"
    );

    // 2. Pre-existing `d/a -> /etc/ssl`, working-tree `link -> d/a/../passwd` -> HardFail (exit 2)
    let tmp2 = TempDir::new("e2e-sym-dd-wt-abs")?;
    let repo2 = tmp2.path();
    init_repo_with_config(repo2)?;
    fs::create_dir_all(repo2.join("d")).map_err(|err| err.to_string())?;
    symlink("/etc/ssl", repo2.join("d/a")).map_err(|err| err.to_string())?;
    run_git(repo2, &["add", "d/a"])?;
    run_git(repo2, &["commit", "-m", "pre-existing d/a -> /etc/ssl"])?;
    symlink("d/a/../passwd", repo2.join("link")).map_err(|err| err.to_string())?;
    let out2 = run_qg_bin(repo2, &["check-diff"], &[], &[])?;
    assert_eq!(
        out2.status.code(),
        Some(2),
        "working-tree link -> d/a/../passwd via d/a -> /etc/ssl must HardFail (exit 2)"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Regression tests for Final Gate 2 findings (F1, F2/F9, F3, F4, F5, F6, F8, F10)
// ---------------------------------------------------------------------------

#[test]
fn f1_mixed_manifests_inside_l1_dir_preserve_b1_on_edit_and_delete() -> Result<(), String> {
    let tmp = TempDir::new("f1-l1-manifest-edit")?;
    let repo = tmp.path();
    init_repo_with_config(repo)?;
    set_repo_perimeter(repo, "repo-hardened")?;
    write_repo_file(
        repo,
        ".opencode/plugins/p/package.json",
        br#"{"name":"p","version":"1.0.0","dependencies":{"a":"1.0.0"}}"#,
    )?;
    run_git(repo, &["add", ".opencode/plugins/p/package.json"])?;
    run_git(repo, &["commit", "-m", "add opencode plugin package.json"])?;

    // 1. Editing unprotected field in `.opencode/plugins/p/package.json` (L1) -> B1
    write_repo_file(
        repo,
        ".opencode/plugins/p/package.json",
        br#"{"name":"p-renamed","version":"1.0.0","dependencies":{"a":"2.0.0"}}"#,
    )?;
    run_git(repo, &["add", ".opencode/plugins/p/package.json"])?;
    let report1 = check_diff(repo, &DiffMode::Staged, &empty_env());
    assert_eq!(report1.exit_status(), ExitStatus::ReviewRequired);
    assert!(
        !report1.self_protection_changes.is_empty(),
        "expected self_protection_changes (B1) for .opencode/plugins/p/package.json: {report1:?}"
    );

    // 2. Deleting `.opencode/plugins/p/package.json` (L1) -> B1 only (no duplicate B2)
    run_git(repo, &["reset", "--hard", "HEAD"])?;
    run_git(repo, &["rm", ".opencode/plugins/p/package.json"])?;
    let report2 = check_diff(repo, &DiffMode::Staged, &empty_env());
    assert_eq!(report2.exit_status(), ExitStatus::ReviewRequired);
    assert!(
        !report2.self_protection_changes.is_empty(),
        "expected self_protection_changes (B1) on deletion: {report2:?}"
    );
    assert!(
        report2.protected_changes.is_empty(),
        "L1 mixed manifest deletion must not duplicate into B2 protected_changes: {report2:?}"
    );
    Ok(())
}

#[test]
fn check_diff_base_classifies_tier_1b_by_repo_perimeter() -> Result<(), String> {
    for perimeter in ["off", "repo-hardened", "full"] {
        let tmp = TempDir::new(&format!("base-tier1b-{perimeter}"))?;
        let repo = tmp.path();
        init_repo(repo)?;
        let cfg = format!(
            r#"{{"schema_version":1,"min_engine_version":"0.1.0","mode":"strict","perimeter":"{perimeter}"}}"#
        );
        write_repo_file(repo, ".quality-gate.json", cfg.as_bytes())?;
        write_repo_file(repo, "src/app.py", b"def ok():\n    return 1\n")?;
        run_git(repo, &["add", "."])?;
        run_git(repo, &["commit", "-m", "initial commit"])?;
        run_git(repo, &["checkout", "-b", "feature"])?;
        write_repo_file(repo, ".gitattributes", b"* text=auto\n")?;
        run_git(repo, &["add", ".gitattributes"])?;
        run_git(repo, &["commit", "-m", "add tier 1b file"])?;

        let report = check_diff(repo, &DiffMode::Base("main".to_owned()), &empty_env());
        if perimeter == "off" {
            assert_eq!(
                report.exit_status(),
                ExitStatus::Clean,
                "Tier 1B must be Clean in --base when perimeter is off: {report:?}"
            );
            assert_eq!(report.self_protection_changes, Vec::new());
        } else {
            assert_eq!(
                report.exit_status(),
                ExitStatus::ReviewRequired,
                "Tier 1B must return exit 3 in --base under {perimeter}: {report:?}"
            );
            assert!(
                report
                    .self_protection_changes
                    .iter()
                    .any(|f| f.path.as_deref() == Some(".gitattributes")),
                "expected Tier 1B self_protection finding under {perimeter}: {report:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn f1_mixed_manifests_inside_l2_and_extra_globs_preserve_b2() -> Result<(), String> {
    // 1. Editing unprotected field in `.github/actions/a/package.json` (L2) -> B2
    let tmp1 = TempDir::new("f1-l2-manifest-edit")?;
    let repo1 = tmp1.path();
    init_repo_with_config(repo1)?;
    write_repo_file(
        repo1,
        ".github/actions/a/package.json",
        br#"{"name":"act","version":"1.0.0"}"#,
    )?;
    run_git(repo1, &["add", ".github/actions/a/package.json"])?;
    run_git(repo1, &["commit", "-m", "add action package.json"])?;
    write_repo_file(
        repo1,
        ".github/actions/a/package.json",
        br#"{"name":"act-v2","version":"1.0.0"}"#,
    )?;
    run_git(repo1, &["add", ".github/actions/a/package.json"])?;
    let report1 = check_diff(repo1, &DiffMode::Staged, &empty_env());
    assert_eq!(report1.exit_status(), ExitStatus::ReviewRequired);
    assert!(
        !report1.protected_changes.is_empty(),
        "expected protected_changes (B2) for .github/actions/a/package.json: {report1:?}"
    );

    // 2. Editing unprotected field in `Cargo.toml` when `protect.extra_globs` matches `**/Cargo.toml` -> B2
    let tmp2 = TempDir::new("f1-extra-globs-cargo")?;
    let repo2 = tmp2.path();
    init_repo(repo2)?;
    write_repo_file(
        repo2,
        ".quality-gate.json",
        br#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"strict","protect":{"extra_globs":["**/Cargo.toml"]}}"#,
    )?;
    write_repo_file(
        repo2,
        "Cargo.toml",
        b"[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
    )?;
    run_git(repo2, &["add", "."])?;
    run_git(repo2, &["commit", "-m", "init with extra_globs Cargo.toml"])?;
    write_repo_file(
        repo2,
        "Cargo.toml",
        b"[package]\nname = \"demo\"\nversion = \"0.2.0\"\n",
    )?;
    run_git(repo2, &["add", "Cargo.toml"])?;
    let report2 = check_diff(repo2, &DiffMode::Staged, &empty_env());
    assert_eq!(report2.exit_status(), ExitStatus::ReviewRequired);
    assert!(
        !report2.protected_changes.is_empty(),
        "expected protected_changes (B2) for extra_globs Cargo.toml: {report2:?}"
    );
    Ok(())
}

#[test]
fn f2_f9_java_non_java_generic_rename_resets_before_in_both_directions() -> Result<(), String> {
    // Direction 1: `.java` (masked string literal "@Disabled") -> `.kt` (unmasked real `@Disabled`)
    let tmp1 = TempDir::new("f2-java-to-kt")?;
    let repo1 = tmp1.path();
    init_repo_with_config(repo1)?;
    let java_src = b"class T {\n    int a = 1;\n    int b = 2;\n    int c = 3;\n    int d = 4;\n    int e = 5;\n    String s = \"@Disabled\";\n}\n";
    write_repo_file(repo1, "src/Test.java", java_src)?;
    run_git(repo1, &["add", "src/Test.java"])?;
    run_git(repo1, &["commit", "-m", "add Test.java"])?;

    run_git(repo1, &["mv", "src/Test.java", "src/Test.kt"])?;
    let kt_src = b"class T {\n    int a = 1;\n    int b = 2;\n    int c = 3;\n    int d = 4;\n    int e = 5;\n    @Disabled\n    fun test() {}\n}\n";
    write_repo_file(repo1, "src/Test.kt", kt_src)?;
    run_git(repo1, &["add", "src/Test.kt"])?;
    let report1 = check_diff(repo1, &DiffMode::Staged, &empty_env());
    assert_eq!(
        report1.exit_status(),
        ExitStatus::HardFail,
        "renaming .java -> .kt with real @Disabled must HardFail: {report1:?}"
    );

    // Direction 2: `.c` (`#define X 1 \\\n// @Disabled\n`) -> `.java` (real `@Disabled`)
    let tmp2 = TempDir::new("f2-c-to-java")?;
    let repo2 = tmp2.path();
    init_repo_with_config(repo2)?;
    let c_src = b"#define X 1 \\\n// @Disabled\nint a = 1;\nint b = 2;\nint c = 3;\nint d = 4;\nint e = 5;\n";
    write_repo_file(repo2, "src/old.c", c_src)?;
    run_git(repo2, &["add", "src/old.c"])?;
    run_git(repo2, &["commit", "-m", "add old.c"])?;

    run_git(repo2, &["mv", "src/old.c", "src/New.java"])?;
    let new_java_src = b"class New {\n    int a = 1;\n    int b = 2;\n    int c = 3;\n    int d = 4;\n    int e = 5;\n    @Disabled\n    void t() {}\n}\n";
    write_repo_file(repo2, "src/New.java", new_java_src)?;
    run_git(repo2, &["add", "src/New.java"])?;
    let report2 = check_diff(repo2, &DiffMode::Staged, &empty_env());
    assert_eq!(
        report2.exit_status(),
        ExitStatus::HardFail,
        "renaming .c -> .java with real @Disabled must HardFail: {report2:?}"
    );
    Ok(())
}

fn run_git_stdin(repo: &Path, args: &[&str], input: &[u8]) -> Result<String, String> {
    let mut child = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|err| format!("spawn git {args:?} failed: {err}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(input)
            .map_err(|err| format!("write stdin for git {args:?} failed: {err}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|err| format!("wait git {args:?} failed: {err}"))?;
    if !out.status.success() {
        return Err(format!(
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    String::from_utf8(out.stdout)
        .map(|s| s.trim().to_owned())
        .map_err(|err| err.to_string())
}

#[test]
fn f8_nonstandard_git_mode_100664_fails_closed() -> Result<(), String> {
    let tmp = TempDir::new("f8-mode-100664")?;
    let repo = tmp.path();
    init_repo_with_config(repo)?;
    let base_sha = run_git(repo, &["rev-parse", "HEAD"])?.trim().to_owned();

    let evil_oid = run_git_stdin(repo, &["hash-object", "-w", "--stdin"], b"x = 1  # noqa\n")?;
    let oid_bytes: Vec<u8> = (0..evil_oid.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&evil_oid[i..i + 2], 16))
        .collect::<Result<Vec<u8>, _>>()
        .map_err(|err| format!("hex decode failed: {err}"))?;
    let mut raw_tree = Vec::new();
    raw_tree.extend_from_slice(b"100664 evil.py\0");
    raw_tree.extend_from_slice(&oid_bytes);
    let src_tree = run_git_stdin(
        repo,
        &["hash-object", "-t", "tree", "-w", "--stdin", "--literally"],
        &raw_tree,
    )?;

    let cfg_oid = run_git(repo, &["rev-parse", "HEAD:.quality-gate.json"])?
        .trim()
        .to_owned();
    let root_tree_input =
        format!("100644 blob {cfg_oid}\t.quality-gate.json\n040000 tree {src_tree}\tsrc\n");
    let root_tree = run_git_stdin(repo, &["mktree"], root_tree_input.as_bytes())?;

    let commit_sha = run_git(
        repo,
        &[
            "commit-tree",
            &root_tree,
            "-p",
            &base_sha,
            "-m",
            "add 100664 evil.py",
        ],
    )?
    .trim()
    .to_owned();
    run_git(repo, &["checkout", "-b", "feature", &commit_sha])?;

    let report = check_diff(repo, &DiffMode::Base("main".to_owned()), &empty_env());
    assert_eq!(
        report.exit_status(),
        ExitStatus::HardFail,
        "100664 tree entry must fail closed (HardFail): {report:?}"
    );
    Ok(())
}

#[test]
fn f3_ignore_submodules_config_cannot_hide_gitlink_change() -> Result<(), String> {
    let tmp = TempDir::new("f3-ignore-submodules")?;
    let repo = tmp.path();
    init_repo_with_config(repo)?;
    run_git(repo, &["config", "diff.ignoreSubmodules", "all"])?;

    let head_sha = run_git(repo, &["rev-parse", "HEAD"])?.trim().to_owned();
    run_git(
        repo,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{head_sha},libs/sub"),
        ],
    )?;

    let report = check_diff(repo, &DiffMode::Staged, &empty_env());
    assert_eq!(
        report.exit_status(),
        ExitStatus::ReviewRequired,
        "gitlink change must be detected even with diff.ignoreSubmodules=all: {report:?}"
    );
    assert!(
        report
            .protected_changes
            .iter()
            .any(|f| f.rule == "submodule_gitlink"),
        "expected submodule_gitlink finding: {report:?}"
    );
    Ok(())
}

#[test]
fn f4_rename_config_to_evil_py_reports_both_config_deleted_and_bare_suppression()
-> Result<(), String> {
    let tmp = TempDir::new("f4-mv-config-to-py")?;
    let repo = tmp.path();
    init_repo(repo)?;
    let pretty_config = "{\n  \"schema_version\": 1,\n  \"min_engine_version\": \"0.1.0\",\n  \"mode\": \"strict\",\n  \"protect\": {\n    \"extra_globs\": [],\n    \"test_tamper_guard\": \"strict\",\n    \"max_new_suppressions\": 0\n  }\n}\n";
    write_repo_file(repo, ".quality-gate.json", pretty_config.as_bytes())?;
    run_git(repo, &["add", "."])?;
    run_git(repo, &["commit", "-m", "init with pretty config"])?;

    // Rename `.quality-gate.json` to `src/evil.py` while preserving >90% identical lines so `-M` emits `R`
    fs::create_dir_all(repo.join("src")).map_err(|err| err.to_string())?;
    run_git(repo, &["mv", ".quality-gate.json", "src/evil.py"])?;
    let content = format!("CFG = '''\n{pretty_config}'''\nx = 1  # noqa\n");
    write_repo_file(repo, "src/evil.py", content.as_bytes())?;
    run_git(repo, &["add", "src/evil.py"])?;

    let report = check_diff(repo, &DiffMode::Staged, &empty_env());
    assert_eq!(report.exit_status(), ExitStatus::HardFail);
    assert!(
        report
            .hard_violations
            .iter()
            .any(|f| f.rule == "config_deleted"),
        "expected config_deleted in hard_violations: {report:?}"
    );
    assert!(
        report
            .hard_violations
            .iter()
            .any(|f| f.rule == "bare_suppression" && f.path.as_deref() == Some("src/evil.py")),
        "expected bare_suppression on src/evil.py in hard_violations: {report:?}"
    );
    Ok(())
}

#[test]
fn f5_symlink_reentering_finished_noncyclic_dir_is_clean_while_cycle_fails() -> Result<(), String> {
    // Non-cyclic: `d -> real`, `real/x -> ../d/y`, `link -> d/x` -> Clean (exit 0)
    let tmp1 = TempDir::new("f5-sym-noncyclic")?;
    let repo1 = tmp1.path();
    init_repo_with_config(repo1)?;
    write_repo_file(repo1, "real/y", b"ok\n")?;
    run_git(repo1, &["add", "real/y"])?;
    stage_git_symlink(repo1, "d", b"real")?;
    stage_git_symlink(repo1, "real/x", b"../d/y")?;
    run_git(repo1, &["commit", "-m", "setup non-cyclic dir symlink"])?;

    stage_git_symlink(repo1, "link", b"d/x")?;
    let report1 = check_diff(repo1, &DiffMode::Staged, &empty_env());
    assert_eq!(
        report1.exit_status(),
        ExitStatus::Clean,
        "non-cyclic re-entry of finished dir symlink must be Clean: {report1:?}"
    );

    // True cycle: `a -> b`, `b -> a` -> HardFail (`symlink_cycle`)
    let tmp2 = TempDir::new("f5-sym-cycle")?;
    let repo2 = tmp2.path();
    init_repo_with_config(repo2)?;
    stage_git_symlink(repo2, "a", b"b")?;
    stage_git_symlink(repo2, "b", b"a")?;
    let report2 = check_diff(repo2, &DiffMode::Staged, &empty_env());
    assert_eq!(
        report2.exit_status(),
        ExitStatus::HardFail,
        "true symlink cycle must HardFail: {report2:?}"
    );
    assert!(
        report2
            .hard_violations
            .iter()
            .any(|f| f.rule == "symlink_cycle"),
        "expected symlink_cycle rule: {report2:?}"
    );
    Ok(())
}

#[test]
fn f6_commit_msg_reads_comment_char_from_target_repo_when_called_from_other_cwd()
-> Result<(), String> {
    let target_tmp = TempDir::new("f6-target-repo")?;
    let other_tmp = TempDir::new("f6-other-cwd")?;
    let target_repo = target_tmp.path();
    init_repo(target_repo)?;
    run_git(target_repo, &["config", "core.commentChar", ";"])?;

    let msg_path = target_repo.join(".git/COMMIT_EDITMSG");
    let msg = "normal commit\n; ------------------------ >8 ------------------------\n; diff below\ndiff --git a/a.py b/a.py\n+[ci skip]\n";
    fs::write(&msg_path, msg).map_err(|err| err.to_string())?;

    let res = check_commit_msg_file(&msg_path, Some(other_tmp.path()));
    assert!(
        res.is_ok(),
        "commit_msg must read core.commentChar=';' from target repo even when cwd is elsewhere: {res:?}"
    );

    // Non-regular file (directory) must fail closed without attempting to open/hang.
    let dir_err = check_commit_msg_file(other_tmp.path(), None);
    assert!(
        dir_err.is_err(),
        "directory passed to check_commit_msg_file must fail closed"
    );

    #[cfg(unix)]
    {
        let fifo_path = other_tmp.path().join("msg.fifo");
        let status = Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .map_err(|err| format!("mkfifo failed: {err}"))?;
        if status.success() {
            let fifo_err = check_commit_msg_file(&fifo_path, None);
            assert!(
                fifo_err.is_err(),
                "FIFO passed to check_commit_msg_file must fail closed without hanging"
            );
        }
    }
    Ok(())
}

#[test]
fn f10_corrupt_non_utf8_base_manifest_fails_closed() -> Result<(), String> {
    let tmp = TempDir::new("f10-non-utf8-base-manifest")?;
    let repo = tmp.path();
    init_repo_with_config(repo)?;
    write_repo_file(repo, "Cargo.toml", b"[package]\nname = \"\xff\xfe\"\n")?;
    run_git(repo, &["add", "Cargo.toml"])?;
    run_git(repo, &["commit", "-m", "corrupt Cargo.toml in base"])?;

    write_repo_file(
        repo,
        "Cargo.toml",
        b"[package]\nname = \"clean\"\nversion = \"0.1.0\"\n",
    )?;
    run_git(repo, &["add", "Cargo.toml"])?;
    let report = check_diff(repo, &DiffMode::Staged, &empty_env());
    assert_eq!(
        report.exit_status(),
        ExitStatus::HardFail,
        "corrupt non-UTF-8 base manifest must fail closed (HardFail): {report:?}"
    );
    assert!(
        report
            .hard_violations
            .iter()
            .any(|f| f.rule == "invalid_encoding"),
        "expected invalid_encoding for corrupt base manifest: {report:?}"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Audit Package 1 regressions (MERGE_HEAD config, symlink ancestor/bounds,
// worktree FIFO & Pass-2 skip, outside-git, SHA-256 repo)
// ---------------------------------------------------------------------------

#[test]
fn merge_head_evaluates_valid_config_upgrade_as_review_required() -> Result<(), String> {
    let tmp = TempDir::new("audit-merge-config-valid")?;
    let repo = tmp.path();
    init_repo_with_config(repo)?;
    run_git(repo, &["checkout", "-b", "incoming"])?;
    write_repo_file(
        repo,
        ".quality-gate.json",
        br#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"strict","protect":{"max_new_suppressions":1}}"#,
    )?;
    run_git(repo, &["add", ".quality-gate.json"])?;
    run_git(repo, &["commit", "-m", "upgrade config"])?;
    run_git(repo, &["checkout", "main"])?;
    write_repo_file(repo, "src/main_only.py", b"x = 1\n")?;
    run_git(repo, &["add", "src/main_only.py"])?;
    run_git(repo, &["commit", "-m", "main diverge"])?;
    run_git(repo, &["merge", "--no-commit", "--no-ff", "incoming"])?;

    for mode in [DiffMode::Staged, DiffMode::WorkingTree] {
        let rep = check_diff(repo, &mode, &empty_env());
        assert_eq!(
            rep.exit_status(),
            ExitStatus::ReviewRequired,
            "{mode:?}: {rep:?}"
        );
        assert!(
            rep.self_protection_changes
                .iter()
                .any(|f| f.rule == "self_protection_config"),
            "{mode:?}: {rep:?}"
        );
    }
    Ok(())
}

#[test]
fn merge_head_rejects_downgraded_and_symlinked_config() -> Result<(), String> {
    let tmp2 = TempDir::new("audit-merge-config-evil")?;
    let repo2 = tmp2.path();
    init_repo(repo2)?;
    write_repo_file(
        repo2,
        ".quality-gate.json",
        br#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"strict"}"#,
    )?;
    run_git(repo2, &["add", ".quality-gate.json"])?;
    run_git(repo2, &["commit", "-m", "base 0.1.0"])?;

    run_git(repo2, &["checkout", "-b", "evil-downgrade"])?;
    write_repo_file(
        repo2,
        ".quality-gate.json",
        br#"{"schema_version":1,"min_engine_version":"0.0.1","mode":"strict"}"#,
    )?;
    run_git(repo2, &["add", ".quality-gate.json"])?;
    run_git(repo2, &["commit", "-m", "downgrade"])?;

    run_git(repo2, &["checkout", "main"])?;
    run_git(repo2, &["checkout", "-b", "evil-symlink"])?;
    run_git(repo2, &["rm", "--cached", ".quality-gate.json"])?;
    fs::remove_file(repo2.join(".quality-gate.json")).map_err(|e| e.to_string())?;
    stage_git_symlink(repo2, ".quality-gate.json", b"other.json")?;
    run_git(repo2, &["commit", "-m", "symlink config"])?;

    run_git(repo2, &["checkout", "-f", "main"])?;
    write_repo_file(repo2, "src/m.py", b"y = 2\n")?;
    run_git(repo2, &["add", "src/m.py"])?;
    run_git(repo2, &["commit", "-m", "main diverge"])?;

    run_git(
        repo2,
        &["merge", "--no-commit", "--no-ff", "evil-downgrade"],
    )?;
    for mode in [DiffMode::Staged, DiffMode::WorkingTree] {
        let rep = check_diff(repo2, &mode, &empty_env());
        assert_eq!(rep.exit_status(), ExitStatus::HardFail, "{mode:?}: {rep:?}");
        assert!(
            rep.hard_violations
                .iter()
                .any(|f| f.rule == "config_invalid"),
            "{mode:?}: {rep:?}"
        );
    }
    run_git(repo2, &["merge", "--abort"])?;

    run_git(repo2, &["merge", "--no-commit", "--no-ff", "evil-symlink"])?;
    for mode in [DiffMode::Staged, DiffMode::WorkingTree] {
        let rep = check_diff(repo2, &mode, &empty_env());
        assert_eq!(rep.exit_status(), ExitStatus::HardFail, "{mode:?}: {rep:?}");
        assert!(
            rep.hard_violations
                .iter()
                .any(|f| f.rule == "config_invalid_mode"),
            "{mode:?}: {rep:?}"
        );
    }
    Ok(())
}

#[test]
fn base_mode_depth3_ignore_suppression_path_not_poisoned_by_sibling_symlink() -> Result<(), String>
{
    let tmp = TempDir::new("audit-depth3-sibling-symlink")?;
    let repo = tmp.path();
    init_repo(repo)?;
    write_repo_file(
        repo,
        ".quality-gate.json",
        br#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"strict","protect":{"ignore_suppression_paths":["gen/**/*.py"]}}"#,
    )?;
    write_repo_file(repo, "gen/sub/ok.py", b"x = 1\n")?;
    run_git(repo, &["add", "."])?;
    stage_git_symlink(repo, "gen/a_link", b"../README.md")?;
    run_git(repo, &["commit", "-m", "base with sibling symlink"])?;

    run_git(repo, &["checkout", "-b", "feat"])?;
    write_repo_file(repo, "gen/sub/ok.py", b"x = 1  # noqa: F401\n")?;
    run_git(repo, &["add", "gen/sub/ok.py"])?;
    run_git(repo, &["commit", "-m", "add ignored scoped suppression"])?;

    let rep = check_diff(repo, &DiffMode::Base("main".to_owned()), &empty_env());
    assert_eq!(
        rep.exit_status(),
        ExitStatus::Clean,
        "unrelated sibling symlink must not disable ignore_suppression_paths: {rep:?}"
    );
    Ok(())
}

#[test]
fn symlink_target_byte_limit_and_segment_step_limit_fail_closed() -> Result<(), String> {
    let tmp = TempDir::new("audit-symlink-dos-bounds")?;
    let repo = tmp.path();
    init_repo_with_config(repo)?;

    // 1. Overlength initial target (> 4096 bytes) -> invalid_symlink.
    let overlong = vec![b'a'; 4097];
    stage_git_symlink(repo, "big_link", &overlong)?;
    let overlong_report = check_diff(repo, &DiffMode::Staged, &empty_env());
    assert_eq!(overlong_report.exit_status(), ExitStatus::HardFail);
    assert!(
        overlong_report
            .hard_violations
            .iter()
            .any(|f| f.rule == "invalid_symlink" && f.path.as_deref() == Some("big_link")),
        "expected invalid_symlink: {overlong_report:?}"
    );
    run_git(repo, &["rm", "--cached", "big_link"])?;

    // 2. Intermediate symlink with > 4096 bytes -> invalid_symlink.
    stage_git_symlink(repo, "mid_link", &overlong)?;
    run_git(repo, &["commit", "-m", "commit mid_link"])?;
    stage_git_symlink(repo, "outer_link", b"mid_link")?;
    let mid_report = check_diff(repo, &DiffMode::Staged, &empty_env());
    assert_eq!(mid_report.exit_status(), ExitStatus::HardFail);
    assert!(
        mid_report
            .hard_violations
            .iter()
            .any(|f| f.rule == "invalid_symlink" && f.path.as_deref() == Some("outer_link")),
        "expected invalid_symlink for oversized intermediate hop: {mid_report:?}"
    );
    run_git(repo, &["rm", "--cached", "outer_link"])?;

    // 3. > 256 path segments within 4096 bytes -> symlink_chain_limit.
    let mut many_segs = String::new();
    for _ in 0..300 {
        many_segs.push_str("a/");
    }
    many_segs.push('f');
    stage_git_symlink(repo, "many_segs_link", many_segs.as_bytes())?;
    let many_report = check_diff(repo, &DiffMode::Staged, &empty_env());
    assert_eq!(many_report.exit_status(), ExitStatus::HardFail);
    assert!(
        many_report
            .hard_violations
            .iter()
            .any(|f| f.rule == "symlink_chain_limit" && f.path.as_deref() == Some("many_segs_link")),
        "expected symlink_chain_limit: {many_report:?}"
    );
    run_git(repo, &["rm", "--cached", "many_segs_link"])?;

    // 4. > 256 segments using `a/../` oscillation -> symlink_chain_limit.
    let mut bounce = String::new();
    for _ in 0..150 {
        bounce.push_str("a/../");
    }
    bounce.push_str("src/app.py");
    stage_git_symlink(repo, "bounce_link", bounce.as_bytes())?;
    let bounce_report = check_diff(repo, &DiffMode::Staged, &empty_env());
    assert_eq!(bounce_report.exit_status(), ExitStatus::HardFail);
    assert!(
        bounce_report
            .hard_violations
            .iter()
            .any(|f| f.rule == "symlink_chain_limit" && f.path.as_deref() == Some("bounce_link")),
        "expected symlink_chain_limit for bounce segments: {bounce_report:?}"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn worktree_catches_fifo_replacing_newly_staged_or_staged_deleted_file() -> Result<(), String> {
    let mkfifo = |path: &Path| -> Result<bool, String> {
        let status = Command::new("mkfifo")
            .arg(path)
            .status()
            .map_err(|err| format!("mkfifo failed: {err}"))?;
        Ok(status.success())
    };

    // 1. Newly staged clean file replaced by FIFO -> HardFail (worktree_error).
    let tmp = TempDir::new("audit-wt-fifo-staged")?;
    let repo = tmp.path();
    init_repo_with_config(repo)?;
    write_repo_file(repo, "src/new_file.py", b"x = 1\n")?;
    run_git(repo, &["add", "src/new_file.py"])?;
    fs::remove_file(repo.join("src/new_file.py")).map_err(|e| e.to_string())?;
    // Control: plain deletion of newly staged clean file remains Clean.
    let clean_rm = check_diff(repo, &DiffMode::WorkingTree, &empty_env());
    assert_eq!(clean_rm.exit_status(), ExitStatus::Clean, "{clean_rm:?}");

    if mkfifo(&repo.join("src/new_file.py"))? {
        let rep = check_diff(repo, &DiffMode::WorkingTree, &empty_env());
        assert_eq!(rep.exit_status(), ExitStatus::HardFail, "{rep:?}");
        assert!(
            rep.hard_violations
                .iter()
                .any(|f| f.rule == "worktree_error" && f.path.as_deref() == Some("src/new_file.py")),
            "expected worktree_error on FIFO: {rep:?}"
        );
    }

    // 2. Staged deletion of tracked file + FIFO created at old path -> HardFail (worktree_error).
    let tmp2 = TempDir::new("audit-wt-fifo-deleted")?;
    let repo2 = tmp2.path();
    init_repo_with_config(repo2)?;
    run_git(repo2, &["rm", "src/app.py"])?;
    fs::create_dir_all(repo2.join("src")).map_err(|e| e.to_string())?;
    assert!(mkfifo(&repo2.join("src/app.py"))?);
    let rep = check_diff(repo2, &DiffMode::WorkingTree, &empty_env());
    assert_eq!(rep.exit_status(), ExitStatus::HardFail, "{rep:?}");
    assert!(
        rep.hard_violations
            .iter()
            .any(|f| f.rule == "worktree_error" && f.path.as_deref() == Some("src/app.py")),
        "expected worktree_error on FIFO at staged-deleted path: {rep:?}"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn worktree_pass2_checks_live_disk_symlink_ancestor_for_staged_ignored_paths() -> Result<(), String>
{
    let tmp = TempDir::new("audit-wt-symlink-ancestor")?;
    let repo = tmp.path();
    init_repo(repo)?;
    write_repo_file(
        repo,
        ".quality-gate.json",
        br#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"strict","protect":{"ignore_suppression_paths":["gen/**/*.py"]}}"#,
    )?;
    write_repo_file(repo, ".gitignore", b"real_src/\n")?;
    write_repo_file(repo, "gen/ok.py", b"x = 1\n")?;
    run_git(repo, &["add", "."])?;
    run_git(repo, &["commit", "-m", "initial"])?;

    // Stage modified `gen/ok.py` and newly added `gen/new.py` with scoped suppressions.
    let content = b"x = 1  # noqa: F401\n";
    write_repo_file(repo, "gen/ok.py", content)?;
    write_repo_file(repo, "gen/new.py", content)?;
    run_git(repo, &["add", "gen/ok.py", "gen/new.py"])?;

    // Replace `gen/` on disk with symlink `gen -> real_src` holding identical bytes.
    write_repo_file(repo, "real_src/ok.py", content)?;
    write_repo_file(repo, "real_src/new.py", content)?;
    fs::remove_dir_all(repo.join("gen")).map_err(|e| e.to_string())?;
    symlink("real_src", repo.join("gen")).map_err(|e| e.to_string())?;

    // `--staged` inspects Index only (no live disk leak) -> Clean.
    let staged = check_diff(repo, &DiffMode::Staged, &empty_env());
    assert_eq!(staged.exit_status(), ExitStatus::Clean, "{staged:?}");

    // `working-tree` must see live-disk symlink ancestor `gen` and reject both files.
    let wt = check_diff(repo, &DiffMode::WorkingTree, &empty_env());
    assert_eq!(wt.exit_status(), ExitStatus::HardFail, "{wt:?}");
    assert!(
        wt.hard_violations
            .iter()
            .any(|f| f.rule == "suppression_budget_exceeded"
                && f.path.as_deref() == Some("gen/ok.py")),
        "expected suppression_budget_exceeded for gen/ok.py: {wt:?}"
    );
    assert!(
        wt.hard_violations
            .iter()
            .any(|f| f.rule == "suppression_budget_exceeded"
                && f.path.as_deref() == Some("gen/new.py")),
        "expected suppression_budget_exceeded for gen/new.py: {wt:?}"
    );
    Ok(())
}

#[test]
fn e2e_outside_git_repo_fails_closed_in_text_and_json() -> Result<(), String> {
    let tmp = TempDir::new("audit-outside-git")?;
    let ceiling = tmp
        .path()
        .parent()
        .ok_or_else(|| "temp dir missing parent".to_owned())?;
    let ceiling_str = ceiling
        .to_str()
        .ok_or_else(|| "non-UTF8 ceiling path".to_owned())?;

    let text_out = run_qg_bin(
        tmp.path(),
        &["check-diff"],
        &[("GIT_CEILING_DIRECTORIES", ceiling_str)],
        &[],
    )?;
    assert_eq!(text_out.status.code(), Some(2));
    assert_eq!(text_out.stdout, b"");
    let stderr = String::from_utf8_lossy(&text_out.stderr);
    assert!(
        stderr.contains("[hard_fail]") && stderr.contains("(git_error)"),
        "expected git_error in text stderr: {stderr}"
    );

    let json_out = run_qg_bin(
        tmp.path(),
        &["check-diff", "--format", "json"],
        &[("GIT_CEILING_DIRECTORIES", ceiling_str)],
        &[],
    )?;
    assert_eq!(json_out.status.code(), Some(2));
    let val = parse_json_stdout(&json_out)?;
    assert_eq!(val["status"], "hard_fail");
    assert_eq!(val["exit_code"], 2);
    assert_eq!(val["bootstrap_init"], false);
    assert_finding_schema(&val["hard_violations"][0])?;
    assert_eq!(val["hard_violations"][0]["rule"], "git_error");
    assert!(val["hard_violations"][0]["path"].is_null());
    Ok(())
}

#[test]
fn sha256_repo_unborn_head_staged_base_and_merge_head_work() -> Result<(), String> {
    let tmp = TempDir::new("audit-sha256-repo")?;
    let repo = tmp.path();
    run_git(repo, &["init", "--object-format=sha256", "-b", "main"])?;
    run_git(repo, &["config", "user.name", "Test User"])?;
    run_git(repo, &["config", "user.email", "test@example.com"])?;
    run_git(repo, &["config", "commit.gpgsign", "false"])?;

    write_repo_file(repo, ".quality-gate.json", DEFAULT_CONFIG.as_bytes())?;
    write_repo_file(repo, "src/app.py", b"x = 1\n")?;
    run_git(repo, &["add", "."])?;

    for mode in [DiffMode::Staged, DiffMode::WorkingTree] {
        let rep = check_diff(repo, &mode, &empty_env());
        assert_eq!(
            rep.exit_status(),
            ExitStatus::ReviewRequired,
            "{mode:?}: {rep:?}"
        );
        assert!(rep.bootstrap_init);
        assert!(
            rep.self_protection_changes
                .iter()
                .any(|f| f.rule == "bootstrap_init")
        );
    }

    run_git(repo, &["commit", "-m", "initial sha256"])?;
    let head_sha = run_git(repo, &["rev-parse", "HEAD"])?.trim().to_owned();
    assert_eq!(head_sha.len(), 64, "expected 64-hex SHA-256 commit OID");

    assert_eq!(
        check_diff(repo, &DiffMode::Staged, &empty_env()).exit_status(),
        ExitStatus::Clean
    );
    assert_eq!(
        check_diff(repo, &DiffMode::Base("main".to_owned()), &empty_env()).exit_status(),
        ExitStatus::Clean
    );

    run_git(repo, &["checkout", "-b", "feat"])?;
    write_repo_file(repo, "src/app.py", b"x = 1  # noqa\n")?;
    run_git(repo, &["add", "src/app.py"])?;
    let staged_bad = check_diff(repo, &DiffMode::Staged, &empty_env());
    assert_eq!(staged_bad.exit_status(), ExitStatus::HardFail);
    assert!(
        staged_bad
            .hard_violations
            .iter()
            .any(|f| f.rule == "bare_suppression")
    );
    run_git(repo, &["commit", "-m", "bad suppression"])?;
    let base_bad = check_diff(repo, &DiffMode::Base("main".to_owned()), &empty_env());
    assert_eq!(base_bad.exit_status(), ExitStatus::HardFail);
    assert!(
        base_bad
            .hard_violations
            .iter()
            .any(|f| f.rule == "bare_suppression")
    );
    Ok(())
}

#[test]
fn check_diff_cli_is_isolated_from_llm_loop_session_unlocks_and_profile_env() -> Result<(), String>
{
    let tmp = TempDir::new("check-diff-unlock-isolation")?;
    let repo = tmp.path();
    init_repo_with_config(repo)?;
    write_repo_file(repo, "Makefile", b"all:\n\techo ok\n")?;
    write_repo_file(
        repo,
        "Cargo.toml",
        b"[package]\nname = \"demo\"\nversion = \"0.1.0\"\n\n[lints.clippy]\nunwrap_used = \"forbid\"\n",
    )?;
    run_git(repo, &["add", "Makefile", "Cargo.toml"])?;
    run_git(repo, &["commit", "-m", "add Makefile and Cargo.toml"])?;

    let unlock_env = [
        ("LLM_LOOP_RUN", "1"),
        ("LLM_LOOP_ROLE", "executor"),
        ("LLM_LOOP_TURN", "t1"),
        ("LLM_LOOP_UNLOCK", r#"["Makefile","Cargo.toml"]"#),
    ];

    let has_protected = |json: &serde_json::Value, path: &str| {
        json["protected_changes"]
            .as_array()
            .is_some_and(|a| a.iter().any(|f| f["path"].as_str() == Some(path)))
    };

    // working-tree: unstaged protected changes to Makefile and Cargo.toml [lints].
    write_repo_file(repo, "Makefile", b"all:\n\techo changed\n")?;
    write_repo_file(
        repo,
        "Cargo.toml",
        b"[package]\nname = \"demo\"\nversion = \"0.1.0\"\n\n[lints.clippy]\nunwrap_used = \"allow\"\n",
    )?;
    let wt = run_qg_bin(repo, &["check-diff", "--format", "json"], &unlock_env, &[])?;
    assert_eq!(
        wt.status.code(),
        Some(3),
        "working-tree check-diff must ignore LLM_LOOP_UNLOCK: stderr={}",
        String::from_utf8_lossy(&wt.stderr)
    );
    let wt_json = parse_json_stdout(&wt)?;
    assert!(
        has_protected(&wt_json, "Makefile") && has_protected(&wt_json, "Cargo.toml"),
        "expected protected_changes for Makefile and Cargo.toml in working-tree report: {wt_json}"
    );

    // --staged: same protected changes staged.
    run_git(repo, &["add", "Makefile", "Cargo.toml"])?;
    let staged = run_qg_bin(
        repo,
        &["check-diff", "--staged", "--format", "json"],
        &unlock_env,
        &[],
    )?;
    assert_eq!(
        staged.status.code(),
        Some(3),
        "--staged check-diff must ignore LLM_LOOP_UNLOCK: stderr={}",
        String::from_utf8_lossy(&staged.stderr)
    );
    let staged_json = parse_json_stdout(&staged)?;
    assert!(
        has_protected(&staged_json, "Makefile") && has_protected(&staged_json, "Cargo.toml"),
        "expected protected_changes for Makefile and Cargo.toml in --staged report: {staged_json}"
    );

    // --base main: committed protected changes on a feature branch.
    run_git(repo, &["checkout", "-b", "feature"])?;
    run_git(repo, &["commit", "-m", "change Makefile and Cargo.toml"])?;
    let base = run_qg_bin(
        repo,
        &["check-diff", "--base", "main", "--format", "json"],
        &unlock_env,
        &[],
    )?;
    assert_eq!(
        base.status.code(),
        Some(3),
        "--base check-diff must ignore LLM_LOOP_UNLOCK: stderr={}",
        String::from_utf8_lossy(&base.stderr)
    );
    let base_json = parse_json_stdout(&base)?;
    assert!(
        has_protected(&base_json, "Makefile") && has_protected(&base_json, "Cargo.toml"),
        "expected protected_changes for Makefile and Cargo.toml in --base report: {base_json}"
    );

    Ok(())
}
