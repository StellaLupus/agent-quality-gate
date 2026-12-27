//! Integration tests for Proof-of-Done primitives (`src/proof.rs`) and `state_dir` / `src/audit.rs`.

mod common;

use std::fs;
use std::path::Path;
use std::process::Command;

use common::TempDir;
use quality_guard::audit::{AuditEvent, append_audit_event, try_append_audit_event};
use quality_guard::guards::paths::PathContext;
use quality_guard::policy::{GuardEnv, PolicyEngine};
use quality_guard::proof::{
    Receipt, StopRetryState, compute_worktree_sha256, load_stop_retries, matches_check_cmd,
    read_receipt, reset_stop_retries, save_stop_retries, write_receipt,
};

fn make_env(state_home: Option<&Path>) -> GuardEnv {
    let home_dirs = state_home.map_or_else(Vec::new, |p| vec![p.to_path_buf()]);
    GuardEnv {
        home_dirs,
        state_home: state_home.map(Path::to_path_buf),
        ..GuardEnv::default()
    }
}

fn interactive_engine(env: &GuardEnv) -> Result<PolicyEngine, String> {
    let json = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive"}"#;
    PolicyEngine::from_project_json(Some(json), env).map_err(|err| err.to_string())
}

fn run_git(repo: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .output()
        .map_err(|err| format!("failed to run git {args:?}: {err}"))?;
    if !out.status.success() {
        return Err(format!(
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn init_git_repo(label: &str) -> Result<TempDir, String> {
    let tmp = TempDir::new(label)?;
    run_git(tmp.path(), &["init", "-q"])?;
    run_git(tmp.path(), &["config", "user.name", "Test"])?;
    run_git(tmp.path(), &["config", "user.email", "test@example.com"])?;
    Ok(tmp)
}

fn sample_audit_event() -> AuditEvent {
    AuditEvent {
        timestamp_ms: 1_700_000_000_000,
        client: "claude".to_owned(),
        scope: "repo".to_owned(),
        event: "PreToolUse".to_owned(),
        tool: Some("Bash".to_owned()),
        target: Some("./scripts/check.sh".to_owned()),
        decision: "allow".to_owned(),
        reason: None,
    }
}

#[test]
fn matches_check_cmd_accepts_valid_single_line_and_chain_commands() -> Result<(), String> {
    let tmp = TempDir::new("check-cmd-accept")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).map_err(|e| e.to_string())?;
    fs::create_dir_all(repo.join("scripts")).map_err(|e| e.to_string())?;
    let env = make_env(Some(&home));
    let engine = interactive_engine(&env)?;
    let ctx = PathContext::new(&repo, None);

    let default_patterns: Vec<String> = Vec::new();
    let accepted = [
        "./scripts/check.sh",
        "scripts/check.sh",
        "bash scripts/check.sh",
        "bash ./scripts/check.sh",
        "./scripts/check.sh 2>&1",
        "./scripts/check.sh 1>&2",
        "make openspec-validate && ./scripts/check.sh && git status -sb",
        "cargo fmt --check && ./scripts/check.sh && true && pwd",
    ];
    for cmd in accepted {
        assert!(
            matches_check_cmd(cmd, &default_patterns, ctx, &engine),
            "expected matches_check_cmd to accept: {cmd}"
        );
    }

    let custom = vec!["cargo test --locked".to_owned()];
    assert!(matches_check_cmd(
        "cargo test --locked",
        &custom,
        ctx,
        &engine
    ));
    assert!(!matches_check_cmd(
        "./scripts/check.sh",
        &custom,
        ctx,
        &engine
    ));
    Ok(())
}

#[test]
fn matches_check_cmd_rejects_control_flow_pipes_and_env_tampering() -> Result<(), String> {
    let tmp = TempDir::new("check-cmd-reject-1")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).map_err(|e| e.to_string())?;
    fs::create_dir_all(&repo).map_err(|e| e.to_string())?;
    let env = make_env(Some(&home));
    let engine = interactive_engine(&env)?;
    let ctx = PathContext::new(&repo, None);
    let patterns: Vec<String> = Vec::new();

    let rejected = [
        "./scripts/check.sh || true",
        "./scripts/check.sh; true",
        "./scripts/check.sh\ntrue",
        "! ./scripts/check.sh",
        "./scripts/check.sh &",
        "./scripts/check.sh | cat",
        "true | ./scripts/check.sh",
        "cd /tmp && ./scripts/check.sh",
        "pushd /tmp && ./scripts/check.sh",
        "PATH=/tmp:$PATH ./scripts/check.sh",
        "export PATH=/tmp && bash scripts/check.sh",
        "RUN_TESTS=0 ./scripts/check.sh",
        "env FOO=1 ./scripts/check.sh",
    ];
    for cmd in rejected {
        assert!(
            !matches_check_cmd(cmd, &patterns, ctx, &engine),
            "expected matches_check_cmd to reject: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn matches_check_cmd_rejects_redirects_mutations_force_ask_and_dynamic() -> Result<(), String> {
    let tmp = TempDir::new("check-cmd-reject-2")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).map_err(|e| e.to_string())?;
    fs::create_dir_all(repo.join("src")).map_err(|e| e.to_string())?;
    let env = make_env(Some(&home));
    let engine = interactive_engine(&env)?;
    let ctx = PathContext::new(&repo, None);
    let patterns: Vec<String> = Vec::new();

    let rejected = [
        "./scripts/check.sh > /tmp/out",
        "./scripts/check.sh 2>/tmp/err",
        "./scripts/check.sh && echo hi > /tmp/out",
        "./scripts/check.sh && printf -v X hi",
        "git commit --amend --no-edit && ./scripts/check.sh",
        "./scripts/check.sh && touch src/after.rs",
        "./scripts/check.sh && git diff --output=/tmp/x",
        "./scripts/$(echo check.sh)",
        "$CHECK_CMD",
        "CHECK=./scripts/check.sh && $CHECK",
        // Review regressions: F1 (tail path spoofing), F2 (./bash / ./cargo), F3 (pre-check builtins), F6 (date -us / -s).
        "./scripts/check.sh && /tmp/evil/true",
        "./scripts/check.sh && ./echo hi",
        "./scripts/check.sh && ./git status",
        "./bash scripts/check.sh",
        "readonly PATH=/tmp && bash scripts/check.sh",
        "printf -v PATH /tmp && bash scripts/check.sh",
        "hash -p /bin/true bash && bash scripts/check.sh",
        "enable -f /tmp/evil.so true && ./scripts/check.sh",
        r#"./scripts/check.sh && date -us "2020-01-01""#,
        r#"./scripts/check.sh && date -s"2020-01-01""#,
        // Gate 1 regressions: F3 (GNU date --s/--se abbreviations), F8 ($"..." and \x in double quotes).
        r#"./scripts/check.sh && date --s="2020-01-01""#,
        r#"./scripts/check.sh && date --se="2020-01-01""#,
        r#"$"./scripts/check.sh""#,
        r#""./scripts/\check.sh""#,
    ];
    for cmd in rejected {
        assert!(
            !matches_check_cmd(cmd, &patterns, ctx, &engine),
            "expected matches_check_cmd to reject: {cmd}"
        );
    }

    let custom = vec!["cargo test --locked".to_owned()];
    assert!(!matches_check_cmd(
        "./cargo test --locked",
        &custom,
        ctx,
        &engine
    ));
    Ok(())
}

#[test]
fn worktree_sha256_detects_tracked_staged_untracked_and_deleted_changes() -> Result<(), String> {
    let repo = init_git_repo("wt-sha-basic")?;
    let root = repo.path();

    // Unborn HEAD works and is deterministic 64-char hex.
    let h_unborn_empty = compute_worktree_sha256(root)?;
    assert_eq!(h_unborn_empty.len(), 64);
    assert!(h_unborn_empty.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(h_unborn_empty, compute_worktree_sha256(root)?);

    fs::write(root.join("a.txt"), "hello\n").map_err(|e| e.to_string())?;
    let h_unborn_untracked = compute_worktree_sha256(root)?;
    assert_ne!(h_unborn_empty, h_unborn_untracked);

    run_git(root, &["add", "a.txt"])?;
    run_git(root, &["commit", "-q", "-m", "init"])?;
    let h_clean = compute_worktree_sha256(root)?;
    assert_ne!(h_clean, h_unborn_untracked);

    // 1-byte change in tracked working-tree file.
    fs::write(root.join("a.txt"), "hellp\n").map_err(|e| e.to_string())?;
    let h_wt_mod = compute_worktree_sha256(root)?;
    assert_ne!(h_clean, h_wt_mod);

    // Staged 1-byte change and --no-renames sensitivity.
    run_git(root, &["add", "a.txt"])?;
    let h_staged = compute_worktree_sha256(root)?;
    run_git(root, &["mv", "a.txt", "b.txt"])?;
    let h_renamed = compute_worktree_sha256(root)?;
    assert_ne!(h_staged, h_renamed);
    run_git(root, &["commit", "-q", "-m", "rename"])?;

    // 1-byte change in untracked file.
    fs::write(root.join("u.txt"), "x").map_err(|e| e.to_string())?;
    let h_u1 = compute_worktree_sha256(root)?;
    fs::write(root.join("u.txt"), "y").map_err(|e| e.to_string())?;
    let h_u2 = compute_worktree_sha256(root)?;
    assert_ne!(h_u1, h_u2);
    fs::remove_file(root.join("u.txt")).map_err(|e| e.to_string())?;

    // Deletion of tracked file (`Deleted` tag).
    let h_before_del = compute_worktree_sha256(root)?;
    fs::remove_file(root.join("b.txt")).map_err(|e| e.to_string())?;
    let h_after_del = compute_worktree_sha256(root)?;
    assert_ne!(h_before_del, h_after_del);
    Ok(())
}

#[test]
fn worktree_sha256_detects_symlink_gitlink_and_index_flags() -> Result<(), String> {
    let repo = init_git_repo("wt-sha-special")?;
    let root = repo.path();
    fs::write(root.join("file.txt"), "base\n").map_err(|e| e.to_string())?;
    run_git(root, &["add", "file.txt"])?;
    run_git(root, &["commit", "-q", "-m", "init"])?;
    let head_sha = run_git(root, &["rev-parse", "HEAD"])?.trim().to_owned();

    // Symlink target change.
    #[cfg(unix)]
    {
        let link = root.join("sym");
        std::os::unix::fs::symlink("target-a", &link).map_err(|e| e.to_string())?;
        let h_sym1 = compute_worktree_sha256(root)?;
        fs::remove_file(&link).map_err(|e| e.to_string())?;
        std::os::unix::fs::symlink("target-b", &link).map_err(|e| e.to_string())?;
        let h_sym2 = compute_worktree_sha256(root)?;
        assert_ne!(h_sym1, h_sym2);
        fs::remove_file(&link).map_err(|e| e.to_string())?;
    }

    // Synthetic 160000 gitlink entry.
    let h_before_gitlink = compute_worktree_sha256(root)?;
    fs::create_dir_all(root.join("sub")).map_err(|e| e.to_string())?;
    let cacheinfo = format!("160000,{head_sha},sub");
    run_git(root, &["update-index", "--add", "--cacheinfo", &cacheinfo])?;
    let h_with_gitlink = compute_worktree_sha256(root)?;
    assert_ne!(h_before_gitlink, h_with_gitlink);

    // `git ls-files -v` sensitivity (assume-unchanged and skip-worktree).
    let h_before_flag = compute_worktree_sha256(root)?;
    run_git(root, &["update-index", "--assume-unchanged", "file.txt"])?;
    let h_assume = compute_worktree_sha256(root)?;
    assert_ne!(h_before_flag, h_assume);
    run_git(root, &["update-index", "--no-assume-unchanged", "file.txt"])?;
    run_git(root, &["update-index", "--skip-worktree", "file.txt"])?;
    let h_skip = compute_worktree_sha256(root)?;
    assert_ne!(h_before_flag, h_skip);
    Ok(())
}

#[cfg(unix)]
#[test]
fn worktree_sha256_fails_closed_without_hanging_on_fifo() -> Result<(), String> {
    let repo = init_git_repo("wt-sha-fifo")?;
    let root = repo.path();
    fs::write(root.join("tracked.txt"), "hello\n").map_err(|e| e.to_string())?;
    run_git(root, &["add", "tracked.txt"])?;
    run_git(root, &["commit", "-q", "-m", "init"])?;

    // Untracked FIFO.
    let untracked_fifo = root.join("pipe_untracked");
    let status = Command::new("mkfifo")
        .arg(&untracked_fifo)
        .status()
        .map_err(|e| format!("mkfifo failed: {e}"))?;
    assert!(status.success());
    assert!(
        compute_worktree_sha256(root).is_err(),
        "untracked FIFO must fail closed without hanging"
    );
    fs::remove_file(&untracked_fifo).map_err(|e| e.to_string())?;

    // Tracked file replaced with FIFO.
    fs::remove_file(root.join("tracked.txt")).map_err(|e| e.to_string())?;
    let status2 = Command::new("mkfifo")
        .arg(root.join("tracked.txt"))
        .status()
        .map_err(|e| format!("mkfifo failed: {e}"))?;
    assert!(status2.success());
    assert!(
        compute_worktree_sha256(root).is_err(),
        "tracked file replaced by FIFO must fail closed without hanging"
    );
    Ok(())
}

#[test]
fn state_dir_normal_io_permissions_and_none_state_home() -> Result<(), String> {
    let tmp = TempDir::new("state-dir-normal")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).map_err(|e| e.to_string())?;
    fs::create_dir_all(&repo).map_err(|e| e.to_string())?;

    // state_home == None skips all writes without touching real $HOME.
    let none_env = make_env(None);
    assert!(!try_append_audit_event(&none_env, &sample_audit_event())?);
    append_audit_event(&none_env, &sample_audit_event());
    let receipt = Receipt {
        worktree_sha256: "a".repeat(64),
        command: "./scripts/check.sh".to_owned(),
        timestamp_ms: 1_700_000_000_000,
    };
    assert!(!write_receipt(&none_env, &repo, &receipt)?);
    assert_eq!(read_receipt(&none_env, &repo)?, None);
    let retry = StopRetryState { count: 1 };
    assert!(!save_stop_retries(&none_env, "sess-1", &retry)?);
    assert_eq!(load_stop_retries(&none_env, "sess-1")?, None);
    assert!(!reset_stop_retries(&none_env, "sess-1")?);

    // Normal state_home writes audit.jsonl, receipts, and stop_retries with 0600/0700 perms.
    let env = make_env(Some(&home));
    assert!(try_append_audit_event(&env, &sample_audit_event())?);
    assert!(try_append_audit_event(&env, &sample_audit_event())?);
    let audit_path = home.join(".local/state/agent-quality-gate/audit.jsonl");
    let lines: Vec<String> = fs::read_to_string(&audit_path)
        .map_err(|e| e.to_string())?
        .lines()
        .map(ToOwned::to_owned)
        .collect();
    assert_eq!(lines.len(), 2);

    assert!(write_receipt(&env, &repo, &receipt)?);
    assert_eq!(read_receipt(&env, &repo)?, Some(receipt));

    assert!(save_stop_retries(&env, "sess-1", &retry)?);
    assert_eq!(load_stop_retries(&env, "sess-1")?, Some(retry));
    assert!(reset_stop_retries(&env, "sess-1")?);
    assert_eq!(load_stop_retries(&env, "sess-1")?, None);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let dir_mode = fs::metadata(home.join(".local/state/agent-quality-gate"))
            .map_err(|e| e.to_string())?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        let file_mode = fs::metadata(&audit_path)
            .map_err(|e| e.to_string())?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600);
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn state_dir_rejects_dangling_live_symlinks_hardlinks_and_fifo_3a() -> Result<(), String> {
    let tmp = TempDir::new("state-dir-symlinks")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    let state_base = home.join(".local/state/agent-quality-gate");
    fs::create_dir_all(&state_base).map_err(|e| e.to_string())?;
    fs::create_dir_all(&repo).map_err(|e| e.to_string())?;
    let env = make_env(Some(&home));

    // Dangling symlink at audit.jsonl must fail without creating target.
    let dangling_target = tmp.path().join("must-not-be-created.jsonl");
    let audit_path = state_base.join("audit.jsonl");
    std::os::unix::fs::symlink(&dangling_target, &audit_path).map_err(|e| e.to_string())?;
    assert!(try_append_audit_event(&env, &sample_audit_event()).is_err());
    assert!(
        !dangling_target.exists(),
        "dangling symlink target must not be created"
    );
    fs::remove_file(&audit_path).map_err(|e| e.to_string())?;

    // Live symlink at audit.jsonl must fail.
    let live_target = tmp.path().join("live.jsonl");
    fs::write(&live_target, "orig\n").map_err(|e| e.to_string())?;
    std::os::unix::fs::symlink(&live_target, &audit_path).map_err(|e| e.to_string())?;
    assert!(try_append_audit_event(&env, &sample_audit_event()).is_err());
    assert_eq!(
        fs::read_to_string(&live_target).map_err(|e| e.to_string())?,
        "orig\n"
    );
    fs::remove_file(&audit_path).map_err(|e| e.to_string())?;

    // Hardlink (nlink > 1) at audit.jsonl must fail.
    let hard_other = tmp.path().join("hard.jsonl");
    fs::write(&hard_other, "orig\n").map_err(|e| e.to_string())?;
    fs::hard_link(&hard_other, &audit_path).map_err(|e| e.to_string())?;
    assert!(try_append_audit_event(&env, &sample_audit_event()).is_err());
    fs::remove_file(&audit_path).map_err(|e| e.to_string())?;

    // FIFO at audit.jsonl must fail without hanging.
    let status = Command::new("mkfifo")
        .arg(&audit_path)
        .status()
        .map_err(|e| format!("mkfifo failed: {e}"))?;
    assert!(status.success());
    assert!(try_append_audit_event(&env, &sample_audit_event()).is_err());
    fs::remove_file(&audit_path).map_err(|e| e.to_string())?;

    // Symlink intermediate directory segments reject receipts and stop_retries.
    let decoy_dir = tmp.path().join("decoy");
    fs::create_dir_all(&decoy_dir).map_err(|e| e.to_string())?;
    std::os::unix::fs::symlink(&decoy_dir, state_base.join("receipts"))
        .map_err(|e| e.to_string())?;
    std::os::unix::fs::symlink(&decoy_dir, state_base.join("stop_retries"))
        .map_err(|e| e.to_string())?;
    let receipt = Receipt {
        worktree_sha256: "b".repeat(64),
        command: "./scripts/check.sh".to_owned(),
        timestamp_ms: 1,
    };
    assert!(write_receipt(&env, &repo, &receipt).is_err());
    assert!(read_receipt(&env, &repo).is_err());
    assert!(save_stop_retries(&env, "k", &StopRetryState { count: 1 }).is_err());
    assert!(load_stop_retries(&env, "k").is_err());
    Ok(())
}

#[cfg(unix)]
#[test]
fn state_dir_rejects_symlink_hardlink_fifo_on_receipt_and_retry_files() -> Result<(), String> {
    let tmp = TempDir::new("state-dir-file-attacks")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).map_err(|e| e.to_string())?;
    fs::create_dir_all(&repo).map_err(|e| e.to_string())?;
    let env = make_env(Some(&home));

    let receipt = Receipt {
        worktree_sha256: "c".repeat(64),
        command: "./scripts/check.sh".to_owned(),
        timestamp_ms: 2,
    };
    assert!(write_receipt(&env, &repo, &receipt)?);
    let receipts_dir = home.join(".local/state/agent-quality-gate/receipts");
    let mut entries: Vec<_> = fs::read_dir(&receipts_dir)
        .map_err(|e| e.to_string())?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();
    assert_eq!(entries.len(), 1);
    let receipt_file = entries.remove(0);

    // Replace receipt file with dangling symlink -> write and read must fail without creating target.
    fs::remove_file(&receipt_file).map_err(|e| e.to_string())?;
    let dangling = tmp.path().join("dangling-receipt.json");
    std::os::unix::fs::symlink(&dangling, &receipt_file).map_err(|e| e.to_string())?;
    assert!(write_receipt(&env, &repo, &receipt).is_err());
    assert!(read_receipt(&env, &repo).is_err());
    assert!(!dangling.exists());
    fs::remove_file(&receipt_file).map_err(|e| e.to_string())?;

    // Replace receipt file with hardlink -> write and read must fail.
    let hard_other = tmp.path().join("hard-receipt.json");
    fs::write(&hard_other, "{}").map_err(|e| e.to_string())?;
    fs::hard_link(&hard_other, &receipt_file).map_err(|e| e.to_string())?;
    assert!(write_receipt(&env, &repo, &receipt).is_err());
    assert!(read_receipt(&env, &repo).is_err());
    fs::remove_file(&receipt_file).map_err(|e| e.to_string())?;

    // Replace receipt file with FIFO -> write and read must fail without hanging.
    let status = Command::new("mkfifo")
        .arg(&receipt_file)
        .status()
        .map_err(|e| format!("mkfifo failed: {e}"))?;
    assert!(status.success());
    assert!(write_receipt(&env, &repo, &receipt).is_err());
    assert!(read_receipt(&env, &repo).is_err());
    Ok(())
}

#[cfg(unix)]
#[test]
fn state_dir_rejects_intermediate_dir_symlinks_and_stop_retry_file_attacks() -> Result<(), String> {
    let tmp = TempDir::new("state-dir-mid-symlinks")?;
    let decoy = tmp.path().join("decoy");
    fs::create_dir_all(&decoy).map_err(|e| e.to_string())?;

    // Symlink at `.local`, `.local/state`, and `.local/state/agent-quality-gate`.
    for (label, rel_parts) in [
        ("dot-local", vec![".local"]),
        ("dot-local-state", vec![".local", "state"]),
        (
            "dot-local-state-aqg",
            vec![".local", "state", "agent-quality-gate"],
        ),
    ] {
        let home = tmp.path().join(label);
        fs::create_dir_all(&home).map_err(|e| e.to_string())?;
        let mut parent = home.clone();
        for seg in &rel_parts[..rel_parts.len() - 1] {
            parent.push(seg);
            fs::create_dir_all(&parent).map_err(|e| e.to_string())?;
        }
        let link_path = parent.join(rel_parts[rel_parts.len() - 1]);
        std::os::unix::fs::symlink(&decoy, &link_path).map_err(|e| e.to_string())?;
        let env = make_env(Some(&home));
        assert!(
            try_append_audit_event(&env, &sample_audit_event()).is_err(),
            "intermediate symlink '{label}' must reject audit"
        );
        assert!(
            save_stop_retries(&env, "s1", &StopRetryState { count: 1 }).is_err(),
            "intermediate symlink '{label}' must reject stop_retries"
        );
    }

    // Dangling symlink, hardlink, and FIFO at stop_retries/<key>.json.
    let home = tmp.path().join("retry-home");
    fs::create_dir_all(&home).map_err(|e| e.to_string())?;
    let env = make_env(Some(&home));
    assert!(save_stop_retries(&env, "k1", &StopRetryState { count: 1 })?);
    let retries_dir = home.join(".local/state/agent-quality-gate/stop_retries");
    let mut entries: Vec<_> = fs::read_dir(&retries_dir)
        .map_err(|e| e.to_string())?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();
    assert_eq!(entries.len(), 1);
    let retry_file = entries.remove(0);

    fs::remove_file(&retry_file).map_err(|e| e.to_string())?;
    let dangling = tmp.path().join("dangling-retry.json");
    std::os::unix::fs::symlink(&dangling, &retry_file).map_err(|e| e.to_string())?;
    assert!(save_stop_retries(&env, "k1", &StopRetryState { count: 2 }).is_err());
    assert!(load_stop_retries(&env, "k1").is_err());
    assert!(!dangling.exists());
    fs::remove_file(&retry_file).map_err(|e| e.to_string())?;

    let hard_other = tmp.path().join("hard-retry.json");
    fs::write(&hard_other, r#"{"count":1}"#).map_err(|e| e.to_string())?;
    fs::hard_link(&hard_other, &retry_file).map_err(|e| e.to_string())?;
    assert!(save_stop_retries(&env, "k1", &StopRetryState { count: 2 }).is_err());
    assert!(load_stop_retries(&env, "k1").is_err());
    fs::remove_file(&retry_file).map_err(|e| e.to_string())?;

    let status = Command::new("mkfifo")
        .arg(&retry_file)
        .status()
        .map_err(|e| format!("mkfifo failed: {e}"))?;
    assert!(status.success());
    assert!(save_stop_retries(&env, "k1", &StopRetryState { count: 2 }).is_err());
    assert!(load_stop_retries(&env, "k1").is_err());
    Ok(())
}
