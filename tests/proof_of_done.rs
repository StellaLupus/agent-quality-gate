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
    read_receipt, reset_stop_retries, save_stop_retries, verify_claude_receipt,
    worktree_requires_fresh_check, write_receipt,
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

// ============================================================================
// Packet 3 (3.1): E2E tests for Stop, PostToolUse, TaskCompleted (agy, claude)
// ============================================================================

struct HookOutput {
    code: i32,
    stdout: String,
    stderr: String,
}

fn run_hook_bin(
    client: &str,
    scope: &str,
    cwd: &Path,
    home: Option<&Path>,
    extra_envs: &[(&str, &str)],
    stdin_payload: &str,
) -> Result<HookOutput, String> {
    use std::io::Write as _;
    use std::process::Stdio;

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_quality-guard"));
    cmd.args(["hook", "--client", client, "--scope", scope])
        .current_dir(cwd)
        .env_remove("CI")
        .env_remove("LLM_LOOP_RUN")
        .env_remove("AGY_AUTONOMOUS")
        .env_remove("AGY_STOP_CHECK")
        .env_remove("QUALITY_GUARD_MODE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    match home {
        Some(dir) => {
            cmd.env("HOME", dir);
        }
        None => {
            cmd.env_remove("HOME");
        }
    }
    for &(k, v) in extra_envs {
        cmd.env(k, v);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn quality-guard: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(stdin_payload.as_bytes())
            .map_err(|e| format!("failed to write stdin: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("failed to wait for quality-guard: {e}"))?;
    Ok(HookOutput {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}

fn init_proof_repo(
    label: &str,
    config_json: &str,
) -> Result<(TempDir, std::path::PathBuf), String> {
    let tmp = TempDir::new(label)?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).map_err(|e| e.to_string())?;
    fs::create_dir_all(repo.join("src")).map_err(|e| e.to_string())?;
    fs::create_dir_all(repo.join("scripts")).map_err(|e| e.to_string())?;
    run_git(&repo, &["init", "-q"])?;
    run_git(&repo, &["config", "user.name", "Test"])?;
    run_git(&repo, &["config", "user.email", "test@example.com"])?;

    fs::write(repo.join(".quality-gate.json"), config_json).map_err(|e| e.to_string())?;
    fs::write(repo.join("Makefile"), "all:\n\t@echo ok\n").map_err(|e| e.to_string())?;
    fs::write(repo.join("src/app.py"), "def ok():\n    return 1\n").map_err(|e| e.to_string())?;
    fs::write(
        repo.join("scripts/check.sh"),
        "#!/bin/sh\necho check-ok\nexit 0\n",
    )
    .map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(
            repo.join("scripts/check.sh"),
            fs::Permissions::from_mode(0o755),
        )
        .map_err(|e| e.to_string())?;
    }

    run_git(&repo, &["add", "."])?;
    run_git(&repo, &["commit", "-q", "-m", "initial commit"])?;
    Ok((tmp, home))
}

fn parse_agy_decision(stdout: &str) -> Result<serde_json::Value, String> {
    assert!(
        stdout.ends_with('\n'),
        "agy stdout must end with newline: {stdout:?}"
    );
    assert_eq!(
        stdout.lines().count(),
        1,
        "agy stdout must be single-line JSON: {stdout:?}"
    );
    serde_json::from_str(stdout.trim()).map_err(|e| format!("invalid agy JSON: {e}"))
}

fn assert_agy_continue(out: &HookOutput, context: &str) -> Result<String, String> {
    assert_eq!(out.code, 0, "{context}: agy must exit 0");
    assert!(out.stderr.is_empty(), "{context}: agy stderr must be empty");
    let v = parse_agy_decision(&out.stdout)?;
    assert_eq!(
        v.get("decision").and_then(serde_json::Value::as_str),
        Some("continue"),
        "{context}: expected decision=continue, got {v}"
    );
    let reason = v
        .get("reason")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_owned();
    assert!(!reason.is_empty(), "{context}: reason must be non-empty");
    Ok(reason)
}

fn assert_agy_ok(out: &HookOutput, context: &str) {
    assert_eq!(out.code, 0, "{context}: agy must exit 0");
    assert!(out.stderr.is_empty(), "{context}: agy stderr must be empty");
    assert_eq!(out.stdout, "{}\n", "{context}: expected empty JSON object");
}

fn assert_claude_allow(out: &HookOutput, context: &str) {
    assert_eq!(out.code, 0, "{context}: claude allow must exit 0");
    assert!(
        out.stdout.is_empty(),
        "{context}: claude allow stdout must be empty, got {:?}",
        out.stdout
    );
    assert!(
        out.stderr.is_empty(),
        "{context}: claude allow stderr must be empty, got {:?}",
        out.stderr
    );
}

fn assert_claude_block(out: &HookOutput, context: &str) {
    assert_eq!(out.code, 2, "{context}: claude block must exit 2");
    assert!(
        out.stdout.is_empty(),
        "{context}: claude block stdout must be empty, got {:?}",
        out.stdout
    );
    assert!(
        !out.stderr.trim().is_empty(),
        "{context}: claude block stderr must explain reason"
    );
}

fn agy_stop_payload(conv_id: &str, exec_num: u64, cont_active: bool) -> String {
    serde_json::json!({
        "hookEventName": "Stop",
        "conversationId": conv_id,
        "terminationReason": "NO_TOOL_CALL",
        "fullyIdle": true,
        "executionNum": exec_num,
        "continuationActive": cont_active
    })
    .to_string()
}

// --- Group (a): Stateless check-diff gate (2B) in Stop & TaskCompleted + global no-op ---

#[test]
fn e2e_stop_and_task_completed_block_class_a_and_class_b1() -> Result<(), String> {
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive"}"#;
    let (tmp, home) = init_proof_repo("e2e-class-a-b1", cfg)?;
    let repo = tmp.path().join("repo");

    // Class A violation: `# noqa` in Python file.
    fs::write(
        repo.join("src/app.py"),
        "def ok():\n    return 1  # noqa: F401\n",
    )
    .map_err(|e| e.to_string())?;

    let agy_out = run_hook_bin(
        "agy",
        "repo",
        &repo,
        Some(&home),
        &[],
        &agy_stop_payload("conv-a", 0, false),
    )?;
    assert_agy_continue(&agy_out, "agy Stop on Class A")?;

    let claude_stop = run_hook_bin(
        "claude",
        "repo",
        &repo,
        Some(&home),
        &[],
        r#"{"hook_event_name":"Stop","session_id":"s-a","stop_hook_active":false}"#,
    )?;
    assert_claude_block(&claude_stop, "claude Stop on Class A");

    let claude_task = run_hook_bin(
        "claude",
        "repo",
        &repo,
        Some(&home),
        &[],
        r#"{"hook_event_name":"TaskCompleted","session_id":"s-a","task_id":"t-1"}"#,
    )?;
    assert_claude_block(&claude_task, "claude TaskCompleted on Class A");

    // Restore src/app.py, introduce Class B1 self-protection change (.agents/hooks.json).
    run_git(&repo, &["checkout", "--", "src/app.py"])?;
    fs::create_dir_all(repo.join(".agents")).map_err(|e| e.to_string())?;
    fs::write(repo.join(".agents/hooks.json"), "{}\n").map_err(|e| e.to_string())?;

    let agy_b1 = run_hook_bin(
        "agy",
        "repo",
        &repo,
        Some(&home),
        &[],
        &agy_stop_payload("conv-b1", 0, false),
    )?;
    assert_agy_continue(&agy_b1, "agy Stop on Class B1")?;

    let claude_b1 = run_hook_bin(
        "claude",
        "repo",
        &repo,
        Some(&home),
        &[],
        r#"{"hook_event_name":"TaskCompleted","session_id":"s-b1","task_id":"t-2"}"#,
    )?;
    assert_claude_block(&claude_b1, "claude TaskCompleted on Class B1");
    Ok(())
}

#[test]
fn e2e_stop_class_b2_skipped_in_interactive_blocked_in_strict() -> Result<(), String> {
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive"}"#;
    let (tmp, home) = init_proof_repo("e2e-class-b2", cfg)?;
    let repo = tmp.path().join("repo");

    // Modify Class B2 protected file (Makefile) with no Class A / Class B1 violations.
    fs::write(repo.join("Makefile"), "all:\n\t@echo modified\n").map_err(|e| e.to_string())?;

    // Interactive mode: Class B2 passes in agy Stop, claude Stop, claude TaskCompleted.
    let agy_inter = run_hook_bin(
        "agy",
        "repo",
        &repo,
        Some(&home),
        &[],
        &agy_stop_payload("conv-b2-i", 0, false),
    )?;
    assert_agy_ok(&agy_inter, "agy Stop Class B2 in interactive");

    let claude_stop_inter = run_hook_bin(
        "claude",
        "repo",
        &repo,
        Some(&home),
        &[],
        r#"{"hook_event_name":"Stop","session_id":"s-b2-i","stop_hook_active":false}"#,
    )?;
    assert_claude_allow(&claude_stop_inter, "claude Stop Class B2 in interactive");

    let claude_task_inter = run_hook_bin(
        "claude",
        "repo",
        &repo,
        Some(&home),
        &[],
        r#"{"hook_event_name":"TaskCompleted","session_id":"s-b2-i","task_id":"t-1"}"#,
    )?;
    assert_claude_allow(
        &claude_task_inter,
        "claude TaskCompleted Class B2 in interactive",
    );

    // Strict triggers: LLM_LOOP_RUN=1 and AGY_AUTONOMOUS=1 block Class B2.
    for (env_k, env_v) in [("LLM_LOOP_RUN", "1"), ("AGY_AUTONOMOUS", "1")] {
        let agy_strict = run_hook_bin(
            "agy",
            "repo",
            &repo,
            Some(&home),
            &[(env_k, env_v)],
            &agy_stop_payload(&format!("conv-{env_k}"), 0, false),
        )?;
        assert_agy_continue(&agy_strict, &format!("agy Stop Class B2 with {env_k}=1"))?;

        let claude_strict = run_hook_bin(
            "claude",
            "repo",
            &repo,
            Some(&home),
            &[(env_k, env_v)],
            r#"{"hook_event_name":"TaskCompleted","session_id":"s-strict","task_id":"t-1"}"#,
        )?;
        assert_claude_block(
            &claude_strict,
            &format!("claude TaskCompleted Class B2 with {env_k}=1"),
        );
    }

    // Strict via project config `"mode": "strict"`.
    let strict_cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"strict"}"#;
    let (tmp_s, home_s) = init_proof_repo("e2e-class-b2-strict-cfg", strict_cfg)?;
    let repo_s = tmp_s.path().join("repo");
    fs::write(repo_s.join("Makefile"), "all:\n\t@echo strict\n").map_err(|e| e.to_string())?;
    let claude_strict_cfg = run_hook_bin(
        "claude",
        "repo",
        &repo_s,
        Some(&home_s),
        &[],
        r#"{"hook_event_name":"Stop","session_id":"s-cfg","stop_hook_active":false}"#,
    )?;
    assert_claude_block(&claude_strict_cfg, "claude Stop Class B2 with mode=strict");
    Ok(())
}

#[test]
fn e2e_global_scope_is_noop_outside_git_repo() -> Result<(), String> {
    let tmp = TempDir::new("e2e-global-noop")?;
    let home = tmp.path().join("home");
    let non_git = tmp.path().join("outside");
    fs::create_dir_all(&home).map_err(|e| e.to_string())?;
    fs::create_dir_all(&non_git).map_err(|e| e.to_string())?;

    let agy_stop = run_hook_bin(
        "agy",
        "global",
        &non_git,
        Some(&home),
        &[],
        &agy_stop_payload("c-glob", 0, false),
    )?;
    assert_agy_ok(&agy_stop, "agy Stop global");

    let agy_post = run_hook_bin(
        "agy",
        "global",
        &non_git,
        Some(&home),
        &[],
        r#"{"hookEventName":"PostToolUse"}"#,
    )?;
    assert_agy_ok(&agy_post, "agy PostToolUse global");

    for payload in [
        r#"{"hook_event_name":"Stop","session_id":"s-g","stop_hook_active":false}"#,
        r#"{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"./scripts/check.sh"},"tool_response":"ok"}"#,
        r#"{"hook_event_name":"TaskCompleted","session_id":"s-g","task_id":"t-1"}"#,
    ] {
        let out = run_hook_bin("claude", "global", &non_git, Some(&home), &[], payload)?;
        assert_claude_allow(&out, "claude global noop");
    }
    Ok(())
}

fn agy_stop_with_transcript(conv_id: &str, path: &Path) -> String {
    serde_json::json!({
        "hookEventName": "Stop",
        "conversationId": conv_id,
        "terminationReason": "NO_TOOL_CALL",
        "fullyIdle": true,
        "executionNum": 0,
        "continuationActive": false,
        "transcriptPath": path.to_string_lossy()
    })
    .to_string()
}

fn claude_stop_payload(session_id: &str, active: bool) -> String {
    serde_json::json!({
        "hook_event_name": "Stop",
        "session_id": session_id,
        "stop_hook_active": active
    })
    .to_string()
}

// --- Group (b): Filter priority & < 3 retry cap before PolicyEngine::load ---

#[test]
fn e2e_agy_stop_early_exit_filters_before_policy_load() -> Result<(), String> {
    let tmp = TempDir::new("e2e-agy-filters")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).map_err(|e| e.to_string())?;
    fs::create_dir_all(&repo).map_err(|e| e.to_string())?;
    run_git(&repo, &["init", "-q"])?;
    fs::write(repo.join(".quality-gate.json"), "{ broken json").map_err(|e| e.to_string())?;

    let early_exits = [
        serde_json::json!({"hookEventName":"Stop","conversationId":"sub-1","rootConversationId":"root-1","terminationReason":"NO_TOOL_CALL","fullyIdle":true,"executionNum":0}),
        serde_json::json!({"hookEventName":"Stop","conversationId":"c1","terminationReason":"USER_CANCELED","fullyIdle":true,"executionNum":0}),
        serde_json::json!({"hookEventName":"Stop","conversationId":"c2","terminationReason":"ERROR","fullyIdle":true,"executionNum":0}),
        serde_json::json!({"hookEventName":"Stop","conversationId":"c3","terminationReason":"MAX_INVOCATIONS","fullyIdle":true,"executionNum":0}),
        serde_json::json!({"hookEventName":"Stop","conversationId":"c4","terminationReason":"NO_TOOL_CALL","fullyIdle":false,"executionNum":0}),
        serde_json::json!({"hookEventName":"Stop","conversationId":"c5","terminationReason":"NO_TOOL_CALL","executionNum":0}),
        serde_json::json!({"hookEventName":"Stop","conversationId":"c6","terminationReason":"NO_TOOL_CALL","fullyIdle":true,"executionNum":3}),
    ];
    for payload in early_exits {
        let out = run_hook_bin("agy", "repo", &repo, Some(&home), &[], &payload.to_string())?;
        assert_agy_ok(&out, &format!("agy early exit: {payload}"));
    }
    Ok(())
}

#[test]
fn e2e_agy_stop_retry_cap_and_reset_on_broken_config() -> Result<(), String> {
    let tmp = TempDir::new("e2e-agy-retry-cap")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).map_err(|e| e.to_string())?;
    fs::create_dir_all(&repo).map_err(|e| e.to_string())?;
    run_git(&repo, &["init", "-q"])?;
    fs::write(repo.join(".quality-gate.json"), "{ broken json").map_err(|e| e.to_string())?;

    // Broken .quality-gate.json on top-level Stop: returns "continue" (never "deny") 3 times,
    // does NOT reset when continuationActive=true + executionNum=0, allows on 4th attempt.
    let conv = "conv-retry-cap";
    let p_new = agy_stop_payload(conv, 0, false);
    let p_cont = agy_stop_payload(conv, 0, true);
    assert_agy_continue(
        &run_hook_bin("agy", "repo", &repo, Some(&home), &[], &p_new)?,
        "agy attempt 1",
    )?;
    assert_agy_continue(
        &run_hook_bin("agy", "repo", &repo, Some(&home), &[], &p_cont)?,
        "agy attempt 2 (continuationActive=true, executionNum=0)",
    )?;
    assert_agy_continue(
        &run_hook_bin("agy", "repo", &repo, Some(&home), &[], &p_cont)?,
        "agy attempt 3",
    )?;
    assert_agy_ok(
        &run_hook_bin("agy", "repo", &repo, Some(&home), &[], &p_cont)?,
        "agy attempt 4 must stop blocking",
    );

    // New user turn (continuationActive=false) resets counter -> blocks again.
    assert_agy_continue(
        &run_hook_bin("agy", "repo", &repo, Some(&home), &[], &p_new)?,
        "agy new turn after reset",
    )?;
    Ok(())
}

#[test]
fn e2e_claude_stop_retry_cap_and_readonly_or_missing_home_fallback() -> Result<(), String> {
    let tmp = TempDir::new("e2e-claude-retry")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).map_err(|e| e.to_string())?;
    fs::create_dir_all(&repo).map_err(|e| e.to_string())?;
    run_git(&repo, &["init", "-q"])?;
    // Corrupted .quality-gate.json triggers Stop failure.
    fs::write(repo.join(".quality-gate.json"), "{ invalid").map_err(|e| e.to_string())?;

    let first = r#"{"hook_event_name":"Stop","session_id":"sess-cap","stop_hook_active":false}"#;
    let cont = r#"{"hook_event_name":"Stop","session_id":"sess-cap","stop_hook_active":true}"#;

    assert_claude_block(
        &run_hook_bin("claude", "repo", &repo, Some(&home), &[], first)?,
        "claude Stop attempt 1",
    );
    assert_claude_block(
        &run_hook_bin("claude", "repo", &repo, Some(&home), &[], cont)?,
        "claude Stop attempt 2",
    );
    assert_claude_block(
        &run_hook_bin("claude", "repo", &repo, Some(&home), &[], cont)?,
        "claude Stop attempt 3",
    );
    assert_claude_allow(
        &run_hook_bin("claude", "repo", &repo, Some(&home), &[], cont)?,
        "claude Stop attempt 4 must allow",
    );
    // Reset on stop_hook_active: false -> blocks again.
    assert_claude_block(
        &run_hook_bin("claude", "repo", &repo, Some(&home), &[], first)?,
        "claude Stop new turn resets counter",
    );

    // Missing HOME: blocks on stop_hook_active=false, allows immediately when true or omitted.
    assert_claude_block(
        &run_hook_bin("claude", "repo", &repo, None, &[], first)?,
        "claude Stop missing HOME with stop_hook_active=false",
    );
    assert_claude_allow(
        &run_hook_bin("claude", "repo", &repo, None, &[], cont)?,
        "claude Stop missing HOME with stop_hook_active=true",
    );
    assert_claude_allow(
        &run_hook_bin(
            "claude",
            "repo",
            &repo,
            None,
            &[],
            r#"{"hook_event_name":"Stop","session_id":"sess-nohome"}"#,
        )?,
        "claude Stop missing HOME with stop_hook_active omitted",
    );

    // Read-only HOME (0500): blocks on stop_hook_active=false, allows on true/omitted.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let ro_home = tmp.path().join("ro-home");
        fs::create_dir_all(&ro_home).map_err(|e| e.to_string())?;
        fs::set_permissions(&ro_home, fs::Permissions::from_mode(0o500))
            .map_err(|e| e.to_string())?;

        let r1 = run_hook_bin("claude", "repo", &repo, Some(&ro_home), &[], first)?;
        let r2 = run_hook_bin("claude", "repo", &repo, Some(&ro_home), &[], cont)?;
        let r3 = run_hook_bin(
            "claude",
            "repo",
            &repo,
            Some(&ro_home),
            &[],
            r#"{"hook_event_name":"Stop","session_id":"sess-ro"}"#,
        )?;
        // Restore permissions before TempDir drops.
        let _ = fs::set_permissions(&ro_home, fs::Permissions::from_mode(0o700));
        assert_claude_block(&r1, "claude Stop ro HOME with stop_hook_active=false");
        assert_claude_allow(&r2, "claude Stop ro HOME with stop_hook_active=true");
        assert_claude_allow(&r3, "claude Stop ro HOME with stop_hook_active omitted");
    }
    Ok(())
}

// --- Group (c): Dirty tree trigger (1B), agy transcriptPath & direct AGY_STOP_CHECK=1 ---

#[test]
fn e2e_dirty_tree_trigger_clean_vs_dirty_and_merge_head() -> Result<(), String> {
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","proof_of_done":{"require_fresh_check":true}}"#;
    let (tmp, home) = init_proof_repo("e2e-dirty-trigger", cfg)?;
    let repo = tmp.path().join("repo");
    let c_stop = claude_stop_payload("s-clean", false);
    let c_task = r#"{"hook_event_name":"TaskCompleted","session_id":"s-clean","task_id":"t-1"}"#;

    // Clean tree without MERGE_HEAD -> all three pass without fresh check.
    assert_agy_ok(
        &run_hook_bin(
            "agy",
            "repo",
            &repo,
            Some(&home),
            &[],
            &agy_stop_payload("c-clean", 0, false),
        )?,
        "agy Stop clean tree",
    );
    assert_claude_allow(
        &run_hook_bin("claude", "repo", &repo, Some(&home), &[], &c_stop)?,
        "claude Stop clean tree",
    );
    assert_claude_allow(
        &run_hook_bin("claude", "repo", &repo, Some(&home), &[], c_task)?,
        "claude TaskCompleted clean tree",
    );

    // Dirty tree (untracked code file) -> requires fresh check -> blocked.
    fs::write(repo.join("notes.py"), "draft = 1\n").map_err(|e| e.to_string())?;
    assert_agy_continue(
        &run_hook_bin(
            "agy",
            "repo",
            &repo,
            Some(&home),
            &[],
            &agy_stop_payload("c-dirty", 0, false),
        )?,
        "agy Stop dirty untracked",
    )?;
    assert_claude_block(
        &run_hook_bin("claude", "repo", &repo, Some(&home), &[], &c_stop)?,
        "claude Stop dirty untracked",
    );

    // After git commit (clean tree again) -> passes.
    run_git(&repo, &["add", "notes.py"])?;
    run_git(&repo, &["commit", "-q", "-m", "add notes"])?;
    assert_agy_ok(
        &run_hook_bin(
            "agy",
            "repo",
            &repo,
            Some(&home),
            &[],
            &agy_stop_payload("c-commit", 0, false),
        )?,
        "agy Stop after commit",
    );

    // Active MERGE_HEAD on otherwise clean tree -> treated as dirty -> blocked.
    let head_sha = run_git(&repo, &["rev-parse", "HEAD"])?.trim().to_owned();
    fs::write(repo.join(".git/MERGE_HEAD"), format!("{head_sha}\n")).map_err(|e| e.to_string())?;
    assert_agy_continue(
        &run_hook_bin(
            "agy",
            "repo",
            &repo,
            Some(&home),
            &[],
            &agy_stop_payload("c-merge", 0, false),
        )?,
        "agy Stop active MERGE_HEAD",
    )?;
    assert_claude_block(
        &run_hook_bin("claude", "repo", &repo, Some(&home), &[], c_task)?,
        "claude TaskCompleted active MERGE_HEAD",
    );
    Ok(())
}

#[test]
fn e2e_agy_transcript_sync_chain_and_background_ok() -> Result<(), String> {
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","proof_of_done":{"require_fresh_check":true}}"#;
    let (tmp, home) = init_proof_repo("e2e-agy-t-ok", cfg)?;
    let repo = tmp.path().join("repo");
    fs::write(repo.join("src/app.py"), "def ok():\n    return 2\n").map_err(|e| e.to_string())?;
    let repo_str = repo.to_string_lossy().into_owned();

    // 1. Synchronous &&-chain with double-JSON-encoded args + read-only tail -> passes.
    let inner_args = serde_json::json!({
        "CommandLine": "make openspec-validate && ./scripts/check.sh && git status -sb",
        "Cwd": repo_str
    })
    .to_string();
    let double_encoded = serde_json::to_string(&inner_args).map_err(|e| e.to_string())?;
    let t_sync = tmp.path().join("t_sync.jsonl");
    let sync_lines = [
        serde_json::json!({"type": "USER_INPUT", "text": "fix it"}).to_string(),
        serde_json::json!({"type": "PLANNER_RESPONSE", "tool_calls": [
            {"id": "tc-1", "name": "write_file", "args": {"Path": "src/app.py", "Content": "x"}},
            {"id": "tc-2", "name": "run_command", "args": double_encoded},
            {"id": "tc-3", "name": "read_file", "args": {"Path": "src/app.py"}}
        ]}).to_string(),
        serde_json::json!({"type": "GENERIC", "tool_call_id": "tc-2", "output": "ok\nCommand exited with code 0."}).to_string(),
    ];
    fs::write(&t_sync, sync_lines.join("\n") + "\n").map_err(|e| e.to_string())?;
    assert_agy_ok(
        &run_hook_bin(
            "agy",
            "repo",
            &repo,
            Some(&home),
            &[],
            &agy_stop_with_transcript("c-tsync", &t_sync),
        )?,
        "agy Stop valid sync transcript",
    );

    // 2. Background run_command + late SYSTEM_MESSAGE without mutations after launch -> passes.
    let t_bg_ok = tmp.path().join("t_bg_ok.jsonl");
    let bg_ok_lines = [
        serde_json::json!({"type": "USER_INPUT", "text": "run"}).to_string(),
        serde_json::json!({"type": "PLANNER_RESPONSE", "tool_calls": [
            {"id": "tc-bg", "name": "run_command", "args": {"CommandLine": "./scripts/check.sh"}}
        ]}).to_string(),
        serde_json::json!({"type": "GENERIC", "tool_call_id": "tc-bg", "task_id": "task-99", "output": "running"}).to_string(),
        serde_json::json!({"type": "PLANNER_RESPONSE", "tool_calls": [
            {"id": "tc-poll", "name": "manage_task", "args": {"Action": "status", "TaskId": "task-99"}}
        ]}).to_string(),
        serde_json::json!({"type": "SYSTEM_MESSAGE", "task_id": "task-99", "exit_code": 0, "text": "done"}).to_string(),
    ];
    fs::write(&t_bg_ok, bg_ok_lines.join("\n") + "\n").map_err(|e| e.to_string())?;
    assert_agy_ok(
        &run_hook_bin(
            "agy",
            "repo",
            &repo,
            Some(&home),
            &[],
            &agy_stop_with_transcript("c-tbgok", &t_bg_ok),
        )?,
        "agy Stop valid background transcript",
    );
    Ok(())
}

#[test]
fn e2e_agy_transcript_launch_index_invalidation() -> Result<(), String> {
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","proof_of_done":{"require_fresh_check":true}}"#;
    let (tmp, home) = init_proof_repo("e2e-agy-t-inv", cfg)?;
    let repo = tmp.path().join("repo");
    fs::write(repo.join("src/app.py"), "def ok():\n    return 2\n").map_err(|e| e.to_string())?;

    // Launch-index invalidation: write_file AFTER background run_command launch invalidates
    // even when SYSTEM_MESSAGE arrives AFTER the write_file!
    let t_bg_inv = tmp.path().join("t_bg_inv.jsonl");
    let bg_inv_lines = [
        serde_json::json!({"type": "USER_INPUT", "text": "run"}).to_string(),
        serde_json::json!({"type": "PLANNER_RESPONSE", "tool_calls": [
            {"id": "tc-bg2", "name": "run_command", "args": {"CommandLine": "./scripts/check.sh"}}
        ]}).to_string(),
        serde_json::json!({"type": "PLANNER_RESPONSE", "tool_calls": [
            {"id": "tc-mut", "name": "write_file", "args": {"Path": "src/app.py", "Content": "def ok(): return 3"}}
        ]}).to_string(),
        serde_json::json!({"type": "SYSTEM_MESSAGE", "tool_call_id": "tc-bg2", "text": "Command exited with code 0."}).to_string(),
    ];
    fs::write(&t_bg_inv, bg_inv_lines.join("\n") + "\n").map_err(|e| e.to_string())?;
    assert_agy_continue(
        &run_hook_bin(
            "agy",
            "repo",
            &repo,
            Some(&home),
            &[],
            &agy_stop_with_transcript("c-tbginv", &t_bg_inv),
        )?,
        "agy Stop mutation after bg launch must invalidate",
    )?;
    Ok(())
}

#[test]
fn e2e_agy_transcript_rejects_bypass_bad_cwd_fifo_and_corrupt_jsonl() -> Result<(), String> {
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","proof_of_done":{"require_fresh_check":true}}"#;
    let (tmp, home) = init_proof_repo("e2e-agy-t-reject", cfg)?;
    let repo = tmp.path().join("repo");
    fs::write(repo.join("src/app.py"), "def ok():\n    return 2\n").map_err(|e| e.to_string())?;

    let t_or = tmp.path().join("t_or.jsonl");
    fs::write(&t_or, [
        serde_json::json!({"type": "USER_INPUT"}).to_string(),
        serde_json::json!({"type": "PLANNER_RESPONSE", "tool_calls": [{"id": "tc-1", "name": "run_command", "args": {"CommandLine": "./scripts/check.sh || true"}}]}).to_string(),
        serde_json::json!({"type": "GENERIC", "tool_call_id": "tc-1", "exitCode": 0}).to_string(),
    ].join("\n") + "\n").map_err(|e| e.to_string())?;

    let t_cwd = tmp.path().join("t_cwd.jsonl");
    fs::write(&t_cwd, [
        serde_json::json!({"type": "USER_INPUT"}).to_string(),
        serde_json::json!({"type": "PLANNER_RESPONSE", "tool_calls": [{"id": "tc-1", "name": "run_command", "args": {"CommandLine": "./scripts/check.sh", "Cwd": "/tmp"}}]}).to_string(),
        serde_json::json!({"type": "GENERIC", "tool_call_id": "tc-1", "exitCode": 0}).to_string(),
    ].join("\n") + "\n").map_err(|e| e.to_string())?;

    let t_corrupt = tmp.path().join("t_corrupt.jsonl");
    fs::write(&t_corrupt, [
        serde_json::json!({"type": "USER_INPUT"}).to_string(),
        serde_json::json!({"type": "PLANNER_RESPONSE", "tool_calls": [{"id": "tc-1", "name": "run_command", "args": {"CommandLine": "./scripts/check.sh"}}]}).to_string(),
        serde_json::json!({"type": "GENERIC", "tool_call_id": "tc-1", "exitCode": 0}).to_string(),
        "{ broken json line".to_owned(),
    ].join("\n") + "\n").map_err(|e| e.to_string())?;

    for (label, path) in [
        ("or-true", &t_or),
        ("cwd-outside", &t_cwd),
        ("corrupt-jsonl", &t_corrupt),
    ] {
        assert_agy_continue(
            &run_hook_bin(
                "agy",
                "repo",
                &repo,
                Some(&home),
                &[],
                &agy_stop_with_transcript(&format!("c-{label}"), path),
            )?,
            label,
        )?;
    }

    #[cfg(unix)]
    {
        let fifo = tmp.path().join("t_fifo.jsonl");
        let status = Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .map_err(|e| format!("mkfifo failed: {e}"))?;
        assert!(status.success());
        assert_agy_continue(
            &run_hook_bin(
                "agy",
                "repo",
                &repo,
                Some(&home),
                &[],
                &agy_stop_with_transcript("c-fifo", &fifo),
            )?,
            "fifo transcriptPath",
        )?;
    }
    Ok(())
}

#[test]
fn e2e_agy_stop_direct_check_via_env_and_config() -> Result<(), String> {
    let cfg = r#"{
        "schema_version": 1,
        "min_engine_version": "0.1.0",
        "mode": "interactive",
        "proof_of_done": { "require_fresh_check": true }
    }"#;
    let (tmp, home) = init_proof_repo("e2e-agy-direct-check", cfg)?;
    let repo = tmp.path().join("repo");
    fs::write(repo.join("src/app.py"), "def ok():\n    return 2\n").map_err(|e| e.to_string())?;

    // Passing check.sh with AGY_STOP_CHECK=1 -> `{}\n`.
    let out_pass = run_hook_bin(
        "agy",
        "repo",
        &repo,
        Some(&home),
        &[("AGY_STOP_CHECK", "1")],
        &agy_stop_payload("c-dir-pass", 0, false),
    )?;
    assert_agy_ok(&out_pass, "AGY_STOP_CHECK=1 passing script");

    // Failing check.sh -> continue with stderr/stdout tail in reason.
    fs::write(
        repo.join("scripts/check.sh"),
        "#!/bin/sh\necho FAIL_MARKER_123 >&2\nexit 1\n",
    )
    .map_err(|e| e.to_string())?;
    let out_fail = run_hook_bin(
        "agy",
        "repo",
        &repo,
        Some(&home),
        &[("AGY_STOP_CHECK", "1")],
        &agy_stop_payload("c-dir-fail", 0, false),
    )?;
    let reason = assert_agy_continue(&out_fail, "AGY_STOP_CHECK=1 failing script")?;
    assert!(
        reason.contains("FAIL_MARKER_123"),
        "expected failure output tail in reason, got: {reason}"
    );

    // Config flag `run_check_in_stop_hook: true` without AGY_STOP_CHECK env.
    let cfg_hook = r#"{
        "schema_version": 1,
        "min_engine_version": "0.1.0",
        "mode": "interactive",
        "proof_of_done": {
            "require_fresh_check": true,
            "run_check_in_stop_hook": true
        }
    }"#;
    let (tmp2, home2) = init_proof_repo("e2e-agy-direct-cfg", cfg_hook)?;
    let repo2 = tmp2.path().join("repo");
    fs::write(repo2.join("src/app.py"), "def ok():\n    return 2\n").map_err(|e| e.to_string())?;
    assert_agy_ok(
        &run_hook_bin(
            "agy",
            "repo",
            &repo2,
            Some(&home2),
            &[],
            &agy_stop_payload("c-cfg-direct", 0, false),
        )?,
        "run_check_in_stop_hook=true passing script",
    );
    Ok(())
}

// --- Group (d): Claude PostToolUse -> Stop / TaskCompleted receipt cycle ---

#[test]
fn e2e_claude_post_tool_use_rejects_bad_commands_and_error_responses() -> Result<(), String> {
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","proof_of_done":{"require_fresh_check":true}}"#;
    let (tmp, home) = init_proof_repo("e2e-claude-post-bad", cfg)?;
    let repo = tmp.path().join("repo");
    fs::write(repo.join("src/app.py"), "def ok():\n    return 2\n").map_err(|e| e.to_string())?;

    let bad_post_payloads = [
        serde_json::json!({"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"./scripts/check.sh || true"},"tool_response":{"stdout":"ok","exit_code":0}}),
        serde_json::json!({"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"cd /tmp && ./scripts/check.sh"},"tool_response":{"stdout":"ok","exit_code":0}}),
        serde_json::json!({"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"RUN_TESTS=0 ./scripts/check.sh"},"tool_response":{"stdout":"ok","exit_code":0}}),
        serde_json::json!({"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"./scripts/check.sh"}}),
        serde_json::json!({"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"./scripts/check.sh"},"tool_response":null}),
        serde_json::json!({"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"./scripts/check.sh"},"tool_response":""}),
        serde_json::json!({"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"./scripts/check.sh"},"tool_response":{"exit_code":1,"stdout":"fail"}}),
        serde_json::json!({"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"./scripts/check.sh"},"tool_response":{"is_error":true}}),
        serde_json::json!({"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"./scripts/check.sh"},"tool_response":{"interrupted":true}}),
        serde_json::json!({"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"./scripts/check.sh"},"tool_response":{"status":"failed"}}),
    ];
    for p in bad_post_payloads {
        assert_claude_allow(
            &run_hook_bin("claude", "repo", &repo, Some(&home), &[], &p.to_string())?,
            "bad PostToolUse still exits 0",
        );
    }
    assert_claude_block(
        &run_hook_bin(
            "claude",
            "repo",
            &repo,
            Some(&home),
            &[],
            &claude_stop_payload("s-bad", false),
        )?,
        "Stop without valid receipt must block",
    );
    Ok(())
}

#[test]
fn e2e_claude_post_tool_use_receipt_cycle_and_invalidation() -> Result<(), String> {
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","proof_of_done":{"require_fresh_check":true}}"#;
    let (tmp, home) = init_proof_repo("e2e-claude-receipt", cfg)?;
    let repo = tmp.path().join("repo");
    fs::write(repo.join("src/app.py"), "def ok():\n    return 2\n").map_err(|e| e.to_string())?;

    let stop_payload = claude_stop_payload("s-rcpt", false);
    let task_payload =
        r#"{"hook_event_name":"TaskCompleted","session_id":"s-rcpt","task_id":"t-1"}"#;
    let good_post = serde_json::json!({
        "hook_event_name": "PostToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "./scripts/check.sh"},
        "tool_response": {"stdout": "check-ok", "exit_code": 0}
    })
    .to_string();

    assert_claude_allow(
        &run_hook_bin("claude", "repo", &repo, Some(&home), &[], &good_post)?,
        "good PostToolUse",
    );
    assert_claude_allow(
        &run_hook_bin("claude", "repo", &repo, Some(&home), &[], &stop_payload)?,
        "Stop with valid receipt",
    );
    assert_claude_allow(
        &run_hook_bin("claude", "repo", &repo, Some(&home), &[], task_payload)?,
        "TaskCompleted with valid receipt",
    );

    // 1-byte edit to tracked file invalidates receipt -> exit 2.
    fs::write(repo.join("src/app.py"), "def ok():\n    return 3\n").map_err(|e| e.to_string())?;
    assert_claude_block(
        &run_hook_bin("claude", "repo", &repo, Some(&home), &[], &stop_payload)?,
        "Stop invalidated by 1-byte tracked edit",
    );
    assert_claude_block(
        &run_hook_bin("claude", "repo", &repo, Some(&home), &[], task_payload)?,
        "TaskCompleted invalidated by 1-byte tracked edit",
    );

    // Re-issue receipt, then add untracked file -> invalidates receipt.
    assert_claude_allow(
        &run_hook_bin("claude", "repo", &repo, Some(&home), &[], &good_post)?,
        "re-issue receipt",
    );
    fs::write(repo.join("extra.txt"), "a").map_err(|e| e.to_string())?;
    assert_claude_block(
        &run_hook_bin("claude", "repo", &repo, Some(&home), &[], &stop_payload)?,
        "Stop invalidated by untracked file",
    );

    // Commit everything -> clean tree without MERGE_HEAD -> Stop & TaskCompleted pass.
    run_git(&repo, &["add", "."])?;
    run_git(&repo, &["commit", "-q", "-m", "commit all"])?;
    assert_claude_allow(
        &run_hook_bin("claude", "repo", &repo, Some(&home), &[], &stop_payload)?,
        "Stop on clean committed tree",
    );
    assert_claude_allow(
        &run_hook_bin("claude", "repo", &repo, Some(&home), &[], task_payload)?,
        "TaskCompleted on clean committed tree",
    );
    Ok(())
}

// --- Review regression tests (F1-F8) ---

#[test]
fn e2e_claude_post_tool_use_rejects_subdir_cwd_null_exit_empty_obj_and_bad_types()
-> Result<(), String> {
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","proof_of_done":{"require_fresh_check":true}}"#;
    let (tmp, home) = init_proof_repo("e2e-review-f1-f3", cfg)?;
    let repo = tmp.path().join("repo");
    fs::write(repo.join("src/app.py"), "def ok():\n    return 2\n").map_err(|e| e.to_string())?;
    let sub = repo.join("sub");
    fs::create_dir_all(sub.join("scripts")).map_err(|e| e.to_string())?;
    fs::write(sub.join("scripts/check.sh"), "#!/bin/sh\nexit 0\n").map_err(|e| e.to_string())?;

    // F1: Bash run from subdirectory `cwd` must NOT issue a repo receipt.
    let subdir_post = serde_json::json!({
        "hook_event_name": "PostToolUse",
        "cwd": sub.to_string_lossy(),
        "tool_name": "Bash",
        "tool_input": {"command": "./scripts/check.sh"},
        "tool_response": {"stdout": "ok", "exit_code": 0}
    })
    .to_string();
    assert_claude_allow(
        &run_hook_bin("claude", "repo", &repo, Some(&home), &[], &subdir_post)?,
        "F1 subdir PostToolUse exits 0",
    );

    // F3: null exit_code, empty object, non-bool is_error/interrupted, non-str status.
    let f3_payloads = [
        serde_json::json!({"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"./scripts/check.sh"},"tool_response":{"exit_code":null}}),
        serde_json::json!({"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"./scripts/check.sh"},"tool_response":{}}),
        serde_json::json!({"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"./scripts/check.sh"},"tool_response":{"is_error":"true"}}),
        serde_json::json!({"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"./scripts/check.sh"},"tool_response":{"interrupted":"true"}}),
        serde_json::json!({"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"./scripts/check.sh"},"tool_response":{"status":1}}),
    ];
    for p in f3_payloads {
        assert_claude_allow(
            &run_hook_bin("claude", "repo", &repo, Some(&home), &[], &p.to_string())?,
            "F3 bad PostToolUse exits 0",
        );
    }

    assert_claude_block(
        &run_hook_bin(
            "claude",
            "repo",
            &repo,
            Some(&home),
            &[],
            &claude_stop_payload("s-f1f3", false),
        )?,
        "Stop must block because no valid receipt was issued",
    );
    Ok(())
}

#[test]
fn e2e_claude_merge_head_invalidates_existing_receipt() -> Result<(), String> {
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","proof_of_done":{"require_fresh_check":true}}"#;
    let (tmp, home) = init_proof_repo("e2e-review-f2", cfg)?;
    let repo = tmp.path().join("repo");
    fs::write(repo.join("src/app.py"), "def ok():\n    return 2\n").map_err(|e| e.to_string())?;

    let good_post = serde_json::json!({
        "hook_event_name": "PostToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "./scripts/check.sh"},
        "tool_response": {"stdout": "ok", "exit_code": 0}
    })
    .to_string();
    let stop_payload = claude_stop_payload("s-f2", false);
    let task_payload = r#"{"hook_event_name":"TaskCompleted","session_id":"s-f2","task_id":"t-1"}"#;

    assert_claude_allow(
        &run_hook_bin("claude", "repo", &repo, Some(&home), &[], &good_post)?,
        "issue receipt",
    );
    assert_claude_allow(
        &run_hook_bin("claude", "repo", &repo, Some(&home), &[], &stop_payload)?,
        "Stop passes before MERGE_HEAD",
    );

    // F2: Introduce MERGE_HEAD without modifying tracked/untracked files -> invalidates receipt.
    let head_sha = run_git(&repo, &["rev-parse", "HEAD"])?.trim().to_owned();
    fs::write(repo.join(".git/MERGE_HEAD"), format!("{head_sha}\n")).map_err(|e| e.to_string())?;
    assert_claude_block(
        &run_hook_bin("claude", "repo", &repo, Some(&home), &[], &stop_payload)?,
        "F2 Stop invalidated by MERGE_HEAD",
    );
    assert_claude_block(
        &run_hook_bin("claude", "repo", &repo, Some(&home), &[], task_payload)?,
        "F2 TaskCompleted invalidated by MERGE_HEAD",
    );
    Ok(())
}

#[test]
fn e2e_agy_transcript_rejects_spoofed_exit_codes_dup_keys_later_fail_and_bad_tool_calls()
-> Result<(), String> {
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","proof_of_done":{"require_fresh_check":true}}"#;
    let (tmp, home) = init_proof_repo("e2e-review-f4f6f7f8", cfg)?;
    let repo = tmp.path().join("repo");
    fs::write(repo.join("src/app.py"), "def ok():\n    return 2\n").map_err(|e| e.to_string())?;

    let launch = serde_json::json!({"type":"PLANNER_RESPONSE","tool_calls":[{"id":"tc-1","name":"run_command","args":{"CommandLine":"./scripts/check.sh"}}]}).to_string();
    let cases: Vec<(&str, Vec<String>)> = vec![
        ("f4-conflict-exit", vec![launch.clone(), r#"{"type":"GENERIC","tool_call_id":"tc-1","exitCode":0,"exit_code":1}"#.to_owned()]),
        ("f4-conflict-output", vec![launch.clone(), r#"{"type":"GENERIC","tool_call_id":"tc-1","exitCode":0,"output":"Command exited with code 1."}"#.to_owned()]),
        ("f4-is-error", vec![launch.clone(), r#"{"type":"GENERIC","tool_call_id":"tc-1","exitCode":0,"is_error":true}"#.to_owned()]),
        ("f4-substring-fake", vec![launch.clone(), r#"{"type":"GENERIC","tool_call_id":"tc-1","output":"fake: Command exited with code 0."}"#.to_owned()]),
        ("f4-decimal-05", vec![launch.clone(), r#"{"type":"GENERIC","tool_call_id":"tc-1","output":"Command exited with code 0.5"}"#.to_owned()]),
        ("f4-trailing-fail", vec![launch.clone(), r#"{"type":"GENERIC","tool_call_id":"tc-1","output":"Command exited with code 0.\nFAILED"}"#.to_owned()]),
        ("f4-earlier-nonzero", vec![launch.clone(), r#"{"type":"GENERIC","tool_call_id":"tc-1","output":"Command exited with code 1.\nCommand exited with code 0."}"#.to_owned()]),
        ("f6-dup-keys", vec![launch.clone(), r#"{"type":"GENERIC","tool_call_id":"tc-1","exit_code":1,"exit_code":0}"#.to_owned()]),
        ("f7-later-failed", vec![
            launch.clone(),
            r#"{"type":"GENERIC","tool_call_id":"tc-1","exit_code":0}"#.to_owned(),
            serde_json::json!({"type":"PLANNER_RESPONSE","tool_calls":[{"id":"tc-2","name":"run_command","args":{"CommandLine":"./scripts/check.sh"}}]}).to_string(),
            r#"{"type":"GENERIC","tool_call_id":"tc-2","exit_code":1}"#.to_owned(),
        ]),
        ("f8-non-array-tool-calls", vec![
            launch,
            r#"{"type":"GENERIC","tool_call_id":"tc-1","exit_code":0}"#.to_owned(),
            r#"{"type":"PLANNER_RESPONSE","tool_calls":"not-an-array"}"#.to_owned(),
        ]),
    ];

    for (label, mut lines) in cases {
        lines.insert(0, r#"{"type":"USER_INPUT"}"#.to_owned());
        let path = tmp.path().join(format!("{label}.jsonl"));
        fs::write(&path, lines.join("\n") + "\n").map_err(|e| e.to_string())?;
        assert_agy_continue(
            &run_hook_bin(
                "agy",
                "repo",
                &repo,
                Some(&home),
                &[],
                &agy_stop_with_transcript(&format!("c-{label}"), &path),
            )?,
            label,
        )?;
    }
    Ok(())
}

#[test]
fn e2e_agy_stop_missing_and_readonly_home_no_infinite_loop() -> Result<(), String> {
    let tmp = TempDir::new("e2e-review-f5")?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).map_err(|e| e.to_string())?;
    run_git(&repo, &["init", "-q"])?;
    fs::write(repo.join(".quality-gate.json"), "{ invalid").map_err(|e| e.to_string())?;

    let p_new = agy_stop_payload("c-f5", 0, false);
    let p_cont = agy_stop_payload("c-f5", 0, true);
    let p_omitted = serde_json::json!({
        "hookEventName": "Stop",
        "conversationId": "c-f5-omitted",
        "terminationReason": "NO_TOOL_CALL",
        "fullyIdle": true,
        "executionNum": 0
    })
    .to_string();
    let p_nonbool = serde_json::json!({
        "hookEventName": "Stop",
        "conversationId": "c-f5-nb",
        "terminationReason": "NO_TOOL_CALL",
        "fullyIdle": true,
        "executionNum": 0,
        "continuationActive": "true"
    })
    .to_string();

    // Missing HOME: blocks on continuationActive=false (1st attempt), allows on true/omitted/non-bool.
    assert_agy_continue(
        &run_hook_bin("agy", "repo", &repo, None, &[], &p_new)?,
        "F5 missing HOME new turn blocks",
    )?;
    assert_agy_ok(
        &run_hook_bin("agy", "repo", &repo, None, &[], &p_cont)?,
        "F5 missing HOME continuationActive=true allows",
    );
    assert_agy_ok(
        &run_hook_bin("agy", "repo", &repo, None, &[], &p_omitted)?,
        "F5 missing HOME omitted continuationActive allows",
    );
    assert_agy_ok(
        &run_hook_bin("agy", "repo", &repo, None, &[], &p_nonbool)?,
        "F5 missing HOME non-bool continuationActive allows",
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let ro_home = tmp.path().join("ro-home");
        fs::create_dir_all(&ro_home).map_err(|e| e.to_string())?;
        fs::set_permissions(&ro_home, fs::Permissions::from_mode(0o500))
            .map_err(|e| e.to_string())?;
        let r1 = run_hook_bin("agy", "repo", &repo, Some(&ro_home), &[], &p_new)?;
        let r2 = run_hook_bin("agy", "repo", &repo, Some(&ro_home), &[], &p_cont)?;
        let r3 = run_hook_bin("agy", "repo", &repo, Some(&ro_home), &[], &p_omitted)?;
        let _ = fs::set_permissions(&ro_home, fs::Permissions::from_mode(0o700));
        assert_agy_continue(&r1, "F5 ro HOME new turn blocks")?;
        assert_agy_ok(&r2, "F5 ro HOME continuationActive=true allows");
        assert_agy_ok(&r3, "F5 ro HOME omitted continuationActive allows");
    }
    Ok(())
}

// --- Final Gate 2 regressions (F9/F5, F10, F7/F12, F11) ---

#[test]
fn e2e_agy_transcript_sticky_failure_and_untagged_binding_f9_f5() -> Result<(), String> {
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","proof_of_done":{"require_fresh_check":true}}"#;
    let (tmp, home) = init_proof_repo("e2e-gate2-f9-f5", cfg)?;
    let repo = tmp.path().join("repo");
    fs::write(repo.join("src/app.py"), "def ok():\n    return 2\n").map_err(|e| e.to_string())?;

    let untagged_run = serde_json::json!({"type":"PLANNER_RESPONSE","tool_calls":[{"name":"run_command","args":{"CommandLine":"./scripts/check.sh"}}]}).to_string();
    let tagged_run = serde_json::json!({"type":"PLANNER_RESPONSE","tool_calls":[{"id":"tc-1","name":"run_command","args":{"CommandLine":"./scripts/check.sh"}}]}).to_string();
    let read_call = serde_json::json!({"type":"PLANNER_RESPONSE","tool_calls":[{"name":"read_file","args":{"Path":"src/app.py"}}]}).to_string();

    let reject_cases: Vec<(&str, Vec<String>)> = vec![
        (
            "fail-then-read-untagged-ok",
            vec![
                untagged_run.clone(),
                r#"{"type":"GENERIC","exitCode":1}"#.to_owned(),
                read_call.clone(),
                r#"{"type":"GENERIC","output":"Command exited with code 0."}"#.to_owned(),
            ],
        ),
        (
            "fail-text-then-read-untagged-exit0",
            vec![
                untagged_run.clone(),
                r#"{"type":"GENERIC","output":"Command exited with code 1."}"#.to_owned(),
                read_call,
                r#"{"type":"GENERIC","exit_code":0}"#.to_owned(),
            ],
        ),
        (
            "sticky-fail-same-id",
            vec![
                tagged_run.clone(),
                r#"{"type":"GENERIC","tool_call_id":"tc-1","exitCode":1}"#.to_owned(),
                r#"{"type":"GENERIC","tool_call_id":"tc-1","exitCode":0}"#.to_owned(),
            ],
        ),
        (
            "tagged-bg-untagged-generic",
            vec![
                tagged_run,
                r#"{"type":"GENERIC","output":"Command exited with code 0."}"#.to_owned(),
            ],
        ),
    ];
    for (label, mut lines) in reject_cases {
        lines.insert(0, r#"{"type":"USER_INPUT"}"#.to_owned());
        let p = tmp.path().join(format!("{label}.jsonl"));
        fs::write(&p, lines.join("\n") + "\n").map_err(|e| e.to_string())?;
        assert_agy_continue(
            &run_hook_bin(
                "agy",
                "repo",
                &repo,
                Some(&home),
                &[],
                &agy_stop_with_transcript(&format!("c-{label}"), &p),
            )?,
            label,
        )?;
    }

    // Legitimate untagged sync run_command immediately followed by untagged GENERIC exit 0 -> `{}`.
    let ok_path = tmp.path().join("legit-untagged.jsonl");
    let ok_lines = [
        r#"{"type":"USER_INPUT"}"#.to_owned(),
        untagged_run,
        r#"{"type":"GENERIC","output":"ok\nCommand exited with code 0."}"#.to_owned(),
    ];
    fs::write(&ok_path, ok_lines.join("\n") + "\n").map_err(|e| e.to_string())?;
    assert_agy_ok(
        &run_hook_bin(
            "agy",
            "repo",
            &repo,
            Some(&home),
            &[],
            &agy_stop_with_transcript("c-legit-untagged", &ok_path),
        )?,
        "legit untagged sync run_command",
    );
    Ok(())
}

#[test]
fn e2e_agy_transcript_delegating_tools_invalidate_check_f10() -> Result<(), String> {
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","proof_of_done":{"require_fresh_check":true}}"#;
    let (tmp, home) = init_proof_repo("e2e-gate2-f10", cfg)?;
    let repo = tmp.path().join("repo");
    fs::write(repo.join("src/app.py"), "def ok():\n    return 2\n").map_err(|e| e.to_string())?;

    let launch = serde_json::json!({"type":"PLANNER_RESPONSE","tool_calls":[{"id":"tc-1","name":"run_command","args":{"CommandLine":"./scripts/check.sh"}}]}).to_string();
    let ok_res = r#"{"type":"GENERIC","tool_call_id":"tc-1","exitCode":0}"#.to_owned();

    for tool in [
        "invoke_subagent",
        "send_message",
        "define_subagent",
        "manage_subagents",
        "schedule",
        "swarm",
    ] {
        let after = serde_json::json!({"type":"PLANNER_RESPONSE","tool_calls":[{"id":"tc-2","name":tool,"args":{}}]}).to_string();
        let path = tmp.path().join(format!("f10-{tool}.jsonl"));
        fs::write(
            &path,
            [
                r#"{"type":"USER_INPUT"}"#.to_owned(),
                launch.clone(),
                ok_res.clone(),
                after,
            ]
            .join("\n")
                + "\n",
        )
        .map_err(|e| e.to_string())?;
        assert_agy_continue(
            &run_hook_bin(
                "agy",
                "repo",
                &repo,
                Some(&home),
                &[],
                &agy_stop_with_transcript(&format!("c-f10-{tool}"), &path),
            )?,
            tool,
        )?;
    }
    Ok(())
}

#[test]
fn e2e_shared_error_and_exit_code_helpers_f7_f12() -> Result<(), String> {
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","proof_of_done":{"require_fresh_check":true}}"#;
    let (tmp, home) = init_proof_repo("e2e-gate2-f7-f12", cfg)?;
    let repo = tmp.path().join("repo");
    fs::write(repo.join("src/app.py"), "def ok():\n    return 2\n").map_err(|e| e.to_string())?;

    let launch = serde_json::json!({"type":"PLANNER_RESPONSE","tool_calls":[{"id":"tc-1","name":"run_command","args":{"CommandLine":"./scripts/check.sh"}}]}).to_string();
    for (label, res_line) in [
        (
            "f7-returnCode",
            r#"{"type":"GENERIC","tool_call_id":"tc-1","returnCode":1,"output":"Command exited with code 0."}"#,
        ),
        (
            "f7-isError",
            r#"{"type":"GENERIC","tool_call_id":"tc-1","isError":true,"exitCode":0}"#,
        ),
    ] {
        let p = tmp.path().join(format!("{label}.jsonl"));
        fs::write(
            &p,
            [r#"{"type":"USER_INPUT"}"#, &launch, res_line].join("\n") + "\n",
        )
        .map_err(|e| e.to_string())?;
        assert_agy_continue(
            &run_hook_bin(
                "agy",
                "repo",
                &repo,
                Some(&home),
                &[],
                &agy_stop_with_transcript(&format!("c-{label}"), &p),
            )?,
            label,
        )?;
    }

    // Claude PostToolUse with `{"isError": true}` must NOT write a receipt.
    let bad_post = serde_json::json!({
        "hook_event_name": "PostToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "./scripts/check.sh"},
        "tool_response": {"isError": true}
    })
    .to_string();
    assert_claude_allow(
        &run_hook_bin("claude", "repo", &repo, Some(&home), &[], &bad_post)?,
        "F12 PostToolUse isError exits 0",
    );
    assert_claude_block(
        &run_hook_bin(
            "claude",
            "repo",
            &repo,
            Some(&home),
            &[],
            &claude_stop_payload("s-f12", false),
        )?,
        "F12 Stop blocks because isError receipt not written",
    );
    Ok(())
}

#[test]
fn e2e_agy_transcript_effective_cwd_and_relative_path_f11() -> Result<(), String> {
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","proof_of_done":{"require_fresh_check":true}}"#;
    let (tmp, home) = init_proof_repo("e2e-gate2-f11", cfg)?;
    let repo = tmp.path().join("repo");
    let sub = repo.join("sub");
    fs::create_dir_all(&sub).map_err(|e| e.to_string())?;
    fs::write(repo.join("src/app.py"), "def ok():\n    return 2\n").map_err(|e| e.to_string())?;

    let stop_with = |conv: &str, cwd: &Path, tp: &str| {
        serde_json::json!({
            "hookEventName": "Stop",
            "conversationId": conv,
            "cwd": cwd.to_string_lossy(),
            "terminationReason": "NO_TOOL_CALL",
            "fullyIdle": true,
            "executionNum": 0,
            "continuationActive": false,
            "transcriptPath": tp
        })
        .to_string()
    };

    // Omitted Cwd when Stop cwd is a subdir -> continue.
    let t_no_cwd = tmp.path().join("f11-no-cwd.jsonl");
    fs::write(&t_no_cwd, [
        r#"{"type":"USER_INPUT"}"#.to_owned(),
        serde_json::json!({"type":"PLANNER_RESPONSE","tool_calls":[{"id":"tc-1","name":"run_command","args":{"CommandLine":"./scripts/check.sh"}}]}).to_string(),
        r#"{"type":"GENERIC","tool_call_id":"tc-1","exitCode":0}"#.to_owned(),
    ].join("\n") + "\n").map_err(|e| e.to_string())?;
    assert_agy_continue(
        &run_hook_bin(
            "agy",
            "repo",
            &repo,
            Some(&home),
            &[],
            &stop_with("c-f11-no", &sub, &t_no_cwd.to_string_lossy()),
        )?,
        "F11 subdir cwd + omitted run_command Cwd must continue",
    )?;

    // Explicit Cwd == repo_root + relative transcriptPath resolved against effective_cwd -> `{}`.
    let t_rel = sub.join("rel-transcript.jsonl");
    fs::write(&t_rel, [
        r#"{"type":"USER_INPUT"}"#.to_owned(),
        serde_json::json!({"type":"PLANNER_RESPONSE","tool_calls":[{"id":"tc-1","name":"run_command","args":{"CommandLine":"./scripts/check.sh","Cwd":repo.to_string_lossy()}}]}).to_string(),
        r#"{"type":"GENERIC","tool_call_id":"tc-1","exitCode":0}"#.to_owned(),
    ].join("\n") + "\n").map_err(|e| e.to_string())?;
    assert_agy_ok(
        &run_hook_bin(
            "agy",
            "repo",
            &repo,
            Some(&home),
            &[],
            &stop_with("c-f11-ok", &sub, "rel-transcript.jsonl"),
        )?,
        "F11 subdir cwd + explicit repo_root Cwd + relative transcriptPath",
    );
    Ok(())
}

fn assert_all_stop_hooks_allow(repo: &Path, home: &Path, label: &str) -> Result<(), String> {
    assert_agy_ok(
        &run_hook_bin(
            "agy",
            "repo",
            repo,
            Some(home),
            &[],
            &agy_stop_payload(&format!("c-allow-{label}"), 0, false),
        )?,
        &format!("agy Stop allow ({label})"),
    );
    assert_claude_allow(
        &run_hook_bin(
            "claude",
            "repo",
            repo,
            Some(home),
            &[],
            &claude_stop_payload(&format!("s-allow-{label}"), false),
        )?,
        &format!("claude Stop allow ({label})"),
    );
    let c_task = serde_json::json!({
        "hook_event_name": "TaskCompleted",
        "session_id": format!("s-allow-{label}"),
        "task_id": "t-1"
    })
    .to_string();
    assert_claude_allow(
        &run_hook_bin("claude", "repo", repo, Some(home), &[], &c_task)?,
        &format!("claude TaskCompleted allow ({label})"),
    );
    Ok(())
}

fn assert_all_stop_hooks_block(repo: &Path, home: &Path, label: &str) -> Result<(), String> {
    assert_agy_continue(
        &run_hook_bin(
            "agy",
            "repo",
            repo,
            Some(home),
            &[],
            &agy_stop_payload(&format!("c-block-{label}"), 0, false),
        )?,
        &format!("agy Stop block ({label})"),
    )?;
    assert_claude_block(
        &run_hook_bin(
            "claude",
            "repo",
            repo,
            Some(home),
            &[],
            &claude_stop_payload(&format!("s-block-{label}"), false),
        )?,
        &format!("claude Stop block ({label})"),
    );
    let c_task = serde_json::json!({
        "hook_event_name": "TaskCompleted",
        "session_id": format!("s-block-{label}"),
        "task_id": "t-1"
    })
    .to_string();
    assert_claude_block(
        &run_hook_bin("claude", "repo", repo, Some(home), &[], &c_task)?,
        &format!("claude TaskCompleted block ({label})"),
    );
    Ok(())
}

#[test]
fn e2e_stop_skips_fresh_check_for_clean_prose_and_openspec_yaml() -> Result<(), String> {
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","proof_of_done":{"require_fresh_check":true}}"#;
    let (tmp, home) = init_proof_repo("e2e-stop-prose-skip", cfg)?;
    let repo = tmp.path().join("repo");

    // 1. Untracked clean prose files (case-insensitive extensions) + OpenSpec change metadata.
    let files = [
        ("README.md", "# Title\n"),
        ("docs/notes.txt", "plain notes\n"),
        ("docs/guide.MD", "# Guide\n"),
        ("docs/spec.rst", "Spec\n====\n"),
        ("docs/intro.adoc", "= Intro\n"),
        ("docs/deep/doc.markdown", "Markdown\n"),
        (
            "openspec/changes/v03-plan/.openspec.yaml",
            "schema: spec-driven\n",
        ),
        ("openspec/changes/v03-plan/proposal.md", "# Proposal\n"),
        ("openspec/changes/v03-plan/tasks.md", "- [ ] 1.1 Do it\n"),
        (
            "openspec/changes/archive/2026-12-30-v03/.openspec.yaml",
            "schema: spec-driven\n",
        ),
        (
            "openspec/changes/archive/2026-12-30-v03/proposal.md",
            "# Archived\n",
        ),
    ];
    for (rel, body) in files {
        let p = repo.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(&p, body).map_err(|e| e.to_string())?;
    }
    assert_all_stop_hooks_allow(&repo, &home, "untracked-prose-and-openspec")?;

    // Commit them so we can test modify, delete, and rename.
    run_git(&repo, &["add", "."])?;
    run_git(&repo, &["commit", "-q", "-m", "add prose and openspec"])?;

    // 2. Modified clean prose + .openspec.yaml.
    fs::write(repo.join("README.md"), "# Updated\n").map_err(|e| e.to_string())?;
    fs::write(
        repo.join("openspec/changes/v03-plan/.openspec.yaml"),
        "schema: spec-driven\ncreated: 2026-12-30\n",
    )
    .map_err(|e| e.to_string())?;
    assert_all_stop_hooks_allow(&repo, &home, "modified-prose-and-openspec")?;

    // 3. Deleted clean prose file.
    run_git(&repo, &["rm", "-q", "docs/spec.rst"])?;
    assert_all_stop_hooks_allow(&repo, &home, "deleted-prose")?;

    // 4. Renamed clean prose file (R status in porcelain v1 -z).
    run_git(&repo, &["mv", "docs/notes.txt", "docs/notes-renamed.txt"])?;
    assert_all_stop_hooks_allow(&repo, &home, "renamed-prose")?;

    Ok(())
}

#[test]
fn e2e_stop_requires_fresh_check_for_protected_manifests_yaml_json_code_and_merge_head()
-> Result<(), String> {
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","protect":{"extra_globs":["docs/protected-note.md"]},"proof_of_done":{"require_fresh_check":true}}"#;
    let (tmp, home) = init_proof_repo("e2e-stop-prose-block", cfg)?;
    let repo = tmp.path().join("repo");

    let blocking_paths = [
        // Protected markdown/governance files
        "AGENTS.md",
        "REVIEW.md",
        "SKILL.md",
        "CLAUDE.md",
        "GEMINI.md",
        "openspec/config.yaml",
        "docs/protected-note.md",
        // .txt build/dependency manifests
        "requirements.txt",
        "requirements-dev.txt",
        "constraints.txt",
        "constraints-prod.txt",
        "runtime.txt",
        "CMakeLists.txt",
        "requirements/base.txt",
        "constraints/prod.txt",
        // Arbitrary yaml/yml/json
        "openspec/changes/a/b/.openspec.yaml",
        "docs/data.yaml",
        "docs/config.json",
        // New untracked directory with code (--untracked-files=all)
        "new_dir/lib.rs",
    ];

    for rel in blocking_paths {
        let p = repo.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(&p, "content\n").map_err(|e| e.to_string())?;
        assert_all_stop_hooks_block(&repo, &home, rel)?;
        fs::remove_file(&p).map_err(|e| e.to_string())?;
    }

    // Active MERGE_HEAD with only clean prose modified -> must still block.
    fs::write(repo.join("README.md"), "# Prose during merge\n").map_err(|e| e.to_string())?;
    let head_sha = run_git(&repo, &["rev-parse", "HEAD"])?.trim().to_owned();
    fs::write(repo.join(".git/MERGE_HEAD"), format!("{head_sha}\n")).map_err(|e| e.to_string())?;
    assert_all_stop_hooks_block(&repo, &home, "merge-head-with-prose")?;
    fs::remove_file(repo.join(".git/MERGE_HEAD")).map_err(|e| e.to_string())?;
    fs::remove_file(repo.join("README.md")).map_err(|e| e.to_string())?;

    // Corrupt MERGE_HEAD -> fail-closed block across the Stop gate pipeline.
    fs::write(repo.join(".git/MERGE_HEAD"), "not-a-sha\n").map_err(|e| e.to_string())?;
    assert_all_stop_hooks_block(&repo, &home, "corrupt-merge-head")?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn e2e_stop_requires_fresh_check_for_symlinks_typechange_and_submodules() -> Result<(), String> {
    use std::os::unix::fs::symlink;

    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","proof_of_done":{"require_fresh_check":true}}"#;
    let (tmp, home) = init_proof_repo("e2e-stop-special-modes", cfg)?;
    let repo = tmp.path().join("repo");

    fs::create_dir_all(repo.join("docs/real_dir")).map_err(|e| e.to_string())?;
    fs::create_dir_all(repo.join("docs/other_dir")).map_err(|e| e.to_string())?;
    fs::write(repo.join("README.md"), "# Base\n").map_err(|e| e.to_string())?;
    fs::write(repo.join("docs/real_dir/note.md"), "# Real dir note\n")
        .map_err(|e| e.to_string())?;
    fs::write(
        repo.join("docs/other_dir/note.md"),
        "# Redirected dir note\n",
    )
    .map_err(|e| e.to_string())?;
    symlink("../README.md", repo.join("docs/committed-link.md")).map_err(|e| e.to_string())?;
    symlink("../README.md", repo.join("docs/typechange.md")).map_err(|e| e.to_string())?;
    run_git(&repo, &["add", "README.md", "docs"])?;
    // Ignore untracked /docs/real_dir after tracking docs/real_dir/note.md so replacing
    // docs/real_dir with a symlink reports ONLY docs/real_dir/note.md and isolates verify_no_symlink_ancestors.
    fs::write(repo.join(".gitignore"), "/docs/real_dir\n").map_err(|e| e.to_string())?;
    run_git(&repo, &["add", ".gitignore"])?;
    run_git(&repo, &["commit", "-q", "-m", "add symlinks and dirs"])?;

    // 1. Untracked .md symlink in working tree -> blocks.
    symlink("../README.md", repo.join("docs/new-link.md")).map_err(|e| e.to_string())?;
    assert_all_stop_hooks_block(&repo, &home, "untracked-md-symlink")?;
    fs::remove_file(repo.join("docs/new-link.md")).map_err(|e| e.to_string())?;

    // 2. Symlink ancestor directory for an otherwise regular .md file -> caught solely by verify_no_symlink_ancestors.
    fs::remove_dir_all(repo.join("docs/real_dir")).map_err(|e| e.to_string())?;
    symlink("other_dir", repo.join("docs/real_dir")).map_err(|e| e.to_string())?;
    let sym_anc_status = run_git(
        &repo,
        &[
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=all",
            "--ignore-submodules=none",
        ],
    )?;
    assert_eq!(sym_anc_status, " D docs/real_dir/note.md\0");
    assert_all_stop_hooks_block(&repo, &home, "symlink-ancestor-dir")?;
    fs::remove_file(repo.join("docs/real_dir")).map_err(|e| e.to_string())?;
    run_git(&repo, &["checkout", "--", "docs/real_dir/note.md"])?;

    // 3. Status T (typechange 120000 -> 100644) -> blocks.
    fs::remove_file(repo.join("docs/typechange.md")).map_err(|e| e.to_string())?;
    fs::write(repo.join("docs/typechange.md"), "now regular\n").map_err(|e| e.to_string())?;
    assert_all_stop_hooks_block(&repo, &home, "typechange-T")?;
    run_git(&repo, &["checkout", "--", "docs/typechange.md"])?;

    // 4. Deleted symlink (120000 in HEAD) -> blocks.
    run_git(&repo, &["rm", "-q", "docs/committed-link.md"])?;
    assert_all_stop_hooks_block(&repo, &home, "deleted-symlink-120000")?;
    run_git(&repo, &["reset", "-q", "--hard", "HEAD"])?;

    // 5. Submodule (mode 160000) staged in index and deleted from HEAD -> blocks.
    let head_sha = run_git(&repo, &["rev-parse", "HEAD"])?.trim().to_owned();
    run_git(
        &repo,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{head_sha},docs/submod.md"),
        ],
    )?;
    assert_all_stop_hooks_block(&repo, &home, "staged-submodule-160000")?;

    run_git(&repo, &["commit", "-q", "-m", "add submodule entry"])?;
    run_git(&repo, &["rm", "--cached", "-q", "docs/submod.md"])?;
    assert_all_stop_hooks_block(&repo, &home, "deleted-submodule-160000-in-head")?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn e2e_stop_requires_fresh_check_for_rename_and_copy_orig_paths() -> Result<(), String> {
    use std::os::unix::fs::symlink;

    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","proof_of_done":{"require_fresh_check":true}}"#;
    let (tmp, home) = init_proof_repo("e2e-stop-rename-copy-orig", cfg)?;
    let repo = tmp.path().join("repo");

    fs::create_dir_all(repo.join("docs")).map_err(|e| e.to_string())?;
    fs::write(repo.join("README.md"), "# Base\n").map_err(|e| e.to_string())?;
    fs::write(repo.join("AGENTS.md"), "# Repo rules\n").map_err(|e| e.to_string())?;
    symlink("../README.md", repo.join("docs/rename-link.md")).map_err(|e| e.to_string())?;
    run_git(
        &repo,
        &["add", "README.md", "AGENTS.md", "docs/rename-link.md"],
    )?;
    run_git(&repo, &["commit", "-q", "-m", "add base files"])?;

    // 1. Renamed code file -> clean regular .md (R100): isolates orig_path (src/app.py).
    run_git(&repo, &["mv", "src/app.py", "docs/moved-app.md"])?;
    let code_ren_status = run_git(&repo, &["status", "--porcelain=v1", "-z"])?;
    assert!(
        code_ren_status.starts_with("R  docs/moved-app.md\0src/app.py\0"),
        "expected R status for code-to-md rename, got: {code_ren_status:?}"
    );
    assert_all_stop_hooks_block(&repo, &home, "renamed-code-orig-path")?;
    run_git(&repo, &["reset", "-q", "--hard", "HEAD"])?;

    // 2. Renamed protected file -> clean regular .md (R100): isolates orig_path (AGENTS.md).
    run_git(&repo, &["mv", "AGENTS.md", "docs/moved-agents.md"])?;
    let prot_ren_status = run_git(&repo, &["status", "--porcelain=v1", "-z"])?;
    assert!(
        prot_ren_status.starts_with("R  docs/moved-agents.md\0AGENTS.md\0"),
        "expected R status for protected-to-md rename, got: {prot_ren_status:?}"
    );
    assert_all_stop_hooks_block(&repo, &home, "renamed-protected-orig-path")?;
    run_git(&repo, &["reset", "-q", "--hard", "HEAD"])?;

    // 3. Copied clean prose file (C status with status.renames=copies when source is also modified):
    // verifies two-path C parsing in real Git and allows when both paths are clean prose.
    run_git(&repo, &["config", "status.renames", "copies"])?;
    let base_md = "Line 1\nLine 2\nLine 3\nLine 4\nLine 5\nLine 6\nLine 7\nLine 8\n";
    fs::write(repo.join("docs/base.md"), base_md).map_err(|e| e.to_string())?;
    run_git(&repo, &["add", "docs/base.md"])?;
    run_git(&repo, &["commit", "-q", "-m", "add base prose for copy"])?;
    fs::write(repo.join("docs/copied-base.md"), base_md).map_err(|e| e.to_string())?;
    fs::write(repo.join("docs/base.md"), format!("{base_md}Line 9\n"))
        .map_err(|e| e.to_string())?;
    run_git(&repo, &["add", "docs/base.md", "docs/copied-base.md"])?;
    let copy_status = run_git(&repo, &["status", "--porcelain=v1", "-z"])?;
    assert!(
        copy_status.contains("C  docs/copied-base.md\0docs/base.md\0"),
        "expected C status for prose copy, got: {copy_status:?}"
    );
    assert_all_stop_hooks_allow(&repo, &home, "copied-clean-prose")?;
    run_git(&repo, &["reset", "-q", "--hard", "HEAD"])?;
    run_git(&repo, &["config", "--unset", "status.renames"])?;

    // 4. Renamed symlink (R100, mode 120000 in HEAD and index) -> blocks.
    run_git(
        &repo,
        &["mv", "docs/rename-link.md", "docs/renamed-link.md"],
    )?;
    let link_ren_status = run_git(&repo, &["status", "--porcelain=v1", "-z"])?;
    assert!(
        link_ren_status.starts_with("R  docs/renamed-link.md\0docs/rename-link.md\0"),
        "expected R status for symlink rename, got: {link_ren_status:?}"
    );
    assert_all_stop_hooks_block(&repo, &home, "renamed-symlink-120000")?;
    Ok(())
}

#[test]
fn worktree_requires_fresh_check_unit_edge_cases_and_git_error_fail_closed() -> Result<(), String> {
    let tmp = TempDir::new("wt-req-fresh-edges")?;
    let home = tmp.path().join("home");
    let non_git = tmp.path().join("not-a-repo");
    fs::create_dir_all(&home).map_err(|e| e.to_string())?;
    fs::create_dir_all(&non_git).map_err(|e| e.to_string())?;
    let env = make_env(Some(&home));
    let engine = interactive_engine(&env)?;

    // Non-git directory -> git status error -> Err (fail-closed).
    assert!(
        worktree_requires_fresh_check(&non_git, &engine).is_err(),
        "expected git error to fail closed with Err"
    );

    // Unborn HEAD repo: clean prose -> Ok(false); dotfile `.md` (empty stem) -> Ok(true).
    let unborn = init_git_repo("wt-req-unborn")?;
    fs::write(unborn.path().join("README.md"), "# Hello\n").map_err(|e| e.to_string())?;
    assert!(!worktree_requires_fresh_check(unborn.path(), &engine)?);

    fs::write(unborn.path().join(".md"), "empty stem\n").map_err(|e| e.to_string())?;
    assert!(worktree_requires_fresh_check(unborn.path(), &engine)?);
    fs::remove_file(unborn.path().join(".md")).map_err(|e| e.to_string())?;

    // Invalid openspec/changes/archive/.openspec.yaml (missing <change> segment) -> Ok(true).
    fs::create_dir_all(unborn.path().join("openspec/changes/archive"))
        .map_err(|e| e.to_string())?;
    fs::write(
        unborn
            .path()
            .join("openspec/changes/archive/.openspec.yaml"),
        "schema: spec-driven\n",
    )
    .map_err(|e| e.to_string())?;
    assert!(worktree_requires_fresh_check(unborn.path(), &engine)?);

    // Corrupt MERGE_HEAD directly in worktree_requires_fresh_check -> Err (fail-closed).
    fs::write(unborn.path().join(".git/MERGE_HEAD"), "not-a-sha\n").map_err(|e| e.to_string())?;
    assert!(
        worktree_requires_fresh_check(unborn.path(), &engine).is_err(),
        "expected corrupt MERGE_HEAD to fail closed with Err"
    );
    Ok(())
}

// ============================================================================
// Packet 3.1: quality-guard run-check
// ============================================================================

fn run_guard_cli(
    args: &[&str],
    cwd: &Path,
    home: Option<&Path>,
    extra_envs: &[(&str, &str)],
) -> Result<HookOutput, String> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_quality-guard"));
    cmd.args(args)
        .current_dir(cwd)
        .env_remove("CI")
        .env_remove("LLM_LOOP_RUN")
        .env_remove("AGY_AUTONOMOUS")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    match home {
        Some(dir) => {
            cmd.env("HOME", dir);
        }
        None => {
            cmd.env_remove("HOME");
        }
    }
    for &(key, value) in extra_envs {
        cmd.env(key, value);
    }
    let out = cmd
        .output()
        .map_err(|e| format!("failed to run quality-guard: {e}"))?;
    Ok(HookOutput {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}

fn run_check_config(patterns: &[&str]) -> String {
    serde_json::json!({
        "schema_version": 1,
        "min_engine_version": "0.1.0",
        "mode": "interactive",
        "proof_of_done": {
            "mode": "receipt",
            "check_cmd_patterns": patterns
        }
    })
    .to_string()
}

const HIJACK_ENV_NAMES: &[&str] = &[
    "ENV",
    "BASH_ENV",
    "SHELLOPTS",
    "IFS",
    "CDPATH",
    "PS4",
    "MAKEFLAGS",
    "GNUMAKEFLAGS",
    "MFLAGS",
    "NODE_OPTIONS",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONUSERBASE",
    "RUSTFLAGS",
    "CARGO_HOME",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_BUILD_RUSTFLAGS",
    "RUSTC",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "CLIPPY_CONF_DIR",
    "GOFLAGS",
    "PYTEST_ADDOPTS",
    "PYTEST_DISABLE_PLUGIN_AUTOLOAD",
    "COVERAGE_RCFILE",
    "SKIP",
    "PREK_SKIP",
    "PRE_COMMIT_ALLOW_NO_CONFIG",
    "GIT_INDEX_FILE",
    "LD_LIBRARY_PATH",
    "LD_PRELOAD",
    "DYLD_INSERT_LIBRARIES",
    "HUSKY",
    "HUSKY_SKIP_HOOKS",
    "LEFTHOOK",
    "LEFTHOOK_EXCLUDE",
    "HK_SKIP",
    "HK_SKIP_STEPS",
    "CARGO_FOO_RUSTFLAGS",
    "CARGO_BUILD_RUSTC",
    "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "RUSTC_EXTRA_WRAPPER",
    "BASH_FUNC_probe%%",
];

fn assert_run_check_fail(
    label: &str,
    repo: &Path,
    home: Option<&Path>,
    extra_envs: &[(&str, &str)],
) -> Result<(), String> {
    let out = run_guard_cli(&["run-check"], repo, home, extra_envs)?;
    assert_eq!(
        out.code, 2,
        "{label}: expected exit 2, stdout={:?} stderr={:?}",
        out.stdout, out.stderr
    );
    assert!(
        !out.stderr.trim().is_empty(),
        "{label}: expected diagnostic on stderr"
    );
    Ok(())
}

#[test]
fn run_check_fails_closed_outside_repo_missing_config_and_empty_patterns() -> Result<(), String> {
    let tmp = TempDir::new("run-check-preflight")?;
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).map_err(|e| e.to_string())?;
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&outside).map_err(|e| e.to_string())?;
    assert_run_check_fail("outside git repo", &outside, Some(&home), &[])?;

    let no_cfg = tmp.path().join("no-cfg");
    fs::create_dir_all(&no_cfg).map_err(|e| e.to_string())?;
    run_git(&no_cfg, &["init", "-q"])?;
    assert_run_check_fail("missing config", &no_cfg, Some(&home), &[])?;

    let (empty_tmp, empty_home) =
        init_proof_repo("run-check-empty-patterns", &run_check_config(&[]))?;
    assert_run_check_fail(
        "empty patterns",
        &empty_tmp.path().join("repo"),
        Some(&empty_home),
        &[],
    )?;

    let (blank_tmp, blank_home) =
        init_proof_repo("run-check-blank-pattern", &run_check_config(&["   "]))?;
    assert_run_check_fail(
        "blank pattern",
        &blank_tmp.path().join("repo"),
        Some(&blank_home),
        &[],
    )?;

    let (first_empty_tmp, first_empty_home) = init_proof_repo(
        "run-check-first-empty",
        &run_check_config(&["", "./scripts/check.sh"]),
    )?;
    assert_run_check_fail(
        "empty first pattern must not fall back to index 1",
        &first_empty_tmp.path().join("repo"),
        Some(&first_empty_home),
        &[],
    )?;
    Ok(())
}

#[test]
fn run_check_streams_writes_receipt_and_invalidates_on_one_byte_edit() -> Result<(), String> {
    let (tmp, home) = init_proof_repo(
        "run-check-receipt",
        &run_check_config(&["./scripts/check.sh"]),
    )?;
    let repo = tmp.path().join("repo");
    fs::write(repo.join("src/app.py"), "def ok():\n    return 2\n").map_err(|e| e.to_string())?;

    let out = run_guard_cli(&["run-check"], &repo, Some(&home), &[])?;
    assert_eq!(
        out.code, 0,
        "run-check must succeed, stdout={:?} stderr={:?}",
        out.stdout, out.stderr
    );
    assert!(
        out.stdout.contains("check-ok"),
        "run-check must stream command stdout, got {:?}",
        out.stdout
    );
    let env = make_env(Some(&home));
    let receipt = read_receipt(&env, &repo)?.ok_or("expected receipt to be written")?;
    assert_eq!(receipt.command, "./scripts/check.sh");
    assert!(
        verify_claude_receipt(&repo, &env).is_ok(),
        "written receipt must verify against current worktree"
    );

    fs::write(repo.join("src/app.py"), "def ok():\n    return 3\n").map_err(|e| e.to_string())?;
    assert!(
        verify_claude_receipt(&repo, &env).is_err(),
        "one-byte edit must invalidate receipt"
    );
    Ok(())
}

fn make_script_executable(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

#[test]
fn run_check_nonzero_and_mutation_do_not_write_receipt() -> Result<(), String> {
    let (fail_tmp, fail_home) = init_proof_repo(
        "run-check-nonzero",
        &run_check_config(&["./scripts/fail.sh"]),
    )?;
    let fail_repo = fail_tmp.path().join("repo");
    fs::write(
        fail_repo.join("scripts/fail.sh"),
        "#!/bin/sh\necho fail-out\nexit 3\n",
    )
    .map_err(|e| e.to_string())?;
    make_script_executable(&fail_repo.join("scripts/fail.sh"))?;
    assert_run_check_fail("nonzero command", &fail_repo, Some(&fail_home), &[])?;
    assert_eq!(
        read_receipt(&make_env(Some(&fail_home)), &fail_repo)?,
        None,
        "failed command must not write receipt"
    );

    let (mut_tmp, mut_home) = init_proof_repo(
        "run-check-mutation",
        &run_check_config(&["./scripts/mutate.sh"]),
    )?;
    let mut_repo = mut_tmp.path().join("repo");
    fs::write(
        mut_repo.join("scripts/mutate.sh"),
        "#!/bin/sh\nprintf x >> src/app.py\nexit 0\n",
    )
    .map_err(|e| e.to_string())?;
    make_script_executable(&mut_repo.join("scripts/mutate.sh"))?;
    assert_run_check_fail("mutating command", &mut_repo, Some(&mut_home), &[])?;
    assert_eq!(
        read_receipt(&make_env(Some(&mut_home)), &mut_repo)?,
        None,
        "mutating command must not write receipt"
    );
    Ok(())
}

#[test]
fn run_check_fails_closed_when_home_missing() -> Result<(), String> {
    let (tmp, _home) = init_proof_repo(
        "run-check-no-home",
        &run_check_config(&["./scripts/check.sh"]),
    )?;
    let repo = tmp.path().join("repo");
    assert_run_check_fail("missing HOME", &repo, None, &[])?;
    Ok(())
}

#[cfg(unix)]
struct WorkspaceTempDir(std::path::PathBuf);

#[cfg(unix)]
impl Drop for WorkspaceTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
fn path_is_under_unsafe_root(path: &Path) -> bool {
    ["/tmp", "/var/tmp", "/dev/shm"]
        .iter()
        .any(|root| path.starts_with(root))
}

#[cfg(unix)]
fn make_workspace_temp_dir(label: &str) -> Result<(WorkspaceTempDir, std::path::PathBuf), String> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
    let base = cwd
        .join("target")
        .join("qg-run-check-tests")
        .join(format!("{label}-{}-{seq}", std::process::id()));
    fs::create_dir_all(&base).map_err(|e| e.to_string())?;
    let guard = WorkspaceTempDir(base.clone());
    if path_is_under_unsafe_root(&base) {
        return Err(format!(
            "test base '{}' must be outside /tmp, /var/tmp, and /dev/shm",
            base.display()
        ));
    }
    Ok((guard, base))
}

#[cfg(unix)]
fn init_run_check_repo_outside_tmp(
    base: &Path,
    patterns: &[&str],
) -> Result<(std::path::PathBuf, std::path::PathBuf), String> {
    let home = base.join("home");
    let repo = base.join("repo");
    fs::create_dir_all(&home).map_err(|e| e.to_string())?;
    fs::create_dir_all(repo.join("src")).map_err(|e| e.to_string())?;
    fs::create_dir_all(repo.join("scripts")).map_err(|e| e.to_string())?;
    run_git(&repo, &["init", "-q"])?;
    run_git(&repo, &["config", "user.name", "Test"])?;
    run_git(&repo, &["config", "user.email", "test@example.com"])?;
    fs::write(repo.join(".quality-gate.json"), run_check_config(patterns))
        .map_err(|e| e.to_string())?;
    fs::write(repo.join("src/app.py"), "def ok():\n    return 1\n").map_err(|e| e.to_string())?;
    run_git(&repo, &["add", "."])?;
    run_git(&repo, &["commit", "-q", "-m", "initial commit"])?;
    Ok((home, repo))
}

#[cfg(unix)]
fn write_probe_script(repo: &Path) -> Result<(), String> {
    fs::write(
        repo.join("scripts/probe.sh"),
        "#!/bin/sh\nenv\nprintf 'PROBE_PATH=%s\\n' \"$PATH\"\nexit 0\n",
    )
    .map_err(|e| e.to_string())?;
    make_script_executable(&repo.join("scripts/probe.sh"))
}

#[cfg(unix)]
fn make_world_writable_dir(base: &Path) -> Result<std::path::PathBuf, String> {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = base.join("world-writable");
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).map_err(|e| e.to_string())?;
    Ok(dir)
}

#[cfg(unix)]
#[test]
fn run_check_cleans_runtime_env_and_filters_unsafe_path() -> Result<(), String> {
    let (base_guard, base) = make_workspace_temp_dir("run-check-env-path")?;
    let (home, repo) = init_run_check_repo_outside_tmp(&base, &["./scripts/probe.sh"])?;
    write_probe_script(&repo)?;
    let repo_bin = repo.join("bin");
    fs::create_dir_all(&repo_bin).map_err(|e| e.to_string())?;
    let fake_ran = base.join("fake-git-ran");
    let fake_git = repo_bin.join("git");
    fs::write(
        &fake_git,
        format!("#!/bin/sh\nprintf x > '{}'\nexit 0\n", fake_ran.display()),
    )
    .map_err(|e| e.to_string())?;
    make_script_executable(&fake_git)?;
    let world_dir = make_world_writable_dir(&base)?;
    let link_to_tmp = base.join("link-to-tmp");
    std::os::unix::fs::symlink("/tmp", &link_to_tmp).map_err(|e| e.to_string())?;
    let path_value = format!(
        ".:relbin:/tmp:/var/tmp:/dev/shm:{}:{}:{}:/usr/bin:/bin",
        repo_bin.display(),
        world_dir.display(),
        link_to_tmp.display()
    );
    let marker = "HIJACK_SENTINEL";
    let mut extra_envs: Vec<(&str, &str)> = HIJACK_ENV_NAMES
        .iter()
        .map(|name| (*name, marker))
        .collect();
    extra_envs.push(("PATH", path_value.as_str()));

    let out = run_guard_cli(&["run-check"], &repo, Some(&home), &extra_envs)?;
    assert_eq!(
        out.code, 0,
        "run-check must succeed, stdout={:?} stderr={:?}",
        out.stdout, out.stderr
    );
    assert!(
        !out.stdout.contains(marker),
        "runtime-injected env must be removed, stdout={:?}",
        out.stdout
    );
    assert!(
        !fake_ran.exists(),
        "fingerprinting git must not come from unsafe PATH"
    );
    let probe_path = out
        .stdout
        .lines()
        .find_map(|line| line.strip_prefix("PROBE_PATH="))
        .ok_or("probe script must print filtered PATH")?;
    let forbidden = [
        repo_bin.as_path(),
        world_dir.as_path(),
        link_to_tmp.as_path(),
    ];
    assert_filtered_probe_path(probe_path, &forbidden);
    let env = make_env(Some(&home));
    assert!(
        verify_claude_receipt(&repo, &env).is_ok(),
        "receipt must match sanitized verify despite injected GIT_INDEX_FILE"
    );
    drop(base_guard);
    Ok(())
}

#[cfg(unix)]
#[test]
fn run_check_falls_back_to_minimal_safe_path_when_all_entries_filtered() -> Result<(), String> {
    let (base_guard, base) = make_workspace_temp_dir("run-check-path-fallback")?;
    let (home, repo) = init_run_check_repo_outside_tmp(&base, &["./scripts/probe.sh"])?;
    write_probe_script(&repo)?;
    let repo_bin = repo.join("bin");
    fs::create_dir_all(&repo_bin).map_err(|e| e.to_string())?;
    let path_value = format!(".:relbin:/tmp:/var/tmp:/dev/shm:{}", repo_bin.display());
    let out = run_guard_cli(
        &["run-check"],
        &repo,
        Some(&home),
        &[("PATH", path_value.as_str())],
    )?;
    assert_eq!(
        out.code, 0,
        "run-check must succeed, stdout={:?} stderr={:?}",
        out.stdout, out.stderr
    );
    let probe_path = out
        .stdout
        .lines()
        .find_map(|line| line.strip_prefix("PROBE_PATH="))
        .ok_or("probe script must print filtered PATH")?;
    assert_eq!(probe_path, "/usr/bin:/bin");
    drop(base_guard);
    Ok(())
}

#[cfg(unix)]
fn assert_filtered_probe_path(probe_path: &str, forbidden: &[&Path]) {
    assert!(!probe_path.is_empty(), "filtered PATH must not be empty");
    for entry in probe_path.split(':') {
        let path = Path::new(entry);
        assert!(
            !entry.is_empty(),
            "filtered PATH must not keep empty entries: {probe_path}"
        );
        assert!(
            path.is_absolute(),
            "filtered PATH must not keep relative entries: {probe_path}"
        );
        assert!(
            !path_is_under_unsafe_root(path),
            "filtered PATH must not keep unsafe-root entries: {probe_path}"
        );
        for forbidden_path in forbidden {
            assert_ne!(
                path, *forbidden_path,
                "filtered PATH must not keep forbidden entry: {probe_path}"
            );
        }
    }
    assert!(
        probe_path
            .split(':')
            .any(|e| e == "/usr/bin" || e == "/bin"),
        "filtered PATH should retain safe system dirs: {probe_path}"
    );
}

#[test]
fn matches_check_cmd_git_precommands_allow_readonly_and_reject_unsafe() -> Result<(), String> {
    let tmp = TempDir::new("check-cmd-git-pre")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).map_err(|e| e.to_string())?;
    fs::create_dir_all(&repo).map_err(|e| e.to_string())?;
    let env = make_env(Some(&home));
    let engine = interactive_engine(&env)?;
    let ctx = PathContext::new(&repo, None);
    let patterns: Vec<String> = Vec::new();

    assert!(matches_check_cmd(
        "git status && ./scripts/check.sh",
        &patterns,
        ctx,
        &engine
    ));
    for cmd in [
        "git checkout -- . && ./scripts/check.sh",
        "git diff --output=x && ./scripts/check.sh",
        "git -c core.pager=cat status && ./scripts/check.sh",
    ] {
        assert!(
            !matches_check_cmd(cmd, &patterns, ctx, &engine),
            "expected matches_check_cmd to reject: {cmd}"
        );
    }
    Ok(())
}
