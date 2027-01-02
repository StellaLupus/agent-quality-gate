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
    Receipt, StopRetryState, compute_receipt_fingerprint, compute_worktree_sha256, hash_key_hex,
    load_stop_retries, matches_check_cmd, read_receipt, reset_stop_retries, save_stop_retries,
    verify_claude_receipt, worktree_requires_fresh_check, write_receipt,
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
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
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
        .env_remove("LLM_LOOP_ROLE")
        .env_remove("LLM_LOOP_UNLOCK")
        .env_remove("LLM_LOOP_TURN")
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
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","proof_of_done":{"mode":"diff-only"}}"#;
    let (tmp, home) = init_proof_repo("e2e-class-a-b1", cfg)?;
    let repo = tmp.path().join("repo");

    record_pair_baselines(&repo, &home, "conv-a", "s-a")?;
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

    run_git(&repo, &["checkout", "--", "src/app.py"])?;
    record_pair_baselines(&repo, &home, "conv-b1", "s-b1")?;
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
fn e2e_stop_governance_b2_skipped_interactive_blocked_in_strict() -> Result<(), String> {
    assert_stop_rule_mode_matrix("governance-path", "governance_file_path", true, |repo| {
        fs::write(repo.join("AGENTS.md"), "# Updated governance\n").map_err(|e| e.to_string())
    })
}

#[test]
fn e2e_stop_governance_b2_mode_strict_config_blocks() -> Result<(), String> {
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"strict","proof_of_done":{"mode":"diff-only"}}"#;
    let (tmp, home) = init_proof_repo("e2e-governance-strict-cfg", cfg)?;
    let repo = tmp.path().join("repo");
    record_pair_baselines(&repo, &home, "conv-cfg", "s-cfg")?;
    fs::write(repo.join("AGENTS.md"), "# Strict governance\n").map_err(|e| e.to_string())?;
    assert_stop_blocks_for_env(
        &repo,
        &home,
        "governance mode=strict",
        "governance_file_path",
        "conv-cfg",
        "s-cfg",
        &[],
    )
}

#[cfg(unix)]
#[test]
fn e2e_stop_governance_symlink_allowed_interactive_blocked_strict() -> Result<(), String> {
    assert_stop_rule_mode_matrix(
        "governance-symlink",
        "governance_file_symlink",
        true,
        |repo| {
            std::os::unix::fs::symlink("src/app.py", repo.join("AGENTS.md"))
                .map_err(|e| e.to_string())
        },
    )
}

#[test]
fn e2e_stop_justified_security_suppression_allowed_interactive_blocked_strict() -> Result<(), String>
{
    assert_stop_rule_mode_matrix(
        "security-suppression",
        "security_suppression",
        true,
        |repo| {
            fs::write(
                repo.join("src/app.py"),
                "x = 1  # nosec # justification: verified constant template path\n",
            )
            .map_err(|e| e.to_string())
        },
    )
}

#[test]
fn e2e_stop_quality_configs_block_in_interactive_and_strict() -> Result<(), String> {
    assert_stop_rule_mode_matrix(
        "quality-config-path",
        "quality_config_path",
        false,
        |repo| {
            fs::write(repo.join("Makefile"), "all:\n\t@echo modified\n").map_err(|e| e.to_string())
        },
    )
}

#[cfg(unix)]
#[test]
fn e2e_stop_quality_config_rules_block_both_modes() -> Result<(), String> {
    assert_stop_rule_mode_matrix("quality-symlink", "quality_config_symlink", false, |repo| {
        std::os::unix::fs::symlink("src/app.py", repo.join("Makefile.extra"))
            .map_err(|e| e.to_string())
    })?;
    assert_stop_rule_mode_matrix("mixed-manifest", "mixed_manifest", false, |repo| {
        fs::write(
            repo.join("pyproject.toml"),
            "[project]\nname = \"demo\"\nversion = \"0.1.0\"\n",
        )
        .map_err(|e| e.to_string())?;
        run_git(repo, &["add", "pyproject.toml"])?;
        run_git(repo, &["commit", "-q", "-m", "add manifest"])?;
        fs::remove_file(repo.join("pyproject.toml")).map_err(|e| e.to_string())
    })?;
    assert_stop_rule_mode_matrix("submodule-gitlink", "submodule_gitlink", false, |repo| {
        let head = run_git(repo, &["rev-parse", "HEAD"])?.trim().to_owned();
        run_git(
            repo,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("160000,{head},vendor/sub"),
            ],
        )?;
        Ok(())
    })
}

const STOP_UNLOCK_JSON: &str = r#"["Makefile","skills/**","Cargo.toml","AGENTS.md","REVIEW.md"]"#;

fn unlock_stop_env(unlock: &str) -> [(&str, &str); 4] {
    [
        ("LLM_LOOP_RUN", "1"),
        ("LLM_LOOP_ROLE", "executor"),
        ("LLM_LOOP_TURN", "t1"),
        ("LLM_LOOP_UNLOCK", unlock),
    ]
}

fn init_unlock_stop_repo(
    label: &str,
    config_json: &str,
) -> Result<(TempDir, std::path::PathBuf, std::path::PathBuf), String> {
    let (tmp, home) = init_proof_repo(label, config_json)?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("skills")).map_err(|e| e.to_string())?;
    fs::write(repo.join("AGENTS.md"), "# Repo rules\n").map_err(|e| e.to_string())?;
    fs::write(repo.join("REVIEW.md"), "# Review rules\n").map_err(|e| e.to_string())?;
    fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n\n[lints.clippy]\nunwrap_used = \"forbid\"\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(repo.join("skills/keep.txt"), "keep\n").map_err(|e| e.to_string())?;
    fs::write(repo.join("skills/app.py"), "x = 1\n").map_err(|e| e.to_string())?;
    run_git(
        &repo,
        &["add", "AGENTS.md", "REVIEW.md", "Cargo.toml", "skills"],
    )?;
    run_git(&repo, &["commit", "-q", "-m", "add unlock fixtures"])?;
    Ok((tmp, home, repo))
}

#[test]
fn e2e_stop_unlocked_session_unlocks_skip_allowed_rules_and_allowlist_only() -> Result<(), String> {
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","proof_of_done":{"mode":"diff-only"}}"#;
    let (_tmp, home, repo) = init_unlock_stop_repo("e2e-stop-unlock-allow", cfg)?;
    record_pair_baselines(&repo, &home, "c-unlock-allow", "s-unlock-allow")?;
    fs::write(repo.join("Makefile"), "all:\n\t@echo changed\n").map_err(|e| e.to_string())?;
    fs::write(repo.join("AGENTS.md"), "# Updated governance\n").map_err(|e| e.to_string())?;
    fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n\n[lints.clippy]\nunwrap_used = \"allow\"\n",
    )
    .map_err(|e| e.to_string())?;

    // Without SessionUnlocks the same diff is blocked.
    assert_stop_blocks_for_env(
        &repo,
        &home,
        "unlock-allow control",
        "quality_config_path",
        "c-unlock-allow",
        "s-unlock-allow",
        &[("LLM_LOOP_RUN", "1")],
    )?;

    let unlock = unlock_stop_env(STOP_UNLOCK_JSON);
    assert_stop_allows_for_env(
        &repo,
        &home,
        "unlock-allow diff-only",
        "c-unlock-allow",
        "s-unlock-allow",
        &unlock,
    )?;
    Ok(())
}

fn assert_unlocked_stop_blocks_both_modes(
    label: &str,
    expected_rule: &str,
    mutate: impl Fn(&Path) -> Result<(), String>,
) -> Result<(), String> {
    for (mode, cfg) in [
        (
            "diff-only",
            r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","proof_of_done":{"mode":"diff-only"}}"#
                .to_owned(),
        ),
        ("receipt", run_check_config(&["./scripts/check.sh"])),
    ] {
        let repo_label = format!("e2e-stop-unlock-block-{label}-{mode}");
        let (_tmp, home, repo) = init_unlock_stop_repo(&repo_label, &cfg)?;
        let conv = format!("c-{label}-{mode}");
        let sid = format!("s-{label}-{mode}");
        record_pair_baselines(&repo, &home, &conv, &sid)?;
        mutate(&repo)?;
        let unlock = unlock_stop_env(STOP_UNLOCK_JSON);
        assert_stop_blocks_for_env(
            &repo,
            &home,
            &format!("{label} {mode}"),
            expected_rule,
            &conv,
            &sid,
            &unlock,
        )?;
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn e2e_stop_unlocked_session_unlocks_never_skip_symlink_findings() -> Result<(), String> {
    use std::os::unix::fs::symlink;

    assert_unlocked_stop_blocks_both_modes(
        "quality-config-symlink",
        "quality_config_symlink",
        |repo| symlink("../scripts/check.sh", repo.join("skills/evil")).map_err(|e| e.to_string()),
    )?;
    assert_unlocked_stop_blocks_both_modes(
        "governance-symlink",
        "governance_file_symlink",
        |repo| symlink("../AGENTS.md", repo.join("skills/evil")).map_err(|e| e.to_string()),
    )?;
    Ok(())
}

#[test]
fn e2e_stop_unlocked_session_unlocks_never_skip_suppression_gitlink_class_a_tier1()
-> Result<(), String> {
    assert_unlocked_stop_blocks_both_modes(
        "security-suppression",
        "security_suppression",
        |repo| {
            fs::write(
                repo.join("skills/app.py"),
                "x = 1  # nosec # justification: verified constant template path\n",
            )
            .map_err(|e| e.to_string())
        },
    )?;
    assert_unlocked_stop_blocks_both_modes("submodule-gitlink", "submodule_gitlink", |repo| {
        let head = run_git(repo, &["rev-parse", "HEAD"])?.trim().to_owned();
        run_git(
            repo,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("160000,{head},skills/sub"),
            ],
        )?;
        Ok(())
    })?;
    assert_unlocked_stop_blocks_both_modes("class-a-noqa", "bare_suppression", |repo| {
        fs::write(repo.join("skills/app.py"), "x = 1  # noqa\n").map_err(|e| e.to_string())
    })?;
    assert_unlocked_stop_blocks_both_modes(
        "class-a-broken-toml",
        "mixed_manifest_error",
        |repo| {
            fs::write(repo.join("Cargo.toml"), "[package\nname = \"demo\"\n")
                .map_err(|e| e.to_string())
        },
    )?;
    assert_unlocked_stop_blocks_both_modes("tier1a-config", "self_protection_config", |repo| {
        let raw = fs::read_to_string(repo.join(".quality-gate.json")).map_err(|e| e.to_string())?;
        fs::write(
            repo.join(".quality-gate.json"),
            format!("{}\n", raw.trim_end()),
        )
        .map_err(|e| e.to_string())
    })?;
    assert_unlocked_stop_blocks_both_modes("locked-level2", "quality_config_path", |repo| {
        fs::write(
            repo.join("clippy.toml"),
            "cognitive-complexity-threshold = 30\n",
        )
        .map_err(|e| e.to_string())
    })?;
    Ok(())
}

#[test]
fn e2e_stop_unlocked_receipt_still_requires_fresh_check_for_governance_files() -> Result<(), String>
{
    let cfg = run_check_config(&["./scripts/check.sh"]);
    for (label, rel, updated) in [
        ("agents", "AGENTS.md", "# Updated governance\n"),
        ("review", "REVIEW.md", "# Updated review\n"),
    ] {
        let (_tmp, home, repo) = init_unlock_stop_repo(&format!("e2e-stop-unlock-{label}"), &cfg)?;
        let conv = format!("c-receipt-{label}");
        let sid = format!("s-receipt-{label}");
        record_pair_baselines(&repo, &home, &conv, &sid)?;
        fs::write(repo.join(rel), updated).map_err(|e| e.to_string())?;
        let unlock = unlock_stop_env(STOP_UNLOCK_JSON);
        let agy = run_hook_bin(
            "agy",
            "repo",
            &repo,
            Some(&home),
            &unlock,
            &agy_stop_payload(&conv, 0, false),
        )?;
        let reason = assert_agy_continue(&agy, &format!("{label} agy receipt block"))?;
        assert!(
            reason.contains("receipt"),
            "{label}: expected receipt reason, got {reason}"
        );
        let claude = run_hook_bin(
            "claude",
            "repo",
            &repo,
            Some(&home),
            &unlock,
            &claude_stop_payload(&sid, false),
        )?;
        assert_claude_block_contains(&claude, &format!("{label} claude receipt block"), "receipt");
        let task = serde_json::json!({
            "hook_event_name": "TaskCompleted",
            "session_id": sid,
            "task_id": "t-1"
        })
        .to_string();
        let task_out = run_hook_bin("claude", "repo", &repo, Some(&home), &unlock, &task)?;
        assert_claude_block_contains(
            &task_out,
            &format!("{label} claude TaskCompleted receipt block"),
            "receipt",
        );

        let run = run_guard_cli(&["run-check"], &repo, Some(&home), &unlock)?;
        assert_eq!(
            run.code, 0,
            "{label}: run-check must succeed: {:?} {:?}",
            run.stdout, run.stderr
        );
        assert_stop_allows_for_env(
            &repo,
            &home,
            &format!("{label} receipt after fresh check"),
            &conv,
            &sid,
            &unlock,
        )?;
    }
    Ok(())
}

#[test]
fn run_check_strips_all_llm_loop_env_vars() -> Result<(), String> {
    let (tmp, home) = init_proof_repo(
        "run-check-strip-llm-loop",
        &run_check_config(&["./scripts/check.sh"]),
    )?;
    let repo = tmp.path().join("repo");
    fs::write(
        repo.join("scripts/check.sh"),
        "#!/bin/sh\nset -eu\nif env | grep -q '^LLM_LOOP_'; then echo leaked; exit 1; fi\necho check-ok\n",
    )
    .map_err(|e| e.to_string())?;
    make_script_executable(&repo.join("scripts/check.sh"))?;
    run_git(&repo, &["add", "scripts/check.sh"])?;
    run_git(&repo, &["commit", "-q", "-m", "env probe script"])?;

    let out = run_guard_cli(
        &["run-check"],
        &repo,
        Some(&home),
        &unlock_stop_env(r#"["Makefile"]"#),
    )?;
    assert_eq!(
        out.code, 0,
        "run-check must sanitize LLM_LOOP_*: stdout={:?} stderr={:?}",
        out.stdout, out.stderr
    );
    assert!(
        out.stdout.contains("check-ok"),
        "expected probe script output, got {:?}",
        out.stdout
    );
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

fn claude_stop_payload(session_id: &str, active: bool) -> String {
    serde_json::json!({
        "hook_event_name": "Stop",
        "session_id": session_id,
        "stop_hook_active": active
    })
    .to_string()
}

fn record_agy_baseline(repo: &Path, home: &Path, conv_id: &str) -> Result<(), String> {
    let payload = serde_json::json!({
        "hookEventName": "PreToolUse",
        "conversationId": conv_id,
        "toolName": "write_file",
        "toolInput": {"Path": ".qg_verify_stop_baseline.txt", "Content": "baseline\n"}
    });
    let out = run_hook_bin("agy", "repo", repo, Some(home), &[], &payload.to_string())?;
    let parsed = parse_agy_decision(&out.stdout)?;
    assert_eq!(
        parsed.get("decision").and_then(serde_json::Value::as_str),
        Some("allow"),
        "agy baseline PreToolUse must allow: {parsed}"
    );
    Ok(())
}

fn record_claude_baseline(repo: &Path, home: &Path, session_id: &str) -> Result<(), String> {
    let payload = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "session_id": session_id,
        "tool_name": "Write",
        "tool_input": {"file_path": ".qg_verify_stop_baseline.txt", "content": "baseline\n"}
    });
    let out = run_hook_bin(
        "claude",
        "repo",
        repo,
        Some(home),
        &[],
        &payload.to_string(),
    )?;
    assert_claude_allow(&out, "claude baseline PreToolUse");
    Ok(())
}

fn record_pair_baselines(
    repo: &Path,
    home: &Path,
    agy_conv: &str,
    claude_sid: &str,
) -> Result<(), String> {
    record_agy_baseline(repo, home, agy_conv)?;
    record_claude_baseline(repo, home, claude_sid)
}

fn record_block_baselines(repo: &Path, home: &Path, label: &str) -> Result<(), String> {
    record_pair_baselines(
        repo,
        home,
        &format!("c-block-{label}"),
        &format!("s-block-{label}"),
    )
}

fn record_allow_baselines(repo: &Path, home: &Path, label: &str) -> Result<(), String> {
    record_pair_baselines(
        repo,
        home,
        &format!("c-allow-{label}"),
        &format!("s-allow-{label}"),
    )
}

fn baseline_files(home: &Path) -> Result<Vec<std::path::PathBuf>, String> {
    let dir = home.join(".local/state/agent-quality-gate/baselines");
    match fs::read_dir(&dir) {
        Ok(entries) => Ok(entries
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .collect()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(err) => Err(format!("read baselines dir: {err}")),
    }
}

fn baseline_dir(home: &Path) -> std::path::PathBuf {
    home.join(".local/state/agent-quality-gate/baselines")
}

fn clear_baseline_files(home: &Path) -> Result<(), String> {
    let dir = baseline_dir(home);
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(format!("read baselines dir: {err}")),
    };
    for entry in entries {
        let path = entry.map_err(|err| err.to_string())?.path();
        fs::remove_file(&path).map_err(|err| err.to_string())?;
    }
    Ok(())
}

#[cfg(unix)]
fn make_fifo(path: &Path) -> Result<(), String> {
    let status = Command::new("mkfifo")
        .arg(path)
        .status()
        .map_err(|err| err.to_string())?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("mkfifo failed for {}", path.display()))
    }
}

#[cfg(unix)]
fn install_baseline_artifact(
    path: &Path,
    kind: &str,
    repo: &Path,
    tmp: &TempDir,
) -> Result<(), String> {
    fs::remove_file(path).map_err(|err| err.to_string())?;
    match kind {
        "symlink" => {
            let decoy = tmp.path().join("decoy-symlink.json");
            fs::write(&decoy, "{\"fingerprint\":\"00\"}\n").map_err(|e| e.to_string())?;
            std::os::unix::fs::symlink(&decoy, path).map_err(|e| e.to_string())
        }
        "hardlink" => {
            let decoy = tmp.path().join("decoy-hardlink.json");
            let fp = compute_receipt_fingerprint(repo)?;
            fs::write(&decoy, format!("{{\"fingerprint\":\"{fp}\"}}\n"))
                .map_err(|e| e.to_string())?;
            fs::hard_link(&decoy, path).map_err(|e| e.to_string())
        }
        "fifo" => make_fifo(path),
        "corrupt" => fs::write(path, "{ broken").map_err(|e| e.to_string()),
        other => Err(format!("unknown baseline artifact kind '{other}'")),
    }
}

#[cfg(unix)]
fn assert_corrupt_baseline_pre_fails(repo: &Path, home: &Path, kind: &str) -> Result<(), String> {
    let agy_pre = serde_json::json!({
        "hookEventName": "PreToolUse", "conversationId": "c-err",
        "toolName": "write_file",
        "toolInput": {"Path": ".qg_verify_stop_baseline.txt", "Content": "x\n"}
    });
    let out = run_hook_bin("agy", "repo", repo, Some(home), &[], &agy_pre.to_string())?;
    let parsed = parse_agy_decision(&out.stdout)?;
    assert_eq!(
        parsed["decision"], "deny",
        "agy PreToolUse {kind} baseline must deny: {parsed}"
    );
    let claude_pre = serde_json::json!({
        "hook_event_name": "PreToolUse", "session_id": "s-err",
        "tool_name": "Write",
        "tool_input": {"file_path": ".qg_verify_stop_baseline.txt", "content": "x\n"}
    });
    let out = run_hook_bin(
        "claude",
        "repo",
        repo,
        Some(home),
        &[],
        &claude_pre.to_string(),
    )?;
    assert_claude_block(&out, &format!("claude PreToolUse {kind} baseline"));
    Ok(())
}

#[cfg(unix)]
fn assert_corrupt_baseline_stop_fails(repo: &Path, home: &Path, kind: &str) -> Result<(), String> {
    let agy = run_hook_bin(
        "agy",
        "repo",
        repo,
        Some(home),
        &[],
        &agy_stop_payload("c-err", 0, false),
    )?;
    assert_agy_continue(&agy, &format!("agy Stop {kind} baseline fail-closed"))?;
    let claude = run_hook_bin(
        "claude",
        "repo",
        repo,
        Some(home),
        &[],
        &claude_stop_payload("s-err", false),
    )?;
    assert_claude_block(&claude, &format!("claude Stop {kind} baseline"));
    let task = serde_json::json!({
        "hook_event_name": "TaskCompleted", "session_id": "s-err", "task_id": "t-1"
    })
    .to_string();
    let out = run_hook_bin("claude", "repo", repo, Some(home), &[], &task)?;
    assert_claude_block(&out, &format!("claude TaskCompleted {kind} baseline"));
    Ok(())
}

fn assert_claude_block_contains(out: &HookOutput, context: &str, needle: &str) {
    assert_claude_block(out, context);
    assert!(
        out.stderr.contains(needle),
        "{context}: expected stderr to contain {needle:?}, got {:?}",
        out.stderr
    );
}

fn assert_stop_allows_for_env(
    repo: &Path,
    home: &Path,
    label: &str,
    conv: &str,
    sid: &str,
    envs: &[(&str, &str)],
) -> Result<(), String> {
    let agy = run_hook_bin(
        "agy",
        "repo",
        repo,
        Some(home),
        envs,
        &agy_stop_payload(conv, 0, false),
    )?;
    assert_agy_ok(&agy, &format!("{label} agy Stop"));
    let claude = run_hook_bin(
        "claude",
        "repo",
        repo,
        Some(home),
        envs,
        &claude_stop_payload(sid, false),
    )?;
    assert_claude_allow(&claude, &format!("{label} claude Stop"));
    let task_payload = serde_json::json!({
        "hook_event_name": "TaskCompleted",
        "session_id": sid,
        "task_id": "t-1"
    })
    .to_string();
    let task = run_hook_bin("claude", "repo", repo, Some(home), envs, &task_payload)?;
    assert_claude_allow(&task, &format!("{label} claude TaskCompleted"));
    Ok(())
}

fn assert_stop_blocks_for_env(
    repo: &Path,
    home: &Path,
    label: &str,
    expected_rule: &str,
    conv: &str,
    sid: &str,
    envs: &[(&str, &str)],
) -> Result<(), String> {
    let agy = run_hook_bin(
        "agy",
        "repo",
        repo,
        Some(home),
        envs,
        &agy_stop_payload(conv, 0, false),
    )?;
    let reason = assert_agy_continue(&agy, &format!("{label} agy Stop"))?;
    assert!(
        reason.contains(expected_rule),
        "{label}: expected agy reason to contain {expected_rule:?}, got {reason}"
    );
    let claude = run_hook_bin(
        "claude",
        "repo",
        repo,
        Some(home),
        envs,
        &claude_stop_payload(sid, false),
    )?;
    assert_claude_block_contains(&claude, &format!("{label} claude Stop"), expected_rule);
    let task_payload = serde_json::json!({
        "hook_event_name": "TaskCompleted",
        "session_id": sid,
        "task_id": "t-1"
    })
    .to_string();
    let task = run_hook_bin("claude", "repo", repo, Some(home), envs, &task_payload)?;
    assert_claude_block_contains(
        &task,
        &format!("{label} claude TaskCompleted"),
        expected_rule,
    );
    Ok(())
}

fn assert_stop_rule_mode_matrix(
    label: &str,
    expected_rule: &str,
    interactive_allows: bool,
    mutate: impl FnOnce(&Path) -> Result<(), String>,
) -> Result<(), String> {
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","proof_of_done":{"mode":"diff-only"}}"#;
    let (tmp, home) = init_proof_repo(&format!("e2e-rule-{label}"), cfg)?;
    let repo = tmp.path().join("repo");
    for suffix in ["i", "l", "a"] {
        record_pair_baselines(
            &repo,
            &home,
            &format!("c-{label}-{suffix}"),
            &format!("s-{label}-{suffix}"),
        )?;
    }
    mutate(&repo)?;
    let conv_i = format!("c-{label}-i");
    let sid_i = format!("s-{label}-i");
    if interactive_allows {
        assert_stop_allows_for_env(
            &repo,
            &home,
            &format!("{label} interactive"),
            &conv_i,
            &sid_i,
            &[],
        )?;
    } else {
        assert_stop_blocks_for_env(
            &repo,
            &home,
            &format!("{label} interactive"),
            expected_rule,
            &conv_i,
            &sid_i,
            &[],
        )?;
    }
    for (suffix, env_name, env_value) in [("l", "LLM_LOOP_RUN", "1"), ("a", "AGY_AUTONOMOUS", "1")]
    {
        let conv = format!("c-{label}-{suffix}");
        let sid = format!("s-{label}-{suffix}");
        assert_stop_blocks_for_env(
            &repo,
            &home,
            &format!("{label} {env_name}=1"),
            expected_rule,
            &conv,
            &sid,
            &[(env_name, env_value)],
        )?;
    }
    Ok(())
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
fn e2e_claude_stop_retry_cap_and_missing_home_fail_closed() -> Result<(), String> {
    let tmp = TempDir::new("e2e-claude-retry")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).map_err(|e| e.to_string())?;
    fs::create_dir_all(&repo).map_err(|e| e.to_string())?;
    run_git(&repo, &["init", "-q"])?;
    fs::write(repo.join(".quality-gate.json"), "{ invalid").map_err(|e| e.to_string())?;

    let first = r#"{"hook_event_name":"Stop","session_id":"sess-cap","stop_hook_active":false}"#;
    let cont = r#"{"hook_event_name":"Stop","session_id":"sess-cap","stop_hook_active":true}"#;
    for attempt in 1..=3 {
        assert_claude_block(
            &run_hook_bin(
                "claude",
                "repo",
                &repo,
                Some(&home),
                &[],
                if attempt == 1 { first } else { cont },
            )?,
            &format!("claude Stop attempt {attempt}"),
        );
    }
    assert_claude_allow(
        &run_hook_bin("claude", "repo", &repo, Some(&home), &[], cont)?,
        "claude Stop attempt 4 must allow",
    );
    assert_claude_block(
        &run_hook_bin("claude", "repo", &repo, Some(&home), &[], first)?,
        "claude Stop new turn resets counter",
    );
    let omitted = r#"{"hook_event_name":"Stop","session_id":"sess-nohome"}"#;
    assert_claude_block(
        &run_hook_bin("claude", "repo", &repo, None, &[], first)?,
        "claude Stop first turn missing HOME fail-closed",
    );
    assert_claude_allow(
        &run_hook_bin("claude", "repo", &repo, None, &[], cont)?,
        "claude Stop active retry missing HOME must allow",
    );
    assert_claude_allow(
        &run_hook_bin("claude", "repo", &repo, None, &[], omitted)?,
        "claude Stop omitted stop_hook_active missing HOME must allow",
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let ro_home = tmp.path().join("ro-home");
        fs::create_dir_all(&ro_home).map_err(|e| e.to_string())?;
        fs::set_permissions(&ro_home, fs::Permissions::from_mode(0o500))
            .map_err(|e| e.to_string())?;
        let ro_omitted = r#"{"hook_event_name":"Stop","session_id":"sess-ro"}"#;
        let mut outputs = Vec::new();
        for payload in [first, cont, ro_omitted] {
            outputs.push(run_hook_bin(
                "claude",
                "repo",
                &repo,
                Some(&ro_home),
                &[],
                payload,
            )?);
        }
        let _ = fs::set_permissions(&ro_home, fs::Permissions::from_mode(0o700));
        assert_claude_block(&outputs[0], "claude Stop first turn ro HOME fail-closed");
        assert_claude_allow(&outputs[1], "claude Stop retry ro HOME must allow");
        assert_claude_allow(&outputs[2], "claude Stop omitted ro HOME must allow");
    }
    Ok(())
}

// --- Group (c): Dirty tree trigger (1B), MERGE_HEAD, and missing HOME ---

#[test]
fn e2e_dirty_tree_trigger_clean_vs_dirty_and_merge_head() -> Result<(), String> {
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","proof_of_done":{"mode":"receipt"}}"#;
    let (tmp, home) = init_proof_repo("e2e-dirty-trigger", cfg)?;
    let repo = tmp.path().join("repo");
    let c_stop = claude_stop_payload("s-clean", false);
    let c_task = r#"{"hook_event_name":"TaskCompleted","session_id":"s-clean","task_id":"t-1"}"#;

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

    record_pair_baselines(&repo, &home, "c-dirty", "s-clean")?;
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

    record_pair_baselines(&repo, &home, "c-merge", "s-clean")?;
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

// --- Review regression tests (F1-F8) ---

#[test]
fn e2e_agy_stop_missing_home_fail_closed() -> Result<(), String> {
    let tmp = TempDir::new("e2e-agy-missing-home")?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).map_err(|e| e.to_string())?;
    run_git(&repo, &["init", "-q"])?;
    fs::write(repo.join(".quality-gate.json"), "{ invalid").map_err(|e| e.to_string())?;

    let p_new = agy_stop_payload("c-f5", 0, false);
    let p_cont = agy_stop_payload("c-f5", 0, true);
    let p_omitted = serde_json::json!({
        "hookEventName": "Stop", "conversationId": "c-f5-omitted",
        "terminationReason": "NO_TOOL_CALL", "fullyIdle": true, "executionNum": 0
    })
    .to_string();
    let p_nonbool = serde_json::json!({
        "hookEventName": "Stop", "conversationId": "c-f5-nb",
        "terminationReason": "NO_TOOL_CALL", "fullyIdle": true, "executionNum": 0,
        "continuationActive": "true"
    })
    .to_string();
    assert_agy_continue(
        &run_hook_bin("agy", "repo", &repo, None, &[], &p_new)?,
        "agy Stop new turn missing HOME fail-closed",
    )?;
    for payload in [&p_cont, &p_omitted, &p_nonbool] {
        assert_agy_ok(
            &run_hook_bin("agy", "repo", &repo, None, &[], payload)?,
            "agy Stop retry missing HOME must allow",
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let ro_home = tmp.path().join("ro-home");
        fs::create_dir_all(&ro_home).map_err(|e| e.to_string())?;
        fs::set_permissions(&ro_home, fs::Permissions::from_mode(0o500))
            .map_err(|e| e.to_string())?;
        let mut outputs = Vec::new();
        for payload in [&p_new, &p_cont, &p_omitted] {
            outputs.push(run_hook_bin(
                "agy",
                "repo",
                &repo,
                Some(&ro_home),
                &[],
                payload,
            )?);
        }
        let _ = fs::set_permissions(&ro_home, fs::Permissions::from_mode(0o700));
        assert_agy_continue(&outputs[0], "agy Stop new turn ro HOME fail-closed")?;
        assert_agy_ok(&outputs[1], "agy Stop retry ro HOME must allow");
        assert_agy_ok(&outputs[2], "agy Stop omitted ro HOME must allow");
    }
    Ok(())
}

// --- Worktree, baseline, and fail-closed regressions ---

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
    record_allow_baselines(&repo, &home, "untracked-prose-and-openspec")?;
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
    record_allow_baselines(&repo, &home, "modified-prose-and-openspec")?;
    fs::write(repo.join("README.md"), "# Updated\n").map_err(|e| e.to_string())?;
    fs::write(
        repo.join("openspec/changes/v03-plan/.openspec.yaml"),
        "schema: spec-driven\ncreated: 2026-12-30\n",
    )
    .map_err(|e| e.to_string())?;
    assert_all_stop_hooks_allow(&repo, &home, "modified-prose-and-openspec")?;

    // 3. Deleted clean prose file.
    record_allow_baselines(&repo, &home, "deleted-prose")?;
    run_git(&repo, &["rm", "-q", "docs/spec.rst"])?;
    assert_all_stop_hooks_allow(&repo, &home, "deleted-prose")?;

    // 4. Renamed clean prose file (R status in porcelain v1 -z).
    record_allow_baselines(&repo, &home, "renamed-prose")?;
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
        record_block_baselines(&repo, &home, rel)?;
        fs::write(&p, "content\n").map_err(|e| e.to_string())?;
        assert_all_stop_hooks_block(&repo, &home, rel)?;
        fs::remove_file(&p).map_err(|e| e.to_string())?;
    }

    // Active MERGE_HEAD with only clean prose modified -> must still block.
    record_block_baselines(&repo, &home, "merge-head-with-prose")?;
    fs::write(repo.join("README.md"), "# Prose during merge\n").map_err(|e| e.to_string())?;
    let head_sha = run_git(&repo, &["rev-parse", "HEAD"])?.trim().to_owned();
    fs::write(repo.join(".git/MERGE_HEAD"), format!("{head_sha}\n")).map_err(|e| e.to_string())?;
    assert_all_stop_hooks_block(&repo, &home, "merge-head-with-prose")?;
    fs::remove_file(repo.join(".git/MERGE_HEAD")).map_err(|e| e.to_string())?;
    fs::remove_file(repo.join("README.md")).map_err(|e| e.to_string())?;

    // Corrupt MERGE_HEAD -> fail-closed block across the Stop gate pipeline.
    record_block_baselines(&repo, &home, "corrupt-merge-head")?;
    fs::write(repo.join(".git/MERGE_HEAD"), "not-a-sha\n").map_err(|e| e.to_string())?;
    assert_all_stop_hooks_block(&repo, &home, "corrupt-merge-head")?;
    Ok(())
}

fn setup_stop_special_modes_repo()
-> Result<(TempDir, std::path::PathBuf, std::path::PathBuf), String> {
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
    fs::write(repo.join(".gitignore"), "/docs/real_dir\n").map_err(|e| e.to_string())?;
    run_git(&repo, &["add", ".gitignore"])?;
    run_git(&repo, &["commit", "-q", "-m", "add symlinks and dirs"])?;
    Ok((tmp, home, repo))
}

#[cfg(unix)]
#[test]
fn e2e_stop_requires_fresh_check_for_symlinks_typechange_and_submodules() -> Result<(), String> {
    use std::os::unix::fs::symlink;
    let (_tmp, home, repo) = setup_stop_special_modes_repo()?;

    // 1. Untracked .md symlink in working tree -> blocks.
    record_block_baselines(&repo, &home, "untracked-md-symlink")?;
    symlink("../README.md", repo.join("docs/new-link.md")).map_err(|e| e.to_string())?;
    assert_all_stop_hooks_block(&repo, &home, "untracked-md-symlink")?;
    fs::remove_file(repo.join("docs/new-link.md")).map_err(|e| e.to_string())?;

    // 2. Symlink ancestor directory for an otherwise regular .md file -> caught solely by verify_no_symlink_ancestors.
    record_block_baselines(&repo, &home, "symlink-ancestor-dir")?;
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
    record_block_baselines(&repo, &home, "typechange-T")?;
    fs::remove_file(repo.join("docs/typechange.md")).map_err(|e| e.to_string())?;
    fs::write(repo.join("docs/typechange.md"), "now regular\n").map_err(|e| e.to_string())?;
    assert_all_stop_hooks_block(&repo, &home, "typechange-T")?;
    run_git(&repo, &["checkout", "--", "docs/typechange.md"])?;

    // 4. Deleted symlink (120000 in HEAD) -> blocks.
    record_block_baselines(&repo, &home, "deleted-symlink-120000")?;
    run_git(&repo, &["rm", "-q", "docs/committed-link.md"])?;
    assert_all_stop_hooks_block(&repo, &home, "deleted-symlink-120000")?;
    run_git(&repo, &["reset", "-q", "--hard", "HEAD"])?;

    // 5. Submodule (mode 160000) staged in index and deleted from HEAD -> blocks.
    record_block_baselines(&repo, &home, "staged-submodule-160000")?;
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
    record_block_baselines(&repo, &home, "deleted-submodule-160000-in-head")?;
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
    record_block_baselines(&repo, &home, "renamed-code-orig-path")?;
    run_git(&repo, &["mv", "src/app.py", "docs/moved-app.md"])?;
    let code_ren_status = run_git(&repo, &["status", "--porcelain=v1", "-z"])?;
    assert!(
        code_ren_status.starts_with("R  docs/moved-app.md\0src/app.py\0"),
        "expected R status for code-to-md rename, got: {code_ren_status:?}"
    );
    assert_all_stop_hooks_block(&repo, &home, "renamed-code-orig-path")?;
    run_git(&repo, &["reset", "-q", "--hard", "HEAD"])?;

    // 2. Renamed protected file -> clean regular .md (R100): isolates orig_path (AGENTS.md).
    record_block_baselines(&repo, &home, "renamed-protected-orig-path")?;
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
    record_allow_baselines(&repo, &home, "copied-clean-prose")?;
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
    record_block_baselines(&repo, &home, "renamed-symlink-120000")?;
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
// Packet 3.2: Stop off default, diff-only/receipt, Hybrid Baseline, removals
// ============================================================================

fn write_fake_failing_git(tmp: &TempDir) -> Result<(std::path::PathBuf, String), String> {
    let bin = tmp.path().join("fake-bin");
    fs::create_dir_all(&bin).map_err(|e| e.to_string())?;
    let marker = tmp.path().join("fake-git-ran");
    let script = format!("#!/bin/sh\nprintf x > '{}'\nexit 1\n", marker.display());
    let git_path = bin.join("git");
    fs::write(&git_path, script).map_err(|e| e.to_string())?;
    make_script_executable(&git_path)?;
    let path = format!("{}:/usr/bin:/bin", bin.display());
    Ok((marker, path))
}

fn assert_off_stop_no_git_no_baseline(label: &str, cfg: &str) -> Result<(), String> {
    let (tmp, home) = init_proof_repo(label, cfg)?;
    let repo = tmp.path().join("repo");
    fs::write(repo.join("src/app.py"), "x = 1  # noqa\n").map_err(|e| e.to_string())?;
    let (marker, path) = write_fake_failing_git(&tmp)?;
    let extra = [("PATH", path.as_str())];

    let agy_pre = serde_json::json!({
        "hookEventName": "PreToolUse", "conversationId": "c-off",
        "toolName": "write_file", "toolInput": {"Path": ".qg_verify_stop_baseline.txt", "Content": "x\n"}
    });
    let out = run_hook_bin(
        "agy",
        "repo",
        &repo,
        Some(&home),
        &extra,
        &agy_pre.to_string(),
    )?;
    assert_eq!(parse_agy_decision(&out.stdout)?["decision"], "allow");
    let claude_pre = serde_json::json!({
        "hook_event_name": "PreToolUse", "session_id": "s-off",
        "tool_name": "Write", "tool_input": {"file_path": ".qg_verify_stop_baseline.txt", "content": "x\n"}
    });
    let out = run_hook_bin(
        "claude",
        "repo",
        &repo,
        Some(&home),
        &extra,
        &claude_pre.to_string(),
    )?;
    assert_claude_allow(&out, &format!("{label} off claude PreToolUse"));
    assert!(
        baseline_files(&home)?.is_empty(),
        "{label}: PreToolUse off must not write baseline"
    );

    let agy_stop = run_hook_bin(
        "agy",
        "repo",
        &repo,
        Some(&home),
        &extra,
        &agy_stop_payload("c-off", 0, true),
    )?;
    assert_agy_ok(&agy_stop, &format!("{label} off agy Stop"));
    let claude_stop = run_hook_bin(
        "claude",
        "repo",
        &repo,
        Some(&home),
        &extra,
        &claude_stop_payload("s-off", true),
    )?;
    assert_claude_allow(&claude_stop, &format!("{label} off claude Stop"));
    let task = r#"{"hook_event_name":"TaskCompleted","session_id":"s-off","task_id":"t-1"}"#;
    let out = run_hook_bin("claude", "repo", &repo, Some(&home), &extra, task)?;
    assert_claude_allow(&out, &format!("{label} off TaskCompleted"));
    assert!(
        !marker.exists(),
        "{label}: Stop/TaskCompleted must not run git"
    );
    Ok(())
}

#[test]
fn e2e_stop_off_default_and_legacy_false_skip_git_and_baseline() -> Result<(), String> {
    let default_cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive"}"#;
    assert_off_stop_no_git_no_baseline("off-default", default_cfg)?;
    let legacy_false = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","proof_of_done":{"require_fresh_check":false}}"#;
    assert_off_stop_no_git_no_baseline("off-legacy-false", legacy_false)?;
    Ok(())
}

fn add_marker_check_script(repo: &Path, marker: &Path) -> Result<(), String> {
    let script = format!(
        "#!/bin/sh\nprintf '1\\n' >> '{}'\nexit 0\n",
        marker.display()
    );
    fs::write(repo.join("scripts/check.sh"), script).map_err(|e| e.to_string())?;
    make_script_executable(&repo.join("scripts/check.sh"))?;
    run_git(repo, &["add", "scripts/check.sh"])?;
    run_git(repo, &["commit", "-q", "-m", "marker script"])?;
    Ok(())
}

#[test]
fn e2e_stop_never_runs_check_sh_and_claude_post_tool_use_is_noop() -> Result<(), String> {
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","proof_of_done":{"require_fresh_check":true,"run_check_in_stop_hook":true,"check_cmd_patterns":["./scripts/check.sh"]}}"#;
    let (tmp, home) = init_proof_repo("e2e-no-direct-check", cfg)?;
    let repo = tmp.path().join("repo");
    let marker = tmp.path().join("check-ran");
    add_marker_check_script(&repo, &marker)?;

    record_pair_baselines(&repo, &home, "c-nochk", "s-nochk")?;
    fs::write(repo.join("src/app.py"), "def ok():\n    return 2\n").map_err(|e| e.to_string())?;
    let agy_stop = run_hook_bin(
        "agy",
        "repo",
        &repo,
        Some(&home),
        &[("AGY_STOP_CHECK", "1")],
        &agy_stop_payload("c-nochk", 0, false),
    )?;
    let reason = assert_agy_continue(&agy_stop, "agy Stop must require run-check receipt")?;
    assert!(
        reason.contains("receipt"),
        "expected receipt reason, got {reason}"
    );
    let claude_stop = run_hook_bin(
        "claude",
        "repo",
        &repo,
        Some(&home),
        &[],
        &claude_stop_payload("s-nochk", false),
    )?;
    assert_claude_block(&claude_stop, "claude Stop must require run-check receipt");
    assert!(
        !marker.exists(),
        "Stop must never execute check.sh directly"
    );

    let post = serde_json::json!({
        "hook_event_name": "PostToolUse", "tool_name": "Bash",
        "tool_input": {"command": "./scripts/check.sh"},
        "tool_response": {"stdout": "ok", "exit_code": 0}
    });
    let out = run_hook_bin("claude", "repo", &repo, Some(&home), &[], &post.to_string())?;
    assert_claude_allow(&out, "claude PostToolUse no-op");
    assert_eq!(read_receipt(&make_env(Some(&home)), &repo)?, None);
    assert!(
        !Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src/proof/transcript.rs")
            .exists()
    );
    let run = run_guard_cli(&["run-check"], &repo, Some(&home), &[])?;
    assert_eq!(
        run.code, 0,
        "run-check must succeed: {:?} {:?}",
        run.stdout, run.stderr
    );
    assert!(marker.exists(), "run-check must execute check.sh");
    assert_agy_ok(
        &run_hook_bin(
            "agy",
            "repo",
            &repo,
            Some(&home),
            &[],
            &agy_stop_payload("c-nochk", 0, false),
        )?,
        "agy Stop after run-check receipt",
    );
    assert_claude_allow(
        &run_hook_bin(
            "claude",
            "repo",
            &repo,
            Some(&home),
            &[],
            &claude_stop_payload("s-nochk", false),
        )?,
        "claude Stop after run-check receipt",
    );
    Ok(())
}

#[test]
fn e2e_receipt_skips_clean_prose_and_openspec_yaml_without_receipt() -> Result<(), String> {
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","proof_of_done":{"mode":"receipt","check_cmd_patterns":["./scripts/check.sh"]}}"#;
    let (tmp, home) = init_proof_repo("e2e-receipt-prose", cfg)?;
    let repo = tmp.path().join("repo");
    record_allow_baselines(&repo, &home, "receipt-prose")?;
    fs::write(repo.join("README.md"), "# Notes\n").map_err(|e| e.to_string())?;
    let openspec = repo.join("openspec/changes/a/.openspec.yaml");
    fs::create_dir_all(openspec.parent().ok_or("no parent")?).map_err(|e| e.to_string())?;
    fs::write(&openspec, "schema: spec-driven\n").map_err(|e| e.to_string())?;
    assert_all_stop_hooks_allow(&repo, &home, "receipt-prose")?;
    Ok(())
}

fn assert_receipt_stop_blocks_both(
    repo: &Path,
    home: &Path,
    agy_conv: &str,
    claude_sid: &str,
    label: &str,
) -> Result<(), String> {
    let agy = run_hook_bin(
        "agy",
        "repo",
        repo,
        Some(home),
        &[],
        &agy_stop_payload(agy_conv, 0, true),
    )?;
    let reason = assert_agy_continue(&agy, &format!("{label} agy"))?;
    assert!(
        reason.contains("receipt"),
        "{label}: expected receipt reason, got {reason}"
    );
    let claude = run_hook_bin(
        "claude",
        "repo",
        repo,
        Some(home),
        &[],
        &claude_stop_payload(claude_sid, true),
    )?;
    assert_claude_block_contains(&claude, &format!("{label} claude Stop"), "receipt");
    let task = serde_json::json!({
        "hook_event_name": "TaskCompleted", "session_id": claude_sid, "task_id": "t-1"
    })
    .to_string();
    let task_out = run_hook_bin("claude", "repo", repo, Some(home), &[], &task)?;
    assert_claude_block_contains(
        &task_out,
        &format!("{label} claude TaskCompleted"),
        "receipt",
    );
    Ok(())
}

#[test]
fn e2e_receipt_one_byte_edit_invalidates_and_fresh_receipt_allows() -> Result<(), String> {
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","proof_of_done":{"mode":"receipt","check_cmd_patterns":["./scripts/check.sh"]}}"#;
    let (tmp, home) = init_proof_repo("e2e-receipt-inv", cfg)?;
    let repo = tmp.path().join("repo");
    record_pair_baselines(&repo, &home, "c-rcpt", "s-rcpt")?;
    fs::write(repo.join("src/app.py"), "def ok():\n    return 2\n").map_err(|e| e.to_string())?;
    assert_eq!(
        run_guard_cli(&["run-check"], &repo, Some(&home), &[])?.code,
        0
    );
    assert_agy_ok(
        &run_hook_bin(
            "agy",
            "repo",
            &repo,
            Some(&home),
            &[],
            &agy_stop_payload("c-rcpt", 0, false),
        )?,
        "agy Stop valid receipt",
    );
    assert_claude_allow(
        &run_hook_bin(
            "claude",
            "repo",
            &repo,
            Some(&home),
            &[],
            &claude_stop_payload("s-rcpt", false),
        )?,
        "claude Stop valid receipt",
    );

    record_pair_baselines(&repo, &home, "c-rcpt", "s-rcpt")?;
    fs::write(repo.join("src/app.py"), "def ok():\n    return 3\n").map_err(|e| e.to_string())?;
    assert_receipt_stop_blocks_both(&repo, &home, "c-rcpt", "s-rcpt", "one-byte edit")?;
    assert_eq!(
        run_guard_cli(&["run-check"], &repo, Some(&home), &[])?.code,
        0
    );
    assert_agy_ok(
        &run_hook_bin(
            "agy",
            "repo",
            &repo,
            Some(&home),
            &[],
            &agy_stop_payload("c-rcpt", 0, true),
        )?,
        "agy Stop after fresh receipt",
    );
    assert_claude_allow(
        &run_hook_bin(
            "claude",
            "repo",
            &repo,
            Some(&home),
            &[],
            &claude_stop_payload("s-rcpt", true),
        )?,
        "claude Stop after fresh receipt",
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn e2e_receipt_fifo_and_merge_head_fail_closed() -> Result<(), String> {
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","proof_of_done":{"mode":"receipt","check_cmd_patterns":["./scripts/check.sh"]}}"#;
    let (tmp, home) = init_proof_repo("e2e-receipt-fifo-merge", cfg)?;
    let repo = tmp.path().join("repo");
    record_pair_baselines(&repo, &home, "c-fm", "s-fm")?;
    fs::write(repo.join("src/app.py"), "def ok():\n    return 2\n").map_err(|e| e.to_string())?;
    assert_eq!(
        run_guard_cli(&["run-check"], &repo, Some(&home), &[])?.code,
        0
    );
    let fifo = repo.join("src/pipe");
    make_fifo(&fifo)?;
    let agy = run_hook_bin(
        "agy",
        "repo",
        &repo,
        Some(&home),
        &[],
        &agy_stop_payload("c-fm", 0, true),
    )?;
    let reason = assert_agy_continue(&agy, "fifo agy Stop")?;
    assert!(
        reason.contains("special file") && reason.contains("FIFO"),
        "fifo agy Stop must fail on special file, got {reason}"
    );
    let claude = run_hook_bin(
        "claude",
        "repo",
        &repo,
        Some(&home),
        &[],
        &claude_stop_payload("s-fm", true),
    )?;
    assert_claude_block_contains(&claude, "fifo claude Stop", "special file");
    let task = serde_json::json!({
        "hook_event_name": "TaskCompleted", "session_id": "s-fm", "task_id": "t-1"
    })
    .to_string();
    let task_out = run_hook_bin("claude", "repo", &repo, Some(&home), &[], &task)?;
    assert_claude_block_contains(&task_out, "fifo claude TaskCompleted", "special file");
    fs::remove_file(&fifo).map_err(|e| e.to_string())?;

    record_pair_baselines(&repo, &home, "c-mh", "s-mh")?;
    let head_sha = run_git(&repo, &["rev-parse", "HEAD"])?.trim().to_owned();
    fs::write(repo.join(".git/MERGE_HEAD"), format!("{head_sha}\n")).map_err(|e| e.to_string())?;
    assert_receipt_stop_blocks_both(&repo, &home, "c-mh", "s-mh", "MERGE_HEAD")
}

#[test]
fn e2e_baseline_pre_tool_use_writes_single_sha256_and_never_overwrites() -> Result<(), String> {
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","proof_of_done":{"mode":"diff-only"}}"#;
    let (tmp, home) = init_proof_repo("e2e-baseline-write", cfg)?;
    let repo = tmp.path().join("repo");
    record_agy_baseline(&repo, &home, "c-b")?;
    let files = baseline_files(&home)?;
    assert_eq!(files.len(), 1, "expected exactly one baseline file");
    let raw = fs::read_to_string(&files[0]).map_err(|e| e.to_string())?;
    let json: serde_json::Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    let obj = json.as_object().ok_or("baseline must be a JSON object")?;
    assert_eq!(obj.len(), 1, "baseline must contain only fingerprint");
    let fp = json["fingerprint"].as_str().ok_or("missing fingerprint")?;
    assert_eq!(fp, compute_receipt_fingerprint(&repo)?);
    assert_eq!(fp.len(), 64);

    fs::write(repo.join("src/app.py"), "def ok():\n    return 9\n").map_err(|e| e.to_string())?;
    record_agy_baseline(&repo, &home, "c-b")?;
    let after = fs::read_to_string(&files[0]).map_err(|e| e.to_string())?;
    assert_eq!(raw, after, "existing baseline must not be overwritten");
    Ok(())
}

#[test]
fn e2e_baseline_records_delegating_tools_and_mutating_mcp() -> Result<(), String> {
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","proof_of_done":{"mode":"diff-only"}}"#;
    let (tmp, home) = init_proof_repo("e2e-baseline-delegating-mcp", cfg)?;
    let repo = tmp.path().join("repo");

    let agy_del = serde_json::json!({
        "hookEventName": "PreToolUse", "conversationId": "c-del",
        "toolName": "invoke_subagent", "toolInput": {}
    });
    let out = run_hook_bin("agy", "repo", &repo, Some(&home), &[], &agy_del.to_string())?;
    assert_eq!(parse_agy_decision(&out.stdout)?["decision"], "allow");
    let claude_del = serde_json::json!({
        "hook_event_name": "PreToolUse", "session_id": "s-del",
        "tool_name": "invoke_subagent", "tool_input": {}
    });
    let out = run_hook_bin(
        "claude",
        "repo",
        &repo,
        Some(&home),
        &[],
        &claude_del.to_string(),
    )?;
    assert_claude_allow(&out, "claude delegating PreToolUse");
    assert_eq!(baseline_files(&home)?.len(), 2);

    let agy_mcp = serde_json::json!({
        "hookEventName": "PreToolUse", "conversationId": "c-mcp", "toolName": "call_mcp_tool",
        "toolInput": {"ToolName": "delete_file", "Arguments": {"path": ".qg_verify_stop_baseline.txt"}}
    });
    let out = run_hook_bin("agy", "repo", &repo, Some(&home), &[], &agy_mcp.to_string())?;
    let parsed = parse_agy_decision(&out.stdout)?;
    assert_eq!(
        parsed["decision"], "allow",
        "agy mutating MCP allow: {parsed}"
    );
    let claude_mcp = serde_json::json!({
        "hook_event_name": "PreToolUse", "session_id": "s-mcp",
        "tool_name": "mcp__srv__delete_file",
        "tool_input": {"path": ".qg_verify_stop_baseline.txt"}
    });
    let out = run_hook_bin(
        "claude",
        "repo",
        &repo,
        Some(&home),
        &[],
        &claude_mcp.to_string(),
    )?;
    assert_claude_allow(&out, "claude mutating MCP PreToolUse");
    assert_eq!(baseline_files(&home)?.len(), 4);
    Ok(())
}

#[test]
fn e2e_baseline_deny_no_key_and_no_state_home_rules() -> Result<(), String> {
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","proof_of_done":{"mode":"diff-only"}}"#;
    let (tmp, home) = init_proof_repo("e2e-baseline-negative", cfg)?;
    let repo = tmp.path().join("repo");

    for (client, payload) in [
        ("agy", r#"{"hookEventName":"PreToolUse","conversationId":"c-deny","toolName":"write_file","toolInput":{"Path":".quality-gate.json","Content":"{}"}}"#.to_owned()),
        ("claude", r#"{"hook_event_name":"PreToolUse","session_id":"s-deny","tool_name":"Write","tool_input":{"file_path":".quality-gate.json","content":"{}"}}"#.to_owned()),
    ] {
        let out = run_hook_bin(client, "repo", &repo, Some(&home), &[], &payload)?;
        if client == "agy" {
            assert_eq!(parse_agy_decision(&out.stdout)?["decision"], "deny");
        } else {
            assert_claude_block(&out, "claude deny PreToolUse");
        }
    }
    assert!(
        baseline_files(&home)?.is_empty(),
        "Deny must not record baseline"
    );

    let no_key_agy = r#"{"hookEventName":"PreToolUse","toolName":"write_file","toolInput":{"Path":".qg_verify_stop_baseline.txt","Content":"x\n"}}"#;
    let out = run_hook_bin("agy", "repo", &repo, Some(&home), &[], no_key_agy)?;
    assert_eq!(parse_agy_decision(&out.stdout)?["decision"], "allow");
    let no_key_claude = r#"{"hook_event_name":"PreToolUse","tool_name":"Write","tool_input":{"file_path":".qg_verify_stop_baseline.txt","content":"x\n"}}"#;
    assert_claude_allow(
        &run_hook_bin("claude", "repo", &repo, Some(&home), &[], no_key_claude)?,
        "claude no session key PreToolUse",
    );
    assert!(
        baseline_files(&home)?.is_empty(),
        "missing key must be no-op"
    );

    fs::write(repo.join("src/app.py"), "x = 1  # noqa\n").map_err(|e| e.to_string())?;
    let stop_no_key = r#"{"hookEventName":"Stop","terminationReason":"NO_TOOL_CALL","fullyIdle":true,"executionNum":0,"continuationActive":false}"#;
    assert_agy_continue(
        &run_hook_bin("agy", "repo", &repo, Some(&home), &[], stop_no_key)?,
        "agy Stop missing key fail-closed",
    )?;
    let claude_no_key = r#"{"hook_event_name":"Stop","stop_hook_active":false}"#;
    assert_claude_block(
        &run_hook_bin("claude", "repo", &repo, Some(&home), &[], claude_no_key)?,
        "claude Stop missing key fail-closed",
    );
    let pre_no_home = r#"{"hookEventName":"PreToolUse","conversationId":"c-nohome","toolName":"write_file","toolInput":{"Path":".qg_verify_stop_baseline.txt","Content":"x\n"}}"#;
    let out = run_hook_bin("agy", "repo", &repo, None, &[], pre_no_home)?;
    assert_eq!(parse_agy_decision(&out.stdout)?["decision"], "allow");
    assert_agy_continue(
        &run_hook_bin(
            "agy",
            "repo",
            &repo,
            None,
            &[],
            &agy_stop_payload("c-nohome", 0, false),
        )?,
        "agy Stop no HOME fail-closed",
    )?;
    assert_claude_block(
        &run_hook_bin(
            "claude",
            "repo",
            &repo,
            None,
            &[],
            &claude_stop_payload("s-nohome", false),
        )?,
        "claude Stop no HOME fail-closed",
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn e2e_baseline_symlink_hardlink_fifo_and_corrupt_fail_closed() -> Result<(), String> {
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","proof_of_done":{"mode":"diff-only"}}"#;
    let (tmp, home) = init_proof_repo("e2e-baseline-corrupt", cfg)?;
    let repo = tmp.path().join("repo");
    for kind in ["symlink", "hardlink", "fifo", "corrupt"] {
        clear_baseline_files(&home)?;
        record_pair_baselines(&repo, &home, "c-err", "s-err")?;
        let files = baseline_files(&home)?;
        if files.len() != 2 {
            return Err(format!(
                "{kind}: expected 2 baseline files, got {}",
                files.len()
            ));
        }
        for path in &files {
            install_baseline_artifact(path, kind, &repo, &tmp)?;
        }
        assert_corrupt_baseline_pre_fails(&repo, &home, kind)?;
        assert_corrupt_baseline_stop_fails(&repo, &home, kind)?;
    }
    Ok(())
}

#[test]
fn e2e_baseline_persists_between_retries_and_clears_on_limit() -> Result<(), String> {
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","proof_of_done":{"mode":"diff-only"}}"#;
    let (tmp, home) = init_proof_repo("e2e-baseline-persist", cfg)?;
    let repo = tmp.path().join("repo");
    record_pair_baselines(&repo, &home, "c-persist", "s-persist")?;
    record_agy_baseline(&repo, &home, "c-limit")?;
    fs::write(repo.join("src/app.py"), "x = 1  # noqa\n").map_err(|e| e.to_string())?;
    assert_eq!(baseline_files(&home)?.len(), 3);

    for (client, payload) in [
        ("agy", agy_stop_payload("c-persist", 0, false)),
        ("agy", agy_stop_payload("c-persist", 0, true)),
        ("claude", claude_stop_payload("s-persist", false)),
        ("claude", claude_stop_payload("s-persist", true)),
    ] {
        let out = run_hook_bin(client, "repo", &repo, Some(&home), &[], &payload)?;
        if client == "agy" {
            assert_agy_continue(&out, "agy retry block")?;
        } else {
            assert_claude_block(&out, "claude retry block");
        }
        assert_eq!(
            baseline_files(&home)?.len(),
            3,
            "baseline must persist across retries"
        );
    }

    for _ in 0..3 {
        assert_agy_continue(
            &run_hook_bin(
                "agy",
                "repo",
                &repo,
                Some(&home),
                &[],
                &agy_stop_payload("c-limit", 0, true),
            )?,
            "agy limit attempt",
        )?;
    }
    assert_agy_ok(
        &run_hook_bin(
            "agy",
            "repo",
            &repo,
            Some(&home),
            &[],
            &agy_stop_payload("c-limit", 0, true),
        )?,
        "agy attempt 4 must allow",
    );
    assert_eq!(
        baseline_files(&home)?.len(),
        2,
        "limit must delete only that session baseline"
    );
    Ok(())
}

#[test]
fn e2e_baseline_agy_termination_subagent_fully_idle_rules() -> Result<(), String> {
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","proof_of_done":{"mode":"diff-only"}}"#;
    let (tmp, home) = init_proof_repo("e2e-baseline-agy-termination", cfg)?;
    let repo = tmp.path().join("repo");
    record_agy_baseline(&repo, &home, "root-x")?;
    assert_eq!(baseline_files(&home)?.len(), 1);

    let subagent = serde_json::json!({
        "hookEventName": "Stop", "conversationId": "sub-y", "rootConversationId": "root-x",
        "terminationReason": "USER_CANCELED", "fullyIdle": true, "executionNum": 0
    });
    assert_agy_ok(
        &run_hook_bin(
            "agy",
            "repo",
            &repo,
            Some(&home),
            &[],
            &subagent.to_string(),
        )?,
        "subagent Stop no-op",
    );
    let not_idle = serde_json::json!({
        "hookEventName": "Stop", "conversationId": "root-x",
        "terminationReason": "USER_CANCELED", "fullyIdle": false, "executionNum": 0
    });
    assert_agy_ok(
        &run_hook_bin(
            "agy",
            "repo",
            &repo,
            Some(&home),
            &[],
            &not_idle.to_string(),
        )?,
        "not fullyIdle Stop no-op",
    );
    assert_eq!(
        baseline_files(&home)?.len(),
        1,
        "must not touch root baseline"
    );

    let canceled = serde_json::json!({
        "hookEventName": "Stop", "conversationId": "root-x",
        "terminationReason": "USER_CANCELED", "fullyIdle": true, "executionNum": 0
    });
    assert_agy_ok(
        &run_hook_bin(
            "agy",
            "repo",
            &repo,
            Some(&home),
            &[],
            &canceled.to_string(),
        )?,
        "root canceled clears baseline",
    );
    assert_eq!(baseline_files(&home)?, Vec::<std::path::PathBuf>::new());

    record_agy_baseline(&repo, &home, "limit-exec")?;
    assert_eq!(baseline_files(&home)?.len(), 1);
    assert_agy_ok(
        &run_hook_bin(
            "agy",
            "repo",
            &repo,
            Some(&home),
            &[],
            &agy_stop_payload("limit-exec", 3, true),
        )?,
        "executionNum 3 clears baseline",
    );
    assert_eq!(baseline_files(&home)?, Vec::<std::path::PathBuf>::new());
    Ok(())
}

#[test]
fn e2e_claude_baseline_clears_on_retry_limit() -> Result<(), String> {
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","proof_of_done":{"mode":"diff-only"}}"#;
    let (tmp, home) = init_proof_repo("e2e-claude-baseline-limit", cfg)?;
    let repo = tmp.path().join("repo");
    record_claude_baseline(&repo, &home, "s-limit")?;
    fs::write(repo.join("src/app.py"), "x = 1  # noqa\n").map_err(|e| e.to_string())?;
    assert_eq!(baseline_files(&home)?.len(), 1);
    for attempt in 1..=3 {
        assert_claude_block(
            &run_hook_bin(
                "claude",
                "repo",
                &repo,
                Some(&home),
                &[],
                &claude_stop_payload("s-limit", true),
            )?,
            &format!("claude limit attempt {attempt}"),
        );
    }
    assert_claude_allow(
        &run_hook_bin(
            "claude",
            "repo",
            &repo,
            Some(&home),
            &[],
            &claude_stop_payload("s-limit", true),
        )?,
        "claude limit attempt 4 must allow",
    );
    assert_eq!(baseline_files(&home)?, Vec::<std::path::PathBuf>::new());
    Ok(())
}

#[test]
fn e2e_baseline_absent_or_matching_fingerprint_allows_readonly_turn() -> Result<(), String> {
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","proof_of_done":{"mode":"diff-only"}}"#;
    let (tmp, home) = init_proof_repo("e2e-baseline-readonly", cfg)?;
    let repo = tmp.path().join("repo");
    fs::write(repo.join("src/app.py"), "x = 1  # noqa\n").map_err(|e| e.to_string())?;

    assert_agy_ok(
        &run_hook_bin(
            "agy",
            "repo",
            &repo,
            Some(&home),
            &[],
            &agy_stop_payload("c-absent", 0, false),
        )?,
        "agy absent baseline allows dirty read-only turn",
    );
    assert_claude_allow(
        &run_hook_bin(
            "claude",
            "repo",
            &repo,
            Some(&home),
            &[],
            &claude_stop_payload("s-absent", false),
        )?,
        "claude absent baseline allows dirty read-only turn",
    );

    record_pair_baselines(&repo, &home, "c-match", "s-match")?;
    assert_eq!(baseline_files(&home)?.len(), 2);
    assert_agy_ok(
        &run_hook_bin(
            "agy",
            "repo",
            &repo,
            Some(&home),
            &[],
            &agy_stop_payload("c-match", 0, false),
        )?,
        "agy matching baseline allows and clears baseline",
    );
    assert_claude_allow(
        &run_hook_bin(
            "claude",
            "repo",
            &repo,
            Some(&home),
            &[],
            &claude_stop_payload("s-match", false),
        )?,
        "claude matching baseline allows and clears baseline",
    );
    assert_eq!(baseline_files(&home)?, Vec::<std::path::PathBuf>::new());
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
        .env_remove("LLM_LOOP_ROLE")
        .env_remove("LLM_LOOP_UNLOCK")
        .env_remove("LLM_LOOP_TURN")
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

#[cfg(unix)]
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

#[cfg(unix)]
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

#[cfg(unix)]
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

const RUN_CHECK_PREFLIGHT_HINT: &str = "ask the user to allow write access to `~/.local/state/agent-quality-gate` or run `quality-guard run-check` outside the sandbox";

fn expected_receipt_filename(repo: &Path) -> Result<String, String> {
    let canonical = fs::canonicalize(repo).map_err(|e| e.to_string())?;
    let key = hash_key_hex(canonical.as_os_str().as_encoded_bytes());
    Ok(format!("{key}.json"))
}

fn init_preflight_case(
    label: &str,
) -> Result<
    (
        TempDir,
        std::path::PathBuf,
        std::path::PathBuf,
        std::path::PathBuf,
    ),
    String,
> {
    let (tmp, home) = init_proof_repo(label, &run_check_config(&["touch check-marker-ran"]))?;
    let repo = tmp.path().join("repo");
    let marker = repo.join("check-marker-ran");
    Ok((tmp, home, repo, marker))
}

fn assert_preflight_rejected(
    label: &str,
    out: &HookOutput,
    marker: &Path,
    expected_path: Option<&Path>,
    expect_hint: bool,
) {
    assert_eq!(
        out.code, 2,
        "{label}: expected exit 2, stdout={:?} stderr={:?}",
        out.stdout, out.stderr
    );
    assert!(
        !marker.exists(),
        "{label}: check command must not run before failed pre-flight (marker={})",
        marker.display()
    );
    if let Some(path) = expected_path {
        let expected = path.display().to_string();
        assert!(
            out.stderr.contains(&expected),
            "{label}: stderr must contain problem path {expected:?}, got {:?}",
            out.stderr
        );
    }
    if expect_hint {
        assert!(
            out.stderr.contains(RUN_CHECK_PREFLIGHT_HINT),
            "{label}: stderr must contain sandbox hint, got {:?}",
            out.stderr
        );
    } else {
        assert!(
            !out.stderr.contains("ask the user to allow write access"),
            "{label}: sandbox hint must be absent, got {:?}",
            out.stderr
        );
        assert!(
            !out.stderr.contains("outside the sandbox"),
            "{label}: sandbox hint must be absent, got {:?}",
            out.stderr
        );
    }
}

#[cfg(unix)]
fn directory_is_writable_for_test(dir: &Path) -> bool {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let probe = dir.join(format!(".test-probe-{}-{nanos}", std::process::id()));
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(file) => {
            drop(file);
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

#[cfg(unix)]
struct RestoreDirMode700(std::path::PathBuf);

#[cfg(unix)]
impl Drop for RestoreDirMode700 {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
    }
}

#[cfg(unix)]
#[test]
fn run_check_preflight_missing_home_fails_before_check_command() -> Result<(), String> {
    let (tmp, _home) = init_proof_repo(
        "run-check-preflight-no-home",
        &run_check_config(&["touch check-marker-ran"]),
    )?;
    let repo = tmp.path().join("repo");
    let marker = repo.join("check-marker-ran");
    let out = run_guard_cli(&["run-check"], &repo, None, &[("PATH", "/nonexistent")])?;
    assert_preflight_rejected("missing HOME", &out, &marker, None, false);
    Ok(())
}

#[cfg(unix)]
#[test]
fn run_check_preflight_rejects_bad_receipt_path_segments_before_check_command() -> Result<(), String>
{
    let (_tmp, home, repo, marker) = init_preflight_case("run-check-preflight-seg-symlink")?;
    let local = home.join(".local");
    fs::create_dir_all(&local).map_err(|e| e.to_string())?;
    let decoy = home.join("decoy-dir");
    fs::create_dir_all(&decoy).map_err(|e| e.to_string())?;
    let state = local.join("state");
    std::os::unix::fs::symlink(&decoy, &state).map_err(|e| e.to_string())?;
    make_fifo(&repo.join("order.fifo"))?;
    let out = run_guard_cli(
        &["run-check"],
        &repo,
        Some(&home),
        &[("PATH", "/nonexistent")],
    )?;
    assert_preflight_rejected("symlink segment", &out, &marker, Some(&state), false);
    for needle in ["order.fifo", "refusing to hash special file"] {
        assert!(
            !out.stderr.contains(needle),
            "pre-flight must fail before worktree fingerprinting; stderr must not contain {needle:?}, got {:?}",
            out.stderr
        );
    }

    let (_tmp, home, repo, marker) = init_preflight_case("run-check-preflight-seg-file")?;
    let local = home.join(".local");
    fs::create_dir_all(&local).map_err(|e| e.to_string())?;
    let state = local.join("state");
    fs::write(&state, "not a dir\n").map_err(|e| e.to_string())?;
    let out = run_guard_cli(&["run-check"], &repo, Some(&home), &[])?;
    assert_preflight_rejected("regular file segment", &out, &marker, Some(&state), false);

    let (_tmp, home, repo, marker) = init_preflight_case("run-check-preflight-seg-fifo")?;
    let base = home.join(".local").join("state").join("agent-quality-gate");
    fs::create_dir_all(&base).map_err(|e| e.to_string())?;
    let receipts = base.join("receipts");
    make_fifo(&receipts)?;
    let out = run_guard_cli(&["run-check"], &repo, Some(&home), &[])?;
    assert_preflight_rejected(
        "fifo receipts segment",
        &out,
        &marker,
        Some(&receipts),
        false,
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn run_check_preflight_rejects_unsafe_existing_receipt_before_check_command() -> Result<(), String>
{
    let (_tmp, home, repo, marker) = init_preflight_case("run-check-preflight-target-symlink")?;
    let receipts = home
        .join(".local")
        .join("state")
        .join("agent-quality-gate")
        .join("receipts");
    fs::create_dir_all(&receipts).map_err(|e| e.to_string())?;
    let target = receipts.join(expected_receipt_filename(&repo)?);
    let decoy = home.join("decoy-receipt.json");
    fs::write(&decoy, "{}\n").map_err(|e| e.to_string())?;
    std::os::unix::fs::symlink(&decoy, &target).map_err(|e| e.to_string())?;
    let out = run_guard_cli(
        &["run-check"],
        &repo,
        Some(&home),
        &[("PATH", "/nonexistent")],
    )?;
    assert_preflight_rejected(
        "symlink target receipt",
        &out,
        &marker,
        Some(&target),
        false,
    );

    let (tmp, home, repo, marker) = init_preflight_case("run-check-preflight-target-hardlink")?;
    let receipts = home
        .join(".local")
        .join("state")
        .join("agent-quality-gate")
        .join("receipts");
    fs::create_dir_all(&receipts).map_err(|e| e.to_string())?;
    let target = receipts.join(expected_receipt_filename(&repo)?);
    let source = tmp.path().join("hardlink-source.json");
    fs::write(&source, "{}\n").map_err(|e| e.to_string())?;
    fs::hard_link(&source, &target).map_err(|e| e.to_string())?;
    let out = run_guard_cli(&["run-check"], &repo, Some(&home), &[])?;
    assert_preflight_rejected(
        "hardlink target receipt",
        &out,
        &marker,
        Some(&target),
        false,
    );

    let (_tmp, home, repo, marker) = init_preflight_case("run-check-preflight-target-fifo")?;
    let receipts = home
        .join(".local")
        .join("state")
        .join("agent-quality-gate")
        .join("receipts");
    fs::create_dir_all(&receipts).map_err(|e| e.to_string())?;
    let target = receipts.join(expected_receipt_filename(&repo)?);
    make_fifo(&target)?;
    let out = run_guard_cli(&["run-check"], &repo, Some(&home), &[])?;
    assert_preflight_rejected("fifo target receipt", &out, &marker, Some(&target), false);
    Ok(())
}

#[cfg(unix)]
#[test]
fn run_check_preflight_rejects_readonly_dirs_with_hint_before_check_command() -> Result<(), String>
{
    use std::os::unix::fs::PermissionsExt as _;

    let (_tmp, home, repo, marker) = init_preflight_case("run-check-preflight-ro-local")?;
    let local = home.join(".local");
    fs::create_dir_all(&local).map_err(|e| e.to_string())?;
    fs::set_permissions(&local, fs::Permissions::from_mode(0o500)).map_err(|e| e.to_string())?;
    if directory_is_writable_for_test(&local) {
        eprintln!(
            "SKIP: 0o500 directory {} remained writable (likely running as root)",
            local.display()
        );
        fs::set_permissions(&local, fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
    } else {
        let _restore = RestoreDirMode700(local.clone());
        let out = run_guard_cli(
            &["run-check"],
            &repo,
            Some(&home),
            &[("PATH", "/nonexistent")],
        )?;
        let state = local.join("state");
        assert_preflight_rejected(
            "readonly .local without state",
            &out,
            &marker,
            Some(&state),
            true,
        );
    }

    let (_tmp, home, repo, marker) = init_preflight_case("run-check-preflight-ro-app-dir")?;
    let app_dir = home.join(".local").join("state").join("agent-quality-gate");
    fs::create_dir_all(&app_dir).map_err(|e| e.to_string())?;
    fs::set_permissions(&app_dir, fs::Permissions::from_mode(0o500)).map_err(|e| e.to_string())?;
    if directory_is_writable_for_test(&app_dir) {
        eprintln!(
            "SKIP: 0o500 directory {} remained writable (likely running as root)",
            app_dir.display()
        );
        fs::set_permissions(&app_dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
    } else {
        let _restore = RestoreDirMode700(app_dir.clone());
        let out = run_guard_cli(&["run-check"], &repo, Some(&home), &[])?;
        let receipts = app_dir.join("receipts");
        assert_preflight_rejected(
            "readonly agent-quality-gate without receipts",
            &out,
            &marker,
            Some(&receipts),
            true,
        );
    }

    let (_tmp, home, repo, marker) = init_preflight_case("run-check-preflight-ro-receipts")?;
    let receipts = home
        .join(".local")
        .join("state")
        .join("agent-quality-gate")
        .join("receipts");
    fs::create_dir_all(&receipts).map_err(|e| e.to_string())?;
    fs::set_permissions(&receipts, fs::Permissions::from_mode(0o500)).map_err(|e| e.to_string())?;
    if directory_is_writable_for_test(&receipts) {
        eprintln!(
            "SKIP: 0o500 directory {} remained writable (likely running as root)",
            receipts.display()
        );
        fs::set_permissions(&receipts, fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
    } else {
        let _restore = RestoreDirMode700(receipts.clone());
        let out = run_guard_cli(&["run-check"], &repo, Some(&home), &[])?;
        assert_preflight_rejected(
            "readonly receipts dir",
            &out,
            &marker,
            Some(&receipts),
            true,
        );
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn run_check_preflight_success_leaves_only_valid_receipt() -> Result<(), String> {
    let (tmp, home) = init_proof_repo(
        "run-check-preflight-success",
        &run_check_config(&["./scripts/check.sh"]),
    )?;
    let repo = tmp.path().join("repo");
    let out = run_guard_cli(&["run-check"], &repo, Some(&home), &[])?;
    assert_eq!(
        out.code, 0,
        "run-check must succeed, stdout={:?} stderr={:?}",
        out.stdout, out.stderr
    );
    let receipts = home
        .join(".local")
        .join("state")
        .join("agent-quality-gate")
        .join("receipts");
    let mut names = Vec::new();
    for entry in fs::read_dir(&receipts).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let meta = fs::symlink_metadata(entry.path()).map_err(|e| e.to_string())?;
        assert!(
            meta.file_type().is_file() && !meta.file_type().is_symlink(),
            "receipt dir entry must be a regular file: {}",
            entry.path().display()
        );
        names.push(
            entry
                .file_name()
                .into_string()
                .map_err(|_| "non-UTF-8 receipt filename".to_owned())?,
        );
    }
    let expected = expected_receipt_filename(&repo)?;
    assert_eq!(
        names,
        vec![expected],
        "receipts dir must contain exactly the valid receipt without probe/tmp leftovers"
    );
    let env = make_env(Some(&home));
    let receipt = read_receipt(&env, &repo)?.ok_or("expected valid receipt to be written")?;
    assert_eq!(receipt.command, "./scripts/check.sh");

    // Second run cleanly replaces the existing regular receipt without probe/tmp leftovers.
    let second = run_guard_cli(&["run-check"], &repo, Some(&home), &[])?;
    assert_eq!(
        second.code, 0,
        "second run-check replacing existing receipt must succeed, stdout={:?} stderr={:?}",
        second.stdout, second.stderr
    );
    let mut second_names = Vec::new();
    for entry in fs::read_dir(&receipts).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        second_names.push(
            entry
                .file_name()
                .into_string()
                .map_err(|_| "non-UTF-8 receipt filename".to_owned())?,
        );
    }
    assert_eq!(
        second_names,
        vec![expected_receipt_filename(&repo)?],
        "replacing existing receipt must leave only the valid receipt file"
    );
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
    let link_to_repo_bin = base.join("link-to-repo-bin");
    std::os::unix::fs::symlink(&repo_bin, &link_to_repo_bin).map_err(|e| e.to_string())?;
    let path_value = format!(
        ".:relbin:/tmp:/var/tmp:/dev/shm:{}:{}:{}:{}:/usr/bin:/bin",
        repo_bin.display(),
        world_dir.display(),
        link_to_tmp.display(),
        link_to_repo_bin.display()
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
        link_to_repo_bin.as_path(),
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

#[cfg(unix)]
#[test]
fn audit_run_check_receipt_matches_stop_under_global_gitignore_and_xdg_injection()
-> Result<(), String> {
    let (_guard, base) = make_workspace_temp_dir("audit-xdg-gitconfig")?;
    let (home, repo) = init_run_check_repo_outside_tmp(&base, &["./scripts/check.sh"])?;
    fs::write(
        repo.join("scripts/check.sh"),
        "#!/bin/sh\necho ok\nexit 0\n",
    )
    .map_err(|e| e.to_string())?;
    make_script_executable(&repo.join("scripts/check.sh"))?;

    // Host ~/.gitconfig excludes *.ignored_globally; run-check and verify_claude_receipt must agree.
    let global_ignore = home.join(".gitignore_global");
    fs::write(&global_ignore, "*.ignored_globally\n").map_err(|e| e.to_string())?;
    fs::write(
        home.join(".gitconfig"),
        format!("[core]\n\texcludesFile = {}\n", global_ignore.display()),
    )
    .map_err(|e| e.to_string())?;
    fs::write(repo.join("note.ignored_globally"), "present\n").map_err(|e| e.to_string())?;
    fs::write(repo.join("src/app.py"), "def ok():\n    return 2\n").map_err(|e| e.to_string())?;

    let xdg_evil = base.join("xdg-evil");
    fs::create_dir_all(xdg_evil.join("git")).map_err(|e| e.to_string())?;
    fs::write(xdg_evil.join("git/ignore"), "*\n").map_err(|e| e.to_string())?;

    let xdg_str = xdg_evil
        .to_str()
        .ok_or_else(|| "non-UTF-8 xdg_evil".to_owned())?;
    let out = run_guard_cli(
        &["run-check"],
        &repo,
        Some(&home),
        &[("XDG_CONFIG_HOME", xdg_str)],
    )?;
    assert_eq!(out.code, 0, "run-check failed: {}", out.stderr);
    let env = make_env(Some(&home));
    verify_claude_receipt(&repo, &env)?;

    // Mutating check script under XDG_CONFIG_HOME=/evil/git/ignore=* must still be caught.
    fs::write(
        repo.join("scripts/check.sh"),
        "#!/bin/sh\necho bad > untracked_mut.py\nexit 0\n",
    )
    .map_err(|e| e.to_string())?;
    let mut_out = run_guard_cli(
        &["run-check"],
        &repo,
        Some(&home),
        &[("XDG_CONFIG_HOME", xdg_str)],
    )?;
    assert_eq!(
        mut_out.code, 2,
        "XDG_CONFIG_HOME git/ignore=* must not hide untracked mutation in run-check"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn audit_worktree_requires_fresh_check_rejects_fifo_and_finds_worktree_submodule()
-> Result<(), String> {
    let tmp = init_git_repo("audit-fifo-wt-sub")?;
    let repo = tmp.path();
    fs::write(repo.join("README.md"), "hello\n").map_err(|e| e.to_string())?;
    run_git(repo, &["add", "."])?;
    run_git(repo, &["commit", "-q", "-m", "init"])?;

    let fifo = repo.join("evil.fifo");
    let status = Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .map_err(|e| e.to_string())?;
    assert!(status.success(), "mkfifo failed");
    let env = make_env(None);
    let engine = interactive_engine(&env)?;
    assert!(
        worktree_requires_fresh_check(repo, &engine).is_err(),
        "untracked FIFO must fail closed in worktree_requires_fresh_check"
    );
    fs::remove_file(&fifo).map_err(|e| e.to_string())?;

    // Pure-Rust find_repo_root must accept submodules inside linked worktrees.
    let wt_dir = repo.join(".git/worktrees/wt1/modules/sub");
    fs::create_dir_all(wt_dir.join("objects")).map_err(|e| e.to_string())?;
    fs::write(wt_dir.join("HEAD"), "ref: refs/heads/main\n").map_err(|e| e.to_string())?;
    let sub_root = tmp.path().join("linked-sub");
    fs::create_dir_all(&sub_root).map_err(|e| e.to_string())?;
    fs::write(
        sub_root.join(".git"),
        format!("gitdir: {}\n", wt_dir.display()),
    )
    .map_err(|e| e.to_string())?;
    let found = quality_guard::git_diff::plumbing::find_repo_root(&sub_root)?;
    assert_eq!(
        found,
        fs::canonicalize(&sub_root).map_err(|e| e.to_string())?
    );
    Ok(())
}
