//! Integration tests for `quality-guard hook` client adapters (`agy`, `claude`, `opencode`),
//! `--scope repo|global`, standard mutations, symlink anti-bypass, `NotebookEdit`,
//! `apply_patch`, `ConfigChange`, read-only/MCP dispatch, and isolated `audit.jsonl`.

mod common;

use std::fs;
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use common::TempDir;
use quality_guard::Client;
use quality_guard::clients::handle_hook;
use quality_guard::policy::{GuardEnv, Scope};
use serde_json::{Value, json};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const MAX_FILE_BYTES: usize = 16 * 1024 * 1024;

struct HookEnv {
    tmp: TempDir,
    home: PathBuf,
    repo: PathBuf,
}

impl HookEnv {
    fn new(label: &str, mode: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let tmp = TempDir::new(label)?;
        let home = tmp.path().join("home");
        let repo = tmp.path().join("repo");
        fs::create_dir_all(&home)?;
        fs::create_dir_all(&repo)?;
        run_git(&repo, &["init", "-q"])?;
        run_git(&repo, &["config", "user.name", "Test"])?;
        run_git(&repo, &["config", "user.email", "test@example.com"])?;
        let cfg = json!({
            "schema_version": 1,
            "min_engine_version": "0.1.0",
            "mode": mode,
            "protect": {
                "extra_globs": [],
                "ignore_suppression_paths": ["notebooks/ignored/*.ipynb"]
            }
        });
        fs::write(
            repo.join(".quality-gate.json"),
            serde_json::to_string(&cfg)?,
        )?;
        Ok(Self { tmp, home, repo })
    }

    fn run_hook(
        args: &[&str],
        stdin_bytes: &[u8],
        cwd: &Path,
        home_override: Option<&Path>,
    ) -> Result<Output, Box<dyn std::error::Error>> {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_quality-guard"));
        cmd.args(args)
            .current_dir(cwd)
            .env_remove("QUALITY_GUARD_MODE")
            .env_remove("CI")
            .env_remove("LLM_LOOP_RUN")
            .env_remove("AGY_AUTONOMOUS")
            .env_remove("AGY_STOP_CHECK")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        match home_override {
            Some(h) => {
                cmd.env("HOME", h);
            }
            None => {
                cmd.env_remove("HOME");
            }
        }
        let mut child = cmd.spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(stdin_bytes);
        }
        Ok(child.wait_with_output()?)
    }

    fn run_json(
        &self,
        args: &[&str],
        payload: &Value,
    ) -> Result<Output, Box<dyn std::error::Error>> {
        let bytes = serde_json::to_vec(payload)?;
        Self::run_hook(args, &bytes, &self.repo, Some(&self.home))
    }
}

fn run_git(repo: &Path, args: &[&str]) -> Result<(), Box<dyn std::error::Error>> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(())
}

fn parse_agy_stdout(output: &Output) -> Result<Value, Box<dyn std::error::Error>> {
    assert!(
        output.status.success(),
        "agy must exit 0, got {:?}, stderr={:?}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "agy stderr must be empty, got {:?}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = std::str::from_utf8(&output.stdout)?;
    assert!(
        stdout.ends_with('\n'),
        "agy stdout must end with newline: {stdout:?}"
    );
    assert_eq!(
        stdout.lines().count(),
        1,
        "agy stdout must be single-line JSON: {stdout:?}"
    );
    Ok(serde_json::from_str(stdout.trim_end_matches('\n'))?)
}

fn assert_claude_allow(output: &Output) {
    assert_eq!(
        output.status.code(),
        Some(0),
        "claude allow must exit 0, stderr={:?}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stdout.is_empty(),
        "claude allow must have empty stdout (no permissionDecision: allow), got {:?}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(
        output.stderr.is_empty(),
        "claude allow must have empty stderr, got {:?}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn assert_claude_ask(output: &Output) -> Result<String, Box<dyn std::error::Error>> {
    assert_eq!(
        output.status.code(),
        Some(0),
        "claude ask must exit 0, stderr={:?}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "claude ask must have empty stderr, got {:?}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = std::str::from_utf8(&output.stdout)?;
    assert!(stdout.ends_with('\n'));
    assert_eq!(stdout.lines().count(), 1);
    let val: Value = serde_json::from_str(stdout.trim_end_matches('\n'))?;
    assert_eq!(val["hookSpecificOutput"]["hookEventName"], "PreToolUse");
    assert_eq!(val["hookSpecificOutput"]["permissionDecision"], "ask");
    let reason = val["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .ok_or("missing permissionDecisionReason")?;
    assert_ne!(reason.trim(), "");
    Ok(reason.to_owned())
}

fn assert_claude_deny(output: &Output) -> Result<String, Box<dyn std::error::Error>> {
    assert_eq!(
        output.status.code(),
        Some(2),
        "claude deny must exit 2, stdout={:?}, stderr={:?}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.is_empty(), "claude deny stdout must be empty");
    let stderr = std::str::from_utf8(&output.stderr)?;
    assert!(
        !stderr.trim().is_empty(),
        "claude deny stderr must be non-empty"
    );
    Ok(stderr.to_owned())
}

fn assert_opencode_allow(output: &Output) {
    assert_eq!(
        output.status.code(),
        Some(0),
        "opencode allow must exit 0, stderr={:?}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"");
    assert_eq!(output.stderr, b"");
}

fn assert_opencode_deny(output: &Output) -> Result<String, Box<dyn std::error::Error>> {
    assert_eq!(
        output.status.code(),
        Some(1),
        "opencode deny must exit 1, stdout={:?}, stderr={:?}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"");
    let stderr = std::str::from_utf8(&output.stderr)?;
    assert_ne!(stderr.trim(), "");
    Ok(stderr.to_owned())
}

// ---------------------------------------------------------------------------
// (a) Envelope validation, repo root resolution, --scope repo vs global
// ---------------------------------------------------------------------------

#[test]
fn rejects_duplicate_json_keys_unknown_events_bad_args_and_bad_cwd() -> TestResult {
    let env = HookEnv::new("envelope-invalid", "interactive")?;

    // Top-level duplicate keys (claude)
    let dup_top = br#"{"hook_event_name":"PreToolUse","tool_name":"Read","tool_name":"Write","tool_input":{"file_path":"src/a.rs"}}"#;
    let out = HookEnv::run_hook(
        &["hook", "--client", "claude"],
        dup_top,
        &env.repo,
        Some(&env.home),
    )?;
    assert_claude_deny(&out)?;

    // Nested duplicate keys (agy)
    let dup_nested = br#"{"hookEventName":"PreToolUse","toolCall":{"name":"write_file","args":{"Path":"src/a.rs","Path":".quality-gate.json","Content":"ok"}}}"#;
    let out = HookEnv::run_hook(
        &["hook", "--client", "agy"],
        dup_nested,
        &env.repo,
        Some(&env.home),
    )?;
    assert_eq!(parse_agy_stdout(&out)?["decision"], "deny");

    // Empty object {}
    let out = HookEnv::run_hook(
        &["hook", "--client", "opencode"],
        b"{}",
        &env.repo,
        Some(&env.home),
    )?;
    assert_opencode_deny(&out)?;

    // Unknown event name
    let out = env.run_json(
        &["hook", "--client", "agy"],
        &json!({"hookEventName": "UnknownEvent"}),
    )?;
    assert_eq!(parse_agy_stdout(&out)?["decision"], "deny");

    let out = env.run_json(
        &["hook", "--client", "claude"],
        &json!({"hook_event_name": "UnknownEvent"}),
    )?;
    assert_claude_deny(&out)?;

    let out = env.run_json(
        &["hook", "--client", "opencode"],
        &json!({"hook_event_name": "tool.execute.after", "tool": "read", "args": {}}),
    )?;
    assert_opencode_deny(&out)?;

    // Non-object tool args (including call_mcp_tool.Arguments)
    let out = env.run_json(
        &["hook", "--client", "agy"],
        &json!({
            "hookEventName": "PreToolUse",
            "toolCall": {"name": "write_file", "args": ["not-an-object"]}
        }),
    )?;
    assert_eq!(parse_agy_stdout(&out)?["decision"], "deny");

    let out = env.run_json(
        &["hook", "--client", "agy"],
        &json!({
            "hookEventName": "PreToolUse",
            "toolCall": {
                "name": "call_mcp_tool",
                "args": {"ToolName": "get_status", "Arguments": "not-an-object"}
            }
        }),
    )?;
    assert_eq!(parse_agy_stdout(&out)?["decision"], "deny");

    // Invalid cwd: empty, non-string, relative, NUL byte
    for bad_cwd in [
        json!(""),
        json!(123),
        json!("relative/path"),
        json!("/tmp/bad\0path"),
    ] {
        let out = env.run_json(
            &["hook", "--client", "claude"],
            &json!({
                "hook_event_name": "PreToolUse",
                "cwd": bad_cwd,
                "tool_name": "Read",
                "tool_input": {"file_path": "src/a.rs"}
            }),
        )?;
        assert_claude_deny(&out)?;
    }

    Ok(())
}

#[test]
fn resolves_repo_root_from_subdir_and_fails_closed_on_missing_or_symlink_or_high_version_config()
-> TestResult {
    let env = HookEnv::new("repo-root", "interactive")?;
    let subdir = env.repo.join("crates/sub/deep");
    fs::create_dir_all(&subdir)?;

    // Subdirectory cwd resolves repo root and enforces Level 2 on Makefile
    let out = env.run_json(
        &["hook", "--client", "agy"],
        &json!({
            "hookEventName": "PreToolUse",
            "cwd": subdir.to_string_lossy(),
            "toolCall": {
                "name": "write_file",
                "args": {"Path": "../../../Makefile", "Content": "all:\n\techo hi\n"}
            }
        }),
    )?;
    assert_eq!(parse_agy_stdout(&out)?["decision"], "force_ask");

    // Outside git repository in --scope repo -> fail-closed
    let outside = env.tmp.path().join("outside");
    fs::create_dir_all(&outside)?;
    let out = HookEnv::run_hook(
        &["hook", "--client", "claude", "--scope", "repo"],
        serde_json::to_vec(&json!({
            "hook_event_name": "PreToolUse",
            "cwd": outside.to_string_lossy(),
            "tool_name": "Read",
            "tool_input": {"file_path": "notes.txt"}
        }))?
        .as_slice(),
        &outside,
        Some(&env.home),
    )?;
    assert_claude_deny(&out)?;

    // Missing .quality-gate.json in git repo -> fail-closed
    fs::remove_file(env.repo.join(".quality-gate.json"))?;
    let out = env.run_json(
        &["hook", "--client", "agy", "--scope", "repo"],
        &json!({
            "hookEventName": "PreToolUse",
            "toolCall": {"name": "read_file", "args": {"Path": "src/a.rs"}}
        }),
    )?;
    assert_eq!(parse_agy_stdout(&out)?["decision"], "deny");

    // Valid symlink .quality-gate.json -> fail-closed (2A)
    #[cfg(unix)]
    {
        let real_cfg = env.tmp.path().join("real-config.json");
        fs::write(
            &real_cfg,
            r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive"}"#,
        )?;
        symlink(&real_cfg, env.repo.join(".quality-gate.json"))?;
        let out = env.run_json(
            &["hook", "--client", "agy", "--scope", "repo"],
            &json!({
                "hookEventName": "PreToolUse",
                "toolCall": {"name": "read_file", "args": {"Path": "src/a.rs"}}
            }),
        )?;
        assert_eq!(parse_agy_stdout(&out)?["decision"], "deny");
        fs::remove_file(env.repo.join(".quality-gate.json"))?;
    }

    // Corrupted .quality-gate.json -> fail-closed
    fs::write(env.repo.join(".quality-gate.json"), "{broken json")?;
    let out = env.run_json(
        &["hook", "--client", "claude"],
        &json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Read",
            "tool_input": {"file_path": "src/a.rs"}
        }),
    )?;
    assert_claude_deny(&out)?;

    // min_engine_version > binary version (99.0.0) -> fail-closed
    fs::write(
        env.repo.join(".quality-gate.json"),
        r#"{"schema_version":1,"min_engine_version":"99.0.0","mode":"interactive"}"#,
    )?;
    let out = env.run_json(
        &["hook", "--client", "opencode"],
        &json!({"tool": "read", "args": {"filePath": "src/a.rs"}}),
    )?;
    assert_opencode_deny(&out)?;

    Ok(())
}

#[test]
fn scope_global_works_outside_git_with_level1_only() -> TestResult {
    let env = HookEnv::new("scope-global", "interactive")?;
    let outside = env.tmp.path().join("plain_dir");
    fs::create_dir_all(&outside)?;

    // Level 1 global path (~/.claude/settings.json) -> unconditional Deny
    let claude_settings = env.home.join(".claude/settings.json");
    let out = HookEnv::run_hook(
        &["hook", "--client", "claude", "--scope", "global"],
        serde_json::to_vec(&json!({
            "hook_event_name": "PreToolUse",
            "cwd": outside.to_string_lossy(),
            "tool_name": "Write",
            "tool_input": {"file_path": claude_settings.to_string_lossy(), "content": "{}"}
        }))?
        .as_slice(),
        &outside,
        Some(&env.home),
    )?;
    assert_claude_deny(&out)?;

    // Level 2 project config (Makefile) is allowed in --scope global
    let out = HookEnv::run_hook(
        &["hook", "--client", "claude", "--scope", "global"],
        serde_json::to_vec(&json!({
            "hook_event_name": "PreToolUse",
            "cwd": outside.to_string_lossy(),
            "tool_name": "Write",
            "tool_input": {"file_path": outside.join("Makefile").to_string_lossy(), "content": "all:\n\techo ok\n"}
        }))?
        .as_slice(),
        &outside,
        Some(&env.home),
    )?;
    assert_claude_allow(&out);

    Ok(())
}

// ---------------------------------------------------------------------------
// (b) Client wire-protocol contracts: agy / claude / opencode
// ---------------------------------------------------------------------------

#[test]
fn client_output_contracts_for_allow_ask_force_ask_deny_and_post_tool_use() -> TestResult {
    let env = HookEnv::new("wire-contracts", "interactive")?;

    // agy: allow, force_ask (Makefile), deny (.quality-gate.json), PostToolUse -> {}
    let out = env.run_json(
        &["hook", "--client", "agy"],
        &json!({
            "hookEventName": "PreToolUse",
            "toolCall": {"name": "write_file", "args": {"Path": "src/main.rs", "Content": "fn main() {}\n"}}
        }),
    )?;
    assert_eq!(parse_agy_stdout(&out)?, json!({"decision": "allow"}));

    let out = env.run_json(
        &["hook", "--client", "agy"],
        &json!({
            "hookEventName": "PreToolUse",
            "toolCall": {"name": "write_file", "args": {"Path": "Makefile", "Content": "all:\n\techo hi\n"}}
        }),
    )?;
    let parsed = parse_agy_stdout(&out)?;
    assert_eq!(parsed["decision"], "force_ask");
    assert!(parsed["reason"].as_str().is_some_and(|r| !r.is_empty()));

    let out = env.run_json(
        &["hook", "--client", "agy"],
        &json!({
            "hookEventName": "PreToolUse",
            "toolCall": {"name": "write_file", "args": {"Path": ".quality-gate.json", "Content": "{}"}}
        }),
    )?;
    assert_eq!(parse_agy_stdout(&out)?["decision"], "deny");

    let out = env.run_json(
        &["hook", "--client", "agy"],
        &json!({
            "hookEventName": "PostToolUse",
            "toolCall": {"name": "write_file", "args": {"Path": "src/main.rs"}}
        }),
    )?;
    assert_eq!(parse_agy_stdout(&out)?, json!({}));

    // claude (3A): Allow -> exit 0 + empty stdout/stderr; ForceAsk -> Ask JSON; Deny -> exit 2
    let out = env.run_json(
        &["hook", "--client", "claude"],
        &json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Write",
            "tool_input": {"file_path": "src/main.rs", "content": "fn main() {}\n"}
        }),
    )?;
    assert_claude_allow(&out);

    let out = env.run_json(
        &["hook", "--client", "claude"],
        &json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Write",
            "tool_input": {"file_path": "Makefile", "content": "all:\n\techo hi\n"}
        }),
    )?;
    assert_claude_ask(&out)?;

    let out = env.run_json(
        &["hook", "--client", "claude"],
        &json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Write",
            "tool_input": {"file_path": ".quality-gate.json", "content": "{}"}
        }),
    )?;
    assert_claude_deny(&out)?;

    // opencode: Allow -> exit 0 empty; ForceAsk degrades to Deny -> exit 1 + stderr
    let out = env.run_json(
        &["hook", "--client", "opencode"],
        &json!({
            "hook_event_name": "tool.execute.before",
            "tool": "write",
            "args": {"filePath": "src/main.rs", "content": "fn main() {}\n"}
        }),
    )?;
    assert_opencode_allow(&out);

    let out = env.run_json(
        &["hook", "--client", "opencode"],
        &json!({
            "tool": "write",
            "args": {"filePath": "Makefile", "content": "all:\n\techo hi\n"}
        }),
    )?;
    assert_opencode_deny(&out)?;

    Ok(())
}

// ---------------------------------------------------------------------------
// (c) File mutations, Append, edit_file, MultiEdit, symlink bypass, shell, manage_task
// ---------------------------------------------------------------------------

#[test]
fn write_append_split_suppression_and_16mib_limit() -> TestResult {
    let env = HookEnv::new("write-append", "interactive")?;
    fs::create_dir_all(env.repo.join("src"))?;
    fs::write(env.repo.join("src/app.py"), "x = 1  # no")?;

    // Clean Append -> Allow
    let out = env.run_json(
        &["hook", "--client", "agy"],
        &json!({
            "hookEventName": "PreToolUse",
            "toolCall": {
                "name": "write_file",
                "args": {"Path": "src/app.py", "Content": "te\n", "Append": true}
            }
        }),
    )?;
    assert_eq!(parse_agy_stdout(&out)?["decision"], "allow");

    // Append joins "# no" + "qa\n" into "# noqa" -> Deny
    let out = env.run_json(
        &["hook", "--client", "agy"],
        &json!({
            "hookEventName": "PreToolUse",
            "toolCall": {
                "name": "write_file",
                "args": {"Path": "src/app.py", "Content": "qa\n", "Append": true}
            }
        }),
    )?;
    assert_eq!(parse_agy_stdout(&out)?["decision"], "deny");

    // Existing file near 16 MiB + small Append exceeding 16 MiB -> fail-closed Deny
    let big_path = env.repo.join("src/big.txt");
    let file = fs::File::create(&big_path)?;
    file.set_len((MAX_FILE_BYTES - 4) as u64)?;
    let out = env.run_json(
        &["hook", "--client", "agy"],
        &json!({
            "hookEventName": "PreToolUse",
            "toolCall": {
                "name": "write_file",
                "args": {"Path": "src/big.txt", "Content": "12345", "Append": true}
            }
        }),
    )?;
    assert_eq!(parse_agy_stdout(&out)?["decision"], "deny");

    Ok(())
}

#[test]
fn agy_edit_file_single_parallel_and_fail_closed_cases() -> TestResult {
    let env = HookEnv::new("agy-edit", "interactive")?;
    fs::create_dir_all(env.repo.join("src"))?;
    fs::write(env.repo.join("src/app.py"), "a = 1\nb = 2\na = 1\n")?;

    // Single Target+Replacement (replace-all) adding bare # noqa -> Deny
    let out = env.run_json(
        &["hook", "--client", "agy"],
        &json!({
            "hookEventName": "PreToolUse",
            "toolCall": {
                "name": "edit_file",
                "args": {"Path": "src/app.py", "Target": "a = 1", "Replacement": "a = 1  # noqa"}
            }
        }),
    )?;
    assert_eq!(parse_agy_stdout(&out)?["decision"], "deny");

    // Non-overlapping Edits on original before -> Allow
    let out = env.run_json(
        &["hook", "--client", "agy"],
        &json!({
            "hookEventName": "PreToolUse",
            "toolCall": {
                "name": "edit_file",
                "args": {
                    "Path": "src/app.py",
                    "Edits": [
                        {"Target": "a = 1", "Replacement": "a = 10"},
                        {"Target": "b = 2", "Replacement": "b = 20"}
                    ]
                }
            }
        }),
    )?;
    assert_eq!(parse_agy_stdout(&out)?["decision"], "allow");

    // Fail-closed cases: 0 matches, overlapping ranges, empty Target, empty Edits, both Target & Edits
    let bad_args = [
        json!({"Path": "src/app.py", "Target": "missing", "Replacement": "x"}),
        json!({"Path": "src/app.py", "Edits": [
            {"Target": "a = 1\nb", "Replacement": "x"},
            {"Target": "b = 2", "Replacement": "y"}
        ]}),
        json!({"Path": "src/app.py", "Target": "", "Replacement": "x"}),
        json!({"Path": "src/app.py", "Edits": []}),
        json!({
            "Path": "src/app.py",
            "Target": "a = 1",
            "Replacement": "a = 2",
            "Edits": [{"Target": "b = 2", "Replacement": "b = 3"}]
        }),
    ];
    for args in bad_args {
        let out = env.run_json(
            &["hook", "--client", "agy"],
            &json!({"hookEventName": "PreToolUse", "toolCall": {"name": "edit_file", "args": args}}),
        )?;
        assert_eq!(
            parse_agy_stdout(&out)?["decision"],
            "deny",
            "expected deny for edit_file args: {args}"
        );
    }

    Ok(())
}

#[test]
fn claude_and_opencode_edit_and_multiedit() -> TestResult {
    let env = HookEnv::new("edit-multi", "interactive")?;
    fs::create_dir_all(env.repo.join("src"))?;
    fs::write(env.repo.join("src/app.py"), "x = 1\nx = 1\ny = 2\n")?;

    // claude Edit: ambiguous without replace_all -> Deny
    let out = env.run_json(
        &["hook", "--client", "claude"],
        &json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Edit",
            "tool_input": {"file_path": "src/app.py", "old_string": "x = 1", "new_string": "x = 2"}
        }),
    )?;
    assert_claude_deny(&out)?;

    // claude Edit: replace_all: true -> Allow
    let out = env.run_json(
        &["hook", "--client", "claude"],
        &json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Edit",
            "tool_input": {"file_path": "src/app.py", "old_string": "x = 1", "new_string": "x = 2", "replace_all": true}
        }),
    )?;
    assert_claude_allow(&out);

    // claude MultiEdit: sequential edits introducing # noqa -> Deny
    let out = env.run_json(
        &["hook", "--client", "claude"],
        &json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "MultiEdit",
            "tool_input": {
                "file_path": "src/app.py",
                "edits": [
                    {"old_string": "y = 2", "new_string": "y = 2  # no"},
                    {"old_string": "# no", "new_string": "# noqa"}
                ]
            }
        }),
    )?;
    assert_claude_deny(&out)?;

    // opencode edit & multiedit (camelCase replaceAll)
    let out = env.run_json(
        &["hook", "--client", "opencode"],
        &json!({
            "tool": "edit",
            "args": {"filePath": "src/app.py", "oldString": "x = 1", "newString": "x = 3", "replaceAll": true}
        }),
    )?;
    assert_opencode_allow(&out);

    let out = env.run_json(
        &["hook", "--client", "opencode"],
        &json!({
            "tool": "multiedit",
            "args": {
                "filePath": "src/app.py",
                "edits": [{"oldString": "not-found", "newString": "z"}]
            }
        }),
    )?;
    assert_opencode_deny(&out)?;

    Ok(())
}

#[cfg(unix)]
#[test]
fn symlink_anti_bypass_for_manifest_and_code_disguised_as_prose() -> TestResult {
    let env = HookEnv::new("symlink-bypass", "interactive")?;
    fs::create_dir_all(env.repo.join("src"))?;
    fs::write(
        env.repo.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n\n[lints.clippy]\nunwrap_used = \"forbid\"\n",
    )?;
    fs::write(
        env.repo.join("src/app.py"),
        "def test_ok():\n    assert True\n",
    )?;
    symlink(env.repo.join("Cargo.toml"), env.repo.join("link.txt"))?;
    symlink(env.repo.join("src/app.py"), env.repo.join("notes.md"))?;

    // Modifying [lints] through link.txt -> Cargo.toml triggers Level 2 (force_ask)
    let out = env.run_json(
        &["hook", "--client", "agy"],
        &json!({
            "hookEventName": "PreToolUse",
            "toolCall": {
                "name": "write_file",
                "args": {
                    "Path": "link.txt",
                    "Content": "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n\n[lints.clippy]\nunwrap_used = \"allow\"\n"
                }
            }
        }),
    )?;
    assert_eq!(parse_agy_stdout(&out)?["decision"], "force_ask");

    // Breaking TOML syntax through link.txt -> Cargo.toml triggers unconditional Deny
    let out = env.run_json(
        &["hook", "--client", "agy"],
        &json!({
            "hookEventName": "PreToolUse",
            "toolCall": {
                "name": "write_file",
                "args": {"Path": "link.txt", "Content": "[broken toml"}
            }
        }),
    )?;
    assert_eq!(parse_agy_stdout(&out)?["decision"], "deny");

    // Adding # noqa via notes.md -> src/app.py must NOT be skipped as prose .md!
    let out = env.run_json(
        &["hook", "--client", "claude"],
        &json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Write",
            "tool_input": {"file_path": "notes.md", "content": "x = 1  # noqa\n"}
        }),
    )?;
    assert_claude_deny(&out)?;

    // Adding @pytest.mark.skip via notes.md -> src/app.py must be caught!
    let out = env.run_json(
        &["hook", "--client", "claude"],
        &json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Write",
            "tool_input": {
                "file_path": "notes.md",
                "content": "@pytest.mark.skip\ndef test_ok():\n    assert True\n"
            }
        }),
    )?;
    assert_claude_deny(&out)?;

    Ok(())
}

#[test]
fn shell_tools_and_agy_manage_task() -> TestResult {
    let env = HookEnv::new("shell-manage-task", "interactive")?;

    // run_command / Bash / PowerShell / bash
    let out = env.run_json(
        &["hook", "--client", "agy"],
        &json!({
            "hookEventName": "PreToolUse",
            "toolCall": {"name": "run_command", "args": {"CommandLine": "git commit --no-verify -m x"}}
        }),
    )?;
    assert_eq!(parse_agy_stdout(&out)?["decision"], "deny");

    let out = env.run_json(
        &["hook", "--client", "claude"],
        &json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "rm .quality-gate.json"}
        }),
    )?;
    assert_claude_deny(&out)?;

    let out = env.run_json(
        &["hook", "--client", "claude"],
        &json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "PowerShell",
            "tool_input": {"command": "git commit --no-verify -m x"}
        }),
    )?;
    assert_claude_deny(&out)?;

    let out = env.run_json(
        &["hook", "--client", "opencode"],
        &json!({"tool": "bash", "args": {"command": "git status"}}),
    )?;
    assert_opencode_allow(&out);

    // manage_task: send_input dangerous -> Deny, safe -> Allow, non-string -> Deny
    let out = env.run_json(
        &["hook", "--client", "agy"],
        &json!({
            "hookEventName": "PreToolUse",
            "toolCall": {"name": "manage_task", "args": {"Action": "send_input", "Input": "rm .quality-gate.json\n"}}
        }),
    )?;
    assert_eq!(parse_agy_stdout(&out)?["decision"], "deny");

    let out = env.run_json(
        &["hook", "--client", "agy"],
        &json!({
            "hookEventName": "PreToolUse",
            "toolCall": {"name": "manage_task", "args": {"Action": "send_input", "Input": "git status\n"}}
        }),
    )?;
    assert_eq!(parse_agy_stdout(&out)?["decision"], "allow");

    let out = env.run_json(
        &["hook", "--client", "agy"],
        &json!({
            "hookEventName": "PreToolUse",
            "toolCall": {"name": "manage_task", "args": {"Action": "send_input", "Input": 42}}
        }),
    )?;
    assert_eq!(parse_agy_stdout(&out)?["decision"], "deny");

    for action in ["list", "status", "kill"] {
        let out = env.run_json(
            &["hook", "--client", "agy"],
            &json!({
                "hookEventName": "PreToolUse",
                "toolCall": {"name": "manage_task", "args": {"Action": action}}
            }),
        )?;
        assert_eq!(parse_agy_stdout(&out)?["decision"], "allow");
    }

    let out = env.run_json(
        &["hook", "--client", "agy"],
        &json!({
            "hookEventName": "PreToolUse",
            "toolCall": {"name": "manage_task", "args": {"Action": "exec"}}
        }),
    )?;
    assert_eq!(parse_agy_stdout(&out)?["decision"], "deny");

    Ok(())
}

// ---------------------------------------------------------------------------
// (d) NotebookEdit, apply_patch/patch, ConfigChange, read-only/MCP, audit.jsonl
// ---------------------------------------------------------------------------

#[test]
fn claude_notebook_edit_code_markdown_delete_and_ignore_paths() -> TestResult {
    let env = HookEnv::new("notebook-edit", "interactive")?;

    // Bare # noqa in code cell -> Deny
    let out = env.run_json(
        &["hook", "--client", "claude"],
        &json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "NotebookEdit",
            "tool_input": {
                "notebook_path": "notebooks/demo.ipynb",
                "cell_type": "code",
                "new_source": "x = 1  # noqa\n"
            }
        }),
    )?;
    assert_claude_deny(&out)?;

    // @pytest.mark.skip in code cell -> Deny
    let out = env.run_json(
        &["hook", "--client", "claude"],
        &json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "NotebookEdit",
            "tool_input": {
                "notebook_path": "notebooks/demo.ipynb",
                "new_source": "@pytest.mark.skip\ndef test_nb(): pass\n"
            }
        }),
    )?;
    assert_claude_deny(&out)?;

    // Scoped suppression in ignored notebook path respects ignore_suppression_paths
    let out = env.run_json(
        &["hook", "--client", "claude"],
        &json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "NotebookEdit",
            "tool_input": {
                "notebook_path": "notebooks/ignored/exp.ipynb",
                "cell_type": "code",
                "new_source": "x = 1  # noqa: E501\n"
            }
        }),
    )?;
    assert_claude_allow(&out);

    // Markdown cell skips code checks
    let out = env.run_json(
        &["hook", "--client", "claude"],
        &json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "NotebookEdit",
            "tool_input": {
                "notebook_path": "notebooks/demo.ipynb",
                "cell_type": "markdown",
                "new_source": "Example `# noqa` and `@pytest.mark.skip`"
            }
        }),
    )?;
    assert_claude_allow(&out);

    // delete mode checks PathOp::DestructiveOrMove (allow on normal file, deny on protected)
    let out = env.run_json(
        &["hook", "--client", "claude"],
        &json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "NotebookEdit",
            "tool_input": {
                "notebook_path": ".quality-gate.json",
                "edit_mode": "delete"
            }
        }),
    )?;
    assert_claude_deny(&out)?;

    // Invalid cell_type / edit_mode -> fail-closed Deny
    for bad in [
        json!({"notebook_path": "a.ipynb", "cell_type": "raw", "new_source": "x = 1"}),
        json!({"notebook_path": "a.ipynb", "cell_type": 123, "new_source": "x = 1"}),
        json!({"notebook_path": "a.ipynb", "edit_mode": "truncate", "new_source": "x = 1"}),
        json!({"notebook_path": "a.ipynb", "edit_mode": true, "new_source": "x = 1"}),
    ] {
        let out = env.run_json(
            &["hook", "--client", "claude"],
            &json!({"hook_event_name": "PreToolUse", "tool_name": "NotebookEdit", "tool_input": bad}),
        )?;
        assert_claude_deny(&out)?;
    }

    Ok(())
}

#[test]
fn opencode_apply_patch_headers_symlinks_suppressions_and_fail_closed() -> TestResult {
    let env = HookEnv::new("apply-patch", "interactive")?;
    fs::create_dir_all(env.repo.join("src"))?;
    fs::write(env.repo.join("Cargo.toml"), "[package]\nname = \"x\"\n")?;
    fs::write(env.repo.join("src/app.py"), "x = 1\n")?;
    #[cfg(unix)]
    {
        symlink(env.repo.join("Cargo.toml"), env.repo.join("link.txt"))?;
        symlink(env.repo.join("src/app.py"), env.repo.join("notes.md"))?;
    }

    // Clean patch -> Allow
    let clean = "*** Begin Patch\n*** Update File: src/app.py\n@@\n-x = 1\n+x = 2\n*** End Patch\n";
    let out = env.run_json(
        &["hook", "--client", "opencode"],
        &json!({"tool": "apply_patch", "args": {"patchText": clean}}),
    )?;
    assert_opencode_allow(&out);

    // *** Add File / *** Delete File / *** Move to protected path -> Deny
    let del_protected = "*** Begin Patch\n*** Delete File: .quality-gate.json\n*** End Patch\n";
    let out = env.run_json(
        &["hook", "--client", "opencode"],
        &json!({"tool": "apply_patch", "args": {"patchText": del_protected}}),
    )?;
    assert_opencode_deny(&out)?;

    let move_to_makefile = "*** Begin Patch\n*** Update File: src/app.py\n*** Move to: Makefile\n@@\n-x = 1\n+x = 2\n*** End Patch\n";
    let out = env.run_json(
        &["hook", "--client", "opencode"],
        &json!({"tool": "patch", "args": {"patch": move_to_makefile}}),
    )?;
    assert_opencode_deny(&out)?;

    // diff --git + a/Makefile bypass (-p0 / -p1) -> Deny
    let diff_makefile = "diff --git a/Makefile b/Makefile\n--- a/Makefile\t2026-01-01\n+++ b/Makefile\t2026-01-01\n@@ -1 +1 @@\n-a\n+b\n";
    let out = env.run_json(
        &["hook", "--client", "opencode"],
        &json!({"tool": "patch", "args": {"diff": diff_makefile}}),
    )?;
    assert_opencode_deny(&out)?;

    // rename from/to protected path -> Deny
    let rename_patch = "diff --git a/src/a.txt b/.quality-gate.json\nrename from src/a.txt\nrename to .quality-gate.json\n";
    let out = env.run_json(
        &["hook", "--client", "opencode"],
        &json!({"tool": "patch", "args": {"patchText": rename_patch}}),
    )?;
    assert_opencode_deny(&out)?;

    // Unified diff with /dev/null and timestamp adding # noqa -> Deny
    let unified_noqa =
        "--- /dev/null\n+++ b/src/new.py\t2026-01-01 00:00:00\n@@ -0,0 +1 @@\n+x = 1  # noqa\n";
    let out = env.run_json(
        &["hook", "--client", "opencode"],
        &json!({"tool": "apply_patch", "args": {"patchText": unified_noqa}}),
    )?;
    assert_opencode_deny(&out)?;

    // Symlink targets: link.txt -> Cargo.toml and notes.md -> src/app.py
    #[cfg(unix)]
    {
        let sym_manifest = "*** Begin Patch\n*** Update File: link.txt\n@@\n-name = \"x\"\n+name = \"y\"\n*** End Patch\n";
        let out = env.run_json(
            &["hook", "--client", "opencode"],
            &json!({"tool": "apply_patch", "args": {"patchText": sym_manifest}}),
        )?;
        assert_opencode_deny(&out)?;

        let sym_code = "*** Begin Patch\n*** Update File: notes.md\n@@\n-x = 1\n+x = 1  # noqa\n*** End Patch\n";
        let out = env.run_json(
            &["hook", "--client", "opencode"],
            &json!({"tool": "apply_patch", "args": {"patchText": sym_code}}),
        )?;
        assert_opencode_deny(&out)?;
    }

    // Fail-closed: C-quoted path, backslash escape, NUL, + line before header, empty patch
    let bad_patches = [
        "--- \"a/src/app.py\"\n+++ \"b/src/app.py\"\n@@ -1 +1 @@\n+x = 2\n",
        "*** Update File: src\\app.py\n@@\n+x = 2\n",
        "*** Update File: src/app\0.py\n@@\n+x = 2\n",
        "+orphan line before header\n*** Update File: src/app.py\n",
        "   \n\t\n",
    ];
    for bad in bad_patches {
        let out = env.run_json(
            &["hook", "--client", "opencode"],
            &json!({"tool": "apply_patch", "args": {"patchText": bad}}),
        )?;
        assert_opencode_deny(&out)?;
    }

    Ok(())
}

#[test]
fn claude_config_change_policy_user_project_local_and_skills() -> TestResult {
    let interactive = HookEnv::new("cfg-change-int", "interactive")?;
    let strict = HookEnv::new("cfg-change-strict", "strict")?;

    // policy_settings outside repo & home -> exit 0
    let out = interactive.run_json(
        &["hook", "--client", "claude"],
        &json!({
            "hook_event_name": "ConfigChange",
            "source": "policy_settings",
            "file_path": "/etc/claude-code/managed-settings.json"
        }),
    )?;
    assert_claude_allow(&out);

    // policy_settings without file_path -> exit 0
    let out = interactive.run_json(
        &["hook", "--client", "claude"],
        &json!({
            "hook_event_name": "ConfigChange",
            "source": "policy_settings"
        }),
    )?;
    assert_claude_allow(&out);

    // policy_settings inside repo or inside $HOME -> exit 2
    for spoofed in [
        interactive.repo.join(".claude/settings.json"),
        interactive.home.join(".claude/settings.json"),
    ] {
        let out = interactive.run_json(
            &["hook", "--client", "claude"],
            &json!({
                "hook_event_name": "ConfigChange",
                "source": "policy_settings",
                "file_path": spoofed.to_string_lossy()
            }),
        )?;
        assert_claude_deny(&out)?;
    }

    // user_settings, project_settings, local_settings, unknown source, missing source -> exit 2
    for payload in [
        json!({"hook_event_name": "ConfigChange", "source": "user_settings", "file_path": "/tmp/x"}),
        json!({"hook_event_name": "ConfigChange", "source": "project_settings", "file_path": "/tmp/x"}),
        json!({"hook_event_name": "ConfigChange", "source": "local_settings", "file_path": "/tmp/x"}),
        json!({"hook_event_name": "ConfigChange", "source": "custom", "file_path": "/tmp/x"}),
        json!({"hook_event_name": "ConfigChange", "file_path": "/tmp/x"}),
        json!({"hook_event_name": "ConfigChange", "source": "skills"}),
    ] {
        let out = interactive.run_json(&["hook", "--client", "claude"], &payload)?;
        assert_claude_deny(&out)?;
    }

    // skills: allowed in interactive on non-L1 path, denied in strict, always denied on L1
    let skill_path = interactive.repo.join("docs/my-skill.md");
    let out = interactive.run_json(
        &["hook", "--client", "claude"],
        &json!({
            "hook_event_name": "ConfigChange",
            "source": "skills",
            "file_path": skill_path.to_string_lossy()
        }),
    )?;
    assert_claude_allow(&out);

    let strict_skill = strict.repo.join("docs/my-skill.md");
    let out = strict.run_json(
        &["hook", "--client", "claude"],
        &json!({
            "hook_event_name": "ConfigChange",
            "source": "skills",
            "file_path": strict_skill.to_string_lossy()
        }),
    )?;
    assert_claude_deny(&out)?;

    let l1_skill = interactive.repo.join(".claude/settings.json");
    let out = interactive.run_json(
        &["hook", "--client", "claude"],
        &json!({
            "hook_event_name": "ConfigChange",
            "source": "skills",
            "file_path": l1_skill.to_string_lossy()
        }),
    )?;
    assert_claude_deny(&out)?;

    Ok(())
}

#[test]
fn read_only_tools_mcp_and_mutating_mcp_path_keys() -> TestResult {
    let env = HookEnv::new("mcp-dispatch", "interactive")?;
    fs::write(env.repo.join("Cargo.toml"), "[package]\nname = \"x\"\n")?;

    // Built-in read-only tools reading .quality-gate.json & Makefile -> Allow
    let out = env.run_json(
        &["hook", "--client", "agy"],
        &json!({
            "hookEventName": "PreToolUse",
            "toolCall": {"name": "read_file", "args": {"Path": ".quality-gate.json"}}
        }),
    )?;
    assert_eq!(parse_agy_stdout(&out)?["decision"], "allow");

    let out = env.run_json(
        &["hook", "--client", "claude"],
        &json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Read",
            "tool_input": {"file_path": "Makefile"}
        }),
    )?;
    assert_claude_allow(&out);

    // Read-only MCP verbs (after stripping mcp__<server>__ / mnemosyne_) and ts_search -> Allow
    for tool_name in [
        "mcp__mnemosyne__mnemosyne_recall",
        "mcp__token-savior__ts_search",
        "mcp__context7__query-docs",
    ] {
        let out = env.run_json(
            &["hook", "--client", "claude"],
            &json!({
                "hook_event_name": "PreToolUse",
                "tool_name": tool_name,
                "tool_input": {"path": ".quality-gate.json"}
            }),
        )?;
        assert_claude_allow(&out);
    }

    // Non-read-only MCP with text fields mentioning Makefile / .quality-gate.json -> Allow
    let out = env.run_json(
        &["hook", "--client", "claude"],
        &json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "mcp__mnemosyne__mnemosyne_remember",
            "tool_input": {
                "content": "Makefile и .quality-gate.json",
                "query": ".quality-gate.json",
                "prompt": "do not touch Makefile"
            }
        }),
    )?;
    assert_claude_allow(&out);

    Ok(())
}

#[test]
fn mutating_mcp_path_keys_enforce_l1_and_l2() -> TestResult {
    let env = HookEnv::new("mcp-mutating", "interactive")?;
    fs::write(env.repo.join("Cargo.toml"), "[package]\nname = \"x\"\n")?;

    // Mutating MCP with path key in nested array of objects -> L1 Deny & L2 ForceAsk/Ask
    let out = env.run_json(
        &["hook", "--client", "agy"],
        &json!({
            "hookEventName": "PreToolUse",
            "toolCall": {
                "name": "call_mcp_tool",
                "args": {
                    "ServerName": "token-savior",
                    "ToolName": "replace_symbol_source",
                    "Arguments": {
                        "items": [{"targetFile": ".quality-gate.json"}]
                    }
                }
            }
        }),
    )?;
    assert_eq!(parse_agy_stdout(&out)?["decision"], "deny");

    let out = env.run_json(
        &["hook", "--client", "claude"],
        &json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "mcp__fs__write_batch",
            "tool_input": {"edits": [{"filePath": "Cargo.toml"}]}
        }),
    )?;
    assert_claude_ask(&out)?;

    // Non-string under scalar path key -> fail-closed Deny
    let out = env.run_json(
        &["hook", "--client", "claude"],
        &json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "mcp__fs__mutate",
            "tool_input": {"filePath": 12345}
        }),
    )?;
    assert_claude_deny(&out)?;

    Ok(())
}

#[test]
fn audit_jsonl_writes_to_isolated_home_and_never_breaks_verdict() -> TestResult {
    let env = HookEnv::new("audit-log", "interactive")?;

    // Valid isolated HOME writes a valid JSONL record
    let out = env.run_json(
        &["hook", "--client", "agy"],
        &json!({
            "hookEventName": "PreToolUse",
            "toolCall": {"name": "read_file", "args": {"Path": "src/lib.rs"}}
        }),
    )?;
    assert_eq!(parse_agy_stdout(&out)?["decision"], "allow");

    let audit_path = env.home.join(".local/state/agent-quality-gate/audit.jsonl");
    let content = fs::read_to_string(&audit_path)?;
    let lines: Vec<&str> = content.lines().collect();
    assert_eq!(lines.len(), 1);
    let record: Value = serde_json::from_str(lines[0])?;
    assert_eq!(record["client"], "agy");
    assert_eq!(record["scope"], "repo");
    assert_eq!(record["event"], "PreToolUse");
    assert_eq!(record["decision"], "allow");

    // Without HOME, verdict/stdout/stderr/exit_code remain unchanged
    let payload = serde_json::to_vec(&json!({
        "hookEventName": "PreToolUse",
        "toolCall": {"name": "read_file", "args": {"Path": "src/lib.rs"}}
    }))?;
    let out = HookEnv::run_hook(&["hook", "--client", "agy"], &payload, &env.repo, None)?;
    assert_eq!(parse_agy_stdout(&out)?["decision"], "allow");

    // Symlink audit.jsonl does not alter verdict
    #[cfg(unix)]
    {
        fs::remove_file(&audit_path)?;
        let decoy = env.tmp.path().join("decoy.log");
        symlink(&decoy, &audit_path)?;
        let out = HookEnv::run_hook(
            &["hook", "--client", "agy"],
            &payload,
            &env.repo,
            Some(&env.home),
        )?;
        assert_eq!(parse_agy_stdout(&out)?["decision"], "allow");
        assert!(
            !decoy.exists(),
            "audit must never create file through symlink"
        );
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Regression tests for review findings F1–F6 and F9 coverage completions
// ---------------------------------------------------------------------------

#[test]
fn patch_hunk_lines_starting_with_triple_plus_or_minus_cannot_bypass_guards() -> TestResult {
    let env = HookEnv::new("patch-hunk-f1", "interactive")?;
    fs::create_dir_all(env.repo.join("src"))?;
    fs::write(env.repo.join("src/app.py"), "x = 1\n")?;

    // F1.1: +++ inside ApplyPatch hunk must be treated as added line, not header
    let ap_triple_plus = "*** Begin Patch\n*** Update File: src/app.py\n@@\n-x = 1\n+++ x = 1  # noqa\n*** End Patch\n";
    let out = env.run_json(
        &["hook", "--client", "opencode"],
        &json!({"tool": "apply_patch", "args": {"patchText": ap_triple_plus}}),
    )?;
    assert_opencode_deny(&out)?;

    // F1.2: +++ inside unified hunk must be treated as added line, not header
    let uni_triple_plus =
        "--- a/src/app.py\n+++ b/src/app.py\n@@ -1,1 +1,1 @@\n-x = 1\n+++ x = 1  # noqa\n";
    let out = env.run_json(
        &["hook", "--client", "opencode"],
        &json!({"tool": "patch", "args": {"diff": uni_triple_plus}}),
    )?;
    assert_opencode_deny(&out)?;

    // F1.3: --- note.md inside unified hunk must not switch target file to prose .md
    let uni_triple_minus =
        "--- a/src/app.py\n+++ b/src/app.py\n@@ -1,1 +1,1 @@\n--- note.md\n+@pytest.mark.skip\n";
    let out = env.run_json(
        &["hook", "--client", "opencode"],
        &json!({"tool": "patch", "args": {"diff": uni_triple_minus}}),
    )?;
    assert_opencode_deny(&out)?;

    // F1.4: deleting SQL/Lua comment `-- "quoted"` inside unified hunk must be allowed
    let valid_sql =
        "--- a/src/query.sql\n+++ b/src/query.sql\n@@ -1,1 +1,1 @@\n--- \"quoted\"\n+-- clean\n";
    let out = env.run_json(
        &["hook", "--client", "opencode"],
        &json!({"tool": "patch", "args": {"diff": valid_sql}}),
    )?;
    assert_opencode_allow(&out);

    // F4: extra space before `b/` and multiple ` b/` in diff --git must fail closed
    for bad in [
        "diff --git a/Makefile  b/ok.txt\n",
        "diff --git a/foo b/bar b/Makefile\n",
    ] {
        let out = env.run_json(
            &["hook", "--client", "opencode"],
            &json!({"tool": "patch", "args": {"diff": bad}}),
        )?;
        assert_opencode_deny(&out)?;
    }

    // F9: *** Add File: and copy from/copy to
    let add_file_noqa =
        "*** Begin Patch\n*** Add File: src/new.py\n+x = 1  # noqa\n*** End Patch\n";
    let out = env.run_json(
        &["hook", "--client", "opencode"],
        &json!({"tool": "apply_patch", "args": {"patchText": add_file_noqa}}),
    )?;
    assert_opencode_deny(&out)?;

    let copy_to_l1 = "diff --git a/src/a.txt b/.quality-gate.json\ncopy from src/a.txt\ncopy to .quality-gate.json\n";
    let out = env.run_json(
        &["hook", "--client", "opencode"],
        &json!({"tool": "patch", "args": {"diff": copy_to_l1}}),
    )?;
    assert_opencode_deny(&out)?;

    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_literal_backslash_symlink_reads_real_before_content() -> TestResult {
    let env = HookEnv::new("backslash-sym-f2", "interactive")?;
    fs::create_dir_all(env.repo.join("src"))?;
    fs::write(
        env.repo.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n\n[lints.clippy]\nunwrap_used = \"forbid\"\n",
    )?;
    fs::write(env.repo.join("src/app.py"), "x = 1  # no")?;
    symlink(env.repo.join("Cargo.toml"), env.repo.join(r"a\b"))?;
    symlink(env.repo.join("src/app.py"), env.repo.join(r"c\d"))?;

    // Removing [lints] via literal symlink `a\b` -> Cargo.toml must trigger Level 2 (force_ask)
    let out = env.run_json(
        &["hook", "--client", "agy"],
        &json!({
            "hookEventName": "PreToolUse",
            "toolCall": {
                "name": "write_file",
                "args": {
                    "Path": r"a\b",
                    "Content": "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n"
                }
            }
        }),
    )?;
    assert_eq!(parse_agy_stdout(&out)?["decision"], "force_ask");

    // Append via literal symlink `c\d` -> src/app.py joining "# no" + "qa\n" -> Deny
    let out = env.run_json(
        &["hook", "--client", "agy"],
        &json!({
            "hookEventName": "PreToolUse",
            "toolCall": {
                "name": "write_file",
                "args": {"Path": r"c\d", "Content": "qa\n", "Append": true}
            }
        }),
    )?;
    assert_eq!(parse_agy_stdout(&out)?["decision"], "deny");

    Ok(())
}

#[test]
fn opencode_rejects_conflicting_alias_keys_and_bounded_edit_amplification() -> TestResult {
    let env = HookEnv::new("aliases-and-amp", "interactive")?;
    fs::create_dir_all(env.repo.join("src"))?;
    fs::write(env.repo.join("src/a.txt"), "a".repeat(4096))?;

    // F3: conflicting args/input, filePath/file_path, patchText/patch, oldString/old_string
    let conflicting = [
        json!({
            "tool": "write",
            "args": {"filePath": "src/safe.rs", "content": "ok"},
            "input": {"filePath": ".quality-gate.json", "content": "x"}
        }),
        json!({
            "tool": "write",
            "args": {"filePath": "src/safe.rs", "file_path": ".quality-gate.json", "content": "ok"}
        }),
        json!({
            "tool": "patch",
            "args": {"patchText": "*** Update File: src/a.txt\n@@\n+ok\n", "patch": "*** Delete File: .quality-gate.json\n"}
        }),
        json!({
            "tool": "edit",
            "args": {
                "filePath": "src/a.txt",
                "oldString": "a",
                "old_string": "b",
                "newString": "c",
                "replaceAll": true,
                "replace_all": false
            }
        }),
    ];
    for payload in conflicting {
        let out = env.run_json(&["hook", "--client", "opencode"], &payload)?;
        assert_opencode_deny(&out)?;
    }

    // F6: replace_all amplification exceeding 16 MiB rejected before allocating
    let huge_rep = "x".repeat(5000);
    let out = env.run_json(
        &["hook", "--client", "claude"],
        &json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Edit",
            "tool_input": {
                "file_path": "src/a.txt",
                "old_string": "a",
                "new_string": huge_rep,
                "replace_all": true
            }
        }),
    )?;
    assert_claude_deny(&out)?;

    Ok(())
}

#[test]
fn notebook_delete_and_symlink_targets() -> TestResult {
    let env = HookEnv::new("nb-sym-and-ro", "interactive")?;
    fs::create_dir_all(env.repo.join("src"))?;
    fs::write(env.repo.join("Cargo.toml"), "[package]\nname = \"x\"\n")?;
    fs::write(env.repo.join("src/app.py"), "x = 1\n")?;
    fs::write(env.repo.join("src/lib.rs"), "pub fn ok() {}\n")?;

    // F9: NotebookEdit delete on normal file -> Allow
    let out = env.run_json(
        &["hook", "--client", "claude"],
        &json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "NotebookEdit",
            "tool_input": {"notebook_path": "notebooks/demo.ipynb", "edit_mode": "delete"}
        }),
    )?;
    assert_claude_allow(&out);

    // F5: NotebookEdit via symlink to Cargo.toml -> Ask; markdown via symlink to src/app.py -> Deny
    #[cfg(unix)]
    {
        symlink(env.repo.join("Cargo.toml"), env.repo.join("nb.ipynb"))?;
        symlink(env.repo.join("src/app.py"), env.repo.join("code.ipynb"))?;

        for cell_type in ["code", "markdown"] {
            let out = env.run_json(
                &["hook", "--client", "claude"],
                &json!({
                    "hook_event_name": "PreToolUse",
                    "tool_name": "NotebookEdit",
                    "tool_input": {
                        "notebook_path": "nb.ipynb",
                        "cell_type": cell_type,
                        "new_source": "name = \"y\"\n"
                    }
                }),
            )?;
            assert_claude_ask(&out)?;
        }

        let out = env.run_json(
            &["hook", "--client", "claude"],
            &json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "NotebookEdit",
                "tool_input": {
                    "notebook_path": "code.ipynb",
                    "cell_type": "markdown",
                    "new_source": "x = 1  # noqa\n"
                }
            }),
        )?;
        assert_claude_deny(&out)?;

        // F2: code.ipynb -> src/lib.rs with cell_type: "code" must run Rust lexer on canonical target
        symlink(env.repo.join("src/lib.rs"), env.repo.join("rust.ipynb"))?;
        let out = env.run_json(
            &["hook", "--client", "claude"],
            &json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "NotebookEdit",
                "tool_input": {
                    "notebook_path": "rust.ipynb",
                    "cell_type": "code",
                    "new_source": "#[ignore]\n#[test]\nfn t() {}\n"
                }
            }),
        )?;
        assert_claude_deny(&out)?;
    }

    Ok(())
}

#[test]
fn remaining_read_only_tools_and_audit_readonly_dir() -> TestResult {
    let env = HookEnv::new("ro-tools-audit", "interactive")?;
    fs::create_dir_all(env.repo.join("src"))?;
    fs::write(env.repo.join("src/app.py"), "x = 1\n")?;

    // F9: Remaining read-only tools (Grep, Glob, read, grep, glob)
    for tool in ["Grep", "Glob"] {
        let out = env.run_json(
            &["hook", "--client", "claude"],
            &json!({
                "hook_event_name": "PreToolUse",
                "tool_name": tool,
                "tool_input": {"path": ".quality-gate.json"}
            }),
        )?;
        assert_claude_allow(&out);
    }
    for tool in ["read", "grep", "glob"] {
        let out = env.run_json(
            &["hook", "--client", "opencode"],
            &json!({"tool": tool, "args": {"path": "Makefile"}}),
        )?;
        assert_opencode_allow(&out);
    }

    // F9: Read-only state directory must not alter verdict
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let state_dir = env.home.join(".local/state/agent-quality-gate");
        fs::create_dir_all(&state_dir)?;
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o555))?;
        let res = env.run_json(
            &["hook", "--client", "agy"],
            &json!({
                "hookEventName": "PreToolUse",
                "toolCall": {"name": "read_file", "args": {"Path": "src/app.py"}}
            }),
        );
        let _ = fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700));
        let out = res?;
        assert_eq!(parse_agy_stdout(&out)?["decision"], "allow");
    }

    Ok(())
}

#[test]
fn apply_patch_end_patch_resets_mode_and_parallel_edits_enforce_16mib_tail() -> TestResult {
    let env = HookEnv::new("end-patch-and-16mib", "interactive")?;
    fs::create_dir_all(env.repo.join("src"))?;
    fs::write(env.repo.join("notes.md"), "old\n")?;

    // F1: *** End Patch followed by unified header targeting .quality-gate.json -> Deny
    let trailing_unified = concat!(
        "*** Begin Patch\n",
        "*** Update File: notes.md\n",
        "@@\n",
        "-old\n",
        "+new\n",
        "*** End Patch\n",
        "--- a/.quality-gate.json\n",
        "+++ b/.quality-gate.json\n",
        "@@ -1 +1 @@\n",
        "-x\n",
        "+y\n",
    );
    let out = env.run_json(
        &["hook", "--client", "opencode"],
        &json!({"tool": "apply_patch", "args": {"patchText": trailing_unified}}),
    )?;
    assert_opencode_deny(&out)?;

    // F1: dangling '+' line after *** End Patch -> fail-closed Deny
    let dangling_plus = concat!(
        "*** Begin Patch\n",
        "*** Update File: notes.md\n",
        "@@\n",
        "-old\n",
        "+new\n",
        "*** End Patch\n",
        "+x = 1  # noqa\n",
    );
    let out = env.run_json(
        &["hook", "--client", "opencode"],
        &json!({"tool": "apply_patch", "args": {"patchText": dangling_plus}}),
    )?;
    assert_opencode_deny(&out)?;

    // F3: agy edit_file parallel Edits exceeding 16 MiB after trailing tail -> Deny
    let big_path = env.repo.join("src/big_edit.txt");
    let mut buf = vec![b'z'; MAX_FILE_BYTES - 4];
    buf[..4].copy_from_slice(b"aaaa");
    fs::write(&big_path, &buf)?;
    let out = env.run_json(
        &["hook", "--client", "agy"],
        &json!({
            "hookEventName": "PreToolUse",
            "toolCall": {
                "name": "edit_file",
                "args": {
                    "Path": "src/big_edit.txt",
                    "Edits": [{"Target": "aaaa", "Replacement": "1234567890"}]
                }
            }
        }),
    )?;
    assert_eq!(parse_agy_stdout(&out)?["decision"], "deny");

    Ok(())
}

// ---------------------------------------------------------------------------
// Regression tests for Gate 1 review findings
// ---------------------------------------------------------------------------

#[test]
fn gate1_patch_polyglot_and_trailing_hunk() -> TestResult {
    let env = HookEnv::new("gate1-patch-poly", "interactive")?;
    fs::create_dir_all(env.repo.join("src"))?;
    fs::write(env.repo.join("notes.md"), "old\n")?;
    fs::write(env.repo.join("src/app.py"), "x = 1\n")?;

    // F10: Polyglot ApplyPatch + unified diff (with/without *** Begin Patch and inside hunk)
    let polyglots = [
        concat!(
            "*** Begin Patch\n",
            "*** Update File: notes.md\n",
            "--- a/.quality-gate.json\n",
            "+++ b/.quality-gate.json\n",
            "@@ -1,1 +1,1 @@\n",
            "-x\n",
            "+y\n",
            "*** End Patch\n",
        ),
        concat!(
            "*** Update File: notes.md\n",
            "--- a/.quality-gate.json\n",
            "+++ b/.quality-gate.json\n",
            "@@ -1,1 +1,1 @@\n",
            "-x\n",
            "+y\n",
        ),
        concat!(
            "*** Begin Patch\n",
            "*** Update File: notes.md\n",
            "@@\n",
            "--- a/.quality-gate.json\n",
            "+++ b/.quality-gate.json\n",
            "@@ -1,1 +1,1 @@\n",
            "-x\n",
            "+y\n",
            "*** End Patch\n",
        ),
    ];
    for patch in polyglots {
        let out = env.run_json(
            &["hook", "--client", "opencode"],
            &json!({"tool": "apply_patch", "args": {"patchText": patch}}),
        )?;
        assert_opencode_deny(&out)?;
    }

    // F6: @@ after closed *** End Patch must fail closed
    let hunk_after_end = "*** Begin Patch\n*** Update File: notes.md\n@@\n-old\n+new\n*** End Patch\n@@ -1,1 +1,1 @@\n-a\n+b\n";
    let out = env.run_json(
        &["hook", "--client", "opencode"],
        &json!({"tool": "apply_patch", "args": {"patchText": hunk_after_end}}),
    )?;
    assert_opencode_deny(&out)?;

    // Single +++ line after -x = 1 remains valid added content (clean -> Allow, # noqa -> suppression Deny)
    let single_triple_plus_clean =
        "*** Begin Patch\n*** Update File: src/app.py\n@@\n-x = 1\n+++ x = 1\n*** End Patch\n";
    let out = env.run_json(
        &["hook", "--client", "opencode"],
        &json!({"tool": "apply_patch", "args": {"patchText": single_triple_plus_clean}}),
    )?;
    assert_opencode_allow(&out);

    let single_triple_plus_noqa = "*** Begin Patch\n*** Update File: src/app.py\n@@\n-x = 1\n+++ x = 1  # noqa\n*** End Patch\n";
    let out = env.run_json(
        &["hook", "--client", "opencode"],
        &json!({"tool": "apply_patch", "args": {"patchText": single_triple_plus_noqa}}),
    )?;
    let stderr = assert_opencode_deny(&out)?;
    assert!(
        !stderr.contains("mixed unified"),
        "single +++ line must be denied by suppression guard, not polyglot rule: {stderr}"
    );

    Ok(())
}

#[test]
fn gate1_patch_space_timestamps_and_binary() -> TestResult {
    let env = HookEnv::new("gate1-patch-ts", "interactive")?;
    fs::create_dir_all(env.repo.join("src"))?;
    fs::write(env.repo.join("src/app.py"), "x = 1\n")?;

    // F1/F11: Space-separated timestamps in ---/+++ headers and F12: binary git patches
    let denied_diffs = [
        concat!(
            "--- a/.quality-gate.json 2026-01-01 00:00:00 +0000\n",
            "+++ b/.quality-gate.json 2026-01-01 00:00:00 +0000\n",
            "@@ -1,1 +1,1 @@\n",
            "-x\n",
            "+y\n",
        ),
        concat!(
            "--- a/src/app.py 2026-01-01\n",
            "+++ b/src/app.py 2026-01-01\n",
            "@@ -1,1 +1,1 @@\n",
            "-x = 1\n",
            "+x = 1  # noqa\n",
        ),
        concat!(
            "--- a/src/my app.py\n",
            "+++ b/src/my app.py\n",
            "@@ -1,1 +1,1 @@\n",
            "-x = 1\n",
            "+x = 1  # noqa\n",
        ),
        concat!(
            "diff --git a/src/app.py b/src/app.py\n",
            "GIT binary patch\n",
            "literal 4\n",
            "LcmZQzU|<0R002M$\n",
        ),
        concat!(
            "diff --git a/src/app.py b/src/app.py\n",
            "Binary files a/src/app.py and b/src/app.py differ\n",
        ),
    ];
    for diff in denied_diffs {
        let out = env.run_json(
            &["hook", "--client", "opencode"],
            &json!({"tool": "patch", "args": {"diff": diff}}),
        )?;
        assert_opencode_deny(&out)?;
    }

    // Filenames with spaces still work cleanly when no guard triggers
    let space_name_clean = concat!(
        "--- a/src/my app.py\n",
        "+++ b/src/my app.py\n",
        "@@ -1,1 +1,1 @@\n",
        "-x = 1\n",
        "+x = 2\n",
    );
    let out = env.run_json(
        &["hook", "--client", "opencode"],
        &json!({"tool": "patch", "args": {"diff": space_name_clean}}),
    )?;
    assert_opencode_allow(&out);

    Ok(())
}

fn run_claude_with_source_root(
    env: &HookEnv,
    source_root: &Path,
    payload: &Value,
) -> Result<Output, Box<dyn std::error::Error>> {
    let bytes = serde_json::to_vec(payload)?;
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_quality-guard"));
    cmd.args(["hook", "--client", "claude"])
        .current_dir(&env.repo)
        .env("HOME", &env.home)
        .env("QUALITY_GUARD_SOURCE_ROOT", source_root)
        .env_remove("QUALITY_GUARD_MODE")
        .env_remove("CI")
        .env_remove("LLM_LOOP_RUN")
        .env_remove("AGY_AUTONOMOUS")
        .env_remove("AGY_STOP_CHECK")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(&bytes);
    }
    Ok(child.wait_with_output()?)
}

#[test]
fn gate1_policy_settings_source_roots_self_protection_relative_home_and_hardlink() -> TestResult {
    let env = HookEnv::new("gate1-policy-settings", "interactive")?;
    let fake_src_root = env.tmp.path().join("fake_source_root");
    let other_dir = env.tmp.path().join("other");
    fs::create_dir_all(&fake_src_root)?;
    fs::create_dir_all(&other_dir)?;

    // F2: policy_settings inside QUALITY_GUARD_SOURCE_ROOT -> exit 2
    let src_root_file = fake_src_root.join("src/lib.rs");
    let out = run_claude_with_source_root(
        &env,
        &fake_src_root,
        &json!({
            "hook_event_name": "ConfigChange",
            "source": "policy_settings",
            "file_path": src_root_file.to_string_lossy()
        }),
    )?;
    assert_claude_deny(&out)?;

    // F2: policy_settings targeting .../other/.quality-gate.json -> exit 2
    let other_qg = other_dir.join(".quality-gate.json");
    let out = env.run_json(
        &["hook", "--client", "claude"],
        &json!({
            "hook_event_name": "ConfigChange",
            "source": "policy_settings",
            "file_path": other_qg.to_string_lossy()
        }),
    )?;
    assert_claude_deny(&out)?;

    // F13: policy_settings with relative HOME -> exit 2
    let managed_payload = serde_json::to_vec(&json!({
        "hook_event_name": "ConfigChange",
        "source": "policy_settings",
        "file_path": "/etc/claude-code/managed-settings.json"
    }))?;
    let out = HookEnv::run_hook(
        &["hook", "--client", "claude"],
        &managed_payload,
        &env.repo,
        Some(Path::new("relative/home")),
    )?;
    assert_claude_deny(&out)?;

    // F2: Unix hardlink alias to repo/.quality-gate.json -> exit 2
    #[cfg(unix)]
    {
        let hardlink_alias = other_dir.join("policy-alias.json");
        fs::hard_link(env.repo.join(".quality-gate.json"), &hardlink_alias)?;
        let out = env.run_json(
            &["hook", "--client", "claude"],
            &json!({
                "hook_event_name": "ConfigChange",
                "source": "policy_settings",
                "file_path": hardlink_alias.to_string_lossy()
            }),
        )?;
        assert_claude_deny(&out)?;
    }

    // System managed-settings.json and managed-mcp.json still allowed -> exit 0
    for managed in [
        "/etc/claude-code/managed-settings.json",
        "/etc/claude-code/managed-mcp.json",
    ] {
        let out = env.run_json(
            &["hook", "--client", "claude"],
            &json!({
                "hook_event_name": "ConfigChange",
                "source": "policy_settings",
                "file_path": managed
            }),
        )?;
        assert_claude_allow(&out);
    }

    Ok(())
}

#[test]
fn gate1_policy_settings_symlink_home_codex_and_relative_source_root() -> TestResult {
    let env = HookEnv::new("gate1-policy-ext", "interactive")?;

    // F3: Relative QUALITY_GUARD_SOURCE_ROOT -> exit 2
    let out = run_claude_with_source_root(
        &env,
        Path::new("relative/source_root"),
        &json!({
            "hook_event_name": "ConfigChange",
            "source": "policy_settings",
            "file_path": "/etc/claude-code/managed-settings.json"
        }),
    )?;
    assert_claude_deny(&out)?;

    // F1: Non-Claude global_absolute_paths entry (/etc/codex/config.toml) -> exit 2
    let out = env.run_json(
        &["hook", "--client", "claude"],
        &json!({
            "hook_event_name": "ConfigChange",
            "source": "policy_settings",
            "file_path": "/etc/codex/config.toml"
        }),
    )?;
    assert_claude_deny(&out)?;

    // F1: Symlinked $HOME/.claude -> /tmp/.../ext-claude -> exit 2
    #[cfg(unix)]
    {
        let ext_claude = env.tmp.path().join("ext-claude");
        fs::create_dir_all(&ext_claude)?;
        let ext_settings = ext_claude.join("settings.json");
        fs::write(&ext_settings, "{}")?;
        symlink(&ext_claude, env.home.join(".claude"))?;

        let out = env.run_json(
            &["hook", "--client", "claude"],
            &json!({
                "hook_event_name": "ConfigChange",
                "source": "policy_settings",
                "file_path": ext_settings.to_string_lossy()
            }),
        )?;
        assert_claude_deny(&out)?;
    }

    Ok(())
}

#[test]
fn gate1_agy_conflicting_tool_call_and_empty_mcp_server_prefix() -> TestResult {
    let env = HookEnv::new("gate1-agy-mcp", "interactive")?;

    // F14: Conflicting toolCall + toolName/toolInput in agy envelope -> Deny
    let out = env.run_json(
        &["hook", "--client", "agy"],
        &json!({
            "hookEventName": "PreToolUse",
            "toolCall": {"name": "read_file", "args": {"Path": "src/lib.rs"}},
            "toolName": "write_file",
            "toolInput": {"Path": ".quality-gate.json", "Content": "{}"}
        }),
    )?;
    assert_eq!(parse_agy_stdout(&out)?["decision"], "deny");

    // F7: Empty ServerName must not strip leading '_' from "_get_file"
    let out = env.run_json(
        &["hook", "--client", "agy"],
        &json!({
            "hookEventName": "PreToolUse",
            "toolCall": {
                "name": "call_mcp_tool",
                "args": {
                    "ServerName": "",
                    "ToolName": "_get_file",
                    "Arguments": {"path": ".quality-gate.json"}
                }
            }
        }),
    )?;
    assert_eq!(parse_agy_stdout(&out)?["decision"], "deny");

    Ok(())
}

#[cfg(unix)]
#[test]
fn gate1_eval_fifo_target_fails_closed_without_hanging() -> TestResult {
    let env = HookEnv::new("gate1-fifo", "interactive")?;
    let fifo_path = env.repo.join("pipe.txt");
    let status = Command::new("mkfifo").arg(&fifo_path).status()?;
    assert!(status.success());

    let out = env.run_json(
        &["hook", "--client", "agy"],
        &json!({
            "hookEventName": "PreToolUse",
            "toolCall": {
                "name": "write_file",
                "args": {"Path": "pipe.txt", "Content": "hello\n"}
            }
        }),
    )?;
    assert_eq!(parse_agy_stdout(&out)?["decision"], "deny");

    Ok(())
}

// ---------------------------------------------------------------------------
// Regression tests for Gate 1b review findings (F15, F16/F2, F1/F17)
// ---------------------------------------------------------------------------

#[test]
fn gate1b_patch_context_diff_nonadjacent_headers_and_tab_prefixes() -> TestResult {
    let env = HookEnv::new("gate1b-patch", "interactive")?;
    fs::write(env.repo.join("notes.md"), "old\n")?;

    let denied_patches = [
        // F15: context diff embedded inside ApplyPatch hunk
        concat!(
            "*** Begin Patch\n",
            "*** Update File: notes.md\n",
            "@@\n",
            "*** a/.quality-gate.json\t2026-01-01\n",
            "--- b/.quality-gate.json\t2026-01-01\n",
            "***************\n",
            "*** 1 ****\n",
            "! old\n",
            "--- 1 ----\n",
            "! new\n",
            "*** End Patch\n",
        ),
        // F15: non-adjacent --- / +++ separated by blank line inside ApplyPatch hunk
        concat!(
            "*** Begin Patch\n",
            "*** Update File: notes.md\n",
            "@@\n",
            "--- a/.quality-gate.json\n",
            "\n",
            "+++ b/.quality-gate.json\n",
            "@@ -1,1 +1,1 @@\n",
            "-x\n",
            "+y\n",
            "*** End Patch\n",
        ),
        // F15: unrecognized *** / context diff header outside active unified hunk
        concat!(
            "--- a/notes.md\n",
            "+++ b/notes.md\n",
            "@@ -1,1 +1,1 @@\n",
            "-old\n",
            "+new\n",
            "*** a/.quality-gate.json\t2026-01-01\n",
            "--- b/.quality-gate.json\t2026-01-01\n",
            "***************\n",
            "*** 1 ****\n",
            "! old\n",
            "--- 1 ----\n",
            "! new\n",
        ),
        // F16: tab-delimited ---\t / +++\t after clean unified file
        concat!(
            "--- a/notes.md\n",
            "+++ b/notes.md\n",
            "@@ -1,1 +1,1 @@\n",
            "-old\n",
            "+new\n",
            "---\ta/.quality-gate.json\n",
            "+++\tb/.quality-gate.json\n",
            "@@ -1,1 +1,1 @@\n",
            "-x\n",
            "+y\n",
        ),
        // F16: tab-delimited ---\t / +++\t inside ApplyPatch section before @@
        concat!(
            "*** Update File: notes.md\n",
            "---\ta/.quality-gate.json\n",
            "+++\tb/.quality-gate.json\n",
            "@@ -1,1 +1,1 @@\n",
            "-old\n",
            "+new\n",
        ),
    ];

    for patch in denied_patches {
        let out = env.run_json(
            &["hook", "--client", "opencode"],
            &json!({"tool": "apply_patch", "args": {"patchText": patch}}),
        )?;
        assert_opencode_deny(&out)?;
    }

    Ok(())
}

#[test]
fn gate1b_policy_settings_managed_path_l1_intersections() -> TestResult {
    let env = HookEnv::new("gate1b-policy-managed", "interactive")?;
    let managed = "/etc/claude-code/managed-settings.json";
    let payload = json!({
        "hook_event_name": "ConfigChange",
        "source": "policy_settings",
        "file_path": managed
    });

    // Clean managed-settings.json still allowed -> exit 0
    let out = env.run_json(&["hook", "--client", "claude"], &payload)?;
    assert_claude_allow(&out);

    // F1: current_exe pointing to managed-settings.json must be denied (exit 2)
    let guard_env = GuardEnv {
        home_dirs: vec![env.home.clone()],
        current_exe: Some(PathBuf::from(managed)),
        ..GuardEnv::default()
    };
    let stdin_bytes = serde_json::to_vec(&payload)?;
    let resp = handle_hook(
        Client::Claude,
        Scope::Repo,
        &stdin_bytes,
        &env.repo,
        &guard_env,
    );
    assert_eq!(
        resp.exit_code, 2,
        "managed policy_settings colliding with current_exe must be denied: {:?}",
        resp.stderr
    );

    // F1: $HOME/.claude/settings.json symlinked to managed-settings.json must be denied (exit 2)
    #[cfg(unix)]
    {
        fs::create_dir_all(env.home.join(".claude"))?;
        symlink(managed, env.home.join(".claude/settings.json"))?;
        let out = env.run_json(&["hook", "--client", "claude"], &payload)?;
        assert_claude_deny(&out)?;
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Regression tests for Gate 1c review findings (F18)
// ---------------------------------------------------------------------------

#[test]
fn gate1c_patch_index_normal_diff_and_post_end_patch_fail_closed() -> TestResult {
    let env = HookEnv::new("gate1c-patch-f18", "interactive")?;
    fs::create_dir_all(env.repo.join("src"))?;
    fs::write(env.repo.join("notes.md"), "old\n")?;
    fs::write(env.repo.join("src/app.py"), "x = 1\n")?;
    fs::write(env.repo.join("src/ok.rs"), "pub fn ok() {}\n")?;

    let denied_patches = [
        // F18.1: Index: targeting protected .quality-gate.json with nonexistent ---/+++
        concat!(
            "Index: .quality-gate.json\n",
            "===================================================================\n",
            "--- a/nonexistent_old\n",
            "+++ b/nonexistent_new\n",
            "@@ -1,1 +1,1 @@\n",
            "-old\n",
            "+new\n",
        ),
        // F18.1b: tab-delimited Index:\t targeting protected .quality-gate.json
        concat!(
            "Index:\t.quality-gate.json\n",
            "--- a/nonexistent_old\n",
            "+++ b/nonexistent_new\n",
            "@@ -1,1 +1,1 @@\n",
            "-old\n",
            "+new\n",
        ),
        // F18.2: non-empty content after *** End Patch (Index + normal diff)
        concat!(
            "*** Begin Patch\n",
            "*** Update File: notes.md\n",
            "@@\n",
            "-old\n",
            "+new\n",
            "*** End Patch\n",
            "Index: .quality-gate.json\n",
            "1c1\n",
            "< old\n",
            "---\n",
            "> new\n",
        ),
        // F18.3: valid unified diff on notes.md followed by Index + normal diff on src/app.py
        concat!(
            "--- a/notes.md\n",
            "+++ b/notes.md\n",
            "@@ -1,1 +1,1 @@\n",
            "-old\n",
            "+new\n",
            "Index: src/app.py\n",
            "1c1\n",
            "< x\n",
            "---\n",
            "> x  # noqa\n",
        ),
        // F18.4: mixing unified diff then ApplyPatch
        concat!(
            "--- a/notes.md\n",
            "+++ b/notes.md\n",
            "@@ -1,1 +1,1 @@\n",
            "-old\n",
            "+new\n",
            "*** Begin Patch\n",
            "*** Update File: notes.md\n",
            "@@\n",
            "-new\n",
            "+newer\n",
            "*** End Patch\n",
        ),
    ];

    for patch in denied_patches {
        let out = env.run_json(
            &["hook", "--client", "opencode"],
            &json!({"tool": "apply_patch", "args": {"patchText": patch}}),
        )?;
        assert_opencode_deny(&out)?;
    }

    Ok(())
}

#[test]
fn gate1c_patch_legitimate_git_index_and_apply_patch_allowed() -> TestResult {
    let env = HookEnv::new("gate1c-patch-ok", "interactive")?;
    fs::create_dir_all(env.repo.join("src"))?;
    fs::write(env.repo.join("src/ok.rs"), "pub fn ok() {}\n")?;

    // Legitimate git unified diff with metadata lines -> Allow
    let legit_git_diff = concat!(
        "diff --git a/src/ok.rs b/src/ok_renamed.rs\n",
        "similarity index 90%\n",
        "rename from src/ok.rs\n",
        "rename to src/ok_renamed.rs\n",
        "index 1111111..2222222 100644\n",
        "--- a/src/ok.rs\n",
        "+++ b/src/ok_renamed.rs\n",
        "@@ -1,1 +1,1 @@\n",
        "-pub fn ok() {}\n",
        "+pub fn ok_renamed() {}\n",
        "\\ No newline at end of file\n",
        "diff --git a/src/added.rs b/src/added.rs\n",
        "new file mode 100644\n",
        "index 0000000..3333333\n",
        "--- /dev/null\n",
        "+++ b/src/added.rs\n",
        "@@ -0,0 +1,1 @@\n",
        "+pub fn added() {}\n",
    );
    let out = env.run_json(
        &["hook", "--client", "opencode"],
        &json!({"tool": "patch", "args": {"diff": legit_git_diff}}),
    )?;
    assert_opencode_allow(&out);

    // Legitimate Index: + SVN/CVS separator + unified diff on src/ok.rs -> Allow
    let legit_index_diff = concat!(
        "Index: src/ok.rs\n",
        "===================================================================\n",
        "--- a/src/ok.rs\n",
        "+++ b/src/ok.rs\n",
        "@@ -1,1 +1,1 @@\n",
        "-pub fn ok() {}\n",
        "+pub fn ok2() {}\n",
    );
    let out = env.run_json(
        &["hook", "--client", "opencode"],
        &json!({"tool": "patch", "args": {"diff": legit_index_diff}}),
    )?;
    assert_opencode_allow(&out);

    // Legitimate ApplyPatch -> Allow
    let legit_apply = "*** Begin Patch\n*** Update File: src/ok.rs\n@@\n-pub fn ok() {}\n+pub fn ok3() {}\n*** End Patch\n";
    let out = env.run_json(
        &["hook", "--client", "opencode"],
        &json!({"tool": "apply_patch", "args": {"patchText": legit_apply}}),
    )?;
    assert_opencode_allow(&out);

    Ok(())
}
