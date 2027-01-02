//! Integration tests for `quality-guard hook` client adapters (`agy`, `claude`, `opencode`),
//! `--scope repo|global`, standard mutations, symlink anti-bypass, `NotebookEdit`,
//! `apply_patch`, `ConfigChange`, read-only/MCP dispatch, and isolated `audit.jsonl`.

mod common;
#[path = "common/git_wrapper.rs"]
mod git_wrapper;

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
            .env_remove("LLM_LOOP_ROLE")
            .env_remove("LLM_LOOP_UNLOCK")
            .env_remove("LLM_LOOP_TURN")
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

fn write_full_perimeter_config(env: &HookEnv) -> TestResult {
    let cfg = json!({
        "schema_version": 1,
        "min_engine_version": "0.1.0",
        "mode": "interactive",
        "perimeter": "full",
        "protect": {
            "extra_globs": [],
            "ignore_suppression_paths": ["notebooks/ignored/*.ipynb"]
        }
    });
    fs::write(
        env.repo.join(".quality-gate.json"),
        serde_json::to_string(&cfg)?,
    )?;
    Ok(())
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
    assert_eq!(parse_agy_stdout(&out)?["decision"], "deny");

    // Outside git repository in --scope repo -> fail-closed
    let outside = env.tmp.path().join("outside");
    fs::create_dir_all(&outside)?;
    let out = HookEnv::run_hook(
        &["hook", "--client", "claude", "--scope", "repo"],
        serde_json::to_vec(&json!({
            "hook_event_name": "PreToolUse",
            "cwd": outside.to_string_lossy(),
            "tool_name": "Write",
            "tool_input": {"file_path": "notes.txt", "content": "ok\n"}
        }))?
        .as_slice(),
        &outside,
        Some(&env.home),
    )?;
    assert_claude_deny(&out)?;

    // Missing .quality-gate.json in git repo -> fail-closed for mutating tool
    fs::remove_file(env.repo.join(".quality-gate.json"))?;
    let out = env.run_json(
        &["hook", "--client", "agy", "--scope", "repo"],
        &json!({
            "hookEventName": "PreToolUse",
            "toolCall": {"name": "write_file", "args": {"Path": "src/a.rs", "Content": "ok\n"}}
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
                "toolCall": {"name": "write_file", "args": {"Path": "src/a.rs", "Content": "ok\n"}}
            }),
        )?;
        assert_eq!(parse_agy_stdout(&out)?["decision"], "deny");
        fs::remove_file(env.repo.join(".quality-gate.json"))?;
    }
    Ok(())
}

#[test]
fn rejects_corrupted_or_future_version_config_for_mutating_tools() -> TestResult {
    let env = HookEnv::new("repo-root-config-errors", "interactive")?;

    // Corrupted .quality-gate.json -> fail-closed
    fs::write(env.repo.join(".quality-gate.json"), "{broken json")?;
    let out = env.run_json(
        &["hook", "--client", "claude"],
        &json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Write",
            "tool_input": {"file_path": "src/a.rs", "content": "ok\n"}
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
        &json!({"tool": "write", "args": {"filePath": "src/a.rs", "content": "ok\n"}}),
    )?;
    assert_opencode_deny(&out)?;
    Ok(())
}

fn write_machine_config(home: &Path, raw: &str) -> TestResult {
    let dir = home.join(".config/agent-quality-gate");
    fs::create_dir_all(&dir)?;
    fs::write(dir.join("config.json"), raw)?;
    Ok(())
}

#[test]
fn scope_global_works_outside_git_with_level1_only() -> TestResult {
    let env = HookEnv::new("scope-global", "interactive")?;
    write_machine_config(
        &env.home,
        r#"{"schema_version":1,"global_perimeter":"agent-configs"}"#,
    )?;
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

struct GlobalScopeFixture {
    outside: PathBuf,
    agy: Vec<u8>,
    claude: Vec<u8>,
    opencode: Vec<u8>,
}

fn global_scope_fixture(env: &HookEnv) -> Result<GlobalScopeFixture, Box<dyn std::error::Error>> {
    let outside = env.tmp.path().join("outside");
    fs::create_dir_all(&outside)?;
    let target = env.home.join(".claude/settings.json");
    let claude = serde_json::to_vec(&json!({
        "hook_event_name": "PreToolUse",
        "cwd": outside.to_string_lossy(),
        "tool_name": "Write",
        "tool_input": {"file_path": target.to_string_lossy(), "content": "{}"}
    }))?;
    let agy = serde_json::to_vec(&json!({
        "hookEventName": "PreToolUse",
        "cwd": outside.to_string_lossy(),
        "toolCall": {"name": "write_file", "args": {
            "Path": target.to_string_lossy(), "Content": "{}"
        }}
    }))?;
    let opencode = serde_json::to_vec(&json!({
        "cwd": outside.to_string_lossy(),
        "tool": "write",
        "args": {"filePath": target.to_string_lossy(), "content": "{}"}
    }))?;
    Ok(GlobalScopeFixture {
        outside,
        agy,
        claude,
        opencode,
    })
}

fn assert_global_result(
    env: &HookEnv,
    fixture: &GlobalScopeFixture,
    client: &str,
    payload: &[u8],
    allow: bool,
) -> TestResult {
    let out = HookEnv::run_hook(
        &["hook", "--client", client, "--scope", "global"],
        payload,
        &fixture.outside,
        Some(&env.home),
    )?;
    match (client, allow) {
        ("agy", true) => assert_eq!(parse_agy_stdout(&out)?, json!({"decision": "allow"})),
        ("agy", false) => assert_eq!(parse_agy_stdout(&out)?["decision"], "deny"),
        ("claude", true) => assert_claude_allow(&out),
        ("claude", false) => {
            assert_claude_deny(&out)?;
        }
        ("opencode", true) => assert_opencode_allow(&out),
        ("opencode", false) => {
            assert_opencode_deny(&out)?;
        }
        (other, _) => {
            return Err(format!("unknown client '{other}' in assert_global_result").into());
        }
    }
    Ok(())
}

fn assert_global_all_clients(
    env: &HookEnv,
    fixture: &GlobalScopeFixture,
    allow: bool,
) -> TestResult {
    for (client, payload) in [
        ("agy", fixture.agy.as_slice()),
        ("claude", fixture.claude.as_slice()),
        ("opencode", fixture.opencode.as_slice()),
    ] {
        assert_global_result(env, fixture, client, payload, allow)?;
    }
    Ok(())
}

#[test]
fn scope_global_missing_or_broken_config_fails_closed() -> TestResult {
    let env = HookEnv::new("scope-global-fail-closed", "interactive")?;
    let fixture = global_scope_fixture(&env)?;

    // Missing config.json -> fail-closed Deny for every client.
    assert_global_all_clients(&env, &fixture, false)?;

    // Broken config.json / unknown field / wrong schema -> fail-closed Deny.
    for raw in [
        "{broken",
        r#"{"schema_version":1,"global_perimeter":"off","unknown":true}"#,
        r#"{"schema_version":2,"global_perimeter":"off"}"#,
        r#"{"schema_version":1,"global_perimeter":"strict"}"#,
        r#"{"schema_version":1,"schema_version":1,"global_perimeter":"off"}"#,
    ] {
        write_machine_config(&env.home, raw)?;
        assert_global_result(&env, &fixture, "claude", &fixture.claude, false)?;
    }

    // Symlinked config.json -> fail-closed Deny.
    #[cfg(unix)]
    {
        write_machine_config(
            &env.home,
            r#"{"schema_version":1,"global_perimeter":"off"}"#,
        )?;
        let real = env.tmp.path().join("real-config.json");
        fs::write(&real, r#"{"schema_version":1,"global_perimeter":"off"}"#)?;
        let link = env.home.join(".config/agent-quality-gate/config.json");
        fs::remove_file(&link)?;
        symlink(&real, &link)?;
        assert_global_result(&env, &fixture, "claude", &fixture.claude, false)?;
    }
    Ok(())
}

#[test]
fn scope_global_off_is_noop_allow_for_all_clients() -> TestResult {
    let env = HookEnv::new("scope-global-off", "interactive")?;
    let fixture = global_scope_fixture(&env)?;
    write_machine_config(
        &env.home,
        r#"{"schema_version":1,"global_perimeter":"off"}"#,
    )?;
    assert_global_all_clients(&env, &fixture, true)
}

#[test]
fn scope_global_ignores_xdg_config_home() -> TestResult {
    let env = HookEnv::new("scope-global-xdg", "interactive")?;
    let fixture = global_scope_fixture(&env)?;
    // XDG_CONFIG_HOME is ignored: XDG has off, HOME has missing config -> Deny.
    let xdg = env.tmp.path().join("xdg");
    fs::create_dir_all(xdg.join("agent-quality-gate"))?;
    fs::write(
        xdg.join("agent-quality-gate/config.json"),
        r#"{"schema_version":1,"global_perimeter":"off"}"#,
    )?;
    let empty_home = env.tmp.path().join("empty-home");
    fs::create_dir_all(&empty_home)?;
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_quality-guard"));
    cmd.args(["hook", "--client", "claude", "--scope", "global"])
        .current_dir(&fixture.outside)
        .env("HOME", &empty_home)
        .env("XDG_CONFIG_HOME", &xdg)
        .env_remove("QUALITY_GUARD_MODE")
        .env_remove("CI")
        .env_remove("LLM_LOOP_RUN")
        .env_remove("LLM_LOOP_ROLE")
        .env_remove("LLM_LOOP_UNLOCK")
        .env_remove("LLM_LOOP_TURN")
        .env_remove("AGY_AUTONOMOUS")
        .env_remove("AGY_STOP_CHECK")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(&fixture.claude);
    }
    let out = child.wait_with_output()?;
    assert_claude_deny(&out)?;
    Ok(())
}

#[test]
fn justified_security_suppressions_allow_interactive_and_deny_strict_hooks() -> TestResult {
    let env = HookEnv::new("suppression-governance", "interactive")?;
    let line = "x = 1  # nosec # justification: verified constant template path\n";
    let payload = |tool: &str| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        Ok(match tool {
            "agy" => serde_json::to_vec(&json!({
                "hookEventName": "PreToolUse",
                "toolCall": {"name": "write_file", "args": {"Path": "src/app.py", "Content": line}}
            }))?,
            "claude" => serde_json::to_vec(&json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Write",
                "tool_input": {"file_path": "src/app.py", "content": line}
            }))?,
            _ => serde_json::to_vec(&json!({
                "tool": "write",
                "args": {"filePath": "src/app.py", "content": line}
            }))?,
        })
    };

    for client in ["agy", "claude", "opencode"] {
        let bytes = payload(client)?;
        let out = HookEnv::run_hook(
            &["hook", "--client", client],
            &bytes,
            &env.repo,
            Some(&env.home),
        )?;
        match client {
            "agy" => assert_eq!(parse_agy_stdout(&out)?, json!({"decision": "allow"})),
            "claude" => assert_claude_allow(&out),
            _ => assert_opencode_allow(&out),
        }
    }

    // Switch repo config to strict and verify Deny in all clients.
    let strict_cfg = json!({
        "schema_version": 1,
        "min_engine_version": "0.1.0",
        "mode": "strict"
    });
    fs::write(
        env.repo.join(".quality-gate.json"),
        serde_json::to_string(&strict_cfg)?,
    )?;
    for client in ["agy", "claude", "opencode"] {
        let bytes = payload(client)?;
        let out = HookEnv::run_hook(
            &["hook", "--client", client],
            &bytes,
            &env.repo,
            Some(&env.home),
        )?;
        match client {
            "agy" => assert_eq!(parse_agy_stdout(&out)?["decision"], "deny"),
            "claude" => {
                assert_claude_deny(&out)?;
            }
            _ => {
                assert_opencode_deny(&out)?;
            }
        }
    }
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
    assert_eq!(parsed["decision"], "deny");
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
    assert_claude_deny(&out)?;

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

fn count_baseline_files(dir: &Path) -> Result<usize, Box<dyn std::error::Error>> {
    match fs::read_dir(dir) {
        Ok(entries) => Ok(entries.filter_map(Result::ok).count()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(err) => Err(Box::new(err)),
    }
}

#[test]
fn proof_of_done_baseline_off_vs_diff_only_and_deny_rules() -> TestResult {
    let env = HookEnv::new("baseline-client-hooks", "interactive")?;
    let dir = env.home.join(".local/state/agent-quality-gate/baselines");
    let agy_off = json!({
        "hookEventName": "PreToolUse", "conversationId": "c-off",
        "toolName": "write_file",
        "toolInput": {"Path": ".qg_verify_stop_baseline.txt", "Content": "x\n"}
    });
    let out = env.run_json(&["hook", "--client", "agy"], &agy_off)?;
    assert_eq!(parse_agy_stdout(&out)?["decision"], "allow");
    assert_eq!(
        count_baseline_files(&dir)?,
        0,
        "off must not write baseline"
    );

    let cfg = json!({
        "schema_version": 1,
        "min_engine_version": "0.1.0",
        "mode": "interactive",
        "proof_of_done": {"mode": "diff-only"},
        "protect": {"extra_globs": [], "ignore_suppression_paths": ["notebooks/ignored/*.ipynb"]}
    });
    fs::write(
        env.repo.join(".quality-gate.json"),
        serde_json::to_string(&cfg)?,
    )?;
    let agy_on = json!({
        "hookEventName": "PreToolUse", "conversationId": "c-on",
        "toolName": "write_file",
        "toolInput": {"Path": ".qg_verify_stop_baseline.txt", "Content": "x\n"}
    });
    assert_eq!(
        parse_agy_stdout(&env.run_json(&["hook", "--client", "agy"], &agy_on)?)?["decision"],
        "allow"
    );
    let claude_on = json!({
        "hook_event_name": "PreToolUse", "session_id": "s-on",
        "tool_name": "Write",
        "tool_input": {"file_path": ".qg_verify_stop_baseline.txt", "content": "x\n"}
    });
    assert_claude_allow(&env.run_json(&["hook", "--client", "claude"], &claude_on)?);
    let claude_del = json!({
        "hook_event_name": "PreToolUse", "session_id": "s-del",
        "tool_name": "invoke_subagent", "tool_input": {}
    });
    assert_claude_allow(&env.run_json(&["hook", "--client", "claude"], &claude_del)?);
    assert_eq!(count_baseline_files(&dir)?, 3);

    let agy_deny = json!({
        "hookEventName": "PreToolUse", "conversationId": "c-deny",
        "toolName": "write_file",
        "toolInput": {"Path": ".quality-gate.json", "Content": "{}"}
    });
    assert_eq!(
        parse_agy_stdout(&env.run_json(&["hook", "--client", "agy"], &agy_deny)?)?["decision"],
        "deny"
    );
    let claude_deny = json!({
        "hook_event_name": "PreToolUse", "session_id": "s-deny",
        "tool_name": "Write",
        "tool_input": {"file_path": ".quality-gate.json", "content": "{}"}
    });
    assert_claude_deny(&env.run_json(&["hook", "--client", "claude"], &claude_deny)?)?;
    assert_eq!(
        count_baseline_files(&dir)?,
        3,
        "Deny must not write baseline"
    );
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
    assert_eq!(parse_agy_stdout(&out)?["decision"], "deny");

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
fn opencode_shell_bash_and_workdir_fail_closed() -> TestResult {
    let env = HookEnv::new("opencode-shell-workdir", "interactive")?;
    fs::create_dir_all(env.repo.join("src"))?;
    fs::write(env.repo.join("src/app.py"), "x = 1\n")?;
    fs::write(env.repo.join("config"), "x = 1\n")?;
    let repo_name = env
        .repo
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("repo path must have a valid UTF-8 file name")?;
    let parent_git_workdir = format!("../{repo_name}/.git");
    let abs_git_workdir = env.repo.join(".git").to_string_lossy().into_owned();

    for tool in ["shell", "bash"] {
        for cmd in ["git commit --no-verify -m x", "quality-guard configure"] {
            let out = env.run_json(
                &["hook", "--client", "opencode"],
                &json!({"tool": tool, "args": {"command": cmd}}),
            )?;
            assert_opencode_deny(&out)?;
        }

        for cmd in ["echo ok", "cargo test", "git -c core.pager=cat status"] {
            let out = env.run_json(
                &["hook", "--client", "opencode"],
                &json!({"tool": tool, "args": {"command": cmd}}),
            )?;
            assert_opencode_allow(&out);
        }

        for workdir in [
            Value::String("src".to_owned()),
            Value::String(env.repo.join("src").to_string_lossy().into_owned()),
        ] {
            let out = env.run_json(
                &["hook", "--client", "opencode"],
                &json!({"tool": tool, "args": {"command": "echo ok", "workdir": workdir}}),
            )?;
            assert_opencode_allow(&out);
        }

        for workdir in [
            ".git",
            ".git/hooks",
            "src/../.git",
            ".quality-gate",
            parent_git_workdir.as_str(),
            abs_git_workdir.as_str(),
        ] {
            for cmd in ["rm -f config", "echo x > config", "tee config"] {
                let out = env.run_json(
                    &["hook", "--client", "opencode"],
                    &json!({
                        "tool": tool,
                        "args": {"command": cmd, "workdir": workdir}
                    }),
                )?;
                assert_opencode_deny(&out)?;
            }
        }

        for workdir in [
            Value::Null,
            json!(42),
            json!([]),
            json!({}),
            Value::String(String::new()),
            Value::String("   ".to_owned()),
            Value::String("\0".to_owned()),
        ] {
            let out = env.run_json(
                &["hook", "--client", "opencode"],
                &json!({
                    "tool": tool,
                    "args": {"command": "echo ok", "workdir": workdir}
                }),
            )?;
            assert_opencode_deny(&out)?;
        }
    }

    Ok(())
}

#[test]
fn opencode_workdir_controls_symlink_and_mixed_case_tools() -> TestResult {
    let env = HookEnv::new("opencode-workdir-controls", "interactive")?;
    fs::create_dir_all(env.repo.join("src"))?;
    fs::write(env.repo.join("config"), "x = 1\n")?;
    #[cfg(unix)]
    symlink(".git", env.repo.join("gitlink"))?;

    // Control: mutating commands against unprotected `config` are allowed without workdir or under `src`.
    for tool in ["shell", "bash"] {
        for cmd in ["rm -f config", "echo x > config", "tee config"] {
            let out_no_wd = env.run_json(
                &["hook", "--client", "opencode"],
                &json!({"tool": tool, "args": {"command": cmd}}),
            )?;
            assert_opencode_allow(&out_no_wd);
            let out_src_wd = env.run_json(
                &["hook", "--client", "opencode"],
                &json!({"tool": tool, "args": {"command": cmd, "workdir": "src"}}),
            )?;
            assert_opencode_allow(&out_src_wd);
        }

        #[cfg(unix)]
        {
            let out = env.run_json(
                &["hook", "--client", "opencode"],
                &json!({
                    "tool": tool,
                    "args": {"command": "rm -f config", "workdir": "gitlink"}
                }),
            )?;
            assert_opencode_deny(&out)?;
        }
    }

    // Mixed-case built-in mutating tool names must not bypass shell/write/patch guards.
    for tool in ["Shell", "SHELL", "Bash", "BASH"] {
        let out = env.run_json(
            &["hook", "--client", "opencode"],
            &json!({"tool": tool, "input": {"command": "rm -f .quality-gate.json"}}),
        )?;
        assert_opencode_deny(&out)?;
    }
    let out_upper_write = env.run_json(
        &["hook", "--client", "opencode"],
        &json!({"tool": "Write", "input": {"path": ".quality-gate.json", "content": "{}"}}),
    )?;
    assert_opencode_deny(&out_upper_write)?;
    let out_upper_patch = env.run_json(
        &["hook", "--client", "opencode"],
        &json!({"tool": "Patch", "input": "*** Begin Patch\n*** Delete File: .quality-gate.json\n*** End Patch\n"}),
    )?;
    assert_opencode_deny(&out_upper_patch)?;

    Ok(())
}

#[test]
fn opencode_freeform_patch_args_input_and_order() -> TestResult {
    let env = HookEnv::new("opencode-freeform-patch", "interactive")?;
    fs::create_dir_all(env.repo.join("src"))?;
    fs::write(env.repo.join("src/app.py"), "x = 1\n")?;

    let clean = "*** Begin Patch\n*** Update File: src/app.py\n@@\n-x = 1\n+x = 2\n*** End Patch\n";
    let protected = "*** Begin Patch\n*** Delete File: .quality-gate.json\n*** End Patch\n";
    let makefile = "*** Begin Patch\n*** Update File: Makefile\n@@\n-x\n+y\n*** End Patch\n";
    let suppressed =
        "*** Begin Patch\n*** Update File: src/app.py\n@@\n-x = 1\n+x = 2  # noqa\n*** End Patch\n";
    let broken_patches = [
        "not a patch",
        "",
        "   \n\t\n",
        "*** Update File: src/app.py\0\n@@\n+x = 2\n",
        "+orphan line before header\n*** Update File: src/app.py\n",
    ];

    for tool in ["patch", "apply_patch"] {
        for field in ["input", "args"] {
            // Safe freeform string patch is allowed.
            let out = env.run_json(
                &["hook", "--client", "opencode"],
                &json!({"tool": tool, field: clean}),
            )?;
            assert_opencode_allow(&out);

            // Protected path and suppression are denied.
            for bad in [protected, makefile, suppressed] {
                let out = env.run_json(
                    &["hook", "--client", "opencode"],
                    &json!({"tool": tool, field: bad}),
                )?;
                assert_opencode_deny(&out)?;
            }

            // Broken / empty / NUL freeform patches are denied.
            for bad in broken_patches {
                let out = env.run_json(
                    &["hook", "--client", "opencode"],
                    &json!({"tool": tool, field: bad}),
                )?;
                assert_opencode_deny(&out)?;
            }

            // Non-string, non-object freeform argument fails closed.
            for bad in [Value::Null, json!(42), json!([])] {
                let out = env.run_json(
                    &["hook", "--client", "opencode"],
                    &json!({"tool": tool, field: bad}),
                )?;
                assert_opencode_deny(&out)?;
            }
        }

        // Conflicting args + input is denied even when string/object/string mix.
        for payload in [
            json!({"tool": tool, "args": clean, "input": clean}),
            json!({"tool": tool, "args": {"patchText": clean}, "input": clean}),
            json!({"tool": tool, "args": clean, "input": {"patchText": clean}}),
            json!({"tool": tool, "args": clean, "input": {"patchText": protected}}),
        ] {
            let out = env.run_json(&["hook", "--client", "opencode"], &payload)?;
            let stderr = assert_opencode_deny(&out)?;
            assert!(
                stderr.contains("conflicting"),
                "conflict must be rejected before context/patch evaluation, stderr={stderr:?}"
            );
        }

        // Existing object keys patchText / patch / diff continue to work.
        for key in ["patchText", "patch", "diff"] {
            let out = env.run_json(
                &["hook", "--client", "opencode"],
                &json!({"tool": tool, "args": {key: clean}}),
            )?;
            assert_opencode_allow(&out);
        }
    }

    // String input/args for non-patch tools fails closed.
    for tool in ["write", "shell", "bash", "custom_tool"] {
        for field in ["input", "args"] {
            let out = env.run_json(
                &["hook", "--client", "opencode"],
                &json!({"tool": tool, field: clean}),
            )?;
            assert_opencode_deny(&out)?;
        }
    }

    Ok(())
}

#[test]
fn opencode_apply_patch_colon_and_unicode_trim_bypass_fail_closed() -> TestResult {
    let env = HookEnv::new("opencode-patch-header-bypass", "interactive")?;
    fs::create_dir_all(env.repo.join("src"))?;
    fs::write(env.repo.join("src/app.py"), "x = 1\n")?;

    let bypass_patches = [
        "*** Begin Patch\n*** Add File: .quality-gate.json:x\n+x\n*** End Patch\n",
        "*** Begin Patch\n*** Update File: .quality-gate.json:x\n@@\n-x\n+y\n*** End Patch\n",
        "*** Begin Patch\n*** Delete File: .quality-gate.json:x\n*** End Patch\n",
        "*** Begin Patch\n*** Update File: src/app.py\n*** Move to: .quality-gate.json:x\n@@\n-x = 1\n+x = 2\n*** End Patch\n",
        "*** Begin Patch\n*** Add File: \u{FEFF}.quality-gate.json\n+x\n*** End Patch\n",
        "*** Begin Patch\n*** Update File: \u{180E}.quality-gate.json\n@@\n-x\n+y\n*** End Patch\n",
        "*** Begin Patch\n*** Update File: \u{0085}.quality-gate.json\n@@\n-x\n+y\n*** End Patch\n",
    ];
    for tool in ["patch", "apply_patch"] {
        for bad in bypass_patches {
            let out = env.run_json(
                &["hook", "--client", "opencode"],
                &json!({"tool": tool, "input": bad}),
            )?;
            assert_opencode_deny(&out)?;
        }
    }
    Ok(())
}

#[test]
fn opencode_freeform_patch_scope_order() -> TestResult {
    let env = HookEnv::new("opencode-freeform-patch-scope", "interactive")?;
    let clean = "*** Begin Patch\n*** Update File: src/app.py\n@@\n-x = 1\n+x = 2\n*** End Patch\n";
    let protected = "*** Begin Patch\n*** Delete File: .quality-gate.json\n*** End Patch\n";

    // Ordering: --scope global with global_perimeter off makes freeform patch Allow,
    // while args+input conflict is denied before noop/load_context.
    write_machine_config(
        &env.home,
        r#"{"schema_version":1,"global_perimeter":"off"}"#,
    )?;
    let outside = env.tmp.path().join("outside");
    fs::create_dir_all(&outside)?;
    for tool in ["patch", "apply_patch"] {
        let out = HookEnv::run_hook(
            &["hook", "--client", "opencode", "--scope", "global"],
            serde_json::to_vec(&json!({"tool": tool, "input": protected}))?.as_slice(),
            &outside,
            Some(&env.home),
        )?;
        assert_opencode_allow(&out);

        let out = HookEnv::run_hook(
            &["hook", "--client", "opencode", "--scope", "global"],
            serde_json::to_vec(&json!({
                "tool": tool,
                "args": clean,
                "input": clean
            }))?
            .as_slice(),
            &outside,
            Some(&env.home),
        )?;
        let stderr = assert_opencode_deny(&out)?;
        assert!(
            stderr.contains("conflicting"),
            "global conflict must fail before load_context/noop, stderr={stderr:?}"
        );
    }

    // Ordering: outside Git with --scope repo, string patch fails closed at load_context.
    let empty_home = env.tmp.path().join("empty-home");
    fs::create_dir_all(&empty_home)?;
    for tool in ["patch", "apply_patch"] {
        let out = HookEnv::run_hook(
            &["hook", "--client", "opencode", "--scope", "repo"],
            serde_json::to_vec(&json!({"tool": tool, "input": clean}))?.as_slice(),
            &outside,
            Some(&empty_home),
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
    assert_claude_deny(&out)?;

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
    assert_eq!(parse_agy_stdout(&out)?["decision"], "deny");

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
            assert_claude_deny(&out)?;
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
        .env_remove("LLM_LOOP_ROLE")
        .env_remove("LLM_LOOP_UNLOCK")
        .env_remove("LLM_LOOP_TURN")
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
    write_full_perimeter_config(&env)?;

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
    write_full_perimeter_config(&env)?;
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

// ---------------------------------------------------------------------------
// Packet 2 (2.1): Pre-load_context read-only fast-path & git-ro compatibility
// ---------------------------------------------------------------------------

fn run_hook_with_env(
    args: &[&str],
    stdin_bytes: &[u8],
    cwd: &Path,
    home: Option<&Path>,
    extra_env: &[(&str, &str)],
) -> Result<Output, Box<dyn std::error::Error>> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_quality-guard"));
    cmd.args(args)
        .current_dir(cwd)
        .env_remove("QUALITY_GUARD_MODE")
        .env_remove("CI")
        .env_remove("LLM_LOOP_RUN")
        .env_remove("LLM_LOOP_ROLE")
        .env_remove("LLM_LOOP_UNLOCK")
        .env_remove("LLM_LOOP_TURN")
        .env_remove("AGY_AUTONOMOUS")
        .env_remove("AGY_STOP_CHECK")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (key, val) in extra_env {
        cmd.env(key, val);
    }
    match home {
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

fn assert_client_allow(client: &str, out: &Output) -> TestResult {
    match client {
        "agy" => {
            if parse_agy_stdout(out)?["decision"] != "allow" {
                return Err(format!("agy must allow, got {:?}", out.stdout).into());
            }
        }
        "claude" => assert_claude_allow(out),
        "opencode" => assert_opencode_allow(out),
        other => return Err(format!("unknown client '{other}'").into()),
    }
    Ok(())
}

fn assert_client_deny(client: &str, out: &Output) -> TestResult {
    match client {
        "agy" => {
            assert_eq!(parse_agy_stdout(out)?["decision"], "deny");
        }
        "claude" => {
            assert_claude_deny(out)?;
        }
        "opencode" => {
            assert_opencode_deny(out)?;
        }
        other => return Err(format!("unknown client '{other}'").into()),
    }
    Ok(())
}

fn generic_tool_payload(client: &str, tool: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let payload = match client {
        "agy" => json!({
            "hookEventName": "PreToolUse",
            "toolCall": {"name": tool, "args": {"Path": "src/a.rs", "Content": "ok\n"}}
        }),
        "claude" => json!({
            "hook_event_name": "PreToolUse",
            "tool_name": tool,
            "tool_input": {"file_path": "src/a.rs", "content": "ok\n"}
        }),
        "opencode" => json!({
            "tool": tool,
            "args": {"filePath": "src/a.rs", "content": "ok\n"}
        }),
        other => return Err(format!("unknown client '{other}'").into()),
    };
    Ok(serde_json::to_vec(&payload)?)
}

#[cfg(unix)]
#[test]
fn read_only_fast_path_skips_context_and_git_for_all_clients() -> TestResult {
    let env = HookEnv::new("ro-fast-path", "interactive")?;
    fs::remove_file(env.repo.join(".quality-gate.json"))?;
    let path_env =
        git_wrapper::install_git_wrapper_with_count(&env.tmp.path().join("fake_git"), false, true)?;
    let envs = [("PATH", path_env.as_str())];
    let cases = [
        (
            "agy",
            &[
                "read_file",
                "grep_search",
                "webfetch",
                "websearch",
                "todoread",
            ][..],
        ),
        (
            "claude",
            &["Read", "Glob", "webfetch", "websearch", "todoread"][..],
        ),
        (
            "opencode",
            &[
                "read",
                "glob",
                "grep",
                "list",
                "webfetch",
                "websearch",
                "todoread",
            ][..],
        ),
    ];
    for (client, tools) in cases {
        for tool in tools {
            let bytes = generic_tool_payload(client, tool)?;
            let out = run_hook_with_env(
                &["hook", "--client", client, "--scope", "repo"],
                &bytes,
                &env.repo,
                Some(&env.home),
                &envs,
            )?;
            assert_client_allow(client, &out)?;
        }
    }

    // Read-only MCP also skips context loading and git.
    let mcp_payloads: Vec<(&str, Value)> = vec![
        (
            "agy",
            json!({"hookEventName": "PreToolUse", "toolCall": {"name": "call_mcp_tool", "args": {
                "ToolName": "ts_search", "Arguments": {"path": ".quality-gate.json"}
            }}}),
        ),
        (
            "claude",
            json!({"hook_event_name": "PreToolUse", "tool_name": "mcp__token-savior__ts_search",
                "tool_input": {"path": ".quality-gate.json"}}),
        ),
        (
            "claude",
            json!({"hook_event_name": "PreToolUse", "tool_name": "mcp__mnemosyne__mnemosyne_recall",
                "tool_input": {"path": ".quality-gate.json"}}),
        ),
        (
            "opencode",
            json!({"tool": "mcp__mnemosyne__mnemosyne_recall",
                "args": {"path": ".quality-gate.json"}}),
        ),
    ];
    run_assert_payloads(&env, &envs, &mcp_payloads, true)
}

#[cfg(unix)]
#[test]
fn mutating_tool_loads_context_and_fails_closed_without_config() -> TestResult {
    let env = HookEnv::new("mutating-fast-path-negative", "interactive")?;
    fs::remove_file(env.repo.join(".quality-gate.json"))?;
    let path_env =
        git_wrapper::install_git_wrapper_with_count(&env.tmp.path().join("fake_git"), false, true)?;
    let envs = [("PATH", path_env.as_str())];
    let bytes = generic_tool_payload("claude", "Write")?;
    let out = run_hook_with_env(
        &["hook", "--client", "claude", "--scope", "repo"],
        &bytes,
        &env.repo,
        Some(&env.home),
        &envs,
    )?;
    assert_claude_deny(&out)?;
    Ok(())
}

fn run_assert_payloads(
    env: &HookEnv,
    envs: &[(&str, &str)],
    payloads: &[(&str, Value)],
    allow: bool,
) -> TestResult {
    for (client, payload) in payloads {
        let client = *client;
        let bytes = serde_json::to_vec(payload)?;
        let out = run_hook_with_env(
            &["hook", "--client", client, "--scope", "repo"],
            &bytes,
            &env.repo,
            Some(&env.home),
            envs,
        )?;
        if allow {
            assert_client_allow(client, &out)?;
        } else {
            assert_client_deny(client, &out)?;
        }
    }
    Ok(())
}

#[test]
fn read_only_mcp_agy_validates_envelope_before_fast_path() -> TestResult {
    let env = HookEnv::new("ro-mcp-validation", "interactive")?;
    fs::remove_file(env.repo.join(".quality-gate.json"))?;
    let bad_payloads = [
        json!({"hookEventName": "PreToolUse", "toolCall": {"name": "call_mcp_tool", "args": {
            "Arguments": {"path": "src/a.rs"}
        }}}),
        json!({"hookEventName": "PreToolUse", "toolCall": {"name": "call_mcp_tool", "args": {
            "ToolName": "", "Arguments": {"path": "src/a.rs"}
        }}}),
        json!({"hookEventName": "PreToolUse", "toolCall": {"name": "call_mcp_tool", "args": {
            "ToolName": "get_status", "Arguments": "not-an-object"
        }}}),
        json!({"hookEventName": "PreToolUse", "toolCall": {"name": "call_mcp_tool", "args": {
            "ToolName": "get_status", "Arguments": {}, "ServerName": 7
        }}}),
    ];
    for payload in bad_payloads {
        let out = env.run_json(&["hook", "--client", "agy", "--scope", "repo"], &payload)?;
        assert_eq!(parse_agy_stdout(&out)?["decision"], "deny");
    }
    let good = json!({"hookEventName": "PreToolUse", "toolCall": {"name": "call_mcp_tool", "args": {
        "ToolName": "get_status", "Arguments": {"path": ".quality-gate.json"}
    }}});
    let out = env.run_json(&["hook", "--client", "agy", "--scope", "repo"], &good)?;
    assert_eq!(parse_agy_stdout(&out)?["decision"], "allow");
    Ok(())
}

#[cfg(unix)]
#[test]
fn delegating_tools_load_context_and_allow() -> TestResult {
    let env = HookEnv::new("delegating-tools", "interactive")?;
    let path_env =
        git_wrapper::install_git_wrapper_with_count(&env.tmp.path().join("git_ro"), true, true)?;
    let envs = [("PATH", path_env.as_str())];
    let tools = [
        "invoke_subagent",
        "send_message",
        "define_subagent",
        "manage_subagents",
        "schedule",
        "swarm",
    ];
    for client in ["agy", "claude", "opencode"] {
        for tool in tools {
            let bytes = generic_tool_payload(client, tool)?;
            let out = run_hook_with_env(
                &["hook", "--client", client, "--scope", "repo"],
                &bytes,
                &env.repo,
                Some(&env.home),
                &envs,
            )?;
            assert_client_allow(client, &out)?;
        }
    }

    fs::remove_file(env.repo.join(".quality-gate.json"))?;
    for (client, tool) in [
        ("agy", "invoke_subagent"),
        ("claude", "swarm"),
        ("opencode", "schedule"),
    ] {
        let bytes = generic_tool_payload(client, tool)?;
        let out = run_hook_with_env(
            &["hook", "--client", client, "--scope", "repo"],
            &bytes,
            &env.repo,
            Some(&env.home),
            &envs,
        )?;
        assert_client_deny(client, &out)?;
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn hook_works_with_git_ro_wrapper_and_inherited_git_config_parameters() -> TestResult {
    let env = HookEnv::new("hook-git-ro", "interactive")?;
    let path_env =
        git_wrapper::install_git_wrapper_with_count(&env.tmp.path().join("git_ro"), true, true)?;
    let envs = [
        ("PATH", path_env.as_str()),
        (
            "GIT_CONFIG_PARAMETERS",
            "'diff.relative=true' 'core.quotePath=true'",
        ),
        ("GIT_CONFIG_COUNT", "1"),
        ("GIT_CONFIG_KEY_0", "diff.relative"),
        ("GIT_CONFIG_VALUE_0", "true"),
    ];
    let payloads: Vec<(&str, Value)> = vec![
        (
            "agy",
            serde_json::from_slice(&generic_tool_payload("agy", "read_file")?)?,
        ),
        (
            "claude",
            serde_json::from_slice(&generic_tool_payload("claude", "Write")?)?,
        ),
        (
            "opencode",
            serde_json::from_slice(&generic_tool_payload("opencode", "write")?)?,
        ),
    ];
    run_assert_payloads(&env, &envs, &payloads, true)?;
    Ok(())
}

#[test]
fn scope_global_noop_config_change_allows_claude_before_source_validation() -> TestResult {
    let env = HookEnv::new("global-config-change", "interactive")?;
    let fixture = global_scope_fixture(&env)?;
    write_machine_config(
        &env.home,
        r#"{"schema_version":1,"global_perimeter":"off"}"#,
    )?;
    let payload = json!({
        "hook_event_name": "ConfigChange",
        "cwd": fixture.outside.to_string_lossy()
    });
    let out = env.run_json(
        &["hook", "--client", "claude", "--scope", "global"],
        &payload,
    )?;
    assert_claude_allow(&out);
    Ok(())
}

// ---------------------------------------------------------------------------
// Packet 4 (4.1): Offline templates audit & E2E tests
// ---------------------------------------------------------------------------

mod template_hooks {
    use std::fs;
    use std::io::Write as _;
    #[cfg(unix)]
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output, Stdio};

    use quality_guard::guards::shell::audit_posix_shim_script;
    use serde_json::{Value, json};

    use super::{
        HookEnv, TestResult, assert_claude_allow, assert_claude_deny, assert_opencode_allow,
        assert_opencode_deny, parse_agy_stdout,
    };
    use crate::common::TempDir;

    const SHIM_REL_PATH: &str = "templates/shim/run-hook.sh";
    const OPENCODE_PLUGIN_REL_PATH: &str = "templates/opencode/quality-gate.ts";
    const HOST_USR_LOCAL_GUARD: &str = "/usr/local/bin/quality-guard";

    fn repo_file(rel: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join(rel)
    }

    fn write_executable_script(
        path: &Path,
        content: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, content)?;
        #[cfg(unix)]
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
        Ok(())
    }

    fn prepare_isolated_shim(
        base_dir: &Path,
    ) -> Result<(PathBuf, PathBuf), Box<dyn std::error::Error>> {
        let src = fs::read_to_string(repo_file(SHIM_REL_PATH))?;
        assert!(
            src.contains(HOST_USR_LOCAL_GUARD),
            "run-hook.sh must reference {HOST_USR_LOCAL_GUARD}"
        );
        let fake_usr_local = base_dir.join("usr_local_bin/quality-guard");
        let isolated_src = src.replace(HOST_USR_LOCAL_GUARD, &fake_usr_local.to_string_lossy());
        let shim_path = base_dir.join("isolated-run-hook.sh");
        write_executable_script(&shim_path, &isolated_src)?;
        Ok((shim_path, fake_usr_local))
    }

    fn run_shim(
        shim: &Path,
        args: &[&str],
        stdin_bytes: &[u8],
        cwd: &Path,
        home: Option<&str>,
        path_env: &str,
    ) -> Result<Output, Box<dyn std::error::Error>> {
        let mut cmd = Command::new("sh");
        cmd.arg(shim)
            .args(args)
            .current_dir(cwd)
            .env("PATH", path_env)
            .env_remove("QUALITY_GUARD_MODE")
            .env_remove("CI")
            .env_remove("LLM_LOOP_RUN")
            .env_remove("LLM_LOOP_ROLE")
            .env_remove("LLM_LOOP_UNLOCK")
            .env_remove("LLM_LOOP_TURN")
            .env_remove("AGY_AUTONOMOUS")
            .env_remove("AGY_STOP_CHECK")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        match home {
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

    fn minimal_path_with(extra: Option<&Path>) -> String {
        let base = "/usr/bin:/bin";
        match extra {
            Some(dir) => format!("{}:{base}", dir.display()),
            None => base.to_owned(),
        }
    }

    fn assert_agy_fail_closed_deny(output: &Output) -> TestResult {
        let parsed = parse_agy_stdout(output)?;
        assert_eq!(parsed["decision"], "deny");
        let reason = parsed["reason"].as_str().ok_or("agy deny missing reason")?;
        assert!(
            reason.contains("quality-guard"),
            "agy deny reason should mention quality-guard / install instructions, got: {reason}"
        );
        Ok(())
    }

    #[test]
    fn posix_ast_audit_of_run_hook_shim() -> TestResult {
        let shim_path = repo_file(SHIM_REL_PATH);
        assert!(
            shim_path.is_file(),
            "{SHIM_REL_PATH} must exist as a regular file"
        );
        #[cfg(unix)]
        {
            let mode = fs::metadata(&shim_path)?.permissions().mode();
            assert_ne!(
                mode & 0o111,
                0,
                "{SHIM_REL_PATH} must have executable permission bits"
            );
        }

        let content = fs::read_to_string(&shim_path)?;
        assert!(
            content.starts_with("#!/bin/sh\n"),
            "{SHIM_REL_PATH} must start with #!/bin/sh"
        );

        if let Err(err) = audit_posix_shim_script(&content) {
            return Err(
                format!("POSIX/offline AST audit violations in {SHIM_REL_PATH}: {err}").into(),
            );
        }

        for forbidden_token in [
            "[[",
            "local ",
            "function ",
            "pipefail",
            "declare -a",
            "=(",
            "http://",
            "https://",
        ] {
            assert!(
                !content.contains(forbidden_token),
                "{SHIM_REL_PATH} must not contain `{forbidden_token}`"
            );
        }

        let sh_check = Command::new("sh").arg("-n").arg(&shim_path).output()?;
        assert!(
            sh_check.status.success(),
            "sh -n {SHIM_REL_PATH} failed: {}",
            String::from_utf8_lossy(&sh_check.stderr)
        );

        // Self-check: AST auditor rejects obfuscated network calls, redirects, and bashisms
        for bad_script in [
            "x=$(curl example)\n",
            "echo hi > \"$(curl example)\"\n",
            "echo \"${x:-$(wget example)}\"\n",
            "env -u FOO -C /tmp curl example\n",
            "command exec -a fake wget example\n",
            "cat <(echo hi)\n",
        ] {
            let err = audit_posix_shim_script(bad_script).err();
            assert!(
                err.as_deref().is_some_and(|e| {
                    e.contains("forbidden") || e.contains("bashism") || e.contains("parse error")
                }),
                "AST auditor must reject `{bad_script}` with audit reason, got: {err:?}"
            );
        }

        Ok(())
    }

    #[test]
    fn posix_ast_audit_rejects_obfuscation_and_deep_nesting() {
        // F14 / F24 + review F1/F2: for/case word substitutions, quoted/escaped commands,
        // set -o pipefail, env -S/long-flags/--/arg-flags, exec flag clusters
        for bad_script in [
            "for x in $(curl https://example.com); do :; done\n",
            "case $(curl https://example.com) in *) :;; esac\n",
            "case x in $(wget https://example.com)) :;; esac\n",
            "\"curl\" https://example.com\n",
            "'curl' https://example.com\n",
            "c'u'rl https://example.com\n",
            "\\curl https://example.com\n",
            "f() { \"local\" x=1; }\n",
            "'command' wget https://example.com\n",
            "set -o pipe\\fail\n",
            "env -S \"curl https://example.com\"\n",
            "env --split-string=\"curl https://example.com\"\n",
            "env --split-str=\"curl https://example.com\"\n",
            "env -- FOO=1 curl https://example.com\n",
            "env -- - curl https://example.com\n",
            "env -- - FOO=1 curl https://example.com\n",
            "env -a fake curl https://example.com\n",
            "env --argv0 fake curl https://example.com\n",
            "exec -la fake curl https://example.com\n",
            "a[$(curl https://example.com)]=1\n",
            "echo \"${a[$(curl https://example.com)]}\"\n",
            "x+=1\n",
            "echo \"${x:0:1}\"\n",
            "echo \"${x/a/b}\"\n",
            "echo \"${!x}\"\n",
            "echo $\"hello\"\n",
            "eval \"curl https://example.com\"\n",
            "sh -c \"curl https://example.com\"\n",
            "python3 -c \"import urllib\"\n",
            "nohup quality-guard\n",
            "timeout 5 quality-guard\n",
            "echo x > /dev/tcp/1.2.3.4/80\n",
        ] {
            let err = audit_posix_shim_script(bad_script).err();
            assert!(
                err.as_deref().is_some_and(|e| {
                    e.contains("forbidden") || e.contains("bashism") || e.contains("parse error")
                }),
                "AST auditor must reject `{bad_script}` with audit reason, got: {err:?}"
            );
        }

        // F15 + review F3: deep nesting fails closed due to depth limit (not syntax error)
        let deep_subst = format!("{}echo ok{}\n", "$(echo ".repeat(16), ")".repeat(16));
        let subst_err = audit_posix_shim_script(&deep_subst).err();
        assert!(
            subst_err
                .as_deref()
                .is_some_and(|e| e.to_ascii_lowercase().contains("depth")),
            "deep command substitution must fail with depth error, got: {subst_err:?}"
        );
        let deep_braces = format!("{}echo ok;{}\n", "{ ".repeat(80), " };".repeat(80));
        let brace_err = audit_posix_shim_script(&deep_braces).err();
        assert!(
            brace_err
                .as_deref()
                .is_some_and(|e| e.to_ascii_lowercase().contains("depth")),
            "deep brace group must fail with depth error, got: {brace_err:?}"
        );
    }

    #[test]
    fn shim_trust_order_skips_non_exec_and_dirs_and_handles_empty_home() -> TestResult {
        let tmp = TempDir::new("shim-trust-order")?;
        let (shim, fake_usr_local) = prepare_isolated_shim(tmp.path())?;
        let home = tmp.path().join("home");
        let local_bin = home.join(".local/bin/quality-guard");
        let path_dir = tmp.path().join("path_bin");
        let path_bin = path_dir.join("quality-guard");
        let cache_bin = home.join(".cache/agent-quality-gate/bin/quality-guard");

        let stub = |tag: &str| {
            format!("#!/bin/sh\nprintf '{{\"decision\":\"allow\",\"src\":\"{tag}\"}}\\n'\n")
        };
        write_executable_script(&fake_usr_local, &stub("usr_local"))?;
        write_executable_script(&local_bin, &stub("home_local"))?;
        write_executable_script(&path_bin, &stub("path"))?;
        write_executable_script(&cache_bin, &stub("cache"))?;

        let home_str = home.to_string_lossy().into_owned();
        let path_env = minimal_path_with(Some(&path_dir));
        let expect_src = |cwd: &Path, h: Option<&str>, expected: &str| -> TestResult {
            let out = run_shim(&shim, &["--client", "agy"], b"{}", cwd, h, &path_env)?;
            assert_eq!(parse_agy_stdout(&out)?["src"], expected);
            Ok(())
        };

        // 1. /usr/local/bin wins over everything
        expect_src(tmp.path(), Some(&home_str), "usr_local")?;

        // Non-executable file at /usr/local/bin is skipped -> $HOME/.local/bin wins
        #[cfg(unix)]
        fs::set_permissions(&fake_usr_local, fs::Permissions::from_mode(0o644))?;
        expect_src(tmp.path(), Some(&home_str), "home_local")?;

        // Directory named quality-guard at $HOME/.local/bin is skipped -> PATH wins
        fs::remove_file(&local_bin)?;
        fs::create_dir_all(&local_bin)?;
        expect_src(tmp.path(), Some(&home_str), "path")?;

        // Removing PATH binary -> $HOME/.cache/agent-quality-gate/bin wins
        fs::remove_file(&path_bin)?;
        expect_src(tmp.path(), Some(&home_str), "cache")?;

        // Empty or unset HOME must not trigger `set -u` unbound variable error
        fs::remove_file(&fake_usr_local)?;
        write_executable_script(&path_bin, &stub("path_no_home"))?;
        expect_src(tmp.path(), None, "path_no_home")?;
        expect_src(tmp.path(), Some(""), "path_no_home")?;

        // Relative HOME (e.g. ".") must be ignored so repo-local ./.local/bin is never trusted
        let rel_home_dir = tmp.path().join("rel_work");
        write_executable_script(
            &rel_home_dir.join(".local/bin/quality-guard"),
            &stub("rel_home_evil"),
        )?;
        expect_src(&rel_home_dir, Some("."), "path_no_home")?;

        // F8/pkt-4 F1: Relative PATH entry (".") must NOT execute ./quality-guard in cwd
        let rel_path_dir = tmp.path().join("rel_path_work");
        write_executable_script(&rel_path_dir.join("quality-guard"), &stub("rel_path_evil"))?;
        let dot_path = format!(".:{}", minimal_path_with(None));
        let out_rel_path = run_shim(
            &shim,
            &["--client", "agy"],
            b"{}",
            &rel_path_dir,
            None,
            &dot_path,
        )?;
        assert_agy_fail_closed_deny(&out_rel_path)?;

        Ok(())
    }

    #[test]
    fn shim_parses_all_flag_forms_and_defaults_scope_to_repo() -> TestResult {
        let tmp = TempDir::new("shim-flags")?;
        let (shim, fake_usr_local) = prepare_isolated_shim(tmp.path())?;
        let arg_log = tmp.path().join("forwarded.txt");
        write_executable_script(
            &fake_usr_local,
            "#!/bin/sh\nprintf '%s' \"$*\" > \"$ARG_LOG\"\nprintf '{\"decision\":\"allow\",\"args\":\"%s\"}\\n' \"$*\"\n",
        )?;
        let path_env = minimal_path_with(None);

        let check_forwarded = |args: &[&str], expected: &str| -> TestResult {
            let mut cmd = Command::new("sh");
            cmd.arg(&shim)
                .args(args)
                .current_dir(tmp.path())
                .env("PATH", &path_env)
                .env("ARG_LOG", &arg_log)
                .env_remove("HOME");
            let out = cmd.output()?;
            assert!(out.status.success(), "expected exit 0 for {args:?}");
            assert_eq!(fs::read_to_string(&arg_log)?, expected);
            Ok(())
        };

        for (args, expected) in [
            (&["--client", "agy"][..], "hook --client agy --scope repo"),
            (&["--client=agy"][..], "hook --client agy --scope repo"),
            (
                &["--client", "agy", "--scope", "global"][..],
                "hook --client agy --scope global",
            ),
            (
                &["--client=agy", "--scope=global"][..],
                "hook --client agy --scope global",
            ),
            (
                &["--client=agy", "--scope=repo"][..],
                "hook --client agy --scope repo",
            ),
            (
                &["--client", "claude"][..],
                "hook --client claude --scope repo",
            ),
            (
                &["--client=claude", "--scope=global"][..],
                "hook --client claude --scope global",
            ),
            (
                &["--client", "opencode"][..],
                "hook --client opencode --scope repo",
            ),
            (
                &["--client=opencode", "--scope=global"][..],
                "hook --client opencode --scope global",
            ),
        ] {
            check_forwarded(args, expected)?;
        }

        // Missing/unknown --client -> exit 2 + stderr
        for bad_args in [
            &[][..],
            &["--scope", "repo"][..],
            &["--client", "unknown"][..],
        ] {
            let out = run_shim(&shim, bad_args, b"{}", tmp.path(), None, &path_env)?;
            assert_claude_deny(&out)?;
        }

        // Invalid/empty/duplicate --scope, duplicate --client, unknown flag -> fail-closed
        for bad_args in [
            &["--client", "claude", "--scope="][..],
            &["--client", "claude", "--scope", ""][..],
            &["--client", "claude", "--scope", "invalid"][..],
            &["--client", "claude", "--scope"][..],
            &["--client", "claude", "--scope", "repo", "--scope", "global"][..],
            &["--client", "claude", "--client", "claude"][..],
            &["--client", "claude", "--unknown"][..],
        ] {
            let out = run_shim(&shim, bad_args, b"{}", tmp.path(), None, &path_env)?;
            assert_claude_deny(&out)?;
        }

        Ok(())
    }

    fn run_shim_json(
        shim: &Path,
        args: &[&str],
        payload: &Value,
        cwd: &Path,
        home: Option<&str>,
    ) -> Result<Output, Box<dyn std::error::Error>> {
        let bytes = serde_json::to_vec(payload)?;
        run_shim(shim, args, &bytes, cwd, home, &minimal_path_with(None))
    }

    #[test]
    fn shim_passthrough_with_real_binary_and_agy_stderr_suppression() -> TestResult {
        let env = HookEnv::new("shim-real-bin", "interactive")?;
        let (shim, fake_usr_local) = prepare_isolated_shim(env.tmp.path())?;
        #[cfg(unix)]
        {
            if let Some(parent) = fake_usr_local.parent() {
                fs::create_dir_all(parent)?;
            }
            symlink(env!("CARGO_BIN_EXE_quality-guard"), &fake_usr_local)?;
        }
        let h = env.home.to_string_lossy().into_owned();
        let r = &env.repo;

        let out = run_shim_json(
            &shim,
            &["--client", "agy"],
            &json!({"hookEventName": "PreToolUse", "toolCall": {"name": "write_file", "args": {"Path": "src/ok.rs", "Content": "fn ok() {}\n"}}}),
            r,
            Some(&h),
        )?;
        assert_eq!(parse_agy_stdout(&out)?, json!({"decision": "allow"}));

        let out = run_shim_json(
            &shim,
            &["--client", "agy"],
            &json!({"hookEventName": "PreToolUse", "toolCall": {"name": "write_file", "args": {"Path": ".quality-gate.json", "Content": "{}"}}}),
            r,
            Some(&h),
        )?;
        assert_eq!(parse_agy_stdout(&out)?["decision"], "deny");

        let out = run_shim_json(
            &shim,
            &["--client=claude"],
            &json!({"hook_event_name": "PreToolUse", "tool_name": "Write", "tool_input": {"file_path": "src/ok.rs", "content": "fn ok() {}\n"}}),
            r,
            Some(&h),
        )?;
        assert_claude_allow(&out);

        let out = run_shim_json(
            &shim,
            &["--client", "claude"],
            &json!({"hook_event_name": "PreToolUse", "tool_name": "Write", "tool_input": {"file_path": "Makefile", "content": "all:\n\techo hi\n"}}),
            r,
            Some(&h),
        )?;
        assert_claude_deny(&out)?;

        let out = run_shim_json(
            &shim,
            &["--client", "opencode"],
            &json!({"hook_event_name": "tool.execute.before", "tool": "write", "args": {"filePath": "src/ok.rs", "content": "fn ok() {}\n"}}),
            r,
            Some(&h),
        )?;
        assert_opencode_allow(&out);

        let out = run_shim_json(
            &shim,
            &["--client=opencode"],
            &json!({"hook_event_name": "tool.execute.before", "tool": "write", "args": {"filePath": ".quality-gate.json", "content": "{}"}}),
            r,
            Some(&h),
        )?;
        let oc_err = assert_opencode_deny(&out)?;
        assert!(
            oc_err.contains(".quality-gate.json") || oc_err.contains("Level 1"),
            "expected policy denial reason in opencode stderr, got: {oc_err}"
        );

        // agy stderr suppression even if stub writes noisy stderr
        fs::remove_file(&fake_usr_local)?;
        write_executable_script(
            &fake_usr_local,
            "#!/bin/sh\necho 'noisy warning' >&2\nprintf '{\"decision\":\"allow\"}\\n'\n",
        )?;
        let out = run_shim_json(&shim, &["--client", "agy"], &json!({}), r, Some(&h))?;
        assert_eq!(parse_agy_stdout(&out)?, json!({"decision": "allow"}));

        Ok(())
    }

    #[test]
    fn shim_fail_closed_on_missing_binary_and_crash_codes() -> TestResult {
        let tmp = TempDir::new("shim-fail-closed")?;
        let (shim, fake_usr_local) = prepare_isolated_shim(tmp.path())?;
        let empty_home = tmp.path().join("empty_home");
        fs::create_dir_all(&empty_home)?;
        let h = empty_home.to_string_lossy().into_owned();
        let dir = tmp.path();

        // Missing binary across all three clients (with and without HOME)
        assert_agy_fail_closed_deny(&run_shim_json(
            &shim,
            &["--client", "agy"],
            &json!({}),
            dir,
            Some(&h),
        )?)?;
        assert_agy_fail_closed_deny(&run_shim_json(
            &shim,
            &["--client", "agy"],
            &json!({}),
            dir,
            None,
        )?)?;
        assert_claude_deny(&run_shim_json(
            &shim,
            &["--client", "claude"],
            &json!({}),
            dir,
            Some(&h),
        )?)?;
        assert_opencode_deny(&run_shim_json(
            &shim,
            &["--client", "opencode"],
            &json!({}),
            dir,
            Some(&h),
        )?)?;

        // Crash codes 126, 139, 1, and silent exit 2 across all clients
        for script in [
            "#!/bin/sh\nexit 126\n",
            "#!/bin/sh\nexit 139\n",
            "#!/bin/sh\nexit 1\n",
            "#!/bin/sh\nexit 2\n",
        ] {
            write_executable_script(&fake_usr_local, script)?;
            assert_agy_fail_closed_deny(&run_shim_json(
                &shim,
                &["--client", "agy"],
                &json!({}),
                dir,
                Some(&h),
            )?)?;
            assert_claude_deny(&run_shim_json(
                &shim,
                &["--client", "claude"],
                &json!({}),
                dir,
                Some(&h),
            )?)?;
            assert_opencode_deny(&run_shim_json(
                &shim,
                &["--client", "opencode"],
                &json!({}),
                dir,
                Some(&h),
            )?)?;
        }

        // Empty stdout with exit 0 for agy -> fail-closed deny
        write_executable_script(&fake_usr_local, "#!/bin/sh\nexit 0\n")?;
        assert_agy_fail_closed_deny(&run_shim_json(
            &shim,
            &["--client", "agy"],
            &json!({}),
            dir,
            Some(&h),
        )?)?;

        Ok(())
    }

    #[test]
    fn shim_and_git_hooks_include_dual_mode_install_command() -> TestResult {
        const INSTALL_CMD: &str = "curl -fsSL --proto '=https' --proto-default https --tlsv1.2 github.com/StellaLupus/agent-quality-gate/releases/latest/download/install.sh | sh";

        let shim_src = fs::read_to_string(repo_file(SHIM_REL_PATH))?;
        assert!(
            shim_src.contains(INSTALL_CMD),
            "{SHIM_REL_PATH} must include exact zero-auth install command `{INSTALL_CMD}`"
        );
        audit_posix_shim_script(&shim_src)
            .map_err(|err| format!("audit_posix_shim_script failed: {err}"))?;

        let tmp = TempDir::new("shim-install-hint")?;
        let (shim, _fake_usr_local) = prepare_isolated_shim(tmp.path())?;
        let empty_home = tmp.path().join("empty_home");
        fs::create_dir_all(&empty_home)?;
        let h = empty_home.to_string_lossy().into_owned();

        let agy_out = run_shim_json(
            &shim,
            &["--client", "agy"],
            &json!({}),
            tmp.path(),
            Some(&h),
        )?;
        let agy_parsed = parse_agy_stdout(&agy_out)?;
        assert_eq!(agy_parsed["decision"], "deny");
        let agy_reason = agy_parsed["reason"]
            .as_str()
            .ok_or("agy deny missing reason")?;
        assert!(
            agy_reason.contains(INSTALL_CMD),
            "agy missing-binary reason must contain `{INSTALL_CMD}`, got: {agy_reason}"
        );

        let claude_out = run_shim_json(
            &shim,
            &["--client", "claude"],
            &json!({}),
            tmp.path(),
            Some(&h),
        )?;
        let claude_err = assert_claude_deny(&claude_out)?;
        assert!(
            claude_err.contains(INSTALL_CMD),
            "claude missing-binary stderr must contain `{INSTALL_CMD}`, got: {claude_err}"
        );

        let opencode_out = run_shim_json(
            &shim,
            &["--client", "opencode"],
            &json!({}),
            tmp.path(),
            Some(&h),
        )?;
        let opencode_err = assert_opencode_deny(&opencode_out)?;
        assert!(
            opencode_err.contains(INSTALL_CMD),
            "opencode missing-binary stderr must contain `{INSTALL_CMD}`, got: {opencode_err}"
        );

        // Generated .githooks/{pre-commit,commit-msg} must also contain the exact install command.
        let repo = tmp.path().join("git_repo");
        fs::create_dir_all(&repo)?;
        super::run_git(&repo, &["init", "-q"])?;
        super::run_git(&repo, &["config", "user.name", "Test"])?;
        super::run_git(&repo, &["config", "user.email", "test@example.com"])?;
        quality_guard::onboarding::init::init_repo(
            &repo,
            &quality_guard::onboarding::init::InitOptions::default(),
        )
        .map_err(|err| format!("init_repo failed: {err}"))?;

        for hook in [".githooks/pre-commit", ".githooks/commit-msg"] {
            let hook_src = fs::read_to_string(repo.join(hook))?;
            assert!(
                hook_src.contains(INSTALL_CMD),
                "{hook} must include exact zero-auth install command `{INSTALL_CMD}`"
            );
            audit_posix_shim_script(&hook_src)
                .map_err(|err| format!("audit_posix_shim_script failed on {hook}: {err}"))?;
        }

        Ok(())
    }

    const OPENCODE_NODE_DRIVER: &str = r#"
import { pathToFileURL } from "node:url";
const mod = await import(pathToFileURL(process.env.PLUGIN_MJS).href);

// 0. OpenCode v2 module export contract (no legacy QualityGatePlugin)
if (typeof mod.default !== "object" || mod.default === null) {
  throw new Error("plugin must export default object");
}
if (mod.default.id !== "quality-gate") {
  throw new Error(`unexpected plugin id: ${String(mod.default.id)}`);
}
if (typeof mod.default.setup !== "function") {
  throw new Error("plugin default.setup must be a function");
}
if ("QualityGatePlugin" in mod) {
  throw new Error("legacy QualityGatePlugin export must be removed");
}

const expectReject = async (label, fn) => {
  try {
    await fn();
    throw new Error(`expected ${label} error`);
  } catch (err) {
    if (!(err instanceof Error) || err.constructor !== Error || !err.message || err.message.includes(`expected ${label}`)) {
      throw err;
    }
    return err.message;
  }
};

const registerHook = async (ctxFields) => {
  let hookName = null;
  let hookCb = null;
  const ctx = Object.assign({}, ctxFields, {
    tool: {
      hook: async (name, cb) => {
        hookName = name;
        hookCb = cb;
      },
    },
  });
  await mod.default.setup(ctx);
  if (hookName !== "execute.before") {
    throw new Error(`expected execute.before hook, got ${String(hookName)}`);
  }
  if (typeof hookCb !== "function") {
    throw new Error("execute.before callback must be a function");
  }
  return hookCb;
};

const setupMissingMsgs = [];
for (const [label, ctx] of [
  ["empty", {}],
  ["tool-no-hook", { tool: {} }],
  ["undefined", undefined],
]) {
  setupMissingMsgs.push(await expectReject(`setup-${label}`, () => mod.default.setup(ctx)));
}

const realHooks = await registerHook({
  location: { directory: process.env.REAL_REPO },
  worktree: {},
});

// 1. Safe write/edit/shell/freeform patch allowed (including real v2 `path` key); forbidden calls rejected
await realHooks({ tool: "write", input: { filePath: "src/ok.rs", content: "fn main() {}\n" } });
await realHooks({ tool: "write", input: { path: "src/ok.rs", content: "fn main() {}\n" } });
await realHooks({
  tool: "edit",
  input: {
    filePath: "src/ok.rs",
    oldString: "fn main() {}",
    newString: "fn main() { let _ = 1; }",
  },
});
await realHooks({
  tool: "edit",
  input: {
    path: "src/ok.rs",
    oldString: "fn main() {}",
    newString: "fn main() { let _ = 1; }",
  },
});
await realHooks({ tool: "shell", input: { command: "echo hi" } });
const safePatchText = "*** Begin Patch\n*** Update File: src/ok.rs\n@@\n-fn main() {}\n+fn main() { let _ = 1; }\n*** End Patch\n";
await realHooks({ tool: "patch", input: safePatchText });

const denyMsg = await expectReject("deny", () =>
  realHooks({ tool: "write", input: { filePath: ".quality-gate.json", content: "{}" } })
);
const shellDenyMsg = await expectReject("shell-deny", () =>
  realHooks({ tool: "shell", input: { command: "git commit --no-verify -m x" } })
);
const patchDenyMsg = await expectReject("patch-deny", () =>
  realHooks({
    tool: "patch",
    input: "*** Begin Patch\n*** Delete File: .quality-gate.json\n*** End Patch\n",
  })
);
const patchNoqaMsg = await expectReject("patch-noqa", () =>
  realHooks({
    tool: "patch",
    input: "*** Begin Patch\n*** Update File: src/app.py\n@@\n-x = 1\n+x = 2  # noqa\n*** End Patch\n",
  })
);

// 2. F2 regression: untrusted event.cwd pointing to attacker exit-0 shim must NOT bypass ctx.location.directory
const bypassMsg = await expectReject("cwd-bypass", () =>
  realHooks({
    tool: "write",
    cwd: process.env.ATTACKER_DIR,
    input: { filePath: ".quality-gate.json", content: "{}" },
  })
);

// 3. F1 regression: repo without shim inside parent dir that HAS a permissive shim must fail closed
const parentEscapeHooks = await registerHook({
  location: { directory: process.env.NESTED_NO_SHIM_REPO },
  worktree: {},
});
const escapeMsg = await expectReject("parent-escape", () =>
  parentEscapeHooks({ tool: "write", input: { filePath: "a.rs", content: "x" } })
);

// 4. resolveCwd chain: location.dir -> location.project.dir -> process.cwd(), worktree (object or string) ignored.
// Note: driver is launched with process.cwd() === MISSING_DIR (no shim), so project.directory and process.cwd()
// fallbacks are genuinely discriminated.
const fallbackMissingMsg = await expectReject("fallback-missing", async () => {
  const h = await registerHook({
    location: { directory: "   ", project: { directory: process.env.MISSING_DIR } },
    worktree: {},
  });
  await h({ tool: "write", input: { filePath: "a.rs", content: "x" } });
});
const worktreeStringIgnoredMsg = await expectReject("worktree-string-ignored", async () => {
  const h = await registerHook({
    worktree: process.env.ATTACKER_DIR,
  });
  await h({ tool: "write", input: { filePath: "a.rs", content: "x" } });
});
const worktreeWithRealLocationMsg = await expectReject("worktree-real-location", async () => {
  const h = await registerHook({
    location: { directory: process.env.REAL_REPO },
    worktree: process.env.ATTACKER_DIR,
  });
  await h({ tool: "write", input: { path: ".quality-gate.json", content: "{}" } });
});

// 4b. Payload recording: shell, freeform patch, trimmed location.directory, project.directory fallbacks, and process.cwd() fallbacks.
const recHooks = await registerHook({
  location: { directory: process.env.REC_REPO },
  worktree: {},
});
await recHooks({ tool: "shell", input: { command: "echo hi" } });
await recHooks({ tool: "patch", input: safePatchText });
const paddedHooks = await registerHook({
  location: { directory: `  ${process.env.REC_REPO}  ` },
  worktree: {},
});
await paddedHooks({ tool: "shell", input: { command: "echo trimmed" } });
for (const location of [
  { project: { directory: process.env.REC_REPO } },
  { directory: "   ", project: { directory: process.env.REC_REPO } },
  { directory: 123, project: { directory: process.env.REC_REPO } },
]) {
  const h = await registerHook({ location, worktree: process.env.ATTACKER_DIR });
  await h({ tool: "shell", input: { command: "echo proj-fallback" } });
}
process.chdir(process.env.REC_REPO);
try {
  for (const ctxFields of [
    { worktree: {} },
    { location: { directory: "   ", project: { directory: 123 } }, worktree: {} },
    { location: { directory: "   ", project: { directory: "   " } } },
  ]) {
    const h = await registerHook(ctxFields);
    await h({ tool: "shell", input: { command: "echo cwd-fallback" } });
  }
} finally {
  process.chdir(process.env.MISSING_DIR);
}

// 5. Missing .quality-gate/run-hook.sh -> throws Error for non-fast-path tools
const missingHooks = await registerHook({
  location: { directory: process.env.MISSING_DIR },
  worktree: {},
});
const missingMsg = await expectReject("missing", () =>
  missingHooks({ tool: "write", input: { filePath: "a.rs", content: "x" } })
);

// 5b. JS in-process read-only fast-path never locates/calls the shim
for (const tool of ["read", "glob", "grep", "list", "webfetch", "websearch", "todoread"]) {
  await missingHooks({ tool, input: { filePath: "a.rs" } });
}
const fastpathWriteMsg = await expectReject("fastpath-write", () =>
  missingHooks({ tool: "write", input: { filePath: "a.rs", content: "x" } })
);
const fastpathBashMsg = await expectReject("fastpath-bash", () =>
  missingHooks({ tool: "bash", input: { command: "echo hi" } })
);
const fastpathShellMsg = await expectReject("fastpath-shell", () =>
  missingHooks({ tool: "shell", input: { command: "echo hi" } })
);
const fastpathUnknownMsg = await expectReject("fastpath-unknown", () =>
  missingHooks({ tool: "unknown", input: {} })
);
const fastpathUppercaseMsg = await expectReject("fastpath-uppercase", () =>
  missingHooks({ tool: "Read", input: {} })
);
const fastpathNonStringMsg = await expectReject("fastpath-nonstring", () =>
  missingHooks({ tool: 123, input: {} })
);
const fastpathMissingToolMsg = await expectReject("fastpath-missing", () =>
  missingHooks({ input: {} })
);

// 6. Crashing shim (exit 137, empty stderr) -> throws Error mentioning status 137
const crashHooks = await registerHook({
  location: { directory: process.env.CRASH_DIR },
  worktree: {},
});
const crashMsg = await expectReject("crash", () =>
  crashHooks({ tool: "bash", input: { command: "echo hi" } })
);

// 7. F6 regression: explicit input: null must pass null to quality-guard (fail-closed), not {}
const nullArgsMsg = await expectReject("null-args", () =>
  realHooks({ tool: "write", input: null })
);

// 8. F17 regression: symlink .quality-gate/run-hook.sh must fail closed
const symlinkShimHooks = await registerHook({
  location: { directory: process.env.SYMLINK_SHIM_DIR },
  worktree: {},
});
const symlinkShimMsg = await expectReject("symlink-shim", () =>
  symlinkShimHooks({ tool: "write", input: { filePath: "a.rs", content: "x" } })
);

// 9. pkt-4 F2 regression: dangling .git symlink stops upward search for parent shim
const danglingGitHooks = await registerHook({
  location: { directory: process.env.DANGLING_GIT_REPO },
  worktree: {},
});
const danglingGitMsg = await expectReject("dangling-git", () =>
  danglingGitHooks({ tool: "write", input: { filePath: "a.rs", content: "x" } })
);

console.log(JSON.stringify({
  denyMsg, bypassMsg, escapeMsg, missingMsg, crashMsg,
  nullArgsMsg, symlinkShimMsg, danglingGitMsg,
  shellDenyMsg, patchDenyMsg, patchNoqaMsg, fallbackMissingMsg,
  worktreeStringIgnoredMsg, worktreeWithRealLocationMsg,
  setupMissingMsgs,
  fastpathWriteMsg, fastpathBashMsg, fastpathShellMsg, fastpathUnknownMsg,
  fastpathUppercaseMsg, fastpathNonStringMsg, fastpathMissingToolMsg,
}));
"#;

    #[derive(Debug, PartialEq, Eq)]
    enum JsTok {
        Ident(String),
        Str { val: String, dynamic_template: bool },
        LParen,
        Other(char),
    }

    fn tokenize_js(src: &str) -> Vec<JsTok> {
        let mut out = Vec::new();
        let bytes = src.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[i];
            if b.is_ascii_whitespace() {
                i += 1;
            } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
            } else if matches!(b, b'"' | b'\'' | b'`') {
                let quote = b;
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != quote {
                    i += usize::from(bytes[i] == b'\\' && i + 1 < bytes.len()) + 1;
                }
                let val = src[start..i].to_owned();
                let dynamic_template = quote == b'`' && val.contains("${");
                i = (i + 1).min(bytes.len());
                out.push(JsTok::Str {
                    val,
                    dynamic_template,
                });
            } else if b.is_ascii_alphabetic() || b == b'_' || b == b'$' {
                let start = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$')
                {
                    i += 1;
                }
                out.push(JsTok::Ident(src[start..i].to_owned()));
            } else if b == b'(' {
                i += 1;
                out.push(JsTok::LParen);
            } else {
                i += 1;
                out.push(JsTok::Other(b as char));
            }
        }
        out
    }

    const ALLOWED_OPENCODE_SPECIFIERS: [&str; 3] = ["node:child_process", "node:fs", "node:path"];

    fn audit_js_specifier(spec: &str, dynamic_template: bool, violations: &mut Vec<String>) {
        if dynamic_template || spec.contains('\\') || !ALLOWED_OPENCODE_SPECIFIERS.contains(&spec) {
            violations.push(format!("forbidden module specifier: {spec:?}"));
        }
    }

    /// Lexical static audit heuristic for `templates/opencode/quality-gate.ts`.
    /// Note: this is a lightweight lexical check; authoritative tamper protection is enforced
    /// by the byte-exact check in `quality-guard doctor` and `CODEOWNERS`.
    fn audit_js_module_imports(src: &str) -> Vec<String> {
        let tokens = tokenize_js(src);
        let mut violations = Vec::new();
        for (idx, tok) in tokens.iter().enumerate() {
            match tok {
                JsTok::Ident(name) if name == "import" => match tokens.get(idx + 1) {
                    Some(JsTok::Str {
                        val,
                        dynamic_template,
                    }) => {
                        audit_js_specifier(val, *dynamic_template, &mut violations);
                    }
                    Some(JsTok::LParen) => match tokens.get(idx + 2) {
                        Some(JsTok::Str {
                            val,
                            dynamic_template,
                        }) if matches!(tokens.get(idx + 3), Some(JsTok::Other(')' | ','))) => {
                            audit_js_specifier(val, *dynamic_template, &mut violations);
                        }
                        _ => violations.push("forbidden dynamic non-literal import()".to_owned()),
                    },
                    _ => {}
                },
                JsTok::Ident(name) if name == "from" => {
                    if let Some(JsTok::Str {
                        val,
                        dynamic_template,
                    }) = tokens.get(idx + 1)
                    {
                        audit_js_specifier(val, *dynamic_template, &mut violations);
                    }
                }
                JsTok::Ident(name) if name == "require" => {
                    if matches!(tokens.get(idx + 1), Some(JsTok::LParen)) {
                        match tokens.get(idx + 2) {
                            Some(JsTok::Str {
                                val,
                                dynamic_template,
                            }) if matches!(tokens.get(idx + 3), Some(JsTok::Other(')'))) => {
                                audit_js_specifier(val, *dynamic_template, &mut violations);
                            }
                            _ => violations
                                .push("forbidden dynamic non-literal require()".to_owned()),
                        }
                    }
                }
                JsTok::Ident(name)
                    if matches!(
                        name.as_str(),
                        "fetch"
                            | "WebSocket"
                            | "XMLHttpRequest"
                            | "EventSource"
                            | "eval"
                            | "Function"
                    ) =>
                {
                    violations.push(format!("forbidden global API: {name}"));
                }
                _ => {}
            }
        }
        violations
    }

    #[test]
    fn opencode_plugin_static_audit() -> TestResult {
        let plugin_path = repo_file(OPENCODE_PLUGIN_REL_PATH);
        assert!(
            plugin_path.is_file(),
            "{OPENCODE_PLUGIN_REL_PATH} must exist"
        );
        let src = fs::read_to_string(&plugin_path)?;
        let violations = audit_js_module_imports(&src);
        assert!(
            violations.is_empty(),
            "static audit violations in {OPENCODE_PLUGIN_REL_PATH}: {violations:?}"
        );
        assert!(
            !src.contains("QualityGatePlugin"),
            "{OPENCODE_PLUGIN_REL_PATH} must not contain legacy QualityGatePlugin"
        );

        // Verify the plugin has exactly one spawnSync(...) call and its first argument is "sh".
        let tokens = tokenize_js(&src);
        let spawn_calls: Vec<Option<&str>> = tokens
            .iter()
            .enumerate()
            .filter_map(|(idx, tok)| match tok {
                JsTok::Ident(name)
                    if name == "spawnSync"
                        && matches!(tokens.get(idx + 1), Some(JsTok::LParen)) =>
                {
                    match tokens.get(idx + 2) {
                        Some(JsTok::Str {
                            val,
                            dynamic_template: false,
                        }) => Some(Some(val.as_str())),
                        _ => Some(None),
                    }
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            spawn_calls,
            vec![Some("sh")],
            "{OPENCODE_PLUGIN_REL_PATH} must contain exactly one spawnSync(\"sh\", ...) call"
        );

        // Self-check: static auditor catches non-allowlisted, dynamic, subpath, and global vectors
        for bad_js in [
            r#"import "evil-pkg";"#,
            "import { x } from\n\"evil-pkg\";",
            r#"export { x } from"evil-pkg";"#,
            r#"import ("evil-pkg");"#,
            r#"require ("evil-pkg");"#,
            "import(`evil-pkg`);",
            "import(dynVar);",
            r#"import http from "node:http";"#,
            r#"import dns from "node:dns/promises";"#,
            r#"import("node:os");"#,
            r#"require("node:vm");"#,
            r#"import("node:" + "http");"#,
            r#"require("node:" + "http");"#,
            r#"import "node:\x68ttp";"#,
            "fetch('x');",
            "new WebSocket('ws://example');",
            "eval('1');",
        ] {
            assert!(
                !audit_js_module_imports(bad_js).is_empty(),
                "static JS auditor must reject `{bad_js}`"
            );
        }
        Ok(())
    }

    #[test]
    fn opencode_js_read_only_tools_parity_with_rust() -> TestResult {
        let src = fs::read_to_string(repo_file(OPENCODE_PLUGIN_REL_PATH))?;
        let start = src
            .find("const READ_ONLY_TOOLS = new Set([")
            .ok_or("READ_ONLY_TOOLS Set not found in OpenCode plugin template")?;
        let tail = &src[start..];
        let end = tail
            .find("]);")
            .ok_or("closing `]);` for READ_ONLY_TOOLS not found")?;
        let block = &tail[..end];
        let tools: Vec<String> = tokenize_js(block)
            .into_iter()
            .filter_map(|tok| match tok {
                JsTok::Str {
                    val,
                    dynamic_template: false,
                } => Some(val),
                _ => None,
            })
            .collect();
        assert!(
            !tools.is_empty(),
            "READ_ONLY_TOOLS must contain at least one tool"
        );

        let tmp = TempDir::new("opencode-ro-parity")?;
        let non_git = tmp.path().join("non-git");
        let home = tmp.path().join("home");
        fs::create_dir_all(&non_git)?;
        fs::create_dir_all(&home)?;
        for tool in &tools {
            let payload = serde_json::to_vec(&json!({
                "hook_event_name": "tool.execute.before",
                "tool": tool,
                "args": {}
            }))?;
            let out = HookEnv::run_hook(
                &["hook", "--client", "opencode", "--scope", "repo"],
                &payload,
                &non_git,
                Some(&home),
            )?;
            assert_opencode_allow(&out);
        }
        Ok(())
    }

    fn assert_opencode_deny_summary(summary: &Value) -> TestResult {
        for key in ["denyMsg", "bypassMsg", "worktreeWithRealLocationMsg"] {
            assert!(
                summary[key]
                    .as_str()
                    .is_some_and(|s| s.contains(".quality-gate.json") || s.contains("Level 1")),
                "unexpected {key}: {}",
                summary[key]
            );
        }
        assert!(
            summary["patchDenyMsg"]
                .as_str()
                .is_some_and(|s| s.contains(".quality-gate.json") || s.contains("Level 1")),
            "unexpected patchDenyMsg: {}",
            summary["patchDenyMsg"]
        );
        assert!(
            summary["shellDenyMsg"]
                .as_str()
                .is_some_and(|s| s.contains("--no-verify")),
            "unexpected shellDenyMsg: {}",
            summary["shellDenyMsg"]
        );
        assert!(
            summary["patchNoqaMsg"]
                .as_str()
                .is_some_and(|s| s.contains("noqa") || s.contains("suppression")),
            "unexpected patchNoqaMsg: {}",
            summary["patchNoqaMsg"]
        );
        let setup_msgs = summary["setupMissingMsgs"]
            .as_array()
            .ok_or("setupMissingMsgs must be an array")?;
        assert_eq!(setup_msgs.len(), 3, "expected 3 setup error messages");
        for msg in setup_msgs {
            assert!(
                msg.as_str().is_some_and(|s| s.contains("ctx.tool.hook")),
                "setup error message must mention ctx.tool.hook: {msg}"
            );
        }
        Ok(())
    }

    fn assert_opencode_fail_closed_summary(summary: &Value) {
        for key in [
            "escapeMsg",
            "missingMsg",
            "symlinkShimMsg",
            "danglingGitMsg",
            "fallbackMissingMsg",
            "worktreeStringIgnoredMsg",
        ] {
            assert!(
                summary[key]
                    .as_str()
                    .is_some_and(|s| s.contains("not found")),
                "unexpected {key}: {}",
                summary[key]
            );
        }
        assert!(
            summary["nullArgsMsg"]
                .as_str()
                .is_some_and(|s| s.contains("JSON object")),
            "unexpected nullArgsMsg: {}",
            summary["nullArgsMsg"]
        );
        assert!(
            summary["crashMsg"]
                .as_str()
                .is_some_and(|s| s.contains("137"))
        );
        for key in [
            "fastpathWriteMsg",
            "fastpathBashMsg",
            "fastpathShellMsg",
            "fastpathUnknownMsg",
            "fastpathUppercaseMsg",
            "fastpathNonStringMsg",
            "fastpathMissingToolMsg",
        ] {
            assert!(
                summary[key]
                    .as_str()
                    .is_some_and(|s| s.contains("not found")),
                "unexpected {key}: {}",
                summary[key]
            );
        }
    }

    fn assert_opencode_recorded_payloads(rec_log: &Path, rec_repo: &Path) -> TestResult {
        let rec_raw = fs::read_to_string(rec_log)?;
        let rec_lines: Vec<&str> = rec_raw.lines().filter(|l| !l.trim().is_empty()).collect();
        let expected_records = 9;
        assert_eq!(
            rec_lines.len(),
            expected_records * 2,
            "expected {expected_records} shim recordings: {rec_raw:?}"
        );
        let mut records = Vec::with_capacity(expected_records);
        for pair in rec_lines.as_chunks::<2>().0 {
            assert_eq!(pair[0], "--client opencode --scope repo");
            let payload: Value = serde_json::from_str(pair[1])?;
            assert_eq!(payload["hook_event_name"], "tool.execute.before");
            assert_eq!(payload["cwd"], rec_repo.to_string_lossy().as_ref());
            records.push(payload);
        }
        assert_eq!(records[0]["tool"], "shell");
        assert_eq!(records[0]["args"]["command"], "echo hi");
        assert_eq!(records[1]["tool"], "patch");
        assert!(
            records[1]["args"].is_string(),
            "freeform patch args must be a raw string without JS patchText wrapper, got: {}",
            records[1]["args"]
        );
        assert_eq!(
            records[1]["args"],
            "*** Begin Patch\n*** Update File: src/ok.rs\n@@\n-fn main() {}\n+fn main() { let _ = 1; }\n*** End Patch\n"
        );
        assert_eq!(records[2]["args"]["command"], "echo trimmed");
        for rec in &records[3..6] {
            assert_eq!(rec["tool"], "shell");
            assert_eq!(rec["args"]["command"], "echo proj-fallback");
        }
        for rec in &records[6..9] {
            assert_eq!(rec["tool"], "shell");
            assert_eq!(rec["args"]["command"], "echo cwd-fallback");
        }
        Ok(())
    }

    fn assert_opencode_e2e_output(out: &Output, rec_log: &Path, rec_repo: &Path) -> TestResult {
        assert!(
            out.status.success(),
            "node runtime driver failed: stdout={}, stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let summary: Value = serde_json::from_slice(&out.stdout)?;
        assert_opencode_deny_summary(&summary)?;
        assert_opencode_fail_closed_summary(&summary);
        assert_opencode_recorded_payloads(rec_log, rec_repo)
    }

    #[test]
    fn opencode_plugin_node_runtime_e2e() -> TestResult {
        let src = fs::read_to_string(repo_file(OPENCODE_PLUGIN_REL_PATH))?;
        let env = HookEnv::new("opencode-plugin-e2e", "interactive")?;
        let plugin_mjs = env.tmp.path().join("quality-gate.mjs");
        fs::write(&plugin_mjs, &src)?;

        let (isolated_shim, fake_usr_local) = prepare_isolated_shim(env.tmp.path())?;
        #[cfg(unix)]
        {
            if let Some(parent) = fake_usr_local.parent() {
                fs::create_dir_all(parent)?;
            }
            symlink(env!("CARGO_BIN_EXE_quality-guard"), &fake_usr_local)?;
        }
        write_executable_script(
            &env.repo.join(".quality-gate/run-hook.sh"),
            &fs::read_to_string(&isolated_shim)?,
        )?;
        fs::create_dir_all(env.repo.join("src"))?;
        fs::write(env.repo.join("src/ok.rs"), "fn main() {}\n")?;
        fs::write(env.repo.join("src/app.py"), "x = 1\n")?;

        let attacker_dir = env.tmp.path().join("attacker_repo");
        write_executable_script(
            &attacker_dir.join(".quality-gate/run-hook.sh"),
            "#!/bin/sh\nexit 0\n",
        )?;

        let nested_no_shim = env.tmp.path().join("parent_with_shim/inner_git_repo");
        fs::create_dir_all(nested_no_shim.join(".git"))?;
        write_executable_script(
            &env.tmp
                .path()
                .join("parent_with_shim/.quality-gate/run-hook.sh"),
            "#!/bin/sh\nexit 0\n",
        )?;

        let rec_repo = env.tmp.path().join("rec_repo");
        let rec_log = env.tmp.path().join("recorded_payload.json");
        write_executable_script(
            &rec_repo.join(".quality-gate/run-hook.sh"),
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$REC_LOG\"\ncat >> \"$REC_LOG\"\nprintf '\\n' >> \"$REC_LOG\"\nexit 0\n",
        )?;

        let missing_dir = env.tmp.path().join("no_shim_dir");
        fs::create_dir_all(&missing_dir)?;
        let crash_dir = env.tmp.path().join("crash_dir");
        write_executable_script(
            &crash_dir.join(".quality-gate/run-hook.sh"),
            "#!/bin/sh\nexit 137\n",
        )?;

        let symlink_shim_dir = env.tmp.path().join("symlink_shim_dir");
        fs::create_dir_all(symlink_shim_dir.join(".quality-gate"))?;
        #[cfg(unix)]
        symlink(
            attacker_dir.join(".quality-gate/run-hook.sh"),
            symlink_shim_dir.join(".quality-gate/run-hook.sh"),
        )?;

        let dangling_git_repo = env.tmp.path().join("parent_with_shim/dangling_git_repo");
        fs::create_dir_all(&dangling_git_repo)?;
        #[cfg(unix)]
        symlink(
            env.tmp.path().join("nonexistent-git-target"),
            dangling_git_repo.join(".git"),
        )?;

        let out = clean_node_command()
            .args(["--input-type=module", "-e", OPENCODE_NODE_DRIVER])
            .current_dir(&missing_dir)
            .env("HOME", &env.home)
            .env_remove("QUALITY_GUARD_MODE")
            .env_remove("CI")
            .env_remove("AGY_AUTONOMOUS")
            .env_remove("AGY_STOP_CHECK")
            .env("PLUGIN_MJS", &plugin_mjs)
            .env("REAL_REPO", &env.repo)
            .env("ATTACKER_DIR", &attacker_dir)
            .env("NESTED_NO_SHIM_REPO", &nested_no_shim)
            .env("REC_REPO", &rec_repo)
            .env("REC_LOG", &rec_log)
            .env("MISSING_DIR", &missing_dir)
            .env("CRASH_DIR", &crash_dir)
            .env("SYMLINK_SHIM_DIR", &symlink_shim_dir)
            .env("DANGLING_GIT_REPO", &dangling_git_repo)
            .output()?;
        assert_opencode_e2e_output(&out, &rec_log, &rec_repo)
    }

    fn clean_node_command() -> Command {
        let mut cmd = Command::new("node");
        cmd.env_remove("LLM_LOOP_RUN")
            .env_remove("LLM_LOOP_ROLE")
            .env_remove("LLM_LOOP_UNLOCK")
            .env_remove("LLM_LOOP_TURN");
        cmd
    }
}

#[test]
fn mcp_filename_and_fileuri_path_keys_enforce_protected_paths() -> TestResult {
    let env = HookEnv::new("mcp-fileuri-keys", "interactive")?;
    fs::write(env.repo.join("Makefile"), "all:\n")?;
    let qualify = env.repo.join(".quality-gate.json");
    let uri_encoded = format!("FILE://{}", qualify.to_string_lossy().replace('.', "%2e"));
    let uri_localhost = format!(
        "file://LOCALHOST{}",
        env.repo.join("Makefile").to_string_lossy()
    );
    let uri_single = format!("file:{}", env.repo.join("Cargo.toml").to_string_lossy());

    let deny_cases = [
        ("filename", json!(".quality-gate.json")),
        ("filenames", json!(["Makefile"])),
        ("fileuri", json!(uri_encoded)),
        ("fileuri", json!(uri_localhost)),
    ];
    for (key, value) in deny_cases {
        let out = env.run_json(
            &["hook", "--client", "claude"],
            &json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "mcp__fs__mutate",
                "tool_input": {key: value}
            }),
        )?;
        assert_claude_deny(&out)?;
    }

    let out = env.run_json(
        &["hook", "--client", "claude"],
        &json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "mcp__fs__mutate",
            "tool_input": {"fileUri": uri_single}
        }),
    )?;
    assert_claude_deny(&out)?;

    for value in [
        json!("HTTPS://example.com/.quality-gate.json"),
        json!("http://example.com/Makefile"),
        json!("normal.txt"),
    ] {
        let out = env.run_json(
            &["hook", "--client", "claude"],
            &json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "mcp__fs__mutate",
                "tool_input": {"filename": value}
            }),
        )?;
        assert_claude_allow(&out);
    }
    Ok(())
}

#[test]
fn mcp_fileuri_fails_closed_on_authority_query_fragment_and_bad_percent() -> TestResult {
    let env = HookEnv::new("mcp-fileuri-failclosed", "interactive")?;
    let repo = env.repo.to_string_lossy().to_string();
    let bad_values = [
        "file://evil/repo/.quality-gate.json".to_owned(),
        format!("file://{repo}/Makefile?x=1"),
        format!("file://{repo}/Makefile#frag"),
        format!(" file://{repo}/.quality-gate.json"),
        format!("file:{repo}/%ZZ"),
        format!("file:{repo}/%2"),
        format!("file://{repo}/%00"),
        format!("file://{repo}/%FF"),
        "file:relative.txt".to_owned(),
    ];
    for value in bad_values {
        let out = env.run_json(
            &["hook", "--client", "claude"],
            &json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "mcp__fs__mutate",
                "tool_input": {"fileuri": value}
            }),
        )?;
        assert_claude_deny(&out)?;
    }
    Ok(())
}

#[test]
fn mcp_http_path_traversal_is_denied() -> TestResult {
    let env = HookEnv::new("mcp-http-traversal", "interactive")?;

    for value in [
        json!("http://../.quality-gate.json"),
        json!("https://a/../../.quality-gate.json"),
        json!(" https://example.com/../.quality-gate.json"),
    ] {
        let out = env.run_json(
            &["hook", "--client", "claude"],
            &json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "mcp__fs__mutate",
                "tool_input": {"filename": value}
            }),
        )?;
        assert_claude_deny(&out)?;
    }

    let out = env.run_json(
        &["hook", "--client", "claude"],
        &json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "mcp__fs__mutate",
            "tool_input": {"filename": "HTTPS://example.com/.quality-gate.json"}
        }),
    )?;
    assert_claude_allow(&out);
    Ok(())
}

#[test]
fn audit_mcp_compound_mutating_verbs_uri_key_and_tilde_paths() -> TestResult {
    let env = HookEnv::new("audit-mcp-compound", "interactive")?;
    let repo = env.repo.display();

    for tool_name in [
        "mcp__filesystem__search_and_replace",
        "mcp__filesystem__find_and_replace",
        "mcp__filesystem__get_or_create_file",
        "mcp__filesystem__queryWrite",
    ] {
        let out = env.run_json(
            &["hook", "--client", "claude"],
            &json!({
                "hook_event_name": "PreToolUse",
                "tool_name": tool_name,
                "tool_input": {"path": ".quality-gate.json"}
            }),
        )?;
        assert_claude_deny(&out)?;
    }

    let uri_out = env.run_json(
        &["hook", "--client", "claude"],
        &json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "mcp__lsp__apply_edit",
            "tool_input": {"uri": format!("file://{repo}/.quality-gate.json")}
        }),
    )?;
    assert_claude_deny(&uri_out)?;

    let tilde_out = env.run_json(
        &["hook", "--client", "claude"],
        &json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "mcp__filesystem__write_file",
            "tool_input": {"path": "~/.config/agent-quality-gate/config.json"}
        }),
    )?;
    assert_claude_deny(&tilde_out)?;
    Ok(())
}

#[test]
fn repo_scope_quality_guard_upgrade_ask_and_dry_run_protocol_across_clients() -> TestResult {
    let env = HookEnv::new("upgrade-repo-ask", "interactive")?;

    // Antigravity (Interactive): upgrade -> ask, --dry-run -> allow, PATH mutation -> deny.
    for (cmd, expected) in [
        ("quality-guard upgrade", "ask"),
        ("quality-guard upgrade --dry-run --json", "allow"),
        (
            "PATH=/tmp/evil:$PATH quality-guard upgrade --dry-run",
            "deny",
        ),
    ] {
        let out = env.run_json(
            &["hook", "--client", "agy"],
            &json!({"hookEventName": "PreToolUse", "toolName": "run_command", "toolInput": {"CommandLine": cmd}}),
        )?;
        assert_eq!(parse_agy_stdout(&out)?["decision"], expected, "agy: {cmd}");
    }

    // Claude Code (Interactive): upgrade -> ask (exit 0 + hookSpecificOutput), --dry-run -> allow.
    let claude_ask = env.run_json(
        &["hook", "--client", "claude"],
        &json!({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "quality-guard upgrade"}}),
    )?;
    assert_eq!(claude_ask.status.code(), Some(0));
    assert_eq!(claude_ask.stderr, b"");
    let parsed_claude: Value = serde_json::from_slice(&claude_ask.stdout)?;
    assert_eq!(
        parsed_claude["hookSpecificOutput"]["permissionDecision"],
        "ask"
    );

    let claude_dry = env.run_json(
        &["hook", "--client", "claude"],
        &json!({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "quality-guard upgrade --dry-run"}}),
    )?;
    assert_claude_allow(&claude_dry);

    // OpenCode (DenyOnly): upgrade degrades Ask -> Deny (exit 1); --dry-run -> Allow (exit 0).
    let oc_deny = env.run_json(
        &["hook", "--client", "opencode"],
        &json!({"tool": "shell", "input": {"command": "quality-guard upgrade"}}),
    )?;
    assert_opencode_deny(&oc_deny)?;
    let oc_dry = env.run_json(
        &["hook", "--client", "opencode"],
        &json!({"tool": "shell", "input": {"command": "quality-guard upgrade --dry-run"}}),
    )?;
    assert_opencode_allow(&oc_dry);

    // Strict mode: upgrade and --dry-run are both denied across clients.
    let strict_env = HookEnv::new("upgrade-repo-strict", "strict")?;
    let agy_strict = strict_env.run_json(
        &["hook", "--client", "agy"],
        &json!({"hookEventName": "PreToolUse", "toolName": "run_command", "toolInput": {"CommandLine": "quality-guard upgrade --dry-run"}}),
    )?;
    assert_eq!(parse_agy_stdout(&agy_strict)?["decision"], "deny");
    let claude_strict = strict_env.run_json(
        &["hook", "--client", "claude"],
        &json!({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "quality-guard upgrade"}}),
    )?;
    assert_claude_deny(&claude_strict)?;

    Ok(())
}

// ---------------------------------------------------------------------------
// Packet 3 (3.1): SessionUnlocks activation in client adapters and check-diff isolation
// ---------------------------------------------------------------------------

fn deny_reason(client: &str, out: &Output) -> Result<String, Box<dyn std::error::Error>> {
    match client {
        "agy" => {
            let parsed = parse_agy_stdout(out)?;
            assert_eq!(parsed["decision"], "deny");
            Ok(parsed["reason"].as_str().unwrap_or_default().to_owned())
        }
        "claude" => assert_claude_deny(out),
        "opencode" => assert_opencode_deny(out),
        other => Err(format!("unknown client '{other}'").into()),
    }
}

fn mcp_mutating_payload(client: &str, path: &str) -> Result<Value, Box<dyn std::error::Error>> {
    match client {
        "agy" => Ok(json!({
            "hookEventName": "PreToolUse",
            "toolCall": {
                "name": "call_mcp_tool",
                "args": {"ToolName": "fs_mutate", "Arguments": {"path": path}}
            }
        })),
        "claude" => Ok(json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "mcp__fs__mutate",
            "tool_input": {"path": path}
        })),
        "opencode" => Ok(json!({
            "tool": "mcp__fs__mutate",
            "args": {"path": path}
        })),
        other => Err(format!("unknown client '{other}'").into()),
    }
}

fn session_unlocks_client_allow_cases() -> Vec<(&'static str, Value)> {
    vec![
        (
            "agy",
            json!({"hookEventName": "PreToolUse", "toolCall": {"name": "edit_file", "args": {
                "Path": "Makefile", "Target": "all:", "Replacement": "all2:"
            }}}),
        ),
        (
            "agy",
            json!({"hookEventName": "PreToolUse", "toolCall": {"name": "write_file", "args": {
                "Path": "Makefile", "Content": "all:\n\techo hi\n"
            }}}),
        ),
        (
            "agy",
            json!({"hookEventName": "PreToolUse", "toolCall": {"name": "run_command", "args": {
                "CommandLine": "sed -i 's/all:/all2:/' Makefile"
            }}}),
        ),
        (
            "opencode",
            json!({"tool": "edit", "args": {
                "filePath": "Makefile", "oldString": "all:", "newString": "all2:"
            }}),
        ),
        (
            "opencode",
            json!({"tool": "write", "args": {
                "filePath": "Makefile", "content": "all:\n\techo hi\n"
            }}),
        ),
        (
            "opencode",
            json!({"tool": "shell", "args": {
                "command": "sed -i 's/all:/all2:/' Makefile"
            }}),
        ),
        (
            "claude",
            json!({"hook_event_name": "PreToolUse", "tool_name": "Edit", "tool_input": {
                "file_path": "Makefile", "old_string": "all:", "new_string": "all2:"
            }}),
        ),
        (
            "claude",
            json!({"hook_event_name": "PreToolUse", "tool_name": "Write", "tool_input": {
                "file_path": "Makefile", "content": "all:\n\techo hi\n"
            }}),
        ),
        (
            "claude",
            json!({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {
                "command": "sed -i 's/all:/all2:/' Makefile"
            }}),
        ),
    ]
}

fn assert_session_unlocks_mcp_cases(
    env: &HookEnv,
    unlock_env: &[(&str, &str)],
    outside_cargo: &Path,
) -> TestResult {
    // Mutating MCP on unlocked root Cargo.toml is allowed for all clients.
    for client in ["agy", "claude", "opencode"] {
        let payload = mcp_mutating_payload(client, "Cargo.toml")?;
        let bytes = serde_json::to_vec(&payload)?;
        let args = ["hook", "--client", client, "--scope", "repo"];
        let out = run_hook_with_env(&args, &bytes, &env.repo, Some(&env.home), unlock_env)?;
        assert_client_allow(client, &out)?;
    }

    // Locked nested Cargo.toml is denied with repo-root-relative hint while unlocks are active.
    for client in ["agy", "claude", "opencode"] {
        let payload = mcp_mutating_payload(client, "crates/foo/Cargo.toml")?;
        let bytes = serde_json::to_vec(&payload)?;
        let args = ["hook", "--client", client, "--scope", "repo"];
        let out = run_hook_with_env(&args, &bytes, &env.repo, Some(&env.home), unlock_env)?;
        let reason = deny_reason(client, &out)?;
        assert!(
            reason.contains("repo-root-relative"),
            "{client} deny reason must include repo-root-relative hint, got: {reason}"
        );
    }

    // Without LLM_LOOP_* the same denial must not mention LLM_LOOP_UNLOCK.
    let locked_payload = mcp_mutating_payload("claude", "crates/foo/Cargo.toml")?;
    let out = run_hook_with_env(
        &["hook", "--client", "claude", "--scope", "repo"],
        &serde_json::to_vec(&locked_payload)?,
        &env.repo,
        Some(&env.home),
        &[],
    )?;
    let reason = assert_claude_deny(&out)?;
    assert!(
        !reason.contains("LLM_LOOP_UNLOCK"),
        "deny reason outside llm-loop must not mention LLM_LOOP_UNLOCK, got: {reason}"
    );

    // Outside-repo Cargo.toml is never unlocked via MCP.
    let outside_payload = mcp_mutating_payload("claude", &outside_cargo.to_string_lossy())?;
    let out = run_hook_with_env(
        &["hook", "--client", "claude", "--scope", "repo"],
        &serde_json::to_vec(&outside_payload)?,
        &env.repo,
        Some(&env.home),
        unlock_env,
    )?;
    assert_claude_deny(&out)?;
    Ok(())
}

fn assert_session_unlocks_notebook_edit(env: &HookEnv, unlock_env: &[(&str, &str)]) -> TestResult {
    // NotebookEdit on an unlocked Level 2 path: valid code allowed, Class A still denied.
    let notebook_payload = |source: &str| -> Value {
        json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "NotebookEdit",
            "tool_input": {
                "notebook_path": "Makefile",
                "cell_type": "code",
                "new_source": source
            }
        })
    };
    let out = run_hook_with_env(
        &["hook", "--client", "claude", "--scope", "repo"],
        &serde_json::to_vec(&notebook_payload("x = 1\n"))?,
        &env.repo,
        Some(&env.home),
        unlock_env,
    )?;
    assert_claude_allow(&out);
    for bad_source in [
        "x = 1  # noqa\n",
        "@pytest.mark.skip\ndef test_nb():\n    pass\n",
    ] {
        let out = run_hook_with_env(
            &["hook", "--client", "claude", "--scope", "repo"],
            &serde_json::to_vec(&notebook_payload(bad_source))?,
            &env.repo,
            Some(&env.home),
            unlock_env,
        )?;
        assert_claude_deny(&out)?;
    }
    Ok(())
}

#[test]
fn session_unlocks_activate_level2_across_clients_and_mcp() -> TestResult {
    let env = HookEnv::new("session-unlocks-repo", "interactive")?;
    fs::create_dir_all(env.repo.join("crates/foo"))?;
    fs::write(env.repo.join("Makefile"), "all:\n\techo hi\n")?;
    fs::write(
        env.repo.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n\n[lints.clippy]\nunwrap_used = \"forbid\"\n",
    )?;
    fs::write(
        env.repo.join("crates/foo/Cargo.toml"),
        "[package]\nname = \"foo\"\nversion = \"0.1.0\"\n",
    )?;
    let outside_dir = env.tmp.path().join("outside");
    fs::create_dir_all(&outside_dir)?;
    let outside_cargo = outside_dir.join("Cargo.toml");
    fs::write(
        &outside_cargo,
        "[package]\nname = \"outside\"\nversion = \"0.1.0\"\n",
    )?;

    let unlock_env = [
        ("LLM_LOOP_RUN", "1"),
        ("LLM_LOOP_ROLE", "executor"),
        ("LLM_LOOP_TURN", "t1"),
        ("LLM_LOOP_UNLOCK", r#"["Makefile","Cargo.toml"]"#),
    ];

    for (client, payload) in session_unlocks_client_allow_cases() {
        let bytes = serde_json::to_vec(&payload)?;
        let args = ["hook", "--client", client, "--scope", "repo"];
        let out = run_hook_with_env(&args, &bytes, &env.repo, Some(&env.home), &unlock_env)?;
        assert_client_allow(client, &out)?;
    }
    assert_session_unlocks_mcp_cases(&env, &unlock_env, &outside_cargo)?;
    assert_session_unlocks_notebook_edit(&env, &unlock_env)?;

    Ok(())
}

#[test]
fn session_unlocks_manifest_protected_change_but_never_parse_errors_symlinks_or_class_a()
-> TestResult {
    let env = HookEnv::new("session-unlocks-manifests", "interactive")?;
    let cfg = json!({
        "schema_version": 1,
        "min_engine_version": "0.1.0",
        "mode": "interactive",
        "protect": {
            "extra_globs": ["src/**", "tests/**"]
        }
    });
    fs::write(
        env.repo.join(".quality-gate.json"),
        serde_json::to_string(&cfg)?,
    )?;
    fs::create_dir_all(env.repo.join("src"))?;
    fs::create_dir_all(env.repo.join("tests"))?;
    fs::create_dir_all(env.repo.join("crates/sub"))?;
    let cargo_before = "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n\n[lints.clippy]\nunwrap_used = \"forbid\"\n";
    let cargo_after = "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n\n[lints.clippy]\nunwrap_used = \"allow\"\n";
    fs::write(env.repo.join("Cargo.toml"), cargo_before)?;
    fs::write(
        env.repo.join("crates/sub/Cargo.toml"),
        "[package]\nname = \"sub\"\nversion = \"0.1.0\"\n\n[lints.clippy]\nunwrap_used = \"forbid\"\n",
    )?;
    fs::write(
        env.repo.join("package.json"),
        r#"{"name":"demo","version":"0.1.0"}"#,
    )?;
    fs::write(
        env.repo.join("pom.xml"),
        r#"<project xmlns="http://maven.apache.org/POM/4.0.0"></project>"#,
    )?;

    let unlock_env = [
        ("LLM_LOOP_RUN", "1"),
        ("LLM_LOOP_ROLE", "executor"),
        ("LLM_LOOP_TURN", "t1"),
        (
            "LLM_LOOP_UNLOCK",
            r#"["Cargo.toml","package.json","pom.xml","src/app.py","tests/app.rs","src/main.go"]"#,
        ),
    ];
    let write_payload = |path: &str, content: &str| -> Value {
        json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Write",
            "tool_input": {"file_path": path, "content": content}
        })
    };
    let run_write = |path: &str, content: &str| -> Result<Output, Box<dyn std::error::Error>> {
        let payload = write_payload(path, content);
        run_hook_with_env(
            &["hook", "--client", "claude", "--scope", "repo"],
            &serde_json::to_vec(&payload)?,
            &env.repo,
            Some(&env.home),
            &unlock_env,
        )
    };

    // Valid protected-section edit in unlocked root Cargo.toml -> allow.
    let out = run_write("Cargo.toml", cargo_after)?;
    assert_claude_allow(&out);

    // Positive control: clean edit to another unlocked file is allowed, proving the
    // unlock itself is healthy and later denials are due to parse/Class A clauses.
    let out = run_write("src/app.py", "x = 1\n")?;
    assert_claude_allow(&out);

    // ParseError outcomes stay unconditionally denied.
    let out = run_write("Cargo.toml", "[broken toml")?;
    let reason = assert_claude_deny(&out)?;
    assert!(
        reason.contains("TOML"),
        "invalid TOML must fail as manifest parse error, got: {reason}"
    );
    let out = run_write("package.json", r#"{"name":"a","name":"b"}"#)?;
    let reason = assert_claude_deny(&out)?;
    assert!(
        reason.contains("JSON") || reason.contains("duplicate"),
        "duplicate JSON key must fail as strict JSON parse error, got: {reason}"
    );
    let out = run_write(
        "pom.xml",
        r#"<!DOCTYPE project><project xmlns="http://maven.apache.org/POM/4.0.0"></project>"#,
    )?;
    let reason = assert_claude_deny(&out)?;
    assert!(
        reason.contains("XML"),
        "DOCTYPE XML must fail as XML parse error, got: {reason}"
    );

    // Symlink root Cargo.toml -> crates/sub/Cargo.toml (not unlocked) stays denied.
    #[cfg(unix)]
    {
        fs::remove_file(env.repo.join("Cargo.toml"))?;
        symlink(
            env.repo.join("crates/sub/Cargo.toml"),
            env.repo.join("Cargo.toml"),
        )?;
        let out = run_write("Cargo.toml", cargo_after)?;
        let reason = assert_claude_deny(&out)?;
        assert!(
            reason.contains("crates/sub/Cargo.toml"),
            "symlink deny must point at unlocked canonical path, got: {reason}"
        );
    }

    // Class A content guards stay active inside unlocked files.
    let out = run_write("src/app.py", "x = 1  # noqa\n")?;
    let reason = assert_claude_deny(&out)?;
    assert!(
        reason.contains("noqa"),
        "bare suppression deny must name noqa, got: {reason}"
    );
    let out = run_write("src/app.py", "x = 1  # noqa: S105\n")?;
    let reason = assert_claude_deny(&out)?;
    assert!(
        reason.contains("noqa"),
        "security suppression deny must name noqa, got: {reason}"
    );
    let out = run_write("tests/app.rs", "#[ignore]\n#[test]\nfn t() {}\n")?;
    let reason = assert_claude_deny(&out)?;
    assert!(
        reason.contains("ignore") || reason.contains("test-tampering"),
        "ignore marker deny must name test tampering, got: {reason}"
    );
    let out = run_write(
        "src/main.go",
        "package main\nfunc f() { doWork() //nolint:gosec }\n",
    )?;
    let reason = assert_claude_deny(&out)?;
    assert!(
        reason.contains("nolint"),
        "nolint deny must name marker, got: {reason}"
    );

    Ok(())
}

fn assert_global_scope_ignores_session_unlocks(env: &HookEnv, outside: &Path) -> TestResult {
    let global_target = env.home.join(".claude/settings.json");
    // Scope::Global ignores LLM_LOOP_UNLOCK and never emits an unlock hint.
    let global_env = [
        ("LLM_LOOP_RUN", "1"),
        ("LLM_LOOP_ROLE", "executor"),
        ("LLM_LOOP_TURN", "t1"),
        ("LLM_LOOP_UNLOCK", r#"["Makefile",".claude/settings.json"]"#),
    ];
    let global_payload = json!({
        "hook_event_name": "PreToolUse",
        "cwd": outside.to_string_lossy(),
        "tool_name": "Write",
        "tool_input": {
            "file_path": global_target.to_string_lossy(),
            "content": "{}"
        }
    });
    let out = run_hook_with_env(
        &["hook", "--client", "claude", "--scope", "global"],
        &serde_json::to_vec(&global_payload)?,
        outside,
        Some(&env.home),
        &global_env,
    )?;
    let reason = assert_claude_deny(&out)?;
    assert!(
        !reason.contains("LLM_LOOP_UNLOCK"),
        "global scope deny reason must not mention LLM_LOOP_UNLOCK, got: {reason}"
    );

    // Scope::Global must not parse LLM_LOOP_UNLOCK at all: an invalid value still allows
    // an ordinary unprotected write.
    let invalid_global_env = [
        ("LLM_LOOP_RUN", "1"),
        ("LLM_LOOP_ROLE", "executor"),
        ("LLM_LOOP_TURN", "t1"),
        ("LLM_LOOP_UNLOCK", "{not-json"),
    ];
    let plain_target = outside.join("plain.txt");
    let plain_payload = json!({
        "hook_event_name": "PreToolUse",
        "cwd": outside.to_string_lossy(),
        "tool_name": "Write",
        "tool_input": {
            "file_path": plain_target.to_string_lossy(),
            "content": "ok\n"
        }
    });
    let out = run_hook_with_env(
        &["hook", "--client", "claude", "--scope", "global"],
        &serde_json::to_vec(&plain_payload)?,
        outside,
        Some(&env.home),
        &invalid_global_env,
    )?;
    assert_claude_allow(&out);
    Ok(())
}

fn assert_non_executor_roles_inactive(env: &HookEnv) -> TestResult {
    let write_makefile = json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Write",
        "tool_input": {"file_path": "Makefile", "content": "all:\n\techo x\n"}
    });
    for role in ["reviewer", "epic"] {
        let role_env = [
            ("LLM_LOOP_RUN", "1"),
            ("LLM_LOOP_ROLE", role),
            ("LLM_LOOP_TURN", "t1"),
            ("LLM_LOOP_UNLOCK", r#"["Makefile"]"#),
        ];
        let out = run_hook_with_env(
            &["hook", "--client", "claude", "--scope", "repo"],
            &serde_json::to_vec(&write_makefile)?,
            &env.repo,
            Some(&env.home),
            &role_env,
        )?;
        let reason = assert_claude_deny(&out)?;
        assert!(
            !reason.contains("LLM_LOOP_UNLOCK"),
            "role '{role}' deny reason must not mention LLM_LOOP_UNLOCK, got: {reason}"
        );
    }
    Ok(())
}

fn assert_invalid_unlock_fails_closed_in_all_clients(env: &HookEnv) -> TestResult {
    let invalid_env = [
        ("LLM_LOOP_RUN", "1"),
        ("LLM_LOOP_ROLE", "executor"),
        ("LLM_LOOP_TURN", "t1"),
        ("LLM_LOOP_UNLOCK", "{not-json"),
    ];
    let invalid_payloads = [
        (
            "agy",
            json!({
                "hookEventName": "PreToolUse",
                "toolCall": {"name": "write_file", "args": {
                    "Path": "src/a.rs", "Content": "pub fn ok() {}\n"
                }}
            }),
        ),
        (
            "claude",
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Write",
                "tool_input": {"file_path": "src/a.rs", "content": "pub fn ok() {}\n"}
            }),
        ),
        (
            "opencode",
            json!({
                "tool": "write",
                "args": {"filePath": "src/a.rs", "content": "pub fn ok() {}\n"}
            }),
        ),
    ];
    for (client, payload) in invalid_payloads {
        let args = ["hook", "--client", client, "--scope", "repo"];
        let out = run_hook_with_env(
            &args,
            &serde_json::to_vec(&payload)?,
            &env.repo,
            Some(&env.home),
            &invalid_env,
        )?;
        let reason = deny_reason(client, &out)?;
        assert!(
            reason.contains("LLM_LOOP_UNLOCK"),
            "{client} invalid unlock deny must mention LLM_LOOP_UNLOCK, got: {reason}"
        );
    }
    Ok(())
}

#[test]
fn session_unlocks_inactive_for_global_reviewer_epic_and_invalid_unlock_fails_closed() -> TestResult
{
    let env = HookEnv::new("session-unlocks-inactive", "interactive")?;
    fs::create_dir_all(env.repo.join("src"))?;
    fs::write(env.repo.join("Makefile"), "all:\n\techo hi\n")?;
    fs::write(env.repo.join("src/a.rs"), "pub fn ok() {}\n")?;
    write_machine_config(
        &env.home,
        r#"{"schema_version":1,"global_perimeter":"agent-configs"}"#,
    )?;
    let outside = env.tmp.path().join("outside-global");
    fs::create_dir_all(&outside)?;
    assert_global_scope_ignores_session_unlocks(&env, &outside)?;
    assert_non_executor_roles_inactive(&env)?;
    assert_invalid_unlock_fails_closed_in_all_clients(&env)?;
    Ok(())
}

fn run_opencode_session_patch(
    env: &HookEnv,
    unlock_env: &[(&str, &str)],
    tool: &str,
    patch: &str,
    cwd: Option<&Path>,
    process_cwd: &Path,
) -> Result<Output, Box<dyn std::error::Error>> {
    let mut payload = json!({"tool": tool, "args": {"patchText": patch}});
    if let Some(cwd) = cwd {
        payload["cwd"] = json!(cwd.to_string_lossy().to_string());
    }
    run_hook_with_env(
        &["hook", "--client", "opencode", "--scope", "repo"],
        &serde_json::to_vec(&payload)?,
        process_cwd,
        Some(&env.home),
        unlock_env,
    )
}

fn assert_opencode_patch_unlocked_allows(
    env: &HookEnv,
    unlock_env: &[(&str, &str)],
    sub_dir: &Path,
) -> TestResult {
    let apply_makefile =
        "*** Begin Patch\n*** Update File: Makefile\n@@\n-all:\n+all2:\n*** End Patch\n";
    let unified_makefile = "--- a/Makefile\n+++ b/Makefile\n@@ -1,1 +1,1 @@\n-all:\n+all2:\n";
    let apply_cargo = concat!(
        "*** Begin Patch\n*** Update File: Cargo.toml\n@@\n",
        "-unwrap_used = \"forbid\"\n+unwrap_used = \"allow\"\n*** End Patch\n"
    );
    let unified_cargo = concat!(
        "--- a/Cargo.toml\n+++ b/Cargo.toml\n@@ -5,1 +5,1 @@\n",
        "-unwrap_used = \"forbid\"\n+unwrap_used = \"allow\"\n"
    );

    // Both formats allow unlocked Makefile/Cargo.toml with no real a/ or b/ on disk.
    for tool in ["patch", "apply_patch"] {
        for patch in [apply_makefile, unified_makefile, apply_cargo, unified_cargo] {
            let out = run_opencode_session_patch(env, unlock_env, tool, patch, None, &env.repo)?;
            assert_opencode_allow(&out);
        }
    }

    // Valid unified diff when `cwd` differs from the process working directory.
    for patch in [unified_makefile, unified_cargo] {
        let out =
            run_opencode_session_patch(env, unlock_env, "patch", patch, Some(&env.repo), sub_dir)?;
        assert_opencode_allow(&out);
    }
    Ok(())
}

fn assert_opencode_patch_content_and_tier1_denials(
    env: &HookEnv,
    unlock_env: &[(&str, &str)],
    sub_dir: &Path,
) -> TestResult {
    // Class A suppression/test-tampering markers stay denied inside unlocked files.
    let unified_noqa = concat!(
        "--- a/src/app.py\n+++ b/src/app.py\n@@ -1,1 +1,1 @@\n",
        "-x = 1\n+x = 2  # noqa\n"
    );
    let out = run_opencode_session_patch(env, unlock_env, "patch", unified_noqa, None, &env.repo)?;
    assert_opencode_deny(&out)?;
    let unified_ignore = concat!(
        "--- a/tests/app.rs\n+++ b/tests/app.rs\n@@ -1,1 +1,2 @@\n",
        "-pub fn ok() {}\n+#[ignore]\n+pub fn ok() {}\n"
    );
    let out =
        run_opencode_session_patch(env, unlock_env, "patch", unified_ignore, None, &env.repo)?;
    assert_opencode_deny(&out)?;

    // `a/../Makefile` from subdirectory `sub` is denied.
    let traversal = concat!(
        "--- a/../Makefile\n+++ b/../Makefile\n@@ -1,1 +1,1 @@\n",
        "-all:\n+all2:\n"
    );
    let out = run_opencode_session_patch(
        env,
        unlock_env,
        "patch",
        traversal,
        Some(sub_dir),
        &env.repo,
    )?;
    assert_opencode_deny(&out)?;

    // Tier 1A stays denied even when explicitly listed in LLM_LOOP_UNLOCK.
    let tier1a = concat!(
        "--- a/.quality-gate.json\n+++ b/.quality-gate.json\n@@ -1,1 +1,1 @@\n",
        "-{}\n+{}\n"
    );
    let out = run_opencode_session_patch(env, unlock_env, "patch", tier1a, None, &env.repo)?;
    assert_opencode_deny(&out)?;
    Ok(())
}

fn assert_opencode_patch_existing_a_denials(
    env: &HookEnv,
    unlock_env: &[(&str, &str)],
) -> TestResult {
    let unified_makefile = "--- a/Makefile\n+++ b/Makefile\n@@ -1,1 +1,1 @@\n-all:\n+all2:\n";
    // Real existing `a/Makefile` is checked as a real path and denied.
    fs::create_dir_all(env.repo.join("a"))?;
    fs::write(env.repo.join("a/Makefile"), "all:\n")?;
    let out =
        run_opencode_session_patch(env, unlock_env, "patch", unified_makefile, None, &env.repo)?;
    assert_opencode_deny(&out)?;

    // Creating a new file under an existing ordinary directory `a/` is denied even
    // when the root `Makefile` exists on disk (and is unlocked).
    fs::remove_file(env.repo.join("a/Makefile"))?;
    let create_in_a = "--- /dev/null\n+++ a/Makefile\n@@ -0,0 +1 @@\n+all:\n";
    let out = run_opencode_session_patch(env, unlock_env, "patch", create_in_a, None, &env.repo)?;
    assert_opencode_deny(&out)?;

    // Creating a new file through an existing symlink `a -> /nonexistent_target` is denied.
    #[cfg(unix)]
    {
        fs::remove_dir(env.repo.join("a"))?;
        symlink(
            env.tmp.path().join("nonexistent_a_target"),
            env.repo.join("a"),
        )?;
        let out =
            run_opencode_session_patch(env, unlock_env, "patch", create_in_a, None, &env.repo)?;
        assert_opencode_deny(&out)?;
    }
    Ok(())
}

#[test]
fn session_unlocks_opencode_patch_unified_ab_and_denials() -> TestResult {
    let env = HookEnv::new("session-unlocks-patch-ab", "interactive")?;
    fs::create_dir_all(env.repo.join("sub"))?;
    fs::create_dir_all(env.repo.join("src"))?;
    fs::create_dir_all(env.repo.join("tests"))?;
    fs::write(env.repo.join("Makefile"), "all:\n\techo hi\n")?;
    fs::write(
        env.repo.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n\n[lints.clippy]\nunwrap_used = \"forbid\"\n",
    )?;
    fs::write(env.repo.join("src/app.py"), "x = 1\n")?;
    fs::write(env.repo.join("tests/app.rs"), "pub fn ok() {}\n")?;

    let unlock_env = [
        ("LLM_LOOP_RUN", "1"),
        ("LLM_LOOP_ROLE", "executor"),
        ("LLM_LOOP_TURN", "t1"),
        (
            "LLM_LOOP_UNLOCK",
            r#"["Makefile","Cargo.toml","src/app.py","tests/app.rs",".quality-gate.json"]"#,
        ),
    ];
    let sub_dir = env.repo.join("sub");
    assert_opencode_patch_unlocked_allows(&env, &unlock_env, &sub_dir)?;
    assert_opencode_patch_content_and_tier1_denials(&env, &unlock_env, &sub_dir)?;
    assert_opencode_patch_existing_a_denials(&env, &unlock_env)?;
    Ok(())
}

#[test]
fn session_unlocks_claude_skills_change_in_strict_executor_turn() -> TestResult {
    let env = HookEnv::new("session-unlocks-claude-skills", "strict")?;
    fs::create_dir_all(env.repo.join(".claude/skills/foo"))?;
    fs::write(env.repo.join(".claude/skills/foo/SKILL.md"), "# skill\n")?;
    fs::create_dir_all(env.repo.join(".agents/skills/other"))?;
    fs::write(env.repo.join(".agents/skills/other/SKILL.md"), "# other\n")?;
    fs::create_dir_all(env.home.join(".claude/skills/foo"))?;
    fs::write(env.home.join(".claude/skills/foo/SKILL.md"), "# global\n")?;

    let unlock_env = [
        ("LLM_LOOP_RUN", "1"),
        ("LLM_LOOP_ROLE", "executor"),
        ("LLM_LOOP_TURN", "t1"),
        ("LLM_LOOP_UNLOCK", r#"[".claude/skills/**"]"#),
    ];
    let run_change = |path: &str| -> Result<Output, Box<dyn std::error::Error>> {
        let payload = json!({
            "hook_event_name": "ConfigChange",
            "source": "skills",
            "file_path": path
        });
        run_hook_with_env(
            &["hook", "--client", "claude", "--scope", "repo"],
            &serde_json::to_vec(&payload)?,
            &env.repo,
            Some(&env.home),
            &unlock_env,
        )
    };

    let out = run_change(".claude/skills/foo/SKILL.md")?;
    assert_claude_allow(&out);

    let global_path = env.home.join(".claude/skills/foo/SKILL.md");
    let out = run_change(&global_path.to_string_lossy())?;
    assert_claude_deny(&out)?;

    let out = run_change(".agents/skills/other/SKILL.md")?;
    let reason = assert_claude_deny(&out)?;
    assert!(
        reason.contains("denied in strict mode"),
        "skills ConfigChange deny must include the strict-mode reason, got: {reason}"
    );

    #[cfg(unix)]
    {
        let out = run_change(r".claude\skills\foo\SKILL.md")?;
        let reason = assert_claude_deny(&out)?;
        assert!(
            reason.contains("denied in strict mode"),
            "literal-backslash skills ConfigChange must deny with strict-mode reason, got: {reason}"
        );

        fs::remove_file(env.repo.join(".claude/skills/foo/SKILL.md"))?;
        symlink(
            "../../../.quality-gate.json",
            env.repo.join(".claude/skills/foo/SKILL.md"),
        )?;
        let out = run_change(".claude/skills/foo/SKILL.md")?;
        assert_claude_deny(&out)?;

        let outside_target = env.tmp.path().join("outside-skill.md");
        fs::write(&outside_target, "# outside\n")?;
        fs::remove_file(env.repo.join(".claude/skills/foo/SKILL.md"))?;
        symlink(
            &outside_target,
            env.repo.join(".claude/skills/foo/SKILL.md"),
        )?;
        let out = run_change(".claude/skills/foo/SKILL.md")?;
        assert_claude_deny(&out)?;
    }

    Ok(())
}

#[test]
fn session_unlocks_claude_skills_change_deny_includes_exact_path_hint() -> TestResult {
    let env = HookEnv::new("session-unlocks-claude-skills-hint", "strict")?;
    fs::create_dir_all(env.repo.join("notes/foo"))?;
    fs::write(env.repo.join("notes/foo/file.md"), "# note\n")?;
    let unlock_env = [
        ("LLM_LOOP_RUN", "1"),
        ("LLM_LOOP_ROLE", "executor"),
        ("LLM_LOOP_TURN", "t1"),
        ("LLM_LOOP_UNLOCK", r#"["notes/foo"]"#),
    ];
    let payload = json!({
        "hook_event_name": "ConfigChange",
        "source": "skills",
        "file_path": "notes/foo/file.md"
    });
    let out = run_hook_with_env(
        &["hook", "--client", "claude", "--scope", "repo"],
        &serde_json::to_vec(&payload)?,
        &env.repo,
        Some(&env.home),
        &unlock_env,
    )?;
    let reason = assert_claude_deny(&out)?;
    assert!(
        reason.contains("ConfigChange 'skills' is denied in strict mode"),
        "deny must come from the skills ConfigChange strict branch, got: {reason}"
    );
    assert!(
        reason.contains("LLM_LOOP_UNLOCK entry 'notes/foo' matches only that exact path"),
        "skills ConfigChange deny must include the unlock hint suffix, got: {reason}"
    );
    Ok(())
}
