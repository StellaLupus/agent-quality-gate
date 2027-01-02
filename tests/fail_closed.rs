use std::ffi::OsStr;
use std::io::{ErrorKind, Write};
use std::process::{Command, Output, Stdio};

use quality_guard::git_diff::{
    ExitStatus, format_json_report, format_text_report, run_diff_fail_closed,
};
use quality_guard::{
    Client, ClientCapabilities, Decision, DecisionKind, format_agy_json, run_fail_closed,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const MAX_STDIN_BYTES: usize = 16 * 1024 * 1024;

fn run_bin(args: &[&str], stdin_bytes: &[u8]) -> Result<Output, Box<dyn std::error::Error>> {
    let os_args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
    run_bin_os(&os_args, stdin_bytes)
}

fn run_bin_os(args: &[&OsStr], stdin_bytes: &[u8]) -> Result<Output, Box<dyn std::error::Error>> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_quality-guard"))
        .args(args)
        .env_remove("LLM_LOOP_RUN")
        .env_remove("LLM_LOOP_ROLE")
        .env_remove("LLM_LOOP_UNLOCK")
        .env_remove("LLM_LOOP_TURN")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        match stdin.write_all(stdin_bytes) {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::BrokenPipe => {}
            Err(err) => return Err(err.into()),
        }
    }
    Ok(child.wait_with_output()?)
}

fn extract_agy_deny_reason(output: &Output) -> Result<String, Box<dyn std::error::Error>> {
    assert!(
        output.status.success(),
        "agy hook must exit 0, got {:?}",
        output.status
    );
    assert!(
        output.stderr.is_empty(),
        "agy hook must keep stderr empty, got {:?}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = std::str::from_utf8(&output.stdout)?;
    assert!(
        stdout.ends_with('\n'),
        "agy stdout must end with newline, got: {stdout:?}"
    );
    assert_eq!(
        stdout.lines().count(),
        1,
        "agy stdout must be a single line, got: {stdout:?}"
    );
    let line = stdout.strip_suffix('\n').unwrap_or(stdout);
    let prefix = r#"{"decision":"deny","reason":""#;
    let suffix = r#""}"#;
    let escaped_reason = line
        .strip_prefix(prefix)
        .and_then(|rest| rest.strip_suffix(suffix))
        .ok_or_else(|| format!("agy stdout does not match deny envelope: {line}"))?;
    assert!(
        !escaped_reason.trim().is_empty(),
        "agy deny reason must be non-empty, got: {line}"
    );
    verify_json_string_content(escaped_reason)?;
    Ok(escaped_reason.to_owned())
}

fn verify_json_string_content(raw: &str) -> TestResult {
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let Some(esc) = chars.next() else {
                return Err("dangling escape backslash in JSON reason".into());
            };
            match esc {
                '"' | '\\' | '/' | 'b' | 'f' | 'n' | 'r' | 't' => {}
                'u' => {
                    for _ in 0..4 {
                        match chars.next() {
                            Some(hex) if hex.is_ascii_hexdigit() => {}
                            _ => return Err("invalid \\u escape in JSON reason".into()),
                        }
                    }
                }
                other => return Err(format!("invalid escape \\{other} in JSON reason").into()),
            }
        } else if ch == '"' || ch < '\x20' {
            return Err(format!("unescaped character {ch:?} in JSON reason").into());
        }
    }
    Ok(())
}

fn assert_stderr_deny(output: &Output, expected_code: i32, label: &str) -> TestResult {
    assert_eq!(
        output.status.code(),
        Some(expected_code),
        "{label} must exit {expected_code}, got {:?}",
        output.status
    );
    assert!(
        output.stdout.is_empty(),
        "{label} must keep stdout empty, got {:?}",
        String::from_utf8_lossy(&output.stdout)
    );
    let stderr = std::str::from_utf8(&output.stderr)?;
    assert!(
        !stderr.trim().is_empty(),
        "{label} must print reason to stderr"
    );
    Ok(())
}

#[test]
fn decision_degradation_never_allows_non_allow() {
    let capability_matrix = [
        ClientCapabilities::Full,
        ClientCapabilities::AskOnly,
        ClientCapabilities::DenyOnly,
        Client::Agy.capabilities(),
        Client::Claude.capabilities(),
        Client::OpenCode.capabilities(),
    ];

    let non_allow = [
        Decision::ask("needs confirmation"),
        Decision::force_ask("needs explicit confirmation"),
        Decision::deny("hard block"),
    ];

    for caps in capability_matrix {
        for decision in &non_allow {
            let degraded = decision.degrade_for(caps);
            assert!(
                !degraded.is_allow(),
                "decision {:?} degraded to Allow under {:?}",
                decision.kind(),
                caps
            );
            assert!(
                degraded.reason().is_some_and(|r| !r.trim().is_empty()),
                "degraded non-allow decision lost its reason"
            );
        }
        assert_eq!(
            Decision::allow().degrade_for(caps).kind(),
            DecisionKind::Allow
        );
    }

    let expected_table = [
        (
            Decision::force_ask("x"),
            Client::Agy,
            DecisionKind::ForceAsk,
        ),
        (Decision::force_ask("x"), Client::Claude, DecisionKind::Ask),
        (
            Decision::force_ask("x"),
            Client::OpenCode,
            DecisionKind::Deny,
        ),
        (Decision::ask("x"), Client::OpenCode, DecisionKind::Deny),
        (Decision::deny("x"), Client::Agy, DecisionKind::Deny),
        (Decision::deny("x"), Client::Claude, DecisionKind::Deny),
        (Decision::deny("x"), Client::OpenCode, DecisionKind::Deny),
    ];

    for (decision, client, expected) in expected_table {
        assert_eq!(decision.degrade_for(client.capabilities()).kind(), expected);
    }
}

#[test]
fn decision_blank_reason_gets_non_empty_fallback() {
    for decision in [
        Decision::ask("   "),
        Decision::force_ask(""),
        Decision::deny("\n\t"),
    ] {
        assert!(decision.reason().is_some_and(|r| !r.trim().is_empty()));
    }
}

#[test]
fn panic_is_caught_and_converted_to_deny() {
    let decision = run_fail_closed(|| std::panic::resume_unwind(Box::new("synthetic panic")));
    assert_eq!(decision.kind(), DecisionKind::Deny);
    assert!(decision.reason().is_some_and(|r| r.contains("panic")));
}

#[test]
fn format_agy_json_handles_all_variants_and_escaping() -> TestResult {
    assert_eq!(
        format_agy_json(&Decision::allow()),
        "{\"decision\":\"allow\"}\n"
    );
    assert_eq!(
        format_agy_json(&Decision::ask("confirm")),
        "{\"decision\":\"ask\",\"reason\":\"confirm\"}\n"
    );
    assert_eq!(
        format_agy_json(&Decision::force_ask("explicit")),
        "{\"decision\":\"force_ask\",\"reason\":\"explicit\"}\n"
    );

    let raw = "bad \"quote\" \\ path\nline2\r\t\x01\x08\x0c";
    let formatted = format_agy_json(&Decision::deny(raw));
    assert_eq!(
        formatted,
        "{\"decision\":\"deny\",\"reason\":\"bad \\\"quote\\\" \\\\ path\\nline2\\r\\t\\u0001\\b\\f\"}\n"
    );
    let inner = formatted
        .strip_prefix("{\"decision\":\"deny\",\"reason\":\"")
        .and_then(|rest| rest.strip_suffix("\"}\n"))
        .ok_or("unexpected format_agy_json envelope")?;
    verify_json_string_content(inner)?;
    Ok(())
}

#[test]
fn version_flag_prints_package_version() -> TestResult {
    let output = run_bin(&["--version"], b"")?;
    assert!(output.status.success());
    let stdout = std::str::from_utf8(&output.stdout)?;
    assert_eq!(
        stdout.trim(),
        format!("quality-guard {}", env!("CARGO_PKG_VERSION"))
    );
    Ok(())
}

#[test]
fn standalone_version_and_help_flags_succeed() -> TestResult {
    let expected_version = format!("quality-guard {}", env!("CARGO_PKG_VERSION"));
    for flag in ["--version", "-V"] {
        let output = run_bin(&[flag], b"")?;
        assert!(
            output.status.success(),
            "{flag} must exit 0, got {:?}",
            output.status
        );
        assert!(
            output.stderr.is_empty(),
            "{flag} must keep stderr empty, got {:?}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = std::str::from_utf8(&output.stdout)?;
        assert_eq!(
            stdout,
            format!("{expected_version}\n"),
            "unexpected output for {flag}"
        );
    }

    for flag in ["--help", "-h"] {
        let output = run_bin(&[flag], b"")?;
        assert!(
            output.status.success(),
            "{flag} must exit 0, got {:?}",
            output.status
        );
        assert!(
            output.stderr.is_empty(),
            "{flag} must keep stderr empty, got {:?}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = std::str::from_utf8(&output.stdout)?;
        assert!(
            !stdout.trim().is_empty(),
            "{flag} must print non-empty usage to stdout"
        );
    }
    Ok(())
}

#[test]
fn hook_help_version_and_double_dash_fail_closed() -> TestResult {
    let agy_flag_cases: [&[&str]; 4] = [
        &["hook", "--client", "agy", "--help"],
        &["hook", "--client", "agy", "-h"],
        &["hook", "--client", "agy", "--version"],
        &["hook", "--client", "agy", "-V"],
    ];
    for args in agy_flag_cases {
        let output = run_bin(args, b"{}")?;
        let reason = extract_agy_deny_reason(&output)?;
        assert!(
            !reason.contains("not yet implemented"),
            "expected CLI rejection for {args:?}, got: {reason}"
        );
    }

    let agy_double_dash = run_bin(&["hook", "--client", "agy", "--"], b"{}")?;
    let agy_dd_reason = extract_agy_deny_reason(&agy_double_dash)?;
    assert!(
        agy_dd_reason.contains("'--'"),
        "expected '--' rejection reason, got: {agy_dd_reason}"
    );

    let claude_double_dash = run_bin(&["hook", "--client", "claude", "--"], b"{}")?;
    assert_stderr_deny(&claude_double_dash, 2, "claude --")?;
    let claude_dd_stderr = std::str::from_utf8(&claude_double_dash.stderr)?;
    assert!(
        claude_dd_stderr.contains("'--'"),
        "expected '--' rejection in stderr, got: {claude_dd_stderr}"
    );

    let stderr_cases: [&[&str]; 7] = [
        &["help"],
        &["--version", "--extra"],
        &["--help", "--extra"],
        &["-Vh"],
        &["-hV"],
        &["-VV"],
        &["-hh"],
    ];
    for args in stderr_cases {
        let output = run_bin(args, b"{}")?;
        assert_stderr_deny(&output, 2, &format!("{args:?}"))?;
        let stderr = std::str::from_utf8(&output.stderr)?;
        assert!(
            !stderr.contains("not yet implemented"),
            "expected CLI rejection for {args:?}, got: {stderr}"
        );
    }
    Ok(())
}

#[test]
fn agy_fails_closed_on_invalid_inputs_and_preserves_protocol() -> TestResult {
    let cases: [(&[&str], &[u8]); 14] = [
        (&["hook", "--client", "agy"], b""),
        (&["hook", "--client", "agy"], b"  \t\r\n  "),
        (&["hook", "--client", "agy"], b"\xff\xfe"),
        (&["hook", "--client", "agy"], b"{not valid json"),
        (&["hook", "--client", "agy"], b"[]"),
        (&["hook", "--client", "agy", "--unknown-flag"], b"{}"),
        (&["hook", "--client", "agy", "--scope", "repo"], b"{}"),
        (&["hook", "--client=agy"], b"{}"),
        (&["hook", "--client", "agy", "--scope", "invalid"], b"{}"),
        (&["hook", "--client", "agy", "--scope=invalid"], b"{}"),
        (&["hook", "--client", "agy", "--client", "agy"], b"{}"),
        (
            &[
                "hook", "--client", "agy", "--scope", "repo", "--scope", "global",
            ],
            b"{}",
        ),
        (&["hooks", "--client", "agy"], b"{}"),
        (&["--scope", "repo", "hook", "--client", "agy"], b"{}"),
    ];
    for (args, stdin_bytes) in cases {
        let output = run_bin(args, stdin_bytes)?;
        extract_agy_deny_reason(&output)?;
    }
    Ok(())
}

#[test]
fn agy_fails_closed_when_stdin_exceeds_limit() -> TestResult {
    let oversized = vec![b' '; MAX_STDIN_BYTES + 1];
    let output = run_bin(&["hook", "--client", "agy"], &oversized)?;
    let reason = extract_agy_deny_reason(&output)?;
    assert!(
        reason.contains("maximum allowed size"),
        "expected size-limit reason, got: {reason}"
    );
    Ok(())
}

#[test]
fn claude_fails_closed_with_exit_2_and_stderr() -> TestResult {
    let cases: [(&[&str], &[u8]); 6] = [
        (&["hook", "--client", "claude"], b""),
        (&["hook", "--client", "claude"], b"  \n\t "),
        (&["hook", "--client", "claude"], b"\xff\xfe"),
        (&["hook", "--client", "claude"], b"{broken"),
        (&["hook", "--client", "claude", "--unknown-flag"], b"{}"),
        (&["hook", "--client=claude", "--scope=repo"], b"{}"),
    ];
    for (args, stdin_bytes) in cases {
        let output = run_bin(args, stdin_bytes)?;
        assert_stderr_deny(&output, 2, "claude")?;
    }
    Ok(())
}

#[test]
fn opencode_fails_closed_with_exit_1_and_stderr() -> TestResult {
    let cases: [(&[&str], &[u8]); 6] = [
        (&["hook", "--client", "opencode"], b""),
        (&["hook", "--client", "opencode"], b"  \n\t "),
        (&["hook", "--client", "opencode"], b"\xff\xfe"),
        (&["hook", "--client", "opencode"], b"{broken"),
        (&["hook", "--client", "opencode", "--unknown-flag"], b"{}"),
        (&["hook", "--client=opencode", "--scope=global"], b"{}"),
    ];
    for (args, stdin_bytes) in cases {
        let output = run_bin(args, stdin_bytes)?;
        assert_stderr_deny(&output, 1, "opencode")?;
    }
    Ok(())
}

#[test]
fn unknown_flags_and_ambiguous_clients_fail_closed() -> TestResult {
    let cases = [
        &[][..],
        &["--unknown-flag"][..],
        &["hook"][..],
        &["hook", "--client", "invalid"][..],
        &["hook", "--client", "agy", "--client", "claude"][..],
        &["hook", "--scope", "--client", "agy"][..],
    ];
    for args in cases {
        let output = run_bin(args, b"{}")?;
        assert_stderr_deny(&output, 2, &format!("{args:?}"))?;
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn non_utf8_argv_fails_closed_in_client_protocol() -> TestResult {
    use std::os::unix::ffi::OsStrExt;

    let bad = OsStr::from_bytes(b"\xff");
    let unknown_output = run_bin_os(&[bad], b"{}")?;
    assert_stderr_deny(&unknown_output, 2, "non-utf8 argv")?;

    let agy_output = run_bin_os(
        &[
            OsStr::new("hook"),
            OsStr::new("--client"),
            OsStr::new("agy"),
            bad,
        ],
        b"{}",
    )?;
    let reason = extract_agy_deny_reason(&agy_output)?;
    assert!(
        reason.contains("non-UTF-8"),
        "expected non-UTF-8 deny reason, got: {reason}"
    );

    // 2A: non-UTF-8 argv on check-diff / check-commit-msg with `--client agy` must NOT emit agy JSON.
    let diff_agy = run_bin_os(
        &[
            OsStr::new("check-diff"),
            OsStr::new("--client"),
            OsStr::new("agy"),
            bad,
        ],
        b"",
    )?;
    assert_stderr_deny(&diff_agy, 2, "check-diff --client agy non-utf8")?;
    assert!(
        String::from_utf8_lossy(&diff_agy.stderr).contains("non-UTF-8"),
        "expected non-UTF-8 in stderr"
    );

    let msg_agy = run_bin_os(
        &[
            OsStr::new("check-commit-msg"),
            OsStr::new("--client"),
            OsStr::new("agy"),
            bad,
        ],
        b"",
    )?;
    assert_stderr_deny(&msg_agy, 2, "check-commit-msg --client agy non-utf8")?;

    let diff_json = run_bin_os(
        &[
            OsStr::new("check-diff"),
            OsStr::new("--format"),
            OsStr::new("json"),
            bad,
        ],
        b"",
    )?;
    assert_eq!(diff_json.status.code(), Some(2));
    assert_eq!(diff_json.stderr, b"");
    let parsed: serde_json::Value = serde_json::from_slice(&diff_json.stdout)?;
    assert_eq!(parsed["status"], "hard_fail");
    assert_eq!(parsed["exit_code"], 2);
    assert_eq!(parsed["hard_violations"][0]["rule"], "cli_error");
    assert!(
        parsed["hard_violations"][0]["message"]
            .as_str()
            .is_some_and(|m| m.contains("non-UTF-8"))
    );
    Ok(())
}

#[test]
fn run_diff_fail_closed_converts_panic_into_json_and_text_internal_panic_report() -> TestResult {
    let report = run_diff_fail_closed(|| std::panic::resume_unwind(Box::new("synthetic panic")));
    assert_eq!(report.exit_status(), ExitStatus::HardFail);
    assert_eq!(report.exit_code, 2);
    assert_eq!(report.status, "hard_fail");
    assert!(!report.bootstrap_init);
    assert_eq!(report.hard_violations.len(), 1);
    assert_eq!(report.hard_violations[0].path, None);
    assert_eq!(report.hard_violations[0].line, None);
    assert_eq!(report.hard_violations[0].rule, "internal_panic");

    let json = format_json_report(&report)?;
    assert!(json.ends_with('\n'));
    let val: serde_json::Value = serde_json::from_str(&json)?;
    assert_eq!(val["status"], "hard_fail");
    assert_eq!(val["exit_code"], 2);
    assert_eq!(val["hard_violations"][0]["rule"], "internal_panic");
    assert_eq!(val["self_protection_changes"], serde_json::json!([]));
    assert_eq!(val["protected_changes"], serde_json::json!([]));

    let text = format_text_report(&report);
    assert!(
        text.contains("[hard_fail] <global> (internal_panic):"),
        "expected text internal_panic line, got: {text}"
    );
    Ok(())
}

#[test]
fn check_diff_and_check_commit_msg_suppress_client_hint_and_enforce_strict_cli() -> TestResult {
    // 2A: --client agy on check-diff / check-commit-msg must NEVER exit 0 (always stderr + exit 2).
    let client_hint_suppressed: [&[&str]; 6] = [
        &["check-diff", "--client", "agy"],
        &["check-diff", "--client=agy"],
        &["check-diff", "--client", "agy", "--help"],
        &["check-commit-msg", "--client", "agy", "msg.txt"],
        &["check-commit-msg", "--client=agy", "msg.txt"],
        &["check-commit-msg", "--client", "agy", "--help"],
    ];
    for args in client_hint_suppressed {
        let output = run_bin(args, b"")?;
        assert_stderr_deny(&output, 2, &format!("{args:?}"))?;
    }

    // Conflicting flags, invalid format, and `--` separator must exit 2 with stderr.
    let invalid_diff_cases: [&[&str]; 6] = [
        &["check-diff", "--staged", "--base", "main"],
        &["check-diff", "--format", "xml"],
        &["check-diff", "--"],
        &["check-diff", "--base", "--format=json", "--unknown"],
        &["check-commit-msg"],
        &["check-commit-msg", "--", "msg.txt"],
    ];
    for args in invalid_diff_cases {
        let output = run_bin(args, b"")?;
        assert_stderr_deny(&output, 2, &format!("{args:?}"))?;
    }

    // Exact 2-arg --help / -h on all 6 non-hook subcommands must exit 0 with stdout usage.
    let valid_help_cases: [&[&str]; 12] = [
        &["check-diff", "--help"],
        &["check-diff", "-h"],
        &["check-commit-msg", "--help"],
        &["check-commit-msg", "-h"],
        &["inspect", "--help"],
        &["inspect", "-h"],
        &["init", "--help"],
        &["init", "-h"],
        &["doctor", "--help"],
        &["doctor", "-h"],
        &["verify", "--help"],
        &["verify", "-h"],
    ];
    for args in valid_help_cases {
        let output = run_bin(args, b"")?;
        assert!(
            output.status.success(),
            "{args:?} must exit 0, got {:?}",
            output.status
        );
        assert!(
            output.stderr.is_empty(),
            "{args:?} must keep stderr empty, got {:?}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = std::str::from_utf8(&output.stdout)?;
        assert!(
            stdout.contains("Usage:"),
            "{args:?} stdout must contain Usage:, got: {stdout:?}"
        );
    }
    Ok(())
}

fn assert_onboarding_json_error(
    output: &Output,
    label: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    assert_eq!(
        output.status.code(),
        Some(2),
        "{label} must exit 2, got {:?}",
        output.status
    );
    assert!(
        output.stderr.is_empty(),
        "{label} must keep stderr empty, got {:?}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = std::str::from_utf8(&output.stdout)?;
    assert!(
        stdout.ends_with('\n'),
        "{label} stdout must end with newline, got: {stdout:?}"
    );
    let parsed: serde_json::Value = serde_json::from_str(stdout)?;
    assert_eq!(parsed["status"], "error", "{label}: {parsed}");
    assert_eq!(parsed["exit_code"], 2, "{label}: {parsed}");
    let err_msg = parsed["error"]
        .as_str()
        .ok_or_else(|| format!("{label} missing string 'error' field: {parsed}"))?;
    assert!(
        !err_msg.trim().is_empty(),
        "{label} error message must be non-empty"
    );
    Ok(err_msg.to_owned())
}

#[test]
fn onboarding_subcommands_enforce_strict_cli_and_suppress_client_hint() -> TestResult {
    // --client agy on all 4 new non-hook subcommands must NEVER emit agy JSON or exit 0.
    let suppressed_stderr_cases: [&[&str]; 14] = [
        &["inspect", "--client", "agy"],
        &["inspect", "--client=agy"],
        &["init", "--client", "agy"],
        &["init", "--client=agy"],
        &["doctor", "--client", "agy"],
        &["doctor", "--client=agy"],
        &["verify", "--client", "agy"],
        &["verify", "--client=agy"],
        &["init", "--profile", "wrap-freeze", "--help"],
        &["init", "--profile", "wrap-freeze", "--version"],
        &["inspect", "--"],
        &["init", "--"],
        &["doctor", "--"],
        &["verify", "--"],
    ];
    for args in suppressed_stderr_cases {
        let output = run_bin(args, b"")?;
        assert_stderr_deny(&output, 2, &format!("{args:?}"))?;
    }

    // inspect --json and doctor --json errors must emit JSON error envelope on stdout, empty stderr, exit 2.
    let json_error_cases: [&[&str]; 7] = [
        &["inspect", "--json", "--help"],
        &["inspect", "--json", "-h"],
        &["doctor", "--json", "--help"],
        &["doctor", "--json", "-h"],
        &["doctor", "--json", "--client", "agy"],
        &["inspect", "--json", "--"],
        &["doctor", "--json", "--unknown"],
    ];
    for args in json_error_cases {
        let output = run_bin(args, b"")?;
        assert_onboarding_json_error(&output, &format!("{args:?}"))?;
    }

    // Running inspect --json and doctor --json outside any Git repo must return JSON error envelope.
    let non_git_dir =
        std::env::temp_dir().join(format!("qg-non-git-onboarding-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&non_git_dir);
    std::fs::create_dir_all(&non_git_dir)?;
    for args in [&["inspect", "--json"][..], &["doctor", "--json"][..]] {
        let output = Command::new(env!("CARGO_BIN_EXE_quality-guard"))
            .args(args)
            .current_dir(&non_git_dir)
            .stdin(Stdio::null())
            .output()?;
        assert_onboarding_json_error(&output, &format!("outside git {args:?}"))?;
    }
    let _ = std::fs::remove_dir_all(&non_git_dir);
    Ok(())
}

#[cfg(unix)]
#[test]
fn onboarding_subcommands_reject_non_utf8_args_fail_closed() -> TestResult {
    use std::os::unix::ffi::OsStrExt;

    let bad = OsStr::from_bytes(b"\xff");
    for sub in ["inspect", "init", "doctor", "verify"] {
        let out = run_bin_os(
            &[
                OsStr::new(sub),
                OsStr::new("--client"),
                OsStr::new("agy"),
                bad,
            ],
            b"",
        )?;
        assert_stderr_deny(&out, 2, &format!("{sub} non-utf8"))?;
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("non-UTF-8"),
            "expected non-UTF-8 reason for {sub}, got: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    for sub in ["inspect", "doctor"] {
        let out = run_bin_os(&[OsStr::new(sub), OsStr::new("--json"), bad], b"")?;
        let err = assert_onboarding_json_error(&out, &format!("{sub} --json non-utf8"))?;
        assert!(
            err.contains("non-UTF-8"),
            "expected non-UTF-8 reason for {sub} --json, got: {err}"
        );
    }
    Ok(())
}

#[test]
fn upgrade_and_self_update_help_and_stderr_strict_cli() -> TestResult {
    // Exact 2-arg --help / -h on upgrade and self-update must exit 0 with stdout usage.
    for args in [
        &["upgrade", "--help"][..],
        &["upgrade", "-h"][..],
        &["self-update", "--help"][..],
        &["self-update", "-h"][..],
    ] {
        let output = run_bin(args, b"")?;
        assert!(
            output.status.success(),
            "{args:?} must exit 0, got {:?}",
            output.status
        );
        assert!(
            output.stderr.is_empty(),
            "{args:?} must keep stderr empty, got {:?}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = std::str::from_utf8(&output.stdout)?;
        assert!(
            stdout.contains("Usage:"),
            "{args:?} stdout must contain Usage:, got: {stdout:?}"
        );
    }

    // --client agy, duplicates, `--`, extra args, `--help` with extra flags, and offline fail-closed invocations must exit 2 on stderr.
    let suppressed_stderr_cases: [&[&str]; 20] = [
        &["upgrade", "--client", "agy"],
        &["upgrade", "--client=agy"],
        &["self-update", "--client", "agy"],
        &["self-update", "--client=agy"],
        &["upgrade", "--dry-run", "--dry-run"],
        &["self-update", "--check", "--check"],
        &["self-update", "--version", "0.2.0", "--version", "0.2.1"],
        &["self-update", "--version"],
        &["upgrade", "--dry-run", "--help"],
        &["self-update", "--check", "--help"],
        &["upgrade", "--"],
        &["self-update", "--"],
        &["upgrade", "--unknown"],
        &["self-update", "--unknown"],
        &["upgrade", "extra"],
        &["self-update", "extra"],
        &["self-update"],
        &["self-update", "--version", "0.2.0"],
        &["self-update", "--check", "--version", "0.1.0"],
        &["self-update", "--check", "--version", "not-a-semver"],
    ];
    for args in suppressed_stderr_cases {
        let output = run_bin(args, b"")?;
        assert_stderr_deny(&output, 2, &format!("{args:?}"))?;
    }

    // Running upgrade / upgrade --dry-run in an isolated directory without .quality-gate.json
    // must fail closed on stderr without mutating the live repository.
    let isolated_dir =
        std::env::temp_dir().join(format!("qg-isolated-upgrade-stderr-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&isolated_dir);
    std::fs::create_dir_all(&isolated_dir)?;
    for args in [&["upgrade"][..], &["upgrade", "--dry-run"][..]] {
        let output = Command::new(env!("CARGO_BIN_EXE_quality-guard"))
            .args(args)
            .current_dir(&isolated_dir)
            .stdin(Stdio::null())
            .output()?;
        assert_stderr_deny(&output, 2, &format!("isolated {args:?}"))?;
    }
    let _ = std::fs::remove_dir_all(&isolated_dir);
    Ok(())
}

#[test]
fn upgrade_and_self_update_json_errors_and_stubs() -> TestResult {
    // --json errors and offline fail-closed invocations on upgrade and self-update must emit JSON error envelope on stdout, empty stderr, exit 2.
    let json_error_cases: [&[&str]; 19] = [
        &["upgrade", "--json", "--help"],
        &["upgrade", "--json", "-h"],
        &["self-update", "--json", "--help"],
        &["self-update", "--json", "-h"],
        &["upgrade", "--json", "--client", "agy"],
        &["self-update", "--json", "--client", "agy"],
        &["upgrade", "--json", "--"],
        &["self-update", "--json", "--"],
        &["upgrade", "--json", "--unknown"],
        &["self-update", "--json", "--unknown"],
        &["upgrade", "--json", "--dry-run", "--dry-run"],
        &["self-update", "--json", "--check", "--check"],
        &[
            "self-update",
            "--json",
            "--version",
            "0.2.0",
            "--version",
            "0.2.1",
        ],
        &["upgrade", "--json", "--json"],
        &["self-update", "--json", "--json"],
        &["self-update", "--json"],
        &["self-update", "--version", "0.2.0", "--json"],
        &["self-update", "--check", "--version", "0.1.0", "--json"],
        &[
            "self-update",
            "--check",
            "--version",
            "not-a-semver",
            "--json",
        ],
    ];
    for args in json_error_cases {
        let output = run_bin(args, b"")?;
        assert_onboarding_json_error(&output, &format!("{args:?}"))?;
    }

    // Running upgrade --json / upgrade --dry-run --json in an isolated directory without
    // .quality-gate.json must return a JSON error envelope without mutating the live repository.
    let isolated_dir =
        std::env::temp_dir().join(format!("qg-isolated-upgrade-json-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&isolated_dir);
    std::fs::create_dir_all(&isolated_dir)?;
    for args in [
        &["upgrade", "--json"][..],
        &["upgrade", "--dry-run", "--json"][..],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_quality-guard"))
            .args(args)
            .current_dir(&isolated_dir)
            .stdin(Stdio::null())
            .output()?;
        assert_onboarding_json_error(&output, &format!("isolated {args:?}"))?;
    }
    let _ = std::fs::remove_dir_all(&isolated_dir);
    Ok(())
}

#[cfg(unix)]
#[test]
fn upgrade_and_self_update_reject_non_utf8_args_fail_closed() -> TestResult {
    use std::os::unix::ffi::OsStrExt;

    let bad = OsStr::from_bytes(b"\xff");
    for sub in ["upgrade", "self-update"] {
        let out = run_bin_os(
            &[
                OsStr::new(sub),
                OsStr::new("--client"),
                OsStr::new("agy"),
                bad,
            ],
            b"",
        )?;
        assert_stderr_deny(&out, 2, &format!("{sub} non-utf8"))?;
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("non-UTF-8"),
            "expected non-UTF-8 reason for {sub}, got: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let out_json = run_bin_os(&[OsStr::new(sub), OsStr::new("--json"), bad], b"")?;
        let err = assert_onboarding_json_error(&out_json, &format!("{sub} --json non-utf8"))?;
        assert!(
            err.contains("non-UTF-8"),
            "expected non-UTF-8 reason for {sub} --json, got: {err}"
        );
    }
    Ok(())
}

#[test]
fn check_commit_msg_binary_e2e_enforces_ci_skip_and_scissors() -> TestResult {
    let dir =
        std::env::temp_dir().join(format!("qg-fail-closed-commit-msg-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;

    let clean_msg = dir.join("clean.txt");
    std::fs::write(&clean_msg, "feat: add offline diff guard\n")?;
    let clean_out = run_bin(&["check-commit-msg", clean_msg.to_str().unwrap_or("")], b"")?;
    assert_eq!(clean_out.status.code(), Some(0));
    assert_eq!(clean_out.stdout, b"");
    assert_eq!(clean_out.stderr, b"");

    let commented_skip = dir.join("commented_skip.txt");
    std::fs::write(&commented_skip, "feat: regular title\n# [ci skip]\n")?;
    let skip_out = run_bin(
        &["check-commit-msg", commented_skip.to_str().unwrap_or("")],
        b"",
    )?;
    assert_stderr_deny(&skip_out, 2, "commented [ci skip]")?;

    let scissors_msg = dir.join("scissors.txt");
    std::fs::write(
        &scissors_msg,
        "fix: handle scissors\n\
         # ------------------------ >8 ------------------------\n\
         # Do not modify or remove the line above.\n\
         diff --git a/src/a.rs b/src/a.rs\n\
         +// [skip ci] inside diff body\n",
    )?;
    let scissors_out = run_bin(
        &["check-commit-msg", scissors_msg.to_str().unwrap_or("")],
        b"",
    )?;
    assert_eq!(
        scissors_out.status.code(),
        Some(0),
        "scissors diff tail must be ignored, stderr: {}",
        String::from_utf8_lossy(&scissors_out.stderr)
    );
    assert_eq!(scissors_out.stdout, b"");
    assert_eq!(scissors_out.stderr, b"");

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn run_check_cli_help_exact_forms_succeed() -> TestResult {
    for args in [&["run-check", "--help"][..], &["run-check", "-h"][..]] {
        let output = run_bin(args, b"")?;
        assert_eq!(
            output.status.code(),
            Some(0),
            "{args:?} must exit 0, got {:?}",
            output.status
        );
        assert!(
            output.stderr.is_empty(),
            "{args:?} must keep stderr empty, got {:?}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = std::str::from_utf8(&output.stdout)?;
        assert!(
            stdout.contains("run-check"),
            "{args:?} must print run-check usage to stdout, got: {stdout}"
        );
    }
    Ok(())
}

#[test]
fn run_check_cli_rejects_extra_args_and_suppresses_agy_hint() -> TestResult {
    let cases: [&[&str]; 5] = [
        &["run-check", "./custom.sh"],
        &["run-check", "--extra"],
        &["run-check", "--extra", "--help"],
        &["run-check", "--client", "agy"],
        &["run-check", "--client=agy"],
    ];
    for args in cases {
        let output = run_bin(args, b"")?;
        assert_stderr_deny(&output, 2, &format!("{args:?}"))?;
        let stderr = std::str::from_utf8(&output.stderr)?;
        assert!(
            !stderr.contains("\"decision\""),
            "{args:?} must not emit agy protocol, got stderr: {stderr}"
        );
    }
    Ok(())
}

#[test]
fn configure_cli_help_and_json_help_contract() -> TestResult {
    for args in [&["configure", "--help"][..], &["configure", "-h"][..]] {
        let output = run_bin(args, b"")?;
        assert_eq!(output.status.code(), Some(0), "{args:?}");
        assert!(output.stderr.is_empty(), "{args:?}");
        let stdout = std::str::from_utf8(&output.stdout)?;
        assert!(stdout.contains("Usage:"), "{args:?}: {stdout}");
        assert!(stdout.contains("configure"), "{args:?}: {stdout}");
    }
    let output = run_bin(&["configure", "--json", "--help"], b"")?;
    assert_onboarding_json_error(&output, "configure --json --help")?;
    Ok(())
}

#[test]
fn configure_cli_suppresses_client_hint_and_validates_flag_combinations() -> TestResult {
    for args in [
        &["configure", "--client", "agy"][..],
        &["configure", "--client=agy"][..],
        &["configure", "--client", "agy", "--json"][..],
    ] {
        let output = run_bin(args, b"")?;
        if args.contains(&"--json") {
            assert_onboarding_json_error(&output, &format!("{args:?}"))?;
        } else {
            assert_stderr_deny(&output, 2, &format!("{args:?}"))?;
        }
    }
    let invalid_json_cases: [&[&str]; 12] = [
        &["configure", "--json"],
        &["configure", "--sync", "--json"],
        &[
            "configure",
            "--global",
            "--sync",
            "--perimeter",
            "off",
            "--json",
        ],
        &[
            "configure",
            "--global",
            "--sync",
            "--proof-of-done",
            "off",
            "--json",
        ],
        &["configure", "--global", "--proof-of-done", "off", "--json"],
        &[
            "configure",
            "--global",
            "--perimeter",
            "repo-hardened",
            "--json",
        ],
        &["configure", "--global", "--perimeter", "full", "--json"],
        &["configure", "--perimeter", "agent-configs", "--json"],
        &["configure", "--perimeter", "strict-home", "--json"],
        &["configure", "--global", "--perimeter", "bogus", "--json"],
        &[
            "configure",
            "--perimeter",
            "off",
            "--proof-of-done",
            "bogus",
            "--json",
        ],
        &[
            "configure",
            "--perimeter",
            "off",
            "--perimeter",
            "full",
            "--json",
        ],
    ];
    for args in invalid_json_cases {
        let output = run_bin(args, b"")?;
        assert_onboarding_json_error(&output, &format!("{args:?}"))?;
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn configure_repo_mode_fails_closed_outside_git_missing_config_and_symlink() -> TestResult {
    use std::os::unix::fs::symlink;
    let tmp = std::env::temp_dir().join(format!("qg-configure-invalid-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let home = tmp.join("home");
    let repo = tmp.join("repo");
    let non_git = tmp.join("non-git");
    std::fs::create_dir_all(&home)?;
    std::fs::create_dir_all(&non_git)?;
    std::fs::create_dir_all(&repo)?;
    for args in [
        &["git", "init", "-q", "-b", "main"][..],
        &["git", "config", "user.name", "Test"][..],
        &["git", "config", "user.email", "test@example.com"][..],
    ] {
        let status = Command::new(args[0])
            .args(&args[1..])
            .current_dir(&repo)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .status()?;
        assert!(status.success());
    }
    for (cwd, label) in [(&non_git, "outside git"), (&repo, "missing config")] {
        let output = Command::new(env!("CARGO_BIN_EXE_quality-guard"))
            .args(["configure", "--perimeter", "off", "--json"])
            .current_dir(cwd)
            .env("HOME", &home)
            .stdin(Stdio::null())
            .output()?;
        assert_onboarding_json_error(&output, label)?;
    }
    let real = tmp.join("real.json");
    std::fs::write(
        &real,
        r#"{"schema_version":1,"min_engine_version":"0.1.0"}"#,
    )?;
    symlink(&real, repo.join(".quality-gate.json"))?;
    let output = Command::new(env!("CARGO_BIN_EXE_quality-guard"))
        .args(["configure", "--perimeter", "off", "--json"])
        .current_dir(&repo)
        .env("HOME", &home)
        .stdin(Stdio::null())
        .output()?;
    assert_onboarding_json_error(&output, "symlink .quality-gate.json")?;
    let _ = std::fs::remove_dir_all(&tmp);
    Ok(())
}
