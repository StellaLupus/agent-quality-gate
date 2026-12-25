use std::ffi::OsStr;
use std::io::{ErrorKind, Write};
use std::process::{Command, Output, Stdio};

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
    Ok(())
}
