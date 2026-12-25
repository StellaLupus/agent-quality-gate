//! Fail-closed CLI entrypoint for `quality-guard`.

use std::ffi::OsString;
use std::io::{Read, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::process::ExitCode;

use quality_guard::{Client, Decision, evaluate_hook_payload, format_agy_json, run_fail_closed};

const MAX_STDIN_BYTES: u64 = 16 * 1024 * 1024;
const EXIT_CLAUDE_DENY: u8 = 2;
const EXIT_OPENCODE_DENY: u8 = 1;

enum Command {
    Version,
    Help,
    Hook { client: Client },
}

fn main() -> ExitCode {
    let raw_args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let fallback_client = catch_unwind(AssertUnwindSafe(|| detect_client_hint(&raw_args)))
        .ok()
        .flatten();

    match catch_unwind(AssertUnwindSafe(|| dispatch(&raw_args, fallback_client))) {
        Ok(code) => code,
        Err(_) => emit_decision(
            fallback_client,
            &Decision::deny("internal panic intercepted (fail-closed)"),
        ),
    }
}

fn dispatch(raw_args: &[OsString], fallback_client: Option<Client>) -> ExitCode {
    let args = match collect_utf8_args(raw_args) {
        Ok(values) => values,
        Err(msg) => return emit_decision(fallback_client, &Decision::deny(msg)),
    };

    let command = match parse_args(&args) {
        Ok(cmd) => cmd,
        Err(msg) => return emit_decision(fallback_client, &Decision::deny(msg)),
    };

    match command {
        Command::Version => {
            write_stdout_line(&format!("quality-guard {}", env!("CARGO_PKG_VERSION")))
        }
        Command::Help => write_stdout_line(
            "Usage: quality-guard [--version | --help | hook --client <agy|claude|opencode> [--scope <global|repo>]]",
        ),
        Command::Hook { client } => {
            let decision = run_fail_closed(|| match read_stdin_bounded() {
                Ok(bytes) => evaluate_hook_payload(&bytes),
                Err(msg) => Decision::deny(msg),
            });
            emit_decision(Some(client), &decision)
        }
    }
}

fn collect_utf8_args(raw_args: &[OsString]) -> Result<Vec<&str>, String> {
    let mut args = Vec::with_capacity(raw_args.len());
    for raw in raw_args {
        let Some(text) = raw.to_str() else {
            return Err("non-UTF-8 CLI argument (fail-closed)".to_owned());
        };
        args.push(text);
    }
    Ok(args)
}

fn parse_args(args: &[&str]) -> Result<Command, String> {
    let Some(first) = args.first().copied() else {
        return Err("missing command (fail-closed)".to_owned());
    };

    match first {
        "--version" | "-V" if args.len() == 1 => Ok(Command::Version),
        "--help" | "-h" if args.len() == 1 => Ok(Command::Help),
        "hook" => parse_hook_args(&args[1..]),
        other => Err(format!("unknown argument '{other}' (fail-closed)")),
    }
}

fn parse_hook_args(args: &[&str]) -> Result<Command, String> {
    let mut client: Option<Client> = None;
    let mut scope_seen = false;
    let mut idx = 0;

    while let Some(arg) = args.get(idx).copied() {
        if arg == "--client" {
            let value = args
                .get(idx + 1)
                .copied()
                .ok_or_else(|| "missing value for --client".to_owned())?;
            set_client(&mut client, value)?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--client=") {
            set_client(&mut client, value)?;
            idx += 1;
        } else if arg == "--scope" {
            let value = args
                .get(idx + 1)
                .copied()
                .ok_or_else(|| "missing value for --scope".to_owned())?;
            set_scope(&mut scope_seen, value)?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--scope=") {
            set_scope(&mut scope_seen, value)?;
            idx += 1;
        } else {
            return Err(format!("unknown hook flag '{arg}' (fail-closed)"));
        }
    }

    let client = client.ok_or_else(|| "missing required --client flag".to_owned())?;
    Ok(Command::Hook { client })
}

fn set_client(slot: &mut Option<Client>, value: &str) -> Result<(), String> {
    let parsed = Client::parse(value).ok_or_else(|| {
        format!("unsupported client '{value}' (expected agy, claude, or opencode)")
    })?;
    if slot.is_some() {
        return Err("duplicate --client flag".to_owned());
    }
    *slot = Some(parsed);
    Ok(())
}

fn set_scope(scope_seen: &mut bool, value: &str) -> Result<(), String> {
    if !matches!(value, "global" | "repo") {
        return Err(format!(
            "unsupported scope '{value}' (expected global or repo)"
        ));
    }
    if *scope_seen {
        return Err("duplicate --scope flag".to_owned());
    }
    *scope_seen = true;
    Ok(())
}

fn detect_client_hint(args: &[OsString]) -> Option<Client> {
    let mut found: Option<Client> = None;
    let mut idx = 0;

    while let Some(raw) = args.get(idx) {
        let Some(arg) = raw.to_str() else {
            idx += 1;
            continue;
        };

        if arg == "--scope" {
            idx += 2;
            continue;
        }
        if arg == "--client" {
            if let Some(text) = args.get(idx + 1).and_then(|item| item.to_str())
                && !record_client_hint(&mut found, text)
            {
                return None;
            }
            idx += 2;
            continue;
        }
        if let Some(text) = arg.strip_prefix("--client=")
            && !record_client_hint(&mut found, text)
        {
            return None;
        }
        idx += 1;
    }

    found
}

fn record_client_hint(found: &mut Option<Client>, raw: &str) -> bool {
    let Some(parsed) = Client::parse(raw) else {
        return true;
    };
    if let Some(existing) = *found {
        return existing == parsed;
    }
    *found = Some(parsed);
    true
}

fn read_stdin_bounded() -> Result<Vec<u8>, String> {
    let mut buffer = Vec::new();
    let stdin = std::io::stdin();
    let mut handle = stdin.lock().take(MAX_STDIN_BYTES + 1);
    handle
        .read_to_end(&mut buffer)
        .map_err(|err| format!("failed to read stdin: {err}"))?;
    if u64::try_from(buffer.len()).unwrap_or(u64::MAX) > MAX_STDIN_BYTES {
        return Err("hook input exceeds maximum allowed size (fail-closed)".to_owned());
    }
    Ok(buffer)
}

fn write_stdout_line(line: &str) -> ExitCode {
    let mut stdout = std::io::stdout().lock();
    if stdout.write_all(line.as_bytes()).is_err()
        || stdout.write_all(b"\n").is_err()
        || stdout.flush().is_err()
    {
        return ExitCode::from(EXIT_CLAUDE_DENY);
    }
    ExitCode::SUCCESS
}

fn emit_decision(client: Option<Client>, decision: &Decision) -> ExitCode {
    match client {
        Some(Client::Agy) => {
            let payload = format_agy_json(decision);
            let mut stdout = std::io::stdout().lock();
            if stdout.write_all(payload.as_bytes()).is_err() || stdout.flush().is_err() {
                return ExitCode::from(EXIT_CLAUDE_DENY);
            }
            ExitCode::SUCCESS
        }
        Some(Client::OpenCode) => emit_stderr_deny(decision, EXIT_OPENCODE_DENY),
        Some(Client::Claude) | None => emit_stderr_deny(decision, EXIT_CLAUDE_DENY),
    }
}

fn emit_stderr_deny(decision: &Decision, exit_code: u8) -> ExitCode {
    let reason = decision
        .reason()
        .unwrap_or("denied by policy (fail-closed)");
    let mut stderr = std::io::stderr().lock();
    let _ = stderr.write_all(reason.as_bytes());
    let _ = stderr.write_all(b"\n");
    let _ = stderr.flush();
    ExitCode::from(exit_code)
}
