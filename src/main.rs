//! Fail-closed CLI entrypoint for `quality-guard`.

use std::ffi::OsString;
use std::io::{Read, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::process::ExitCode;

use clap::error::ErrorKind as ClapErrorKind;
use clap::{Arg, ArgAction, Command as ClapCommand};
use quality_guard::{Client, Decision, evaluate_hook_payload, format_agy_json, run_fail_closed};

const MAX_STDIN_BYTES: u64 = 16 * 1024 * 1024;
const EXIT_CLAUDE_DENY: u8 = 2;
const EXIT_OPENCODE_DENY: u8 = 1;

enum CliCommand {
    Hook { client: Client },
}

enum CliParseOutcome {
    Command(CliCommand),
    Display(String),
    Deny(String),
}

fn build_cli() -> ClapCommand {
    ClapCommand::new("quality-guard")
        .version(env!("CARGO_PKG_VERSION"))
        .no_binary_name(true)
        .disable_help_subcommand(true)
        .subcommand_required(true)
        .subcommand(
            ClapCommand::new("hook")
                .about("Evaluate a hook payload from stdin.")
                .arg(
                    Arg::new("client")
                        .long("client")
                        .required(true)
                        .value_parser(["agy", "claude", "opencode"])
                        .action(ArgAction::Set),
                )
                .arg(
                    Arg::new("scope")
                        .long("scope")
                        .required(false)
                        .value_parser(["global", "repo"])
                        .action(ArgAction::Set),
                ),
        )
}

fn parse_cli(args: &[&str]) -> CliParseOutcome {
    let matches = match build_cli().try_get_matches_from(args) {
        Ok(parsed) => parsed,
        Err(err) => {
            let is_standalone_version =
                err.kind() == ClapErrorKind::DisplayVersion && matches!(args, ["--version" | "-V"]);
            let is_standalone_help =
                err.kind() == ClapErrorKind::DisplayHelp && matches!(args, ["--help" | "-h"]);
            if is_standalone_version || is_standalone_help {
                return CliParseOutcome::Display(err.to_string());
            }
            if matches!(
                err.kind(),
                ClapErrorKind::DisplayVersion | ClapErrorKind::DisplayHelp
            ) {
                return CliParseOutcome::Deny(
                    "--help and --version are only allowed as the sole CLI argument (fail-closed)"
                        .to_owned(),
                );
            }
            return CliParseOutcome::Deny(err.to_string().trim_end().to_owned());
        }
    };

    match matches.subcommand() {
        Some(("hook", sub)) => {
            let Some(client_str) = sub.get_one::<String>("client").map(String::as_str) else {
                return CliParseOutcome::Deny("missing required --client flag".to_owned());
            };
            let Some(client) = Client::parse(client_str) else {
                return CliParseOutcome::Deny(format!(
                    "unsupported client '{client_str}' (expected agy, claude, or opencode)"
                ));
            };
            CliParseOutcome::Command(CliCommand::Hook { client })
        }
        _ => CliParseOutcome::Deny("missing command (fail-closed)".to_owned()),
    }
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

    if args.contains(&"--") {
        return emit_decision(
            fallback_client,
            &Decision::deny("unexpected '--' argument separator (fail-closed)"),
        );
    }

    match parse_cli(&args) {
        CliParseOutcome::Display(text) => write_stdout_text(&text),
        CliParseOutcome::Deny(reason) => emit_decision(fallback_client, &Decision::deny(reason)),
        CliParseOutcome::Command(CliCommand::Hook { client }) => {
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

fn write_stdout_text(text: &str) -> ExitCode {
    let mut stdout = std::io::stdout().lock();
    let needs_newline = !text.ends_with('\n');
    if stdout.write_all(text.as_bytes()).is_err()
        || (needs_newline && stdout.write_all(b"\n").is_err())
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
