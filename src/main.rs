//! Fail-closed CLI entrypoint for `quality-guard`.

use std::ffi::OsString;
use std::io::{Read, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::process::ExitCode;

use clap::error::ErrorKind as ClapErrorKind;
use clap::{Arg, ArgAction, Command as ClapCommand};
use quality_guard::audit::append_audit_event;
use quality_guard::clients::{
    EXIT_CLAUDE_DENY, EXIT_OPENCODE_DENY, HookResponse, fail_closed_response,
    handle_hook_fail_closed,
};
use quality_guard::git_diff::{
    DiffMode, DiffReport, check_commit_msg_file, check_diff, format_json_report,
    format_text_report, run_diff_fail_closed,
};
use quality_guard::policy::{GuardEnv, Scope};
use quality_guard::{Client, Decision, format_agy_json};

const MAX_STDIN_BYTES: u64 = 16 * 1024 * 1024;

enum CliCommand {
    Hook { client: Client, scope: Scope },
    CheckDiff { mode: DiffMode, json_format: bool },
    CheckCommitMsg { file: String },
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
        .subcommand(
            ClapCommand::new("check-diff")
                .about("Evaluate offline Git diff against repository quality-gate policy.")
                .arg(Arg::new("staged").long("staged").action(ArgAction::SetTrue))
                .arg(
                    Arg::new("base")
                        .long("base")
                        .value_name("REF")
                        .allow_hyphen_values(true)
                        .conflicts_with("staged")
                        .action(ArgAction::Set),
                )
                .arg(
                    Arg::new("format")
                        .long("format")
                        .value_parser(["text", "json"])
                        .default_value("text")
                        .action(ArgAction::Set),
                ),
        )
        .subcommand(
            ClapCommand::new("check-commit-msg")
                .about("Check a commit message file for forbidden CI-skip markers.")
                .arg(
                    Arg::new("file")
                        .required(true)
                        .value_name("FILE")
                        .action(ArgAction::Set),
                ),
        )
}

fn parse_cli(args: &[&str]) -> CliParseOutcome {
    let matches = match build_cli().try_get_matches_from(args) {
        Ok(parsed) => parsed,
        Err(err) => return classify_clap_error(args, &err),
    };

    match matches.subcommand() {
        Some(("hook", sub)) => parse_hook_subcommand(sub),
        Some(("check-diff", sub)) => parse_check_diff_subcommand(sub),
        Some(("check-commit-msg", sub)) => parse_check_commit_msg_subcommand(sub),
        _ => CliParseOutcome::Deny("missing command (fail-closed)".to_owned()),
    }
}

fn classify_clap_error(args: &[&str], err: &clap::Error) -> CliParseOutcome {
    let is_standalone_version =
        err.kind() == ClapErrorKind::DisplayVersion && matches!(args, ["--version" | "-V"]);
    let is_allowed_help = err.kind() == ClapErrorKind::DisplayHelp
        && matches!(
            args,
            ["--help" | "-h"] | ["check-diff" | "check-commit-msg", "--help" | "-h"]
        );
    if is_standalone_version || is_allowed_help {
        return CliParseOutcome::Display(err.to_string());
    }
    if matches!(
        err.kind(),
        ClapErrorKind::DisplayVersion | ClapErrorKind::DisplayHelp
    ) {
        return CliParseOutcome::Deny(
            "--help and --version are only allowed in their exact standalone forms (fail-closed)"
                .to_owned(),
        );
    }
    CliParseOutcome::Deny(err.to_string().trim_end().to_owned())
}

fn parse_hook_subcommand(sub: &clap::ArgMatches) -> CliParseOutcome {
    let Some(client_str) = sub.get_one::<String>("client").map(String::as_str) else {
        return CliParseOutcome::Deny("missing required --client flag".to_owned());
    };
    let Some(client) = Client::parse(client_str) else {
        return CliParseOutcome::Deny(format!(
            "unsupported client '{client_str}' (expected agy, claude, or opencode)"
        ));
    };
    let scope = match sub.get_one::<String>("scope").map(String::as_str) {
        Some("global") => Scope::Global,
        Some("repo") | None => Scope::Repo,
        Some(other) => {
            return CliParseOutcome::Deny(format!(
                "unsupported scope '{other}' (expected repo or global)"
            ));
        }
    };
    CliParseOutcome::Command(CliCommand::Hook { client, scope })
}

fn parse_check_diff_subcommand(sub: &clap::ArgMatches) -> CliParseOutcome {
    let mode = if sub.get_flag("staged") {
        DiffMode::Staged
    } else if let Some(base_ref) = sub.get_one::<String>("base") {
        DiffMode::Base(base_ref.clone())
    } else {
        DiffMode::WorkingTree
    };
    let json_format = sub
        .get_one::<String>("format")
        .is_some_and(|fmt| fmt == "json");
    CliParseOutcome::Command(CliCommand::CheckDiff { mode, json_format })
}

fn parse_check_commit_msg_subcommand(sub: &clap::ArgMatches) -> CliParseOutcome {
    let Some(file) = sub.get_one::<String>("file") else {
        return CliParseOutcome::Deny("missing required commit message file path".to_owned());
    };
    CliParseOutcome::Command(CliCommand::CheckCommitMsg { file: file.clone() })
}

fn main() -> ExitCode {
    let raw_args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let fallback_client = catch_unwind(AssertUnwindSafe(|| detect_client_hint(&raw_args)))
        .ok()
        .flatten();
    let json_hint = catch_unwind(AssertUnwindSafe(|| detect_json_format_hint(&raw_args)))
        .ok()
        .unwrap_or(false);

    match catch_unwind(AssertUnwindSafe(|| {
        dispatch(&raw_args, fallback_client, json_hint)
    })) {
        Ok(code) => code,
        Err(_) if json_hint => {
            let report = DiffReport::hard_error(
                "internal_panic",
                "internal panic intercepted (fail-closed)",
            );
            emit_diff_report(&report, true)
        }
        Err(_) => emit_decision(
            fallback_client,
            &Decision::deny("internal panic intercepted (fail-closed)"),
        ),
    }
}

fn dispatch(raw_args: &[OsString], fallback_client: Option<Client>, json_hint: bool) -> ExitCode {
    let args = match collect_utf8_args(raw_args) {
        Ok(values) => values,
        Err(msg) => return emit_cli_error(fallback_client, json_hint, msg),
    };

    if args.contains(&"--") {
        return emit_cli_error(
            fallback_client,
            json_hint,
            "unexpected '--' argument separator (fail-closed)".to_owned(),
        );
    }

    match parse_cli(&args) {
        CliParseOutcome::Display(text) => write_stdout_text(&text),
        CliParseOutcome::Deny(reason) => emit_cli_error(fallback_client, json_hint, reason),
        CliParseOutcome::Command(CliCommand::Hook { client, scope }) => {
            run_hook_command(client, scope)
        }
        CliParseOutcome::Command(CliCommand::CheckDiff { mode, json_format }) => {
            run_check_diff_command(&mode, json_format)
        }
        CliParseOutcome::Command(CliCommand::CheckCommitMsg { file }) => {
            run_check_commit_msg_command(&file)
        }
    }
}

fn run_hook_command(client: Client, scope: Scope) -> ExitCode {
    let env = GuardEnv::from_process_env();
    let response = match read_stdin_bounded() {
        Ok(bytes) => match std::env::current_dir() {
            Ok(process_cwd) => handle_hook_fail_closed(client, scope, &bytes, &process_cwd, &env),
            Err(err) => fail_closed_response(
                client,
                "invalid",
                &format!("failed to determine current directory (fail-closed): {err}"),
            ),
        },
        Err(msg) => fail_closed_response(client, "invalid", &msg),
    };
    let HookResponse {
        exit_code,
        stdout,
        stderr,
        audit,
    } = response;
    let audit_event = audit.into_audit_event(client, scope);
    append_audit_event(&env, &audit_event);
    emit_hook_streams(exit_code, &stdout, &stderr)
}

fn emit_hook_streams(exit_code: u8, stdout_text: &str, stderr_text: &str) -> ExitCode {
    if !stdout_text.is_empty() {
        let mut stdout = std::io::stdout().lock();
        if stdout.write_all(stdout_text.as_bytes()).is_err() || stdout.flush().is_err() {
            return ExitCode::from(EXIT_CLAUDE_DENY);
        }
    }
    if !stderr_text.is_empty() {
        let mut stderr = std::io::stderr().lock();
        let _ = stderr.write_all(stderr_text.as_bytes());
        let _ = stderr.flush();
    }
    ExitCode::from(exit_code)
}

fn run_check_diff_command(mode: &DiffMode, json_format: bool) -> ExitCode {
    let report = run_diff_fail_closed(|| {
        let cwd = match std::env::current_dir() {
            Ok(dir) => dir,
            Err(err) => {
                return DiffReport::hard_error(
                    "io_error",
                    format!("failed to determine current directory (fail-closed): {err}"),
                );
            }
        };
        let env = GuardEnv::from_process_env();
        check_diff(&cwd, mode, &env)
    });
    emit_diff_report(&report, json_format)
}

fn run_check_commit_msg_command(file: &str) -> ExitCode {
    let result = match catch_unwind(AssertUnwindSafe(|| {
        let cwd = std::env::current_dir().ok();
        check_commit_msg_file(Path::new(file), cwd.as_deref())
    })) {
        Ok(res) => res,
        Err(_) => Err("internal panic intercepted (fail-closed)".to_owned()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => emit_stderr_deny(&Decision::deny(reason), EXIT_CLAUDE_DENY),
    }
}

fn emit_cli_error(fallback_client: Option<Client>, json_hint: bool, reason: String) -> ExitCode {
    if json_hint {
        let report = DiffReport::hard_error("cli_error", reason);
        return emit_diff_report(&report, true);
    }
    emit_decision(fallback_client, &Decision::deny(reason))
}

fn emit_diff_report(report: &DiffReport, json_format: bool) -> ExitCode {
    let exit_code = u8::try_from(report.exit_code).unwrap_or(EXIT_CLAUDE_DENY);
    if json_format {
        let Ok(payload) = format_json_report(report) else {
            return ExitCode::from(EXIT_CLAUDE_DENY);
        };
        let mut stdout = std::io::stdout().lock();
        if stdout.write_all(payload.as_bytes()).is_err() || stdout.flush().is_err() {
            return ExitCode::from(EXIT_CLAUDE_DENY);
        }
        return ExitCode::from(exit_code);
    }

    let text = format_text_report(report);
    if !text.is_empty() {
        let mut stderr = std::io::stderr().lock();
        let _ = stderr.write_all(text.as_bytes());
        let _ = stderr.flush();
    }
    ExitCode::from(exit_code)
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
    if matches!(
        args.first().and_then(|arg| arg.to_str()),
        Some("check-diff" | "check-commit-msg")
    ) {
        return None;
    }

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

fn detect_json_format_hint(args: &[OsString]) -> bool {
    if args.first().and_then(|arg| arg.to_str()) != Some("check-diff") {
        return false;
    }
    let mut idx = 1;
    let mut found_json = false;
    while let Some(raw) = args.get(idx) {
        let Some(arg) = raw.to_str() else {
            idx += 1;
            continue;
        };
        if arg == "--base" {
            idx += 2;
            continue;
        }
        if arg == "--format" {
            if let Some(val) = args.get(idx + 1).and_then(|v| v.to_str()) {
                found_json = val == "json";
            }
            idx += 2;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--format=") {
            found_json = val == "json";
        }
        idx += 1;
    }
    found_json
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
