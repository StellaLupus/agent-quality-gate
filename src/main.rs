//! Fail-closed CLI entrypoint for `quality-guard`.

mod cli;

use std::ffi::OsString;
use std::io::{Read, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::process::ExitCode;

use cli::{
    CliCommand, CliParseOutcome, ConfigureArgs, InitArgs, JsonErrorHint, collect_utf8_args,
    detect_client_hint, detect_json_error_hint, parse_cli,
};
use quality_guard::audit::append_audit_event;
use quality_guard::clients::{
    EXIT_CLAUDE_DENY, EXIT_OPENCODE_DENY, HookResponse, fail_closed_response,
    handle_hook_fail_closed,
};
use quality_guard::git_diff::{
    DiffMode, DiffReport, check_commit_msg_file, check_diff, format_json_report,
    format_text_report, run_diff_fail_closed,
};
use quality_guard::onboarding::configure::{ConfigureOptions, run_configure_cli};
use quality_guard::onboarding::doctor::{doctor_repo, format_doctor_json, format_doctor_text};
use quality_guard::onboarding::format_onboarding_json_error;
use quality_guard::onboarding::init::{InitOptions, format_init_text, init_repo};
use quality_guard::onboarding::inspect::{format_inspect_json, format_inspect_text, inspect_repo};
use quality_guard::onboarding::self_update::run_self_update_cli;
use quality_guard::onboarding::upgrade::run_upgrade_cli;
use quality_guard::onboarding::verify::{format_verify_text, verify_repo};
use quality_guard::policy::{Forge, GuardEnv, PerimeterPreset, Profile, ProofOfDoneMode, Scope};
use quality_guard::proof::run_checked_command;
use quality_guard::{Client, Decision, format_agy_json};

const MAX_STDIN_BYTES: u64 = 16 * 1024 * 1024;

fn main() -> ExitCode {
    let raw_args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let fallback_client = catch_unwind(AssertUnwindSafe(|| detect_client_hint(&raw_args)))
        .ok()
        .flatten();
    let json_hint = catch_unwind(AssertUnwindSafe(|| detect_json_error_hint(&raw_args)))
        .ok()
        .unwrap_or(JsonErrorHint::None);

    match catch_unwind(AssertUnwindSafe(|| {
        dispatch(&raw_args, fallback_client, json_hint)
    })) {
        Ok(code) => code,
        Err(_) => emit_panic_error(fallback_client, json_hint),
    }
}

fn dispatch(
    raw_args: &[OsString],
    fallback_client: Option<Client>,
    json_hint: JsonErrorHint,
) -> ExitCode {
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
        CliParseOutcome::Command(cmd) => dispatch_command(cmd),
    }
}

fn dispatch_command(cmd: CliCommand) -> ExitCode {
    match cmd {
        CliCommand::Hook { client, scope } => run_hook_command(client, scope),
        CliCommand::CheckDiff { mode, json_format } => run_check_diff_command(&mode, json_format),
        CliCommand::CheckCommitMsg { file } => run_check_commit_msg_command(&file),
        CliCommand::Inspect { json } => run_inspect_command(json),
        CliCommand::Init(args) => run_init_command(&args),
        CliCommand::Configure(args) => run_configure_command(&args),
        CliCommand::RunCheck => run_check_command(),
        CliCommand::Doctor { json } => run_doctor_command(json),
        CliCommand::Verify { skip_check } => run_verify_command(skip_check),
        CliCommand::Upgrade { dry_run, json } => run_upgrade_command(dry_run, json),
        CliCommand::SelfUpdate {
            check,
            version,
            json,
        } => run_self_update_command(check, version.as_deref(), json),
    }
}

fn run_check_command() -> ExitCode {
    let result = match std::env::current_dir() {
        Ok(cwd) => {
            let env = GuardEnv::from_process_env();
            run_checked_command(&cwd, &env)
        }
        Err(err) => Err(format!(
            "failed to determine current directory (fail-closed): {err}"
        )),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => emit_stderr_deny(&Decision::deny(msg), EXIT_CLAUDE_DENY),
    }
}

fn run_inspect_command(json: bool) -> ExitCode {
    let result = match std::env::current_dir() {
        Ok(cwd) => inspect_repo(&cwd).and_then(|report| {
            if json {
                format_inspect_json(&report)
            } else {
                Ok(format_inspect_text(&report))
            }
        }),
        Err(err) => Err(format!(
            "failed to determine current directory (fail-closed): {err}"
        )),
    };
    match result {
        Ok(output) => write_stdout_text(&output),
        Err(msg) if json => emit_onboarding_json_error(&msg),
        Err(msg) => emit_stderr_deny(&Decision::deny(msg), EXIT_CLAUDE_DENY),
    }
}

fn run_init_command(args: &InitArgs) -> ExitCode {
    let result = parse_init_options(args).and_then(|opts| {
        let cwd = std::env::current_dir()
            .map_err(|err| format!("failed to determine current directory (fail-closed): {err}"))?;
        init_repo(&cwd, &opts).map(|report| format_init_text(&report))
    });
    match result {
        Ok(output) => write_stdout_text(&output),
        Err(msg) => emit_stderr_deny(&Decision::deny(msg), EXIT_CLAUDE_DENY),
    }
}

fn parse_init_options(args: &InitArgs) -> Result<InitOptions, String> {
    let profile = match args.profile.as_deref() {
        None => None,
        Some("wrap-freeze") => Some(Profile::WrapFreeze),
        Some("brownfield-ratchet") => Some(Profile::BrownfieldRatchet),
        Some("greenfield-strict") => Some(Profile::GreenfieldStrict),
        Some(other) => {
            return Err(format!(
                "unsupported --profile '{other}' (expected wrap-freeze, brownfield-ratchet, or greenfield-strict)"
            ));
        }
    };
    let forge = match args.forge.as_deref() {
        None => None,
        Some("github") => Some(Forge::Github),
        Some("forgejo") => Some(Forge::Forgejo),
        Some("gitverse") => Some(Forge::Gitverse),
        Some(other) => {
            return Err(format!(
                "unsupported --forge '{other}' (expected github, forgejo, or gitverse)"
            ));
        }
    };
    let perimeter = match args.perimeter.as_deref() {
        None => None,
        Some("off") => Some(PerimeterPreset::Off),
        Some("repo-hardened") => Some(PerimeterPreset::RepoHardened),
        Some("full") => Some(PerimeterPreset::Full),
        Some(other) => {
            return Err(format!(
                "unsupported --perimeter '{other}' (expected off, repo-hardened, or full)"
            ));
        }
    };
    let proof_of_done = match args.proof_of_done.as_deref() {
        None => None,
        Some("off") => Some(ProofOfDoneMode::Off),
        Some("diff-only") => Some(ProofOfDoneMode::DiffOnly),
        Some("receipt") => Some(ProofOfDoneMode::Receipt),
        Some(other) => {
            return Err(format!(
                "unsupported --proof-of-done '{other}' (expected off, diff-only, or receipt)"
            ));
        }
    };
    Ok(InitOptions {
        profile,
        forge,
        clients: args.clients.clone(),
        codeowners: args.codeowners.clone(),
        merge_governance: args.merge_governance,
        perimeter,
        proof_of_done,
    })
}

fn run_configure_command(args: &ConfigureArgs) -> ExitCode {
    let opts = ConfigureOptions {
        global: args.global,
        perimeter: args.perimeter.clone(),
        proof_of_done: args.proof_of_done.clone(),
        sync: args.sync,
        json: args.json,
    };
    let result = std::env::current_dir()
        .map_err(|err| format!("failed to determine current directory (fail-closed): {err}"))
        .and_then(|cwd| run_configure_cli(&cwd, &opts));
    match result {
        Ok(output) => write_stdout_text(&output),
        Err(msg) if args.json => emit_onboarding_json_error(&msg),
        Err(msg) => emit_stderr_deny(&Decision::deny(msg), EXIT_CLAUDE_DENY),
    }
}

fn run_doctor_command(json: bool) -> ExitCode {
    let result = match std::env::current_dir() {
        Ok(cwd) => doctor_repo(&cwd).and_then(|report| {
            let exit_code = report.exit_code;
            let text = if json {
                format_doctor_json(&report)?
            } else {
                format_doctor_text(&report)
            };
            Ok((text, exit_code))
        }),
        Err(err) => Err(format!(
            "failed to determine current directory (fail-closed): {err}"
        )),
    };
    match result {
        Ok((output, code)) => write_stdout_text_with_code(&output, code),
        Err(msg) if json => emit_onboarding_json_error(&msg),
        Err(msg) => emit_stderr_deny(&Decision::deny(msg), EXIT_CLAUDE_DENY),
    }
}

fn run_verify_command(skip_check: bool) -> ExitCode {
    let result = match std::env::current_dir() {
        Ok(cwd) => verify_repo(&cwd, skip_check).map(|report| format_verify_text(&report)),
        Err(err) => Err(format!(
            "failed to determine current directory (fail-closed): {err}"
        )),
    };
    match result {
        Ok(output) => write_stdout_text(&output),
        Err(msg) => emit_stderr_deny(&Decision::deny(msg), EXIT_CLAUDE_DENY),
    }
}

fn run_upgrade_command(dry_run: bool, json: bool) -> ExitCode {
    let result = match std::env::current_dir() {
        Ok(cwd) => run_upgrade_cli(&cwd, dry_run, json),
        Err(err) => Err(format!(
            "failed to determine current directory (fail-closed): {err}"
        )),
    };
    match result {
        Ok(output) => write_stdout_text(&output),
        Err(msg) if json => emit_onboarding_json_error(&msg),
        Err(msg) => emit_stderr_deny(&Decision::deny(msg), EXIT_CLAUDE_DENY),
    }
}

fn run_self_update_command(check: bool, version: Option<&str>, json: bool) -> ExitCode {
    match run_self_update_cli(check, version, json) {
        Ok(output) => write_stdout_text(&output),
        Err(msg) if json => emit_onboarding_json_error(&msg),
        Err(msg) => emit_stderr_deny(&Decision::deny(msg), EXIT_CLAUDE_DENY),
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

fn emit_panic_error(fallback_client: Option<Client>, json_hint: JsonErrorHint) -> ExitCode {
    match json_hint {
        JsonErrorHint::CheckDiff => {
            let report = DiffReport::hard_error(
                "internal_panic",
                "internal panic intercepted (fail-closed)",
            );
            emit_diff_report(&report, true)
        }
        JsonErrorHint::Onboarding => {
            emit_onboarding_json_error("internal panic intercepted (fail-closed)")
        }
        JsonErrorHint::None => emit_decision(
            fallback_client,
            &Decision::deny("internal panic intercepted (fail-closed)"),
        ),
    }
}

fn emit_cli_error(
    fallback_client: Option<Client>,
    json_hint: JsonErrorHint,
    reason: String,
) -> ExitCode {
    match json_hint {
        JsonErrorHint::CheckDiff => {
            let report = DiffReport::hard_error("cli_error", reason);
            emit_diff_report(&report, true)
        }
        JsonErrorHint::Onboarding => emit_onboarding_json_error(&reason),
        JsonErrorHint::None => emit_decision(fallback_client, &Decision::deny(reason)),
    }
}

fn emit_onboarding_json_error(message: &str) -> ExitCode {
    let payload = format_onboarding_json_error(message);
    let mut stdout = std::io::stdout().lock();
    if stdout.write_all(payload.as_bytes()).is_err() || stdout.flush().is_err() {
        return ExitCode::from(EXIT_CLAUDE_DENY);
    }
    ExitCode::from(EXIT_CLAUDE_DENY)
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
    write_stdout_text_with_code(text, 0)
}

fn write_stdout_text_with_code(text: &str, code: u8) -> ExitCode {
    let mut stdout = std::io::stdout().lock();
    let needs_newline = !text.ends_with('\n');
    if stdout.write_all(text.as_bytes()).is_err()
        || (needs_newline && stdout.write_all(b"\n").is_err())
        || stdout.flush().is_err()
    {
        return ExitCode::from(EXIT_CLAUDE_DENY);
    }
    ExitCode::from(code)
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
