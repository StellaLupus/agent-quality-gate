//! Strict fail-closed CLI definition, parsing, and error-format hint detection.

use std::ffi::OsString;

use clap::error::ErrorKind as ClapErrorKind;
use clap::{Arg, ArgAction, Command as ClapCommand};
use quality_guard::Client;
use quality_guard::git_diff::DiffMode;
use quality_guard::policy::Scope;

const NON_HOOK_SUBCOMMANDS: [&str; 10] = [
    "check-diff",
    "check-commit-msg",
    "inspect",
    "init",
    "configure",
    "run-check",
    "doctor",
    "verify",
    "upgrade",
    "self-update",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InitArgs {
    pub(crate) profile: Option<String>,
    pub(crate) forge: Option<String>,
    pub(crate) clients: Option<String>,
    pub(crate) codeowners: Option<String>,
    pub(crate) merge_governance: bool,
    pub(crate) perimeter: Option<String>,
    pub(crate) proof_of_done: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ConfigureArgs {
    pub(crate) global: bool,
    pub(crate) perimeter: Option<String>,
    pub(crate) proof_of_done: Option<String>,
    pub(crate) sync: bool,
    pub(crate) json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CliCommand {
    Hook {
        client: Client,
        scope: Scope,
    },
    CheckDiff {
        mode: DiffMode,
        json_format: bool,
    },
    CheckCommitMsg {
        file: String,
    },
    Inspect {
        json: bool,
    },
    Init(InitArgs),
    Configure(ConfigureArgs),
    RunCheck,
    Doctor {
        json: bool,
    },
    Verify {
        skip_check: bool,
    },
    Upgrade {
        dry_run: bool,
        json: bool,
    },
    SelfUpdate {
        check: bool,
        version: Option<String>,
        json: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CliParseOutcome {
    Command(CliCommand),
    Display(String),
    Deny(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JsonErrorHint {
    None,
    CheckDiff,
    Onboarding,
}

pub(crate) fn parse_cli(args: &[&str]) -> CliParseOutcome {
    let matches = match build_cli().try_get_matches_from(args) {
        Ok(parsed) => parsed,
        Err(err) => return classify_clap_error(args, &err),
    };

    match matches.subcommand() {
        Some(("hook", sub)) => parse_hook_subcommand(sub),
        Some(("check-diff", sub)) => parse_check_diff_subcommand(sub),
        Some(("check-commit-msg", sub)) => parse_check_commit_msg_subcommand(sub),
        Some(("inspect", sub)) => CliParseOutcome::Command(CliCommand::Inspect {
            json: sub.get_flag("json"),
        }),
        Some(("init", sub)) => parse_init_subcommand(sub),
        Some(("configure", sub)) => parse_configure_subcommand(sub),
        Some(("run-check", _)) => CliParseOutcome::Command(CliCommand::RunCheck),
        Some(("doctor", sub)) => CliParseOutcome::Command(CliCommand::Doctor {
            json: sub.get_flag("json"),
        }),
        Some(("verify", sub)) => CliParseOutcome::Command(CliCommand::Verify {
            skip_check: sub.get_flag("skip-check"),
        }),
        Some(("upgrade", sub)) => CliParseOutcome::Command(CliCommand::Upgrade {
            dry_run: sub.get_flag("dry-run"),
            json: sub.get_flag("json"),
        }),
        Some(("self-update", sub)) => CliParseOutcome::Command(CliCommand::SelfUpdate {
            check: sub.get_flag("check"),
            version: sub.get_one::<String>("version").cloned(),
            json: sub.get_flag("json"),
        }),
        _ => CliParseOutcome::Deny("missing command (fail-closed)".to_owned()),
    }
}

pub(crate) fn collect_utf8_args(raw_args: &[OsString]) -> Result<Vec<&str>, String> {
    let mut args = Vec::with_capacity(raw_args.len());
    for raw in raw_args {
        let Some(text) = raw.to_str() else {
            return Err("non-UTF-8 CLI argument (fail-closed)".to_owned());
        };
        args.push(text);
    }
    Ok(args)
}

pub(crate) fn detect_client_hint(args: &[OsString]) -> Option<Client> {
    if args
        .first()
        .and_then(|arg| arg.to_str())
        .is_some_and(|first| NON_HOOK_SUBCOMMANDS.contains(&first))
    {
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

pub(crate) fn detect_json_error_hint(args: &[OsString]) -> JsonErrorHint {
    match args.first().and_then(|arg| arg.to_str()) {
        Some("check-diff") if has_check_diff_json_format(args) => JsonErrorHint::CheckDiff,
        Some("inspect" | "configure" | "doctor" | "upgrade" | "self-update")
            if args
                .iter()
                .skip(1)
                .any(|arg| arg.to_str() == Some("--json")) =>
        {
            JsonErrorHint::Onboarding
        }
        _ => JsonErrorHint::None,
    }
}

fn has_check_diff_json_format(args: &[OsString]) -> bool {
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

fn build_cli() -> ClapCommand {
    ClapCommand::new("quality-guard")
        .version(env!("CARGO_PKG_VERSION"))
        .no_binary_name(true)
        .disable_help_subcommand(true)
        .subcommand_required(true)
        .subcommand(build_hook_subcommand())
        .subcommand(build_check_diff_subcommand())
        .subcommand(build_check_commit_msg_subcommand())
        .subcommand(build_inspect_subcommand())
        .subcommand(build_init_subcommand())
        .subcommand(build_configure_subcommand())
        .subcommand(build_run_check_subcommand())
        .subcommand(build_doctor_subcommand())
        .subcommand(build_verify_subcommand())
        .subcommand(build_upgrade_subcommand())
        .subcommand(build_self_update_subcommand())
}

fn build_hook_subcommand() -> ClapCommand {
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
        )
}

fn build_check_diff_subcommand() -> ClapCommand {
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
        )
}

fn build_check_commit_msg_subcommand() -> ClapCommand {
    ClapCommand::new("check-commit-msg")
        .about("Check a commit message file for forbidden CI-skip markers.")
        .arg(
            Arg::new("file")
                .required(true)
                .value_name("FILE")
                .action(ArgAction::Set),
        )
}

fn build_inspect_subcommand() -> ClapCommand {
    ClapCommand::new("inspect")
        .about("Inspect repository stacks, tooling, and quality-gate readiness.")
        .arg(Arg::new("json").long("json").action(ArgAction::SetTrue))
}

fn build_init_subcommand() -> ClapCommand {
    ClapCommand::new("init")
        .about("Initialize quality-gate configuration, scripts, governance, and hooks.")
        .arg(
            Arg::new("profile")
                .long("profile")
                .value_parser(["wrap-freeze", "brownfield-ratchet", "greenfield-strict"])
                .action(ArgAction::Set),
        )
        .arg(
            Arg::new("forge")
                .long("forge")
                .value_parser(["github", "forgejo", "gitverse"])
                .action(ArgAction::Set),
        )
        .arg(
            Arg::new("clients")
                .long("clients")
                .value_name("CSV")
                .action(ArgAction::Set),
        )
        .arg(
            Arg::new("codeowners")
                .long("codeowners")
                .value_name("CSV")
                .action(ArgAction::Set),
        )
        .arg(
            Arg::new("merge-governance")
                .long("merge-governance")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("perimeter")
                .long("perimeter")
                .value_parser(["off", "repo-hardened", "full"])
                .action(ArgAction::Set),
        )
        .arg(
            Arg::new("proof-of-done")
                .long("proof-of-done")
                .value_parser(["off", "diff-only", "receipt"])
                .action(ArgAction::Set),
        )
}

fn build_configure_subcommand() -> ClapCommand {
    ClapCommand::new("configure")
        .about("Configure perimeter presets, proof-of-done mode, and client hooks offline.")
        .arg(Arg::new("global").long("global").action(ArgAction::SetTrue))
        .arg(
            Arg::new("perimeter")
                .long("perimeter")
                .value_parser([
                    "off",
                    "repo-hardened",
                    "full",
                    "agent-configs",
                    "strict-home",
                ])
                .action(ArgAction::Set),
        )
        .arg(
            Arg::new("proof-of-done")
                .long("proof-of-done")
                .value_parser(["off", "diff-only", "receipt"])
                .action(ArgAction::Set),
        )
        .arg(Arg::new("sync").long("sync").action(ArgAction::SetTrue))
        .arg(Arg::new("json").long("json").action(ArgAction::SetTrue))
}

fn build_run_check_subcommand() -> ClapCommand {
    ClapCommand::new("run-check")
        .about("Run the configured repository check command and write a proof-of-done receipt.")
}

fn build_doctor_subcommand() -> ClapCommand {
    ClapCommand::new("doctor")
        .about("Diagnose quality-gate installation, hooks, and configuration.")
        .arg(Arg::new("json").long("json").action(ArgAction::SetTrue))
}

fn build_verify_subcommand() -> ClapCommand {
    ClapCommand::new("verify")
        .about("Run check verification and adversarial canaries in an isolated sandbox.")
        .arg(
            Arg::new("skip-check")
                .long("skip-check")
                .action(ArgAction::SetTrue),
        )
}

fn build_upgrade_subcommand() -> ClapCommand {
    ClapCommand::new("upgrade")
        .about("Offline upgrade of quality-gate managed repository files.")
        .arg(
            Arg::new("dry-run")
                .long("dry-run")
                .action(ArgAction::SetTrue),
        )
        .arg(Arg::new("json").long("json").action(ArgAction::SetTrue))
}

fn build_self_update_subcommand() -> ClapCommand {
    ClapCommand::new("self-update")
        .about("Check for or install a verified quality-guard binary release.")
        .arg(Arg::new("check").long("check").action(ArgAction::SetTrue))
        .arg(
            Arg::new("version")
                .long("version")
                .value_name("SEMVER")
                .action(ArgAction::Set),
        )
        .arg(Arg::new("json").long("json").action(ArgAction::SetTrue))
}

fn classify_clap_error(args: &[&str], err: &clap::Error) -> CliParseOutcome {
    let is_standalone_version =
        err.kind() == ClapErrorKind::DisplayVersion && matches!(args, ["--version" | "-V"]);
    let is_allowed_help = err.kind() == ClapErrorKind::DisplayHelp
        && (matches!(args, ["--help" | "-h"])
            || matches!(args, [sub, "--help" | "-h"] if NON_HOOK_SUBCOMMANDS.contains(sub)));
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

fn parse_init_subcommand(sub: &clap::ArgMatches) -> CliParseOutcome {
    CliParseOutcome::Command(CliCommand::Init(InitArgs {
        profile: sub.get_one::<String>("profile").cloned(),
        forge: sub.get_one::<String>("forge").cloned(),
        clients: sub.get_one::<String>("clients").cloned(),
        codeowners: sub.get_one::<String>("codeowners").cloned(),
        merge_governance: sub.get_flag("merge-governance"),
        perimeter: sub.get_one::<String>("perimeter").cloned(),
        proof_of_done: sub.get_one::<String>("proof-of-done").cloned(),
    }))
}

fn parse_configure_subcommand(sub: &clap::ArgMatches) -> CliParseOutcome {
    CliParseOutcome::Command(CliCommand::Configure(ConfigureArgs {
        global: sub.get_flag("global"),
        perimeter: sub.get_one::<String>("perimeter").cloned(),
        proof_of_done: sub.get_one::<String>("proof-of-done").cloned(),
        sync: sub.get_flag("sync"),
        json: sub.get_flag("json"),
    }))
}
