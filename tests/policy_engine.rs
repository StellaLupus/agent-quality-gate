//! Integration tests for the `quality_guard::policy` engine.

mod common;

use std::fs;

use common::TempDir;
use quality_guard::DecisionKind;
use quality_guard::policy::{
    EmbeddedPolicies, Forge, GlobalPerimeter, GuardEnv, GuardMode, PerimeterPreset, PolicyEngine,
    PolicyError, Profile, ProofOfDoneMode, Scope, TestTamperGuard,
    validate_candidate_project_config,
};

fn minimal_config_json(mode: Option<&str>) -> String {
    match mode {
        Some(m) => {
            format!(r#"{{"schema_version":1,"min_engine_version":"0.1.0","mode":"{m}"}}"#)
        }
        None => r#"{"schema_version":1,"min_engine_version":"0.1.0"}"#.to_owned(),
    }
}

fn assert_denied<T: std::fmt::Debug>(
    result: Result<T, quality_guard::policy::PolicyError>,
    context: &str,
) {
    assert!(result.is_err(), "{context}: expected Err, got {result:?}");
    if let Err(err) = result {
        let decision = err.to_decision();
        assert_eq!(decision.kind(), DecisionKind::Deny, "{context}");
        assert!(
            decision.reason().is_some_and(|r| !r.trim().is_empty()),
            "{context}: empty deny reason"
        );
    }
}

#[test]
fn embedded_registries_cover_self_protection_and_protected_globs() -> Result<(), String> {
    let embedded = EmbeddedPolicies::load().map_err(|err| err.to_string())?;

    assert!(
        !embedded
            .protected_globs
            .quality_configs
            .iter()
            .chain(embedded.protected_globs.governance_files.iter())
            .any(|g| g.eq_ignore_ascii_case("cargo.lock") || g.ends_with("/Cargo.lock")),
        "Cargo.lock must not be in embedded protected-globs.json"
    );
    assert!(!embedded.protected_globs_set().is_match("Cargo.lock"));
    assert!(!embedded.protected_globs_set().is_match("sub/Cargo.lock"));

    for protected in ["Makefile", "sub/Makefile", "GNUmakefile", "mk/build.mk"] {
        assert!(
            embedded.protected_globs_set().is_match(protected),
            "expected protected glob match for {protected}"
        );
    }

    for self_path in [
        ".git/config.worktree",
        "sub/.git/config.worktree",
        ".git/info/exclude",
        ".quality-gate.json",
    ] {
        assert!(
            embedded.project_self_protection_set().is_match(self_path),
            "expected Tier 1A self-protection match for {self_path}"
        );
    }
    for tier_1b_path in [".gitattributes", ".git/info/attributes", ".mcp.json"] {
        assert!(
            !embedded
                .project_self_protection_set()
                .is_match(tier_1b_path),
            "Tier 1B path {tier_1b_path} must not be in Tier 1A set"
        );
        assert!(
            embedded.project_1b_active_set().is_match(tier_1b_path),
            "expected Tier 1B active-set match for {tier_1b_path}"
        );
    }
    Ok(())
}

#[test]
fn embedded_registries_cover_manifests_suppressions_and_test_tampering() -> Result<(), String> {
    let embedded = EmbeddedPolicies::load().map_err(|err| err.to_string())?;

    assert!(
        embedded
            .mixed_manifests
            .pyproject_toml
            .iter()
            .any(|s| s == "tool.ruff*")
    );
    assert!(
        embedded
            .mixed_manifests
            .cargo_toml
            .iter()
            .any(|s| s == "profile*")
    );
    assert!(
        embedded
            .mixed_manifests
            .cargo_toml
            .iter()
            .any(|s| s == "lib.test")
    );
    assert!(
        embedded
            .mixed_manifests
            .package_json
            .iter()
            .any(|s| s == "scripts.biome*")
    );
    assert!(
        embedded
            .mixed_manifests
            .package_json
            .iter()
            .any(|s| s == "knip")
    );

    assert!(
        embedded
            .suppressions
            .allowed_tools
            .iter()
            .any(|t| t == "ruff")
    );
    assert!(
        embedded
            .suppressions
            .allowed_tools
            .iter()
            .any(|t| t == "clippy")
    );
    assert_eq!(embedded.suppressions.min_justification_non_ws_chars, 8);

    assert!(
        embedded
            .hard_invariants
            .ci_skip_markers
            .iter()
            .any(|m| m == "[skip ci]")
    );
    assert!(
        embedded
            .hard_invariants
            .protected_env_vars
            .iter()
            .any(|v| v == "RUSTFLAGS")
    );
    assert!(
        embedded
            .test_tampering
            .markers
            .iter()
            .any(|m| m == "test.only")
    );
    assert!(
        embedded
            .test_tampering
            .markers
            .iter()
            .any(|m| m == "#[cfg(not(test))]")
    );
    Ok(())
}

#[test]
fn minimal_project_config_applies_strict_defaults() -> Result<(), String> {
    let env = GuardEnv::default();
    let engine = PolicyEngine::from_project_json(Some(&minimal_config_json(None)), &env)
        .map_err(|err| err.to_string())?;

    assert_eq!(engine.scope(), Scope::Repo);
    assert!(engine.is_level2_active());
    assert_eq!(engine.effective_mode(), GuardMode::Interactive);

    let cfg = engine
        .project()
        .ok_or_else(|| "missing project config".to_owned())?;
    assert_eq!(cfg.schema_version, 1);
    assert_eq!(cfg.min_engine_version, "0.1.0");
    assert_eq!(cfg.forge, None);
    assert_eq!(cfg.profile, None);
    assert_eq!(cfg.stacks.len(), 0);
    assert_eq!(cfg.mode, GuardMode::Interactive);
    assert_eq!(cfg.protect.test_tamper_guard, TestTamperGuard::Strict);
    assert_eq!(cfg.protect.max_new_suppressions, 0);
    assert_eq!(cfg.protect.extra_globs.len(), 0);
    assert_eq!(cfg.protect.extra_mixed_manifests.len(), 0);
    assert_eq!(cfg.protect.ignore_suppression_paths.len(), 0);
    assert_eq!(cfg.protect.allowed_suppressions.len(), 0);
    assert_eq!(cfg.perimeter, PerimeterPreset::Off);
    assert_eq!(cfg.proof_of_done.mode, None);
    assert_eq!(cfg.proof_of_done.effective_mode(), ProofOfDoneMode::Off);
    assert_eq!(cfg.proof_of_done.require_fresh_check, None);
    assert_eq!(cfg.proof_of_done.check_cmd_patterns.len(), 0);
    assert_eq!(cfg.proof_of_done.run_check_in_stop_hook, None);
    Ok(())
}

#[test]
fn full_canonical_project_config_loads_successfully() -> Result<(), String> {
    let json = r#"{
        "schema_version": 1,
        "min_engine_version": "0.1.0",
        "forge": "github",
        "profile": "greenfield-strict",
        "stacks": [
            {"lang": "rust", "root": "."},
            {"lang": "python", "root": "services/ml"}
        ],
        "mode": "strict",
        "protect": {
            "extra_globs": ["**/Cargo.lock"],
            "extra_mixed_manifests": [],
            "test_tamper_guard": "strict",
            "max_new_suppressions": 2,
            "ignore_suppression_paths": ["**/*.pb.go"],
            "allowed_suppressions": ["ruff:E501", "ruff:SIM102"]
        },
        "proof_of_done": {
            "require_fresh_check": true,
            "check_cmd_patterns": ["./scripts/check.sh"],
            "run_check_in_stop_hook": false
        }
    }"#;

    let env = GuardEnv::default();
    let engine =
        PolicyEngine::from_project_json(Some(json), &env).map_err(|err| err.to_string())?;
    let cfg = engine
        .project()
        .ok_or_else(|| "missing project config".to_owned())?;

    assert_eq!(cfg.forge, Some(Forge::Github));
    assert_eq!(cfg.profile, Some(Profile::GreenfieldStrict));
    assert_eq!(cfg.stacks.len(), 2);
    assert_eq!(cfg.mode, GuardMode::Strict);
    assert_eq!(engine.effective_mode(), GuardMode::Strict);
    assert_eq!(cfg.protect.max_new_suppressions, 2);
    assert_eq!(cfg.protect.ignore_suppression_paths, vec!["**/*.pb.go"]);
    assert_eq!(
        cfg.protect.allowed_suppressions,
        vec!["ruff:E501", "ruff:SIM102"]
    );
    assert_eq!(cfg.proof_of_done.require_fresh_check, Some(true));
    assert_eq!(cfg.proof_of_done.effective_mode(), ProofOfDoneMode::Receipt);
    Ok(())
}

#[test]
fn rejects_unknown_fields_duplicates_wrong_schema_and_invalid_json() {
    let env = GuardEnv::default();
    let cases = [
        (
            "unknown root field",
            r#"{"schema_version":1,"min_engine_version":"0.1.0","extra":true}"#,
        ),
        (
            "unknown stacks field",
            r#"{"schema_version":1,"min_engine_version":"0.1.0","stacks":[{"lang":"rust","root":".","x":1}]}"#,
        ),
        (
            "unknown protect field",
            r#"{"schema_version":1,"min_engine_version":"0.1.0","protect":{"unknown":1}}"#,
        ),
        (
            "unknown proof_of_done field",
            r#"{"schema_version":1,"min_engine_version":"0.1.0","proof_of_done":{"x":true}}"#,
        ),
        (
            "duplicate root key",
            r#"{"schema_version":1,"schema_version":1,"min_engine_version":"0.1.0"}"#,
        ),
        (
            "duplicate nested protect key",
            r#"{"schema_version":1,"min_engine_version":"0.1.0","protect":{"max_new_suppressions":0,"max_new_suppressions":1}}"#,
        ),
        (
            "duplicate key inside array object",
            r#"{"schema_version":1,"min_engine_version":"0.1.0","stacks":[{"lang":"rust","lang":"go","root":"."}]}"#,
        ),
        (
            "schema_version != 1",
            r#"{"schema_version":2,"min_engine_version":"0.1.0"}"#,
        ),
        ("syntax error JSON", r#"{"schema_version":1,"#),
    ];

    for (label, payload) in cases {
        assert_denied(PolicyEngine::from_project_json(Some(payload), &env), label);
    }
}

#[test]
fn rejects_non_strict_test_tamper_guard_and_non_empty_extra_mixed_manifests() {
    let env = GuardEnv::default();
    let cases = [
        (
            "test_tamper_guard off",
            r#"{"schema_version":1,"min_engine_version":"0.1.0","protect":{"test_tamper_guard":"off"}}"#,
        ),
        (
            "test_tamper_guard warn",
            r#"{"schema_version":1,"min_engine_version":"0.1.0","protect":{"test_tamper_guard":"warn"}}"#,
        ),
        (
            "non-empty extra_mixed_manifests",
            r#"{"schema_version":1,"min_engine_version":"0.1.0","protect":{"extra_mixed_manifests":[{"file":"foo.toml"}]}}"#,
        ),
    ];

    for (label, payload) in cases {
        assert_denied(PolicyEngine::from_project_json(Some(payload), &env), label);
    }
}

#[test]
fn rejects_level1_weakening_in_ignore_paths_and_allowed_suppressions() {
    let env = GuardEnv::default();

    let bad_paths = [
        ".quality-gate.json",
        ".agents/**",
        ".git/**",
        "**/*",
        "../outside.py",
        "/etc/passwd",
        "",
    ];
    for path in bad_paths {
        let json = format!(
            r#"{{"schema_version":1,"min_engine_version":"0.1.0","protect":{{"ignore_suppression_paths":["{path}"]}}}}"#
        );
        assert_denied(
            PolicyEngine::from_project_json(Some(&json), &env),
            &format!("ignore_suppression_paths={path}"),
        );
    }

    let bad_suppressions = [
        "",
        "ruff:*",
        "ruff:ALL",
        "ruff:S101",
        "ruff:S",
        "nolint:gosec",
        "rust:unsafe_code",
        "eslint:security/detect-eval",
        "unknown:R1",
        "no-colon",
    ];
    for entry in bad_suppressions {
        let json = format!(
            r#"{{"schema_version":1,"min_engine_version":"0.1.0","protect":{{"allowed_suppressions":["{entry}"]}}}}"#
        );
        assert_denied(
            PolicyEngine::from_project_json(Some(&json), &env),
            &format!("allowed_suppressions={entry}"),
        );
    }
}

#[test]
fn scope_repo_requires_valid_config_and_fails_on_missing_or_broken_symlink() -> Result<(), String> {
    let env = GuardEnv::default();
    let dir = TempDir::new("repo-missing")?;
    assert_denied(
        PolicyEngine::load(Scope::Repo, dir.path(), &env),
        "Scope::Repo missing .quality-gate.json",
    );

    #[cfg(unix)]
    {
        let broken_dir = TempDir::new("repo-broken-symlink")?;
        let link = broken_dir.path().join(".quality-gate.json");
        std::os::unix::fs::symlink(broken_dir.path().join("does-not-exist.json"), &link)
            .map_err(|err| format!("symlink failed: {err}"))?;
        assert_denied(
            PolicyEngine::load(Scope::Repo, broken_dir.path(), &env),
            "Scope::Repo broken symlink .quality-gate.json",
        );
    }

    Ok(())
}

fn machine_env(home: &std::path::Path) -> GuardEnv {
    GuardEnv {
        state_home: Some(home.to_path_buf()),
        home_dirs: vec![home.to_path_buf()],
        ..GuardEnv::default()
    }
}

fn write_machine_config(home: &std::path::Path, raw: &str) -> Result<(), String> {
    let dir = home.join(".config").join("agent-quality-gate");
    fs::create_dir_all(&dir).map_err(|err| format!("create_dir_all failed: {err}"))?;
    fs::write(dir.join("config.json"), raw).map_err(|err| format!("write failed: {err}"))
}

#[test]
fn scope_global_ignores_project_config_and_level2() -> Result<(), String> {
    let home = TempDir::new("global-home")?;
    write_machine_config(
        home.path(),
        r#"{"schema_version":1,"global_perimeter":"agent-configs"}"#,
    )?;
    let env = machine_env(home.path());
    let empty_dir = TempDir::new("global-empty")?;
    let engine_empty =
        PolicyEngine::load(Scope::Global, empty_dir.path(), &env).map_err(|err| err.to_string())?;
    assert_eq!(engine_empty.scope(), Scope::Global);
    assert!(!engine_empty.is_level2_active());
    assert!(engine_empty.project().is_none());

    let broken_dir = TempDir::new("global-broken-cfg")?;
    fs::write(
        broken_dir.path().join(".quality-gate.json"),
        "{not valid json",
    )
    .map_err(|err| format!("write failed: {err}"))?;
    let engine_broken = PolicyEngine::load(Scope::Global, broken_dir.path(), &env)
        .map_err(|err| err.to_string())?;
    assert_eq!(engine_broken.scope(), Scope::Global);
    assert!(!engine_broken.is_level2_active());
    assert!(engine_broken.project().is_none());
    Ok(())
}

#[test]
fn pure_constructors_baseline_and_from_project_json_none() -> Result<(), String> {
    let env = GuardEnv::default();
    let baseline = PolicyEngine::baseline(&env).map_err(|err| err.to_string())?;
    assert_eq!(baseline.scope(), Scope::Global);
    assert!(!baseline.is_level2_active());
    assert_eq!(baseline.effective_mode(), GuardMode::Interactive);

    let none_engine = PolicyEngine::from_project_json(None, &env).map_err(|err| err.to_string())?;
    assert_eq!(none_engine.scope(), Scope::Global);
    assert!(!none_engine.is_level2_active());
    assert_eq!(none_engine.effective_mode(), GuardMode::Interactive);
    Ok(())
}

#[test]
fn min_engine_version_semver_validation() -> Result<(), String> {
    let env = GuardEnv::default();

    for ok_ver in ["0.0.1", "0.1.0"] {
        let json = format!(r#"{{"schema_version":1,"min_engine_version":"{ok_ver}"}}"#);
        let engine =
            PolicyEngine::from_project_json(Some(&json), &env).map_err(|err| err.to_string())?;
        assert_eq!(engine.effective_mode(), GuardMode::Interactive);
    }

    let too_high = r#"{"schema_version":1,"min_engine_version":"99.0.0"}"#;
    match PolicyEngine::from_project_json(Some(too_high), &env) {
        Ok(_) => return Err("expected version mismatch error for 99.0.0".to_owned()),
        Err(err) => {
            let msg = err.to_string();
            assert!(msg.contains("99.0.0"), "missing required version in: {msg}");
            assert!(
                msg.contains(env!("CARGO_PKG_VERSION")),
                "missing current version in: {msg}"
            );
            assert!(
                msg.to_ascii_lowercase().contains("upgrade")
                    || msg.to_ascii_lowercase().contains("update"),
                "missing upgrade hint in: {msg}"
            );
            assert!(
                msg.contains("quality-guard self-update"),
                "missing `quality-guard self-update` hint in: {msg}"
            );
        }
    }

    let invalid = r#"{"schema_version":1,"min_engine_version":"latest"}"#;
    assert_denied(
        PolicyEngine::from_project_json(Some(invalid), &env),
        "latest semver",
    );
    Ok(())
}

#[test]
fn mode_monotonicity_and_invalid_quality_guard_mode() -> Result<(), String> {
    let interactive_json = minimal_config_json(Some("interactive"));
    let strict_json = minimal_config_json(Some("strict"));

    let escalating_envs = [
        GuardEnv {
            ci: Some("1".to_owned()),
            ..GuardEnv::default()
        },
        GuardEnv {
            ci: Some("TRUE".to_owned()),
            ..GuardEnv::default()
        },
        GuardEnv {
            llm_loop_run: Some("true".to_owned()),
            ..GuardEnv::default()
        },
        GuardEnv {
            agy_autonomous: Some("yes".to_owned()),
            ..GuardEnv::default()
        },
        GuardEnv {
            quality_guard_mode: Some("STRICT".to_owned()),
            ..GuardEnv::default()
        },
    ];

    for env in &escalating_envs {
        let engine = PolicyEngine::from_project_json(Some(&interactive_json), env)
            .map_err(|err| err.to_string())?;
        assert_eq!(engine.effective_mode(), GuardMode::Strict);
        assert_eq!(
            engine.quality_config_decision("protected").kind(),
            DecisionKind::Deny
        );
        assert_eq!(
            engine.governance_decision("protected").kind(),
            DecisionKind::Deny
        );
    }

    let downgrade_attempt = GuardEnv {
        quality_guard_mode: Some("interactive".to_owned()),
        ..GuardEnv::default()
    };
    let engine = PolicyEngine::from_project_json(Some(&strict_json), &downgrade_attempt)
        .map_err(|err| err.to_string())?;
    assert_eq!(engine.effective_mode(), GuardMode::Strict);

    for bad_mode in ["", "permissive", "\u{FFFD}"] {
        let bad_env = GuardEnv {
            quality_guard_mode: Some(bad_mode.to_owned()),
            ..GuardEnv::default()
        };
        assert_denied(
            PolicyEngine::from_project_json(Some(&interactive_json), &bad_env),
            &format!("QUALITY_GUARD_MODE={bad_mode}"),
        );
        assert_denied(
            PolicyEngine::from_project_json(Some(&strict_json), &bad_env),
            &format!("strict + QUALITY_GUARD_MODE={bad_mode}"),
        );
    }
    Ok(())
}

#[test]
fn allowed_suppressions_blocks_clippy_groups_and_allows_specific_clippy_rules() -> Result<(), String>
{
    let env = GuardEnv::default();

    for forbidden in [
        "rust:clippy::all",
        "clippy:clippy::pedantic",
        "rust:clippy::restriction",
        "clippy:nursery",
        "mypy:disable-error-code",
        "pyright:ignore",
        "eslint:security",
        "biome:security/noDangerouslySetInnerHtml",
    ] {
        let json = format!(
            r#"{{"schema_version":1,"min_engine_version":"0.1.0","protect":{{"allowed_suppressions":["{forbidden}"]}}}}"#
        );
        assert_denied(
            PolicyEngine::from_project_json(Some(&json), &env),
            &format!("forbidden allowed_suppression={forbidden}"),
        );
    }

    let ok_json = r#"{"schema_version":1,"min_engine_version":"0.1.0","protect":{"allowed_suppressions":["clippy:alloc_instead_of_core","clippy:allow_attributes"]}}"#;
    let engine =
        PolicyEngine::from_project_json(Some(ok_json), &env).map_err(|err| err.to_string())?;
    let cfg = engine
        .project()
        .ok_or_else(|| "missing project config".to_owned())?;
    assert_eq!(
        cfg.protect.allowed_suppressions,
        vec!["clippy:alloc_instead_of_core", "clippy:allow_attributes"]
    );
    Ok(())
}

#[test]
fn ignore_suppression_paths_rejects_whitespace_windows_abs_and_git_dirs() -> Result<(), String> {
    let env = GuardEnv::default();
    for bad in [
        " **/*.pb.go",
        "**/*.pb.go ",
        "C:\\\\foo.py",
        ".git/hooks",
        ".git/info",
        ".GIT/INFO",
        ".git/worktrees",
        ".git/modules",
        "sub/.git/*",
        "sub/.claude/*",
        "sub/.cursor/*",
        "sub/.codex/*",
        "sub/**",
        "sub/*/*",
        "sub/.g*/*",
        "sub/.c*/*",
        "sub/.*/*",
        "sub/{.git,other}/config",
        "packages/app/.git/*",
        "packages/app/.claude/*",
        "packages/app/.cursor/*",
        "packages/app/.codex/*",
        "packages/app/.g*/*",
        "packages/app/.*/*",
        "packages/app/{.git,other}/config",
        "a/b/.agents/*",
        "a/b/.quality-gate/*",
        "a/b/.opencode/*",
    ] {
        let json = format!(
            r#"{{"schema_version":1,"min_engine_version":"0.1.0","protect":{{"ignore_suppression_paths":["{bad}"]}}}}"#
        );
        assert_denied(
            PolicyEngine::from_project_json(Some(&json), &env),
            &format!("ignore_suppression_paths={bad}"),
        );
    }

    let ok_json = r#"{"schema_version":1,"min_engine_version":"0.1.0","protect":{"ignore_suppression_paths":["**/*.pb.go","generated/**/*.pb.go"]}}"#;
    let engine =
        PolicyEngine::from_project_json(Some(ok_json), &env).map_err(|err| err.to_string())?;
    let cfg = engine
        .project()
        .ok_or_else(|| "missing project config".to_owned())?;
    assert_eq!(
        cfg.protect.ignore_suppression_paths,
        vec!["**/*.pb.go", "generated/**/*.pb.go"]
    );
    Ok(())
}

#[test]
fn strict_json_rejects_trailing_data_and_unicode_escaped_duplicate_keys() {
    let env = GuardEnv::default();
    assert_denied(
        PolicyEngine::from_project_json(
            Some(r#"{"schema_version":1,"min_engine_version":"0.1.0"} trailing"#),
            &env,
        ),
        "trailing tokens after JSON",
    );
    assert_denied(
        PolicyEngine::from_project_json(
            Some(r#"{"schema_version":1,"schema_\u0076ersion":1,"min_engine_version":"0.1.0"}"#),
            &env,
        ),
        "unicode-escaped duplicate key",
    );
}

#[test]
fn scope_repo_rejects_directory_and_oversized_config() -> Result<(), String> {
    let env = GuardEnv::default();

    let dir_case = TempDir::new("repo-dir-cfg")?;
    fs::create_dir(dir_case.path().join(".quality-gate.json"))
        .map_err(|err| format!("create_dir failed: {err}"))?;
    assert_denied(
        PolicyEngine::load(Scope::Repo, dir_case.path(), &env),
        "directory at .quality-gate.json",
    );

    let big_case = TempDir::new("repo-oversized-cfg")?;
    let oversized = " ".repeat(1024 * 1024 + 16);
    fs::write(big_case.path().join(".quality-gate.json"), oversized)
        .map_err(|err| format!("write failed: {err}"))?;
    assert_denied(
        PolicyEngine::load(Scope::Repo, big_case.path(), &env),
        "oversized .quality-gate.json",
    );
    Ok(())
}

#[test]
fn env_mode_handles_non_truthy_extra_truthy_and_non_utf8_autonomous_vars() -> Result<(), String> {
    let interactive_json = minimal_config_json(Some("interactive"));

    for falsy in ["0", "false", ""] {
        let env = GuardEnv {
            ci: Some(falsy.to_owned()),
            ..GuardEnv::default()
        };
        let engine = PolicyEngine::from_project_json(Some(&interactive_json), &env)
            .map_err(|err| err.to_string())?;
        assert_eq!(engine.effective_mode(), GuardMode::Interactive);
    }

    for env in [
        GuardEnv {
            agy_autonomous: Some("1".to_owned()),
            ..GuardEnv::default()
        },
        GuardEnv {
            llm_loop_run: Some("on".to_owned()),
            ..GuardEnv::default()
        },
    ] {
        let engine = PolicyEngine::from_project_json(Some(&interactive_json), &env)
            .map_err(|err| err.to_string())?;
        assert_eq!(engine.effective_mode(), GuardMode::Strict);
    }

    let invalid_ci = GuardEnv {
        ci: Some("\u{FFFD}".to_owned()),
        ..GuardEnv::default()
    };
    assert_denied(
        PolicyEngine::from_project_json(Some(&interactive_json), &invalid_ci),
        "non-UTF-8 CI env var",
    );

    let embedded = EmbeddedPolicies::load().map_err(|err| err.to_string())?;
    assert!(
        !embedded
            .suppressions
            .bare_and_file_markers
            .iter()
            .any(|m| m.contains("..."))
    );
    assert!(
        embedded
            .suppressions
            .cfg_attr_directives
            .iter()
            .any(|d| d == "allow")
    );
    Ok(())
}

#[test]
fn embedded_globs_have_no_braces_and_preserve_bare_home_directories() -> Result<(), String> {
    let embedded = EmbeddedPolicies::load().map_err(|err| err.to_string())?;

    for (label, list) in [
        (
            "hard_invariants.global_home_globs",
            &embedded.hard_invariants.global_home_globs,
        ),
        (
            "hard_invariants.project_globs",
            &embedded.hard_invariants.project_globs,
        ),
        (
            "hard_invariants.tier_1b_project_globs",
            &embedded.hard_invariants.tier_1b_project_globs,
        ),
        (
            "hard_invariants.tier_1c_global_home_globs",
            &embedded.hard_invariants.tier_1c_global_home_globs,
        ),
        (
            "hard_invariants.tier_1c_strict_home_globs",
            &embedded.hard_invariants.tier_1c_strict_home_globs,
        ),
        (
            "protected_globs.quality_configs",
            &embedded.protected_globs.quality_configs,
        ),
        (
            "protected_globs.governance_files",
            &embedded.protected_globs.governance_files,
        ),
    ] {
        for pattern in list {
            assert!(
                !pattern.contains('{') && !pattern.contains('}'),
                "{label} must contain only flat globs without braces, found '{pattern}'"
            );
        }
    }

    for bare_dir in [
        ".cache/agent-quality-gate",
        ".local/share/agent-quality-gate",
        ".local/state/agent-quality-gate",
        ".config/agent-quality-gate",
    ] {
        assert!(
            embedded
                .hard_invariants
                .global_home_globs
                .iter()
                .any(|g| g == bare_dir),
            "bare home directory '{bare_dir}' must be preserved in global_home_globs"
        );
    }
    assert!(
        embedded
            .hard_invariants
            .tier_1c_global_home_globs
            .iter()
            .any(|g| g == ".gemini/config"),
        "bare .gemini/config must be preserved in tier_1c_global_home_globs"
    );
    Ok(())
}

#[test]
fn strict_repo_baseline_is_repo_strict_with_default_empty_protect() -> Result<(), String> {
    let env = GuardEnv::default();
    let engine = PolicyEngine::strict_repo_baseline(&env).map_err(|err| err.to_string())?;

    assert_eq!(engine.scope(), Scope::Repo);
    assert_eq!(engine.effective_mode(), GuardMode::Strict);
    assert!(engine.is_level2_active());

    let cfg = engine
        .project()
        .ok_or_else(|| "strict_repo_baseline must carry a ProjectConfig".to_owned())?;
    assert_eq!(cfg.schema_version, 1);
    assert_eq!(cfg.min_engine_version, env!("CARGO_PKG_VERSION"));
    assert_eq!(cfg.mode, GuardMode::Strict);
    assert_eq!(cfg.protect.extra_globs.len(), 0);
    assert_eq!(cfg.protect.extra_mixed_manifests.len(), 0);
    assert_eq!(cfg.protect.max_new_suppressions, 0);
    assert_eq!(cfg.protect.ignore_suppression_paths.len(), 0);
    assert_eq!(cfg.protect.allowed_suppressions.len(), 0);

    let bad_env = GuardEnv {
        quality_guard_mode: Some("invalid".to_owned()),
        ..GuardEnv::default()
    };
    assert_denied(
        PolicyEngine::strict_repo_baseline(&bad_env),
        "strict_repo_baseline with invalid QUALITY_GUARD_MODE",
    );
    Ok(())
}

#[test]
fn validate_candidate_project_config_allows_upgrade_and_blocks_downgrade_or_weakening()
-> Result<(), String> {
    let embedded = EmbeddedPolicies::load().map_err(|err| err.to_string())?;

    let future_ver = r#"{"schema_version":1,"min_engine_version":"99.0.0"}"#;
    let parsed_none = validate_candidate_project_config(future_ver, None, &embedded)
        .map_err(|err| err.to_string())?;
    assert_eq!(parsed_none.min_engine_version, "99.0.0");

    let parsed_up = validate_candidate_project_config(future_ver, Some("0.1.0"), &embedded)
        .map_err(|err| err.to_string())?;
    assert_eq!(parsed_up.min_engine_version, "99.0.0");

    let same_ver = r#"{"schema_version":1,"min_engine_version":"0.2.0"}"#;
    let parsed_same = validate_candidate_project_config(same_ver, Some("0.2.0"), &embedded)
        .map_err(|err| err.to_string())?;
    assert_eq!(parsed_same.min_engine_version, "0.2.0");

    // Non-L1 pattern under `.agents/skills/` is allowed in ignore_suppression_paths.
    let skills_ignore = r#"{"schema_version":1,"min_engine_version":"0.1.0","protect":{"ignore_suppression_paths":[".agents/skills/**/*.md"]}}"#;
    let parsed_skills = validate_candidate_project_config(skills_ignore, Some("0.1.0"), &embedded)
        .map_err(|err| err.to_string())?;
    assert_eq!(
        parsed_skills.protect.ignore_suppression_paths,
        vec![".agents/skills/**/*.md"]
    );

    let downgrade = r#"{"schema_version":1,"min_engine_version":"0.1.0"}"#;
    assert_denied(
        validate_candidate_project_config(downgrade, Some("0.2.0"), &embedded),
        "min_engine_version downgrade",
    );

    let bad_cases = [
        ("invalid JSON", r#"{"schema_version":1,"#),
        (
            "duplicate keys",
            r#"{"schema_version":1,"schema_version":1,"min_engine_version":"0.1.0"}"#,
        ),
        (
            "schema_version != 1",
            r#"{"schema_version":2,"min_engine_version":"0.1.0"}"#,
        ),
        (
            "invalid semver",
            r#"{"schema_version":1,"min_engine_version":"latest"}"#,
        ),
        (
            "weakening L1 ignore_suppression_paths",
            r#"{"schema_version":1,"min_engine_version":"0.1.0","protect":{"ignore_suppression_paths":[".agents/**"]}}"#,
        ),
        (
            "weakening L1 allowed_suppressions",
            r#"{"schema_version":1,"min_engine_version":"0.1.0","protect":{"allowed_suppressions":["ruff:S101"]}}"#,
        ),
    ];
    for (label, raw) in bad_cases {
        assert_denied(
            validate_candidate_project_config(raw, Some("0.1.0"), &embedded),
            label,
        );
    }
    Ok(())
}

#[test]
fn audit_pkg3_ignore_suppression_paths_glob_overlap_and_extra_globs_validation()
-> Result<(), String> {
    let embedded = EmbeddedPolicies::load().map_err(|err| err.to_string())?;

    let forbidden_ignore_globs = [
        "{foo,.agents}/hooks/*.py",
        "sub/{.git,other}/config",
        ".git/hoo[k]s/*.sh",
        ".AGENTS/HOO[k]s/*.py",
        "?git/hooks/*.sh",
        "*/hooks/*.py",
        "sub/*.json",
        "**/*.json",
        "sub/.gitattr*",
        "sub/opencode*",
    ];
    for pat in forbidden_ignore_globs {
        let raw = format!(
            r#"{{"schema_version":1,"min_engine_version":"0.1.0","protect":{{"ignore_suppression_paths":["{pat}"]}}}}"#
        );
        assert_denied(
            validate_candidate_project_config(&raw, Some("0.1.0"), &embedded),
            &format!("ignore_suppression_paths bypass '{pat}'"),
        );
    }

    // Empty / whitespace-padded extra_globs must be rejected.
    for bad_extra in ["", " ", " src/**"] {
        let raw = format!(
            r#"{{"schema_version":1,"min_engine_version":"0.1.0","protect":{{"extra_globs":["{bad_extra}"]}}}}"#
        );
        assert_denied(
            validate_candidate_project_config(&raw, Some("0.1.0"), &embedded),
            &format!("extra_globs whitespace/empty '{bad_extra}'"),
        );
    }

    // Legitimate ignore_suppression_paths remain allowed.
    for ok_pat in [
        "**/*.pb.go",
        "generated/**/*.pb.go",
        "gen/**/*.py",
        "src/legacy/*.rs",
        ".agents/skills/**/*.md",
    ] {
        let raw = format!(
            r#"{{"schema_version":1,"min_engine_version":"0.1.0","protect":{{"ignore_suppression_paths":["{ok_pat}"]}}}}"#
        );
        validate_candidate_project_config(&raw, Some("0.1.0"), &embedded)
            .map_err(|err| format!("valid pattern '{ok_pat}' unexpectedly rejected: {err}"))?;
    }
    Ok(())
}

#[test]
fn scope_repo_rejects_any_symlink_including_valid_target_2a() -> Result<(), String> {
    let env = GuardEnv::default();

    #[cfg(unix)]
    {
        let dir = TempDir::new("repo-valid-symlink-cfg")?;
        let target = dir.path().join("real-config.json");
        fs::write(&target, minimal_config_json(Some("interactive")))
            .map_err(|err| format!("write target failed: {err}"))?;
        let link = dir.path().join(".quality-gate.json");
        std::os::unix::fs::symlink(&target, &link)
            .map_err(|err| format!("symlink failed: {err}"))?;

        assert_denied(
            PolicyEngine::load(Scope::Repo, dir.path(), &env),
            "Scope::Repo valid symlink .quality-gate.json must be rejected (2A)",
        );

        let global = PolicyEngine::baseline(&env).map_err(|err| err.to_string())?;
        assert_eq!(global.scope(), Scope::Global);
        assert!(!global.is_level2_active());

        let fifo_dir = TempDir::new("repo-fifo-cfg")?;
        let fifo_path = fifo_dir.path().join(".quality-gate.json");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .map_err(|err| format!("mkfifo failed: {err}"))?;
        assert!(status.success(), "mkfifo must succeed");
        assert_denied(
            PolicyEngine::load(Scope::Repo, fifo_dir.path(), &env),
            "Scope::Repo FIFO .quality-gate.json must be rejected without hanging",
        );
    }

    Ok(())
}

#[test]
fn agy_stop_check_validation_and_mode_orthogonality() -> Result<(), String> {
    let interactive_json = minimal_config_json(Some("interactive"));

    for truthy in ["1", "true", "TRUE", "yes", "on"] {
        let env = GuardEnv {
            agy_stop_check: Some(truthy.to_owned()),
            ..GuardEnv::default()
        };
        assert!(
            env.is_agy_stop_check_enabled()
                .map_err(|err| err.to_string())?,
            "AGY_STOP_CHECK={truthy} should be enabled"
        );
        let engine = PolicyEngine::from_project_json(Some(&interactive_json), &env)
            .map_err(|err| err.to_string())?;
        assert_eq!(
            engine.effective_mode(),
            GuardMode::Interactive,
            "AGY_STOP_CHECK={truthy} must not escalate Interactive to Strict"
        );
    }

    for falsy in ["0", "false", "", "no"] {
        let env = GuardEnv {
            agy_stop_check: Some(falsy.to_owned()),
            ..GuardEnv::default()
        };
        assert!(
            !env.is_agy_stop_check_enabled()
                .map_err(|err| err.to_string())?,
            "AGY_STOP_CHECK={falsy} should be disabled"
        );
    }

    let invalid = GuardEnv {
        agy_stop_check: Some("\u{FFFD}".to_owned()),
        ..GuardEnv::default()
    };
    assert_denied(
        invalid.is_agy_stop_check_enabled(),
        "invalid UTF-8 AGY_STOP_CHECK",
    );
    assert_denied(
        PolicyEngine::baseline(&invalid),
        "baseline with invalid AGY_STOP_CHECK",
    );
    assert_denied(
        PolicyEngine::strict_repo_baseline(&invalid),
        "strict_repo_baseline with invalid AGY_STOP_CHECK",
    );
    assert_denied(
        PolicyEngine::from_project_json(Some(&interactive_json), &invalid),
        "from_project_json with invalid AGY_STOP_CHECK",
    );

    let dir = TempDir::new("repo-bad-stop-check")?;
    fs::write(dir.path().join(".quality-gate.json"), &interactive_json)
        .map_err(|err| format!("write failed: {err}"))?;
    assert_denied(
        PolicyEngine::load(Scope::Repo, dir.path(), &invalid),
        "load with invalid AGY_STOP_CHECK",
    );
    Ok(())
}

#[test]
fn guard_env_state_home_requires_explicit_absolute_home() {
    use std::ffi::OsStr;
    use std::path::PathBuf;

    assert_eq!(GuardEnv::state_home_from_env_val(None), None);
    assert_eq!(
        GuardEnv::state_home_from_env_val(Some(OsStr::new(""))),
        None
    );
    assert_eq!(
        GuardEnv::state_home_from_env_val(Some(OsStr::new("   \t "))),
        None
    );
    assert_eq!(
        GuardEnv::state_home_from_env_val(Some(OsStr::new("relative/home"))),
        None
    );
    assert_eq!(
        GuardEnv::state_home_from_env_val(Some(OsStr::new("./home"))),
        None
    );
    assert_eq!(
        GuardEnv::state_home_from_env_val(Some(OsStr::new("/tmp/isolated-home"))),
        Some(PathBuf::from("/tmp/isolated-home"))
    );
}

#[test]
fn rejects_malformed_extra_globs_and_accepts_flat_relative_globs() -> Result<(), String> {
    let env = GuardEnv::default();
    let embedded = EmbeddedPolicies::load().map_err(|err| err.to_string())?;

    let invalid_globs = [
        ("empty", ""),
        ("leading space", " skills/**"),
        ("trailing space", "skills/** "),
        ("brace alternation", "openspec/{config*,schemas/**}"),
        ("open brace", "openspec/{config.yaml"),
        ("close brace", "openspec/config.yaml}"),
        ("backslash", r"skills\\**"),
        ("backslash path", r"openspec\\config.yaml"),
        ("leading slash", "/skills/**"),
        ("unc leading double slash", "//server/share/**"),
        ("windows drive forward slash", "C:/foo"),
        ("windows drive lowercase", "c:/foo"),
        ("windows drive bare", "D:foo"),
        ("trailing slash", "skills/"),
        ("nested trailing slash", "openspec/schemas/"),
        ("empty segment double slash", "skills//foo"),
        ("empty segment triple slash", "a///b"),
        ("leading dot segment", "./skills/**"),
        ("leading parent segment", "../foo"),
        ("inner dot segment", "skills/./a"),
        ("inner parent segment", "skills/../a"),
        ("bare dot", "."),
        ("bare dotdot", ".."),
    ];

    for (label, glob) in invalid_globs {
        let json = format!(
            r#"{{"schema_version":1,"min_engine_version":"0.1.0","protect":{{"extra_globs":["{glob}"]}}}}"#
        );
        assert_denied(
            PolicyEngine::from_project_json(Some(&json), &env),
            &format!("from_project_json extra_globs {label} ({glob})"),
        );
        assert_denied(
            validate_candidate_project_config(&json, None, &embedded),
            &format!("validate_candidate_project_config extra_globs {label} ({glob})"),
        );
    }

    let valid_json = r#"{
        "schema_version": 1,
        "min_engine_version": "0.1.0",
        "protect": {
            "extra_globs": [
                "openspec/config.yaml",
                "openspec/config.yml",
                "openspec/schemas/**",
                "skills/**",
                "plugins/**",
                "**/Cargo.lock",
                ".hidden/file.txt",
                "foo..bar/baz.txt"
            ]
        }
    }"#;
    let engine =
        PolicyEngine::from_project_json(Some(valid_json), &env).map_err(|err| err.to_string())?;
    assert_eq!(
        engine.project().map(|p| p.protect.extra_globs.len()),
        Some(8)
    );
    let _ = validate_candidate_project_config(valid_json, None, &embedded)
        .map_err(|e| e.to_string())?;
    Ok(())
}

fn assert_invalid_perimeter_or_mode_denied(
    env: &GuardEnv,
    embedded: &EmbeddedPolicies,
    kind: &str,
    bad_value: &str,
) {
    let json = if kind == "perimeter" {
        format!(r#"{{"schema_version":1,"min_engine_version":"0.1.0","perimeter":"{bad_value}"}}"#)
    } else {
        format!(
            r#"{{"schema_version":1,"min_engine_version":"0.1.0","proof_of_done":{{"mode":"{bad_value}"}}}}"#
        )
    };
    assert_denied(
        PolicyEngine::from_project_json(Some(&json), env),
        &format!("invalid {kind} {bad_value}"),
    );
    assert_denied(
        validate_candidate_project_config(&json, None, embedded),
        &format!("candidate invalid {kind} {bad_value}"),
    );
}

fn assert_valid_perimeter_modes(env: &GuardEnv, embedded: &EmbeddedPolicies) -> Result<(), String> {
    for (raw, expected) in [
        ("off", PerimeterPreset::Off),
        ("repo-hardened", PerimeterPreset::RepoHardened),
        ("full", PerimeterPreset::Full),
    ] {
        let json =
            format!(r#"{{"schema_version":1,"min_engine_version":"0.1.0","perimeter":"{raw}"}}"#);
        let engine =
            PolicyEngine::from_project_json(Some(&json), env).map_err(|err| err.to_string())?;
        assert_eq!(engine.perimeter(), expected);
        validate_candidate_project_config(&json, None, embedded)
            .map_err(|err| format!("valid perimeter {raw} rejected: {err}"))?;
    }
    Ok(())
}

fn assert_valid_proof_modes(env: &GuardEnv, embedded: &EmbeddedPolicies) -> Result<(), String> {
    for (raw, expected) in [
        ("off", ProofOfDoneMode::Off),
        ("diff-only", ProofOfDoneMode::DiffOnly),
        ("receipt", ProofOfDoneMode::Receipt),
    ] {
        let json = format!(
            r#"{{"schema_version":1,"min_engine_version":"0.1.0","proof_of_done":{{"mode":"{raw}"}}}}"#
        );
        let engine =
            PolicyEngine::from_project_json(Some(&json), env).map_err(|err| err.to_string())?;
        let cfg = engine
            .project()
            .ok_or_else(|| "missing project config".to_owned())?;
        assert_eq!(cfg.proof_of_done.mode, Some(expected));
        assert_eq!(cfg.proof_of_done.effective_mode(), expected);
        validate_candidate_project_config(&json, None, embedded)
            .map_err(|err| format!("valid proof_of_done mode {raw} rejected: {err}"))?;
    }
    Ok(())
}

#[test]
fn schema_perimeter_and_proof_of_done_modes_parse_with_defaults_and_reject_invalid()
-> Result<(), String> {
    let env = GuardEnv::default();
    let embedded = EmbeddedPolicies::load().map_err(|err| err.to_string())?;

    let minimal = r#"{"schema_version":1,"min_engine_version":"0.1.0"}"#;
    let engine =
        PolicyEngine::from_project_json(Some(minimal), &env).map_err(|err| err.to_string())?;
    let cfg = engine
        .project()
        .ok_or_else(|| "missing project config".to_owned())?;
    assert_eq!(cfg.perimeter, PerimeterPreset::Off);
    assert_eq!(engine.perimeter(), PerimeterPreset::Off);
    assert_eq!(cfg.proof_of_done.mode, None);
    assert_eq!(cfg.proof_of_done.effective_mode(), ProofOfDoneMode::Off);

    assert_valid_perimeter_modes(&env, &embedded)?;
    assert_valid_proof_modes(&env, &embedded)?;

    for bad_perimeter in ["", "on", "repo_hardened", "strict", "REPO-HARDENED", "null"] {
        assert_invalid_perimeter_or_mode_denied(&env, &embedded, "perimeter", bad_perimeter);
    }
    let null_perimeter = r#"{"schema_version":1,"min_engine_version":"0.1.0","perimeter":null}"#;
    assert_denied(
        PolicyEngine::from_project_json(Some(null_perimeter), &env),
        "null perimeter",
    );

    for bad_mode in ["", "always", "diff_only", "receipt ", "DIFF-ONLY", "null"] {
        assert_invalid_perimeter_or_mode_denied(&env, &embedded, "proof_of_done.mode", bad_mode);
    }
    let null_mode =
        r#"{"schema_version":1,"min_engine_version":"0.1.0","proof_of_done":{"mode":null}}"#;
    assert_denied(
        PolicyEngine::from_project_json(Some(null_mode), &env),
        "null proof_of_done.mode",
    );
    Ok(())
}

fn assert_mixed_mode_legacy_denied(env: &GuardEnv, embedded: &EmbeddedPolicies) {
    let mixed_cases = [
        r#"{"mode":"off","require_fresh_check":false}"#,
        r#"{"mode":"off","require_fresh_check":true}"#,
        r#"{"mode":"off","require_fresh_check":null}"#,
        r#"{"mode":"receipt","require_fresh_check":true}"#,
        r#"{"mode":"diff-only","run_check_in_stop_hook":false}"#,
        r#"{"mode":"off","run_check_in_stop_hook":true}"#,
        r#"{"mode":"off","run_check_in_stop_hook":null}"#,
        r#"{"mode":"receipt","require_fresh_check":true,"run_check_in_stop_hook":false}"#,
    ];
    for proof in mixed_cases {
        let json = format!(
            r#"{{"schema_version":1,"min_engine_version":"0.1.0","proof_of_done":{proof}}}"#
        );
        assert_denied(
            PolicyEngine::from_project_json(Some(&json), env),
            &format!("mixed mode+legacy: {proof}"),
        );
        assert_denied(
            validate_candidate_project_config(&json, None, embedded),
            &format!("candidate mixed mode+legacy: {proof}"),
        );
    }
}

fn assert_legacy_proof_modes_valid(
    env: &GuardEnv,
    embedded: &EmbeddedPolicies,
) -> Result<(), String> {
    let ok_cases = [
        (r#"{"require_fresh_check":true}"#, ProofOfDoneMode::Receipt),
        (
            r#"{"require_fresh_check":true,"run_check_in_stop_hook":false}"#,
            ProofOfDoneMode::Receipt,
        ),
        (
            r#"{"require_fresh_check":true,"run_check_in_stop_hook":null}"#,
            ProofOfDoneMode::Receipt,
        ),
        (
            r#"{"require_fresh_check":true,"run_check_in_stop_hook":true}"#,
            ProofOfDoneMode::Receipt,
        ),
        (r#"{"require_fresh_check":false}"#, ProofOfDoneMode::Off),
        (r#"{"require_fresh_check":null}"#, ProofOfDoneMode::Off),
        (r#"{"run_check_in_stop_hook":false}"#, ProofOfDoneMode::Off),
        (r#"{"run_check_in_stop_hook":null}"#, ProofOfDoneMode::Off),
        ("{}", ProofOfDoneMode::Off),
    ];
    for (proof, expected) in ok_cases {
        let json = format!(
            r#"{{"schema_version":1,"min_engine_version":"0.1.0","proof_of_done":{proof}}}"#
        );
        let engine =
            PolicyEngine::from_project_json(Some(&json), env).map_err(|err| err.to_string())?;
        let cfg = engine
            .project()
            .ok_or_else(|| "missing project config".to_owned())?;
        assert_eq!(
            cfg.proof_of_done.effective_mode(),
            expected,
            "legacy proof_of_done={proof}"
        );
        validate_candidate_project_config(&json, None, embedded)
            .map_err(|err| format!("candidate legacy proof_of_done={proof} rejected: {err}"))?;
    }
    Ok(())
}

#[test]
fn proof_of_done_legacy_compatibility_rules_mix_and_effective_mode() -> Result<(), String> {
    let env = GuardEnv::default();
    let embedded = EmbeddedPolicies::load().map_err(|err| err.to_string())?;

    assert_mixed_mode_legacy_denied(&env, &embedded);
    assert_legacy_proof_modes_valid(&env, &embedded)?;

    // Rule 2 fail-closed: run_check_in_stop_hook true without require_fresh_check true.
    let denied_legacy_cases = [
        r#"{"run_check_in_stop_hook":true}"#,
        r#"{"require_fresh_check":false,"run_check_in_stop_hook":true}"#,
        r#"{"require_fresh_check":null,"run_check_in_stop_hook":true}"#,
    ];
    for proof in denied_legacy_cases {
        let json = format!(
            r#"{{"schema_version":1,"min_engine_version":"0.1.0","proof_of_done":{proof}}}"#
        );
        assert_denied(
            PolicyEngine::from_project_json(Some(&json), &env),
            &format!("run_check_in_stop_hook without require_fresh_check: {proof}"),
        );
        assert_denied(
            validate_candidate_project_config(&json, None, &embedded),
            &format!("candidate run_check_in_stop_hook without require: {proof}"),
        );
    }
    Ok(())
}

#[test]
fn machine_config_global_perimeter_loading_noop_and_fail_closed() -> Result<(), String> {
    let home = TempDir::new("machine-home")?;
    let repo = TempDir::new("machine-repo")?;
    let env = machine_env(home.path());

    // Missing config.json -> fail-closed deny.
    assert_denied(
        PolicyEngine::load(Scope::Global, repo.path(), &env),
        "missing machine config",
    );
    // Missing state_home -> fail-closed deny.
    let no_home_env = GuardEnv::default();
    assert_denied(
        PolicyEngine::load(Scope::Global, repo.path(), &no_home_env),
        "missing state_home",
    );

    // Valid off -> global no-op.
    write_machine_config(
        home.path(),
        r#"{"schema_version":1,"global_perimeter":"off"}"#,
    )?;
    let off_engine =
        PolicyEngine::load(Scope::Global, repo.path(), &env).map_err(|err| err.to_string())?;
    assert_eq!(off_engine.scope(), Scope::Global);
    assert_eq!(off_engine.global_perimeter(), GlobalPerimeter::Off);
    assert_eq!(off_engine.perimeter(), PerimeterPreset::Off);
    assert!(off_engine.is_global_noop());
    assert!(!off_engine.is_level2_active());
    assert!(off_engine.project().is_none());

    // Invalid repo .quality-gate.json must never be read in global scope.
    fs::write(repo.path().join(".quality-gate.json"), "{broken")
        .map_err(|err| format!("write failed: {err}"))?;
    let off_engine_again =
        PolicyEngine::load(Scope::Global, repo.path(), &env).map_err(|err| err.to_string())?;
    assert!(off_engine_again.is_global_noop());

    for (raw, expected) in [
        ("agent-configs", GlobalPerimeter::AgentConfigs),
        ("strict-home", GlobalPerimeter::StrictHome),
    ] {
        write_machine_config(
            home.path(),
            &format!(r#"{{"schema_version":1,"global_perimeter":"{raw}"}}"#),
        )?;
        let engine =
            PolicyEngine::load(Scope::Global, repo.path(), &env).map_err(|err| err.to_string())?;
        assert_eq!(engine.global_perimeter(), expected);
        assert!(!engine.is_global_noop());
    }

    assert_machine_config_invalid_and_deleted_denied(home.path(), repo.path(), &env)
}

fn assert_machine_config_invalid_and_deleted_denied(
    home: &std::path::Path,
    repo: &std::path::Path,
    env: &GuardEnv,
) -> Result<(), String> {
    // Broken/invalid machine configs are fail-closed.
    for (label, raw) in [
        ("broken json", "{not json"),
        ("empty", ""),
        (
            "wrong schema",
            r#"{"schema_version":2,"global_perimeter":"off"}"#,
        ),
        (
            "unknown field",
            r#"{"schema_version":1,"global_perimeter":"off","extra":true}"#,
        ),
        (
            "duplicate key",
            r#"{"schema_version":1,"schema_version":1,"global_perimeter":"off"}"#,
        ),
        (
            "invalid perimeter",
            r#"{"schema_version":1,"global_perimeter":"strict"}"#,
        ),
        ("missing perimeter", r#"{"schema_version":1}"#),
        (
            "null perimeter",
            r#"{"schema_version":1,"global_perimeter":null}"#,
        ),
    ] {
        write_machine_config(home, raw)?;
        assert_denied(
            PolicyEngine::load(Scope::Global, repo, env),
            &format!("invalid machine config {label}"),
        );
    }

    // Deleted config.json after being valid -> fail-closed deny.
    write_machine_config(home, r#"{"schema_version":1,"global_perimeter":"off"}"#)?;
    fs::remove_file(
        home.join(".config")
            .join("agent-quality-gate")
            .join("config.json"),
    )
    .map_err(|err| format!("remove failed: {err}"))?;
    assert_denied(
        PolicyEngine::load(Scope::Global, repo, env),
        "deleted machine config",
    );

    // Directory in place of config.json -> fail-closed deny.
    fs::create_dir(
        home.join(".config")
            .join("agent-quality-gate")
            .join("config.json"),
    )
    .map_err(|err| format!("create_dir failed: {err}"))?;
    assert_denied(
        PolicyEngine::load(Scope::Global, repo, env),
        "directory machine config",
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn machine_config_rejects_symlinks_ancestors_fifo_and_oversized() -> Result<(), String> {
    use std::os::unix::fs::symlink;

    let target = TempDir::new("machine-target")?;
    let valid = r#"{"schema_version":1,"global_perimeter":"off"}"#;
    let target_cfg = target.path().join("config.json");
    fs::write(&target_cfg, valid).map_err(|err| format!("write failed: {err}"))?;

    // Symlink config.json.
    let home_link_file = TempDir::new("machine-home-link-file")?;
    let dir = home_link_file.path().join(".config/agent-quality-gate");
    fs::create_dir_all(&dir).map_err(|err| format!("create_dir_all failed: {err}"))?;
    symlink(&target_cfg, dir.join("config.json"))
        .map_err(|err| format!("symlink failed: {err}"))?;
    assert_denied(
        PolicyEngine::load(
            Scope::Global,
            target.path(),
            &machine_env(home_link_file.path()),
        ),
        "symlink config.json",
    );

    // Symlink .config ancestor.
    let real_config = target.path().join("real-config");
    fs::create_dir_all(real_config.join("agent-quality-gate"))
        .map_err(|err| format!("create_dir_all failed: {err}"))?;
    fs::write(real_config.join("agent-quality-gate/config.json"), valid)
        .map_err(|err| format!("write failed: {err}"))?;
    let home_link_config = TempDir::new("machine-home-link-config")?;
    symlink(&real_config, home_link_config.path().join(".config"))
        .map_err(|err| format!("symlink failed: {err}"))?;
    assert_denied(
        PolicyEngine::load(
            Scope::Global,
            target.path(),
            &machine_env(home_link_config.path()),
        ),
        "symlink .config ancestor",
    );

    // Symlink .config/agent-quality-gate ancestor.
    let home_link_app = TempDir::new("machine-home-link-app")?;
    let app_dir = home_link_app.path().join(".config");
    fs::create_dir_all(&app_dir).map_err(|err| format!("create_dir_all failed: {err}"))?;
    symlink(
        real_config.join("agent-quality-gate"),
        app_dir.join("agent-quality-gate"),
    )
    .map_err(|err| format!("symlink failed: {err}"))?;
    assert_denied(
        PolicyEngine::load(
            Scope::Global,
            target.path(),
            &machine_env(home_link_app.path()),
        ),
        "symlink agent-quality-gate ancestor",
    );

    // FIFO config.json (must reject without hanging).
    let home_fifo = TempDir::new("machine-home-fifo")?;
    let fifo_dir = home_fifo.path().join(".config/agent-quality-gate");
    fs::create_dir_all(&fifo_dir).map_err(|err| format!("create_dir_all failed: {err}"))?;
    let status = std::process::Command::new("mkfifo")
        .arg(fifo_dir.join("config.json"))
        .status()
        .map_err(|err| format!("mkfifo failed: {err}"))?;
    assert!(status.success(), "mkfifo must succeed");
    assert_denied(
        PolicyEngine::load(Scope::Global, target.path(), &machine_env(home_fifo.path())),
        "FIFO config.json",
    );

    // Oversized config.json.
    let home_big = TempDir::new("machine-home-big")?;
    let big = format!("{}\n", " ".repeat(1024 * 1024 + 16));
    write_machine_config(home_big.path(), &big)?;
    assert_denied(
        PolicyEngine::load(Scope::Global, target.path(), &machine_env(home_big.path())),
        "oversized config.json",
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn machine_config_rejects_hardlink_on_open_fd_fail_closed() -> Result<(), String> {
    let home = TempDir::new("machine-hardlink")?;
    write_machine_config(
        home.path(),
        r#"{"schema_version":1,"global_perimeter":"off"}"#,
    )?;
    let cfg = home.path().join(".config/agent-quality-gate/config.json");
    let alias = home.path().join("alias.json");
    fs::hard_link(&cfg, &alias).map_err(|err| format!("hard_link failed: {err}"))?;
    let env = machine_env(home.path());
    assert_denied(
        quality_guard::policy::MachineConfig::load(&env),
        "MachineConfig::load hardlink",
    );
    assert_denied(
        PolicyEngine::load(Scope::Global, home.path(), &env),
        "PolicyEngine::load Global hardlink",
    );
    Ok(())
}

fn run_global_configure(
    home: &std::path::Path,
    args: &[&str],
) -> Result<std::process::Output, String> {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_quality-guard"))
        .args(args)
        .current_dir(home)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join("xdg-should-be-ignored"))
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|err| format!("spawn failed: {err}"))?;
    Ok(output)
}

fn parse_ok_json(output: &std::process::Output, label: &str) -> Result<serde_json::Value, String> {
    if output.status.code() != Some(0) {
        return Err(format!(
            "{label}: expected exit 0, got {:?}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    if !output.stderr.is_empty() {
        return Err(format!(
            "{label}: stderr must be empty, got {:?}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    serde_json::from_slice(&output.stdout)
        .map_err(|err| format!("{label}: invalid JSON stdout: {err}"))
}

fn assert_global_json_error(
    home: &std::path::Path,
    args: &[&str],
    label: &str,
) -> Result<(), String> {
    let out = run_global_configure(home, args)?;
    if out.status.code() != Some(2) || !out.stderr.is_empty() {
        return Err(format!(
            "{label}: expected exit 2 empty stderr, got {:?} stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let val: serde_json::Value =
        serde_json::from_slice(&out.stdout).map_err(|e| format!("{label}: {e}"))?;
    if val["status"] != "error" || val["exit_code"] != 2 {
        return Err(format!("{label}: bad error envelope: {val}"));
    }
    Ok(())
}

fn setup_global_plugin(home: &std::path::Path, with_manifest: bool) -> Result<(), String> {
    let dir = home.join(".gemini/config/plugins/quality-gate");
    fs::create_dir_all(&dir).map_err(|err| format!("create_dir_all failed: {err}"))?;
    if with_manifest {
        fs::write(dir.join("plugin.json"), r#"{"name":"quality-gate"}"#)
            .map_err(|err| format!("write failed: {err}"))?;
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn configure_global_writes_config_and_syncs_agy_hooks() -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt as _;
    let home = TempDir::new("configure-global")?;
    setup_global_plugin(home.path(), true)?;
    let out = run_global_configure(
        home.path(),
        &[
            "configure",
            "--global",
            "--perimeter",
            "agent-configs",
            "--json",
        ],
    )?;
    let val = parse_ok_json(&out, "agent-configs")?;
    assert_eq!(val["status"], "ok");
    assert_eq!(val["exit_code"], 0);
    assert_eq!(val["scope"], "global");
    assert_eq!(val["perimeter"], "agent-configs");
    assert_eq!(val["proof_of_done"], serde_json::Value::Null);
    let cfg_path = home.path().join(".config/agent-quality-gate/config.json");
    let hooks_path = home
        .path()
        .join(".gemini/config/plugins/quality-gate/hooks.json");
    let updated = val["updated"].as_array().ok_or("missing updated array")?;
    assert!(
        updated
            .iter()
            .any(|v| v == cfg_path.to_string_lossy().as_ref())
    );
    assert!(
        updated
            .iter()
            .any(|v| v == hooks_path.to_string_lossy().as_ref())
    );
    let raw_cfg = fs::read_to_string(&cfg_path).map_err(|e| e.to_string())?;
    let cfg: serde_json::Value = serde_json::from_str(&raw_cfg).map_err(|e| e.to_string())?;
    assert_eq!(
        cfg,
        serde_json::json!({"schema_version":1,"global_perimeter":"agent-configs"})
    );
    let mode = fs::metadata(&cfg_path)
        .map_err(|e| e.to_string())?
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    assert!(!home.path().join("xdg-should-be-ignored").exists());
    let hooks: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&hooks_path).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    assert_eq!(
        hooks["quality-gate-global"]["PreToolUse"][0]["hooks"][0]["command"],
        "./run-hook.sh --client agy --scope global"
    );
    assert_eq!(
        hooks["quality-gate-global"]["PreToolUse"][0]["hooks"][0]["timeout"],
        15
    );
    assert_global_switch_sequence(home.path(), &hooks_path)
}

fn assert_global_switch_sequence(
    home: &std::path::Path,
    hooks_path: &std::path::Path,
) -> Result<(), String> {
    let sync = run_global_configure(home, &["configure", "--global", "--sync", "--json"])?;
    assert_eq!(
        parse_ok_json(&sync, "sync agent-configs")?["perimeter"],
        "agent-configs"
    );
    let strict = run_global_configure(
        home,
        &[
            "configure",
            "--global",
            "--perimeter",
            "strict-home",
            "--json",
        ],
    )?;
    assert_eq!(
        parse_ok_json(&strict, "strict-home")?["perimeter"],
        "strict-home"
    );
    assert!(hooks_path.exists());
    let off = run_global_configure(
        home,
        &["configure", "--global", "--perimeter", "off", "--json"],
    )?;
    let off_val = parse_ok_json(&off, "off")?;
    assert_eq!(off_val["perimeter"], "off");
    assert!(!hooks_path.exists());
    assert!(
        off_val["removed"]
            .as_array()
            .is_some_and(|a| a.iter().any(|v| v == hooks_path.to_string_lossy().as_ref()))
    );
    let sync_off = run_global_configure(home, &["configure", "--global", "--sync", "--json"])?;
    assert_eq!(parse_ok_json(&sync_off, "sync off")?["perimeter"], "off");
    Ok(())
}

#[test]
fn configure_global_without_plugin_warns_and_does_not_create_plugin_dir() -> Result<(), String> {
    let home = TempDir::new("configure-no-plugin")?;
    let out = run_global_configure(
        home.path(),
        &[
            "configure",
            "--global",
            "--perimeter",
            "strict-home",
            "--json",
        ],
    )?;
    let val = parse_ok_json(&out, "no plugin")?;
    assert_eq!(val["perimeter"], "strict-home");
    assert!(
        val["warnings"].as_array().is_some_and(|a| !a.is_empty()),
        "expected warning without AGY plugin: {val}"
    );
    assert!(
        !home
            .path()
            .join(".gemini/config/plugins/quality-gate")
            .exists(),
        "must not create half-empty AGY plugin directory"
    );
    let out2 = run_global_configure(
        home.path(),
        &[
            "configure",
            "--global",
            "--perimeter",
            "agent-configs",
            "--json",
        ],
    )?;
    parse_ok_json(&out2, "no plugin again")?;
    assert!(
        !home
            .path()
            .join(".gemini/config/plugins/quality-gate")
            .exists()
    );
    Ok(())
}

#[test]
fn configure_global_sync_missing_config_means_off_and_removes_hooks() -> Result<(), String> {
    let home = TempDir::new("configure-sync-missing")?;
    setup_global_plugin(home.path(), true)?;
    let hooks_path = home
        .path()
        .join(".gemini/config/plugins/quality-gate/hooks.json");
    fs::write(&hooks_path, "{}\n").map_err(|e| e.to_string())?;
    let out = run_global_configure(home.path(), &["configure", "--global", "--sync", "--json"])?;
    let val = parse_ok_json(&out, "sync missing config")?;
    assert_eq!(val["perimeter"], "off");
    assert!(!hooks_path.exists());
    assert!(
        val["removed"]
            .as_array()
            .is_some_and(|a| a.iter().any(|v| v == hooks_path.to_string_lossy().as_ref()))
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn configure_global_rejects_symlinks_fifo_hardlink_and_broken_json() -> Result<(), String> {
    use std::os::unix::fs::symlink;
    let home = TempDir::new("configure-global-bad")?;
    setup_global_plugin(home.path(), true)?;
    let cfg_dir = home.path().join(".config/agent-quality-gate");
    fs::create_dir_all(&cfg_dir).map_err(|e| e.to_string())?;
    let config_path = cfg_dir.join("config.json");
    let hooks_path = home
        .path()
        .join(".gemini/config/plugins/quality-gate/hooks.json");
    let external = home.path().join("external");
    fs::write(
        &external,
        r#"{"schema_version":1,"global_perimeter":"agent-configs"}"#,
    )
    .map_err(|e| e.to_string())?;
    let run_bad = |label: &str| -> Result<(), String> {
        let out =
            run_global_configure(home.path(), &["configure", "--global", "--sync", "--json"])?;
        if out.status.code() != Some(2) || !out.stderr.is_empty() {
            return Err(format!(
                "{label}: expected exit 2 empty stderr, got {:?} stderr={}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        let val: serde_json::Value =
            serde_json::from_slice(&out.stdout).map_err(|e| format!("{label}: {e}"))?;
        if val["status"] != "error" || val["exit_code"] != 2 {
            return Err(format!("{label}: bad error envelope: {val}"));
        }
        Ok(())
    };
    // Symlink config.json
    symlink(&external, &config_path).map_err(|e| e.to_string())?;
    fs::write(&hooks_path, "{}\n").map_err(|e| e.to_string())?;
    run_bad("symlink config.json")?;
    assert!(hooks_path.exists(), "hooks must not change on failure");
    fs::remove_file(&config_path).map_err(|e| e.to_string())?;
    // Broken JSON
    fs::write(&config_path, "{broken").map_err(|e| e.to_string())?;
    run_bad("broken JSON")?;
    assert!(hooks_path.exists());
    fs::remove_file(&config_path).map_err(|e| e.to_string())?;
    // Hardlink config.json
    fs::hard_link(&external, &config_path).map_err(|e| e.to_string())?;
    run_bad("hardlink config.json")?;
    assert!(hooks_path.exists());
    fs::remove_file(&config_path).map_err(|e| e.to_string())?;
    // FIFO config.json
    let status = std::process::Command::new("mkfifo")
        .arg(&config_path)
        .status()
        .map_err(|e| e.to_string())?;
    assert!(status.success());
    run_bad("FIFO config.json")?;
    fs::remove_file(&config_path).map_err(|e| e.to_string())?;
    // Symlink hooks.json
    fs::write(
        &config_path,
        r#"{"schema_version":1,"global_perimeter":"agent-configs"}"#,
    )
    .map_err(|e| e.to_string())?;
    fs::remove_file(&hooks_path).map_err(|e| e.to_string())?;
    symlink(&external, &hooks_path).map_err(|e| e.to_string())?;
    run_bad("symlink hooks.json")?;
    // Symlink plugin dir
    fs::remove_file(&hooks_path).map_err(|e| e.to_string())?;
    let plugin_dir = home.path().join(".gemini/config/plugins/quality-gate");
    fs::remove_dir_all(&plugin_dir).map_err(|e| e.to_string())?;
    symlink(home.path(), &plugin_dir).map_err(|e| e.to_string())?;
    run_bad("symlink plugin dir")?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn configure_global_rejects_symlinked_config_ancestors() -> Result<(), String> {
    use std::os::unix::fs::symlink;
    let target = TempDir::new("configure-global-link-target")?;
    let real_cfg_dir = target.path().join("real-config/agent-quality-gate");
    fs::create_dir_all(&real_cfg_dir).map_err(|e| e.to_string())?;
    fs::write(
        real_cfg_dir.join("config.json"),
        r#"{"schema_version":1,"global_perimeter":"agent-configs"}"#,
    )
    .map_err(|e| e.to_string())?;
    let home1 = TempDir::new("configure-global-link-dotconfig")?;
    setup_global_plugin(home1.path(), true)?;
    let hooks1 = home1
        .path()
        .join(".gemini/config/plugins/quality-gate/hooks.json");
    fs::write(&hooks1, "{}\n").map_err(|e| e.to_string())?;
    symlink(
        target.path().join("real-config"),
        home1.path().join(".config"),
    )
    .map_err(|e| e.to_string())?;
    assert_global_json_error(
        home1.path(),
        &["configure", "--global", "--sync", "--json"],
        "symlink .config",
    )?;
    assert_eq!(
        fs::read_to_string(&hooks1).map_err(|e| e.to_string())?,
        "{}\n"
    );
    let home2 = TempDir::new("configure-global-link-app")?;
    setup_global_plugin(home2.path(), true)?;
    let hooks2 = home2
        .path()
        .join(".gemini/config/plugins/quality-gate/hooks.json");
    fs::write(&hooks2, "{}\n").map_err(|e| e.to_string())?;
    fs::create_dir_all(home2.path().join(".config")).map_err(|e| e.to_string())?;
    symlink(
        target.path().join("real-config/agent-quality-gate"),
        home2.path().join(".config/agent-quality-gate"),
    )
    .map_err(|e| e.to_string())?;
    assert_global_json_error(
        home2.path(),
        &["configure", "--global", "--sync", "--json"],
        "symlink .config/agent-quality-gate",
    )?;
    assert_eq!(
        fs::read_to_string(&hooks2).map_err(|e| e.to_string())?,
        "{}\n"
    );
    Ok(())
}

fn executor_env(unlock: Option<&str>) -> GuardEnv {
    GuardEnv {
        llm_loop_run: Some("1".to_owned()),
        llm_loop_role: Some("executor".to_owned()),
        llm_loop_turn: Some("turn-1".to_owned()),
        llm_loop_unlock: unlock.map(str::to_owned),
        ..GuardEnv::default()
    }
}

fn repo_engine_with_env(env: &GuardEnv) -> Result<PolicyEngine, PolicyError> {
    let json = minimal_config_json(Some("interactive"));
    PolicyEngine::from_project_json(Some(&json), env)
        .and_then(PolicyEngine::with_session_unlocks_from_env)
}

fn repo_engine_with_unlock(unlock: Option<&str>) -> Result<PolicyEngine, PolicyError> {
    let env = executor_env(unlock);
    repo_engine_with_env(&env)
}

fn unlock_json(entries: &[&str]) -> Result<String, String> {
    serde_json::to_string(entries).map_err(|err| err.to_string())
}

#[test]
fn session_unlocks_activate_for_repo_executor_with_valid_patterns() -> Result<(), String> {
    let env = GuardEnv {
        llm_loop_run: Some("true".to_owned()),
        llm_loop_role: Some("executor".to_owned()),
        llm_loop_turn: Some("turn-1".to_owned()),
        llm_loop_unlock: Some(
            r#"["Makefile","./scripts/install.sh","skills/","plugins/**",".agents/**","././deep\\file.txt"]"#
                .to_owned(),
        ),
        ..GuardEnv::default()
    };
    let engine = repo_engine_with_env(&env).map_err(|e| e.to_string())?;
    assert!(engine.is_session_unlocks_active());
    assert!(engine.is_level2_path_unlocked("Makefile"));
    assert!(engine.is_level2_path_unlocked("makefile"));
    assert!(engine.is_level2_path_unlocked("MAKEFILE"));
    assert!(!engine.is_level2_path_unlocked("sub/Makefile"));
    assert!(engine.is_level2_path_unlocked("scripts/install.sh"));
    assert!(engine.is_level2_path_unlocked("./scripts/install.sh"));
    assert!(engine.is_level2_path_unlocked("scripts\\install.sh"));
    assert!(engine.is_level2_path_unlocked("skills/a.md"));
    assert!(engine.is_level2_path_unlocked("skills/deep/b.md"));
    assert!(!engine.is_level2_path_unlocked("skills2/a.md"));
    assert!(engine.is_level2_subtree_unlocked("skills"));
    assert!(engine.is_level2_subtree_unlocked("SKILLS/Sub"));
    assert!(!engine.is_level2_subtree_unlocked("skills2"));
    assert!(engine.is_level2_path_unlocked("plugins/quality-gate/skills/a.md"));
    assert!(engine.is_level2_path_unlocked(".agents/skills/foo/SKILL.md"));
    assert!(engine.is_level2_subtree_unlocked(".agents"));
    assert!(engine.is_level2_path_unlocked("deep/file.txt"));
    assert!(engine.is_level2_path_unlocked("deep\\file.txt"));
    assert!(engine.is_level2_path_unlocked("./deep/file.txt"));
    assert!(!engine.is_level2_subtree_unlocked("Makefile"));

    let empty = repo_engine_with_unlock(Some("[]")).map_err(|e| e.to_string())?;
    assert!(!empty.is_session_unlocks_active());
    assert!(!empty.is_level2_path_unlocked("Makefile"));

    let absent = repo_engine_with_unlock(None).map_err(|e| e.to_string())?;
    assert!(!absent.is_session_unlocks_active());
    Ok(())
}

#[test]
fn session_unlocks_accept_structural_literal_patterns_and_tier1_overlap() -> Result<(), String> {
    for pattern in [
        "Makefile",
        "skills/**",
        "*.mk",
        ".github/workflows/**",
        ".cargo/config.toml",
        ".agents/**",
        "plugins/**",
        "dir/",
    ] {
        let raw = unlock_json(&[pattern])?;
        let engine = repo_engine_with_unlock(Some(&raw)).map_err(|e| e.to_string())?;
        assert!(
            engine.is_session_unlocks_active(),
            "pattern '{pattern}' should activate session unlocks"
        );
    }

    let star_engine =
        repo_engine_with_unlock(Some(&unlock_json(&["*.mk"])?)).map_err(|e| e.to_string())?;
    assert!(star_engine.is_level2_path_unlocked("Build.MK"));
    assert!(!star_engine.is_level2_path_unlocked("sub/Build.MK"));
    Ok(())
}

#[test]
fn session_unlocks_inactive_outside_executor_turn() -> Result<(), String> {
    let valid_unlock = unlock_json(&["Makefile"])?;

    for role in [
        Some("reviewer"),
        Some("epic"),
        Some("EXECUTOR"),
        Some(""),
        None,
    ] {
        let env = GuardEnv {
            llm_loop_role: role.map(str::to_owned),
            ..executor_env(Some(&valid_unlock))
        };
        let engine = repo_engine_with_env(&env).map_err(|e| e.to_string())?;
        assert!(
            !engine.is_session_unlocks_active(),
            "role {role:?} must not activate session unlocks"
        );
    }

    for run in [None, Some("0"), Some(""), Some("false")] {
        let env = GuardEnv {
            llm_loop_run: run.map(str::to_owned),
            ..executor_env(Some(&valid_unlock))
        };
        let engine = repo_engine_with_env(&env).map_err(|e| e.to_string())?;
        assert!(
            !engine.is_session_unlocks_active(),
            "run {run:?} must not activate session unlocks"
        );
    }

    for turn in [None, Some(""), Some("   ")] {
        let env = GuardEnv {
            llm_loop_turn: turn.map(str::to_owned),
            ..executor_env(Some(&valid_unlock))
        };
        let engine = repo_engine_with_env(&env).map_err(|e| e.to_string())?;
        assert!(
            !engine.is_session_unlocks_active(),
            "turn {turn:?} must not activate session unlocks"
        );
    }
    Ok(())
}

#[test]
fn session_unlocks_inactive_in_base_constructors_and_global_scope() -> Result<(), String> {
    let valid_unlock = unlock_json(&["Makefile"])?;
    let executor = executor_env(Some(&valid_unlock));
    let baseline = PolicyEngine::baseline(&executor).map_err(|e| e.to_string())?;
    assert!(!baseline.is_session_unlocks_active());
    let baseline_opt = baseline
        .with_session_unlocks_from_env()
        .map_err(|e| e.to_string())?;
    assert!(!baseline_opt.is_session_unlocks_active());

    let strict_repo = PolicyEngine::strict_repo_baseline(&executor).map_err(|e| e.to_string())?;
    assert!(!strict_repo.is_session_unlocks_active());

    let interactive_json = minimal_config_json(Some("interactive"));
    let from_json = PolicyEngine::from_project_json(Some(&interactive_json), &executor)
        .map_err(|e| e.to_string())?;
    assert!(!from_json.is_session_unlocks_active());

    let repo_dir = TempDir::new("unlock-base-repo")?;
    fs::write(
        repo_dir.path().join(".quality-gate.json"),
        &interactive_json,
    )
    .map_err(|e| e.to_string())?;
    let loaded =
        PolicyEngine::load(Scope::Repo, repo_dir.path(), &executor).map_err(|e| e.to_string())?;
    assert!(!loaded.is_session_unlocks_active());

    let home = TempDir::new("unlock-global-home")?;
    write_machine_config(
        home.path(),
        r#"{"schema_version":1,"global_perimeter":"agent-configs"}"#,
    )?;
    let global_env = GuardEnv {
        state_home: Some(home.path().to_path_buf()),
        home_dirs: vec![home.path().to_path_buf()],
        ..executor
    };
    let global_dir = TempDir::new("unlock-global-repo")?;
    let loaded_global = PolicyEngine::load(Scope::Global, global_dir.path(), &global_env)
        .and_then(PolicyEngine::with_session_unlocks_from_env)
        .map_err(|e| e.to_string())?;
    assert!(!loaded_global.is_session_unlocks_active());
    assert!(!loaded_global.is_level2_path_unlocked("Makefile"));
    Ok(())
}

#[test]
fn session_unlocks_fail_closed_on_invalid_utf8_and_turn() {
    let base = executor_env(Some(r#"["Makefile"]"#));

    let bad_utf8_fields: [(&str, GuardEnv); 4] = [
        (
            "LLM_LOOP_RUN",
            GuardEnv {
                llm_loop_run: Some("\u{FFFD}".to_owned()),
                ..base.clone()
            },
        ),
        (
            "LLM_LOOP_ROLE",
            GuardEnv {
                llm_loop_role: Some("executor\u{FFFD}".to_owned()),
                ..base.clone()
            },
        ),
        (
            "LLM_LOOP_TURN",
            GuardEnv {
                llm_loop_turn: Some("turn\u{FFFD}".to_owned()),
                ..base.clone()
            },
        ),
        (
            "LLM_LOOP_UNLOCK",
            GuardEnv {
                llm_loop_unlock: Some("[\"Makefile\u{FFFD}\"]".to_owned()),
                ..base.clone()
            },
        ),
    ];
    for (label, env) in bad_utf8_fields {
        assert_denied(
            repo_engine_with_env(&env),
            &format!("invalid UTF-8 in {label}"),
        );
    }
    let reviewer_broken = GuardEnv {
        llm_loop_role: Some("reviewer".to_owned()),
        llm_loop_unlock: Some("\u{FFFD}".to_owned()),
        ..base.clone()
    };
    assert_denied(
        repo_engine_with_env(&reviewer_broken),
        "invalid UTF-8 even outside executor",
    );

    let bad_turns = [
        "a".repeat(257),
        "\n".to_owned(),
        "\t".to_owned(),
        "a\nb".to_owned(),
        " ".repeat(300),
    ];
    for turn in bad_turns {
        let env = GuardEnv {
            llm_loop_turn: Some(turn.clone()),
            ..base.clone()
        };
        assert_denied(
            repo_engine_with_env(&env),
            &format!("invalid LLM_LOOP_TURN {turn:?}"),
        );
    }
}

#[test]
fn session_unlocks_fail_closed_on_bad_unlock_json_and_limits() -> Result<(), String> {
    for raw in ["", "not json", "{}", "\"Makefile\"", "[1]", "null"] {
        let env = executor_env(Some(raw));
        assert_denied(
            repo_engine_with_env(&env),
            &format!("invalid LLM_LOOP_UNLOCK={raw:?}"),
        );
    }
    let no_turn_bad = GuardEnv {
        llm_loop_turn: None,
        ..executor_env(Some("{bad"))
    };
    assert_denied(
        repo_engine_with_env(&no_turn_bad),
        "invalid LLM_LOOP_UNLOCK with missing turn on executor",
    );

    let too_big = format!("[\"{}\"]", "a".repeat(16 * 1024));
    assert_denied(
        repo_engine_with_unlock(Some(&too_big)),
        "LLM_LOOP_UNLOCK > 16 KiB",
    );
    let entries = vec!["Makefile"; 129];
    let too_many = unlock_json(&entries)?;
    assert_denied(
        repo_engine_with_unlock(Some(&too_many)),
        "LLM_LOOP_UNLOCK > 128 entries",
    );
    let long_entry = "a".repeat(513);
    let too_long = unlock_json(&[long_entry.as_str()])?;
    assert_denied(
        repo_engine_with_unlock(Some(&too_long)),
        "LLM_LOOP_UNLOCK entry > 512 bytes",
    );
    Ok(())
}

#[test]
fn session_unlocks_fail_closed_on_bad_entries_and_overbroad_patterns() -> Result<(), String> {
    let bad_entries = [
        "/etc/passwd",
        "C:\\foo",
        "c:/foo",
        "D:foo",
        "//server/share",
        "~",
        "~/Makefile",
        "~user/Makefile",
        "..",
        "../Makefile",
        "a/../Makefile",
        "a//b",
        "a/{b,c}",
        " Makefile",
        "Makefile ",
        "Makefile\t",
        ".",
        "./",
        "a/./b",
        "a\nb",
        "a\rb",
        "a\0b",
    ];
    for bad in bad_entries {
        let raw = unlock_json(&[bad])?;
        assert_denied(
            repo_engine_with_unlock(Some(&raw)),
            &format!("invalid LLM_LOOP_UNLOCK entry {bad:?}"),
        );
    }

    let bad_patterns = [
        "**/[[:print:]a]*",
        "[[:graph:]a]*/**",
        "*",
        "**",
        "**/*",
        "*/*",
        "*/**",
        "**/**",
        "?",
        "?*",
        "[!z]/**",
        "[a-z]*/**",
        "[!]a]*/**",
        "[^]a]*/**",
        ".*",
        "**/.*",
        "*.*",
        "**/*.*",
        "*/",
    ];
    for bad in bad_patterns {
        let raw = unlock_json(&[bad])?;
        assert_denied(
            repo_engine_with_unlock(Some(&raw)),
            &format!("overbroad LLM_LOOP_UNLOCK pattern {bad:?}"),
        );
    }
    Ok(())
}
