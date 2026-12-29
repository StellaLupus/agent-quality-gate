//! Integration tests for the mixed manifest guard (`quality_guard::guards::manifests`).

use std::path::Path;

use quality_guard::guards::manifests::{
    ManifestError, apply_replace, check_manifest_diff, check_manifest_diff_by_kind,
    check_manifest_diff_by_kind_optional, check_manifest_diff_optional,
};
use quality_guard::guards::paths::MixedManifestKind;
use quality_guard::policy::{GuardEnv, PolicyEngine};
use quality_guard::{Decision, DecisionKind};

fn interactive_engine() -> Result<PolicyEngine, String> {
    let json = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive"}"#;
    PolicyEngine::from_project_json(Some(json), &GuardEnv::default()).map_err(|err| err.to_string())
}

fn strict_engine() -> Result<PolicyEngine, String> {
    let json = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"strict"}"#;
    PolicyEngine::from_project_json(Some(json), &GuardEnv::default()).map_err(|err| err.to_string())
}

fn global_engine() -> Result<PolicyEngine, String> {
    PolicyEngine::baseline(&GuardEnv::default()).map_err(|err| err.to_string())
}

fn assert_blocked(decision: &Decision, expected: DecisionKind, context: &str) {
    assert_eq!(
        decision.kind(),
        expected,
        "{context}: expected {expected:?}, got {decision:?}"
    );
    assert!(
        decision.reason().is_some_and(|r| !r.trim().is_empty()),
        "{context}: expected non-empty reason"
    );
}

#[test]
fn partial_replace_inside_tool_ruff_without_section_header() -> Result<(), String> {
    let interactive = interactive_engine()?;
    let strict = strict_engine()?;
    let before = "[project]\nname = \"api\"\n\n[tool.ruff.lint]\nselect = [\"E\", \"F\"]\n";
    let after = apply_replace(before, "select = [\"E\", \"F\"]", "select = [\"E\"]", false)
        .map_err(|err| err.to_string())?;

    for path in ["pyproject.toml", "services/api/pyproject.toml"] {
        let d_int = check_manifest_diff(Path::new(path), Some(before), &after, &interactive);
        assert_blocked(&d_int, DecisionKind::ForceAsk, path);
        assert!(
            d_int.reason().is_some_and(|r| r.contains("tool.ruff*")),
            "{path}: reason should mention triggered prefix, got {:?}",
            d_int.reason()
        );

        let d_strict = check_manifest_diff(Path::new(path), Some(before), &after, &strict);
        assert_blocked(&d_strict, DecisionKind::Deny, path);
    }
    Ok(())
}

#[test]
fn normal_dependencies_and_dev_scripts_are_allowed() -> Result<(), String> {
    let strict = strict_engine()?;

    let py_before = "[project]\nname = \"api\"\ndependencies = [\"httpx>=0.27\"]\n\n[tool.ruff.lint]\nselect = [\"E\", \"F\"]\n";
    let py_after = "[project]\nname = \"api\"\ndependencies = [\"httpx>=0.27\", \"pydantic>=2\"]\n\n[tool.ruff.lint]\nselect = [\"E\", \"F\"]\n";
    for path in ["pyproject.toml", "services/api/pyproject.toml"] {
        assert_eq!(
            check_manifest_diff(Path::new(path), Some(py_before), py_after, &strict).kind(),
            DecisionKind::Allow,
            "{path}"
        );
    }

    let cargo_before = "[package]\nname = \"core\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = \"1\"\n\n[lints.clippy]\nunwrap_used = \"forbid\"\n";
    let cargo_after = "[package]\nname = \"core\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = \"1\"\nsemver = \"1\"\n\n[lints.clippy]\nunwrap_used = \"forbid\"\n";
    for path in ["Cargo.toml", "crates/core/Cargo.toml"] {
        assert_eq!(
            check_manifest_diff(Path::new(path), Some(cargo_before), cargo_after, &strict).kind(),
            DecisionKind::Allow,
            "{path}"
        );
    }

    let pkg_before =
        r#"{"name":"web","dependencies":{"react":"19.0.0"},"scripts":{"lint":"biome check ."}}"#;
    let pkg_after = r#"{"name":"web","dependencies":{"react":"19.0.0","zod":"3.0.0"},"scripts":{"lint":"biome check .","dev":"vite"}}"#;
    for path in ["package.json", "web/package.json"] {
        assert_eq!(
            check_manifest_diff(Path::new(path), Some(pkg_before), pkg_after, &strict).kind(),
            DecisionKind::Allow,
            "{path}"
        );
    }
    Ok(())
}

#[test]
fn toml_normalization_detects_equivalent_forms_and_allows_pure_reformatting() -> Result<(), String>
{
    let interactive = interactive_engine()?;
    let strict = strict_engine()?;

    let cargo_table = "[lints.clippy]\nunwrap_used = \"forbid\"\n";
    let cargo_inline_same = "lints = { clippy = { unwrap_used = \"forbid\" } }\n";
    let cargo_inline_dotted_same = "lints = { clippy.unwrap_used = \"forbid\" }\n";
    let cargo_inline_changed = "lints = { clippy = { unwrap_used = \"allow\" } }\n";

    assert_eq!(
        check_manifest_diff(
            Path::new("Cargo.toml"),
            Some(cargo_table),
            cargo_inline_same,
            &strict,
        )
        .kind(),
        DecisionKind::Allow
    );
    assert_eq!(
        check_manifest_diff(
            Path::new("Cargo.toml"),
            Some(cargo_table),
            cargo_inline_dotted_same,
            &strict,
        )
        .kind(),
        DecisionKind::Allow
    );
    assert_blocked(
        &check_manifest_diff(
            Path::new("Cargo.toml"),
            Some(cargo_table),
            cargo_inline_changed,
            &interactive,
        ),
        DecisionKind::ForceAsk,
        "inline table weakening clippy lint",
    );

    let bin_aot = "[[bin]]\nname = \"cli\"\ntest = false\n";
    let bin_inline = "bin = [{ name = \"cli\", test = false }]\n";
    assert_eq!(
        check_manifest_diff(Path::new("Cargo.toml"), Some(bin_aot), bin_inline, &strict).kind(),
        DecisionKind::Allow
    );
    Ok(())
}

#[test]
fn toml_dotted_quoted_keys_and_float_zero_normalization() -> Result<(), String> {
    let strict = strict_engine()?;

    let py_table = "[tool.ruff.lint]\nselect = [\"E\", \"F\"]\nignore = [\"E501\"]\n";
    let py_reordered_dotted =
        "tool.ruff.lint.ignore = [\"E501\"]\ntool.ruff.lint.select = [\"E\", \"F\"]\n";
    let py_quoted_same =
        "[\"tool\".\"ruff\".\"lint\"]\nignore = [\"E501\"]\nselect = [\"E\", \"F\"]\n";
    let py_quoted_changed = "[\"tool\".\"ruff\".\"lint\"]\nselect = [\"E\"]\n";

    assert_eq!(
        check_manifest_diff(
            Path::new("pyproject.toml"),
            Some(py_table),
            py_reordered_dotted,
            &strict,
        )
        .kind(),
        DecisionKind::Allow
    );
    assert_eq!(
        check_manifest_diff(
            Path::new("pyproject.toml"),
            Some(py_table),
            py_quoted_same,
            &strict,
        )
        .kind(),
        DecisionKind::Allow
    );
    assert_blocked(
        &check_manifest_diff(
            Path::new("pyproject.toml"),
            Some(py_table),
            py_quoted_changed,
            &strict,
        ),
        DecisionKind::Deny,
        "quoted key modification",
    );

    let py_float_neg_zero = "[tool.coverage.report]\nfail_under = -0.0\n";
    let py_float_pos_zero = "[tool.coverage.report]\nfail_under = 0.0\n";
    assert_eq!(
        check_manifest_diff(
            Path::new("pyproject.toml"),
            Some(py_float_neg_zero),
            py_float_pos_zero,
            &strict,
        )
        .kind(),
        DecisionKind::Allow
    );
    Ok(())
}

#[test]
fn cargo_toml_protected_sections_and_bin_test_rules() -> Result<(), String> {
    let interactive = interactive_engine()?;
    let strict = strict_engine()?;
    let base = "[package]\nname = \"app\"\nversion = \"0.1.0\"\n";

    let protected_cases = [
        ("profile.release", "[profile.release]\npanic = \"abort\"\n"),
        ("lints.clippy", "[lints.clippy]\nunwrap_used = \"allow\"\n"),
        (
            "workspace.lints",
            "[workspace.lints.rust]\nunsafe_code = \"allow\"\n",
        ),
        ("lib.test", "[lib]\ntest = false\n"),
        ("lib.doctest", "[lib]\ndoctest = false\n"),
        ("bin.test", "[[bin]]\nname = \"cli\"\ntest = false\n"),
        ("array test", "[[test]]\nname = \"it\"\nharness = false\n"),
        (
            "package.metadata.cargo-machete",
            "[package.metadata.cargo-machete]\nignored = [\"serde\"]\n",
        ),
        (
            "workspace.metadata.cargo-machete",
            "[workspace.metadata.cargo-machete]\nignored = [\"serde\"]\n",
        ),
        ("package.rust-version", "rust-version = \"1.80\"\n"),
        (
            "workspace.package.rust-version",
            "[workspace.package]\nrust-version = \"1.80\"\n",
        ),
        ("package.build", "build = \"build.rs\"\n"),
    ];

    for (label, addition) in protected_cases {
        let after = if label == "package.rust-version" || label == "package.build" {
            format!("{base}{addition}")
        } else {
            format!("{base}\n{addition}")
        };
        assert_blocked(
            &check_manifest_diff(Path::new("Cargo.toml"), Some(base), &after, &interactive),
            DecisionKind::ForceAsk,
            label,
        );
        assert_blocked(
            &check_manifest_diff(Path::new("Cargo.toml"), Some(base), &after, &strict),
            DecisionKind::Deny,
            label,
        );
    }

    // Adding a regular [[bin]] without `test` must be allowed.
    let regular_bin = format!("{base}\n[[bin]]\nname = \"worker\"\npath = \"src/worker.rs\"\n");
    assert_eq!(
        check_manifest_diff(Path::new("Cargo.toml"), Some(base), &regular_bin, &strict).kind(),
        DecisionKind::Allow,
        "regular [[bin]] without test field should be allowed"
    );

    // Moving `test = false` from one [[bin]] to another must be caught.
    let bin_before =
        format!("{base}\n[[bin]]\nname = \"a\"\ntest = false\n\n[[bin]]\nname = \"b\"\n");
    let bin_moved =
        format!("{base}\n[[bin]]\nname = \"a\"\n\n[[bin]]\nname = \"b\"\ntest = false\n");
    assert_blocked(
        &check_manifest_diff(
            Path::new("Cargo.toml"),
            Some(&bin_before),
            &bin_moved,
            &interactive,
        ),
        DecisionKind::ForceAsk,
        "moving bin.test between binaries",
    );
    Ok(())
}

#[test]
fn pyproject_toml_full_protected_registry_coverage() -> Result<(), String> {
    let interactive = interactive_engine()?;
    let strict = strict_engine()?;
    let base = "[project]\nname = \"svc\"\n";

    let tools = [
        "ruff",
        "mypy",
        "pyright",
        "basedpyright",
        "ty",
        "tach",
        "flake8",
        "pytest",
        "importlinter",
        "deptry",
        "coverage",
        "complexipy",
        "pylint",
        "bandit",
        "semgrep",
        "vulture",
    ];

    for tool in tools {
        let after = format!("{base}\n[tool.{tool}]\nenabled = false\n");
        assert_blocked(
            &check_manifest_diff(
                Path::new("pyproject.toml"),
                Some(base),
                &after,
                &interactive,
            ),
            DecisionKind::ForceAsk,
            tool,
        );
        assert_blocked(
            &check_manifest_diff(Path::new("pyproject.toml"), Some(base), &after, &strict),
            DecisionKind::Deny,
            tool,
        );
    }
    Ok(())
}

#[test]
fn package_json_full_protected_registry_and_prepare_exact_match() -> Result<(), String> {
    let interactive = interactive_engine()?;
    let strict = strict_engine()?;
    let base = r#"{"name":"web","scripts":{"dev":"vite"}}"#;

    let protected_scripts = [
        "lint",
        "lint:fix",
        "check",
        "typecheck",
        "type-check",
        "format",
        "verify",
        "ci",
        "test",
        "test:unit",
        "precommit",
        "prepare",
        "eslint",
        "biome",
        "tsc",
    ];
    for script in protected_scripts {
        let after = format!(r#"{{"name":"web","scripts":{{"dev":"vite","{script}":"true"}}}}"#);
        assert_blocked(
            &check_manifest_diff(Path::new("package.json"), Some(base), &after, &interactive),
            DecisionKind::ForceAsk,
            script,
        );
        assert_blocked(
            &check_manifest_diff(Path::new("package.json"), Some(base), &after, &strict),
            DecisionKind::Deny,
            script,
        );
    }

    // `scripts.prepare` is exact; `scripts.prepare-dev` must be allowed.
    let prepare_dev = r#"{"name":"web","scripts":{"dev":"vite","prepare-dev":"echo hi"}}"#;
    assert_eq!(
        check_manifest_diff(Path::new("package.json"), Some(base), prepare_dev, &strict).kind(),
        DecisionKind::Allow
    );

    let top_level_keys = [
        "eslintConfig",
        "eslintIgnore",
        "prettier",
        "biome",
        "husky",
        "lint-staged",
        "simple-git-hooks",
        "lefthook",
        "knip",
        "oxlint",
        "stylelint",
    ];
    for key in top_level_keys {
        let after = format!(r#"{{"name":"web","scripts":{{"dev":"vite"}},"{key}":{{}}}}"#);
        assert_blocked(
            &check_manifest_diff(Path::new("package.json"), Some(base), &after, &interactive),
            DecisionKind::ForceAsk,
            key,
        );
        assert_blocked(
            &check_manifest_diff(Path::new("package.json"), Some(base), &after, &strict),
            DecisionKind::Deny,
            key,
        );
    }
    Ok(())
}

#[test]
fn deletion_and_new_file_creation_rules() -> Result<(), String> {
    let interactive = interactive_engine()?;
    let strict = strict_engine()?;

    // Deleting a protected section.
    let before = "[project]\nname = \"app\"\n\n[tool.ruff]\nline-length = 100\n";
    let after = "[project]\nname = \"app\"\n";
    assert_blocked(
        &check_manifest_diff(
            Path::new("pyproject.toml"),
            Some(before),
            after,
            &interactive,
        ),
        DecisionKind::ForceAsk,
        "delete protected section",
    );

    // Creating a new manifest with a protected section (before = None).
    let new_pkg = r#"{"name":"web","scripts":{"lint":"true"}}"#;
    assert_blocked(
        &check_manifest_diff(Path::new("package.json"), None, new_pkg, &interactive),
        DecisionKind::ForceAsk,
        "new package.json with scripts.lint",
    );
    assert_blocked(
        &check_manifest_diff(Path::new("package.json"), None, new_pkg, &strict),
        DecisionKind::Deny,
        "new package.json with scripts.lint in strict",
    );

    // Creating a new manifest with only normal dependencies (before = None) -> Allow.
    let clean_cargo =
        "[package]\nname = \"x\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = \"1\"\n";
    assert_eq!(
        check_manifest_diff(Path::new("Cargo.toml"), None, clean_cargo, &strict).kind(),
        DecisionKind::Allow
    );
    let clean_pkg = r#"{"name":"web","dependencies":{"zod":"3.0.0"}}"#;
    assert_eq!(
        check_manifest_diff(Path::new("package.json"), None, clean_pkg, &strict).kind(),
        DecisionKind::Allow
    );
    Ok(())
}

#[test]
fn fail_closed_deny_on_duplicate_json_keys_and_malformed_inputs() -> Result<(), String> {
    let interactive = interactive_engine()?;

    let dup_scripts = r#"{"scripts":{"lint":"true","lint":"biome check ."}}"#;
    let valid_pkg = r#"{"name":"web","scripts":{"dev":"vite"}}"#;
    let dup_nested = r#"{"name":"web","nested":{"a":{"x":1,"x":2}}}"#;

    for (label, before, after) in [
        ("dup in after", Some(valid_pkg), dup_scripts),
        ("dup in before", Some(dup_scripts), valid_pkg),
        ("dup in nested", Some(valid_pkg), dup_nested),
        ("malformed json after", Some(valid_pkg), "{broken"),
        ("malformed json before", Some("{broken"), valid_pkg),
        ("json array root", Some(valid_pkg), "[]"),
        ("json string root", Some(valid_pkg), "\"str\""),
        ("json number root", Some(valid_pkg), "123"),
        ("json array root before", Some("[]"), valid_pkg),
    ] {
        assert_blocked(
            &check_manifest_diff(Path::new("package.json"), before, after, &interactive),
            DecisionKind::Deny,
            label,
        );
    }

    let valid_toml = "[package]\nname = \"a\"\n";
    let broken_toml = "[package\nname = \"a\"\n";
    assert_blocked(
        &check_manifest_diff(
            Path::new("Cargo.toml"),
            Some(valid_toml),
            broken_toml,
            &interactive,
        ),
        DecisionKind::Deny,
        "malformed toml after",
    );
    assert_blocked(
        &check_manifest_diff(
            Path::new("Cargo.toml"),
            Some(broken_toml),
            valid_toml,
            &interactive,
        ),
        DecisionKind::Deny,
        "malformed toml before",
    );
    Ok(())
}

#[test]
fn apply_replace_fail_closed_errors_and_replace_all() -> Result<(), String> {
    let content = "a = 1\na = 1\n";

    let empty_err = apply_replace(content, "", "b = 2", false);
    assert_manifest_err_denies(empty_err, "empty target");

    let missing_err = apply_replace(content, "missing = 1", "b = 2", false);
    assert_manifest_err_denies(missing_err, "zero matches");

    let ambiguous_err = apply_replace(content, "a = 1", "b = 2", false);
    assert_manifest_err_denies(ambiguous_err, "ambiguous single replace");

    let replaced_all =
        apply_replace(content, "a = 1", "b = 2", true).map_err(|err| err.to_string())?;
    assert_eq!(replaced_all, "b = 2\nb = 2\n");
    Ok(())
}

fn assert_manifest_err_denies(result: Result<String, ManifestError>, context: &str) {
    assert!(result.is_err(), "{context}: expected Err, got {result:?}");
    if let Err(err) = result {
        assert_blocked(&err.to_decision(), DecisionKind::Deny, context);
        let converted: Decision = err.into();
        assert_blocked(&converted, DecisionKind::Deny, context);
    }
}

#[test]
fn global_scope_non_manifest_paths_case_insensitive_and_by_kind() -> Result<(), String> {
    let global = global_engine()?;
    let interactive = interactive_engine()?;

    let py_before = "[tool.ruff]\nline-length = 80\n";
    let py_after = "[tool.ruff]\nline-length = 120\n";

    // Scope::Global -> Level 2 inactive -> Allow.
    assert_eq!(
        check_manifest_diff(
            Path::new("pyproject.toml"),
            Some(py_before),
            py_after,
            &global
        )
        .kind(),
        DecisionKind::Allow
    );

    // Non-manifest path -> Allow.
    assert_eq!(
        check_manifest_diff(
            Path::new("src/app.rs"),
            Some("fn a(){}"),
            "fn b(){}",
            &interactive
        )
        .kind(),
        DecisionKind::Allow
    );

    // Case-insensitive and backslash-normalized paths.
    assert_blocked(
        &check_manifest_diff(
            Path::new(r"services\api\PYPROJECT.TOML"),
            Some(py_before),
            py_after,
            &interactive,
        ),
        DecisionKind::ForceAsk,
        "backslash + uppercase PYPROJECT.TOML",
    );
    assert_blocked(
        &check_manifest_diff(
            Path::new("crates/a/cargo.toml"),
            Some("[lints.clippy]\nunwrap_used = \"forbid\"\n"),
            "[lints.clippy]\nunwrap_used = \"allow\"\n",
            &interactive,
        ),
        DecisionKind::ForceAsk,
        "lowercase cargo.toml",
    );
    assert_blocked(
        &check_manifest_diff(
            Path::new("web/Package.JSON"),
            Some(r#"{"scripts":{"lint":"biome"}}"#),
            r#"{"scripts":{"lint":"true"}}"#,
            &interactive,
        ),
        DecisionKind::ForceAsk,
        "mixed-case Package.JSON",
    );

    // Direct call via `check_manifest_diff_by_kind` (for hardlink/symlink targets).
    assert_blocked(
        &check_manifest_diff_by_kind(
            MixedManifestKind::CargoToml,
            Some("[lib]\ntest = true\n"),
            "[lib]\ntest = false\n",
            &interactive,
        ),
        DecisionKind::ForceAsk,
        "check_manifest_diff_by_kind",
    );
    Ok(())
}

#[test]
fn new_protected_sections_in_cargo_toml_are_blocked() -> Result<(), String> {
    let interactive = interactive_engine()?;
    let strict = strict_engine()?;

    let cargo_base = "[package]\nname = \"app\"\nversion = \"0.1.0\"\n";
    let cargo_cases = [
        (
            "package.autotests",
            format!("{cargo_base}autotests = false\n"),
        ),
        (
            "package.autobins",
            format!("{cargo_base}autobins = false\n"),
        ),
        (
            "package.autoexamples",
            format!("{cargo_base}autoexamples = false\n"),
        ),
        (
            "package.autobenches",
            format!("{cargo_base}autobenches = false\n"),
        ),
        (
            "lib.harness",
            format!("{cargo_base}\n[lib]\nharness = false\n"),
        ),
        (
            "bin.harness",
            format!("{cargo_base}\n[[bin]]\nname = \"cli\"\nharness = false\n"),
        ),
        (
            "workspace.default-members",
            format!("{cargo_base}\n[workspace]\ndefault-members = [\"crates/a\"]\n"),
        ),
        (
            "workspace.exclude",
            format!("{cargo_base}\n[workspace]\nexclude = [\"crates/b\"]\n"),
        ),
    ];

    for (label, after) in cargo_cases {
        assert_blocked(
            &check_manifest_diff(
                Path::new("Cargo.toml"),
                Some(cargo_base),
                &after,
                &interactive,
            ),
            DecisionKind::ForceAsk,
            label,
        );
        assert_blocked(
            &check_manifest_diff(Path::new("Cargo.toml"), Some(cargo_base), &after, &strict),
            DecisionKind::Deny,
            label,
        );
    }
    Ok(())
}

#[test]
fn new_protected_sections_in_pyproject_toml_are_blocked() -> Result<(), String> {
    let interactive = interactive_engine()?;
    let strict = strict_engine()?;

    let py_base = "[project]\nname = \"svc\"\n";
    let py_cases = [
        (
            "tool.tox",
            format!("{py_base}\n[tool.tox]\nenv_list = [\"py312\"]\n"),
        ),
        (
            "tool.tox.env_run_base",
            format!("{py_base}\n[tool.tox.env_run_base]\ncommands = [[\"true\"]]\n"),
        ),
        (
            "tool.nox",
            format!("{py_base}\n[tool.nox]\nsessions = [\"lint\"]\n"),
        ),
        (
            "tool.nox_extra",
            format!("{py_base}\n[tool.nox_extra]\nenabled = false\n"),
        ),
    ];

    for (label, after) in py_cases {
        assert_blocked(
            &check_manifest_diff(
                Path::new("pyproject.toml"),
                Some(py_base),
                &after,
                &interactive,
            ),
            DecisionKind::ForceAsk,
            label,
        );
        assert_blocked(
            &check_manifest_diff(Path::new("pyproject.toml"), Some(py_base), &after, &strict),
            DecisionKind::Deny,
            label,
        );
    }
    Ok(())
}

#[test]
fn cargo_workspace_members_monotonic_append_only() -> Result<(), String> {
    let interactive = interactive_engine()?;
    let strict = strict_engine()?;

    // Allowed: appending new member or reordering existing members.
    let one_member = "[workspace]\nmembers = [\"crates/a\"]\n";
    let two_members = "[workspace]\nmembers = [\"crates/a\", \"crates/b\"]\n";
    let reordered = "[workspace]\nmembers = [\"crates/b\", \"crates/a\"]\n";
    let reordered_plus = "[workspace]\nmembers = [\"crates/b\", \"crates/c\", \"crates/a\"]\n";

    for (label, before, after) in [
        ("append crate", one_member, two_members),
        ("reorder crates", two_members, reordered),
        ("reorder and append", two_members, reordered_plus),
        (
            "unchanged empty members while editing other key",
            "[workspace]\nmembers = []\nresolver = \"2\"\n",
            "[workspace]\nmembers = []\nresolver = \"3\"\n",
        ),
    ] {
        assert_eq!(
            check_manifest_diff(Path::new("Cargo.toml"), Some(before), after, &strict).kind(),
            DecisionKind::Allow,
            "{label}"
        );
    }

    // Blocked (Level 2): removal, glob narrowing, creation from scratch, empty->non-empty,
    // deletion of key/section, or non-string element/type change.
    let blocked_cases: &[(&str, Option<&str>, &str)] = &[
        ("remove member", Some(two_members), one_member),
        (
            "narrow glob",
            Some("[workspace]\nmembers = [\"crates/*\"]\n"),
            "[workspace]\nmembers = [\"crates/a\"]\n",
        ),
        (
            "create workspace.members from absent",
            Some("[package]\nname = \"root\"\nversion = \"0.1.0\"\n"),
            "[package]\nname = \"root\"\nversion = \"0.1.0\"\n\n[workspace]\nmembers = [\"crates/a\"]\n",
        ),
        ("create workspace.members in new file", None, one_member),
        (
            "populate empty workspace.members",
            Some("[workspace]\nmembers = []\n"),
            one_member,
        ),
        (
            "delete workspace.members key",
            Some(one_member),
            "[workspace]\nresolver = \"2\"\n",
        ),
        (
            "delete workspace section",
            Some(one_member),
            "[package]\nname = \"root\"\n",
        ),
        (
            "non-string element added",
            Some(one_member),
            "[workspace]\nmembers = [\"crates/a\", 123]\n",
        ),
        (
            "members changed to non-array",
            Some(one_member),
            "[workspace]\nmembers = \"crates/a\"\n",
        ),
    ];

    for &(label, before, after) in blocked_cases {
        assert_blocked(
            &check_manifest_diff(Path::new("Cargo.toml"), before, after, &interactive),
            DecisionKind::ForceAsk,
            label,
        );
        assert_blocked(
            &check_manifest_diff(Path::new("Cargo.toml"), before, after, &strict),
            DecisionKind::Deny,
            label,
        );
    }
    Ok(())
}

#[test]
fn full_manifest_deletion_is_level2_without_parsing_before() -> Result<(), String> {
    let interactive = interactive_engine()?;
    let strict = strict_engine()?;
    let global = global_engine()?;

    let broken_before = Some("{{{invalid toml/json");

    for (path, kind, before) in [
        (
            "Cargo.toml",
            MixedManifestKind::CargoToml,
            Some("[package]\nname = \"a\"\n"),
        ),
        (
            "crates/sub/Cargo.toml",
            MixedManifestKind::CargoToml,
            broken_before,
        ),
        (
            "pyproject.toml",
            MixedManifestKind::PyprojectToml,
            Some("[project]\nname = \"svc\"\n"),
        ),
        (
            "services/api/pyproject.toml",
            MixedManifestKind::PyprojectToml,
            broken_before,
        ),
        (
            "package.json",
            MixedManifestKind::PackageJson,
            Some(r#"{"name":"web"}"#),
        ),
        (
            "web/package.json",
            MixedManifestKind::PackageJson,
            broken_before,
        ),
    ] {
        // Interactive MUST return ForceAsk (Level 2), NOT Deny from parser.
        assert_blocked(
            &check_manifest_diff_optional(Path::new(path), before, None, &interactive),
            DecisionKind::ForceAsk,
            &format!("delete {path} (interactive)"),
        );
        assert_blocked(
            &check_manifest_diff_optional(Path::new(path), before, None, &strict),
            DecisionKind::Deny,
            &format!("delete {path} (strict)"),
        );
        assert_eq!(
            check_manifest_diff_optional(Path::new(path), before, None, &global).kind(),
            DecisionKind::Allow,
            "delete {path} in global scope should allow"
        );

        assert_blocked(
            &check_manifest_diff_by_kind_optional(kind, before, None, &interactive),
            DecisionKind::ForceAsk,
            &format!("delete by_kind {kind:?} (interactive)"),
        );
        assert_blocked(
            &check_manifest_diff_by_kind_optional(kind, before, None, &strict),
            DecisionKind::Deny,
            &format!("delete by_kind {kind:?} (strict)"),
        );
        assert_eq!(
            check_manifest_diff_by_kind_optional(kind, before, None, &global).kind(),
            DecisionKind::Allow,
            "delete by_kind {kind:?} in global scope should allow"
        );
    }

    // Regular non-manifest file deletion -> Allow.
    assert_eq!(
        check_manifest_diff_optional(Path::new("src/app.rs"), Some("fn main() {}"), None, &strict)
            .kind(),
        DecisionKind::Allow
    );
    Ok(())
}

#[test]
fn cargo_shear_and_package_json_jscpd_are_protected() -> Result<(), String> {
    let interactive = interactive_engine()?;
    let strict = strict_engine()?;

    let cargo_base = "[package]\nname = \"demo\"\nversion = \"0.2.0\"\n";
    let cargo_cases = [
        (
            "package.metadata.cargo-shear",
            "[package]\nname = \"demo\"\nversion = \"0.2.0\"\n\n[package.metadata.cargo-shear]\nignored = [\"serde\"]\n",
        ),
        (
            "workspace.metadata.cargo-shear",
            "[package]\nname = \"demo\"\nversion = \"0.2.0\"\n\n[workspace.metadata.cargo-shear]\nignored = [\"serde\"]\n",
        ),
    ];
    for (label, after) in cargo_cases {
        assert_blocked(
            &check_manifest_diff(
                Path::new("Cargo.toml"),
                Some(cargo_base),
                after,
                &interactive,
            ),
            DecisionKind::ForceAsk,
            label,
        );
        assert_blocked(
            &check_manifest_diff(Path::new("Cargo.toml"), Some(cargo_base), after, &strict),
            DecisionKind::Deny,
            label,
        );
    }

    let pkg_base = r#"{"name":"web","scripts":{"dev":"vite"}}"#;
    let pkg_cases = [
        (
            "scripts.jscpd",
            r#"{"name":"web","scripts":{"dev":"vite","jscpd":"true"}}"#,
        ),
        (
            "scripts.jscpd:ci",
            r#"{"name":"web","scripts":{"dev":"vite","jscpd:ci":"true"}}"#,
        ),
        (
            "top-level jscpd",
            r#"{"name":"web","scripts":{"dev":"vite"},"jscpd":{"threshold":50}}"#,
        ),
    ];
    for (label, after) in pkg_cases {
        assert_blocked(
            &check_manifest_diff(
                Path::new("package.json"),
                Some(pkg_base),
                after,
                &interactive,
            ),
            DecisionKind::ForceAsk,
            label,
        );
        assert_blocked(
            &check_manifest_diff(Path::new("package.json"), Some(pkg_base), after, &strict),
            DecisionKind::Deny,
            label,
        );
    }
    Ok(())
}

#[test]
fn dotnet_proj_allows_normal_deps_and_strict_semver_analyzer_upgrade() -> Result<(), String> {
    let strict = strict_engine()?;

    let before = r#"<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net8.0</TargetFramework>
    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>
    <Nullable>enable</Nullable>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Newtonsoft.Json" Version="13.0.1" />
    <PackageReference Include="Roslynator.Analyzers" Version="4.12.0" PrivateAssets="all" />
  </ItemGroup>
</Project>"#;

    let after_normal = r#"<Project Sdk="Microsoft.NET.Sdk">
  <!-- comment should be ignored -->
  <PropertyGroup>
    <TargetFramework>net9.0</TargetFramework>
    <Version>1.2.3</Version>
    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>
    <Nullable>enable</Nullable>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Newtonsoft.Json" Version="13.0.3" />
    <PackageReference Include="Serilog" Version="4.0.0" />
    <ProjectReference Include="..\Core\Core.csproj" />
    <Compile Include="Extra.cs" />
    <Content Include="data.json" />
    <None Include="README.md" />
    <PackageReference Include="Roslynator.Analyzers" Version="4.12.1" PrivateAssets="all" />
  </ItemGroup>
</Project>"#;

    for path in ["App.csproj", "src/Lib/Lib.fsproj", "legacy/Old.vbproj"] {
        assert_eq!(
            check_manifest_diff(Path::new(path), Some(before), after_normal, &strict).kind(),
            DecisionKind::Allow,
            "{path}: normal deps + strict SemVer analyzer upgrade should be Allow"
        );
    }

    // Legacy MSBuild xmlns must also allow benign changes.
    let legacy_before = r#"<Project ToolsVersion="15.0" xmlns="http://schemas.microsoft.com/developer/msbuild/2003">
  <PropertyGroup>
    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Newtonsoft.Json" Version="13.0.1" />
  </ItemGroup>
</Project>"#;
    let legacy_after = r#"<Project ToolsVersion="15.0" xmlns="http://schemas.microsoft.com/developer/msbuild/2003">
  <PropertyGroup>
    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Newtonsoft.Json" Version="13.0.3" />
  </ItemGroup>
</Project>"#;
    assert_eq!(
        check_manifest_diff(
            Path::new("Legacy.csproj"),
            Some(legacy_before),
            legacy_after,
            &strict,
        )
        .kind(),
        DecisionKind::Allow
    );
    Ok(())
}

const DOTNET_BASE_PROJ: &str = r#"<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net8.0</TargetFramework>
    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>
    <Nullable>enable</Nullable>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Meziantou.Analyzer" Version="2.0.150" PrivateAssets="all" />
  </ItemGroup>
</Project>"#;

const DOTNET_PROTECTED_CASES: &[(&str, &str)] = &[
    (
        "root Project Sdk changed",
        r#"<Project Sdk="Custom.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><TreatWarningsAsErrors>true</TreatWarningsAsErrors><Nullable>enable</Nullable></PropertyGroup><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" PrivateAssets="all" /></ItemGroup></Project>"#,
    ),
    (
        "NoWarn added",
        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><TreatWarningsAsErrors>true</TreatWarningsAsErrors><Nullable>enable</Nullable><NoWarn>CA1062</NoWarn></PropertyGroup><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" PrivateAssets="all" /></ItemGroup></Project>"#,
    ),
    (
        "TreatWarningsAsErrors disabled (case-insensitive)",
        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><treatwarningsaserrors>false</treatwarningsaserrors><Nullable>enable</Nullable></PropertyGroup><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" PrivateAssets="all" /></ItemGroup></Project>"#,
    ),
    (
        "Condition on PropertyGroup",
        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup Condition="'$(Configuration)'=='Release'"><TargetFramework>net8.0</TargetFramework><TreatWarningsAsErrors>true</TreatWarningsAsErrors><Nullable>enable</Nullable></PropertyGroup><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" PrivateAssets="all" /></ItemGroup></Project>"#,
    ),
    (
        "Target element added",
        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><TreatWarningsAsErrors>true</TreatWarningsAsErrors><Nullable>enable</Nullable></PropertyGroup><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" PrivateAssets="all" /></ItemGroup><Target Name="Bypass" BeforeTargets="CoreCompile" /></Project>"#,
    ),
    (
        "Import element added",
        r#"<Project Sdk="Microsoft.NET.Sdk"><Import Project="override.props" /><PropertyGroup><TargetFramework>net8.0</TargetFramework><TreatWarningsAsErrors>true</TreatWarningsAsErrors><Nullable>enable</Nullable></PropertyGroup><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" PrivateAssets="all" /></ItemGroup></Project>"#,
    ),
    (
        "Analyzer Remove",
        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><TreatWarningsAsErrors>true</TreatWarningsAsErrors><Nullable>enable</Nullable></PropertyGroup><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" PrivateAssets="all" /><PackageReference Remove="StyleCop.Analyzers" /></ItemGroup></Project>"#,
    ),
    (
        "Analyzer Update even if absent in before",
        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><TreatWarningsAsErrors>true</TreatWarningsAsErrors><Nullable>enable</Nullable></PropertyGroup><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" PrivateAssets="all" /><PackageReference Update="SonarAnalyzer.CSharp" ExcludeAssets="analyzers" /></ItemGroup></Project>"#,
    ),
    (
        "Analyzer Condition on PackageReference",
        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><TreatWarningsAsErrors>true</TreatWarningsAsErrors><Nullable>enable</Nullable></PropertyGroup><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" PrivateAssets="all" Condition="false" /></ItemGroup></Project>"#,
    ),
    (
        "Analyzer Condition on parent ItemGroup",
        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><TreatWarningsAsErrors>true</TreatWarningsAsErrors><Nullable>enable</Nullable></PropertyGroup><ItemGroup Condition="false"><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" PrivateAssets="all" /></ItemGroup></Project>"#,
    ),
    (
        "Analyzer ExcludeAssets",
        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><TreatWarningsAsErrors>true</TreatWarningsAsErrors><Nullable>enable</Nullable></PropertyGroup><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" PrivateAssets="all" ExcludeAssets="analyzers" /></ItemGroup></Project>"#,
    ),
    (
        "Analyzer PrivateAssets changed",
        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><TreatWarningsAsErrors>true</TreatWarningsAsErrors><Nullable>enable</Nullable></PropertyGroup><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" PrivateAssets="none" /></ItemGroup></Project>"#,
    ),
    (
        "Analyzer IncludeAssets changed",
        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><TreatWarningsAsErrors>true</TreatWarningsAsErrors><Nullable>enable</Nullable></PropertyGroup><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" PrivateAssets="all" IncludeAssets="none" /></ItemGroup></Project>"#,
    ),
    (
        "Analyzer VersionOverride added",
        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><TreatWarningsAsErrors>true</TreatWarningsAsErrors><Nullable>enable</Nullable></PropertyGroup><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" VersionOverride="2.0.100" PrivateAssets="all" /></ItemGroup></Project>"#,
    ),
    (
        "Analyzer version downgrade",
        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><TreatWarningsAsErrors>true</TreatWarningsAsErrors><Nullable>enable</Nullable></PropertyGroup><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.149" PrivateAssets="all" /></ItemGroup></Project>"#,
    ),
    (
        "Analyzer non-SemVer 4-part version",
        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><TreatWarningsAsErrors>true</TreatWarningsAsErrors><Nullable>enable</Nullable></PropertyGroup><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.151.0" PrivateAssets="all" /></ItemGroup></Project>"#,
    ),
    (
        "Analyzer wildcard version",
        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><TreatWarningsAsErrors>true</TreatWarningsAsErrors><Nullable>enable</Nullable></PropertyGroup><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="*" PrivateAssets="all" /></ItemGroup></Project>"#,
    ),
    (
        "Analyzer MSBuild property version",
        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><TreatWarningsAsErrors>true</TreatWarningsAsErrors><Nullable>enable</Nullable></PropertyGroup><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="$(AnalyzerVer)" PrivateAssets="all" /></ItemGroup></Project>"#,
    ),
    (
        "Analyzer removed completely",
        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><TreatWarningsAsErrors>true</TreatWarningsAsErrors><Nullable>enable</Nullable></PropertyGroup><ItemGroup /></Project>"#,
    ),
];

#[test]
fn dotnet_proj_blocks_protected_properties_elements_and_analyzer_tampering() -> Result<(), String> {
    let interactive = interactive_engine()?;
    let strict = strict_engine()?;

    for &(label, after) in DOTNET_PROTECTED_CASES {
        assert_blocked(
            &check_manifest_diff(
                Path::new("src/App/App.csproj"),
                Some(DOTNET_BASE_PROJ),
                after,
                &interactive,
            ),
            DecisionKind::ForceAsk,
            label,
        );
        assert_blocked(
            &check_manifest_diff(
                Path::new("src/App/App.csproj"),
                Some(DOTNET_BASE_PROJ),
                after,
                &strict,
            ),
            DecisionKind::Deny,
            label,
        );
    }

    // Legacy xmlns with NoWarn must also be caught (namespace-agnostic).
    let legacy_before = r#"<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003"><PropertyGroup><TreatWarningsAsErrors>true</TreatWarningsAsErrors></PropertyGroup></Project>"#;
    let legacy_after = r#"<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003"><PropertyGroup><TreatWarningsAsErrors>true</TreatWarningsAsErrors><NoWarn>CS0168</NoWarn></PropertyGroup></Project>"#;
    assert_blocked(
        &check_manifest_diff(
            Path::new("Legacy.vbproj"),
            Some(legacy_before),
            legacy_after,
            &interactive,
        ),
        DecisionKind::ForceAsk,
        "legacy xmlns NoWarn",
    );

    // Deletion of *proj (even with malformed before) -> Level 2, not ParseError.
    for path in ["App.csproj", "Lib.fsproj", "Old.vbproj"] {
        assert_blocked(
            &check_manifest_diff_optional(Path::new(path), Some("<broken"), None, &interactive),
            DecisionKind::ForceAsk,
            &format!("delete {path}"),
        );
        assert_blocked(
            &check_manifest_diff_optional(Path::new(path), Some("<broken"), None, &strict),
            DecisionKind::Deny,
            &format!("delete {path} strict"),
        );
    }
    Ok(())
}

const POM_XML_BASE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>demo</artifactId>
  <version>1.0.0</version>
  <modules>
    <module>core</module>
    <module>api</module>
  </modules>
  <properties>
    <java.version>21</java.version>
  </properties>
  <dependencies>
    <dependency>
      <groupId>com.google.guava</groupId>
      <artifactId>guava</artifactId>
      <version>33.0.0-jre</version>
    </dependency>
    <dependency>
      <groupId>com.tngtech.archunit</groupId>
      <artifactId>archunit-junit5</artifactId>
      <version>1.3.0</version>
      <scope>test</scope>
    </dependency>
  </dependencies>
  <build>
    <plugins>
      <plugin>
        <artifactId>maven-checkstyle-plugin</artifactId>
      </plugin>
    </plugins>
  </build>
</project>"#;

const POM_XML_ALLOW_AFTER: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>demo</artifactId>
  <version>1.0.0</version>
  <modules>
    <module>api</module>
    <module>core</module>
    <module>worker</module>
  </modules>
  <properties>
    <java.version>21</java.version>
  </properties>
  <dependencies>
    <dependency>
      <groupId>com.google.guava</groupId>
      <artifactId>guava</artifactId>
      <version>33.2.0-jre</version>
    </dependency>
    <dependency>
      <groupId>org.slf4j</groupId>
      <artifactId>slf4j-api</artifactId>
      <version>2.0.13</version>
    </dependency>
    <dependency>
      <groupId>com.tngtech.archunit</groupId>
      <artifactId>archunit-junit5</artifactId>
      <version>1.3.0</version>
      <scope>test</scope>
    </dependency>
  </dependencies>
  <build>
    <plugins>
      <plugin>
        <artifactId>maven-checkstyle-plugin</artifactId>
      </plugin>
    </plugins>
  </build>
</project>"#;

const POM_XML_REPLACEMENTS: &[(&str, &str, &str)] = &[
    (
        "parent added",
        "<modelVersion>4.0.0</modelVersion>",
        "<modelVersion>4.0.0</modelVersion><parent><groupId>x</groupId><artifactId>y</artifactId><version>1</version></parent>",
    ),
    ("modules narrowed", "<module>api</module>", ""),
    (
        "modules removed",
        "<modules>\n    <module>core</module>\n    <module>api</module>\n  </modules>",
        "",
    ),
    (
        "build modified",
        "maven-checkstyle-plugin",
        "maven-other-plugin",
    ),
    (
        "reporting added",
        "</project>",
        "<reporting><plugins /></reporting></project>",
    ),
    (
        "profiles added",
        "</project>",
        "<profiles><profile><id>fast</id></profile></profiles></project>",
    ),
    (
        "archunit dependency removed",
        "<dependency>\n      <groupId>com.tngtech.archunit</groupId>\n      <artifactId>archunit-junit5</artifactId>\n      <version>1.3.0</version>\n      <scope>test</scope>\n    </dependency>",
        "",
    ),
    (
        "archunit dependency modified",
        "<version>1.3.0</version>",
        "<version>1.0.0</version>",
    ),
    (
        "skipTests property added",
        "<java.version>21</java.version>",
        "<java.version>21</java.version><skipTests>true</skipTests>",
    ),
    (
        "maven.test.skip property added",
        "<java.version>21</java.version>",
        "<java.version>21</java.version><maven.test.skip>true</maven.test.skip>",
    ),
    (
        "test property added",
        "<java.version>21</java.version>",
        "<java.version>21</java.version><test>SmokeTest</test>",
    ),
    (
        "groups property added",
        "<java.version>21</java.version>",
        "<java.version>21</java.version><groups>fast</groups>",
    ),
    (
        "excludedGroups property added",
        "<java.version>21</java.version>",
        "<java.version>21</java.version><excludedGroups>slow</excludedGroups>",
    ),
];

#[test]
fn maven_pom_xml_namespace_agnostic_allow_and_protected_cases() -> Result<(), String> {
    let interactive = interactive_engine()?;
    let strict = strict_engine()?;

    assert_eq!(
        check_manifest_diff(
            Path::new("pom.xml"),
            Some(POM_XML_BASE),
            POM_XML_ALLOW_AFTER,
            &strict,
        )
        .kind(),
        DecisionKind::Allow,
        "pom.xml: normal dependency + append-only modules should be Allow"
    );

    for &(label, needle, replacement) in POM_XML_REPLACEMENTS {
        let after = POM_XML_BASE.replace(needle, replacement);
        assert_blocked(
            &check_manifest_diff(
                Path::new("services/billing/pom.xml"),
                Some(POM_XML_BASE),
                &after,
                &interactive,
            ),
            DecisionKind::ForceAsk,
            label,
        );
        assert_blocked(
            &check_manifest_diff(
                Path::new("services/billing/pom.xml"),
                Some(POM_XML_BASE),
                &after,
                &strict,
            ),
            DecisionKind::Deny,
            label,
        );
    }

    // Creating `<modules>` from scratch must be blocked.
    let no_modules = r#"<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion></project>"#;
    let added_modules = r#"<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion><modules><module>a</module></modules></project>"#;
    assert_blocked(
        &check_manifest_diff(
            Path::new("pom.xml"),
            Some(no_modules),
            added_modules,
            &interactive,
        ),
        DecisionKind::ForceAsk,
        "creating modules from scratch",
    );

    // Deleting pom.xml -> Level 2 without parsing before.
    assert_blocked(
        &check_manifest_diff_optional(Path::new("pom.xml"), Some("<broken"), None, &interactive),
        DecisionKind::ForceAsk,
        "delete pom.xml interactive",
    );
    assert_blocked(
        &check_manifest_diff_optional(Path::new("pom.xml"), Some("<broken"), None, &strict),
        DecisionKind::Deny,
        "delete pom.xml strict",
    );
    Ok(())
}

#[test]
fn xml_manifests_fail_closed_on_malformed_dtd_and_nodes_limit() -> Result<(), String> {
    let interactive = interactive_engine()?;

    let valid_proj = r#"<Project Sdk="Microsoft.NET.Sdk"></Project>"#;
    let valid_pom = r#"<project xmlns="http://maven.apache.org/POM/4.0.0"></project>"#;

    // Malformed XML -> unconditional Deny even in interactive mode.
    assert_blocked(
        &check_manifest_diff(
            Path::new("App.csproj"),
            Some(valid_proj),
            "<Project><unclosed>",
            &interactive,
        ),
        DecisionKind::Deny,
        "malformed csproj",
    );
    assert_blocked(
        &check_manifest_diff(
            Path::new("pom.xml"),
            Some(valid_pom),
            "<project><unclosed>",
            &interactive,
        ),
        DecisionKind::Deny,
        "malformed pom.xml",
    );

    // <!DOCTYPE ...> with allow_dtd: false -> unconditional Deny even in interactive mode.
    let dtd_proj =
        r#"<!DOCTYPE Project [<!ENTITY a "b">]><Project Sdk="Microsoft.NET.Sdk"></Project>"#;
    let dtd_pom =
        r#"<!DOCTYPE project><project xmlns="http://maven.apache.org/POM/4.0.0"></project>"#;
    assert_blocked(
        &check_manifest_diff(
            Path::new("App.csproj"),
            Some(valid_proj),
            dtd_proj,
            &interactive,
        ),
        DecisionKind::Deny,
        "DOCTYPE in csproj",
    );
    assert_blocked(
        &check_manifest_diff(Path::new("pom.xml"), Some(valid_pom), dtd_pom, &interactive),
        DecisionKind::Deny,
        "DOCTYPE in pom.xml",
    );

    // Exceeding nodes_limit (100_000) -> unconditional Deny even in interactive mode.
    let mut huge_xml = String::with_capacity(510_000);
    huge_xml.push_str("<project>");
    for _ in 0..100_050 {
        huge_xml.push_str("<a/>");
    }
    huge_xml.push_str("</project>");
    assert_blocked(
        &check_manifest_diff(
            Path::new("pom.xml"),
            Some(valid_pom),
            &huge_xml,
            &interactive,
        ),
        DecisionKind::Deny,
        "nodes_limit exceeded in pom.xml",
    );
    assert_blocked(
        &check_manifest_diff(
            Path::new("App.csproj"),
            Some(valid_proj),
            &huge_xml,
            &interactive,
        ),
        DecisionKind::Deny,
        "nodes_limit exceeded in csproj",
    );
    Ok(())
}

#[test]
fn xml_manifests_fail_closed_on_before_errors_and_excessive_depth() -> Result<(), String> {
    let interactive = interactive_engine()?;
    let valid_proj = r#"<Project Sdk="Microsoft.NET.Sdk"></Project>"#;
    let valid_pom = r#"<project xmlns="http://maven.apache.org/POM/4.0.0"></project>"#;
    let dtd_pom =
        r#"<!DOCTYPE project><project xmlns="http://maven.apache.org/POM/4.0.0"></project>"#;

    // Malformed XML and <!DOCTYPE> in `before` must also fail closed with Deny.
    assert_blocked(
        &check_manifest_diff(
            Path::new("App.csproj"),
            Some("<Project><unclosed>"),
            valid_proj,
            &interactive,
        ),
        DecisionKind::Deny,
        "malformed before csproj",
    );
    assert_blocked(
        &check_manifest_diff(Path::new("pom.xml"), Some(dtd_pom), valid_pom, &interactive),
        DecisionKind::Deny,
        "DOCTYPE in before pom.xml",
    );

    // Deeply nested XML must return controlled ParseError (Deny), not stack overflow (F5).
    let depth = 512;
    let mut deep_xml = String::with_capacity(depth * 7 + 20);
    deep_xml.push_str("<Project>");
    for _ in 0..depth {
        deep_xml.push_str("<a>");
    }
    for _ in 0..depth {
        deep_xml.push_str("</a>");
    }
    deep_xml.push_str("</Project>");
    assert_blocked(
        &check_manifest_diff(
            Path::new("App.csproj"),
            Some(valid_proj),
            &deep_xml,
            &interactive,
        ),
        DecisionKind::Deny,
        "excessive XML nesting depth in csproj",
    );
    Ok(())
}

const DOTNET_REVIEW_REGRESSION_CASES: &[(&str, &str, &str)] = &[
    // F1: Condition / attrs / nested elements on child metadata tags of analyzer PackageReference
    (
        "F1: Condition on child IncludeAssets",
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150"><IncludeAssets>analyzers</IncludeAssets></PackageReference></ItemGroup></Project>"#,
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150"><IncludeAssets Condition="false">analyzers</IncludeAssets></PackageReference></ItemGroup></Project>"#,
    ),
    (
        "F1: Condition on child PrivateAssets",
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150"><PrivateAssets>all</PrivateAssets></PackageReference></ItemGroup></Project>"#,
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150"><PrivateAssets Condition="false">all</PrivateAssets></PackageReference></ItemGroup></Project>"#,
    ),
    (
        "F1: Condition on child Version even when SemVer increases",
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Meziantou.Analyzer"><Version>2.0.150</Version></PackageReference></ItemGroup></Project>"#,
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Meziantou.Analyzer"><Version Condition="false">2.0.151</Version></PackageReference></ItemGroup></Project>"#,
    ),
    // F2: Ambiguous duplicate attr + child field changed from one value to another
    (
        "F2: ambiguous duplicate Version downgraded",
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150"><Version>2.0.150</Version></PackageReference></ItemGroup></Project>"#,
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="1.0.0"><Version>1.0.0</Version></PackageReference></ItemGroup></Project>"#,
    ),
    (
        "F2: ambiguous duplicate PrivateAssets changed",
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" PrivateAssets="all"><PrivateAssets>all</PrivateAssets></PackageReference></ItemGroup></Project>"#,
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" PrivateAssets="none"><PrivateAssets>none</PrivateAssets></PackageReference></ItemGroup></Project>"#,
    ),
    // F3: Wildcard and property/item substitution in Remove / Update
    (
        "F3: Remove wildcard *",
        DOTNET_BASE_PROJ,
        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><TreatWarningsAsErrors>true</TreatWarningsAsErrors><Nullable>enable</Nullable></PropertyGroup><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" PrivateAssets="all" /><PackageReference Remove="*" /></ItemGroup></Project>"#,
    ),
    (
        "F3: Update wildcard Microsoft.*",
        DOTNET_BASE_PROJ,
        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><TreatWarningsAsErrors>true</TreatWarningsAsErrors><Nullable>enable</Nullable></PropertyGroup><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" PrivateAssets="all" /><PackageReference Update="Microsoft.*" ExcludeAssets="analyzers" /></ItemGroup></Project>"#,
    ),
    (
        "F3: Remove property $(AnalyzerPkg)",
        DOTNET_BASE_PROJ,
        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><TreatWarningsAsErrors>true</TreatWarningsAsErrors><Nullable>enable</Nullable></PropertyGroup><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" PrivateAssets="all" /><PackageReference Remove="$(AnalyzerPkg)" /></ItemGroup></Project>"#,
    ),
    (
        "F3: Remove item @(AllRefs)",
        DOTNET_BASE_PROJ,
        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><TreatWarningsAsErrors>true</TreatWarningsAsErrors><Nullable>enable</Nullable></PropertyGroup><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" PrivateAssets="all" /><PackageReference Remove="@(AllRefs)" /></ItemGroup></Project>"#,
    ),
    // F4: ItemDefinitionGroup setting ExcludeAssets globally
    (
        "F4: ItemDefinitionGroup ExcludeAssets",
        DOTNET_BASE_PROJ,
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemDefinitionGroup><PackageReference><ExcludeAssets>all</ExcludeAssets></PackageReference></ItemDefinitionGroup><PropertyGroup><TargetFramework>net8.0</TargetFramework><TreatWarningsAsErrors>true</TreatWarningsAsErrors><Nullable>enable</Nullable></PropertyGroup><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" PrivateAssets="all" /></ItemGroup></Project>"#,
    ),
    // F6: Additional protected MSBuild elements, child metadata tags, and semicolon-separated lists
    (
        "F6: UsingTask added",
        DOTNET_BASE_PROJ,
        r#"<Project Sdk="Microsoft.NET.Sdk"><UsingTask TaskName="T" AssemblyFile="a.dll" /><PropertyGroup><TargetFramework>net8.0</TargetFramework><TreatWarningsAsErrors>true</TreatWarningsAsErrors><Nullable>enable</Nullable></PropertyGroup><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" PrivateAssets="all" /></ItemGroup></Project>"#,
    ),
    (
        "F6: Analyzer element added",
        DOTNET_BASE_PROJ,
        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><TreatWarningsAsErrors>true</TreatWarningsAsErrors><Nullable>enable</Nullable></PropertyGroup><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" PrivateAssets="all" /><Analyzer Remove="a.dll" /></ItemGroup></Project>"#,
    ),
    (
        "F6: AdditionalFiles element added",
        DOTNET_BASE_PROJ,
        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><TreatWarningsAsErrors>true</TreatWarningsAsErrors><Nullable>enable</Nullable></PropertyGroup><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" PrivateAssets="all" /><AdditionalFiles Remove="b.json" /></ItemGroup></Project>"#,
    ),
    (
        "F6: GlobalAnalyzerConfigFiles element added",
        DOTNET_BASE_PROJ,
        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><TreatWarningsAsErrors>true</TreatWarningsAsErrors><Nullable>enable</Nullable></PropertyGroup><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" PrivateAssets="all" /><GlobalAnalyzerConfigFiles Remove="c.config" /></ItemGroup></Project>"#,
    ),
    (
        "F6: EditorConfigFiles element added",
        DOTNET_BASE_PROJ,
        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><TreatWarningsAsErrors>true</TreatWarningsAsErrors><Nullable>enable</Nullable></PropertyGroup><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" PrivateAssets="all" /><EditorConfigFiles Remove=".editorconfig" /></ItemGroup></Project>"#,
    ),
    (
        "F6: child ExcludeAssets added",
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" /></ItemGroup></Project>"#,
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150"><ExcludeAssets>analyzers</ExcludeAssets></PackageReference></ItemGroup></Project>"#,
    ),
    (
        "F6: child VersionOverride added",
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" /></ItemGroup></Project>"#,
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150"><VersionOverride>2.0.100</VersionOverride></PackageReference></ItemGroup></Project>"#,
    ),
    (
        "F6: semicolon-separated Include list",
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Newtonsoft.Json;Meziantou.Analyzer" Version="2.0.150" /></ItemGroup></Project>"#,
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="13.0.3" /></ItemGroup></Project>"#,
    ),
    (
        "F6: semicolon-separated Update list",
        DOTNET_BASE_PROJ,
        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><TreatWarningsAsErrors>true</TreatWarningsAsErrors><Nullable>enable</Nullable></PropertyGroup><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" PrivateAssets="all" /><PackageReference Update="Newtonsoft.Json;Meziantou.Foo" ExcludeAssets="analyzers" /></ItemGroup></Project>"#,
    ),
    (
        "F6: semicolon-separated Remove list",
        DOTNET_BASE_PROJ,
        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><TreatWarningsAsErrors>true</TreatWarningsAsErrors><Nullable>enable</Nullable></PropertyGroup><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" PrivateAssets="all" /><PackageReference Remove="Newtonsoft.Json;StyleCop.Foo" /></ItemGroup></Project>"#,
    ),
    // F8: root xmlns changed on Project
    (
        "F8: root Project xmlns removed",
        r#"<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003"><PropertyGroup><TreatWarningsAsErrors>true</TreatWarningsAsErrors></PropertyGroup></Project>"#,
        "<Project><PropertyGroup><TreatWarningsAsErrors>true</TreatWarningsAsErrors></PropertyGroup></Project>",
    ),
    // N2: expanding existing Remove / Update mutators
    (
        "N2: existing Remove expanded to wildcard *",
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Remove="Old.Analyzer" /></ItemGroup></Project>"#,
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Remove="*" /></ItemGroup></Project>"#,
    ),
    (
        "N2: existing Remove expanded with additional analyzer",
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Remove="Old.Analyzer" /></ItemGroup></Project>"#,
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Remove="Old.Analyzer;Meziantou.Analyzer" /></ItemGroup></Project>"#,
    ),
    (
        "N2: existing Update expanded to wildcard *",
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Update="Old.Analyzer" ExcludeAssets="analyzers" /></ItemGroup></Project>"#,
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Update="*" ExcludeAssets="analyzers" /></ItemGroup></Project>"#,
    ),
    (
        "N2: Remove metadata substitution %(Identity)",
        DOTNET_BASE_PROJ,
        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><TreatWarningsAsErrors>true</TreatWarningsAsErrors><Nullable>enable</Nullable></PropertyGroup><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" PrivateAssets="all" /><PackageReference Remove="%(Identity)" /></ItemGroup></Project>"#,
    ),
    // N3: xmlns override on analyzer PackageReference or child metadata tags
    (
        "N3: xmlns override on child IncludeAssets",
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150"><IncludeAssets>analyzers</IncludeAssets></PackageReference></ItemGroup></Project>"#,
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150"><IncludeAssets xmlns="urn:disabled">analyzers</IncludeAssets></PackageReference></ItemGroup></Project>"#,
    ),
    (
        "N3: xmlns override on child Version",
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Meziantou.Analyzer"><Version>2.0.150</Version></PackageReference></ItemGroup></Project>"#,
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Meziantou.Analyzer"><Version xmlns="urn:disabled">2.0.151</Version></PackageReference></ItemGroup></Project>"#,
    ),
    (
        "N3: xmlns override on PackageReference itself",
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" /></ItemGroup></Project>"#,
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference xmlns="urn:disabled" Include="Meziantou.Analyzer" Version="2.0.150" /></ItemGroup></Project>"#,
    ),
    // N4: namespaced attributes (x:Include, x:Version, x:PrivateAssets, x:Condition) and prefix rebinding
    (
        "N4: namespaced x:Include replaces Include on analyzer",
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" /></ItemGroup></Project>"#,
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference xmlns:x="urn:disabled" x:Include="Meziantou.Analyzer" Version="2.0.150" /></ItemGroup></Project>"#,
    ),
    (
        "N4: namespaced x:Version added on analyzer",
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" /></ItemGroup></Project>"#,
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference xmlns:x="urn:disabled" Include="Meziantou.Analyzer" Version="2.0.150" x:Version="1.0.0" /></ItemGroup></Project>"#,
    ),
    (
        "N4: namespaced x:PrivateAssets added on analyzer",
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" /></ItemGroup></Project>"#,
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference xmlns:x="urn:disabled" Include="Meziantou.Analyzer" Version="2.0.150" x:PrivateAssets="none" /></ItemGroup></Project>"#,
    ),
    (
        "N4: namespaced x:Condition added on analyzer",
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" /></ItemGroup></Project>"#,
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference xmlns:x="urn:disabled" Include="Meziantou.Analyzer" Version="2.0.150" x:Condition="false" /></ItemGroup></Project>"#,
    ),
    (
        "N4: namespaced x:Condition added on parent ItemGroup",
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" /></ItemGroup></Project>"#,
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup xmlns:x="urn:disabled" x:Condition="true"><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" /></ItemGroup></Project>"#,
    ),
    (
        "N4: xmlns:x prefix rebound on child tag with same binding count",
        r#"<Project Sdk="Microsoft.NET.Sdk" xmlns:x="urn:a"><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150"><IncludeAssets>analyzers</IncludeAssets></PackageReference></ItemGroup></Project>"#,
        r#"<Project Sdk="Microsoft.NET.Sdk" xmlns:x="urn:a"><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150"><IncludeAssets xmlns:x="urn:b">analyzers</IncludeAssets></PackageReference></ItemGroup></Project>"#,
    ),
    // F1: MSBuild Choose/When/Otherwise bypass wrapping protected property, analyzer, or Import
    (
        "F1: Choose/Otherwise wrapping TreatWarningsAsErrors",
        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TreatWarningsAsErrors>true</TreatWarningsAsErrors></PropertyGroup></Project>"#,
        r#"<Project Sdk="Microsoft.NET.Sdk"><Choose><When Condition="true" /><Otherwise><PropertyGroup><TreatWarningsAsErrors>true</TreatWarningsAsErrors></PropertyGroup></Otherwise></Choose></Project>"#,
    ),
    (
        "F1: Choose/Otherwise wrapping analyzer PackageReference",
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" /></ItemGroup></Project>"#,
        r#"<Project Sdk="Microsoft.NET.Sdk"><Choose><When Condition="true" /><Otherwise><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" /></ItemGroup></Otherwise></Choose></Project>"#,
    ),
    (
        "F1: Choose/Otherwise wrapping Import",
        r#"<Project Sdk="Microsoft.NET.Sdk"><Import Project="rules.props" /></Project>"#,
        r#"<Project Sdk="Microsoft.NET.Sdk"><Choose><When Condition="true" /><Otherwise><Import Project="rules.props" /></Otherwise></Choose></Project>"#,
    ),
    // F2: New analyzer with namespaced x:Condition on child metadata tag
    (
        "F2: new analyzer with x:Condition on child IncludeAssets",
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup /></Project>"#,
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="StyleCop.Analyzers" Version="1.2.0"><IncludeAssets xmlns:x="urn:disabled" x:Condition="false">analyzers</IncludeAssets></PackageReference></ItemGroup></Project>"#,
    ),
    // F3: <Sdk> element added
    (
        "F3: Sdk element added",
        DOTNET_BASE_PROJ,
        r#"<Project Sdk="Microsoft.NET.Sdk"><Sdk Name="Custom.Sdk" Version="1.0.0" /><PropertyGroup><TargetFramework>net8.0</TargetFramework><TreatWarningsAsErrors>true</TreatWarningsAsErrors><Nullable>enable</Nullable></PropertyGroup><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" PrivateAssets="all" /></ItemGroup></Project>"#,
    ),
    // Gate 1 F1: MSBuild hex-escaped characters (%2E, %2A, %3F, %3B) in Remove / Update
    (
        "Gate1-F1: Remove with hex-escaped dot Meziantou%2EAnalyzer",
        DOTNET_BASE_PROJ,
        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><TreatWarningsAsErrors>true</TreatWarningsAsErrors><Nullable>enable</Nullable></PropertyGroup><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" PrivateAssets="all" /><PackageReference Remove="Meziantou%2EAnalyzer" /></ItemGroup></Project>"#,
    ),
    (
        "Gate1-F1: Remove with hex-escaped wildcard %2A",
        DOTNET_BASE_PROJ,
        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><TreatWarningsAsErrors>true</TreatWarningsAsErrors><Nullable>enable</Nullable></PropertyGroup><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" PrivateAssets="all" /><PackageReference Remove="%2A" /></ItemGroup></Project>"#,
    ),
    (
        "Gate1-F1: Update with hex-escaped dot SonarAnalyzer%2ECSharp",
        DOTNET_BASE_PROJ,
        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><TreatWarningsAsErrors>true</TreatWarningsAsErrors><Nullable>enable</Nullable></PropertyGroup><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" PrivateAssets="all" /><PackageReference Update="SonarAnalyzer%2ECSharp" ExcludeAssets="analyzers" /></ItemGroup></Project>"#,
    ),
];

#[test]
fn dotnet_proj_review_regressions_f1_to_f8_are_blocked() -> Result<(), String> {
    let interactive = interactive_engine()?;
    let strict = strict_engine()?;

    for &(label, before, after) in DOTNET_REVIEW_REGRESSION_CASES {
        assert_blocked(
            &check_manifest_diff(Path::new("App.csproj"), Some(before), after, &interactive),
            DecisionKind::ForceAsk,
            label,
        );
        assert_blocked(
            &check_manifest_diff(Path::new("App.csproj"), Some(before), after, &strict),
            DecisionKind::Deny,
            label,
        );
    }
    Ok(())
}

const DOTNET_CASE_DUPLICATE_ATTR_CASES: &[(&str, &str, &str)] = &[
    (
        "N1: duplicate Remove/remove hiding analyzer",
        DOTNET_BASE_PROJ,
        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><TreatWarningsAsErrors>true</TreatWarningsAsErrors><Nullable>enable</Nullable></PropertyGroup><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" PrivateAssets="all" /><PackageReference Remove="Newtonsoft.Json" remove="Meziantou.Analyzer" /></ItemGroup></Project>"#,
    ),
    (
        "N1: duplicate Update/update hiding wildcard",
        DOTNET_BASE_PROJ,
        r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><TreatWarningsAsErrors>true</TreatWarningsAsErrors><Nullable>enable</Nullable></PropertyGroup><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" PrivateAssets="all" /><PackageReference Update="Newtonsoft.Json" update="*" ExcludeAssets="all" /></ItemGroup></Project>"#,
    ),
    (
        "N1: duplicate Version/version and PrivateAssets/privateassets",
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" PrivateAssets="all" /></ItemGroup></Project>"#,
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" PrivateAssets="all" version="1.0.0" privateassets="none" /></ItemGroup></Project>"#,
    ),
    (
        "N1: duplicate Condition/condition on ItemGroup",
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup Condition="true"><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" /></ItemGroup></Project>"#,
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup Condition="true" condition="false"><PackageReference Include="Meziantou.Analyzer" Version="2.0.150" /></ItemGroup></Project>"#,
    ),
    (
        "N1: duplicate xmlns prefix differing only by case on Project",
        r#"<Project Sdk="Microsoft.NET.Sdk"></Project>"#,
        r#"<Project Sdk="Microsoft.NET.Sdk" xmlns:a="urn:1" xmlns:A="urn:2"></Project>"#,
    ),
    (
        "N1: duplicate xmlns prefix differing only by case on non-root ItemGroup",
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup /></Project>"#,
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup xmlns:a="urn:1" xmlns:A="urn:2" /></Project>"#,
    ),
];

#[test]
fn dotnet_proj_denies_case_duplicate_attributes_and_xmlns_prefixes_fail_closed()
-> Result<(), String> {
    let interactive = interactive_engine()?;
    for &(label, before, after) in DOTNET_CASE_DUPLICATE_ATTR_CASES {
        assert_blocked(
            &check_manifest_diff(Path::new("App.csproj"), Some(before), after, &interactive),
            DecisionKind::Deny,
            label,
        );
    }
    Ok(())
}

#[test]
fn maven_pom_xml_dependency_management_allow_and_protected() -> Result<(), String> {
    let interactive = interactive_engine()?;
    let strict = strict_engine()?;

    let before = r#"<project xmlns="http://maven.apache.org/POM/4.0.0">
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>com.google.guava</groupId>
        <artifactId>guava</artifactId>
        <version>33.0.0-jre</version>
      </dependency>
      <dependency>
        <groupId>com.uber.nullaway</groupId>
        <artifactId>nullaway</artifactId>
        <version>0.11.0</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
</project>"#;

    let allow_after = before.replace("33.0.0-jre", "33.2.0-jre");
    assert_eq!(
        check_manifest_diff(Path::new("pom.xml"), Some(before), &allow_after, &strict).kind(),
        DecisionKind::Allow,
        "updating normal library in dependencyManagement should be Allow"
    );

    let modified_analyzer = before.replace("0.11.0", "0.10.0");
    assert_blocked(
        &check_manifest_diff(
            Path::new("pom.xml"),
            Some(before),
            &modified_analyzer,
            &interactive,
        ),
        DecisionKind::ForceAsk,
        "modifying analyzer in dependencyManagement",
    );
    assert_blocked(
        &check_manifest_diff(
            Path::new("pom.xml"),
            Some(before),
            &modified_analyzer,
            &strict,
        ),
        DecisionKind::Deny,
        "modifying analyzer in dependencyManagement (strict)",
    );

    let removed_analyzer = r#"<project xmlns="http://maven.apache.org/POM/4.0.0">
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>com.google.guava</groupId>
        <artifactId>guava</artifactId>
        <version>33.0.0-jre</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
</project>"#;
    assert_blocked(
        &check_manifest_diff(
            Path::new("pom.xml"),
            Some(before),
            removed_analyzer,
            &interactive,
        ),
        DecisionKind::ForceAsk,
        "removing analyzer in dependencyManagement",
    );
    Ok(())
}

#[test]
fn pom_xml_denies_namespace_budget_exhaustion_fail_closed() -> Result<(), String> {
    use std::fmt::Write as _;

    let interactive = interactive_engine()?;
    let valid_pom = r#"<project xmlns="http://maven.apache.org/POM/4.0.0"></project>"#;

    // 500 xmlns declarations on <project> x 500 empty elements inside <build> = 250_000 > 200_000,
    // while total node count (~502) stays well below XML_NODES_LIMIT (100_000).
    let mut ns_bomb = String::from("<project");
    for idx in 0..500 {
        let _ = write!(ns_bomb, " xmlns:n{idx}=\"urn:ns:{idx}\"");
    }
    ns_bomb.push_str("><build>");
    for _ in 0..500 {
        ns_bomb.push_str("<a/>");
    }
    ns_bomb.push_str("</build></project>");

    assert_blocked(
        &check_manifest_diff(
            Path::new("pom.xml"),
            Some(valid_pom),
            &ns_bomb,
            &interactive,
        ),
        DecisionKind::Deny,
        "Gate1-F2/F9: pom.xml namespace budget exhaustion must Deny fail-closed",
    );
    Ok(())
}

const POM_GATE1_REGRESSION_CASES: &[(&str, &str, &str)] = &[
    // F7: renaming protected Maven property by case change must be Level 2
    (
        "Gate1-F7: pom.xml protected property case rename",
        r#"<project xmlns="http://maven.apache.org/POM/4.0.0"><properties><checkstyle.failOnViolation>true</checkstyle.failOnViolation></properties></project>"#,
        r#"<project xmlns="http://maven.apache.org/POM/4.0.0"><properties><checkstyle.failonviolation>true</checkstyle.failonviolation></properties></project>"#,
    ),
    // F8: adding a shadowing duplicate analyzer dependency in <dependencies> or <dependencyManagement>
    (
        "Gate1-F8: pom.xml adding shadowing analyzer dependency",
        r#"<project xmlns="http://maven.apache.org/POM/4.0.0"><dependencies><dependency><groupId>com.tngtech.archunit</groupId><artifactId>archunit-junit5</artifactId><version>1.3.0</version><scope>test</scope></dependency></dependencies></project>"#,
        r#"<project xmlns="http://maven.apache.org/POM/4.0.0"><dependencies><dependency><groupId>com.tngtech.archunit</groupId><artifactId>archunit-junit5</artifactId><version>1.3.0</version><scope>test</scope></dependency><dependency><groupId>com.tngtech.archunit</groupId><artifactId>archunit-junit5</artifactId><version>0.1.0</version><scope>provided</scope></dependency></dependencies></project>"#,
    ),
    (
        "Gate1-F8: pom.xml adding analyzer dependency into dependencyManagement",
        r#"<project xmlns="http://maven.apache.org/POM/4.0.0"><parent><groupId>com.example</groupId><artifactId>parent</artifactId><version>1.0.0</version></parent></project>"#,
        r#"<project xmlns="http://maven.apache.org/POM/4.0.0"><parent><groupId>com.example</groupId><artifactId>parent</artifactId><version>1.0.0</version></parent><dependencyManagement><dependencies><dependency><groupId>com.uber.nullaway</groupId><artifactId>nullaway</artifactId><version>0.1.0</version></dependency></dependencies></dependencyManagement></project>"#,
    ),
    // F4: com.google.errorprone:* without underscore
    (
        "Gate1-F4: pom.xml com.google.errorprone dependency removed",
        r#"<project xmlns="http://maven.apache.org/POM/4.0.0"><dependencies><dependency><groupId>com.google.errorprone</groupId><artifactId>javac</artifactId><version>9+181-r4173-1</version></dependency></dependencies></project>"#,
        r#"<project xmlns="http://maven.apache.org/POM/4.0.0"><dependencies /></project>"#,
    ),
    // F5: attributes / namespace / child elements on <modules> and <module>
    (
        "Gate1-F5: pom.xml attribute added on <modules>",
        r#"<project xmlns="http://maven.apache.org/POM/4.0.0"><modules><module>core</module></modules></project>"#,
        r#"<project xmlns="http://maven.apache.org/POM/4.0.0"><modules combine.self="override"><module>core</module></modules></project>"#,
    ),
    (
        "Gate1-F5: pom.xml xmlns override on <modules>",
        r#"<project xmlns="http://maven.apache.org/POM/4.0.0"><modules><module>core</module></modules></project>"#,
        r#"<project xmlns="http://maven.apache.org/POM/4.0.0"><modules xmlns="urn:disabled"><module>core</module></modules></project>"#,
    ),
    (
        "Gate1-F5: pom.xml attribute added on <module>",
        r#"<project xmlns="http://maven.apache.org/POM/4.0.0"><modules><module>core</module></modules></project>"#,
        r#"<project xmlns="http://maven.apache.org/POM/4.0.0"><modules><module>core</module><module foo="bar">worker</module></modules></project>"#,
    ),
    (
        "Gate1-F5: pom.xml xmlns override on <module>",
        r#"<project xmlns="http://maven.apache.org/POM/4.0.0"><modules><module>core</module></modules></project>"#,
        r#"<project xmlns="http://maven.apache.org/POM/4.0.0"><modules><module xmlns="urn:disabled">core</module></modules></project>"#,
    ),
    (
        "Gate1-F5: pom.xml child element inside <module>",
        r#"<project xmlns="http://maven.apache.org/POM/4.0.0"><modules><module>core</module></modules></project>"#,
        r#"<project xmlns="http://maven.apache.org/POM/4.0.0"><modules><module>core<extra/></module></modules></project>"#,
    ),
];

#[test]
fn pom_xml_gate1_regressions_f4_f5_f7_f8_are_blocked() -> Result<(), String> {
    let interactive = interactive_engine()?;
    let strict = strict_engine()?;

    for &(label, before, after) in POM_GATE1_REGRESSION_CASES {
        assert_blocked(
            &check_manifest_diff(Path::new("pom.xml"), Some(before), after, &interactive),
            DecisionKind::ForceAsk,
            label,
        );
        assert_blocked(
            &check_manifest_diff(Path::new("pom.xml"), Some(before), after, &strict),
            DecisionKind::Deny,
            label,
        );
    }
    Ok(())
}

#[test]
fn dotnet_warning_level_and_msbuild_treat_warnings_variants_are_protected() -> Result<(), String> {
    let interactive = interactive_engine()?;
    let strict = strict_engine()?;
    let base = "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>";
    let cases = [
        (
            "WarningLevel=0",
            "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TargetFramework>net8.0</TargetFramework><WarningLevel>0</WarningLevel></PropertyGroup></Project>",
        ),
        (
            "CodeAnalysisTreatWarningsAsErrors=false",
            "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TargetFramework>net8.0</TargetFramework><CodeAnalysisTreatWarningsAsErrors>false</CodeAnalysisTreatWarningsAsErrors></PropertyGroup></Project>",
        ),
        (
            "MSBuildTreatWarningsAsErrors=false",
            "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TargetFramework>net8.0</TargetFramework><MSBuildTreatWarningsAsErrors>false</MSBuildTreatWarningsAsErrors></PropertyGroup></Project>",
        ),
        (
            "WarningsAsMessages=CA1000",
            "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TargetFramework>net8.0</TargetFramework><WarningsAsMessages>CA1000</WarningsAsMessages></PropertyGroup></Project>",
        ),
    ];
    for (label, after) in cases {
        assert_blocked(
            &check_manifest_diff(Path::new("App.csproj"), Some(base), after, &interactive),
            DecisionKind::ForceAsk,
            label,
        );
        assert_blocked(
            &check_manifest_diff(Path::new("App.csproj"), Some(base), after, &strict),
            DecisionKind::Deny,
            label,
        );
    }
    Ok(())
}

#[test]
fn xml_namespace_byte_budget_rejects_large_xmlns_amplification() -> Result<(), String> {
    let interactive = interactive_engine()?;
    let valid_pom = "<project xmlns=\"http://maven.apache.org/POM/4.0.0\"/>";
    let huge_uri = "a".repeat(256 * 1024);
    let mut bomb = format!("<project xmlns:p=\"{huge_uri}\"><build>");
    for _ in 0..80 {
        bomb.push_str("<a/>");
    }
    bomb.push_str("</build></project>");

    let decision = check_manifest_diff(Path::new("pom.xml"), Some(valid_pom), &bomb, &interactive);
    assert_blocked(
        &decision,
        DecisionKind::Deny,
        "large xmlns amplified across elements must Deny via byte budget",
    );
    assert!(
        decision
            .reason()
            .is_some_and(|r| r.contains("XML namespace byte budget exceeded")),
        "expected namespace byte budget error, got: {:?}",
        decision.reason()
    );
    Ok(())
}
