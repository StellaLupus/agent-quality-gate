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
