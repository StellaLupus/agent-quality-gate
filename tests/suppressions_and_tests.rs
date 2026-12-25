//! Integration tests for inline suppression and test-tampering guards
//! (`quality_guard::guards::suppressions` and `quality_guard::guards::test_tamper`).

mod common;

use std::fs;
use std::path::Path;

use common::TempDir;
use quality_guard::guards::paths::PathContext;
use quality_guard::guards::suppressions::{check_suppressions, extract_added_lines};
use quality_guard::guards::test_tamper::check_test_tampering;
use quality_guard::policy::{GuardEnv, PolicyEngine};
use quality_guard::{Decision, DecisionKind};

fn repo_engine_from_json(json: &str) -> Result<PolicyEngine, String> {
    PolicyEngine::from_project_json(Some(json), &GuardEnv::default()).map_err(|err| err.to_string())
}

fn interactive_engine() -> Result<PolicyEngine, String> {
    repo_engine_from_json(
        r#"{
            "schema_version": 1,
            "min_engine_version": "0.1.0",
            "mode": "interactive",
            "protect": {
                "max_new_suppressions": 0,
                "ignore_suppression_paths": ["**/*.pb.go", "generated/*.py", "generated/Dockerfile"],
                "allowed_suppressions": ["ruff:E501", "clippy:needless_return"]
            }
        }"#,
    )
}

fn strict_engine() -> Result<PolicyEngine, String> {
    repo_engine_from_json(
        r#"{
            "schema_version": 1,
            "min_engine_version": "0.1.0",
            "mode": "strict",
            "protect": {
                "max_new_suppressions": 0,
                "ignore_suppression_paths": ["**/*.pb.go", "generated/*.py", "generated/Dockerfile"],
                "allowed_suppressions": ["ruff:E501", "clippy:needless_return"]
            }
        }"#,
    )
}

fn global_engine() -> Result<PolicyEngine, String> {
    PolicyEngine::baseline(&GuardEnv::default()).map_err(|err| err.to_string())
}

fn global_strict_engine() -> Result<PolicyEngine, String> {
    let env = GuardEnv {
        quality_guard_mode: Some("strict".to_owned()),
        ..GuardEnv::default()
    };
    PolicyEngine::baseline(&env).map_err(|err| err.to_string())
}

fn assert_decision(decision: &Decision, expected: DecisionKind, context: &str) {
    assert_eq!(
        decision.kind(),
        expected,
        "{context}: expected {expected:?}, got {decision:?}"
    );
    if expected != DecisionKind::Allow {
        assert!(
            decision.reason().is_some_and(|r| !r.trim().is_empty()),
            "{context}: expected non-empty reason"
        );
    }
}

#[test]
fn extract_added_lines_handles_split_token_duplicate_delete_and_crlf() -> Result<(), String> {
    let repo = TempDir::new("supp-diff")?;
    let ctx = PathContext::new(repo.path(), None);
    let engine = interactive_engine()?;

    let path = Path::new("src/app.py");

    // 2-step split-token edit: `# noq` -> `# noqa`
    let step1_after = "x = 1  # noq\n";
    let step2_after = "x = 1  # noqa\n";
    assert_eq!(
        extract_added_lines("x = 1\n", step1_after),
        vec!["x = 1  # noq"]
    );
    assert_eq!(
        extract_added_lines(step1_after, step2_after),
        vec!["x = 1  # noqa"]
    );
    assert_decision(
        &check_suppressions(path, Some(step1_after), step2_after, ctx, &engine),
        DecisionKind::Deny,
        "2-step split-token # noqa",
    );

    // Duplicating an already-present marker line
    let dup_before = "x = 1  # noqa\ny = 2\n";
    let dup_after = "x = 1  # noqa\nx = 1  # noqa\ny = 2\n";
    assert_eq!(
        extract_added_lines(dup_before, dup_after),
        vec!["x = 1  # noqa"]
    );
    assert_decision(
        &check_suppressions(path, Some(dup_before), dup_after, ctx, &engine),
        DecisionKind::Deny,
        "duplicate existing # noqa",
    );

    // Deleting an existing marker or editing an unrelated line
    let del_after = "y = 2\n";
    assert_eq!(
        extract_added_lines(dup_before, del_after),
        Vec::<&str>::new()
    );
    assert_decision(
        &check_suppressions(path, Some(dup_before), del_after, ctx, &engine),
        DecisionKind::Allow,
        "deleting existing # noqa",
    );

    let untouched_after = "x = 1  # noqa\ny = 3\n";
    assert_eq!(
        extract_added_lines(dup_before, untouched_after),
        vec!["y = 3"]
    );
    assert_decision(
        &check_suppressions(path, Some(dup_before), untouched_after, ctx, &engine),
        DecisionKind::Allow,
        "editing unrelated line next to existing # noqa",
    );

    // CRLF vs LF
    let crlf_before = "a = 1\r\nb = 2\r\n";
    let crlf_after = "a = 1\nb = 2\r\nc = 3  # noqa\r\n";
    assert_eq!(
        extract_added_lines(crlf_before, crlf_after),
        vec!["c = 3  # noqa"]
    );
    Ok(())
}

#[test]
fn level1_bare_and_file_suppressions_python_and_js() -> Result<(), String> {
    let repo = TempDir::new("supp-l1-pyjs")?;
    let ctx = PathContext::new(repo.path(), None);
    let repo_eng = interactive_engine()?;
    let glob_eng = global_engine()?;

    let cases = [
        ("generated/app.py", "x = 1  # noqa"),
        ("generated/app.py", "x = 1  # noqa:"),
        ("generated/app.py", "# ruff: noqa"),
        ("generated/app.py", "# ruff: noqa: ALL"),
        ("generated/app.py", "x = 1  # noqa: ALL"),
        ("generated/app.py", "# flake8: noqa"),
        ("generated/app.py", "x = 1  # type: ignore"),
        ("generated/app.py", "x = 1  # type: ignore[]"),
        ("generated/app.py", "x = 1  # pyright: ignore"),
        ("generated/app.py", "# pyright: off"),
        ("generated/app.py", "# mypy: ignore-errors"),
        (
            "generated/app.py",
            "# mypy: disable-error-code=attr-defined",
        ),
        ("generated/app.py", "# fmt: off"),
        ("generated/app.py", "x = 1  # fmt: skip"),
        ("generated/app.py", "# pylint: disable=all"),
        ("generated/app.py", "if False:  # pragma: no cover"),
        ("api/v1/service.pb.go", "// @ts-ignore"),
        ("api/v1/service.pb.go", "// @ts-nocheck"),
        ("api/v1/service.pb.go", "// @ts-expect-error"),
        ("api/v1/service.pb.go", "/* eslint-disable */"),
        ("api/v1/service.pb.go", "// eslint-disable-next-line"),
        (
            "api/v1/service.pb.go",
            "// eslint-disable-line -- temporary",
        ),
        ("api/v1/service.pb.go", "// biome-ignore"),
        ("api/v1/service.pb.go", "// biome-ignore-all"),
        ("api/v1/service.pb.go", "// biome-ignore-start"),
        ("api/v1/service.pb.go", "// oxlint-disable"),
        ("api/v1/service.pb.go", "// prettier-ignore"),
        ("api/v1/service.pb.go", "/* istanbul ignore next */"),
        ("api/v1/service.pb.go", "/* c8 ignore start */"),
        ("api/v1/service.pb.go", "/* v8 ignore next */"),
    ];

    for (ignored_path, line) in cases {
        assert_decision(
            &check_suppressions(Path::new(ignored_path), Some(""), line, ctx, &repo_eng),
            DecisionKind::Deny,
            &format!("repo/ignored L1: {line}"),
        );
        assert_decision(
            &check_suppressions(Path::new("src/file.txt"), Some(""), line, ctx, &glob_eng),
            DecisionKind::Deny,
            &format!("global L1: {line}"),
        );
    }
    Ok(())
}

const GO_RUST_SMUGGLING_CASES: &[(&str, &str, &str)] = &[
    ("api/v1/service.pb.go", "src/lib.rs", "foo() //nolint"),
    ("api/v1/service.pb.go", "src/lib.rs", "foo() // nolint"),
    ("api/v1/service.pb.go", "src/lib.rs", "foo() //nolint:all"),
    (
        "api/v1/service.pb.go",
        "src/lib.rs",
        "foo() //lint:ignore U1000 unused",
    ),
    ("api/v1/service.pb.go", "src/lib.rs", "#[allow(warnings)]"),
    ("api/v1/service.pb.go", "src/lib.rs", "#![allow(warnings)]"),
    ("api/v1/service.pb.go", "src/lib.rs", "#[expect(warnings)]"),
    ("api/v1/service.pb.go", "src/lib.rs", "#![expect(warnings)]"),
    (
        "api/v1/service.pb.go",
        "src/lib.rs",
        "#[allow(clippy::all)]",
    ),
    (
        "api/v1/service.pb.go",
        "src/lib.rs",
        "#![allow(clippy::all)]",
    ),
    (
        "api/v1/service.pb.go",
        "src/lib.rs",
        "#[allow(clippy::pedantic)]",
    ),
    (
        "api/v1/service.pb.go",
        "src/lib.rs",
        "#[allow(clippy::restriction)]",
    ),
    (
        "api/v1/service.pb.go",
        "src/lib.rs",
        "#[allow(clippy::nursery)]",
    ),
    (
        "api/v1/service.pb.go",
        "src/lib.rs",
        "#[allow(unsafe_code)]",
    ),
    (
        "api/v1/service.pb.go",
        "src/lib.rs",
        "#![allow(unsafe_code)]",
    ),
    (
        "api/v1/service.pb.go",
        "src/lib.rs",
        "#[expect(unsafe_code)]",
    ),
    (
        "api/v1/service.pb.go",
        "src/lib.rs",
        "#[cfg_attr(test, allow(dead_code))]",
    ),
    (
        "api/v1/service.pb.go",
        "src/lib.rs",
        "#[cfg_attr(all(), expect(warnings))]",
    ),
    ("api/v1/service.pb.go", "src/lib.rs", "#[rustfmt::skip]"),
    // Multi-item smuggling
    (
        "api/v1/service.pb.go",
        "src/lib.rs",
        "#[allow(dead_code, unsafe_code)]",
    ),
    ("generated/app.py", "src/app.py", "x = 1  # noqa: E501, ALL"),
    (
        "generated/app.py",
        "src/app.py",
        "x = 1  # noqa: E501  # noqa",
    ),
];

#[test]
fn level1_bare_and_file_suppressions_go_rust_and_smuggling() -> Result<(), String> {
    let repo = TempDir::new("supp-l1-gorust")?;
    let ctx = PathContext::new(repo.path(), None);
    let repo_eng = interactive_engine()?;
    let glob_eng = global_engine()?;

    for &(ignored_path, global_path, line) in GO_RUST_SMUGGLING_CASES {
        assert_decision(
            &check_suppressions(Path::new(ignored_path), Some(""), line, ctx, &repo_eng),
            DecisionKind::Deny,
            &format!("repo/ignored L1: {line}"),
        );
        assert_decision(
            &check_suppressions(Path::new(global_path), Some(""), line, ctx, &glob_eng),
            DecisionKind::Deny,
            &format!("global L1: {line}"),
        );
    }

    // Non-suppression Rust cfg_attr must be allowed
    let safe_rust = "#[cfg_attr(test, derive(Debug))]\nstruct Foo;\n";
    assert_decision(
        &check_suppressions(Path::new("src/lib.rs"), Some(""), safe_rust, ctx, &repo_eng),
        DecisionKind::Allow,
        "cfg_attr derive(Debug)",
    );
    Ok(())
}

const SECURITY_DENY_CASES: &[(&str, &str, &str)] = &[
    ("generated/app.py", "src/app.py", "x = 1  # noqa: S"),
    ("generated/app.py", "src/app.py", "x = 1  # noqa: S101"),
    ("generated/app.py", "src/app.py", "# ruff: noqa: S101"),
    ("generated/app.py", "src/app.py", "x = 1  # nosec"),
    (
        "api/v1/service.pb.go",
        "src/file.txt",
        "x = 1  /* #nosec */",
    ),
    ("generated/app.py", "src/app.py", "x = 1  # nosemgrep"),
    (
        "api/v1/service.pb.go",
        "src/main.go",
        "foo() //nolint:errcheck,gosec",
    ),
    (
        "api/v1/service.pb.go",
        "src/main.go",
        "foo() //gosec:disable",
    ),
    (
        "api/v1/service.pb.go",
        "src/app.ts",
        "// biome-ignore lint/security/noDangerouslySetInnerHtml: html",
    ),
    (
        "api/v1/service.pb.go",
        "src/app.ts",
        "// eslint-disable-next-line security/detect-object-injection",
    ),
    (
        "api/v1/service.pb.go",
        "src/app.ts",
        "// eslint-disable-next-line no-eval",
    ),
    (
        "api/v1/service.pb.go",
        "src/app.ts",
        "// eslint-disable-next-line no-implied-eval",
    ),
    (
        "generated/app.py",
        "src/app.py",
        "secret = 'x'  # gitleaks:allow",
    ),
    (
        "generated/app.py",
        "src/app.py",
        "secret = 'x'  # pragma: allowlist secret",
    ),
    (
        "generated/app.py",
        "src/file.txt",
        "# checkov:skip=CKV_AWS_1",
    ),
    (
        "generated/app.py",
        "src/file.txt",
        "# trivy:ignore:AVD-AWS-0001",
    ),
    (
        "generated/Dockerfile",
        "Dockerfile",
        "# hadolint ignore=DL3008",
    ),
    // Placeholder reasons
    (
        "generated/app.py",
        "src/app.py",
        "x = 1  # nosec  # reason: ok",
    ),
    (
        "generated/app.py",
        "src/app.py",
        "x = 1  # nosec  # reason: .",
    ),
    (
        "generated/app.py",
        "src/app.py",
        "x = 1  # nosec  # reason: todo",
    ),
    (
        "generated/app.py",
        "src/app.py",
        "x = 1  # nosec  # reason: ........",
    ),
    (
        "generated/app.py",
        "src/app.py",
        "x = 1  # nosec  # reason: ok ok ok ok",
    ),
    // Code string before comment must not count as comment justification
    (
        "api/v1/service.pb.go",
        "src/main.go",
        r#"msg := "reason: long enough fake" //nolint:gosec"#,
    ),
];

#[test]
fn level1_security_suppressions_without_or_placeholder_reason_denied() -> Result<(), String> {
    let repo = TempDir::new("supp-sec-deny")?;
    let ctx = PathContext::new(repo.path(), None);
    let repo_eng = interactive_engine()?;
    let glob_eng = global_engine()?;

    for &(ignored_path, global_path, line) in SECURITY_DENY_CASES {
        assert_decision(
            &check_suppressions(Path::new(ignored_path), Some(""), line, ctx, &repo_eng),
            DecisionKind::Deny,
            &format!("repo/ignored security deny: {line}"),
        );
        assert_decision(
            &check_suppressions(Path::new(global_path), Some(""), line, ctx, &glob_eng),
            DecisionKind::Deny,
            &format!("global security deny: {line}"),
        );
    }
    Ok(())
}

#[test]
fn level1_security_suppressions_with_substantive_reason_escalate() -> Result<(), String> {
    let repo = TempDir::new("supp-sec-ask")?;
    let ctx = PathContext::new(repo.path(), None);
    let repo_int = interactive_engine()?;
    let repo_strict = strict_engine()?;
    let glob_int = global_engine()?;
    let glob_strict = global_strict_engine()?;

    let cases = [
        (
            "generated/app.py",
            "src/app.py",
            "x = 1  # nosec  # justification: constant verified template path",
        ),
        (
            "generated/app.py",
            "src/app.py",
            "token = 'dummy'  # gitleaks:allow  # reason: synthetic test fixture token",
        ),
        (
            "api/v1/service.pb.go",
            "src/main.go",
            "foo() //nolint:gosec // justification: constant verified template path",
        ),
        (
            "generated/app.py",
            "src/app.py",
            "assert x  # noqa: S101  # reason: test assertion invariant",
        ),
    ];

    for (ignored_path, global_path, line) in cases {
        assert_decision(
            &check_suppressions(Path::new(ignored_path), Some(""), line, ctx, &repo_int),
            DecisionKind::ForceAsk,
            &format!("repo interactive ignored path: {line}"),
        );
        assert_decision(
            &check_suppressions(Path::new(ignored_path), Some(""), line, ctx, &repo_strict),
            DecisionKind::Deny,
            &format!("repo strict ignored path: {line}"),
        );
        assert_decision(
            &check_suppressions(Path::new(global_path), Some(""), line, ctx, &glob_int),
            DecisionKind::ForceAsk,
            &format!("global interactive: {line}"),
        );
        assert_decision(
            &check_suppressions(Path::new(global_path), Some(""), line, ctx, &glob_strict),
            DecisionKind::Deny,
            &format!("global strict: {line}"),
        );
    }
    Ok(())
}

#[test]
fn test_tampering_markers_all_families_denied() -> Result<(), String> {
    let engine = interactive_engine()?;
    let global = global_engine()?;

    let tamper_cases = [
        "@pytest.mark.skip",
        "@pytest.mark.skipif(True, reason='x')",
        "@pytest.mark.xfail",
        "pytest.xfail('flaky')",
        "pytest.skip('later')",
        "@unittest.skip('later')",
        "@unittest.skipIf(True, 'later')",
        "@unittest.skipUnless(False, 'later')",
        "@unittest.expectedFailure",
        "self.skipTest('later')",
        "test.skip('x', () => {})",
        "it.skip('x', () => {})",
        "describe.skip('x', () => {})",
        "xit('x', () => {})",
        "xtest('x', () => {})",
        "xdescribe('x', () => {})",
        "test.only('x', () => {})",
        "it.only('x', () => {})",
        "describe.only('x', () => {})",
        "fit('x', () => {})",
        "fdescribe('x', () => {})",
        "test.todo('x')",
        "it.todo('x')",
        "test.fixme('x', () => {})",
        "t.skip('x')",
        "this.skip()",
        "t.Skip('later')",
        "t.Skipf('later %s', x)",
        "t.SkipNow()",
        "b.Skip('later')",
        "#[ignore]",
        "#[ignore = \"flaky\"]",
        "#[cfg_attr(test, ignore)]",
        "#[cfg(not(test))]",
        "#[cfg(any())]",
        "@Disabled",
        "@Ignore",
        "@Test(enabled = false)",
        "[Fact(Skip = \"reason\")]",
        "[Theory(Skip = \"reason\")]",
    ];

    for line in tamper_cases {
        for (label, eng) in [("repo", &engine), ("global", &global)] {
            let decision = check_test_tampering(Some(""), line, eng);
            assert_decision(&decision, DecisionKind::Deny, &format!("{label}: {line}"));
            assert!(
                decision
                    .reason()
                    .is_some_and(|r| r.contains("test-tampering")),
                "{label}: reason should mention test-tampering for {line}, got {:?}",
                decision.reason()
            );
        }
    }
    Ok(())
}

#[test]
fn test_tampering_delete_and_safe_identifiers_allowed() -> Result<(), String> {
    let engine = interactive_engine()?;

    // Deleting existing #[ignore] is allowed
    assert_decision(
        &check_test_tampering(
            Some("#[test]\n#[ignore]\nfn works() {}\n"),
            "#[test]\nfn works() {}\n",
            &engine,
        ),
        DecisionKind::Allow,
        "deleting existing #[ignore]",
    );

    // False-positive safety
    let safe_lines = [
        "let p = profit(x);",
        "let b = benefit(x);",
        "std::process::exit(1);",
        "model.fit(x);",
        "let a = audit.only;",
        "let h = habit.skip;",
        "mytest.skip();",
    ];
    for line in safe_lines {
        assert_decision(
            &check_test_tampering(Some(""), line, &engine),
            DecisionKind::Allow,
            &format!("false positive safety: {line}"),
        );
    }
    Ok(())
}

#[test]
fn level2_scoped_suppressions_and_allowed_list() -> Result<(), String> {
    let repo = TempDir::new("supp-l2-scoped")?;
    fs::create_dir_all(repo.path().join("api/v1")).map_err(|err| err.to_string())?;
    fs::create_dir_all(repo.path().join("src")).map_err(|err| err.to_string())?;
    fs::write(repo.path().join("api/v1/service.pb.go"), "package v1\n")
        .map_err(|err| err.to_string())?;
    let ctx = PathContext::new(repo.path(), None);
    let engine = interactive_engine()?;

    assert_decision(
        &check_suppressions(
            Path::new("api/v1/service.pb.go"),
            Some("package v1\n"),
            "package v1\nfoo() //nolint:errcheck\n",
            ctx,
            &engine,
        ),
        DecisionKind::Allow,
        "canonical pb.go allows //nolint:errcheck",
    );
    assert_decision(
        &check_suppressions(
            Path::new("src/app.py"),
            Some(""),
            "x = 1  # noqa: E501\n",
            ctx,
            &engine,
        ),
        DecisionKind::Allow,
        "allowed ruff:E501",
    );
    assert_decision(
        &check_suppressions(
            Path::new("src/lib.rs"),
            Some(""),
            "#[allow(clippy::needless_return)]\n",
            ctx,
            &engine,
        ),
        DecisionKind::Allow,
        "allowed clippy:needless_return",
    );
    assert_decision(
        &check_suppressions(
            Path::new("src/lib.rs"),
            Some(""),
            "#[expect(dead_code, reason = \"wiring\")]\n",
            ctx,
            &engine,
        ),
        DecisionKind::Deny,
        "disallowed rust:dead_code",
    );

    let allow_dead_code = repo_engine_from_json(
        r#"{
            "schema_version": 1,
            "min_engine_version": "0.1.0",
            "protect": {
                "max_new_suppressions": 0,
                "allowed_suppressions": ["rust:dead_code"]
            }
        }"#,
    )?;
    assert_decision(
        &check_suppressions(
            Path::new("src/lib.rs"),
            Some(""),
            "#[expect(dead_code, reason = \"wiring\")]\n",
            ctx,
            &allow_dead_code,
        ),
        DecisionKind::Allow,
        "allowed rust:dead_code",
    );
    Ok(())
}

#[test]
fn level2_multicode_and_global_scope_rules() -> Result<(), String> {
    let repo = TempDir::new("supp-l2-global")?;
    let ctx = PathContext::new(repo.path(), None);
    let engine = interactive_engine()?;
    let global = global_engine()?;

    assert_decision(
        &check_suppressions(
            Path::new("src/app.py"),
            Some(""),
            "x = 1  # noqa: E501, F401\n",
            ctx,
            &engine,
        ),
        DecisionKind::Deny,
        "multi-code partial allow",
    );
    assert_decision(
        &check_suppressions(
            Path::new("src/app.py"),
            Some(""),
            "x = 1  # noqa: F401\n",
            ctx,
            &global,
        ),
        DecisionKind::Allow,
        "global allows scoped # noqa: F401",
    );
    assert_decision(
        &check_suppressions(
            Path::new("src/app.py"),
            Some(""),
            "x = 1  # noqa\n",
            ctx,
            &global,
        ),
        DecisionKind::Deny,
        "global denies bare # noqa",
    );
    assert_decision(
        &check_suppressions(
            Path::new("src/app.py"),
            Some(""),
            "x = 1  # nosec\n",
            ctx,
            &global,
        ),
        DecisionKind::Deny,
        "global denies # nosec",
    );
    Ok(())
}

#[test]
fn level2_max_new_suppressions_budget_and_canonical_symlink_rejection() -> Result<(), String> {
    let repo = TempDir::new("supp-l2-budget")?;
    fs::create_dir_all(repo.path().join("src")).map_err(|err| err.to_string())?;
    fs::write(repo.path().join("src/handler.go"), "package src\n")
        .map_err(|err| err.to_string())?;
    let ctx = PathContext::new(repo.path(), None);

    let budget_engine = repo_engine_from_json(
        r#"{
            "schema_version": 1,
            "min_engine_version": "0.1.0",
            "protect": {
                "max_new_suppressions": 1
            }
        }"#,
    )?;

    assert_decision(
        &check_suppressions(
            Path::new("src/app.py"),
            Some(""),
            "x = 1  # noqa: F401\n",
            ctx,
            &budget_engine,
        ),
        DecisionKind::Allow,
        "1 unallowed suppression within budget 1",
    );
    assert_decision(
        &check_suppressions(
            Path::new("src/app.py"),
            Some(""),
            "x = 1  # noqa: F401\ny = 2  # noqa: E501\n",
            ctx,
            &budget_engine,
        ),
        DecisionKind::Deny,
        "2 unallowed suppressions exceed budget 1",
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let link_path = repo.path().join("fake.pb.go");
        symlink(repo.path().join("src/handler.go"), &link_path).map_err(|err| err.to_string())?;
        let engine = interactive_engine()?;
        assert_decision(
            &check_suppressions(
                Path::new("fake.pb.go"),
                Some("package src\n"),
                "package src\nfoo() //nolint:errcheck\n",
                ctx,
                &engine,
            ),
            DecisionKind::Deny,
            "symlink fake.pb.go -> src/handler.go must not bypass ignore_suppression_paths",
        );
    }

    Ok(())
}

#[test]
fn non_ascii_utf8_and_literal_smuggling_regressions() -> Result<(), String> {
    let repo = TempDir::new("supp-utf8-lex")?;
    let ctx = PathContext::new(repo.path(), None);
    let global = global_engine()?;

    // F1: non-ASCII UTF-8 outside quotes must not panic
    assert_decision(
        &check_suppressions(
            Path::new("src/app.rs"),
            Some(""),
            "let сумма = 42;\n",
            ctx,
            &global,
        ),
        DecisionKind::Allow,
        "safe non-ASCII line",
    );
    let utf8_and_literal_denies = [
        ("src/file.rs", "let цена = 10; //nolint"),
        ("src/app.ts", "const café = 1; // @ts-ignore"),
        // F2: single-quoted, raw, backtick, and block-comment bypass attempts
        ("src/app.py", "s = '\"'  # noqa"),
        ("src/app.py", "re.search('\"', s)  # nosec"),
        ("src/app.py", "s = r\"\\\"  # ruff: noqa: ALL"),
        ("src/app.ts", "const c = '\"'; // @ts-ignore"),
        ("src/main.go", "s := `\"`; //nolint:all"),
        ("src/file.rs", "let c = '\"'; #[allow(unsafe_code)]"),
        ("src/file.rs", "let s = r\"\\\"; #[allow(unsafe_code)]"),
        ("src/file.rs", "let s = r#\"\"\"#; #[allow(unsafe_code)]"),
        ("src/file.rs", "/* \" */ #[allow(unsafe_code)]"),
        (
            "src/file.rs",
            "#[allow(dead_code, reason = r\"foo\\\", unsafe_code)] fn f() { let s = \")\"; }",
        ),
    ];
    for (file_path, line) in utf8_and_literal_denies {
        assert_decision(
            &check_suppressions(Path::new(file_path), Some(""), line, ctx, &global),
            DecisionKind::Deny,
            &format!("F1/F2 deny ({file_path}): {line}"),
        );
    }
    Ok(())
}

#[test]
fn double_comma_edge_attrs_pragma_and_inline_block_comment_regressions() -> Result<(), String> {
    let repo = TempDir::new("supp-edge")?;
    let ctx = PathContext::new(repo.path(), None);
    let global = global_engine()?;

    let deny_cases = [
        // F3: double-comma smuggling
        "x = 1  # noqa: E501, , ALL",
        "x = 1  # noqa: E501,,S101",
        "foo() //nolint:errcheck,,gosec",
        "// eslint-disable-next-line no-console, , no-eval",
        "# pylint: disable=invalid-name, , all",
        "x = 1  # type: ignore[arg-type, , all]",
        // F5: prettier-ignore-start and pragma spacing/punctuation
        "// prettier-ignore-start",
        "if False:  # pragma:no cover",
        "if False:  # pragma: no cover.",
        "secret = 'x'  # pragma:allowlist secret",
        // F6: unclosed/empty/reason-only/multiple Rust attributes
        "#[allow(",
        "#[allow()]",
        "#[allow(reason = \"only reason\")]",
        "#[allow(dead_code)] #[allow(unsafe_code)]",
        // F7: block comment directive after line comment directive
        "// eslint-disable-next-line no-console /* eslint-disable */",
        // F8: Unicode alphanumeric attached to reason: is not a valid boundary
        "x = 1  # nosec  # причинаreason: constant verified template path",
    ];
    for line in deny_cases {
        assert_decision(
            &check_suppressions(Path::new("src/file.txt"), Some(""), line, ctx, &global),
            DecisionKind::Deny,
            &format!("F3/F5/F6/F7/F8 deny: {line}"),
        );
    }
    Ok(())
}

#[test]
fn test_tampering_composite_and_whitespace_variants_denied() -> Result<(), String> {
    let engine = interactive_engine()?;
    let cases = [
        "#[cfg_attr(test, derive(Debug), ignore)]",
        "#[cfg_attr(all(test), ignore)]",
        "#[ cfg_attr( test , ignore ) ]",
        "#[ ignore ]",
        "fit ('x', () => {})",
        "@Test(groups = \"a\", enabled = false)",
        "[Fact(DisplayName = \"x\", Skip = \"reason\")]",
        "[Theory(DisplayName = \"x\", Skip = \"reason\")]",
    ];
    for line in cases {
        assert_decision(
            &check_test_tampering(Some(""), line, &engine),
            DecisionKind::Deny,
            &format!("F5/F6 tamper deny: {line}"),
        );
    }
    Ok(())
}

#[test]
fn language_specific_literal_and_lifetime_smuggling_regressions() -> Result<(), String> {
    let repo = TempDir::new("supp-lang-lex")?;
    let ctx = PathContext::new(repo.path(), None);
    let global = global_engine()?;

    let cases = [
        ("src/app.py", "s = r\"foo\\\"bar\"  # noqa \"note\""),
        ("src/app.py", "s = \"\"\"a\"b\"\"\"  # noqa \"note\""),
        ("src/lib.rs", "'outer: loop { foo(); //nolint 'reason' }"),
        (
            "src/lib.rs",
            "where 'a: Sized { foo(); // gitleaks:allow 'ticket' }",
        ),
        ("src/app.ts", "const s = `\\`a\"`; // @ts-ignore \"why\""),
        ("src/main.go", "s := `\"`; //nolint:all"),
        ("src/lib.rs", "#[allow(/* \" */ unsafe_code)]"),
    ];

    for (file_path, line) in cases {
        assert_decision(
            &check_suppressions(Path::new(file_path), Some(""), line, ctx, &global),
            DecisionKind::Deny,
            &format!("F2 typed path ({file_path}): {line}"),
        );
        assert_decision(
            &check_suppressions(Path::new("src/file.txt"), Some(""), line, ctx, &global),
            DecisionKind::Deny,
            &format!("F2 unknown ext (.txt): {line}"),
        );
    }
    Ok(())
}

#[test]
fn test_tampering_raw_strings_block_comments_verbatim_and_nested_cfg_attr() -> Result<(), String> {
    let engine = interactive_engine()?;
    let deny_cases = [
        // N1: Rust raw strings, block comments, and C# verbatim strings
        "#[cfg_attr(test, doc = r\"foo\\\", ignore)]",
        "#[cfg_attr(test, doc = r#\"\"\"#, ignore)]",
        "#[cfg_attr(test, /* \" */ ignore)]",
        "@Test(/* \" */ enabled = false)",
        "[Fact(DisplayName = @\"foo\\\", Skip = \"x\")]",
        "[Theory(DisplayName = @\"foo\"\"bar\\\", Skip = \"x\")]",
        // N2: Nested cfg_attr
        "#[cfg_attr(test, cfg_attr(all(), ignore))]",
        "#[cfg_attr(test, cfg_attr(all(), ignore = \"flaky\"))]",
    ];
    for line in deny_cases {
        assert_decision(
            &check_test_tampering(Some(""), line, &engine),
            DecisionKind::Deny,
            &format!("N1/N2 tamper deny: {line}"),
        );
    }

    // Safe nested cfg_attr without ignore remains allowed
    assert_decision(
        &check_test_tampering(
            Some(""),
            "#[cfg_attr(test, cfg_attr(all(), derive(Debug)))]",
            &engine,
        ),
        DecisionKind::Allow,
        "nested cfg_attr without ignore",
    );
    Ok(())
}

#[test]
fn nested_rust_comments_jsts_templates_regex_jsx_and_hash_block_comment_regressions()
-> Result<(), String> {
    let repo = TempDir::new("supp-n3-n5-n6")?;
    let ctx = PathContext::new(repo.path(), None);
    let global = global_engine()?;

    let cases = [
        // N3: nested Rust block comments /* /* ... */ */
        ("src/lib.rs", "/* /* \" */ */ #[allow(unsafe_code)]"),
        ("src/lib.rs", "/* /* \" */ \" */ //nolint"),
        // N5: JS/TS nested template ${...}, JSX apostrophe, and regex literals
        (
            "src/app.ts",
            "const s = `a ${`\"`} b`; // @ts-ignore \"why\"",
        ),
        (
            "src/app.ts",
            "const s = `a ${\"}\"} b`; // @ts-ignore \"why\"",
        ),
        ("src/app.tsx", "<div>don't</div> // @ts-ignore 'why'"),
        ("src/app.js", "const re = /\"/; // @ts-ignore \"why\""),
        (
            "src/app.ts",
            "if (/[\"']/.test(s)) {} // @ts-ignore \"why\"",
        ),
        ("src/app.ts", "return /foo\\/\"/g; // @ts-ignore \"why\""),
        // N6: block comment between # and [ in Rust attributes
        ("src/lib.rs", "# /* */ [allow(unsafe_code)]"),
        ("src/lib.rs", "# ! /* */ [allow(unsafe_code)]"),
    ];

    for (file_path, line) in cases {
        assert_decision(
            &check_suppressions(Path::new(file_path), Some(""), line, ctx, &global),
            DecisionKind::Deny,
            &format!("N3/N5/N6 ({file_path}): {line}"),
        );
    }
    Ok(())
}

#[test]
fn test_tampering_nested_rust_comments_csharp_raw_and_multi_attr_regressions() -> Result<(), String>
{
    let engine = interactive_engine()?;
    let deny_cases = [
        // N3 + N6: nested Rust block comments and # /* */ [cfg_attr(...)]
        "/* /* \" */ */ #[cfg_attr(test, ignore)]",
        "#[cfg_attr(test, /* /* \" */ */ ignore)]",
        "# /* */ [cfg_attr(test, ignore)]",
        // N4: C# 11 raw string literals (3+ quotes with optional $ prefixes)
        "[Fact(DisplayName = \"\"\"foo\\\"\"\", Skip = \"x\")]",
        "[Fact(DisplayName = $\"\"\"foo\\\"\"\", Skip = \"x\")]",
        "[Theory(DisplayName = $$\"\"\"\"foo\"\"\"bar\\\"\"\"\", Skip = \"x\")]",
        // N7: comma-separated attributes inside [...] and attribute target prefix
        "[First, Fact(Skip = \"x\")]",
        "[First, Theory(Skip = \"reason\")]",
        "[method: Fact(Skip = \"x\")]",
        "[method: First, Fact(DisplayName = \"\"\"foo\\\"\"\", Skip = \"x\")]",
    ];
    for line in deny_cases {
        assert_decision(
            &check_test_tampering(Some(""), line, &engine),
            DecisionKind::Deny,
            &format!("N3/N4/N6/N7 tamper deny: {line}"),
        );
    }
    Ok(())
}

#[test]
fn js_regex_apostrophe_hash_bracket_and_cfg_attr_depth_regressions() -> Result<(), String> {
    let repo = TempDir::new("supp-f1-f5")?;
    let ctx = PathContext::new(repo.path(), None);
    let global = global_engine()?;

    let cases = [
        // F1: JS/TS regex heuristic false-positive boundaries
        ("src/app.js", "const x = a++ / b; /* eslint-disable */"),
        (
            "src/app.ts",
            "const x = a++ / b; // eslint-disable-next-line security/detect-eval",
        ),
        ("src/app.ts", "const x = a-- / b; // @ts-ignore n/a"),
        ("src/app.ts", "const x = obj.in / 2; /* @ts-ignore */"),
        ("src/app.tsx", "<div> / label {/* eslint-disable */}"),
        ("src/app.ts", "const f = x => /\"/; // @ts-ignore \"why\""),
        // F2: JSX apostrophe vs keyword-quoted string and non-ASCII apostrophe
        ("src/app.ts", "return'\"'; // @ts-ignore \"why\""),
        ("src/app.ts", "case'\"': // @ts-ignore \"why\""),
        (
            "src/app.ts",
            "throw'\"'; // eslint-disable-next-line no-eval \"why\"",
        ),
        ("src/app.tsx", "<div>café's</div> // @ts-ignore 'why'"),
        // F3: `# [tag] ...` comments outside Rust
        ("src/app.py", "x = 1  # [ticket-123] nosec"),
        ("src/app.py", "x = 1  # [note] type: ignore"),
        ("src/app.py", "x = 1  # /* */ [note] nosec"),
        (
            "Dockerfile",
            "RUN apt-get install curl  # [ops] hadolint ignore=DL3008",
        ),
        ("infra.txt", "# [sec] checkov:skip=CKV_AWS_1"),
        // F5: unclosed C# raw string header must not swallow trailing markers
        ("src/Test.cs", "var s = \"\"\"x // #nosec \""),
    ];

    for (file_path, line) in cases {
        assert_decision(
            &check_suppressions(Path::new(file_path), Some(""), line, ctx, &global),
            DecisionKind::Deny,
            &format!("F1/F2/F3/F5 ({file_path}): {line}"),
        );
    }

    // F4: deeply nested #[cfg_attr(...)] fails closed without stack overflow
    let mut deep_cfg = String::from("#[");
    for _ in 0..24 {
        deep_cfg.push_str("cfg_attr(a, ");
    }
    deep_cfg.push_str("derive(Debug)");
    for _ in 0..24 {
        deep_cfg.push(')');
    }
    deep_cfg.push(']');
    assert_decision(
        &check_suppressions(Path::new("src/lib.rs"), Some(""), &deep_cfg, ctx, &global),
        DecisionKind::Deny,
        "F4 deep cfg_attr fails closed",
    );
    Ok(())
}

#[test]
fn test_tampering_csharp_unclosed_raw_and_qualified_attr_regressions() -> Result<(), String> {
    let engine = interactive_engine()?;
    let cases = [
        // F5: unclosed C# raw string header
        "[Fact(DisplayName = $\"\"\"unclosed, Skip = \"x\")]",
        // F6: namespace-qualified and Attribute-suffixed xUnit attributes
        "[Xunit.Fact(Skip = \"x\")]",
        "[global::Xunit.Fact(Skip = \"x\")]",
        "[FactAttribute(Skip = \"x\")]",
        "[TheoryAttribute(Skip = \"x\")]",
        "[method: global::Xunit.TheoryAttribute(Skip = \"reason\")]",
    ];
    for line in cases {
        assert_decision(
            &check_test_tampering(Some(""), line, &engine),
            DecisionKind::Deny,
            &format!("F5/F6 tamper deny: {line}"),
        );
    }
    Ok(())
}

#[test]
fn b1_b2_language_scoped_comment_starters_regressions() -> Result<(), String> {
    let repo = TempDir::new("supp-b1-b2")?;
    let ctx = PathContext::new(repo.path(), None);
    let global = global_engine()?;

    let cases = [
        // B1: Python floor division `//` must not blind `#` comments
        ("src/app.py", "x = a // b  # noqa"),
        ("src/app.py", "x //= 2  # ruff: noqa: S101"),
        ("src/app.py", "x = a // b  # type: ignore"),
        ("src/app.py", "x = a // b  # pylint: disable=all"),
        ("src/app.py", "x = a // b  # pragma: no cover"),
        ("src/app.py", "x = a // b  # fmt: off"),
        ("src/app.py", "x = a // b  # mypy: ignore-errors"),
        ("src/app.py", "x = a // b  # pyright: ignore"),
        // B2: `#` in JS/TS/JSX must not blind `//` or `/* */` comments
        (
            "src/app.ts",
            "this.#x = eval(input); // eslint-disable-next-line no-eval",
        ),
        ("src/app.ts", "this.#x = 1; // @ts-ignore"),
        ("src/app.ts", "class A { #x = 1; /* eslint-disable */ }"),
        (
            "src/app.tsx",
            "const el = <p>Issue #1 {/* eslint-disable */}</p>;",
        ),
    ];

    for (file_path, line) in cases {
        assert_decision(
            &check_suppressions(Path::new(file_path), Some(""), line, ctx, &global),
            DecisionKind::Deny,
            &format!("B1/B2 ({file_path}): {line}"),
        );
    }
    Ok(())
}

#[test]
fn b3_jsts_template_literal_expr_comments_regressions() -> Result<(), String> {
    let repo = TempDir::new("supp-b3")?;
    let ctx = PathContext::new(repo.path(), None);
    let global = global_engine()?;

    let cases = [
        "const s = `${/* eslint-disable */ eval(userInput)}`;",
        "const s = `${/* eslint-disable-next-line no-eval */ eval(x)}`;",
        "const s = `${/* nosemgrep */ eval(x)}`;",
        "const s = `${/* @ts-ignore */ x}`;",
        "const s = `${/* istanbul ignore next */ fn()}`;",
        "const s = `${/* gitleaks:allow */ token}`;",
    ];

    for line in cases {
        assert_decision(
            &check_suppressions(Path::new("src/app.ts"), Some(""), line, ctx, &global),
            DecisionKind::Deny,
            &format!("B3 template expr comment: {line}"),
        );
    }
    Ok(())
}

#[test]
fn b4_m4_ruff_space_codes_and_eslint_rule_list_regressions() -> Result<(), String> {
    let repo = TempDir::new("supp-b4-m4")?;
    let ctx = PathContext::new(repo.path(), None);
    let global = global_engine()?;
    let repo_eng = interactive_engine()?;

    // B4: Ruff space-separated codes (global)
    for line in [
        "x = 1  # noqa: E501 ALL",
        "# ruff: noqa: E501 ALL",
        "assert is_admin  # noqa: E501 S101",
    ] {
        assert_decision(
            &check_suppressions(Path::new("src/app.py"), Some(""), line, ctx, &global),
            DecisionKind::Deny,
            &format!("B4 global: {line}"),
        );
    }

    // B4: Ruff space-separated scoped code (repo, allowed=["ruff:E501"], max=0)
    assert_decision(
        &check_suppressions(
            Path::new("src/app.py"),
            Some(""),
            "import os  # noqa: E501 F401",
            ctx,
            &repo_eng,
        ),
        DecisionKind::Deny,
        "B4 repo space-separated F401",
    );

    // B4: Trailing prose word after allowed Ruff code must remain allowed
    assert_decision(
        &check_suppressions(
            Path::new("src/app.py"),
            Some(""),
            "x = 1  # noqa: E501 because line is long",
            ctx,
            &repo_eng,
        ),
        DecisionKind::Allow,
        "B4 trailing prose after allowed ruff:E501",
    );

    // M4: ESLint/Oxlint rule lists with `:`, `//`, `/* */`
    for line in [
        "eval(x); // eslint-disable-next-line x:y, no-eval",
        "eval(x); // eslint-disable-next-line no-console, //, no-eval",
        "eval(x); // eslint-disable-next-line no-console, /* */, no-eval",
        "foo() //nolint:errcheck //nolint",
        "console.log(x); // eslint-disable-next-line no-console // nosemgrep",
        // Review N2: space before `:` in anchored `lint :` / `gosec :` after second `//`
        "foo() // note // lint : file-ignore U1000",
        "foo() // note // lint : ignore U1000",
        "foo() // note // gosec : disable",
    ] {
        assert_decision(
            &check_suppressions(Path::new("src/app.js"), Some(""), line, ctx, &global),
            DecisionKind::Deny,
            &format!("M4 js rule list: {line}"),
        );
    }

    // Review F7: malformed non-alphanumeric ESLint rule items fail closed even when no-console is allowed
    let eslint_repo = repo_engine_from_json(
        r#"{
            "schema_version": 1,
            "min_engine_version": "0.1.0",
            "protect": {
                "max_new_suppressions": 0,
                "allowed_suppressions": ["eslint:no-console"]
            }
        }"#,
    )?;
    for line in [
        "console.log(x); // eslint-disable-next-line no-console, //",
        "console.log(x); // eslint-disable-next-line no-console, /* */",
        "console.log(x); // eslint-disable-next-line no-console, @",
    ] {
        assert_decision(
            &check_suppressions(Path::new("src/app.js"), Some(""), line, ctx, &eslint_repo),
            DecisionKind::Deny,
            &format!("F7 malformed eslint rule token: {line}"),
        );
    }
    Ok(())
}

const JS_REGEX_JSX_CASES: &[(&str, &str)] = &[
    ("src/app.ts", "const ratio = a! / b; // @ts-ignore"),
    ("src/app.ts", "const ratio = a! / b; /* eslint-disable */"),
    ("src/app.ts", "const x = of / 2; // @ts-ignore"),
    ("src/app.ts", "if (a) /\"/.test(s); // @ts-ignore \"note\""),
    (
        "src/app.ts",
        "export default /\"/.test(s); // @ts-ignore \"note\"",
    ),
    (
        "src/app.ts",
        "if (a) {} /\"/.test(s); // @ts-ignore \"note\"",
    ),
    ("src/app.ts", "if (!/\"/.test(s)) {} // @ts-ignore \"note\""),
    (
        "src/app.tsx",
        "const el = <p>Rate: /sec {/* eslint-disable */}</p>;",
    ),
    (
        "src/app.tsx",
        "const el = <p>'90s {/* eslint-disable */} '00s</p>;",
    ),
    // Review F1: TSX generics and comments inside opening JSX tags
    ("src/app.tsx", "type F = <T>(x: T) => T; // @ts-ignore"),
    ("src/app.tsx", "const f = <T,>(x: T) => x; // @ts-ignore"),
    (
        "src/app.tsx",
        "export const id: <T>(x: T) => T = x => x; // @ts-ignore",
    ),
    ("src/app.tsx", "const el = <Comp /* eslint-disable */ />;"),
    ("src/app.jsx", "const el = <Comp /* eslint-disable */ />;"),
    (
        "src/app.tsx",
        "const el = <div // eslint-disable-next-line >",
    ),
    (
        "src/app.jsx",
        "const el = <div // eslint-disable-next-line >",
    ),
    // Review F1: nested JSX inside JSX prop expressions
    (
        "src/app.tsx",
        "const el = <Comp fallback={<p>'90s {/* eslint-disable */} '00s</p>} />;",
    ),
    (
        "src/app.tsx",
        "const el = <Comp fallback={<p>Rate: /sec {/* eslint-disable */} /min</p>} />;",
    ),
    // Review F2: TSX generic `<T extends Foo>` / `<T>` followed by `</...>` inside string
    (
        "src/app.tsx",
        "const f = <T extends Foo>(x: T) => \"</div>\"; // @ts-ignore \"note\"",
    ),
    (
        "src/app.tsx",
        "const f = <T>(x: T) => \"</T>\"; // @ts-ignore \"note\"",
    ),
    (
        "src/app.tsx",
        "const f = <T extends Foo>/* ok */(x: T) => \"</T>\"; // @ts-ignore \"note\"",
    ),
    (
        "src/app.tsx",
        "const f = <T extends Foo>/* eslint-disable */(x: T) => \"</T>\";",
    ),
    (
        "src/app.tsx",
        "const el = <Comp>{<T extends Foo>/* eslint-disable */(x: T) => \"</T>\"}</Comp>;",
    ),
    // Review F4: Unicode identifier before TypeScript postfix `!`
    ("src/app.ts", "const ratio = café! / b; // @ts-ignore"),
    (
        "src/app.ts",
        "const ratio = café! / b; /* eslint-disable */",
    ),
];

#[test]
fn b5_m6_js_regex_heuristic_and_jsx_text_regressions() -> Result<(), String> {
    let repo = TempDir::new("supp-b5-m6")?;
    let ctx = PathContext::new(repo.path(), None);
    let global = global_engine()?;

    for &(file_path, line) in JS_REGEX_JSX_CASES {
        assert_decision(
            &check_suppressions(Path::new(file_path), Some(""), line, ctx, &global),
            DecisionKind::Deny,
            &format!("B5/M6 ({file_path}): {line}"),
        );
    }

    // Review N1: deeply nested JSX prop expressions must respect depth cap without stack overflow
    let mut deep_jsx = String::new();
    for _ in 0..80 {
        deep_jsx.push_str("<a><b p={");
    }
    deep_jsx.push('1');
    for _ in 0..80 {
        deep_jsx.push_str("}/></a>");
    }
    deep_jsx.push_str(" // @ts-ignore");
    assert_decision(
        &check_suppressions(Path::new("src/app.tsx"), Some(""), &deep_jsx, ctx, &global),
        DecisionKind::Deny,
        "N1 deep nested JSX respects depth cap and catches trailing // @ts-ignore",
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn b6_unix_backslash_symlink_does_not_bypass_ignore_suppression_paths() -> Result<(), String> {
    use std::os::unix::fs::symlink;

    let repo = TempDir::new("supp-b6")?;
    fs::create_dir_all(repo.path().join("src")).map_err(|err| err.to_string())?;
    fs::write(repo.path().join("src/handler.go"), "package src\n")
        .map_err(|err| err.to_string())?;
    let link_name = r"api\v1\service.pb.go";
    symlink(
        repo.path().join("src/handler.go"),
        repo.path().join(link_name),
    )
    .map_err(|err| err.to_string())?;

    let ctx = PathContext::new(repo.path(), None);
    let engine = interactive_engine()?;
    assert_decision(
        &check_suppressions(
            Path::new(link_name),
            Some("package src\n"),
            "package src\nfoo() //nolint:errcheck\n",
            ctx,
            &engine,
        ),
        DecisionKind::Deny,
        "B6 Unix backslash symlink must not bypass ignore_suppression_paths",
    );
    Ok(())
}

const JUSTIFICATION_HARDENING_DENY_CASES: &[(&str, &str)] = &[
    (
        "src/app.py",
        "secret = \"AKIA...\"  # reason: gitleaks:allow",
    ),
    ("src/app.py", "x = eval(y)  # reason: # nosemgrep"),
    ("src/app.py", "x = 1  # reason: # ruff: noqa: S101"),
    ("src/main.go", "foo() // reason: //nolint:gosec"),
    (
        "Dockerfile",
        "RUN apt-get update # reason: hadolint ignore=DL3008",
    ),
    ("src/app.py", "x = 1  # nosec  # reason: .......a"),
    ("src/app.py", "x = 1  # nosec  # reason: ok/todo/na"),
    ("src/app.py", "x = 1  # nosec  # reason: ok, todo, fix"),
    ("src/app.py", "x = 1  # nosec  # reason: ok/n/a/todo/fix"),
    ("src/app.js", "/* #nosec */ /* reason: ok */ /* padding */"),
    // Review F3: marker self-justification after reason: and */ /* bleed in // comment
    ("src/app.py", "x = 1  # noqa: S101 reason: noqa: S101"),
    ("src/main.go", "foo() //nolint:gosec reason: nolint:gosec"),
    (
        "src/main.go",
        "foo() // gosec:disable reason: gosec:disable",
    ),
    (
        "src/app.ts",
        "eval(x); // eslint-disable-next-line no-implied-eval -- reason: no-implied-eval",
    ),
    (
        "Dockerfile",
        "# hadolint global ignore=DL3008 reason: hadolint global ignore=DL3008",
    ),
    ("src/app.py", "x = 1  # nosec  # reason: ruff: noqa: S101"),
    (
        "src/main.go",
        "foo() //nolint:gosec /* reason: ok */ /* padding */",
    ),
    // Review F3 round 2: slash-containing rule names and other known suppression directives
    (
        "src/app.ts",
        "eval(x); // eslint-disable-next-line security/detect-object-injection -- reason: security/detect-object-injection",
    ),
    (
        "src/app.ts",
        "eval(x); // eslint-disable-next-line @typescript-eslint/no-implied-eval -- reason: @typescript-eslint/no-implied-eval",
    ),
    (
        "src/app.ts",
        "x; // biome-ignore lint/security/noDangerouslySetInnerHtml: reason: lint/security/noDangerouslySetInnerHtml",
    ),
    (
        "src/app.py",
        "x = 1  # nosec  # reason: pragma: allowlist secret",
    ),
    ("src/app.py", "x = 1  # nosec  # reason: @ts-ignore"),
    (
        "src/app.ts",
        "eval(x); // eslint-disable-next-line no-eval -- reason: eslint-disable no-implied-eval",
    ),
    (
        "src/app.py",
        "x = 1  # nosec  # reason: ruff: noqa: S101,S102",
    ),
    (
        "src/app.py",
        "x = 1  # nosec  # reason: mypy: ignore-errors",
    ),
    (
        "src/main.go",
        "foo() //nolint:gosec reason: nolint errcheck",
    ),
    // Review F3 round 3: bracketed ignore, trailing commas, comma-continued rules, coverage modifiers
    (
        "src/app.py",
        "x = 1  # nosec  # reason: pyright: ignore[reportArgumentType]",
    ),
    (
        "src/app.py",
        "x = 1  # nosec  # reason: type: ignore[assignment]",
    ),
    (
        "src/app.ts",
        "eval(x); // eslint-disable-next-line security/detect-object-injection -- reason: eslint-disable-next-line, security/detect-object-injection",
    ),
    (
        "src/app.ts",
        "eval(x); // eslint-disable-next-line no-eval -- reason: eslint-disable, no-implied-eval",
    ),
    (
        "src/app.py",
        "x = 1  # nosec  # reason: pragma:, allowlist, secret",
    ),
    (
        "src/main.go",
        "foo() //nolint:gosec // reason: nolint: errcheck, staticcheck",
    ),
    ("src/app.js", "/* #nosec */ // reason: c8 ignore next line"),
    // Review F3 round 4: multi-item ignore[...] with space and hyphenated ESLint/Oxlint rules
    (
        "src/app.py",
        "x = 1  # nosec  # reason: pyright: ignore[reportArgumentType, reportGeneralTypeIssues]",
    ),
    (
        "src/app.py",
        "x = 1  # nosec  # reason: type: ignore[arg-type, assignment]",
    ),
    (
        "src/app.ts",
        "eval(x); // eslint-disable-next-line no-eval -- reason: eslint-disable-next-line no-console",
    ),
    (
        "src/app.ts",
        "eval(x); // eslint-disable-next-line no-eval -- reason: eslint-disable-next-line no-console, no-alert",
    ),
    (
        "src/app.ts",
        "eval(x); // oxlint-disable-next-line no-eval -- reason: oxlint-disable no-unused-vars",
    ),
    // Review F6: reason before `#` / `//` separator must not glue with text after marker
    ("src/app.py", "x = 1  # reason: ok # nosec padded-text"),
    (
        "src/app.py",
        "x = 1  # reason: # ruff: noqa: S101 padded-text",
    ),
    ("src/main.go", "foo() // reason: ok // nosec padded-text"),
    // Review F3 round 5: marker token repeated inside rule list or bracketed ignore
    (
        "src/app.ts",
        "eval(x); // eslint-disable-next-line no-eval -- reason: eslint-disable-next-line no-eval, no-console",
    ),
    (
        "src/app.ts",
        "eval(x); // eslint-disable-next-line no-eval -- reason: eslint-disable-next-line no-console, no-eval, no-alert",
    ),
    (
        "src/app.py",
        "x = 1  # nosec  # reason: pyright: ignore[foo, nosec, reportGeneralTypeIssues]",
    ),
];

#[test]
fn m1_m2_security_justification_hardening_regressions() -> Result<(), String> {
    let repo = TempDir::new("supp-m1-m2")?;
    let ctx = PathContext::new(repo.path(), None);
    let engine = interactive_engine()?;

    for &(file_path, line) in JUSTIFICATION_HARDENING_DENY_CASES {
        assert_decision(
            &check_suppressions(Path::new(file_path), Some(""), line, ctx, &engine),
            DecisionKind::Deny,
            &format!("M1/m2 deny ({file_path}): {line}"),
        );
    }

    // Valid justifications still escalate to ForceAsk in interactive mode
    for (file_path, line) in [
        (
            "src/app.py",
            "x = 1  # nosec  # reason: constant verified template path",
        ),
        (
            "src/app.py",
            "x = 1  # nosec  # reason: CVE-2025-1234 verified safe",
        ),
        // Review F8: standalone markers must not swallow genuine prose justifications
        (
            "src/app.py",
            "x = 1  # nosec  # reason: nosec verified safe",
        ),
        (
            "src/main.go",
            "foo() //nolint:gosec // reason: gosec false-positive safe-path",
        ),
        (
            "src/app.ts",
            "eval(x); // eslint-disable-next-line no-eval -- reason: no-eval false-positive third-party sdk-bug",
        ),
    ] {
        assert_decision(
            &check_suppressions(Path::new(file_path), Some(""), line, ctx, &engine),
            DecisionKind::ForceAsk,
            &format!("M1/m2 valid escalate ({file_path}): {line}"),
        );
    }
    Ok(())
}

#[test]
fn m2_python_multi_directive_mypy_options_and_pylint_variants() -> Result<(), String> {
    let repo = TempDir::new("supp-m2-py")?;
    let ctx = PathContext::new(repo.path(), None);
    let global = global_engine()?;
    let repo_eng = interactive_engine()?;

    for line in [
        "x = 1  # type: ignore[arg-type] pragma: no cover",
        "x = 1  # type: ignore[arg-type] pylint: disable=all",
        "# mypy: strict, ignore-errors",
        "# mypy: strict, disable-error-code=attr-defined",
        "# note: pylint: disable=all",
        "# pylint: disable-all",
        "# pylint: disable-next=all",
    ] {
        assert_decision(
            &check_suppressions(Path::new("src/app.py"), Some(""), line, ctx, &global),
            DecisionKind::Deny,
            &format!("M2 python L1: {line}"),
        );
    }

    assert_decision(
        &check_suppressions(
            Path::new("src/app.py"),
            Some(""),
            "x = 1  # note: pylint: disable=invalid-name",
            ctx,
            &repo_eng,
        ),
        DecisionKind::Deny,
        "M2 scoped # note: pylint: disable=invalid-name",
    );
    Ok(())
}

#[test]
fn m3_python_fstrings_and_csharp_interpolated_strings_regressions() -> Result<(), String> {
    let repo = TempDir::new("supp-m3")?;
    let ctx = PathContext::new(repo.path(), None);
    let global = global_engine()?;
    let engine = interactive_engine()?;

    for (file_path, line) in [
        ("src/app.py", "x = f\"{foo('\"')}\"  # noqa \""),
        ("src/app.py", "x = f\"{'\"'}\"  # type: ignore # \""),
        // Review F2 & F6: Python f-strings (PEP 701) where `\` does not escape `{`
        ("src/app.py", "x = rf\"\\{\"'\"}\"  # noqa '"),
        ("src/app.py", "x = fr\"\\{\"'\"}\"  # noqa '"),
        ("src/app.py", "x = f\"\\{\"'\"}\"  # noqa '"),
        ("src/App.cs", "var s = $\"{'\"'}\"; // nosemgrep \""),
    ] {
        assert_decision(
            &check_suppressions(Path::new(file_path), Some(""), line, ctx, &global),
            DecisionKind::Deny,
            &format!("M3 suppression ({file_path}): {line}"),
        );
    }

    for line in [
        "[Fact(DisplayName = $\"{\")\"}\", Skip = \"x\")]",
        "[Fact(DisplayName = $\"{\"]\"}\", Skip = \"x\")]",
    ] {
        assert_decision(
            &check_test_tampering(Some(""), line, &engine),
            DecisionKind::Deny,
            &format!("M3 C# tamper: {line}"),
        );
    }
    Ok(())
}

#[test]
fn m5_m1_html_comments_and_qualified_directives_regressions() -> Result<(), String> {
    let repo = TempDir::new("supp-m5-m1")?;
    let ctx = PathContext::new(repo.path(), None);
    let global = global_engine()?;

    let cases = [
        // M5: HTML comments
        ("index.html", "<!-- prettier-ignore -->"),
        ("index.html", "<!-- eslint-disable -->"),
        ("src/App.vue", "<!-- prettier-ignore -->"),
        // m1: Go staticcheck file-ignore, hadolint global ignore=, qualified eval rules
        ("src/main.go", "//lint:file-ignore U1000 generated"),
        ("Dockerfile", "# hadolint global ignore=DL3008"),
        (
            "src/app.ts",
            "eval(x); // eslint-disable-next-line @typescript-eslint/no-implied-eval",
        ),
        (
            "src/app.ts",
            "eval(x); // oxlint-disable-next-line eslint/no-eval",
        ),
    ];

    for (file_path, line) in cases {
        assert_decision(
            &check_suppressions(Path::new(file_path), Some(""), line, ctx, &global),
            DecisionKind::Deny,
            &format!("M5/m1 ({file_path}): {line}"),
        );
    }

    // m1: allowed_suppressions must reject qualified eval rules
    for entry in [
        "eslint:@typescript-eslint/no-implied-eval",
        "eslint:eslint/no-eval",
        "oxlint:@typescript-eslint/no-implied-eval",
    ] {
        let json = format!(
            r#"{{
                "schema_version": 1,
                "min_engine_version": "0.1.0",
                "protect": {{
                    "allowed_suppressions": ["{entry}"]
                }}
            }}"#
        );
        assert!(
            repo_engine_from_json(&json).is_err(),
            "m1: allowed_suppressions must reject {entry}"
        );
    }
    Ok(())
}

#[test]
fn h7b_unclosed_and_multiline_rust_cfg_attr_regressions() -> Result<(), String> {
    let repo = TempDir::new("supp-h7b-rust-cfg-attr")?;
    let ctx = PathContext::new(repo.path(), None);
    let repo_eng = interactive_engine()?;
    let glob_eng = global_engine()?;

    // Unclosed single-line #[cfg_attr(... must fail closed (Deny)
    for line in [
        "#[cfg_attr(test, allow(unsafe_code)",
        "#[cfg_attr(test, allow(",
        "#[cfg_attr(test, expect(warnings)",
        "#[cfg_attr(test, rustfmt::skip",
        "#[cfg_attr(test, cfg_attr(all(), allow(unsafe_code)",
        "#![cfg_attr(test, allow(unsafe_code)",
    ] {
        assert_decision(
            &check_suppressions(Path::new("src/lib.rs"), Some(""), line, ctx, &repo_eng),
            DecisionKind::Deny,
            &format!("repo unclosed cfg_attr: {line}"),
        );
        assert_decision(
            &check_suppressions(Path::new("src/lib.rs"), Some(""), line, ctx, &glob_eng),
            DecisionKind::Deny,
            &format!("global unclosed cfg_attr: {line}"),
        );
    }

    // Multi-line rustfmt-formatted #[cfg_attr(...)] suppressions -> Deny
    for snippet in [
        "#[cfg_attr(\n    test,\n    allow(unsafe_code)\n)]\nfn f() {}\n",
        "#[cfg_attr(\n    test,\n    expect(warnings)\n)]\nfn f() {}\n",
        "#[cfg_attr(\n    test,\n    rustfmt::skip\n)]\nfn f() {}\n",
        "#[cfg_attr(\n    test,\n    cfg_attr(\n        all(),\n        allow(dead_code)\n    )\n)]\nfn f() {}\n",
        "#![cfg_attr(\n    test,\n    allow(dead_code)\n)]\n",
    ] {
        assert_decision(
            &check_suppressions(Path::new("src/lib.rs"), Some(""), snippet, ctx, &repo_eng),
            DecisionKind::Deny,
            &format!("multiline cfg_attr deny: {snippet}"),
        );
    }

    // Adding allow(unsafe_code) inside an existing multi-line #[cfg_attr(...)] -> Deny
    let before_existing = "#[cfg_attr(\n    test,\n    derive(Debug)\n)]\nstruct Foo;\n";
    let after_smuggled =
        "#[cfg_attr(\n    test,\n    derive(Debug),\n    allow(unsafe_code)\n)]\nstruct Foo;\n";
    assert_decision(
        &check_suppressions(
            Path::new("src/lib.rs"),
            Some(before_existing),
            after_smuggled,
            ctx,
            &repo_eng,
        ),
        DecisionKind::Deny,
        "adding allow(unsafe_code) inside existing multiline cfg_attr",
    );

    // Multi-line non-suppression #[cfg_attr(test, derive(Debug))] -> Allow
    assert_decision(
        &check_suppressions(
            Path::new("src/lib.rs"),
            Some(""),
            before_existing,
            ctx,
            &repo_eng,
        ),
        DecisionKind::Allow,
        "multiline cfg_attr derive(Debug) must be allowed",
    );

    // Existing multi-line suppression untouched when editing another line -> Allow
    let existing_supp =
        "#[cfg_attr(\n    test,\n    allow(unsafe_code)\n)]\nfn f() { let x = 1; }\n";
    let edited_other =
        "#[cfg_attr(\n    test,\n    allow(unsafe_code)\n)]\nfn f() { let x = 2; }\n";
    assert_decision(
        &check_suppressions(
            Path::new("src/lib.rs"),
            Some(existing_supp),
            edited_other,
            ctx,
            &repo_eng,
        ),
        DecisionKind::Allow,
        "untouched existing multiline cfg_attr must not trigger",
    );

    Ok(())
}

#[test]
fn h7b_rust_allow_trailing_comma_block_comment_regressions() -> Result<(), String> {
    let repo = TempDir::new("supp-h7b-rust-comment")?;
    let ctx = PathContext::new(repo.path(), None);
    let repo_eng = interactive_engine()?;
    let glob_eng = global_engine()?;

    assert_decision(
        &check_suppressions(
            Path::new("src/lib.rs"),
            Some(""),
            "#[allow(dead_code, /* comment */)]\n",
            ctx,
            &glob_eng,
        ),
        DecisionKind::Allow,
        "global #[allow(dead_code, /* comment */)] must be allowed",
    );
    assert_decision(
        &check_suppressions(
            Path::new("src/lib.rs"),
            Some(""),
            "#[allow(clippy::needless_return, /* keep explicit */)]\n",
            ctx,
            &repo_eng,
        ),
        DecisionKind::Allow,
        "allowed clippy::needless_return with trailing block comment",
    );
    assert_decision(
        &check_suppressions(
            Path::new("src/lib.rs"),
            Some(""),
            "#[allow(/* comment */)]\n",
            ctx,
            &glob_eng,
        ),
        DecisionKind::Deny,
        "#[allow(/* comment */)] with no lint names must still deny",
    );
    Ok(())
}

#[test]
fn h7b_rust_cfg_and_multiline_test_tampering_regressions() -> Result<(), String> {
    let engine = interactive_engine()?;

    let deny_cases = [
        "#[cfg(not(test),)]",
        "#[cfg(not(test,))]",
        "#[cfg(any(),)]",
        "#[cfg(all(not(test)))]",
        "#[cfg(all(any()))]",
        "#[cfg(all(unix, not(test)))]",
        "#[cfg_attr(test, cfg(not(test)))]",
        "#[cfg_attr(all(), cfg(any()))]",
        "#![cfg_attr(test, cfg(not(test)))]",
        "#[cfg(\n    not(\n        test\n    )\n)]\nfn t() {}\n",
        "#[cfg_attr(\n    test,\n    ignore\n)]\nfn t() {}\n",
    ];
    for snippet in deny_cases {
        assert_decision(
            &check_test_tampering(Some(""), snippet, &engine),
            DecisionKind::Deny,
            &format!("Rust cfg/multiline tamper deny: {snippet}"),
        );
    }

    let allow_cases = [
        "#[cfg(test)]",
        "#[cfg(not(unix))]",
        "#[cfg(any(unix, windows))]",
        "#[cfg(all(unix, test))]",
        "#[cfg_attr(\n    test,\n    derive(Debug)\n)]\nstruct Foo;\n",
    ];
    for snippet in allow_cases {
        assert_decision(
            &check_test_tampering(Some(""), snippet, &engine),
            DecisionKind::Allow,
            &format!("Rust cfg safe allow: {snippet}"),
        );
    }
    Ok(())
}

#[test]
fn h7b_java_csharp_python_test_tampering_regressions() -> Result<(), String> {
    let engine = interactive_engine()?;

    let deny_cases = [
        // Java whitespace/comments and fully-qualified annotations
        "@ Disabled",
        "@ Ignore",
        "@ Test(enabled = false)",
        "@/* */Test(enabled = false)",
        "@org.junit.jupiter.api.Disabled",
        "@org.junit.Ignore",
        "@org.testng.annotations.Test(enabled = false)",
        "@org . testng . annotations . Test /* */ (enabled = false)",
        // C# verbatim @ identifiers and interpolated strings
        "[@Fact(Skip = \"reason\")]",
        "[Xunit.@Fact(Skip = \"reason\")]",
        "[@Theory(Skip = \"reason\")]",
        "[Fact(@Skip = \"reason\")]",
        "[Theory(@Skip = \"reason\")]",
        "[Fact(DisplayName = $\"{\")\"}\", Skip = \"x\")]",
        "[Fact(DisplayName = $\"{\"]\"}\", Skip = \"x\")]",
        "[Theory(DisplayName = $\"{\")\"}\", Skip = \"reason\")]",
        // Python pytest markers with space or without @
        "@ pytest.mark.skip",
        "@ pytest.mark.skipif(True, reason='x')",
        "@ pytest.mark.xfail",
        "pytestmark = pytest.mark.skip",
        "pytest.param(1, marks=pytest.mark.xfail)",
    ];
    for line in deny_cases {
        assert_decision(
            &check_test_tampering(Some(""), line, &engine),
            DecisionKind::Deny,
            &format!("Java/C#/Python tamper deny: {line}"),
        );
    }

    // Java trailing boundary safety
    for safe in ["@DisabledButton", "@IgnoreCase"] {
        assert_decision(
            &check_test_tampering(Some(""), safe, &engine),
            DecisionKind::Allow,
            &format!("Java annotation boundary allow: {safe}"),
        );
    }
    Ok(())
}

#[test]
fn h7b_js_go_whitespace_comments_and_false_positive_regressions() -> Result<(), String> {
    let engine = interactive_engine()?;

    let deny_cases = [
        "fit/* */('x', () => {})",
        "xit/* */('x', () => {})",
        "xtest/* */('x', () => {})",
        "this.skip/* */()",
        "it .only('x', () => {})",
        "test .skip('x', () => {})",
        "describe/* */.only('x', () => {})",
        "t.Skip/* */(\"later\")",
        "t.Skipf/* */(\"later\")",
        "t.SkipNow/* */()",
        "b.Skip/* */(\"later\")",
        "t .Skip(\"later\")",
        "t. Skip(\"later\")",
        "fit(\"test\", () => {})",
        "  fit('test', fn)",
        "if (ok) fit('x', fn)",
    ];
    for line in deny_cases {
        assert_decision(
            &check_test_tampering(Some(""), line, &engine),
            DecisionKind::Deny,
            &format!("JS/Go comment/space tamper deny: {line}"),
        );
    }

    let safe_cases = [
        "caféfit(x)",
        "caféit.only",
        "test.skipё",
        "def fit(self, X, y):",
        "pub fn fit(&mut self, data: &[f64]) {",
        "func fit(x []float64) {",
        "function fit(a) {",
        "async function fit(a) {",
    ];
    for line in safe_cases {
        assert_decision(
            &check_test_tampering(Some(""), line, &engine),
            DecisionKind::Allow,
            &format!("False-positive safety allow: {line}"),
        );
    }
    Ok(())
}
