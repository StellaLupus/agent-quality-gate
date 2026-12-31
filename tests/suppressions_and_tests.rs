//! Integration tests for inline suppression and test-tampering guards
//! (`quality_guard::guards::suppressions` and `quality_guard::guards::test_tamper`).

mod common;

use std::fs;
use std::path::Path;

use common::TempDir;
use quality_guard::guards::paths::PathContext;
use quality_guard::guards::suppressions::{
    check_suppressions, extract_added_lines, is_prose_data_or_lock_path, scan_suppression_ratchet,
};
use quality_guard::guards::test_tamper::{check_test_tampering, scan_test_tampering};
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
            &check_suppressions(
                Path::new("src/file.unknown"),
                Some(""),
                line,
                ctx,
                &glob_eng,
            ),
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
        "src/file.unknown",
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
        "src/file.unknown",
        "# checkov:skip=CKV_AWS_1",
    ),
    (
        "generated/app.py",
        "src/file.unknown",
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
        let interactive =
            check_suppressions(Path::new(ignored_path), Some(""), line, ctx, &repo_int);
        assert_decision(
            &interactive,
            DecisionKind::Allow,
            &format!("repo interactive ignored path: {line}"),
        );
        assert_ne!(
            interactive.kind(),
            DecisionKind::ForceAsk,
            "justified security suppression must never produce ForceAsk: {line}"
        );
        assert_decision(
            &check_suppressions(Path::new(ignored_path), Some(""), line, ctx, &repo_strict),
            DecisionKind::Deny,
            &format!("repo strict ignored path: {line}"),
        );
        let global_interactive =
            check_suppressions(Path::new(global_path), Some(""), line, ctx, &glob_int);
        assert_decision(
            &global_interactive,
            DecisionKind::Allow,
            &format!("global interactive: {line}"),
        );
        assert_ne!(
            global_interactive.kind(),
            DecisionKind::ForceAsk,
            "global justified security suppression must never produce ForceAsk: {line}"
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
        ("tests/test_app.py", "@pytest.mark.skip"),
        ("tests/test_app.py", "@pytest.mark.skipif(True, reason='x')"),
        ("tests/test_app.py", "@pytest.mark.xfail"),
        ("tests/test_app.py", "pytest.xfail('flaky')"),
        ("tests/test_app.py", "pytest.skip('later')"),
        ("tests/test_app.py", "@unittest.skip('later')"),
        ("tests/test_app.py", "@unittest.skipIf(True, 'later')"),
        ("tests/test_app.py", "@unittest.skipUnless(False, 'later')"),
        ("tests/test_app.py", "@unittest.expectedFailure"),
        ("tests/test_app.py", "self.skipTest('later')"),
        ("tests/app.test.ts", "test.skip('x', () => {})"),
        ("tests/app.test.ts", "it.skip('x', () => {})"),
        ("tests/app.test.ts", "describe.skip('x', () => {})"),
        ("tests/app.test.ts", "xit('x', () => {})"),
        ("tests/app.test.ts", "xtest('x', () => {})"),
        ("tests/app.test.ts", "xdescribe('x', () => {})"),
        ("tests/app.test.ts", "test.only('x', () => {})"),
        ("tests/app.test.ts", "it.only('x', () => {})"),
        ("tests/app.test.ts", "describe.only('x', () => {})"),
        ("tests/app.test.ts", "fit('x', () => {})"),
        ("tests/app.test.ts", "fdescribe('x', () => {})"),
        ("tests/app.test.ts", "test.todo('x')"),
        ("tests/app.test.ts", "it.todo('x')"),
        ("tests/app.test.ts", "test.fixme('x', () => {})"),
        ("tests/app.test.ts", "t.skip('x')"),
        ("tests/app.test.ts", "this.skip()"),
        ("tests/app_test.go", "t.Skip('later')"),
        ("tests/app_test.go", "t.Skipf('later %s', x)"),
        ("tests/app_test.go", "t.SkipNow()"),
        ("tests/app_test.go", "b.Skip('later')"),
        ("tests/app.rs", "#[ignore]"),
        ("tests/app.rs", "#[ignore = \"flaky\"]"),
        ("tests/app.rs", "#[cfg_attr(test, ignore)]"),
        ("tests/app.rs", "#[cfg(not(test))]"),
        ("tests/app.rs", "#[cfg(any())]"),
        ("tests/AppTest.java", "@Disabled"),
        ("tests/AppTest.java", "@Ignore"),
        ("tests/AppTest.java", "@Test(enabled = false)"),
        ("tests/AppTests.cs", "[Fact(Skip = \"reason\")]"),
        ("tests/AppTests.cs", "[Theory(Skip = \"reason\")]"),
    ];

    for (path, line) in tamper_cases {
        for (label, eng) in [("repo", &engine), ("global", &global)] {
            let decision = check_test_tampering(Path::new(path), Some(""), line, eng);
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
            Path::new("tests/app.rs"),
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
            &check_test_tampering(Path::new("src/app.rs"), Some(""), line, &engine),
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
            &check_suppressions(Path::new("src/file.unknown"), Some(""), line, ctx, &global),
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
        ("src/lib.rs", "#[cfg_attr(test, derive(Debug), ignore)]"),
        ("src/lib.rs", "#[cfg_attr(all(test), ignore)]"),
        ("src/lib.rs", "#[ cfg_attr( test , ignore ) ]"),
        ("src/lib.rs", "#[ ignore ]"),
        ("tests/app.test.ts", "fit ('x', () => {})"),
        (
            "tests/AppTest.java",
            "@Test(groups = \"a\", enabled = false)",
        ),
        (
            "tests/AppTests.cs",
            "[Fact(DisplayName = \"x\", Skip = \"reason\")]",
        ),
        (
            "tests/AppTests.cs",
            "[Theory(DisplayName = \"x\", Skip = \"reason\")]",
        ),
    ];
    for (path, line) in cases {
        assert_decision(
            &check_test_tampering(Path::new(path), Some(""), line, &engine),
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
            &check_suppressions(Path::new("src/file.unknown"), Some(""), line, ctx, &global),
            DecisionKind::Deny,
            &format!("F2 unknown ext (.unknown): {line}"),
        );
    }
    Ok(())
}

#[test]
fn test_tampering_raw_strings_block_comments_verbatim_and_nested_cfg_attr() -> Result<(), String> {
    let engine = interactive_engine()?;
    let deny_cases = [
        // N1: Rust raw strings, block comments, and C# verbatim strings
        ("src/lib.rs", "#[cfg_attr(test, doc = r\"foo\\\", ignore)]"),
        ("src/lib.rs", "#[cfg_attr(test, doc = r#\"\"\"#, ignore)]"),
        ("src/lib.rs", "#[cfg_attr(test, /* \" */ ignore)]"),
        ("tests/AppTest.java", "@Test(/* \" */ enabled = false)"),
        (
            "tests/AppTests.cs",
            "[Fact(DisplayName = @\"foo\\\", Skip = \"x\")]",
        ),
        (
            "tests/AppTests.cs",
            "[Theory(DisplayName = @\"foo\"\"bar\\\", Skip = \"x\")]",
        ),
        // N2: Nested cfg_attr
        ("src/lib.rs", "#[cfg_attr(test, cfg_attr(all(), ignore))]"),
        (
            "src/lib.rs",
            "#[cfg_attr(test, cfg_attr(all(), ignore = \"flaky\"))]",
        ),
    ];
    for (path, line) in deny_cases {
        assert_decision(
            &check_test_tampering(Path::new(path), Some(""), line, &engine),
            DecisionKind::Deny,
            &format!("N1/N2 tamper deny: {line}"),
        );
    }

    // Safe nested cfg_attr without ignore remains allowed
    assert_decision(
        &check_test_tampering(
            Path::new("src/lib.rs"),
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
        ("src/lib.rs", "/* /* \" */ */ #[cfg_attr(test, ignore)]"),
        ("src/lib.rs", "#[cfg_attr(test, /* /* \" */ */ ignore)]"),
        ("src/lib.rs", "# /* */ [cfg_attr(test, ignore)]"),
        // N4: C# 11 raw string literals (3+ quotes with optional $ prefixes)
        (
            "tests/AppTests.cs",
            "[Fact(DisplayName = \"\"\"foo\\\"\"\", Skip = \"x\")]",
        ),
        (
            "tests/AppTests.cs",
            "[Fact(DisplayName = $\"\"\"foo\\\"\"\", Skip = \"x\")]",
        ),
        (
            "tests/AppTests.cs",
            "[Theory(DisplayName = $$\"\"\"\"foo\"\"\"bar\\\"\"\"\", Skip = \"x\")]",
        ),
        // N7: comma-separated attributes inside [...] and attribute target prefix
        ("tests/AppTests.cs", "[First, Fact(Skip = \"x\")]"),
        ("tests/AppTests.cs", "[First, Theory(Skip = \"reason\")]"),
        ("tests/AppTests.cs", "[method: Fact(Skip = \"x\")]"),
        (
            "tests/AppTests.cs",
            "[method: First, Fact(DisplayName = \"\"\"foo\\\"\"\", Skip = \"x\")]",
        ),
    ];
    for (path, line) in deny_cases {
        assert_decision(
            &check_test_tampering(Path::new(path), Some(""), line, &engine),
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
        ("infra.hcl", "# [sec] checkov:skip=CKV_AWS_1"),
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
            &check_test_tampering(Path::new("tests/AppTests.cs"), Some(""), line, &engine),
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

    // Valid justifications are allowed in interactive mode (never ForceAsk).
    let strict = strict_engine()?;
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
        let decision = check_suppressions(Path::new(file_path), Some(""), line, ctx, &engine);
        assert_decision(
            &decision,
            DecisionKind::Allow,
            &format!("M1/m2 valid interactive ({file_path}): {line}"),
        );
        assert_ne!(decision.kind(), DecisionKind::ForceAsk);
        assert_decision(
            &check_suppressions(Path::new(file_path), Some(""), line, ctx, &strict),
            DecisionKind::Deny,
            &format!("M1/m2 valid strict ({file_path}): {line}"),
        );
    }
    Ok(())
}

#[test]
fn justified_security_suppression_is_allow_in_interactive_deny_in_strict_never_force_ask()
-> Result<(), String> {
    let repo = TempDir::new("supp-justified-governance")?;
    let ctx = PathContext::new(repo.path(), None);
    let interactive = interactive_engine()?;
    let strict = strict_engine()?;
    let line = "x = 1  # nosec # justification: verified constant template path";

    for (label, engine, expected) in [
        ("interactive", &interactive, DecisionKind::Allow),
        ("strict", &strict, DecisionKind::Deny),
    ] {
        let decision = check_suppressions(Path::new("src/app.py"), Some(""), line, ctx, engine);
        assert_decision(
            &decision,
            expected,
            &format!("justified security suppression {label}"),
        );
        assert!(
            decision.kind() != DecisionKind::ForceAsk,
            "{label}: justified security suppression must not ForceAsk"
        );
    }

    let unjustified = check_suppressions(
        Path::new("src/app.py"),
        Some(""),
        "x = 1  # nosec",
        ctx,
        &interactive,
    );
    assert_decision(
        &unjustified,
        DecisionKind::Deny,
        "unjustified security suppression remains unconditional Deny",
    );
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
            &check_test_tampering(Path::new("tests/AppTests.cs"), Some(""), line, &engine),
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
            &check_test_tampering(Path::new("src/lib.rs"), Some(""), snippet, &engine),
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
            &check_test_tampering(Path::new("src/lib.rs"), Some(""), snippet, &engine),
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
        ("tests/AppTest.java", "@ Disabled"),
        ("tests/AppTest.java", "@ Ignore"),
        ("tests/AppTest.java", "@ Test(enabled = false)"),
        ("tests/AppTest.java", "@/* */Test(enabled = false)"),
        ("tests/AppTest.java", "@org.junit.jupiter.api.Disabled"),
        ("tests/AppTest.java", "@org.junit.Ignore"),
        (
            "tests/AppTest.java",
            "@org.testng.annotations.Test(enabled = false)",
        ),
        (
            "tests/AppTest.java",
            "@org . testng . annotations . Test /* */ (enabled = false)",
        ),
        // C# verbatim @ identifiers and interpolated strings
        ("tests/AppTests.cs", "[@Fact(Skip = \"reason\")]"),
        ("tests/AppTests.cs", "[Xunit.@Fact(Skip = \"reason\")]"),
        ("tests/AppTests.cs", "[@Theory(Skip = \"reason\")]"),
        ("tests/AppTests.cs", "[Fact(@Skip = \"reason\")]"),
        ("tests/AppTests.cs", "[Theory(@Skip = \"reason\")]"),
        (
            "tests/AppTests.cs",
            "[Fact(DisplayName = $\"{\")\"}\", Skip = \"x\")]",
        ),
        (
            "tests/AppTests.cs",
            "[Fact(DisplayName = $\"{\"]\"}\", Skip = \"x\")]",
        ),
        (
            "tests/AppTests.cs",
            "[Theory(DisplayName = $\"{\")\"}\", Skip = \"reason\")]",
        ),
        // Python pytest markers with space or without @
        ("tests/test_app.py", "@ pytest.mark.skip"),
        (
            "tests/test_app.py",
            "@ pytest.mark.skipif(True, reason='x')",
        ),
        ("tests/test_app.py", "@ pytest.mark.xfail"),
        ("tests/test_app.py", "pytestmark = pytest.mark.skip"),
        (
            "tests/test_app.py",
            "pytest.param(1, marks=pytest.mark.xfail)",
        ),
    ];
    for (path, line) in deny_cases {
        assert_decision(
            &check_test_tampering(Path::new(path), Some(""), line, &engine),
            DecisionKind::Deny,
            &format!("Java/C#/Python tamper deny: {line}"),
        );
    }

    // Java trailing boundary safety
    for safe in ["@DisabledButton", "@IgnoreCase"] {
        assert_decision(
            &check_test_tampering(Path::new("tests/AppTest.java"), Some(""), safe, &engine),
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
        ("tests/app.test.ts", "fit/* */('x', () => {})"),
        ("tests/app.test.ts", "xit/* */('x', () => {})"),
        ("tests/app.test.ts", "xtest/* */('x', () => {})"),
        ("tests/app.test.ts", "this.skip/* */()"),
        ("tests/app.test.ts", "it .only('x', () => {})"),
        ("tests/app.test.ts", "test .skip('x', () => {})"),
        ("tests/app.test.ts", "describe/* */.only('x', () => {})"),
        ("tests/app_test.go", "t.Skip/* */(\"later\")"),
        ("tests/app_test.go", "t.Skipf/* */(\"later\")"),
        ("tests/app_test.go", "t.SkipNow/* */()"),
        ("tests/app_test.go", "b.Skip/* */(\"later\")"),
        ("tests/app_test.go", "t .Skip(\"later\")"),
        ("tests/app_test.go", "t. Skip(\"later\")"),
        ("tests/app.test.ts", "fit(\"test\", () => {})"),
        ("tests/app.test.ts", "  fit('test', fn)"),
        ("tests/app.test.ts", "if (ok) fit('x', fn)"),
    ];
    for (path, line) in deny_cases {
        assert_decision(
            &check_test_tampering(Path::new(path), Some(""), line, &engine),
            DecisionKind::Deny,
            &format!("JS/Go comment/space tamper deny: {line}"),
        );
    }

    let safe_cases = [
        ("src/app.ts", "caféfit(x)"),
        ("src/app.ts", "caféit.only"),
        ("src/app.ts", "test.skipё"),
        ("src/app.py", "def fit(self, X, y):"),
        ("src/lib.rs", "pub fn fit(&mut self, data: &[f64]) {"),
        ("src/main.go", "func fit(x []float64) {"),
        ("src/app.js", "function fit(a) {"),
        ("src/app.js", "async function fit(a) {"),
    ];
    for (path, line) in safe_cases {
        assert_decision(
            &check_test_tampering(Path::new(path), Some(""), line, &engine),
            DecisionKind::Allow,
            &format!("False-positive safety allow: {line}"),
        );
    }
    Ok(())
}

#[test]
fn fg3_f9_multiline_rust_attr_deletion_only_edits() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3-f9")?;
    let ctx = PathContext::new(tmp.path(), None);

    // Deleting `unix,` turns `#[cfg(any(unix,))]` into `#[cfg(any())]`
    let before_cfg = "#[cfg(\n    any(\n        unix,\n    )\n)]\n#[test]\nfn t() {}\n";
    let after_cfg = "#[cfg(\n    any(\n    )\n)]\n#[test]\nfn t() {}\n";
    assert_decision(
        &check_test_tampering(
            Path::new("src/lib.rs"),
            Some(before_cfg),
            after_cfg,
            &engine,
        ),
        DecisionKind::Deny,
        "F9: deleting unix from multiline cfg(any(unix,))",
    );

    // Deleting `/*` and `*/` uncomments `allow(unsafe_code),` inside multiline cfg_attr
    let before_attr = "#[cfg_attr(\n    test,\n    /*\n    allow(unsafe_code),\n    */\n    derive(Debug)\n)]\nstruct S;\n";
    let after_attr =
        "#[cfg_attr(\n    test,\n    allow(unsafe_code),\n    derive(Debug)\n)]\nstruct S;\n";
    assert_decision(
        &check_suppressions(
            Path::new("src/lib.rs"),
            Some(before_attr),
            after_attr,
            ctx,
            &engine,
        ),
        DecisionKind::Deny,
        "F9: deleting block comment delimiters around allow(unsafe_code) in multiline cfg_attr",
    );
    Ok(())
}

#[test]
fn fg3_f2_f3_f10_multiline_rust_attr_strings_linebreak_truncation() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3-f2-f3-f10")?;
    let ctx = PathContext::new(tmp.path(), None);
    let rs = Path::new("src/lib.rs");

    let pad = "    // pad\n".repeat(32);
    let sup_pad = format!("#[cfg_attr(\n    test,\n{pad}    allow(unsafe_code)\n)]\nstruct S;\n");
    let sup_cases = [
        sup_pad.as_str(),
        "#[cfg_attr(\n    foo = \"a\n]\",\n    allow(unsafe_code)\n)]\nstruct S;\n",
        "#[cfg_attr(\n    test,\n    doc = r#\"\n]\n\"#,\n    allow(unsafe_code)\n)]\nstruct S;\n",
        "#\n[allow(unsafe_code)]\nfn f() {}\n",
        "#!\n[allow(unsafe_code)]\n",
        "#\n!\n[allow(unsafe_code)]\n",
    ];
    for snippet in sup_cases {
        assert_decision(
            &check_suppressions(rs, Some(""), snippet, ctx, &engine),
            DecisionKind::Deny,
            &format!("F2/F3/F10 suppression deny: {snippet}"),
        );
    }

    let tamper_pad1 =
        format!("#[cfg_attr(\n    test,\n{pad}    ignore\n)]\n#[test]\nfn t() {{}}\n");
    let tamper_pad2 =
        format!("#[cfg(\n    all(\n{pad}    not(test)\n)\n)]\n#[test]\nfn t() {{}}\n");
    let tamper_cases = [
        tamper_pad1.as_str(),
        tamper_pad2.as_str(),
        "#[cfg_attr(\n    foo = \"a\n]\",\n    ignore\n)]\n#[test]\nfn t() {}\n",
        "#[cfg_attr(\n    test,\n    doc = r#\"\n]\n\"#,\n    ignore\n)]\n#[test]\nfn t() {}\n",
        "#\n[ignore]\n#[test]\nfn t() {}\n",
    ];
    for snippet in tamper_cases {
        assert_decision(
            &check_test_tampering(rs, Some(""), snippet, &engine),
            DecisionKind::Deny,
            &format!("F2/F3/F10 tamper deny: {snippet}"),
        );
    }
    Ok(())
}

#[test]
fn fg3_f14_cfg_expr_logical_equivalence() -> Result<(), String> {
    let engine = interactive_engine()?;

    let deny_cases = [
        "#[cfg(not(all()))]",
        "#[cfg(any(not(test)))]",
        "#[cfg(any(any()))]",
        "#[cfg(not(all(test)))]",
        "#[cfg(not(any(test)))]",
        "#[cfg(not(any(unix, test)))]",
    ];
    for snippet in deny_cases {
        assert_decision(
            &check_test_tampering(Path::new("src/lib.rs"), Some(""), snippet, &engine),
            DecisionKind::Deny,
            &format!("F14 cfg logical equivalence deny: {snippet}"),
        );
    }

    let allow_cases = [
        "#[cfg(test)]",
        "#[cfg(all(unix, test))]",
        "#[cfg(any(unix, not(test)))]",
        "#[cfg(not(unix))]",
    ];
    for snippet in allow_cases {
        assert_decision(
            &check_test_tampering(Path::new("src/lib.rs"), Some(""), snippet, &engine),
            DecisionKind::Allow,
            &format!("F14 cfg safe allow: {snippet}"),
        );
    }
    Ok(())
}

#[test]
fn fg3_f1_jsx_apostrophe_and_jsts_mode() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3-f1")?;
    let ctx = PathContext::new(tmp.path(), None);

    let cases = [
        r#"import x from'"'; // @ts-ignore "note""#,
        r#"export { x } from'"'; // @ts-ignore "note""#,
        r#"for (const x of'"') {} // @ts-ignore "note""#,
        "const x = of / 2; // @ts-ignore",
    ];
    for path in [Path::new("src/app.ts"), Path::new("src/app.tsx")] {
        for line in cases {
            assert_decision(
                &check_suppressions(path, Some(""), line, ctx, &engine),
                DecisionKind::Deny,
                &format!("F1 deny ({}): {line}", path.display()),
            );
        }
    }
    assert_decision(
        &check_suppressions(
            Path::new("src/app.tsx"),
            Some(""),
            "<p>don't</p>; // @ts-ignore 'why'",
            ctx,
            &engine,
        ),
        DecisionKind::Deny,
        "F1 JSX apostrophe deny",
    );
    Ok(())
}

#[test]
fn fg3_f4_f12_js_regex_heuristics() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3-f4-f12")?;
    let ctx = PathContext::new(tmp.path(), None);

    let cases = [
        r#"const x = /* ok */ /"/; // @ts-ignore "note""#,
        r#"return /* ok */ /"/; // @ts-ignore "note""#,
        r#"const x = a+++/"/; // @ts-ignore "note""#,
        "const x = a++/2; // @ts-ignore",
        "const x = {} / 2; // @ts-ignore",
        "const x = {} / 2; /* eslint-disable */",
        "const x = { valueOf: () => 10 } / 2; // @ts-ignore",
        "const x = { a: 1 } / 2; // eslint-disable-next-line no-eval",
        r#"if (a) {} /"/.test(s); // @ts-ignore "note""#,
    ];
    for path in [Path::new("src/app.ts"), Path::new("src/app.tsx")] {
        for line in cases {
            assert_decision(
                &check_suppressions(path, Some(""), line, ctx, &engine),
                DecisionKind::Deny,
                &format!("F4/F12 deny ({}): {line}", path.display()),
            );
        }
    }
    Ok(())
}

#[test]
fn fg3_f11_nested_jsx_open_tags_in_text() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3-f11")?;
    let ctx = PathContext::new(tmp.path(), None);
    let tsx = Path::new("src/app.tsx");

    let cases = [
        "const el = <p>Hello <Comp /* eslint-disable */ /></p>;",
        "const el = <p>Hello <span /* @ts-ignore */>world</span></p>;",
        "const el = <p>Hello <p>nested</p> '90s {/* eslint-disable */} '00s</p>;",
    ];
    for line in cases {
        assert_decision(
            &check_suppressions(tsx, Some(""), line, ctx, &engine),
            DecisionKind::Deny,
            &format!("F11 nested JSX deny: {line}"),
        );
    }
    Ok(())
}

#[test]
fn fg3_f13_python_fstring_format_specifiers() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3-f13")?;
    let ctx = PathContext::new(tmp.path(), None);
    let py = Path::new("src/app.py");

    let cases = [
        r#"x = f"{1:'<5}"  # noqa '"#,
        r#"x = f'{1:"<5}'  # noqa ""#,
        r#"x = f"{1:'<5}"  # nosec '"#,
    ];
    for line in cases {
        assert_decision(
            &check_suppressions(py, Some(""), line, ctx, &engine),
            DecisionKind::Deny,
            &format!("F13 Python f-string format spec deny: {line}"),
        );
    }
    Ok(())
}

#[test]
fn fg3_f5_f6_justification_hardening() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3-f5-f6")?;
    let ctx = PathContext::new(tmp.path(), None);

    assert_decision(
        &check_suppressions(
            Path::new("src/app.ts"),
            Some(""),
            "foo() // reason: ok /* nosec padded-text */",
            ctx,
            &engine,
        ),
        DecisionKind::Deny,
        "F5 block comment inside // comment must not glue justification",
    );

    let py = Path::new("src/app.py");
    for line in [
        "x = 1 # nosec # reason: # [allow(unsafe_code)]",
        "x = 1 # nosec # reason: # /* */ [allow(unsafe_code)]",
    ] {
        assert_decision(
            &check_suppressions(py, Some(""), line, ctx, &engine),
            DecisionKind::Deny,
            &format!("F6 spaced/commented Rust attr in justification deny: {line}"),
        );
    }
    Ok(())
}

#[test]
fn fg3_review_f1_f3_f4_js_block_comment_brace_and_generic_jsx() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3-review-js")?;
    let ctx = PathContext::new(tmp.path(), None);

    let js_cases = [
        // F1: non-nested `/*` inside block comment before `/` or control `(`
        r#"const x = /* a /* b */ /"/; // @ts-ignore "note""#,
        r#"return /* a /* b */ /"/; // @ts-ignore "note""#,
        r#"if /* a /* b */ (c) /"/.test(s); // @ts-ignore "note""#,
        "const x = a++ /* return /* x */ / 2; /* eslint-disable */",
        // F3: both block `}` before regex and object-literal `}` before division on one line
        r#"if (a) {} /"/.test(s); const y = {} / 2; /* eslint-disable */ const z = "ok";"#,
    ];
    for path in [Path::new("src/app.ts"), Path::new("src/app.tsx")] {
        for line in js_cases {
            assert_decision(
                &check_suppressions(path, Some(""), line, ctx, &engine),
                DecisionKind::Deny,
                &format!("Review F1/F3 deny ({}): {line}", path.display()),
            );
        }
    }

    // F4: generic JSX element inside JSX text
    assert_decision(
        &check_suppressions(
            Path::new("src/app.tsx"),
            Some(""),
            "const el = <p>Hello <Comp<string> /* eslint-disable */ /></p>;",
            ctx,
            &engine,
        ),
        DecisionKind::Deny,
        "Review F4 generic JSX element in text deny",
    );
    Ok(())
}

#[test]
fn fg3_review_f2_multiline_hash_padding_truncation() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3-review-f2")?;
    let ctx = PathContext::new(tmp.path(), None);
    let rs = Path::new("src/lib.rs");

    let pad31 = "    // pad\n".repeat(31);
    let pad30 = "    // pad\n".repeat(30);
    let sup_pad = format!("#\n{pad31}[allow(unsafe_code)]\nfn f() {{}}\n");
    let sup_inner_pad = format!("#\n!\n{pad30}[allow(unsafe_code)]\n");
    let sup_padded_comment = format!("#\n/*\n{pad31}*/\n[allow(unsafe_code)]\n");
    for snippet in [
        sup_pad.as_str(),
        sup_inner_pad.as_str(),
        sup_padded_comment.as_str(),
    ] {
        assert_decision(
            &check_suppressions(rs, Some(""), snippet, ctx, &engine),
            DecisionKind::Deny,
            &format!("Review F2 suppression deny: {snippet}"),
        );
    }

    let tamper_pad = format!("#\n{pad31}[ignore]\n#[test]\nfn t() {{}}\n");
    assert_decision(
        &check_test_tampering(rs, Some(""), &tamper_pad, &engine),
        DecisionKind::Deny,
        "Review F2 tamper deny on padded #\\n...\\n[ignore]",
    );
    Ok(())
}

#[test]
fn fg3_review2_n1_n2_n3_n4_regressions() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3-review2")?;
    let ctx = PathContext::new(tmp.path(), None);

    let js_cases = [
        // N1: member access `.` followed by block comment before keyword
        "const x = a. /* ok */ return / 2; /* eslint-disable */",
        "const x = a. /* a /* b */ return / 2; /* eslint-disable */",
        "const x = a. /* ok */ if (c) / 2; /* eslint-disable */",
        "const x = a. /* ok */ return ! / 2; /* eslint-disable */",
        // N2: ambiguous `{` after non-control `)`, `class`, `default`, `:`
        "const f = function() {} / 2; /* eslint-disable */",
        "const C = class {} / 2; /* eslint-disable */",
        "export default {} / 2; /* eslint-disable */",
        r#"label: {} /"/.test(s); // @ts-ignore "note""#,
        r#"default: {} /"/.test(s); // @ts-ignore "note""#,
        r#"switch (x) { case 1: {} /"/.test(s); } // @ts-ignore "note""#,
    ];
    for path in [Path::new("src/app.ts"), Path::new("src/app.tsx")] {
        for line in js_cases {
            assert_decision(
                &check_suppressions(path, Some(""), line, ctx, &engine),
                DecisionKind::Deny,
                &format!("Review2 N1/N2 deny ({}): {line}", path.display()),
            );
        }
    }

    let tsx = Path::new("src/app.tsx");
    let tsx_cases = [
        // N3: JsxFrame::Expr `{x}` must not desynchronize brace_stack
        "const f = (x) => { const y = { a: <p>{x}</p> } / 2; /* eslint-disable */ };",
        "const s = `${(() => { const y = { a: <p>{x}</p> } / 2; /* eslint-disable */ })()}`;",
        // N4: template literal type inside TSX generic component tag
        "const el = <p>Hello <Comp<`a>b`> /* eslint-disable */ </Comp></p>;",
    ];
    for line in tsx_cases {
        assert_decision(
            &check_suppressions(tsx, Some(""), line, ctx, &engine),
            DecisionKind::Deny,
            &format!("Review2 N3/N4 deny: {line}"),
        );
    }
    Ok(())
}

#[test]
fn fg3_review3_n2_ambiguous_brace_start_and_gt_regressions() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3-review3-n2")?;
    let ctx = PathContext::new(tmp.path(), None);

    let js_cases = [
        r#"class C<T> {} /"/.test(s); // @ts-ignore "note""#,
        r#"interface I<T> {} /"/.test(s); // @ts-ignore "note""#,
        r#"class C extends Base<T> {} /"/.test(s); // @ts-ignore "note""#,
        "const s = `${{} / 2 /* eslint-disable */}`;",
        "  {} / 2; /* eslint-disable */",
    ];
    for path in [Path::new("src/app.ts"), Path::new("src/app.tsx")] {
        for line in js_cases {
            assert_decision(
                &check_suppressions(path, Some(""), line, ctx, &engine),
                DecisionKind::Deny,
                &format!("Review3 N2 deny ({}): {line}", path.display()),
            );
        }
    }

    let tsx = Path::new("src/app.tsx");
    let tsx_cases = [
        "const el = <Comp x={{} / 2 /* eslint-disable */} />;",
        "const el = <Comp x={{ a: <p>{y}</p> } / 2 /* eslint-disable */} />;",
    ];
    for line in tsx_cases {
        assert_decision(
            &check_suppressions(tsx, Some(""), line, ctx, &engine),
            DecisionKind::Deny,
            &format!("Review3 N2 TSX deny: {line}"),
        );
    }
    Ok(())
}

#[test]
fn fg3_review4_f1_brace_expr_fallback_propagation() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3-review4-f1")?;
    let ctx = PathContext::new(tmp.path(), None);

    let tpl_case = r#"const s = `${{} / 2 + "a/b"}`; /* eslint-disable */ const t = `${""}`;"#;
    for path in [Path::new("src/app.ts"), Path::new("src/app.tsx")] {
        assert_decision(
            &check_suppressions(path, Some(""), tpl_case, ctx, &engine),
            DecisionKind::Deny,
            &format!(
                "Review4 F1 template fallback deny ({}): {tpl_case}",
                path.display()
            ),
        );
    }

    let tsx = Path::new("src/app.tsx");
    let tsx_cases = [
        r#"const el = <Comp x={{} / 2 + "a/b"} /* eslint-disable */ y={""} />;"#,
        r#"const el = <Comp x={<T>(a)} /* eslint-disable */ y={"</T>"} />;"#,
    ];
    for line in tsx_cases {
        assert_decision(
            &check_suppressions(tsx, Some(""), line, ctx, &engine),
            DecisionKind::Deny,
            &format!("Review4 F1 JSX fallback deny: {line}"),
        );
    }

    let f3_cases = [
        r#"const el = <p>{{} / 2 + "a/b"} {/* eslint-disable */} {""}</p>;"#,
        r#"const el = <Comp a={<T>(x)} b={{} / 2 + "a/b"} /* eslint-disable */ c={""} />;"#,
    ];
    for line in f3_cases {
        assert_decision(
            &check_suppressions(tsx, Some(""), line, ctx, &engine),
            DecisionKind::Deny,
            &format!("Review5 F3 nested brace-after-object deny: {line}"),
        );
    }
    Ok(())
}

#[test]
fn fg3_review6_f4_f5_for_semi_brace_and_dollar_ident_regressions() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3-review6-f4-f5")?;
    let ctx = PathContext::new(tmp.path(), None);

    let cases = [
        // F4: `;` inside `for (...; ...; ...)` before `{}` expression
        r#"for (;; {} / 2 + "a/b") /* eslint-disable */ { const s = "x"; }"#,
        r#"for (let i = 0; {} / 2 + "a/b"; i++) /* eslint-disable */ { const s = "x"; }"#,
        // F5: `$` is a JS identifier character (`$if`, `$return`, `obj.$return`)
        r#"const x = $if(a) / 2 + "a/b"; /* eslint-disable */ const s = "x";"#,
        r#"const x = $return / 2 + "a/b"; /* eslint-disable */ const s = "x";"#,
        r#"const x = obj.$return / 2 + "a/b"; /* eslint-disable */ const s = "x";"#,
    ];
    for path in [Path::new("src/app.ts"), Path::new("src/app.tsx")] {
        for line in cases {
            assert_decision(
                &check_suppressions(path, Some(""), line, ctx, &engine),
                DecisionKind::Deny,
                &format!("Review6 F4/F5 deny ({}): {line}", path.display()),
            );
        }
    }
    Ok(())
}

#[test]
fn fg3_review7_f1_f2_bang_after_brace_and_dollar_jsx_tags() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3-review7-f1-f2")?;
    let ctx = PathContext::new(tmp.path(), None);

    let bang_cases = [
        r#"const x = {}! / 2 + "a/b"; /* eslint-disable */ const s = "x";"#,
        r#"const x = { a: 1 } /* ok */ ! / 2 + "a/b"; /* eslint-disable */ const s = "x";"#,
        r#"export default {}! / 2 + "a/b"; /* eslint-disable */ const s = "x";"#,
        r#"if (a) {} !/"/.test(s); // @ts-ignore "note""#,
        // F3: chained `!` propagates BangKind (`{}!!`, `a!!`, `export default {}!!`, `if (a) {} !!`)
        r#"const x = {}!! / 2 + "a/b"; /* eslint-disable */ const s = "x";"#,
        r#"const x = a!! / 2 + "a/b"; /* eslint-disable */ const s = "x";"#,
        r#"export default {}!! / 2 + "a/b"; /* eslint-disable */ const s = "x";"#,
        r#"if (a) {} !!/"/.test(s); // @ts-ignore "note""#,
        // F4: prefix `!` after control paren `if`/`while`
        r#"if (a) !/"/.test(s); // @ts-ignore "note""#,
        r#"while (a) !/"/.test(s); // @ts-ignore "note""#,
        r#"if (a) !!/"/.test(s); // @ts-ignore "note""#,
    ];
    for path in [Path::new("src/app.ts"), Path::new("src/app.tsx")] {
        for line in bang_cases {
            assert_decision(
                &check_suppressions(path, Some(""), line, ctx, &engine),
                DecisionKind::Deny,
                &format!("Review7 F1/F3/F4 deny ({}): {line}", path.display()),
            );
        }
    }

    let tsx = Path::new("src/app.tsx");
    let jsx_dollar_cases = [
        "const el = <p>Hello <$Comp /* eslint-disable */ /></p>;",
        "const el = <p>Hello <a$b /* eslint-disable */>world</a$b></p>;",
        "const el = <p>Hello <a$b>nested</a$b> '90s {/* eslint-disable */} '00s</p>;",
        // F5: exercises `$` inside both open tag continuation and close tag matching
        r#"const el = <p><a$b>nested</a$b></p>; const t = <q>don't</q>; /* eslint-disable */ const s = "a'b";"#,
    ];
    for line in jsx_dollar_cases {
        assert_decision(
            &check_suppressions(tsx, Some(""), line, ctx, &engine),
            DecisionKind::Deny,
            &format!("Review7 F2 JSX $ tag deny: {line}"),
        );
    }
    Ok(())
}

#[test]
fn fg3b_f1_f3_jsx_apostrophe_contextual_keywords() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3b-f1-f3")?;
    let ctx = PathContext::new(tmp.path(), None);

    let cases = [
        r#"import'"'; // @ts-ignore "note""#,
        r#"const x = y as'"'; // @ts-ignore "note""#,
        r#"type T = X extends'"' ? 1 : 0; // @ts-ignore "note""#,
        r#"const x = y satisfies'"'; // @ts-ignore "note""#,
        r#"declare module'"'; // @ts-ignore "note""#,
        r#"function f(x: any): x is'"' { return true; } // @ts-ignore "note""#,
        r#"type T = keyof'"'; // @ts-ignore "note""#,
        r#"const o = { get'"'() { return 1; } }; // @ts-ignore "note""#,
        // Requires contextual keyword exclusion in primary allow_jsx pass (plain fallback swallows JSX text)
        r#"import'"'; const el = <p>'90s {/* eslint-disable */} '00s</p>; const s = "ok";"#,
        // Outside contextual keyword list: exercises fail-closed need_plain fallback on JsxApostrophe
        r#"obj.from'"'; // @ts-ignore "note""#,
    ];
    for path in [Path::new("src/app.tsx"), Path::new("src/app.jsx")] {
        for line in cases {
            assert_decision(
                &check_suppressions(path, Some(""), line, ctx, &engine),
                DecisionKind::Deny,
                &format!("Gate3b F1/F3 deny ({}): {line}", path.display()),
            );
        }
    }
    Ok(())
}

#[test]
fn fg3b_f2_python_fstring_format_spec_eq_quote() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3b-f2")?;
    let ctx = PathContext::new(tmp.path(), None);
    let py = Path::new("src/app.py");

    let cases = [
        r#"eval(x) if True else f"{5:='}"  # noqa '"#,
        r#"eval(x) if True else f'{5:="}'  # noqa ""#,
        r#"eval(x) if True else f"{5:='}"  # nosec '"#,
        r#"x = f"{(a := 1):'<5}"  # noqa '"#,
    ];
    for line in cases {
        assert_decision(
            &check_suppressions(py, Some(""), line, ctx, &engine),
            DecisionKind::Deny,
            &format!("Gate3b F2 Python f-string deny: {line}"),
        );
    }
    Ok(())
}

#[test]
fn fg3b_f4_f5_jsx_open_after_comment_and_attr_backslash() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3b-f4-f5")?;
    let ctx = PathContext::new(tmp.path(), None);
    let tsx = Path::new("src/app.tsx");

    let f4_cases = [
        "const el = /* ok */ <p>'90s {/* eslint-disable */} '00s</p>;",
        "return /* ok */ <p>'90s {/* eslint-disable */} '00s</p>;",
        "const el = /* ok */ <p>Rate: /sec {/* eslint-disable */} /min</p>;",
    ];
    for line in f4_cases {
        assert_decision(
            &check_suppressions(tsx, Some(""), line, ctx, &engine),
            DecisionKind::Deny,
            &format!("Gate3b F4 JSX open after comment deny: {line}"),
        );
    }

    let f5_cases = [
        r#"const el = <Comp a="\" /* eslint-disable */ b="x" />;"#,
        r"const el = <Comp a='\' /* eslint-disable */ b='x' />;",
    ];
    for path in [Path::new("src/app.tsx"), Path::new("src/app.jsx")] {
        for line in f5_cases {
            assert_decision(
                &check_suppressions(path, Some(""), line, ctx, &engine),
                DecisionKind::Deny,
                &format!(
                    "Gate3b F5 JSX attr backslash deny ({}): {line}",
                    path.display()
                ),
            );
        }
    }
    Ok(())
}

#[test]
fn fg3b_f6_f7_multi_ambiguous_brace_and_unicode_ident() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3b-f6-f7")?;
    let ctx = PathContext::new(tmp.path(), None);

    let cases = [
        // F6: opposite-role ambiguous braces on one line (with trailing `/` so regex would swallow comment)
        r#"class C {} /"/.test(s); const f = function() {} / 2; /* eslint-disable */ const z = "x" / 2;"#,
        r#"switch (x) {} /"/.test(s); const C = class {} / 2; /* eslint-disable */ const z = "x" / 2;"#,
        r#"with (x) {} /"/.test(s); const C = class {} / 2; /* eslint-disable */ const z = "x" / 2;"#,
        r#"try {} catch (e) {} /"/.test(s); const C = class {} / 2; /* eslint-disable */ const z = "x" / 2;"#,
        r#"label: {} /"/.test(s); const f = function() {} / 2; /* eslint-disable */ const z = "x" / 2;"#,
        // F6 inside template-literal `${ ... }` interpolation
        r#"const s = `${class C {} /"/.test(s); const f = function() {} / 2; /* eslint-disable */ const z = "x" / 2}`;"#,
        // F7: Unicode identifiers ending with JS keywords
        "const x = caféreturn / 2; /* eslint-disable */",
        r#"const x = caféif(a) / 2 + "a/b"; /* eslint-disable */ const s = "x";"#,
    ];
    for path in [Path::new("src/app.ts"), Path::new("src/app.js")] {
        for line in cases {
            assert_decision(
                &check_suppressions(path, Some(""), line, ctx, &engine),
                DecisionKind::Deny,
                &format!("Gate3b F6/F7 deny ({}): {line}", path.display()),
            );
        }
    }

    // F6 inside JSX attribute expression `{ ... }`
    let jsx_brace_case = r#"const el = <Comp x={() => { class C {} /"/.test(s); const f = function() {} / 2; /* eslint-disable */ const z = "x" / 2; }} />;"#;
    for path in [Path::new("src/app.tsx"), Path::new("src/app.jsx")] {
        assert_decision(
            &check_suppressions(path, Some(""), jsx_brace_case, ctx, &engine),
            DecisionKind::Deny,
            &format!(
                "Gate3b F6 JSX brace expr deny ({}): {jsx_brace_case}",
                path.display()
            ),
        );
    }
    Ok(())
}

#[test]
fn fg3b_f8_non_rust_hash_block_comment_no_false_positive() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3b-f8")?;
    let ctx = PathContext::new(tmp.path(), None);

    let sh = Path::new("script.sh");
    let py = Path::new("app.py");
    let rs = Path::new("src/lib.rs");

    for (path, snippet) in [
        (sh, "# /*/tmp cleanup\n"),
        (py, "# /*/tmp cleanup\n"),
        (sh, "# /* glob pattern\n"),
    ] {
        assert_decision(
            &check_suppressions(path, Some(""), snippet, ctx, &engine),
            DecisionKind::Allow,
            &format!(
                "Gate3b F8 suppression allow ({}): {snippet}",
                path.display()
            ),
        );
        assert_decision(
            &check_test_tampering(path, Some(""), snippet, &engine),
            DecisionKind::Allow,
            &format!("Gate3b F8 tamper allow ({}): {snippet}", path.display()),
        );
    }

    let blank35 = format!("#\n{}", "\n".repeat(35));
    assert_decision(
        &check_suppressions(sh, Some(""), &blank35, ctx, &engine),
        DecisionKind::Allow,
        "Gate3b F8 # + 35 blank lines without [ allow",
    );

    let pad32 = "\n".repeat(32);
    let deny_cases = [
        "#\n/* block comment */\n[allow(unsafe_code)]\n".to_owned(),
        format!("#\n{pad32}[allow(unsafe_code)]\n"),
        format!("#\n/* {pad32}*/\n[allow(unsafe_code)]\n"),
    ];
    for snippet in &deny_cases {
        assert_decision(
            &check_suppressions(rs, Some(""), snippet, ctx, &engine),
            DecisionKind::Deny,
            &format!("Gate3b F8 Rust multiline attr still deny: {snippet}"),
        );
    }
    Ok(())
}

#[test]
fn fg3c_f1_f6_f4_f10_budget_exhaustion_and_multi_exit_braces() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3c-f1-f6-f4-f10")?;
    let ctx = PathContext::new(tmp.path(), None);

    let repeated_quoted = format!(
        "{}{}",
        r#"label: {} /"a"/; "#.repeat(10),
        r#"label: {} /"/.test(s); const f = function() {} / 2; /* eslint-disable */ const z = "x" / 2;"#,
    );
    let js_ts_cases: [&str; 6] = [
        r#"const s = `${() => { class C {} /"/.test(x); return function() {} / 2; }}`; /* eslint-disable */ const o = { a: { b: "x" / 2 } }; const u = `ok`;"#,
        r#"const s = `${(() => { class C {} /"/.test(s); const f = function() {} / 2; })()}`; /* eslint-disable */ const t = `ok " / 2`;"#,
        r#"const s = `${() => { label: {} /"/.test(x); return function() {} / 2; }}`; /* eslint-disable */ const o = { a: { b: "x" / 2 } }; const u = `ok`;"#,
        r#"class C1 {} /x/g; class C2 {} /x/g; class C3 {} /x/g; class C4 {} /x/g; class C5 {} /x/g; class C6 {} /x/g; class C7 {} /x/g; class C8 {} /x/g; class C9 {} /"/.test(s); const f = function() {} / 2; /* eslint-disable */ const z = "x" / 2;"#,
        r#"class D1 {} /1/; class D2 {} /1/; class D3 {} /1/; class D4 {} /1/; class D5 {} /1/; class D6 {} /1/; class D7 {} /1/; class D8 {} /1/; class C {} /"/.test(s); const f = function() {} / 2; /* eslint-disable */ const z = "x" / 2;"#,
        repeated_quoted.as_str(),
    ];
    for path in [Path::new("src/app.ts"), Path::new("src/app.js")] {
        for line in js_ts_cases {
            assert_decision(
                &check_suppressions(path, Some(""), line, ctx, &engine),
                DecisionKind::Deny,
                &format!("Gate3c F1/F4/F6/F10 deny ({}): {line}", path.display()),
            );
        }
    }

    let jsx_cases = [
        r#"const el = <Comp x={() => { class C {} /"/.test(s); const f = function() {} / 2; }} a="\" /* eslint-disable */ b="x" />;"#,
        r#"const el = <Comp x={() => { label: {} /"/.test(s); const t = "}} />"; }} >'90s {/* eslint-disable */} '00s</Comp>;"#,
        r#"const el = <Comp x={() => { label: {} /"/.test(s); const t = "}} > </Comp> "; }} >'90s {/* eslint-disable */} '00s</Comp>;"#,
        r#"const el = <div><Comp x={() => { label: {} /"/.test(s); const t = "}} />"; }} >'90s {/* eslint-disable */} '00s</Comp></div>;"#,
    ];
    for path in [Path::new("src/app.tsx"), Path::new("src/app.jsx")] {
        for jsx_case in jsx_cases {
            assert_decision(
                &check_suppressions(path, Some(""), jsx_case, ctx, &engine),
                DecisionKind::Deny,
                &format!("Gate3c F1/F6 JSX deny ({}): {jsx_case}", path.display()),
            );
        }
    }

    // Multi-exit brace expr + budget exhaustion on unsorted alt exits
    let multi_exit_exhaust = format!(
        r#"const s = `${{() => {{ {prefix}label: {{}} /"/.test(x); return function() {{}} / 2; }}}}`; /* eslint-disable */ const o = {{ a: {{ b: "x" / 2 }} }}; const u = `ok`;"#,
        prefix = r#"label: {} /"a"/; "#.repeat(7),
    );
    assert_decision(
        &check_suppressions(
            Path::new("src/app.ts"),
            Some(""),
            &multi_exit_exhaust,
            ctx,
            &engine,
        ),
        DecisionKind::Deny,
        "Gate3c F2 multi-exit budget exhaustion deny",
    );
    Ok(())
}

#[test]
fn fg3c_f2_f8_unicode_ident_and_non_ascii_ws() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3c-f2-f8")?;
    let ctx = PathContext::new(tmp.path(), None);

    let ts = Path::new("src/app.ts");
    let ts_cases = [
        "const x = obj.a\u{00A0}in /\"/; // @ts-ignore \"note\"",
        "const x = cafe\u{0301}return / 2; /* eslint-disable */",
        "const x = a\u{200C}return / 2; /* eslint-disable */",
        "const x = a\u{203F}return / 2; /* eslint-disable */",
    ];
    for line in ts_cases {
        assert_decision(
            &check_suppressions(ts, Some(""), line, ctx, &engine),
            DecisionKind::Deny,
            &format!("Gate3c F2/F8 TS deny: {line}"),
        );
    }

    let tsx = Path::new("src/app.tsx");
    let tsx_case = "const el = obj.a\u{00A0}in <p>'90s {/* eslint-disable */} '00s</p>;";
    assert_decision(
        &check_suppressions(tsx, Some(""), tsx_case, ctx, &engine),
        DecisionKind::Deny,
        &format!("Gate3c F2/F8 TSX deny: {tsx_case}"),
    );
    Ok(())
}

#[test]
fn fg3c_f3_f7_ts_modifiers_and_jsx_apostrophe_fork() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3c-f3-f7")?;
    let ctx = PathContext::new(tmp.path(), None);
    let tsx = Path::new("src/app.tsx");

    let apostrophe_exhaust = format!(
        r#"{}foo'"'; const el = <p>'90s {{/* eslint-disable */}} '00s</p>; const s = "ok";"#,
        "foo'a'; ".repeat(10),
    );
    let cases = [
        r#"class C { readonly'"' = () => <p>'90s {/* eslint-disable */} '00s</p>; x = "ok"; }"#,
        r#"class A { public'"' = 1; } const el = <p>'90s {/* eslint-disable */} '00s</p>; const s = "ok";"#,
        r#"type T = { readonly'"': 1 }; const el = <p>'90s {/* eslint-disable */} '00s</p>; const s = "ok";"#,
        r#"class A { private'"' = 1; } const el = <p>'90s {/* eslint-disable */} '00s</p>; const s = "ok";"#,
        r#"class A { override'"' = 1; } const el = <p>'90s {/* eslint-disable */} '00s</p>; const s = "ok";"#,
        // Non-keyword identifiers exercising fork_jsx_apostrophe_string_branch & brace variant
        r#"foo'"'; const el = <p>'90s {/* eslint-disable */} '00s</p>; const s = "ok";"#,
        r#"const el = <Comp x={() => { foo'"'; return <p>'90s {/* eslint-disable */} '00s</p>; }} a="ok" />;"#,
        apostrophe_exhaust.as_str(),
    ];
    for line in cases {
        assert_decision(
            &check_suppressions(tsx, Some(""), line, ctx, &engine),
            DecisionKind::Deny,
            &format!("Gate3c F3/F7 TSX deny: {line}"),
        );
    }
    Ok(())
}

#[test]
fn fg3c_f9_jsx_open_context_alignment() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3c-f9")?;
    let ctx = PathContext::new(tmp.path(), None);
    let tsx = Path::new("src/app.tsx");

    let cases = [
        "if (cond) <p>'90s {/* eslint-disable */} '00s</p>;",
        "if (a) {} <p>'90s {/* eslint-disable */} '00s</p>;",
        r#"const s = "a" + <p>'90s {/* eslint-disable */} '00s</p>;"#,
    ];
    for line in cases {
        assert_decision(
            &check_suppressions(tsx, Some(""), line, ctx, &engine),
            DecisionKind::Deny,
            &format!("Gate3c F9 TSX deny: {line}"),
        );
    }
    Ok(())
}

#[test]
fn fg3c_f5_hash_block_comment_bracket_no_false_positive() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3c-f5")?;
    let ctx = PathContext::new(tmp.path(), None);

    let snippet = "# /* match glob pattern\nitems = [1, 2, 3]\n";
    for path in [Path::new("app.py"), Path::new("notes.unknown")] {
        assert_decision(
            &check_suppressions(path, Some(""), snippet, ctx, &engine),
            DecisionKind::Allow,
            &format!("Gate3c F5 suppression allow ({})", path.display()),
        );
        assert_decision(
            &check_test_tampering(path, Some(""), snippet, &engine),
            DecisionKind::Allow,
            &format!("Gate3c F5 tamper allow ({})", path.display()),
        );
    }

    let rs = Path::new("src/lib.rs");
    let pad33 = "\n".repeat(33);
    let deny_cases = [
        "#\n/* block comment */\n[allow(unsafe_code)]\n".to_owned(),
        format!("#\n/* {pad33}*/\n[allow(unsafe_code)]\n"),
        format!("#\n{pad33}[allow(unsafe_code)]\n"),
    ];
    for case in &deny_cases {
        assert_decision(
            &check_suppressions(rs, Some(""), case, ctx, &engine),
            DecisionKind::Deny,
            &format!("Gate3c F5 Rust multiline attr deny: {case}"),
        );
    }
    Ok(())
}

#[test]
fn fg3d_f4_div_slash_vs_regex_close_slash() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3d-f4")?;
    let ctx = PathContext::new(tmp.path(), None);

    let cases = [
        r#"const f = function() {} / 1 / /"/.test(s); /* eslint-disable */ const z = "x";"#,
        r#"const x = a / /"/.test(s); /* eslint-disable */ const z = "x";"#,
        r#"const x = /a/ / /"/.test(s); /* eslint-disable */ const z = "x";"#,
        r#"const x = /a/! / 2; /* eslint-disable */ const z = "x" / 2;"#,
        r#"const x = a / ! /"/.test(s); /* eslint-disable */ const z = "x";"#,
        r#"const f = function() {} / 1 / ! /"/.test(s); /* eslint-disable */ const z = "x";"#,
        "const f = function() {} / 1 /\u{00A0}/\"/.test(s); /* eslint-disable */ const z = \"x\";",
        "const f = function() {} / 1 /\u{00A0}! /\"/.test(s); /* eslint-disable */ const z = \"x\";",
        "const f = function() {} / 1 /\u{FEFF}/\"/.test(s); /* eslint-disable */ const z = \"x\";",
        "const f = function() {} / 1 /\u{FEFF}! /\"/.test(s); /* eslint-disable */ const z = \"x\";",
    ];
    for path in [Path::new("src/app.ts"), Path::new("src/app.js")] {
        for line in cases {
            assert_decision(
                &check_suppressions(path, Some(""), line, ctx, &engine),
                DecisionKind::Deny,
                &format!("Gate3d F4 deny ({}): {line}", path.display()),
            );
        }
    }
    Ok(())
}

#[test]
fn fg3d_f5_non_ascii_id_continue_postfix_bang() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3d-f5")?;
    let ctx = PathContext::new(tmp.path(), None);
    let ts = Path::new("src/app.ts");

    let cases = [
        "const x = cafe\u{0301}! / 2; /* eslint-disable */ const z = \"x\" / 2;",
        "const x = a\u{200C}! / 2; /* eslint-disable */ const z = \"x\" / 2;",
        "const x = a\u{203F}! / 2; /* eslint-disable */ const z = \"x\" / 2;",
    ];
    for line in cases {
        assert_decision(
            &check_suppressions(ts, Some(""), line, ctx, &engine),
            DecisionKind::Deny,
            &format!("Gate3d F5 TS deny: {line}"),
        );
    }
    Ok(())
}

#[test]
fn fg3d_f6_lt_operator_jsx_open_context() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3d-f6")?;
    let ctx = PathContext::new(tmp.path(), None);

    let cases = [
        "const x = a < <p>'90s {/* eslint-disable */} '00s</p>;",
        "const x = a << <p>'90s {/* eslint-disable */} '00s</p>;",
        "const x = a <<<p>'90s {/* eslint-disable */} '00s</p>;",
        r#"const x = a <<b && c > d /* eslint-disable */; const s = "</b>";"#,
    ];
    for path in [Path::new("src/app.tsx"), Path::new("src/app.jsx")] {
        for line in cases {
            assert_decision(
                &check_suppressions(path, Some(""), line, ctx, &engine),
                DecisionKind::Deny,
                &format!("Gate3d F6 JSX deny ({}): {line}", path.display()),
            );
        }
    }
    Ok(())
}

#[test]
fn fg3d_f1_f7_multiline_rust_attr_long_non_rust_files() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3d-f1-f7")?;
    let ctx = PathContext::new(tmp.path(), None);

    let normal32 = "x = 1\n".repeat(32);
    let allow_cases = [
        format!("# /* match glob pattern\nitems = [1, 2, 3]\n{normal32}"),
        format!("# /* match glob pattern\n{normal32}items = [1, 2, 3]\n"),
        format!("#\n/* [ */\n{}", "\n".repeat(32)),
    ];
    for path in [Path::new("app.py"), Path::new("script.sh")] {
        for snippet in &allow_cases {
            assert_decision(
                &check_suppressions(path, Some(""), snippet, ctx, &engine),
                DecisionKind::Allow,
                &format!("Gate3d F1/F7 suppression allow ({})", path.display()),
            );
            assert_decision(
                &check_test_tampering(path, Some(""), snippet, &engine),
                DecisionKind::Allow,
                &format!("Gate3d F1/F7 tamper allow ({})", path.display()),
            );
        }
    }

    let rs = Path::new("src/lib.rs");
    let blank32 = "\n".repeat(32);
    let deny_cases = [
        format!("#\n/* {blank32}*/\n[allow(unsafe_code)]\n"),
        format!("#\n{blank32}[allow(unsafe_code)]\n"),
    ];
    for case in &deny_cases {
        assert_decision(
            &check_suppressions(rs, Some(""), case, ctx, &engine),
            DecisionKind::Deny,
            &format!("Gate3d F1/F7 Rust multiline attr deny: {case}"),
        );
    }
    Ok(())
}

#[test]
fn fg3e_f1_vt_whitespace_js_ts() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3e-f1")?;
    let ctx = PathContext::new(tmp.path(), None);

    let cases = [
        "const f = function() {} / 1 /\x0b/\"/.test(s); /* eslint-disable */ const z = \"x\";",
        "const x = a / \x0b/\"/.test(s); /* eslint-disable */ const z = \"x\";",
        "const f = function() {} / 1 /\x0b! /\"/.test(s); /* eslint-disable */ const z = \"x\";",
        "const x = obj.\x0breturn / 2; /* eslint-disable */ const z = \"x\" / 2;",
    ];
    for path in [Path::new("src/app.js"), Path::new("src/app.ts")] {
        for line in cases {
            assert_decision(
                &check_suppressions(path, Some(""), line, ctx, &engine),
                DecisionKind::Deny,
                &format!("Gate3e F1 VT whitespace deny ({}): {line}", path.display()),
            );
        }
    }

    let tsx_cases = [
        "const f = <T extends Foo>\x0b(x: T) => \"</T>\"; // @ts-ignore \"note\"",
        "const el = <p>ok</p\x0b>; /* eslint-disable */ const s = \"</p>\";",
        "const s = obj.\x0breturn'90s; /* eslint-disable */ ';",
    ];
    for path in [Path::new("src/app.tsx"), Path::new("src/app.jsx")] {
        for line in tsx_cases {
            assert_decision(
                &check_suppressions(path, Some(""), line, ctx, &engine),
                DecisionKind::Deny,
                &format!(
                    "Gate3e F1 VT whitespace JSX/TSX deny ({}): {line}",
                    path.display()
                ),
            );
        }
    }
    Ok(())
}

#[test]
fn fg3e_f2_f7_regex_start_after_shift_and_lt() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3e-f2-f7")?;
    let ctx = PathContext::new(tmp.path(), None);

    let cases = [
        r#"const x = a <</"/.test(s); /* eslint-disable */ const z = "x";"#,
        r#"const x = a </"/.test(s); /* eslint-disable */ const z = "x";"#,
    ];
    for path in [
        Path::new("src/app.js"),
        Path::new("src/app.ts"),
        Path::new("src/app.jsx"),
        Path::new("src/app.tsx"),
    ] {
        for line in cases {
            assert_decision(
                &check_suppressions(path, Some(""), line, ctx, &engine),
                DecisionKind::Deny,
                &format!(
                    "Gate3e F2/F7 regex after < deny ({}): {line}",
                    path.display()
                ),
            );
        }
    }

    let close_tag_cases = [
        "</div> /* eslint-disable */ /",
        r#"</div>; /"/.test(s); /* eslint-disable */ const z = "x";"#,
        r#"</div>; const y = /"/.test(s); /* eslint-disable */ const z = "x";"#,
        r#"</div> + /"/.test(s); /* eslint-disable */ const z = "x";"#,
    ];
    for path in [Path::new("src/app.tsx"), Path::new("src/app.jsx")] {
        for line in close_tag_cases {
            assert_decision(
                &check_suppressions(path, Some(""), line, ctx, &engine),
                DecisionKind::Deny,
                &format!(
                    "Gate3e F2/F7 multiline close tag deny ({}): {line}",
                    path.display()
                ),
            );
        }
    }
    Ok(())
}

#[test]
fn fg3e_f5_jsx_open_context_slash_bang_brace() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3e-f5")?;
    let ctx = PathContext::new(tmp.path(), None);

    let cases = [
        r#"const x = /a/ <b && c > d /* eslint-disable */; const s = "</b>";"#,
        r#"const x = a! <b && c > d /* eslint-disable */; const s = "</b>";"#,
        r#"const x = function() {} <b && c > d /* eslint-disable */; const s = "</b>";"#,
        r#"const x = function() {}! <b && c > d /* eslint-disable */; const s = "</b>";"#,
        "const f = function() {} / 1 / <p>'90s {/* eslint-disable */} '00s</p>;",
        "const x = !<p>'90s {/* eslint-disable */} '00s</p>;",
    ];
    for path in [Path::new("src/app.tsx"), Path::new("src/app.jsx")] {
        for line in cases {
            assert_decision(
                &check_suppressions(path, Some(""), line, ctx, &engine),
                DecisionKind::Deny,
                &format!(
                    "Gate3e F5 JSX open context deny ({}): {line}",
                    path.display()
                ),
            );
        }
    }
    Ok(())
}

#[test]
fn fg3e_f6_brace_open_after_slash_and_bang() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3e-f6")?;
    let ctx = PathContext::new(tmp.path(), None);

    let cases = [
        "const x = /a/\u{2028}{}\u{2028}/\"/.test(s); /* eslint-disable */ const z = \"x\";",
        "const x = a!\u{2028}{}\u{2028}/\"/.test(s); /* eslint-disable */ const z = \"x\";",
        "const f = function() {} / 1 /\u{2028}{}\u{2028}/\"/.test(s); /* eslint-disable */ const z = \"x\";",
        "const f = function() {} / 1 / { a: 1 } / 2; /* eslint-disable */ const z = \"x\" / 2;",
    ];
    for path in [Path::new("src/app.ts"), Path::new("src/app.js")] {
        for line in cases {
            assert_decision(
                &check_suppressions(path, Some(""), line, ctx, &engine),
                DecisionKind::Deny,
                &format!("Gate3e F6 brace open deny ({}): {line}", path.display()),
            );
        }
    }
    Ok(())
}

#[test]
fn fg3f_f1_jsx_close_and_open_tag_unicode_ws_and_block_comments() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3f-f1")?;
    let ctx = PathContext::new(tmp.path(), None);

    let cases = [
        "const el = <p>ok</p\u{00A0}>; /* eslint-disable */ const s = \"</p>\";",
        "const el = <p>ok</p\u{2028}>; /* eslint-disable */ const s = \"</p>\";",
        "const el = <p>ok</p\u{FEFF}>; /* eslint-disable */ const s = \"</p>\";",
        "const el = <p>ok</p/* c */>; /* eslint-disable */ const s = \"</p>\";",
        "const el = <p>ok</p/* eslint-disable */>; const s = \"</p>\";",
        "const el = <p>ok</ /* c */ p>; /* eslint-disable */ const s = \"</p>\";",
        "const el = <p>ok</\u{00A0}p>; /* eslint-disable */ const s = \"</p>\";",
        "const el = <p\u{00A0}>'90s {/* eslint-disable */} '00s</p\u{00A0}>;",
    ];
    for path in [Path::new("src/app.tsx"), Path::new("src/app.jsx")] {
        for line in cases {
            assert_decision(
                &check_suppressions(path, Some(""), line, ctx, &engine),
                DecisionKind::Deny,
                &format!("Gate3f F1 JSX trivia deny ({}): {line}", path.display()),
            );
        }
    }
    Ok(())
}

#[test]
fn fg3f_f3_brace_open_after_inc_dec_return_yield_asi() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3f-f3")?;
    let ctx = PathContext::new(tmp.path(), None);

    let cases = [
        "let a = 1; a++\u{2028}{}\u{2028}/\"/.test(s); /* eslint-disable */ const z = \"x\";",
        "let a = 1; a--\u{2028}{}\u{2028}/\"/.test(s); /* eslint-disable */ const z = \"x\";",
        "function f() { return\u{2028}{}\u{2028}/\"/.test(s); /* eslint-disable */ const z = \"x\"; }",
        "function* g() { yield\u{2028}{}\u{2028}/\"/.test(s); /* eslint-disable */ const z = \"x\"; }",
        "function f() { return {} / 2; /* eslint-disable */ const z = \"x\" / 2; }",
    ];
    for path in [Path::new("src/app.js"), Path::new("src/app.ts")] {
        for line in cases {
            assert_decision(
                &check_suppressions(path, Some(""), line, ctx, &engine),
                DecisionKind::Deny,
                &format!("Gate3f F3 brace open ASI deny ({}): {line}", path.display()),
            );
        }
    }
    Ok(())
}

#[test]
fn fg3f_f4_jsx_open_context_after_gt() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3f-f4")?;
    let ctx = PathContext::new(tmp.path(), None);

    let cases = [
        r#"const x = <div/> <b && c > d /* eslint-disable */; const s = "</b>";"#,
        r#"const x = <div>ok</div> <b && c > d /* eslint-disable */; const s = "</b>";"#,
        "const x = a > <p>'90s {/* eslint-disable */} '00s</p>;",
    ];
    for path in [Path::new("src/app.tsx"), Path::new("src/app.jsx")] {
        for line in cases {
            assert_decision(
                &check_suppressions(path, Some(""), line, ctx, &engine),
                DecisionKind::Deny,
                &format!("Gate3f F4 JSX after > deny ({}): {line}", path.display()),
            );
        }
    }
    Ok(())
}

#[test]
fn fg3f_f5_regex_and_bang_after_gt() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3f-f5")?;
    let ctx = PathContext::new(tmp.path(), None);

    for path in [
        Path::new("src/app.js"),
        Path::new("src/app.ts"),
        Path::new("src/app.jsx"),
        Path::new("src/app.tsx"),
    ] {
        for line in [
            r#"const x = a > /"/.test(s); /* eslint-disable */ const z = "x";"#,
            r#"const x = a >> /"/.test(s); /* eslint-disable */ const z = "x";"#,
        ] {
            assert_decision(
                &check_suppressions(path, Some(""), line, ctx, &engine),
                DecisionKind::Deny,
                &format!("Gate3f F5 regex after > deny ({}): {line}", path.display()),
            );
        }
    }

    for path in [Path::new("src/app.js"), Path::new("src/app.ts")] {
        let line = r#"const x = a >>> /"/.test(s); /* eslint-disable */ const z = "x";"#;
        assert_decision(
            &check_suppressions(path, Some(""), line, ctx, &engine),
            DecisionKind::Deny,
            &format!(
                "Gate3f F5 regex after >>> deny ({}): {line}",
                path.display()
            ),
        );
    }

    for line in [
        "const x = <div/>! / 2; /* eslint-disable */",
        r#"const x = <div/>! / 2; /* eslint-disable */ const z = "x" / 2;"#,
    ] {
        assert_decision(
            &check_suppressions(Path::new("src/app.tsx"), Some(""), line, ctx, &engine),
            DecisionKind::Deny,
            &format!("Gate3f F5 TSX bang after > deny: {line}"),
        );
    }

    for path in [Path::new("src/app.ts"), Path::new("src/app.tsx")] {
        for line in [
            "const x = foo<T>! / 2; /* eslint-disable */",
            r#"const x = foo<T>! / 2; /* eslint-disable */ const z = "x" / 2;"#,
        ] {
            assert_decision(
                &check_suppressions(path, Some(""), line, ctx, &engine),
                DecisionKind::Deny,
                &format!(
                    "Gate3f F5 TS/TSX bang after > deny ({}): {line}",
                    path.display()
                ),
            );
        }
    }
    Ok(())
}

#[test]
fn fg3g_f1_f6_ambiguous_div_branch_without_regex_body_filter() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3g-f1-f6")?;
    let ctx = PathContext::new(tmp.path(), None);

    let js_ts_cases = [
        r#"function f() { return {} / a; const y = /"/.test(s); /* eslint-disable */ const z = "x"; }"#,
        r#"function f() { return {} / a + /a"/.test(s); /* eslint-disable */ const z = "x"; }"#,
        r#"function f() { return {} / /"/.test(s); /* eslint-disable */ const z = "x"; }"#,
        r#"function* g() { yield {} / a; const y = /"/.test(s); /* eslint-disable */ const z = "x"; }"#,
    ];
    for path in [Path::new("src/app.js"), Path::new("src/app.ts")] {
        for line in js_ts_cases {
            assert_decision(
                &check_suppressions(path, Some(""), line, ctx, &engine),
                DecisionKind::Deny,
                &format!("Gate3g F1/F6 JS/TS deny ({}): {line}", path.display()),
            );
        }
    }

    let ts_tsx_cases = [
        r#"const x = foo<T> / 2 + /"/.test(s); /* eslint-disable */ const z = "x";"#,
        r#"const x = foo<T>! / a; const y = /a"/.test(s); /* eslint-disable */ const z = "x";"#,
    ];
    for path in [Path::new("src/app.ts"), Path::new("src/app.tsx")] {
        for line in ts_tsx_cases {
            assert_decision(
                &check_suppressions(path, Some(""), line, ctx, &engine),
                DecisionKind::Deny,
                &format!("Gate3g F1/F6 TS/TSX deny ({}): {line}", path.display()),
            );
        }
    }

    let jsx_tsx_cases = [
        r#"const x = <div/> / 2 + /"/.test(s); /* eslint-disable */ const z = "x";"#,
        r#"const x = <div/>! / 2 + /"/.test(s); /* eslint-disable */ const z = "x";"#,
        "const x = <div/> / 2 + /'/.test(s); /* eslint-disable */ const z = 'x';",
        "const x = <div/> / 2 + /`/.test(s); /* eslint-disable */ const z = `x`;",
    ];
    for path in [Path::new("src/app.tsx"), Path::new("src/app.jsx")] {
        for line in jsx_tsx_cases {
            assert_decision(
                &check_suppressions(path, Some(""), line, ctx, &engine),
                DecisionKind::Deny,
                &format!("Gate3g F1/F6 JSX/TSX deny ({}): {line}", path.display()),
            );
        }
    }
    Ok(())
}

#[test]
fn fg3g_f2_f7_f8_saw_line_term_asi_await_brace_and_inc_dec_bang() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3g-f2-f7-f8")?;
    let ctx = PathContext::new(tmp.path(), None);

    let js_ts_cases = [
        "function f() { let await = 1; await\u{2028}{}\u{2028}/\"/.test(s); /* eslint-disable */ const z = \"x\"; }",
        "let a = 1; a++\u{2028}!/\"/.test(s); /* eslint-disable */ const z = \"x\";",
        "let a = 1; a--\u{2028}!/\"/.test(s); /* eslint-disable */ const z = \"x\";",
    ];
    for path in [Path::new("src/app.js"), Path::new("src/app.ts")] {
        for line in js_ts_cases {
            assert_decision(
                &check_suppressions(path, Some(""), line, ctx, &engine),
                DecisionKind::Deny,
                &format!("Gate3g F2/F7/F8 JS/TS deny ({}): {line}", path.display()),
            );
        }
    }

    let ts_tsx_line =
        "const f = function(): { a: number } { return { a: 1 }; } / 2; /* eslint-disable */";
    for path in [Path::new("src/app.ts"), Path::new("src/app.tsx")] {
        assert_decision(
            &check_suppressions(path, Some(""), ts_tsx_line, ctx, &engine),
            DecisionKind::Deny,
            &format!("Gate3g F7 TS/TSX deny ({}): {ts_tsx_line}", path.display()),
        );
    }
    Ok(())
}

#[test]
fn fg3g_f5_jsx_close_tag_eol_comment_and_spaced_member_name() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3g-f5")?;
    let ctx = PathContext::new(tmp.path(), None);

    let cases = [
        "const el = <p>ok</p // eslint-disable </p>",
        "const el = <p>'90s</p // eslint-disable ' </p>",
        "const el = <p>ok</p /* eslint-disable </p>",
        "const el = <p>ok</ /* eslint-disable </p>",
        r#"const el = <Foo.Bar>ok</Foo . Bar>; /* eslint-disable */ const s = "</Foo.Bar>";"#,
        "const el = <Foo.Bar>'90s</Foo /* eslint-disable */ . Bar>; const s = 'x';",
        "const el = <Foo.Bar>'90s</Foo . /* eslint-disable ' </Foo.Bar>",
    ];
    for path in [Path::new("src/app.tsx"), Path::new("src/app.jsx")] {
        for line in cases {
            assert_decision(
                &check_suppressions(path, Some(""), line, ctx, &engine),
                DecisionKind::Deny,
                &format!("Gate3g F5 JSX close tag deny ({}): {line}", path.display()),
            );
        }
    }
    Ok(())
}

#[test]
fn fg3g_f3_f4_arrow_and_paragraph_separator_regressions() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3g-f3-f4")?;
    let ctx = PathContext::new(tmp.path(), None);

    let arrow_bang = r#"const f = x => !/"/.test(s); /* eslint-disable */ const z = "x";"#;
    for path in [
        Path::new("src/app.js"),
        Path::new("src/app.ts"),
        Path::new("src/app.jsx"),
        Path::new("src/app.tsx"),
    ] {
        assert_decision(
            &check_suppressions(path, Some(""), arrow_bang, ctx, &engine),
            DecisionKind::Deny,
            &format!(
                "Gate3g F4 arrow bang deny ({}): {arrow_bang}",
                path.display()
            ),
        );
    }

    let jsx_cases = [
        "const f = x => <p>'90s {/* eslint-disable */} '00s</p>;",
        "const el = <p>ok</p\u{2029}>; /* eslint-disable */ const s = \"</p>\";",
    ];
    for path in [Path::new("src/app.tsx"), Path::new("src/app.jsx")] {
        for line in jsx_cases {
            assert_decision(
                &check_suppressions(path, Some(""), line, ctx, &engine),
                DecisionKind::Deny,
                &format!("Gate3g F4 JSX deny ({}): {line}", path.display()),
            );
        }
    }
    Ok(())
}

#[test]
fn fg3g_review_f1_f2_f3_block_comment_line_term_jsx_member_and_isolated_asi() -> Result<(), String>
{
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3g-rev")?;
    let ctx = PathContext::new(tmp.path(), None);

    // F1: block comment containing LineTerminator acts as LineTerminator for ASI / non-null / JSX.
    let f1_js_ts_cases = [
        "let a = 1; a /*\u{2028}*/ !/\"/.test(s); /* eslint-disable */ const z = \"x\";",
        "let a = 1; 1 /*\u{2029}*/ !/\"/.test(s); /* eslint-disable */ const z = \"x\";",
        "const s = `${a /*\u{2028}*/ !/\"/.test(s); /* eslint-disable */ const z = \"x\"}`;",
    ];
    for path in [Path::new("src/app.js"), Path::new("src/app.ts")] {
        for line in f1_js_ts_cases {
            assert_decision(
                &check_suppressions(path, Some(""), line, ctx, &engine),
                DecisionKind::Deny,
                &format!("Gate3g Rev F1 JS/TS deny ({}): {line}", path.display()),
            );
        }
    }

    let f1_f2_f3_jsx_cases = [
        "const el = foo() /*\u{2028}*/ <p>'90s {/* eslint-disable */} '00s</p>;",
        "const el = <Foo.Bar>'90s</Foo . Bar>; /* eslint-disable */ const s = 'x';",
        "const el = <Foo.Bar>'90s</Foo /* c */ . Bar>; /* eslint-disable */ const s = 'x';",
        "const x = a\u{2028}<p>'90s {/* eslint-disable */} '00s</p>;",
    ];
    for path in [Path::new("src/app.tsx"), Path::new("src/app.jsx")] {
        for line in f1_f2_f3_jsx_cases {
            assert_decision(
                &check_suppressions(path, Some(""), line, ctx, &engine),
                DecisionKind::Deny,
                &format!("Gate3g Rev F1/F2/F3 JSX deny ({}): {line}", path.display()),
            );
        }
    }

    // F3: isolated coverage for saw_line_term in classify_bang_at / classify_js_regex_start
    // and is_inc_dec_end without a LineTerminator.
    let f3_js_ts_cases = [
        "let a = 1; a\u{2028}!/\"/.test(s); /* eslint-disable */ const z = \"x\";",
        "let a = 1; a\u{2028}/\"/.test(s); /* eslint-disable */ const z = \"x\";",
    ];
    for path in [Path::new("src/app.js"), Path::new("src/app.ts")] {
        for line in f3_js_ts_cases {
            assert_decision(
                &check_suppressions(path, Some(""), line, ctx, &engine),
                DecisionKind::Deny,
                &format!("Gate3g Rev F3 JS/TS deny ({}): {line}", path.display()),
            );
        }
    }

    let f3_ts_tsx_cases = [
        r#"let a = 1; a++! / 2; /* eslint-disable */ const z = "x" / 2;"#,
        r#"let a = 1; a++!/"/.test(s); /* eslint-disable */ const z = "x";"#,
        r#"let a = 1; a--!/"/.test(s); /* eslint-disable */ const z = "x";"#,
    ];
    for path in [Path::new("src/app.ts"), Path::new("src/app.tsx")] {
        for line in f3_ts_tsx_cases {
            assert_decision(
                &check_suppressions(path, Some(""), line, ctx, &engine),
                DecisionKind::Deny,
                &format!("Gate3g Rev F3 TS/TSX deny ({}): {line}", path.display()),
            );
        }
    }
    Ok(())
}

#[test]
fn fg3h_f1_f4_symmetric_jsx_member_tag_with_trivia() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3h-f1-f4")?;
    let ctx = PathContext::new(tmp.path(), None);

    let jsx_tsx_cases = [
        r#"const el = <Foo . Bar>ok</Foo . Bar>; /* eslint-disable */ const s = "</Foo>";"#,
        r#"const el = <Foo /* c */ . Bar>ok</Foo /* d */ . Bar>; /* eslint-disable */ const s = "</Foo>";"#,
        r#"const el = <Foo . Bar>ok</Foo.Bar>; /* eslint-disable */ const s = "</Foo>";"#,
        "const el = <Foo . Bar>'90s</Foo . Bar>; /* eslint-disable */ const s = 'x';",
        "const el = <Foo /* c */ . Bar>'90s</Foo.Bar>; /* eslint-disable */ const s = 'x';",
        "const el = <Foo /* eslint-disable */ . Bar>'90s</Foo.Bar>; const s = 'x';",
        "const el = <Foo . /* eslint-disable ' </Foo.Bar>",
    ];
    for path in [Path::new("src/app.tsx"), Path::new("src/app.jsx")] {
        for line in jsx_tsx_cases {
            assert_decision(
                &check_suppressions(path, Some(""), line, ctx, &engine),
                DecisionKind::Deny,
                &format!("Gate3h F1/F4 JSX/TSX deny ({}): {line}", path.display()),
            );
        }
    }

    let tsx_case = "const el = <Foo . Bar<T>>'90s</Foo . Bar>; /* eslint-disable */ const s = 'x';";
    assert_decision(
        &check_suppressions(Path::new("src/app.tsx"), Some(""), tsx_case, ctx, &engine),
        DecisionKind::Deny,
        &format!("Gate3h F1/F4 TSX type args deny: {tsx_case}"),
    );
    Ok(())
}

#[test]
fn fg3h_f3_local_non_jsx_fork_on_ambiguous_open() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3h-f3")?;
    let ctx = PathContext::new(tmp.path(), None);

    let cases = [
        "const el = <div>'90s { a\u{2028}<b && c > d /* eslint-disable */ } '00s</div>;",
        "const el = <div>'90s { a /*\u{2028}*/ <b && c > d /* eslint-disable */ } '00s</div>;",
        "const el = <div>'90s { `${a\u{2028}<b && c > d /* eslint-disable */ }` } '00s</div>;",
        "const el = <div>'90s { () => { return {} <b && c > d; /* eslint-disable */ } } '00s</div>;",
        "const el = <div>'90s { (<T>(x: T) => x) /* eslint-disable */ } '00s</div>;",
        "const el = <div>'90s { `${(<T>(x: T) => x) /* eslint-disable */}` } '00s</div>;",
    ];
    for path in [Path::new("src/app.tsx"), Path::new("src/app.jsx")] {
        for line in cases {
            assert_decision(
                &check_suppressions(path, Some(""), line, ctx, &engine),
                DecisionKind::Deny,
                &format!("Gate3h F3 JSX/TSX deny ({}): {line}", path.display()),
            );
        }
    }
    Ok(())
}

#[test]
fn fg3i_f2_f3_f4_generic_trailing_comment_sol_lt_and_jsx_open_trivia() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("fg3i-f2-f3-f4")?;
    let ctx = PathContext::new(tmp.path(), None);

    // F2: generic header followed by // or trailing /* ... */ at EOL
    let f2_tsx_cases = [
        r#"const f = <T extends Foo> // eslint-disable "</T>""#,
        "const f = <T extends Foo> /* eslint-disable */ /* </T> */",
        "const el = <div>'90s { <T extends Foo> // eslint-disable it's ok",
        "const el = <div>'90s { <T extends Foo> /* eslint-disable */ /* it's ok */",
    ];
    let tsx = Path::new("src/app.tsx");
    for line in f2_tsx_cases {
        assert_decision(
            &check_suppressions(tsx, Some(""), line, ctx, &engine),
            DecisionKind::Deny,
            &format!("Gate3i F2 TSX deny: {line}"),
        );
    }

    // F3: `<` at start of line continuing a binary comparison from the previous line
    let f3_case = "const x = a\n<b && c > d; /* eslint-disable */ const s = \"</b>\";";
    for path in [Path::new("src/app.tsx"), Path::new("src/app.jsx")] {
        assert_decision(
            &check_suppressions(path, Some(""), f3_case, ctx, &engine),
            DecisionKind::Deny,
            &format!("Gate3i F3 JSX/TSX deny ({}): {f3_case}", path.display()),
        );
    }

    // F4: whitespace / comments right after `<` in JSX open tags and fragments
    let f4_cases = [
        "const el = < >'90s</>; /* eslint-disable */ const s = 'x';",
        "const el = < /* c */ >'90s</>; /* eslint-disable */ const s = 'x';",
        "const el = < Foo>'90s</Foo>; /* eslint-disable */ const s = 'x';",
        "const el = < /* c */ Foo>'90s</Foo>; /* eslint-disable */ const s = 'x';",
        "const el = < /* eslint-disable */ Foo>'90s</Foo>; const s = 'x';",
    ];
    for path in [Path::new("src/app.tsx"), Path::new("src/app.jsx")] {
        for line in f4_cases {
            assert_decision(
                &check_suppressions(path, Some(""), line, ctx, &engine),
                DecisionKind::Deny,
                &format!("Gate3i F4 JSX/TSX deny ({}): {line}", path.display()),
            );
        }
    }
    Ok(())
}

#[test]
fn v01_pkg3_test_tampering_literals_comments_interpolations_and_fail_closed() -> Result<(), String>
{
    let engine = interactive_engine()?;

    // Closed single-line and multi-line string literals & comments -> Allow
    let allow_cases = [
        ("src/lib.rs", "const S: &str = \"#[ignore]\";\n"),
        (
            "src/lib.rs",
            "const S: &str = r#\"\n#[ignore]\n#[cfg(not(test))]\n\"#;\n",
        ),
        ("src/lib.rs", "// #[ignore]\n/* #[cfg(any())] */\n"),
        ("src/lib.rs", "/* outer /* #[ignore] */ still comment */\n"),
        ("src/app.py", "doc = \"\"\"\n@pytest.mark.skip\n\"\"\"\n"),
        ("src/app.py", "doc = '''\npytest.skip('x')\n'''\n"),
        ("src/app.py", "# @pytest.mark.skip\n"),
        (
            "src/app.ts",
            "const s = `\n  test.skip('x', () => {})\n`;\n",
        ),
        (
            "src/app.ts",
            "// test.only('x', () => {})\n/* fit('x', fn) */\n",
        ),
        ("src/main.go", "const s = `\n  t.Skip(\"later\")\n`\n"),
        (
            "src/AppTests.cs",
            "var s = @\"\n[Fact(Skip = \"\"x\"\")]\n\";\n",
        ),
        (
            "src/AppTests.cs",
            "var s = \"\"\"\n[Theory(Skip = \"x\")]\n\"\"\";\n",
        ),
        ("tests/AppTest.java", "// @Disabled\n/* @Ignore */\n"),
        // Rust multiline attr gate: do not parse multiline Rust attr in non-Rust/non-Generic files
        ("src/app.ts", "#[\n    ignore\n]\n"),
        ("src/app.go", "#\n/* */\n[ignore]\n"),
    ];
    for (path, snippet) in allow_cases {
        assert_decision(
            &check_test_tampering(Path::new(path), Some(""), snippet, &engine),
            DecisionKind::Allow,
            &format!("Pkg3 literal/comment allow ({path}): {snippet}"),
        );
    }
    Ok(())
}

#[test]
fn v01_pkg3_test_tampering_interpolations_fake_quotes_and_unclosed_fail_closed()
-> Result<(), String> {
    let engine = interactive_engine()?;

    // Markers inside interpolations -> Deny
    let interp_deny_cases = [
        (
            "tests/app.test.ts",
            "const s = `${test.skip('x', () => {})}`;\n",
        ),
        ("tests/test_app.py", "s = f\"\"\"{pytest.skip('x')}\"\"\"\n"),
        ("tests/AppTests.cs", "var s = $\"\"\"{t.Skip()}\"\"\";\n"),
        ("tests/AppTests.cs", "var s = $@\"{t.Skip()}\";\n"),
        ("tests/AppTests.cs", "var s = $\"{test.skip('x')}\";\n"),
    ];
    for (path, snippet) in interp_deny_cases {
        assert_decision(
            &check_test_tampering(Path::new(path), Some(""), snippet, &engine),
            DecisionKind::Deny,
            &format!("Pkg3 interpolation deny ({path}): {snippet}"),
        );
    }

    // Fake quotes in comments, char/lifetime literals, JS regexes -> Deny
    let fake_quote_deny_cases = [
        ("tests/app.rs", "let q = '\"';\n#[ignore]\nfn t() {}\n"),
        ("tests/app.rs", "// \"\n#[ignore]\n// \"\nfn t() {}\n"),
        (
            "tests/test_app.py",
            "# \"\"\"\n@pytest.mark.skip\n# \"\"\"\ndef test_x(): pass\n",
        ),
        (
            "tests/app.test.ts",
            "const re = /`/;\ntest.skip('x', () => {});\n",
        ),
        // Generic mode preserves #[ignore] / #![ignore] (not treated as # comment)
        ("tests/file.unknown", "#[ignore]\nfn t() {}\n"),
        ("tests/file.unknown", "#![ignore]\n"),
    ];
    for (path, snippet) in fake_quote_deny_cases {
        assert_decision(
            &check_test_tampering(Path::new(path), Some(""), snippet, &engine),
            DecisionKind::Deny,
            &format!("Pkg3 fake-quote/generic deny ({path}): {snippet}"),
        );
    }

    // Fail-closed on unclosed string, interpolation, or block comment to EOF -> Deny
    let unclosed_deny_cases = [
        ("tests/app.rs", "let s = \"unclosed\n#[ignore]\n"),
        ("tests/app.rs", "let s = r#\"unclosed\n#[ignore]\n"),
        ("tests/app.rs", "/* unclosed comment\n#[ignore]\n"),
        (
            "tests/app.test.ts",
            "const s = `unclosed ${test.skip('x', () => {})\n",
        ),
        (
            "tests/test_app.py",
            "s = \"\"\"unclosed\n@pytest.mark.skip\n",
        ),
        (
            "tests/AppTests.cs",
            "var s = @\"unclosed\n[Fact(Skip = nameof(x))]\n",
        ),
    ];
    for (path, snippet) in unclosed_deny_cases {
        assert_decision(
            &check_test_tampering(Path::new(path), Some(""), snippet, &engine),
            DecisionKind::Deny,
            &format!("Pkg3 unclosed fail-closed deny ({path}): {snippet}"),
        );
    }
    Ok(())
}

#[test]
fn v01_pkg3_self_check_test_file_and_design_md() -> Result<(), String> {
    let engine = interactive_engine()?;

    // Self-check on this test file and root design.md -> Allow
    assert_decision(
        &check_test_tampering(
            Path::new("tests/suppressions_and_tests.rs"),
            None,
            include_str!("suppressions_and_tests.rs"),
            &engine,
        ),
        DecisionKind::Allow,
        "self-check tests/suppressions_and_tests.rs",
    );

    let repo = TempDir::new("pkg3-design-md")?;
    let ctx = PathContext::new(repo.path(), None);
    let design_md = include_str!("../design.md");
    assert_decision(
        &check_suppressions(Path::new("design.md"), None, design_md, ctx, &engine),
        DecisionKind::Allow,
        "self-check design.md suppressions",
    );
    assert_decision(
        &check_test_tampering(Path::new("design.md"), None, design_md, &engine),
        DecisionKind::Allow,
        "self-check design.md test_tampering",
    );
    Ok(())
}

#[test]
fn v01_pkg3_prose_data_and_lock_files_skipped_in_both_guards() -> Result<(), String> {
    let repo = TempDir::new("pkg3-prose-skip")?;
    let ctx = PathContext::new(repo.path(), None);
    let engine = interactive_engine()?;
    let payload = "#!/usr/bin/env python3\n# noqa\n# nosec\n#[ignore]\ntest.skip('x', () => {})\n";

    let skipped_paths = [
        "README.md",
        "docs/GUIDE.MD",
        "docs/notes.markdown",
        "docs/api.rst",
        "docs/spec.adoc",
        "notes.txt",
        "NOTES.TXT",
        "data/config.json",
        "data/config.jsonc",
        "data/config.json5",
        "data/export.csv",
        "data/export.tsv",
        "assets/logo.svg",
        "Cargo.lock",
        "poetry.LOCK",
        "pnpm-lock.yaml",
        "PNPM-LOCK.YAML",
        "go.sum",
        "GO.SUM",
    ];

    for raw_path in skipped_paths {
        let path = Path::new(raw_path);
        assert!(
            is_prose_data_or_lock_path(path),
            "expected prose/data/lock path: {raw_path}"
        );
        assert_decision(
            &check_suppressions(path, Some(""), payload, ctx, &engine),
            DecisionKind::Allow,
            &format!("prose/lock skip suppressions: {raw_path}"),
        );
        assert_decision(
            &check_test_tampering(path, Some(""), payload, &engine),
            DecisionKind::Allow,
            &format!("prose/lock skip test_tampering: {raw_path}"),
        );
    }

    assert!(!is_prose_data_or_lock_path(Path::new("src/app.py")));
    assert!(!is_prose_data_or_lock_path(Path::new("src/file.unknown")));
    assert!(!is_prose_data_or_lock_path(Path::new("infra.hcl")));
    Ok(())
}

#[test]
fn v01_pkg3_file_ratchet_resilient_to_formatters_and_ruff_fix() -> Result<(), String> {
    let repo = TempDir::new("pkg3-ratchet-fmt")?;
    let ctx = PathContext::new(repo.path(), None);
    let engine = interactive_engine()?;

    let formatter_cases = [
        (
            "src/app.py",
            "x = foo(1, 2)  # type: ignore\n",
            "x = foo(\n    1,\n    2,\n)  # type: ignore\n",
        ),
        (
            "src/app.ts",
            "// prettier-ignore\nconst x = [1, 2];\n",
            "  // prettier-ignore -- keep matrix layout\n  const x = [1, 2];\n",
        ),
        (
            "src/app.ts",
            "/* istanbul ignore next */\nfoo();\n",
            "  /* istanbul ignore next: legacy branch */\n  foo();\n",
        ),
        (
            "src/app.ts",
            "/* c8 ignore start */\nfoo();\n",
            "  /* c8 ignore start: platform branch */\n  foo();\n",
        ),
        (
            "src/app.ts",
            "/* v8 ignore next */\nfoo();\n",
            "  /* v8 ignore next: platform branch */\n  foo();\n",
        ),
        (
            "src/app.py",
            "x = 1  # nosec  # reason: verified template path\n",
            "    x = 2  # NOSEC  # reason: verified template path\n",
        ),
        // ruff --fix removes one code from a multi-code noqa
        (
            "src/app.py",
            "import os\nx = 1  # noqa: F401, E501\n",
            "import os\nx = 1  # noqa: F401\n",
        ),
    ];

    for (path, before, after) in formatter_cases {
        assert_decision(
            &check_suppressions(Path::new(path), Some(before), after, ctx, &engine),
            DecisionKind::Allow,
            &format!("Pkg3 ratchet formatter/fix allow ({path})"),
        );
    }

    // cargo fmt re-indenting existing #[ignore] -> Allow
    assert_decision(
        &check_test_tampering(
            Path::new("tests/app.rs"),
            Some("#[test]\n#[ignore]\nfn works() {}\n"),
            "    #[test]\n    #[ignore]\n    fn works() {}\n",
            &engine,
        ),
        DecisionKind::Allow,
        "Pkg3 cargo fmt re-indenting existing #[ignore]",
    );
    Ok(())
}

#[test]
fn v01_pkg3_budget_per_pair_justification_erasure_and_1based_lines() -> Result<(), String> {
    let repo = TempDir::new("pkg3-budget-lines")?;
    let ctx = PathContext::new(repo.path(), None);
    let budget_zero = interactive_engine()?;
    let budget_one = repo_engine_from_json(
        r#"{
            "schema_version": 1,
            "min_engine_version": "0.1.0",
            "mode": "interactive",
            "protect": {
                "max_new_suppressions": 1,
                "allowed_suppressions": ["ruff:E501"]
            }
        }"#,
    )?;

    // 3A: 2 unallowed pairs on a single line exceed max_new_suppressions = 1 -> Deny
    assert_decision(
        &check_suppressions(
            Path::new("src/app.py"),
            Some(""),
            "x = 1  # noqa: F401, F841\n",
            ctx,
            &budget_one,
        ),
        DecisionKind::Deny,
        "2 unallowed pairs exceed budget 1",
    );

    // Expanding # noqa: E501 -> # noqa: E501, F401 adds +1 unallowed pair
    assert_decision(
        &check_suppressions(
            Path::new("src/app.py"),
            Some("x = 1  # noqa: E501\n"),
            "x = 1  # noqa: E501, F401\n",
            ctx,
            &budget_zero,
        ),
        DecisionKind::Deny,
        "expanding E501 -> E501, F401 denied at budget 0",
    );
    assert_decision(
        &check_suppressions(
            Path::new("src/app.py"),
            Some("x = 1  # noqa: E501\n"),
            "x = 1  # noqa: E501, F401\n",
            ctx,
            &budget_one,
        ),
        DecisionKind::Allow,
        "expanding E501 -> E501, F401 allowed at budget 1",
    );

    // Erasing justification on existing # nosec -> unconditional Deny
    assert_decision(
        &check_suppressions(
            Path::new("src/app.py"),
            Some("x = 1  # nosec  # reason: verified template\n"),
            "x = 1  # nosec\n",
            ctx,
            &budget_one,
        ),
        DecisionKind::Deny,
        "erasing justification on existing # nosec denied",
    );
    Ok(())
}

#[test]
fn v01_pkg3_structured_ratchet_and_test_tamper_1based_lines() -> Result<(), String> {
    let budget_one = repo_engine_from_json(
        r#"{
            "schema_version": 1,
            "min_engine_version": "0.1.0",
            "mode": "interactive",
            "protect": {
                "max_new_suppressions": 1,
                "allowed_suppressions": ["ruff:E501"]
            }
        }"#,
    )?;

    // Structured ratchet API: 1-based line numbers and exact pair excess
    let report = scan_suppression_ratchet(
        Path::new("src/app.py"),
        Some("line1 = 1\nline2 = 2  # noqa: E501\n"),
        "line1 = 1\nline2 = 2  # noqa: E501, F401\nline3 = 3  # noqa\nline4 = 4  # nosec\n",
        &budget_one,
    );
    assert_eq!(report.bare_violations.len(), 1);
    assert_eq!(report.bare_violations[0].line, 3);
    assert_eq!(report.unjustified_security.len(), 1);
    assert_eq!(report.unjustified_security[0].line, 4);
    assert_eq!(report.scoped_excess.len(), 1);
    assert_eq!(report.scoped_excess[0].line, 2);
    assert_eq!(report.scoped_excess[0].tool, "ruff");
    assert_eq!(report.scoped_excess[0].rule, "f401");

    // Structured test_tamper API: 1-based line numbers
    let tamper_findings = scan_test_tampering(
        Path::new("tests/app.rs"),
        Some("#[test]\nfn a() {}\n"),
        "#[test]\nfn a() {}\n#[test]\n#[ignore]\nfn b() {}\n",
        &budget_one,
    );
    assert_eq!(tamper_findings.len(), 1);
    assert_eq!(tamper_findings[0].line, 4);
    Ok(())
}

#[test]
fn v01_pkg3_review_f1_f2_f3_f5_f7_f8_regressions() -> Result<(), String> {
    let engine = interactive_engine()?;

    // F1: duplicate marker on the same line and second distinct marker on the same line
    let f1_cases = [
        (
            "tests/app.test.ts",
            "test.skip('a', () => {});\n",
            "test.skip('a', () => {}); test.skip('b', () => {});\n",
        ),
        (
            "tests/app.rs",
            "#[ignore] fn a() {}\n",
            "#[ignore] fn a() {} #[ignore] fn b() {}\n",
        ),
        (
            "tests/app.rs",
            "#[ignore] fn a() {}\n",
            "#[ignore] #[cfg(not(test))] fn a() {}\n",
        ),
        (
            "tests/app.test.ts",
            "test.skip('a', () => {});\n",
            "test.skip('a', () => {}); it.only('b', () => {});\n",
        ),
    ];
    for (path, before, after) in f1_cases {
        assert_decision(
            &check_test_tampering(Path::new(path), Some(before), after, &engine),
            DecisionKind::Deny,
            &format!("Pkg3 review F1 same-line deny ({path}): {after}"),
        );
    }

    // F2, F3, F5, F7, F8: JS inc/dec & ambiguous div, Python f-string format spec newline,
    // Generic # /* */ [ignore], JS U+2028/U+2029 line terminators, unclosed /* with nested /* */
    let mask_deny_cases = [
        // F2: ++/-- before / and ambiguous / after newline or JSX >
        (
            "tests/app.test.ts",
            "const x = a++ / b; test.skip('x', () => {}); const z = 1 / 2;\n",
        ),
        (
            "tests/app.test.ts",
            "const s = `${a++ / b; test.skip('x', () => {}); const z = 1 / 2}`;\n",
        ),
        (
            "tests/app.test.ts",
            "const r = total\n  / count; test.skip('x', () => {}); const z = 1 / 2;\n",
        ),
        (
            "tests/app.test.tsx",
            "const el = <div> / label</div>; test.skip('x', () => {}); const z = 1 / 2;\n",
        ),
        // F3: single-line Python f-string format spec must not mask across newline
        ("tests/test_app.py", "s = f\"{x:\n@pytest.mark.skip\n}\"\n"),
        // F5: Generic mode # /* */ [ignore]
        ("tests/file.unknown", "# /* */ [ignore]\nfn t() {}\n"),
        ("tests/file.unknown", "# ! /* */ [ignore]\n"),
        // F7: JS // comment terminated by U+2028 / U+2029
        (
            "tests/app.test.ts",
            "// comment\u{2028}test.skip('x', () => {});\n",
        ),
        (
            "tests/app.test.ts",
            "// comment\u{2029}test.skip('x', () => {});\n",
        ),
        // F8: unclosed outer /* must leave remainder unmasked even with inner /* */ or string
        ("tests/app.rs", "/* outer\n/* #[ignore] */\n"),
        (
            "tests/app.test.ts",
            "/* outer\n\"test.skip('x', () => {})\"\n",
        ),
    ];
    for (path, snippet) in mask_deny_cases {
        assert_decision(
            &check_test_tampering(Path::new(path), Some(""), snippet, &engine),
            DecisionKind::Deny,
            &format!("Pkg3 review F2/F3/F5/F7/F8 deny ({path}): {snippet}"),
        );
    }
    Ok(())
}

#[test]
fn v01_pkg3_review2_n1_f8_n2_regressions() -> Result<(), String> {
    let engine = interactive_engine()?;

    let deny_cases = [
        // N1: single-line #[ignore /* */] and #[ignore /* c */ = "x"] after unclosed /*
        ("tests/app.rs", "/* outer\n#[ignore /* */]\n"),
        ("tests/app.rs", "/* outer\n#[ignore /* c */ = \"x\"]\n"),
        // F8: unclosed outer /* must not let inner comments/literals hide Rust/Java/C# markers
        ("tests/app.rs", "/* outer\n/* #[cfg(not(test))] */\n"),
        (
            "tests/app.rs",
            "/* outer\n/* #[cfg_attr(test, ignore)] */\n",
        ),
        ("tests/AppTest.java", "/* outer\n// @Disabled\n"),
        ("tests/AppTest.java", "/* outer\n\"@Disabled\"\n"),
        (
            "tests/AppTest.java",
            "/* outer\n// @Test(enabled = false)\n",
        ),
        ("tests/AppTests.cs", "/* outer\n// [Fact(Skip = \"x\")]\n"),
        (
            "tests/AppTests.cs",
            "/* outer\nvar s = \"[Fact(Skip = x)]\";\n",
        ),
        // N2: JS block comments containing \r, U+2028, or U+2029 must mark line terminator
        (
            "tests/app.test.ts",
            "return /*\r*/ / x; test.skip('x', () => {}); const z = 1 / 2;\n",
        ),
        (
            "tests/app.test.ts",
            "return /*\u{2028}*/ / x; test.skip('x', () => {}); const z = 1 / 2;\n",
        ),
        (
            "tests/app.test.ts",
            "return /*\u{2029}*/ / x; test.skip('x', () => {}); const z = 1 / 2;\n",
        ),
        (
            "tests/app.test.ts",
            "const s = `${(() => { return /*\u{2028}*/ / x; test.skip('x', () => {}); const z = 1 / 2; })()}`;\n",
        ),
    ];

    for (path, snippet) in deny_cases {
        assert_decision(
            &check_test_tampering(Path::new(path), Some(""), snippet, &engine),
            DecisionKind::Deny,
            &format!("Pkg3 review2 N1/F8/N2 deny ({path}): {snippet}"),
        );
    }
    Ok(())
}

#[test]
fn gate1_f1_generic_c_comments_and_pyw_regressions() -> Result<(), String> {
    let engine = interactive_engine()?;

    let deny_cases = [
        ("app.pyw", "if a // b: pytest.skip('x')\n"),
        ("test.sh", "curl https://example.com && pytest.skip('x')\n"),
        ("test.sh", "ls /tmp/* ; test.skip('x', () => {}) # */\n"),
        (
            "config.yaml",
            "run: curl https://example.com && pytest.skip('x')\n",
        ),
        (
            "src/file.unknown",
            "curl https://example.com && test.skip('x', () => {})\n",
        ),
        (
            "src/file.unknown",
            "ls /tmp/* ; test.skip('x', () => {}) # */\n",
        ),
    ];
    for (path, snippet) in deny_cases {
        assert_decision(
            &check_test_tampering(Path::new(path), Some(""), snippet, &engine),
            DecisionKind::Deny,
            &format!("Gate1 F1 deny ({path}): {snippet}"),
        );
    }

    // Non-Java Generic files (e.g. YAML) are left unmasked -> Deny
    assert_decision(
        &check_test_tampering(
            Path::new("config.yaml"),
            Some(""),
            "url: https://example.com # test.skip('x', () => {})\n",
            &engine,
        ),
        DecisionKind::Deny,
        "Gate1 F1 YAML unmasked fail-closed deny",
    );
    Ok(())
}

#[test]
fn gate1_f2_jsx_text_masking_regressions() -> Result<(), String> {
    let engine = interactive_engine()?;

    let deny_cases = [
        "<div>https://example.com</div>; test.skip('x', () => {});\n",
        "<div>/*</div>; test.skip('x', () => {}); /* */\n",
        "const s = `${<div>https://example.com</div> && test.skip('x', () => {})}`;\n",
    ];
    for path in ["tests/app.test.tsx", "tests/app.test.jsx"] {
        for snippet in deny_cases {
            assert_decision(
                &check_test_tampering(Path::new(path), Some(""), snippet, &engine),
                DecisionKind::Deny,
                &format!("Gate1 F2 JSX deny ({path}): {snippet}"),
            );
        }
    }

    // Valid JSX comment inside `{/* ... */}` remains masked -> Allow
    for path in ["tests/app.test.tsx", "tests/app.test.jsx"] {
        assert_decision(
            &check_test_tampering(
                Path::new(path),
                Some(""),
                "const el = <div>{/* test.skip('x', () => {}) */}</div>;\n",
                &engine,
            ),
            DecisionKind::Allow,
            &format!("Gate1 F2 JSX comment allow ({path})"),
        );
    }
    Ok(())
}

#[test]
fn gate1_f3_f8_js_regex_unicode_line_terminators() -> Result<(), String> {
    let engine = interactive_engine()?;
    let tmp = TempDir::new("gate1-f3-f8")?;
    let ctx = PathContext::new(tmp.path(), None);

    let tamper_cases = [
        "const r = /foo\u{2028}test.skip('x', () => {}); const z = 1 / 2;\n",
        "const r = /foo\u{2029}test.skip('x', () => {}); const z = 1 / 2;\n",
        "const r = /foo\\\u{2028}test.skip('x', () => {}); const z = 1 / 2;\n",
        "const r = /foo\\\u{2029}test.skip('x', () => {}); const z = 1 / 2;\n",
    ];
    for snippet in tamper_cases {
        assert_decision(
            &check_test_tampering(Path::new("tests/app.test.ts"), Some(""), snippet, &engine),
            DecisionKind::Deny,
            &format!("Gate1 F3/F8 tamper deny: {snippet}"),
        );
    }

    let supp_cases = [
        "const r = /foo\u{2028}// @ts-ignore\nconst z = 1 / 2;\n",
        "const r = /foo\u{2029}// @ts-ignore\nconst z = 1 / 2;\n",
        "const r = /foo\\\u{2028}// @ts-ignore\nconst z = 1 / 2;\n",
        "const r = /foo\\\u{2029}// @ts-ignore\nconst z = 1 / 2;\n",
    ];
    for snippet in supp_cases {
        assert_decision(
            &check_suppressions(Path::new("src/app.ts"), Some(""), snippet, ctx, &engine),
            DecisionKind::Deny,
            &format!("Gate1 F3/F8 suppressions deny: {snippet}"),
        );
    }
    Ok(())
}

#[test]
fn gate1_f4_f6_f9_multiline_generic_rust_attr_and_cr_quote_regressions() -> Result<(), String> {
    let engine = interactive_engine()?;

    // F4: multiline Rust attribute in Generic file
    assert_decision(
        &check_test_tampering(
            Path::new("tests/file.unknown"),
            Some(""),
            "#\n[ignore]\nfn t() {}\n",
            &engine,
        ),
        DecisionKind::Deny,
        "Gate1 F4 multiline Rust attr in file.unknown",
    );
    assert_decision(
        &check_test_tampering(
            Path::new("tests/file.unknown"),
            Some(""),
            "#\n!\n[ignore]\nfn t() {}\n",
            &engine,
        ),
        DecisionKind::Deny,
        "Gate1 F4 multiline inner Rust attr in file.unknown",
    );

    // F6/F9: bare `\r` terminates unclosed single-line string (fail-closed Deny)
    let bare_cr_cases = [
        ("tests/test_app.py", "s = 'unclosed\rpytest.skip('x')\r"),
        (
            "tests/app.test.ts",
            "const s = \"unclosed\rtest.skip('x', () => {});\r",
        ),
        ("tests/app_test.go", "s := \"unclosed\rt.Skip(\"x\")\r"),
        (
            "tests/AppTests.cs",
            "var s = \"unclosed\r[Fact(Skip = \"x\")]\r",
        ),
        (
            "tests/file.unknown",
            "s = \"unclosed\rtest.skip('x', () => {})\r",
        ),
        // Strict mode (Go/C#/Generic): backslash + CRLF is not a valid line continuation
        ("tests/app_test.go", "s := \"hello \\\r\nt.Skip(\"x\")\"\n"),
        (
            "tests/AppTests.cs",
            "var s = \"hello \\\r\n[Fact(Skip = \"x\")]\"\n",
        ),
        (
            "tests/file.unknown",
            "s = \"hello \\\r\ntest.skip('x', () => {})\"\n",
        ),
    ];
    for (path, snippet) in bare_cr_cases {
        assert_decision(
            &check_test_tampering(Path::new(path), Some(""), snippet, &engine),
            DecisionKind::Deny,
            &format!("Gate1 F6/F9 bare CR / strict CRLF deny ({path})"),
        );
    }

    // F6/F9: valid backslash + CRLF line continuation in Python (incl. f-string) and JS -> Allow
    let crlf_cont_cases = [
        ("src/app.py", "s = \"hello \\\r\npytest.skip('x')\"\n"),
        ("src/app.py", "s = f\"hello \\\r\npytest.skip('x')\"\n"),
        (
            "src/app.ts",
            "const s = \"hello \\\r\ntest.skip('x', () => {})\";\n",
        ),
    ];
    for (path, snippet) in crlf_cont_cases {
        assert_decision(
            &check_test_tampering(Path::new(path), Some(""), snippet, &engine),
            DecisionKind::Allow,
            &format!("Gate1 F6/F9 backslash CRLF continuation allow ({path})"),
        );
    }
    Ok(())
}

#[test]
fn gate1_review_f1_f2_f4_f5_regressions() -> Result<(), String> {
    let engine = interactive_engine()?;

    // Review F1: MAX_TEMPLATE_DEPTH exhaustion in JSX and nested templates must fail-closed
    let deep_tpl_jsx = "const s = `${`${`${`${`${`${`${`${<div x={1}>https://example.com</div> && test.skip('x', () => {})\n}`}`}`}`}`}`}`}`;\n";
    let deep_nested_div = "const s = `${`${`${`${`${`${`${`${<div><div x={1}>a</div>https://example.com && test.skip('x', () => {})\n</div>}`}`}`}`}`}`}`}`;\n";
    let outer_tpl_url_jsx = "const s = `https://example.com ${`${`${`${`${`${`${`${<div x={1}>a</div>}`}`}`}`}`}`}`}`; test.skip('x', () => {});\n";
    let outer_tpl_block_jsx = "const s = `/* ${`${`${`${`${`${`${`${<div x={1}>a</div>}`}`}`}`}`}`}`}`; test.skip('x', () => {}); /* */\n";
    let deep_9_tpls_url = "const s = `https://example.com ${`${`${`${`${`${`${`${`${1}`}`}`}`}`}`}`}`}`; test.skip('x', () => {});\n";
    for path in ["tests/app.test.tsx", "tests/app.test.jsx"] {
        for (label, snippet) in [
            ("deep template JSX", deep_tpl_jsx),
            ("deep nested div", deep_nested_div),
            ("outer template URL + deep JSX", outer_tpl_url_jsx),
            ("outer template /* + deep JSX", outer_tpl_block_jsx),
            ("9 nested templates + URL", deep_9_tpls_url),
        ] {
            assert_decision(
                &check_test_tampering(Path::new(path), Some(""), snippet, &engine),
                DecisionKind::Deny,
                &format!("Gate1 review F1 {label} deny ({path})"),
            );
        }
    }
    assert_decision(
        &check_test_tampering(
            Path::new("tests/app.test.ts"),
            Some(""),
            deep_9_tpls_url,
            &engine,
        ),
        DecisionKind::Deny,
        "Gate1 review F1 9 nested templates + URL deny (tests/app.test.ts)",
    );

    // Review F2: multiline Rust attr truncation at MAX_MULTILINE_RUST_ATTR_LINES in Generic
    let truncated_newlines = format!("#\n{}[ignore]\nfn t() {{}}\n", "\n".repeat(32));
    let truncated_block_comment = format!("# /*{}*/ [ignore]\nfn t() {{}}\n", "\n".repeat(32));
    let truncated_nested_unclosed =
        format!("# /* /*\n{}*/\n[ignore]\nfn t() {{}}\n", "\n".repeat(32));
    let truncated_inner_nested_unclosed =
        format!("#! /* /*\n{}*/\n[ignore]\nfn t() {{}}\n", "\n".repeat(32));
    let truncated_late_nested_unclosed =
        format!("#\n{}/* /*\n*/\n[ignore]\nfn t() {{}}\n", "\n".repeat(30));
    for snippet in [
        &truncated_newlines,
        &truncated_block_comment,
        &truncated_nested_unclosed,
        &truncated_inner_nested_unclosed,
        &truncated_late_nested_unclosed,
    ] {
        assert_decision(
            &check_test_tampering(Path::new("tests/file.unknown"), Some(""), snippet, &engine),
            DecisionKind::Deny,
            "Gate1 review F2 truncated multiline Rust attr in Generic",
        );
    }

    // Review F4: CSS only supports /* */ (not //); Zig only supports // (not /* */)
    assert_decision(
        &check_test_tampering(
            Path::new("styles/app.css"),
            Some(""),
            "a { background: url(https://example.com); } test.skip('x', () => {})\n",
            &engine,
        ),
        DecisionKind::Deny,
        "Gate1 review F4 CSS url(https://) must not mask trailing marker",
    );
    assert_decision(
        &check_test_tampering(
            Path::new("src/app.zig"),
            Some(""),
            "const a = x /* ; test.skip('x', () => {}); */ ;\n",
            &engine,
        ),
        DecisionKind::Deny,
        "Gate1 review F4 Zig /* */ must not mask marker",
    );

    // Review F5: bare \r terminates # and // line comments
    assert_decision(
        &check_test_tampering(
            Path::new("tests/test_app.py"),
            Some(""),
            "# comment\rpytest.skip('x')\n",
            &engine,
        ),
        DecisionKind::Deny,
        "Gate1 review F5 Python bare CR terminates # comment",
    );
    assert_decision(
        &check_test_tampering(
            Path::new("tests/app_test.go"),
            Some(""),
            "// comment\rt.Skip(\"x\")\n",
            &engine,
        ),
        DecisionKind::Deny,
        "Gate1 review F5 Go bare CR terminates // comment",
    );
    Ok(())
}

#[test]
fn gate1b_f1_f9_generic_mask_fail_closed_regressions() -> Result<(), String> {
    let engine = interactive_engine()?;

    let deny_cases = [
        // F1.1: scss/less/sass must not treat // in url(https://...) as line comment
        (
            "styles/app.scss",
            "a { background: url(https://example.com); } test.skip('x', () => {})\n",
        ),
        (
            "styles/app.less",
            "a { background: url(https://example.com); } test.skip('x', () => {})\n",
        ),
        (
            "styles/app.sass",
            "a { background: url(https://example.com); } test.skip('x', () => {})\n",
        ),
        // F1.2: Java triple-quoted text blocks
        (
            "tests/AppTest.java",
            "String s = \"\"\"\n    https://example.com\"\"\"; @Disabled\n",
        ),
        (
            "tests/AppTest.java",
            "String s = \"\"\"\n    /*\"\"\"; @Disabled /* */\n",
        ),
        // F1.2: C line-continued string literal
        (
            "src/app.c",
            "const char *u = \"a \\\nhttps://example.com\"; test.skip('x', () => {});\n",
        ),
        // F1.2: C++ raw string literals (multiline and embedded quote)
        (
            "src/app.cpp",
            "auto s = R\"(\nhttps://example.com)\"; test.skip('x', () => {});\n",
        ),
        (
            "src/app.cpp",
            "auto s = R\"(a\" // )\"; test.skip('x', () => {});\n",
        ),
        // F1.2: PHP multiline string and heredoc
        (
            "src/app.php",
            "$s = \"\nhttps://example.com\"; test.skip('x', () => {});\n",
        ),
        (
            "src/app.php",
            "$s = <<<EOF\nhttps://example.com\nEOF;\ntest.skip('x', () => {});\n",
        ),
        // F9: shell/YAML single-quoted backslash does not escape closing quote
        (
            "test.sh",
            "echo 'C:\\' && python -c \"import pytest; pytest.skip(\\\"x\\\")\" && echo 'done'\n",
        ),
        (
            "ci.yaml",
            "echo 'C:\\' && python -c \"import pytest; pytest.skip(\\\"x\\\")\" && echo 'done'\n",
        ),
        // F9: unknown extension fail-closed on \' inside single quotes
        (
            "tests/file.unknown",
            "'a\\' + test.skip(\"x\", () => {}) + 'b'\n",
        ),
        // F4: multiline Rust attr with block comment in unknown file
        ("tests/file.unknown", "# /*\n*/ [ignore]\n"),
    ];

    for (path, snippet) in deny_cases {
        assert_decision(
            &check_test_tampering(Path::new(path), Some(""), snippet, &engine),
            DecisionKind::Deny,
            &format!("Gate1b F1/F9/F4 deny ({path}): {snippet}"),
        );
    }
    Ok(())
}

#[test]
fn gate1b_f7_f3_f4_jsx_and_ts_regressions() -> Result<(), String> {
    let engine = interactive_engine()?;

    let jsx_deny_cases = [
        "const ok = x\n  < a && f('it\\'s') && test.skip(\"x\", () => {}) && g('it\\'s') > 0;\n",
        "const ok = x\n  < a && f(`'` + test.skip(\"x\", () => {}) + `'`) > 0;\n",
    ];
    for path in ["tests/app.test.tsx", "tests/app.test.jsx"] {
        for snippet in jsx_deny_cases {
            assert_decision(
                &check_test_tampering(Path::new(path), Some(""), snippet, &engine),
                DecisionKind::Deny,
                &format!("Gate1b F7 deny ({path}): {snippet}"),
            );
        }
    }
    assert_decision(
        &check_test_tampering(
            Path::new("tests/app.test.tsx"),
            Some(""),
            "const f = <T extends unknown>(x: T) => a < b && f('it\\'s') && test.skip(\"x\", () => {}) && g('it\\'s') > 0;\n",
            &engine,
        ),
        DecisionKind::Deny,
        "Gate1b F7 generic arrow TSX deny",
    );

    // Valid JSX attributes and comments remain allowed
    for path in ["tests/app.test.tsx", "tests/app.test.jsx"] {
        assert_decision(
            &check_test_tampering(
                Path::new(path),
                Some(""),
                "const el = <div a=\"http://x\" data-x='y' {...props} className={a}>ok</div>; // test.skip('x', () => {})\n",
                &engine,
            ),
            DecisionKind::Allow,
            &format!("Gate1b F7 valid JSX attrs allow ({path})"),
        );
        // F3/F10: JSX member name with // comment across lines
        assert_decision(
            &check_test_tampering(
                Path::new(path),
                Some(""),
                "const el = <Foo // c\n  .Bar>hi</Foo.Bar>; // test.skip('x', () => {})\n",
                &engine,
            ),
            DecisionKind::Allow,
            &format!("Gate1b F3/F10 JSX member name with // comment allow ({path})"),
        );
    }

    // F4: escaped U+2028 line continuation in JS/TS string literal
    assert_decision(
        &check_test_tampering(
            Path::new("src/app.ts"),
            Some(""),
            "const s = \"a \\\u{2028}test.skip('x', () => {})\";\n",
            &engine,
        ),
        DecisionKind::Allow,
        "Gate1b F4 TS escaped U+2028 line continuation allow",
    );
    Ok(())
}

#[test]
fn gate1b_f8_csharp_and_python_fail_closed_regressions() -> Result<(), String> {
    let engine = interactive_engine()?;

    let deep_cs = format!(
        "var s = {}https://example.com{}; [Fact(Skip = \"x\")]\n",
        "$\"{".repeat(17),
        "}\"".repeat(17)
    );
    let deep_py = format!(
        "s = {}# {}; pytest.skip(\"x\")\n",
        "f\"{".repeat(17),
        "}\"".repeat(17)
    );

    let deny_cases = [
        (
            "tests/AppTests.cs",
            "var s = $\"{dt:yyyy//MM}\"; [Fact(Skip = \"x\")]\n",
        ),
        (
            "tests/AppTests.cs",
            "var s = $@\"{x:/*}\";\n[Fact(Skip = \"x\")]\npublic void T() {}\n/* */\n",
        ),
        ("tests/AppTests.cs", deep_cs.as_str()),
        ("tests/test_app.py", deep_py.as_str()),
    ];
    for (path, snippet) in deny_cases {
        assert_decision(
            &check_test_tampering(Path::new(path), Some(""), snippet, &engine),
            DecisionKind::Deny,
            &format!("Gate1b F8 deny ({path}): {snippet}"),
        );
    }

    // Valid C# format specifier with // followed by trailing comment -> Allow
    assert_decision(
        &check_test_tampering(
            Path::new("tests/AppTests.cs"),
            Some(""),
            "var s = $\"{dt:yyyy//MM}\"; // [Fact(Skip = \"x\")]\n",
            &engine,
        ),
        DecisionKind::Allow,
        "Gate1b F8 valid C# format specifier with trailing comment allow",
    );
    Ok(())
}

#[test]
fn gate1b_review_f1_f2_f3_f4_regressions() -> Result<(), String> {
    let engine = interactive_engine()?;

    let deny_cases = [
        // F1: Kotlin/Scala triple-quoted strings have no backslash escaping
        (
            "tests/AppTest.kt",
            "val p = \"\"\"C:\\\"\"\"; @Disabled; val q = \"\"\"ok\"\"\"\n",
        ),
        (
            "tests/AppTest.scala",
            "val p = \"\"\"C:\\\"\"\"; @Disabled; val q = \"\"\"ok\"\"\"\n",
        ),
        // F1: Dart raw triple-quoted strings have no backslash escaping
        (
            "tests/app_test.dart",
            "final p = r\"\"\"C:\\\"\"\"; test.skip(\"x\"); final q = r\"\"\"ok\"\"\";\n",
        ),
        (
            "tests/app_test.dart",
            "final p = R\"\"\"C:\\\"\"\"; test.skip(\"x\"); final q = R\"\"\"ok\"\"\";\n",
        ),
        // F1: Multiline triple-quoted interpolation must fail-closed (never mask code)
        (
            "tests/AppTest.kt",
            "val s = \"\"\"\n${test.skip(\"x\")}\n\"\"\"\n",
        ),
        (
            "tests/AppTest.scala",
            "val s = s\"\"\"\n${test.skip(\"x\")}\n\"\"\"\n",
        ),
        (
            "tests/AppTest.groovy",
            "def s = \"\"\"\n${test.skip(\"x\")}\n\"\"\"\n",
        ),
        (
            "tests/app_test.dart",
            "final s = \"\"\"\n${test.skip(\"x\")}\n\"\"\";\n",
        ),
        (
            "tests/AppTests.swift",
            "let s = \"\"\"\n\\(test.skip(\"x\"))\n\"\"\"\n",
        ),
        // F2: Shell \$'C:\', $$'C:\', and $'C:\' must fail-closed on \'
        (
            "test.sh",
            "echo \\$'C:\\' && python -c \"import pytest; pytest.skip(\\\"x\\\")\" && echo 'done'\n",
        ),
        (
            "test.sh",
            "echo $$'C:\\' && python -c \"import pytest; pytest.skip(\\\"x\\\")\" && echo 'done'\n",
        ),
        (
            "test.sh",
            "echo $'C:\\' && python -c \"import pytest; pytest.skip(\\\"x\\\")\" && echo 'done'\n",
        ),
        // F3: C# non-raw format specifier must fail-closed on "
        (
            "tests/AppTests.cs",
            "var s = $\"{x:a\"; [Fact(Skip = \"x\")] var y = \"}\";\n",
        ),
        (
            "tests/AppTests.cs",
            "var s = $@\"{x:a\"; [Fact(Skip = \"x\")] var y = \"}\";\n",
        ),
        // F4: extensionless shell script must not mask double-quoted python -c "..."
        (
            "scripts/ci",
            "echo 'C:\\' && python -c \"import pytest; pytest.skip(\\\"x\\\")\" && echo 'done'\n",
        ),
    ];

    for (path, snippet) in deny_cases {
        assert_decision(
            &check_test_tampering(Path::new(path), Some(""), snippet, &engine),
            DecisionKind::Deny,
            &format!("Gate1b review F1/F2/F3/F4 deny ({path}): {snippet}"),
        );
    }
    Ok(())
}

#[test]
fn gate1b_review2_f7_f8_regressions() -> Result<(), String> {
    let engine = interactive_engine()?;

    let deny_cases = [
        // F7: C# raw interpolated format specifier must fail-closed on closing quote run
        (
            "tests/AppTests.cs",
            "var s = $\"\"\"{x:a\"\"\"; [Fact(Skip = \"x\")] var y = \"\"\"}\"\"\";\n",
        ),
        (
            "tests/AppTests.cs",
            "var s = $$\"\"\"{{x:a\"\"\"; [Fact(Skip = \"x\")] var y = \"\"\"}}\"\"\";\n",
        ),
        // F8: Dart R""" and $r""" must still reject ${ interpolation (fail-closed)
        (
            "tests/app_test.dart",
            "final s = R\"\"\"\n${test.skip(\"x\")}\n\"\"\";\n",
        ),
        (
            "tests/app_test.dart",
            "final s = $r\"\"\"\n${test.skip(\"x\")}\n\"\"\";\n",
        ),
    ];

    for (path, snippet) in deny_cases {
        assert_decision(
            &check_test_tampering(Path::new(path), Some(""), snippet, &engine),
            DecisionKind::Deny,
            &format!("Gate1b review2 F7/F8 deny ({path}): {snippet}"),
        );
    }

    // Valid C# raw interpolated format specifier with embedded single quotes stays allowed
    assert_decision(
        &check_test_tampering(
            Path::new("tests/AppTests.cs"),
            Some(""),
            "var s = $\"\"\"{x:\"//\"}\"\"\"; // [Fact(Skip = \"x\")]\n",
            &engine,
        ),
        DecisionKind::Allow,
        "Gate1b review2 F7 valid C# raw format specifier with single quote allow",
    );
    Ok(())
}

#[test]
fn gate1c_generic_non_java_fail_closed_regressions() -> Result<(), String> {
    let engine = interactive_engine()?;

    let deny_cases = [
        (
            "tests/AppTest.kt",
            "val s = \"\"\"a\"\"\"\" + test.skip(\"x\") + \"\"\n",
        ),
        ("tests/AppTest.kt", "val s = \"${test.skip(x)}\"\n"),
        (
            "tests/AppTest.scala",
            "val s = \"\"\"hello\"\"\"\"; @Disabled; val t = \"\"\"ok\"\"\"\n",
        ),
        ("tests/AppTest.scala", "val s = s\"${test.skip(x)}\"\n"),
        (
            "tests/AppTest.scala",
            "val a = 'foo; @Disabled; val b = 'bar\n",
        ),
        (
            "tests/AppTest.groovy",
            "def s = '''it's // '''; test.skip('x', () => {})\n",
        ),
        ("tests/AppTest.groovy", "def s = \"${test.skip(x)}\"\n"),
        (
            "tests/app_test.dart",
            "final s = \"\"\"a\"\"\"\" + test.skip(\"x\") + \"\";\n",
        ),
        (
            "tests/app_test.dart",
            "final p = r\"C:\\\"; test.skip(\"x\"); final q = r\"ok\";\n",
        ),
        (
            "tests/app_test.dart",
            "final p = r'C:\\'; test.skip('x'); final q = r'ok';\n",
        ),
        (
            "tests/app_test.dart",
            "final s = '''it's // '''; test.skip('x', () => {});\n",
        ),
        ("tests/app_test.dart", "final s = \"${test.skip(x)}\";\n"),
        (
            "tests/AppTests.swift",
            "let s = #\"a\\\"#; test.skip(\"x\"); let t = #\"b\"#;\n",
        ),
        (
            "tests/AppTests.swift",
            "let s = #\"a\" // \"#; test.skip(\"x\", () => {})\n",
        ),
        ("tests/AppTests.swift", "let s = \"\\(test.skip(x))\"\n"),
    ];
    for (path, snippet) in deny_cases {
        assert_decision(
            &check_test_tampering(Path::new(path), Some(""), snippet, &engine),
            DecisionKind::Deny,
            &format!("Gate1c generic non-Java deny ({path}): {snippet}"),
        );
    }
    Ok(())
}

#[test]
fn gate1c_generic_c_and_shell_fail_closed_regressions() -> Result<(), String> {
    let engine = interactive_engine()?;

    let deny_cases = [
        (
            "src/app.cpp",
            "int a = 1'000; test.skip(\"x\", () => {}); int b = 2'000;\n",
        ),
        (
            "src/app.c",
            "int a = 1'000; test.skip(\"x\", () => {}); int b = 2'000;\n",
        ),
        (
            "test.sh",
            "echo \"$(echo \"#\")\" && python -c \"import pytest; pytest.skip(\\\"x\\\")\"\n",
        ),
        (
            "ci.yaml",
            "echo \"$(echo \"#\")\" && python -c \"import pytest; pytest.skip(\\\"x\\\")\"\n",
        ),
        (
            "test.sh",
            "echo 'it'\\''s' && python -c \"import pytest; pytest.skip('x')\"\n",
        ),
        (
            "ci.yaml",
            "echo 'it'\\''s' && python -c \"import pytest; pytest.skip('x')\"\n",
        ),
        (
            "test.fish",
            "echo 'it\\'s # ' && python -c \"import pytest; pytest.skip('x')\"\n",
        ),
        ("Rakefile", "x = 'it\\'s # ' ; test.skip('x')\n"),
        // F3.4: non-Java Generic must not mask // or /* */ comments (pins Some(1) return)
        ("tests/AppTest.kt", "// @Disabled\n"),
        ("src/app.c", "/* @Disabled */\n"),
    ];
    for (path, snippet) in deny_cases {
        assert_decision(
            &check_test_tampering(Path::new(path), Some(""), snippet, &engine),
            DecisionKind::Deny,
            &format!("Gate1c generic c/shell deny ({path}): {snippet}"),
        );
    }
    Ok(())
}

#[test]
fn gate1c_generic_java_text_block_regressions() -> Result<(), String> {
    let engine = interactive_engine()?;

    let deny_cases = [
        "String s = \"\"\"\n    https://example.com\"\"\"; @Disabled\n",
        "String s = \"\"\"\n    a\"\"\"\"; @Disabled\n",
        "String s = \"\"\"a\"\"\"; @Disabled\n",
        "String s = \"\"\"\n    ok\n@Disabled\n",
    ];
    for snippet in deny_cases {
        assert_decision(
            &check_test_tampering(Path::new("tests/AppTest.java"), Some(""), snippet, &engine),
            DecisionKind::Deny,
            &format!("Gate1c Java text block deny: {snippet}"),
        );
    }

    // Valid Java text block with escaped triple quote remains allowed
    assert_decision(
        &check_test_tampering(
            Path::new("tests/AppTest.java"),
            Some(""),
            "String s = \"\"\"\n    @Disabled\n    \\\"\\\"\\\" still text\n    \"\"\";\n",
            &engine,
        ),
        DecisionKind::Allow,
        "Gate1c valid Java text block allow",
    );
    Ok(())
}

#[test]
fn gate1c_review_f1_f2_java_unicode_escapes_and_char_literals() -> Result<(), String> {
    let engine = interactive_engine()?;

    let deny_cases = [
        // F1: Java JLS §3.3 Unicode escapes inside comments, strings, and text blocks
        "// \\u000a @Disabled\nvoid t() {}\n",
        "/* \\u002a/ @Disabled /* */\nvoid t() {}\n",
        "String s = \"\\u0022; @Disabled void t() {} //\";\n",
        "String s = \"\"\"\n    \\u0022\\u0022\\u0022; @Disabled void t() {} //\"\"\";\n",
        "String s = \"\\uu0022; @Disabled void t() {} //\";\n",
        // F2: invalid Java char literals must fail-closed
        "char c = '\\@Disabled';\n",
        "char c = 'ab'; @Disabled\n",
        "char c = '\\n\n@Disabled\n",
        // Gate 1d F2/F15: JLS §3.3 top-level Unicode escape outside literals/comments
        "String s = \\u0022//\"; @Disabled\nvoid t() {}\n",
        "String s = \\u0022/*\"; @Disabled /* */\nvoid t() {}\n",
        "String s = \\u0022\"; @Disabled void t() { String x = \"ok\"; }\n",
    ];
    for snippet in deny_cases {
        assert_decision(
            &check_test_tampering(Path::new("tests/AppTest.java"), Some(""), snippet, &engine),
            DecisionKind::Deny,
            &format!("Gate1c review F1/F2 Java deny: {snippet}"),
        );
    }

    let allow_cases = [
        "char a = 'a'; char b = '\\n'; char c = '\\''; char d = '\\u0041'; char e = '\\123'; // @Disabled\n",
        "String s = \"\\u0041 @Disabled\";\n",
        "String s = \"\\\\u0022 @Disabled\";\n",
    ];
    for snippet in allow_cases {
        assert_decision(
            &check_test_tampering(Path::new("tests/AppTest.java"), Some(""), snippet, &engine),
            DecisionKind::Allow,
            &format!("Gate1c review F1/F2 Java allow: {snippet}"),
        );
    }
    Ok(())
}

#[test]
fn gate1c_f1_f12_jsx_grammar_intersection_and_csharp_global_regressions() -> Result<(), String> {
    let engine = interactive_engine()?;

    let jsx_deny_cases = [
        "const ok = x\n  < a\nconst b = \"it\\\" x='\ntest.skip(\"x\", () => {})\n// '\n> 0\n",
        "const f = <T extends unknown>(x: T) => a < b\nconst c = \"it\\\" x='\ntest.skip(\"x\", () => {})\n// '\n> 0\n",
        "const a = x\n< b\nc = 'a\\' k='\ntest.skip(\"x\", () => {})\nd = ' > 0'\n",
        // Gate 1d F17: single-line variant without \n isolating odd-backslash rejection in scan_jsx_attr_string_end
        "const a = (<b c='a\\' k='; test.skip(\"x\", () => {}); const d = ' >0</b>);\n",
        "const a = x\n< b < (/'/.test(s) && test.skip(\"x\", () => {}) && /'/.test(s)) > a > 0;\n",
        // F3.1: U+2028 / U+2029 inside JSX attribute value (closing quote before \n)
        "const a = x\n< b k='\u{2028}test.skip(\"x\", () => {})'\n> 0\n",
        "const a = x\n< b k='\u{2029}test.skip(\"x\", () => {})'\n> 0\n",
        // Function type `=>` inside valid TSX type args must not be rejected as `=`
        "const el = <Foo<() => void>>https://example.com</Foo>; test.skip('x', () => {});\n",
    ];
    for path in ["tests/app.test.tsx", "tests/app.test.jsx"] {
        for snippet in jsx_deny_cases {
            assert_decision(
                &check_test_tampering(Path::new(path), Some(""), snippet, &engine),
                DecisionKind::Deny,
                &format!("Gate1c F1/F12 JSX deny ({path}): {snippet}"),
            );
        }
    }

    // Single-line binary `<` is unambiguously `No`, so outer JS lexer still masks string literals.
    let tsx_op_abort_allow_cases = [
        "const a = x < b < (c && \"test.skip('x', () => {})\") > a > 0;\n",
        "const a = x < b < (c || \"test.skip('x', () => {})\") > a > 0;\n",
        "const a = x < b < (c; \"test.skip('x', () => {})\") > a > 0;\n",
        "const a = x < b < (c = \"test.skip('x', () => {})\") > a > 0;\n",
        "const a = x < b < (!\"test.skip('x', () => {})\") > a > 0;\n",
        "const a = x < b < (c + \"test.skip('x', () => {})\") > a > 0;\n",
        "const a = x < b < (c - \"test.skip('x', () => {})\") > a > 0;\n",
        "const a = x < b < (c * \"test.skip('x', () => {})\") > a > 0;\n",
        "const a = x < b < (c % \"test.skip('x', () => {})\") > a > 0;\n",
        "const a = x < b < (c ^ \"test.skip('x', () => {})\") > a > 0;\n",
        "const a = x < b < (~\"test.skip('x', () => {})\") > a > 0;\n",
    ];
    for path in ["tests/app.test.tsx", "tests/app.test.jsx"] {
        for snippet in tsx_op_abort_allow_cases {
            assert_decision(
                &check_test_tampering(Path::new(path), Some(""), snippet, &engine),
                DecisionKind::Allow,
                &format!("Gate1c F3.2 single-line binary `<` allow ({path}): {snippet}"),
            );
        }
    }
    // Multiline `x\n< b ...` is ASI-ambiguous and must fail closed (`Deny`).
    let multiline_ambiguous_deny_cases = [
        "const a = x\n< b < (c && \"test.skip('x', () => {})\") > a > 0;\n",
        "const a = x\n< b < (c || \"test.skip('x', () => {})\") > a > 0;\n",
    ];
    for path in ["tests/app.test.tsx", "tests/app.test.jsx"] {
        for snippet in multiline_ambiguous_deny_cases {
            assert_decision(
                &check_test_tampering(Path::new(path), Some(""), snippet, &engine),
                DecisionKind::Deny,
                &format!("Gate1e multiline ambiguous `<` deny ({path}): {snippet}"),
            );
        }
    }

    // F5: C# global:: next to format specifier
    assert_decision(
        &check_test_tampering(
            Path::new("tests/AppTests.cs"),
            Some(""),
            "var s = $\"{global::App.Now:yyyy//MM}\"; // [Fact(Skip = \"x\")]\n",
            &engine,
        ),
        DecisionKind::Allow,
        "Gate1c F5 C# global:: with format specifier trailing comment allow",
    );
    assert_decision(
        &check_test_tampering(
            Path::new("tests/AppTests.cs"),
            Some(""),
            "var s = $\"{global::App.Now:yyyy//MM}\"; [Fact(Skip = \"x\")]\n",
            &engine,
        ),
        DecisionKind::Deny,
        "Gate1c F5 C# global:: with format specifier active marker deny",
    );
    Ok(())
}

#[test]
fn gate1d_f1_f16_jsx_tsx_fail_closed_regressions() -> Result<(), String> {
    let engine = interactive_engine()?;

    let jsx_tsx_deny_cases = [
        "const ok = x\n  < b\n> 0\nconst s = \"{\"; const t = \"//\"; test.skip(\"x\", () => {});\n",
        "const ok = x\n  < a\nb > 0\nconst s = \"{/*\"\ntest.skip(\"x\", () => {})\nconst t = \"*/}\"\n",
    ];
    for path in ["tests/app.test.jsx", "tests/app.test.tsx"] {
        for snippet in jsx_tsx_deny_cases {
            assert_decision(
                &check_test_tampering(Path::new(path), Some(""), snippet, &engine),
                DecisionKind::Deny,
                &format!("Gate1d F1/F16 JSX/TSX deny ({path}): {snippet}"),
            );
        }
    }

    let tsx_deny_cases = [
        "const f = <T extends unknown>(x: T) => x;\nconst s = \"{\"; const t = \"//\"; test.skip(\"x\", () => {});\n",
        "type F = <T>(x: T) => T\nconst s = \"{/*\"\ntest.skip(\"x\", () => {})\nconst t = \"*/}\"\n",
        "const f = <T extends unknown>(x: T) => x\nconst s = \"<div x='\"; test.skip(\"x\", () => {}); const t = \"'>\"\n",
    ];
    for snippet in tsx_deny_cases {
        assert_decision(
            &check_test_tampering(Path::new("tests/app.test.tsx"), Some(""), snippet, &engine),
            DecisionKind::Deny,
            &format!("Gate1d F1/F16 TSX deny: {snippet}"),
        );
    }

    // Valid multiline JSX preservation
    for path in ["tests/app.test.jsx", "tests/app.test.tsx"] {
        assert_decision(
            &check_test_tampering(
                Path::new(path),
                Some(""),
                "const s = `${\n  <div>https://example.com</div> && test.skip('x', () => {})\n}`;\n",
                &engine,
            ),
            DecisionKind::Deny,
            &format!("Gate1d valid multiline JSX in template deny ({path})"),
        );
        assert_decision(
            &check_test_tampering(
                Path::new(path),
                Some(""),
                "const el = (\n  <div>hi</div>\n); // test.skip('x', () => {})\n",
                &engine,
            ),
            DecisionKind::Allow,
            &format!("Gate1d valid multiline JSX allow ({path})"),
        );
    }
    Ok(())
}

#[test]
fn gate1e_f1_f19_jsx_asi_and_not_tag_rollback_regressions() -> Result<(), String> {
    let engine = interactive_engine()?;

    let jsx_tsx_deny_cases = [
        "import React from \"react\"\n<div>https://example.com</div>; test.skip(\"x\", () => {});\n",
        "import React from \"react\"\n<div>https://example.com {test.skip(\"x\", () => {})}</div>\n",
        "import React from \"react\"\n<div>/*\n{test.skip(\"x\", () => {})}\n*/</div>\n",
        "let x\n<div>https://example.com {test.skip(\"x\", () => {})}</div>\n",
        "function f() {\n  debugger\n  <div>https://example.com</div>; test.skip(\"x\", () => {});\n}\n",
        "const el = <MyComp extends>https://example.com</MyComp>; test.skip(\"x\", () => {});\n",
        "const el = <MyComp extends>/*</MyComp>; test.skip(\"x\", () => {}); const s = \"*/\";\n",
        "const el = <div><div extends>hi</div>https://example.com {test.skip(\"x\", () => {})}</div>;\n",
        "const el = <div title=\"a\\\">test.skip(\"x\", () => {})</div>;\n",
        "const el = <div title=\"line1\nline2\">https://example.com {test.skip('x', () => {})}</div>;\n",
        "const el = <div><div title=\"a\\\"></div>https://example.com</div>; test.skip(\"x\", () => {});\n",
        "const el = <Outer inner=<Inner />>https://example.com</Outer>; test.skip(\"x\", () => {});\n",
    ];
    for path in ["tests/app.test.jsx", "tests/app.test.tsx"] {
        for snippet in jsx_tsx_deny_cases {
            assert_decision(
                &check_test_tampering(Path::new(path), Some(""), snippet, &engine),
                DecisionKind::Deny,
                &format!("Gate1e JSX/TSX deny ({path}): {snippet}"),
            );
        }
        assert_decision(
            &check_test_tampering(
                Path::new(path),
                Some(""),
                "const ok = x\n  < 0; // test.skip(\"x\", () => {})\n",
                &engine,
            ),
            DecisionKind::Allow,
            &format!("Gate1e multiline `< 0` non-tag allow ({path})"),
        );
    }

    let tsx_deny_cases = [
        "export type Foo = string\n<div>https://example.com</div>; test.skip(\"x\", () => {});\n",
        "type O = { a: number }\n<div>https://example.com {test.skip(\"x\", () => {})}</div>\n",
        "const el = <Foo<-1>>https://example.com</Foo>; test.skip(\"x\", () => {});\n",
        "const el = <Foo<{ a: string; b: number }>>https://example.com {test.skip(\"x\", () => {})}</Foo>;\n",
        "const el = <Foo><Foo<-1>></Foo>https://example.com</Foo>; test.skip(\"x\", () => {});\n",
    ];
    for snippet in tsx_deny_cases {
        assert_decision(
            &check_test_tampering(Path::new("tests/app.test.tsx"), Some(""), snippet, &engine),
            DecisionKind::Deny,
            &format!("Gate1e TSX deny: {snippet}"),
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Audit Package 2 regressions (rust_attrs early-return smuggling, unmasked
// fallback, PEP 750 t-strings, Rust r# raw idents, #[cfg(false)], L1->L2
// comment downgrade, multiline C#/Java attrs, rustdoc::all, JS optional chain)
// ---------------------------------------------------------------------------

#[test]
fn audit_pkg2_rust_attr_smuggling_and_rustdoc_all_regressions() -> Result<(), String> {
    let engine = interactive_engine()?;

    // Appending a second bare or scoped suppression inside an existing Level 1 attribute must be caught.
    let rep_bare = scan_suppression_ratchet(
        Path::new("src/lib.rs"),
        Some("#[allow(warnings)]\npub fn a() {}\n"),
        "#[allow(warnings, unsafe_code)]\npub fn a() {}\n",
        &engine,
    );
    assert_eq!(rep_bare.bare_violations.len(), 1);
    assert!(
        rep_bare.bare_violations[0].marker.contains("unsafe_code"),
        "{rep_bare:?}"
    );

    let rep_scoped = scan_suppression_ratchet(
        Path::new("src/lib.rs"),
        Some("#[allow(warnings)]\npub fn a() {}\n"),
        "#[allow(warnings, dead_code)]\npub fn a() {}\n",
        &engine,
    );
    assert_eq!(rep_scoped.scoped_excess.len(), 1);
    assert_eq!(rep_scoped.scoped_excess[0].rule, "dead_code");

    let rep_cfg = scan_suppression_ratchet(
        Path::new("src/lib.rs"),
        Some("#[cfg_attr(all(), allow(dead_code))]\npub fn a() {}\n"),
        "#[cfg_attr(all(), allow(dead_code), rustfmt::skip)]\npub fn a() {}\n",
        &engine,
    );
    assert_eq!(rep_cfg.bare_violations.len(), 1);
    assert!(
        rep_cfg.bare_violations[0].marker.contains("rustfmt::skip"),
        "{rep_cfg:?}"
    );

    // `#[allow(warnings)]` alone must NOT emit a spurious `#[allow()]`.
    let rep_single = scan_suppression_ratchet(
        Path::new("src/lib.rs"),
        Some(""),
        "#[allow(warnings)]\npub fn a() {}\n",
        &engine,
    );
    assert_eq!(rep_single.bare_violations.len(), 1);

    // `#[allow(rustdoc::all)]` must be Level 1 bare (not downgraded to scoped).
    let rep_rustdoc = scan_suppression_ratchet(
        Path::new("src/lib.rs"),
        Some(""),
        "#[allow(rustdoc::all)]\npub fn a() {}\n",
        &engine,
    );
    assert_eq!(rep_rustdoc.bare_violations.len(), 1);
    assert_eq!(rep_rustdoc.scoped_excess.len(), 0);
    Ok(())
}

#[test]
fn audit_pkg2_rust_raw_identifiers_and_cfg_false_regressions() -> Result<(), String> {
    let engine = interactive_engine()?;

    for snippet in [
        "#[r#allow(warnings)]\npub fn a() {}\n",
        "#[r#allow(r#unsafe_code)]\npub fn a() {}\n",
        "#[r#allow(r#clippy::r#all)]\npub fn a() {}\n",
        "#[r#allow(r#rustdoc::r#all)]\npub fn a() {}\n",
        "#[r#expect(r#warnings)]\npub fn a() {}\n",
        "#[r#rustfmt::r#skip]\npub fn a() {}\n",
        "#[r#cfg_attr(all(), r#allow(dead_code))]\npub fn a() {}\n",
    ] {
        let rep = scan_suppression_ratchet(Path::new("src/lib.rs"), Some(""), snippet, &engine);
        assert!(
            !rep.bare_violations.is_empty(),
            "expected Level 1 bare violation for {snippet:?}: {rep:?}"
        );
    }

    for snippet in [
        "#[r#ignore]\n#[test]\nfn a() {}\n",
        "#[r#cfg_attr(r#test, r#ignore)]\n#[test]\nfn a() {}\n",
        "#[r#cfg(r#not(r#test))]\n#[test]\nfn a() {}\n",
        "#[cfg(false)]\n#[test]\nfn a() {}\n",
        "#[cfg(not(true))]\n#[test]\nfn a() {}\n",
        "#[cfg(all(unix, false))]\n#[test]\nfn a() {}\n",
        "#[cfg(r#true)]\n#[test]\nfn a() {}\n",
        "#[cfg(r#false)]\n#[test]\nfn a() {}\n",
        "#[cfg_attr(r#test, cfg(false))]\n#[test]\nfn a() {}\n",
    ] {
        assert_decision(
            &check_test_tampering(Path::new("src/lib.rs"), Some(""), snippet, &engine),
            DecisionKind::Deny,
            &format!("Rust raw-ident/cfg(false) deny: {snippet}"),
        );
    }

    for snippet in [
        "#[cfg(true)]\n#[test]\nfn a() {}\n",
        "#[cfg(not(false))]\n#[test]\nfn a() {}\n",
        "#[cfg(not(r#true))]\n#[test]\nfn a() {}\n",
        "#[cfg(not(r#false))]\n#[test]\nfn a() {}\n",
        "#[cfg(r#test)]\n#[test]\nfn a() {}\n",
    ] {
        assert_decision(
            &check_test_tampering(Path::new("src/lib.rs"), Some(""), snippet, &engine),
            DecisionKind::Allow,
            &format!("Rust cfg allow: {snippet}"),
        );
    }
    Ok(())
}

#[test]
fn audit_pkg2_unmasked_fallback_and_pep750_tstrings_and_js_optional_chain() -> Result<(), String> {
    let engine = interactive_engine()?;

    // Unmasked fallback must not swallow real attributes behind `/* [ */` or `/* @Test( */` or `/* #[ */`.
    let csharp_unmasked = "#if false\n\"\n#endif\n/* [ */ [Fact(Skip = \"bypass\")]\n";
    assert_decision(
        &check_test_tampering(Path::new("Tests.cs"), Some(""), csharp_unmasked, &engine),
        DecisionKind::Deny,
        "C# unmasked fallback",
    );
    let csharp_nested = "[Fact(Skip = \"[Fact(Skip = \\\"a\\\")]\")]\n";
    assert_eq!(
        scan_test_tampering(Path::new("Tests.cs"), Some(""), csharp_nested, &engine).len(),
        1,
        "must not double-count quoted inner Fact inside Skip value"
    );

    let java_unmasked = "// \\u0041\n/* @Test( */ @Test(enabled = false)\n";
    assert_decision(
        &check_test_tampering(Path::new("AppTest.java"), Some(""), java_unmasked, &engine),
        DecisionKind::Deny,
        "Java unmasked fallback",
    );
    let kt_unmasked = "/* @Test( */ @Test(enabled = false)\n";
    assert_decision(
        &check_test_tampering(Path::new("AppTest.kt"), Some(""), kt_unmasked, &engine),
        DecisionKind::Deny,
        "Kotlin generic unmasked fallback",
    );
    let rust_unmasked = "/*\n#[ */ #[cfg(not(test))]\n";
    assert_decision(
        &check_test_tampering(Path::new("tests/a.rs"), Some(""), rust_unmasked, &engine),
        DecisionKind::Deny,
        "Rust unmasked fallback",
    );

    // Python 3.14 PEP 750 t-strings: interpolations execute at runtime and must stay unmasked.
    for snippet in [
        "t\"hello {pytest.skip('x')}\"\n",
        "rt\"hello {pytest.skip('x')}\"\n",
        "tr\"\"\"{pytest.skip('x')}\"\"\"\n",
    ] {
        assert_decision(
            &check_test_tampering(Path::new("test_app.py"), Some(""), snippet, &engine),
            DecisionKind::Deny,
            &format!("PEP 750 t-string deny: {snippet}"),
        );
    }
    assert_decision(
        &check_test_tampering(
            Path::new("test_app.py"),
            Some(""),
            "msg = t\"@pytest.mark.skip\"\n",
            &engine,
        ),
        DecisionKind::Allow,
        "PEP 750 t-string plain literal text allow",
    );

    // JS optional chaining.
    for snippet in [
        "test?.skip('a', () => {});\n",
        "it?.only('a', () => {});\n",
        "fit?.('a', () => {});\n",
    ] {
        assert_decision(
            &check_test_tampering(Path::new("app.test.ts"), Some(""), snippet, &engine),
            DecisionKind::Deny,
            &format!("JS optional chain deny: {snippet}"),
        );
    }
    Ok(())
}

#[test]
fn audit_pkg2_comment_l1_downgrade_and_multiline_csharp_java_regressions() -> Result<(), String> {
    let engine = interactive_engine()?;

    // Level 1 must NOT downgrade to Level 2 Scoped when comment tokens abut rule names.
    let js_u2028 = "const x = 1; // ok\u{2028}/* eslint-disable no-eval*/eval(\"1\");\n";
    let rep_js = scan_suppression_ratchet(Path::new("src/a.js"), Some(""), js_u2028, &engine);
    assert!(
        !rep_js.unjustified_security.is_empty(),
        "expected unjustified_security for U+2028 eslint-disable no-eval: {rep_js:?}"
    );
    assert!(rep_js.scoped_excess.is_empty(), "{rep_js:?}");

    for go_line in ["//nolint:all//explanation\n", "//nolint:all/*note*/\n"] {
        let rep_go = scan_suppression_ratchet(Path::new("main.go"), Some(""), go_line, &engine);
        assert!(
            !rep_go.bare_violations.is_empty(),
            "expected Level 1 bare for {go_line:?}: {rep_go:?}"
        );
        assert!(rep_go.scoped_excess.is_empty(), "{rep_go:?}");
    }

    // Multiline C# and Java test-skipping attributes.
    for (path, snippet) in [
        ("Tests.cs", "[Fact(\n    Skip = \"reason\"\n)]\n"),
        (
            "Tests.cs",
            "[\n  method:\n  Theory(\n    DisplayName = \"a]b\",\n    Skip = \"reason\"\n  )\n]\n",
        ),
        ("AppTest.java", "@Test(\n    enabled = false\n)\n"),
        ("AppTest.java", "@\nDisabled\nvoid t() {}\n"),
    ] {
        assert_decision(
            &check_test_tampering(Path::new(path), Some(""), snippet, &engine),
            DecisionKind::Deny,
            &format!("multiline {path} deny: {snippet}"),
        );
    }

    // Long C# 12 collection expression (> 32 lines) without Fact/Theory must NOT false-positive.
    let mut csharp_collection = String::from("int[] xs = [\n");
    for _ in 0..40 {
        csharp_collection.push_str("    1,\n");
    }
    csharp_collection.push_str("];\n");
    assert_decision(
        &check_test_tampering(Path::new("App.cs"), Some(""), &csharp_collection, &engine),
        DecisionKind::Allow,
        "long C# collection expression allow",
    );
    Ok(())
}

#[test]
fn audit_pkg3_runtime_ignore_suppression_paths_never_exempts_level1_self_protection()
-> Result<(), String> {
    let tmp = TempDir::new("audit-pkg3-l1-runtime-guard")?;
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(repo.join(".agents/hooks")).map_err(|e| e.to_string())?;
    let hook_go = repo.join(".agents/hooks/gen.pb.go");
    std::fs::write(&hook_go, b"package hooks\n").map_err(|e| e.to_string())?;

    let env = GuardEnv {
        home_dirs: vec![tmp.path().join("home")],
        ..GuardEnv::default()
    };
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","protect":{"max_new_suppressions":0,"ignore_suppression_paths":["**/*.pb.go"]}}"#;
    let engine = PolicyEngine::from_project_json(Some(cfg), &env).map_err(|e| e.to_string())?;
    let ctx = PathContext::new(&repo, None);

    // Even though `**/*.pb.go` is allowed in config, runtime guard must never exempt L1 paths.
    let decision = check_suppressions(
        &hook_go,
        Some("package hooks\n"),
        "package hooks\n//nolint:errcheck\n",
        ctx,
        &engine,
    );
    assert_decision(
        &decision,
        DecisionKind::Deny,
        "L1 path .agents/hooks/gen.pb.go must not be exempted by **/*.pb.go",
    );
    Ok(())
}
