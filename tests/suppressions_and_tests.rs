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
                "ignore_suppression_paths": ["**/*.pb.go"],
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
                "ignore_suppression_paths": ["**/*.pb.go"],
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
        "x = 1  # noqa",
        "x = 1  # noqa:",
        "# ruff: noqa",
        "# ruff: noqa: ALL",
        "x = 1  # noqa: ALL",
        "# flake8: noqa",
        "x = 1  # type: ignore",
        "x = 1  # type: ignore[]",
        "x = 1  # pyright: ignore",
        "# pyright: off",
        "# mypy: ignore-errors",
        "# mypy: disable-error-code=attr-defined",
        "# fmt: off",
        "x = 1  # fmt: skip",
        "# pylint: disable=all",
        "if False:  # pragma: no cover",
        "// @ts-ignore",
        "// @ts-nocheck",
        "// @ts-expect-error",
        "/* eslint-disable */",
        "// eslint-disable-next-line",
        "// eslint-disable-line -- temporary",
        "// biome-ignore",
        "// biome-ignore-all",
        "// biome-ignore-start",
        "// oxlint-disable",
        "// prettier-ignore",
        "/* istanbul ignore next */",
        "/* c8 ignore start */",
        "/* v8 ignore next */",
    ];

    for line in cases {
        assert_decision(
            &check_suppressions(
                Path::new("api/v1/service.pb.go"),
                Some(""),
                line,
                ctx,
                &repo_eng,
            ),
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

#[test]
fn level1_bare_and_file_suppressions_go_rust_and_smuggling() -> Result<(), String> {
    let repo = TempDir::new("supp-l1-gorust")?;
    let ctx = PathContext::new(repo.path(), None);
    let repo_eng = interactive_engine()?;
    let glob_eng = global_engine()?;

    let deny_cases = [
        "foo() //nolint",
        "foo() // nolint",
        "foo() //nolint:all",
        "foo() //lint:ignore U1000 unused",
        "#[allow(warnings)]",
        "#![allow(warnings)]",
        "#[expect(warnings)]",
        "#![expect(warnings)]",
        "#[allow(clippy::all)]",
        "#![allow(clippy::all)]",
        "#[allow(clippy::pedantic)]",
        "#[allow(clippy::restriction)]",
        "#[allow(clippy::nursery)]",
        "#[allow(unsafe_code)]",
        "#![allow(unsafe_code)]",
        "#[expect(unsafe_code)]",
        "#[cfg_attr(test, allow(dead_code))]",
        "#[cfg_attr(all(), expect(warnings))]",
        "#[rustfmt::skip]",
        // Multi-item smuggling
        "#[allow(dead_code, unsafe_code)]",
        "x = 1  # noqa: E501, ALL",
        "x = 1  # noqa: E501  # noqa",
    ];

    for line in deny_cases {
        assert_decision(
            &check_suppressions(
                Path::new("api/v1/service.pb.go"),
                Some(""),
                line,
                ctx,
                &repo_eng,
            ),
            DecisionKind::Deny,
            &format!("repo/ignored L1: {line}"),
        );
        assert_decision(
            &check_suppressions(Path::new("src/lib.rs"), Some(""), line, ctx, &glob_eng),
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

#[test]
fn level1_security_suppressions_without_or_placeholder_reason_denied() -> Result<(), String> {
    let repo = TempDir::new("supp-sec-deny")?;
    let ctx = PathContext::new(repo.path(), None);
    let repo_eng = interactive_engine()?;
    let glob_eng = global_engine()?;

    let cases = [
        "x = 1  # noqa: S",
        "x = 1  # noqa: S101",
        "# ruff: noqa: S101",
        "x = 1  # nosec",
        "x = 1  /* #nosec */",
        "x = 1  # nosemgrep",
        "foo() //nolint:errcheck,gosec",
        "foo() //gosec:disable",
        "// biome-ignore lint/security/noDangerouslySetInnerHtml: html",
        "// eslint-disable-next-line security/detect-object-injection",
        "// eslint-disable-next-line no-eval",
        "// eslint-disable-next-line no-implied-eval",
        "secret = 'x'  # gitleaks:allow",
        "secret = 'x'  # pragma: allowlist secret",
        "# checkov:skip=CKV_AWS_1",
        "# trivy:ignore:AVD-AWS-0001",
        "# hadolint ignore=DL3008",
        // Placeholder reasons
        "x = 1  # nosec  # reason: ok",
        "x = 1  # nosec  # reason: .",
        "x = 1  # nosec  # reason: todo",
        "x = 1  # nosec  # reason: ........",
        "x = 1  # nosec  # reason: ok ok ok ok",
        // Code string before comment must not count as comment justification
        r#"msg := "reason: long enough fake" //nolint:gosec"#,
    ];

    for line in cases {
        assert_decision(
            &check_suppressions(
                Path::new("api/v1/service.pb.go"),
                Some(""),
                line,
                ctx,
                &repo_eng,
            ),
            DecisionKind::Deny,
            &format!("repo/ignored security deny: {line}"),
        );
        assert_decision(
            &check_suppressions(Path::new("src/app.py"), Some(""), line, ctx, &glob_eng),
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
        "x = 1  # nosec  # justification: constant verified template path",
        "token = 'dummy'  # gitleaks:allow  # reason: synthetic test fixture token",
        "foo() //nolint:gosec // justification: constant verified template path",
        "assert x  # noqa: S101  # reason: test assertion invariant",
    ];

    for line in cases {
        assert_decision(
            &check_suppressions(
                Path::new("api/v1/service.pb.go"),
                Some(""),
                line,
                ctx,
                &repo_int,
            ),
            DecisionKind::ForceAsk,
            &format!("repo interactive ignored path: {line}"),
        );
        assert_decision(
            &check_suppressions(
                Path::new("api/v1/service.pb.go"),
                Some(""),
                line,
                ctx,
                &repo_strict,
            ),
            DecisionKind::Deny,
            &format!("repo strict ignored path: {line}"),
        );
        assert_decision(
            &check_suppressions(Path::new("src/app.py"), Some(""), line, ctx, &glob_int),
            DecisionKind::ForceAsk,
            &format!("global interactive: {line}"),
        );
        assert_decision(
            &check_suppressions(Path::new("src/app.py"), Some(""), line, ctx, &glob_strict),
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
        "let цена = 10; //nolint",
        "const café = 1; // @ts-ignore",
        // F2: single-quoted, raw, backtick, and block-comment bypass attempts
        "s = '\"'  # noqa",
        "re.search('\"', s)  # nosec",
        "s = r\"\\\"  # ruff: noqa: ALL",
        "const c = '\"'; // @ts-ignore",
        "s := `\"`; //nolint:all",
        "let c = '\"'; #[allow(unsafe_code)]",
        "let s = r\"\\\"; #[allow(unsafe_code)]",
        "let s = r#\"\"\"#; #[allow(unsafe_code)]",
        "/* \" */ #[allow(unsafe_code)]",
        "#[allow(dead_code, reason = r\"foo\\\", unsafe_code)] fn f() { let s = \")\"; }",
    ];
    for line in utf8_and_literal_denies {
        assert_decision(
            &check_suppressions(Path::new("src/file.rs"), Some(""), line, ctx, &global),
            DecisionKind::Deny,
            &format!("F1/F2 deny: {line}"),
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
