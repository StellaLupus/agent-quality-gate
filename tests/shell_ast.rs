//! Adversarial integration tests for the POSIX/Bash AST shell guard (`src/guards/shell.rs`).

mod common;

use std::fs;
use std::path::Path;

use common::TempDir;
use quality_guard::DecisionKind;
use quality_guard::guards::paths::PathContext;
use quality_guard::guards::shell::{MAX_SHELL_CMD_BYTES, check_shell_command};
use quality_guard::policy::{GuardEnv, PolicyEngine};

fn make_env(home_dir: &Path) -> GuardEnv {
    GuardEnv {
        home_dirs: vec![home_dir.to_path_buf()],
        ..GuardEnv::default()
    }
}

fn interactive_engine(env: &GuardEnv) -> Result<PolicyEngine, String> {
    let json = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive"}"#;
    PolicyEngine::from_project_json(Some(json), env).map_err(|err| err.to_string())
}

fn strict_engine(env: &GuardEnv) -> Result<PolicyEngine, String> {
    let json = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"strict"}"#;
    PolicyEngine::from_project_json(Some(json), env).map_err(|err| err.to_string())
}

fn global_engine(env: &GuardEnv) -> Result<PolicyEngine, String> {
    PolicyEngine::baseline(env).map_err(|err| err.to_string())
}

fn interactive_perimeter_engine(env: &GuardEnv, perimeter: &str) -> Result<PolicyEngine, String> {
    let json = format!(
        r#"{{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","perimeter":"{perimeter}"}}"#
    );
    PolicyEngine::from_project_json(Some(&json), env).map_err(|err| err.to_string())
}

fn setup_workspace(
    label: &str,
) -> Result<(TempDir, PolicyEngine, PolicyEngine, PolicyEngine), String> {
    let tmp = TempDir::new(label)?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    fs::create_dir_all(repo.join(".agents")).map_err(|err| err.to_string())?;
    fs::create_dir_all(repo.join(".github").join("workflows")).map_err(|err| err.to_string())?;
    fs::create_dir_all(repo.join("scripts")).map_err(|err| err.to_string())?;
    fs::create_dir_all(repo.join("src")).map_err(|err| err.to_string())?;
    fs::write(repo.join(".quality-gate.json"), "{}").map_err(|err| err.to_string())?;
    fs::write(repo.join(".ruff.toml"), "").map_err(|err| err.to_string())?;
    fs::write(repo.join("Cargo.toml"), "[package]\nname = \"demo\"\n")
        .map_err(|err| err.to_string())?;

    let env = make_env(&home);
    let interactive = interactive_engine(&env)?;
    let strict = strict_engine(&env)?;
    let global = global_engine(&env)?;
    Ok((tmp, interactive, strict, global))
}

#[test]
fn denies_git_hook_bypasses_unconditionally() -> Result<(), String> {
    let (tmp, interactive, _strict, global) = setup_workspace("git-hook-bypass")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let cases = [
        "git commit --no-verify",
        "git commit '--no-verify'",
        r"git commit --no\-verify",
        r"git commit $'\x2d\x2dno\x2dverify'",
        "git commit -n",
        r#"git commit -anm "msg""#,
        "git -c core.hooksPath=/tmp/h commit",
        "git -c CORE.HOOKSPATH=/tmp/h commit",
        "git -ccore.hooksPath=/tmp/h commit",
        "git --config-env=core.hooksPath=H commit",
        "git config core.hooksPath /tmp/h",
        "git config set core.hooksPath /tmp/h",
        "GIT_CONFIG_PARAMETERS=\"'core.hooksPath=/tmp/h'\" git commit",
        "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0=/tmp git commit",
        "SKIP=ruff git commit",
        "export SKIP=ruff && git commit",
        "HUSKY=0 git commit",
        "HUSKY_SKIP_HOOKS=1 git commit",
        "LEFTHOOK=0 git commit",
        "LEFTHOOK_EXCLUDE=lint git commit",
        "HK_SKIP=1 git commit",
        "HK_SKIP_STEPS=lint git commit",
        "PREK_SKIP=1 git commit",
        "PRE_COMMIT_ALLOW_NO_CONFIG=1 git commit",
        "git update-index --skip-worktree src/a.rs",
        "git update-index --assume-unchanged src/a.rs",
    ];

    for cmd in cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "interactive should deny: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &global).kind(),
            DecisionKind::Deny,
            "global should deny: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn handles_ci_skip_commit_markers_and_non_static_commit_messages() -> Result<(), String> {
    let (tmp, interactive, strict, global) = setup_workspace("ci-skip")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let level1_cases = [
        r#"git commit -m "[skip ci]""#,
        r#"git commit -am "fix [ci skip]""#,
        r#"git commit --message="[no ci]""#,
        r#"git commit -m "[skip actions]""#,
        "git commit -F - <<'EOF'\nfix [skip ci]\nEOF",
    ];
    for cmd in level1_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "interactive should deny CI skip: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &global).kind(),
            DecisionKind::Deny,
            "global should deny CI skip: {cmd}"
        );
    }

    let delegated_cases = [
        "git commit -F /tmp/msg.txt",
        "git commit --file /tmp/msg.txt",
        "git commit -t /tmp/tpl",
        "git commit -C HEAD",
        "git commit --reuse-message=HEAD",
        "git commit --amend --no-edit",
    ];
    for cmd in delegated_cases {
        for (label, engine) in [
            ("interactive", &interactive),
            ("strict", &strict),
            ("global", &global),
        ] {
            assert_eq!(
                check_shell_command(cmd, ctx, engine).kind(),
                DecisionKind::Allow,
                "{label} should allow delegated commit: {cmd}"
            );
        }
    }
    Ok(())
}

#[test]
fn denies_protected_env_var_overrides_and_unsets() -> Result<(), String> {
    let (tmp, interactive, _strict, global) = setup_workspace("env-vars")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let vars = [
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS",
        "CARGO_BUILD_RUSTFLAGS",
        "GOFLAGS",
        "PYTEST_ADDOPTS",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "CLIPPY_CONF_DIR",
        "CARGO_HOME",
        "COVERAGE_RCFILE",
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD",
        "GIT_CONFIG_SYSTEM",
        "GIT_CONFIG_NOSYSTEM",
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "CI",
        "LLM_LOOP_RUN",
        "AGY_AUTONOMOUS",
        "QUALITY_GUARD_MODE",
    ];

    for var in vars {
        let cmd = format!("{var}=x cargo test");
        assert_eq!(
            check_shell_command(&cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "prefix override should deny: {cmd}"
        );
        assert_eq!(
            check_shell_command(&cmd, ctx, &global).kind(),
            DecisionKind::Deny,
            "global prefix override should deny: {cmd}"
        );
    }

    let forms = [
        r#"RUSTFLAGS="-A warnings" cargo test"#,
        "RUSTFLAGS=-Awarnings",
        "export RUSTFLAGS=-Awarnings",
        "declare -x GOFLAGS=-mod=mod",
        "typeset -x PYTEST_ADDOPTS=-kfoo",
        "env RUSTFLAGS=-Awarnings cargo test",
        r#"env -S "SKIP=1 git commit""#,
        "env -u CI cargo test",
        "env -i cargo test",
        "unset CI",
    ];
    for cmd in forms {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "env form should deny: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn inspects_nested_word_pieces_ast_constructs_and_wrappers() -> Result<(), String> {
    let (tmp, interactive, strict, _global) = setup_workspace("nested-ast")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let deny_cases = [
        r#"echo "$(git commit --no-verify)""#,
        r#"echo "${x:-$(rm .quality-gate.json)}""#,
        "tee >(cat > .quality-gate.json)",
        "echo `git commit --no-verify`",
        "f() { git commit --no-verify; }; f",
        "{ echo x; } > .quality-gate.json",
        "command git commit --no-verify",
        "exec git commit -n",
        "timeout 10 git commit -n",
        "/usr/bin/git commit --no-verify",
        "nice git commit --no-verify",
        "nohup git commit --no-verify",
        "sudo git commit --no-verify",
        "bash -lc 'git commit --no-verify'",
        "sh -c 'rm .quality-gate.json'",
        r#"eval "git commit -n""#,
        "echo .quality-gate.json | xargs rm",
        r"find .agents -exec rm {} \;",
        "python3 - <<'EOF'\nopen('.quality-gate.json', 'w').write('{}')\nEOF",
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "interactive should deny nested/wrapped command: {cmd}"
        );
    }

    let level2_cases = [
        "(echo x) > .ruff.toml",
        "xargs rm < list",
        "find .github/workflows -delete",
        r#"python3 -c "open('.ruff.toml','w')""#,
        r#"node -e "fs.writeFileSync('Cargo.toml','')""#,
    ];
    for cmd in level2_cases {
        let kind = check_shell_command(cmd, ctx, &interactive).kind();
        assert!(
            matches!(kind, DecisionKind::ForceAsk | DecisionKind::Deny),
            "interactive should escalate/deny: {cmd}, got {kind:?}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &strict).kind(),
            DecisionKind::Deny,
            "strict should deny: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn tracks_cd_subshell_isolation_and_path_mutations() -> Result<(), String> {
    let (tmp, interactive, strict, _global) = setup_workspace("cd-and-mutations")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    // `cd .agents` affects subsequent command in the same list.
    assert_eq!(
        check_shell_command("cd .agents && echo '{}' > hooks.json", ctx, &interactive).kind(),
        DecisionKind::Deny
    );
    // `cd` inside subshell MUST NOT leak to commands after the subshell.
    assert_eq!(
        check_shell_command(
            "(cd .agents) && echo 'ok' > src/notes.txt",
            ctx,
            &interactive
        )
        .kind(),
        DecisionKind::Allow
    );
    // `git -C .agents ...` and dynamic `cd $var && > hooks.json` fail closed.
    assert_eq!(
        check_shell_command("git -C .agents restore hooks.json", ctx, &interactive).kind(),
        DecisionKind::Deny
    );
    assert_eq!(
        check_shell_command("cd $var && echo '{}' > hooks.json", ctx, &interactive).kind(),
        DecisionKind::Deny
    );

    let level2_mutations = [
        r#"echo "" > .ruff.toml"#,
        "sed -i 's/forbid/allow/' Cargo.toml",
        r"printf '\n[lints]\n' >> Cargo.toml",
        "rm -rf .github/workflows",
        "truncate -s 0 .ruff.toml",
        "install /tmp/x scripts/check.sh",
    ];
    for cmd in level2_mutations {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "interactive should deny: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &strict).kind(),
            DecisionKind::Deny,
            "strict should deny: {cmd}"
        );
    }

    let level1_mutations = [
        "mv .agents .agents.bak",
        "rm -f .quality-gate.json",
        "dd of=.quality-gate.json",
        "git restore .quality-gate.json",
        "rm .quality-gate.js?n",
        "rm .agents/{hooks.json,environment.json}",
        // Hardlinks to any protected path or mixed manifest are unconditional Deny.
        "ln .ruff.toml tmp_link",
        "ln Cargo.toml tmp_cargo",
        "cp -l .quality-gate.json tmp_h",
        "cp -al .ruff.toml tmp_h",
        "cp --link Cargo.toml tmp_h",
    ];
    for cmd in level1_mutations {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "interactive should unconditionally deny: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn tier_1b_indirect_mutators_gate_and_deny_level1_heredoc_patches() -> Result<(), String> {
    let (tmp, interactive, strict, global) = setup_workspace("indirect-mutators")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);
    let env = make_env(&tmp.path().join("home"));
    let hardened = interactive_perimeter_engine(&env, "repo-hardened")?;

    let indirect = [
        "git apply /tmp/p",
        "patch -p1 < /tmp/p",
        "git reset --hard",
        "git clean -fd",
    ];
    for cmd in indirect {
        for (label, engine) in [
            ("interactive", &interactive),
            ("strict", &strict),
            ("global", &global),
        ] {
            assert_eq!(
                check_shell_command(cmd, ctx, engine).kind(),
                DecisionKind::Allow,
                "{label} should allow Tier 1B mutator at perimeter off: {cmd}"
            );
        }
        assert_eq!(
            check_shell_command(cmd, ctx, &hardened).kind(),
            DecisionKind::Deny,
            "repo-hardened should deny Tier 1B mutator: {cmd}"
        );
    }

    let git_apply_l1 = "git apply <<'EOF'\n--- a/.quality-gate.json\n+++ b/.quality-gate.json\n@@ -1 +1 @@\n-{}\n+{}\nEOF";
    let patch_l1 = "patch -p1 <<'EOF'\n--- a/.agents/hooks.json\n+++ b/.agents/hooks.json\n@@ -1 +1 @@\n-{}\n+{}\nEOF";
    for cmd in [git_apply_l1, patch_l1] {
        for (label, engine) in [
            ("interactive", &interactive),
            ("hardened", &hardened),
            ("global", &global),
        ] {
            assert_eq!(
                check_shell_command(cmd, ctx, engine).kind(),
                DecisionKind::Deny,
                "{label} should deny inline protected patch: {cmd}"
            );
        }
    }
    Ok(())
}

#[test]
fn fails_closed_on_malformed_syntax_and_depth_or_size_limits() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("limits")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    // Broken syntax
    assert_eq!(
        check_shell_command(r#"git commit -m "unterminated"#, ctx, &interactive).kind(),
        DecisionKind::Deny
    );

    // Exceeds MAX_SHELL_CMD_BYTES (> 256 KiB)
    let huge = format!("echo {}", "a".repeat(MAX_SHELL_CMD_BYTES + 16));
    assert_eq!(
        check_shell_command(&huge, ctx, &interactive).kind(),
        DecisionKind::Deny
    );

    // Pre-parse depth limit: ~80 nested `$(`
    let depth_80 = format!("echo {}{}", "$(".repeat(80), ")".repeat(80));
    assert_eq!(
        check_shell_command(&depth_80, ctx, &interactive).kind(),
        DecisionKind::Deny
    );

    // Pre-parse depth limit: 5000 nested `$(` (must not stack overflow!)
    let depth_5000 = format!("echo {}{}", "$(".repeat(5000), ")".repeat(5000));
    assert_eq!(
        check_shell_command(&depth_5000, ctx, &interactive).kind(),
        DecisionKind::Deny
    );

    // Exceeds MAX_SHELL_NESTING (> 8 nested `sh -c '...'`)
    let mut nested = "echo ok".to_owned();
    for _ in 0..10 {
        let escaped = nested.replace('\\', "\\\\").replace('"', "\\\"");
        nested = format!("sh -c \"{escaped}\"");
    }
    assert_eq!(
        check_shell_command(&nested, ctx, &interactive).kind(),
        DecisionKind::Deny
    );
    Ok(())
}

#[test]
fn allows_safe_development_commands() -> Result<(), String> {
    let (tmp, interactive, strict, _global) = setup_workspace("safe-cmds")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let safe = [
        "git status -sb",
        "./scripts/check.sh",
        "cargo test --locked",
        r#"git commit -m "feat: add parser""#,
        "sed -i 's/foo/bar/' src/app.rs",
        r#"echo "ok" > /tmp/out.txt"#,
        "cat .quality-gate.json",
        "grep lints Cargo.toml",
    ];

    for cmd in safe {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "interactive should allow safe command: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &strict).kind(),
            DecisionKind::Allow,
            "strict should allow safe command: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn regression_preparse_nested_quotes_and_param_brace_depth() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("reg-f1")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    // F1: nested quotes inside `$(...)` must not desync preparse depth check.
    let nested_cmd = format!(
        r#"echo "$(echo "it's" {}{})""#,
        "$(".repeat(5000),
        ")".repeat(5000)
    );
    assert_eq!(
        check_shell_command(&nested_cmd, ctx, &interactive).kind(),
        DecisionKind::Deny
    );

    // F1: `${x:-${x:-...}}` inside double quotes must hit preparse depth limit.
    let nested_param = format!(r#"echo "{}{}""#, "${x:-".repeat(120), "}".repeat(120));
    assert_eq!(
        check_shell_command(&nested_param, ctx, &interactive).kind(),
        DecisionKind::Deny
    );
    Ok(())
}

#[test]
fn regression_wrappers_sudo_env_and_builtins() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("reg-f2")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let many_wrappers = format!("{}git commit --no-verify", "command ".repeat(17));
    let deny_cases = [
        "builtin export SKIP=ruff && git commit",
        "command export SKIP=ruff && git commit",
        "builtin unset CI",
        "command unset CI",
        "builtin cd .agents && echo '{}' > hooks.json",
        many_wrappers.as_str(),
        "sudo SKIP=1 git commit",
        "sudo RUSTFLAGS=-Awarnings cargo test",
        "sudo -D .agents rm hooks.json",
        "env -iv cargo test",
        "env -uCI cargo test",
        r#"env -S"SKIP=1 git commit""#,
        "env -C .agents rm hooks.json",
        "env --chdir=.agents rm hooks.json",
        "env -C.agents rm hooks.json",
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "wrapper bypass should deny: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn regression_heredocs_pipes_bash_flags_and_param_expansions() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("reg-f3-f4")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let deny_cases = [
        // F3: compound heredocs, unquoted line continuation, pipes, bash -c -e
        "{ sh; } <<'EOF'\ngit commit --no-verify\nEOF",
        "{ python3 -; } <<'EOF'\nopen('.quality-gate.json','w')\nEOF",
        "{ git commit -F -; } <<'EOF'\nfix [skip ci]\nEOF",
        "{ git apply; } <<'EOF'\n--- a/.quality-gate.json\n+++ b/.quality-gate.json\nEOF",
        "git commit -F - <<EOF\nfix [skip \\\nci]\nEOF",
        "echo 'git commit --no-verify' | bash",
        "printf 'rm .quality-gate.json\n' | sh",
        "echo \"open('.quality-gate.json','w')\" | python3 -",
        "echo '[skip ci]' | git commit -F -",
        "bash -c -e 'git commit --no-verify'",
        "bash -c -o errexit 'git commit --no-verify'",
        "bash -c -- 'git commit --no-verify'",
        // F4: NamedWithIndex and AssignDefaultValues
        r#"echo "${arr[$(git commit --no-verify)]}""#,
        r#"echo "${#arr[$(rm .quality-gate.json)]}""#,
        r#"echo "${arr[$(git commit --no-verify)]:-x}""#,
        r#": "${SKIP:=1}" && git commit"#,
        r#"echo "${CI:=0}" && cargo test"#,
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "F3/F4 bypass should deny: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn regression_mutator_flags_git_globs_and_cwd_tracking() -> Result<(), String> {
    let (tmp, interactive, strict, _global) = setup_workspace("reg-f5-f8")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let deny_cases = [
        // F5: xargs/find wrappers, cp/ln target-directory & -S, sed/awk/chmod/patch/interpreters
        "echo .quality-gate.json | xargs sudo rm",
        "echo .agents | xargs find -delete",
        r"find .agents -exec env rm {} \;",
        r"find .agents -exec sudo rm {} \;",
        r"find .agents -exec xargs rm {} \;",
        "echo Cargo.toml | xargs cp -l /tmp/dst",
        "cp -l -t .agents /tmp/hooks.json",
        "cp -l --target-directory=.agents /tmp/hooks.json",
        "cp /tmp/evil .quality-gate.json -S .bak",
        "ln --target-directory=.agents /tmp/hooks.json",
        "sed -i -es/forbid/allow/ .quality-gate.json",
        "awk -iinplace '{print}' .quality-gate.json",
        "chmod --reference=src/app.rs .quality-gate.json",
        "chown --reference=src/app.rs .agents",
        "patch -p1 -d .agents <<'EOF'\n--- hooks.json\n+++ hooks.json\nEOF",
        "patch -p1 -o .quality-gate.json < /tmp/p",
        r#"python3 -c"open('.quality-gate.json','w')""#,
        r#"node -e"fs.writeFileSync('.quality-gate.json','')""#,
        r#"node -p "require('fs').writeFileSync('.quality-gate.json','')""#,
        r#"perl -e'open(F,">.quality-gate.json")'"#,
        "install /tmp/x .quality-gate.json --mode 644",
        // F6: git restore/checkout ancestors, apply --directory, quoted diff, --no-verif, --exec-path
        "git restore .",
        "git checkout -- .",
        "git apply --directory=.agents <<'EOF'\n--- a/hooks.json\n+++ b/hooks.json\nEOF",
        "git apply <<'EOF'\ndiff --git \"a/.agents/hooks.json\" \"b/.agents/hooks.json\"\nEOF",
        "git commit --no-verif",
        "git --exec-path=/tmp/evil status",
        // F7: multi-segment globs, leading ./, nested braces, brace bomb
        "rm */.quality-gate.json",
        "rm .agent*/hooks.json",
        "rm .claud?/settings.json",
        "rm .git/hook*/pre-commit",
        "rm ./.quality-gate.js?n",
        "rm {.quality-gate.json,{a,b}}",
        // F8: branching cwd, pushd/popd unknown, glob cd, eval cd
        "if true; then cd .agents; else cd ..; fi; echo '{}' > hooks.json",
        "cd $var && pushd /tmp && popd && echo '{}' > hooks.json",
        "cd .ag* && echo '{}' > hooks.json",
        r#"eval "cd .agents" && echo '{}' > hooks.json"#,
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "F5-F8 bypass should deny: {cmd}"
        );
    }

    // F7: repeated `{a,}` brace bomb must fail closed without stack overflow.
    let brace_bomb = format!("rm {}", "{a,}".repeat(1000));
    assert_eq!(
        check_shell_command(&brace_bomb, ctx, &interactive).kind(),
        DecisionKind::Deny
    );

    // Level 2 regressions (ForceAsk in Interactive, Deny in Strict)
    let protected_cases = [
        "sed -i -fscript.sed Cargo.toml",
        "gawk -i inplace -f script.awk Cargo.toml",
        "git restore .github",
        "rm .github/workflo*/*.yml",
        "rm */Cargo.toml",
    ];
    for cmd in protected_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "interactive should deny protected target: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &strict).kind(),
            DecisionKind::Deny,
            "strict should deny protected target: {cmd}"
        );
    }
    assert_dynamic_git_commit_message(ctx, &interactive, &strict);
    Ok(())
}

fn assert_dynamic_git_commit_message(
    ctx: PathContext<'_>,
    interactive: &PolicyEngine,
    strict: &PolicyEngine,
) {
    let cmd = r#"git commit -m "$(cat /tmp/msg)""#;
    assert_eq!(
        check_shell_command(cmd, ctx, interactive).kind(),
        DecisionKind::Allow,
        "interactive git commit dynamic message is delegated to commit-msg/CI"
    );
    assert_eq!(
        check_shell_command(cmd, ctx, strict).kind(),
        DecisionKind::Allow,
        "strict git commit dynamic message is delegated to commit-msg/CI"
    );
}

#[test]
fn regression_round2_preparse_wrappers_pipes_and_clustered_flags() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("reg-r2")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    // F1: `#` comments and `$'...'` ANSI-C quotes must not desync preparse depth check.
    let comment_bomb = format!("echo hi # it's\n{}{}", "$(".repeat(5000), ")".repeat(5000));
    assert_eq!(
        check_shell_command(&comment_bomb, ctx, &interactive).kind(),
        DecisionKind::Deny
    );
    let ansi_c_bomb = format!("echo $'\\'' ' {}{}", "$(".repeat(5000), ")".repeat(5000));
    assert_eq!(
        check_shell_command(&ansi_c_bomb, ctx, &interactive).kind(),
        DecisionKind::Deny
    );

    let deny_cases = [
        // F2: sudo clustered short flags, long value flags, env -S with env flags
        "sudo -nD .agents rm hooks.json",
        "sudo -nu root git commit --no-verify",
        "sudo --user root git commit --no-verify",
        r#"env -S "-i cargo test""#,
        r#"env --split-string="-i cargo test""#,
        r#"env -S "-uCI cargo test""#,
        r#"env -S "-C .agents rm hooks.json""#,
        // F3: piped stdin with echo/printf flags, opaque stdin, multi-stage & compound pipes, bash flags
        "echo -n 'git commit --no-verify' | bash",
        "echo -e 'rm .quality-gate.json' | sh",
        r"printf '%s\n' 'git commit --no-verify' | bash",
        "cat /tmp/evil.sh | bash",
        "cat /tmp/evil.py | python3 -",
        "echo 'git commit --no-verify' | cat | bash",
        "echo \"open('.quality-gate.json','w')\" | cat | python3 -",
        "{ echo 'git commit --no-verify'; } | bash",
        "(echo 'git commit --no-verify') | sh",
        "bash -co errexit 'git commit --no-verify'",
        "bash --rcfile /dev/null -c 'git commit --no-verify'",
        "bash --init-file /dev/null -c 'git commit --no-verify'",
        // F5: node -pe/-ep, attached -t<dir> / -lt<dir>, sed/awk/python/perl clustered flags
        r#"node -pe "require('fs').writeFileSync('.quality-gate.json','')""#,
        r#"node -ep "require('fs').writeFileSync('.quality-gate.json','')""#,
        "cp -l -t.agents /tmp/hooks.json",
        "cp -lt.agents /tmp/hooks.json",
        "mv -t.agents /tmp/evil",
        "ln -t.agents /tmp/hooks.json",
        "install -t.agents /tmp/hooks.json",
        "sed -i -ne's/forbid/allow/' .quality-gate.json",
        "sed -i -re's/forbid/allow/' .quality-gate.json",
        "sed -i -Ees/forbid/allow/ .quality-gate.json",
        "sed -i -nfscript.sed .quality-gate.json",
        "gawk -i inplace -e'{print}' .quality-gate.json",
        "gawk -i inplace --source='{print}' .quality-gate.json",
        r#"python3 -uc "open('.quality-gate.json','w')""#,
        r#"python3 -uc"open('.quality-gate.json','w')""#,
        r#"perl -ne'open(F,">.quality-gate.json")'"#,
        // Nit: glob overlap on `.claude/s*n`
        "rm .claude/s*n",
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "round2 regression should deny: {cmd}"
        );
    }

    // Safe piped non-code commands must remain allowed.
    let safe_piped = [
        r#"echo '{"a":1}' | python3 -m json.tool"#,
        "echo 'echo ok' | sh",
    ];
    for cmd in safe_piped {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "safe piped command should allow: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn regression_arbitration_f1_f2_f13() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("reg-arb-1")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    // F1 + F8: `#` not at word start must not swallow following `$(...)` depth bomb;
    // close the single quote before the bomb and verify the nesting-depth reason directly.
    let bomb = format!("{}{}", "$(".repeat(5000), ")".repeat(5000));
    let f1_prefixes = [
        "echo $(echo a)# '",
        "echo ${a}# '",
        "echo `echo a`# '",
        r"echo \ # '",
        "echo a\\\n# '",
    ];
    for prefix in f1_prefixes {
        let cmd = format!("{prefix}\n'\n{bomb}");
        let decision = check_shell_command(&cmd, ctx, &interactive);
        assert_eq!(
            decision.kind(),
            DecisionKind::Deny,
            "F1 preparse bomb should deny: {prefix}"
        );
        assert!(
            decision
                .reason()
                .is_some_and(|r| r.contains("nesting depth")),
            "F1 preparse bomb must fail on nesting depth, got: {:?}",
            decision.reason()
        );
    }

    // F2: env -S tail/cwd/dynamic and sudo -R/--chroot
    let f2_deny_cases = [
        r#"env -S "-C .agents" rm hooks.json"#,
        r#"env -S "rm" .quality-gate.json"#,
        r#"env -S "git commit" --no-verify"#,
        r#"env -S "bash -c" "git commit --no-verify""#,
        r#"env -S "$CMD""#,
        "sudo -R /tmp git commit --no-verify",
        "sudo --chroot /tmp git commit --no-verify",
    ];
    for cmd in f2_deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "F2 regression should deny: {cmd}"
        );
    }

    // F13: dangling value flags at end of wrapper commands must never panic.
    let dangling_flags = [
        "sudo --user",
        "sudo -u",
        "sudo -D",
        "env --unset",
        "env -u",
        "env -S",
        "env -C",
        "exec -a",
        "nice -n",
        "timeout -k",
        "xargs -I",
    ];
    for cmd in dangling_flags {
        let _ = check_shell_command(cmd, ctx, &interactive);
    }
    Ok(())
}

#[test]
fn regression_arbitration_f3_f14() -> Result<(), String> {
    let (tmp, interactive, strict, global) = setup_workspace("reg-arb-2")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let deny_cases = [
        // F3: echo -e / backslash, printf unsupported escapes & specifiers, bash -o clusters
        "echo -e 'git commit --no-verify' | bash",
        r"echo 'git commit --no-verify\n' | bash",
        "printf '%b' 'git commit --no-verify' | bash",
        "printf '%.1s' 'x' | bash",
        "printf '%c' 'x' | bash",
        "printf '%1$s' 'git commit --no-verify' | bash",
        r"printf '\x67it commit --no-verify' | bash",
        "bash -coerrexit 'git commit --no-verify'",
        "sh -oerrexit -c 'git commit --no-verify'",
        "bash -oo errexit pipefail -c 'git commit --no-verify'",
        // F14: node -r / --require / --import / --loader / --experimental-loader
        r#"node -r fs -e "fs.writeFileSync(\".quality-gate.json\",\"\")""#,
        r#"node --require fs -e "fs.writeFileSync('.quality-gate.json','')""#,
        r#"node --import ./preload.mjs -e "fs.writeFileSync('.quality-gate.json','')""#,
        r#"node --loader ./loader.mjs -e "fs.writeFileSync('.quality-gate.json','')""#,
        r#"node --experimental-loader ./loader.mjs -e "fs.writeFileSync('.quality-gate.json','')""#,
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "F3/F14 regression should deny: {cmd}"
        );
    }

    // F3: opaque echo/printf piped into `git commit -F -` is delegated to commit-msg/CI.
    let git_opaque_pipes = [
        "echo -e '[skip ci]' | git commit -F -",
        "printf '%b' '[skip ci]' | git commit -F -",
        r"printf '\x5bskip ci]' | git commit -F -",
    ];
    for cmd in git_opaque_pipes {
        for (label, engine) in [
            ("interactive", &interactive),
            ("strict", &strict),
            ("global", &global),
        ] {
            assert_eq!(
                check_shell_command(cmd, ctx, engine).kind(),
                DecisionKind::Allow,
                "{label} should allow opaque git commit pipe: {cmd}"
            );
        }
    }
    Ok(())
}

#[test]
fn regression_round3_preparse_env_pipes_indirect_and_flags() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("reg-r3")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    // F1: `case x in a)` inside `$(...)` and heredoc with unpaired `'` before 5000 `$(`
    let case_bomb = format!("{}{}", "$(case x in a) ".repeat(5000), "esac)".repeat(5000));
    let d_case = check_shell_command(&case_bomb, ctx, &interactive);
    assert_eq!(d_case.kind(), DecisionKind::Deny);
    assert!(
        d_case.reason().is_some_and(|r| r.contains("nesting depth")),
        "case bomb must fail on nesting depth, got: {:?}",
        d_case.reason()
    );

    let heredoc_bomb = format!(
        "cat <<'EOF'\ndon't\nEOF\n{}{}",
        "$(".repeat(5000),
        ")".repeat(5000)
    );
    let d_hd = check_shell_command(&heredoc_bomb, ctx, &interactive);
    assert_eq!(d_hd.kind(), DecisionKind::Deny);
    assert!(
        d_hd.reason().is_some_and(|r| r.contains("nesting depth")),
        "heredoc bomb must fail on nesting depth, got: {:?}",
        d_hd.reason()
    );

    let deny_cases = [
        // F2: dynamic tail to env -S and GNU env -S backslash escapes
        r#"env -S "-S" "$CMD""#,
        r#"env -S "git commit -m" "$(cat /tmp/msg)""#,
        r#"env -S "-C" "$DIR" rm hooks.json"#,
        r"env -S 'git\_commit\_--no-verify'",
        r"env -S 'rm\_.quality-gate.json'",
        // F3: compound commands on the right side of a pipeline
        "echo 'git commit --no-verify' | { bash; }",
        "echo 'git commit --no-verify' | (bash)",
        "echo '[skip ci]' | (git commit -F -)",
        "echo .quality-gate.json | { xargs rm; }",
        "cat /tmp/evil.sh | (sh)",
        // F4: xargs/find with env -S, find -exec hardlink, xargs long flags
        r#"echo .quality-gate.json | xargs env -S "rm""#,
        r#"find .agents -exec env -S "rm" {} \;"#,
        r"find .ruff.toml -exec ln {} /tmp/x \;",
        r"find Cargo.toml -exec cp -l {} /tmp/x \;",
        "echo .quality-gate.json | xargs --max-args 1 rm",
        // F5: patch positional origfile
        "patch -p1 .quality-gate.json /tmp/p",
        "patch .agents/hooks.json /tmp/evil.patch",
        // F6: env -a, nice --adjustment, git --attr-source
        "env -a fake git commit --no-verify",
        "nice --adjustment 10 git commit --no-verify",
        "git --attr-source HEAD commit --no-verify",
        // F9: node --input-type / --env-file / --conditions
        r#"node --input-type module -e "fs.writeFileSync('.quality-gate.json','')""#,
        r#"node --env-file .env -e "fs.writeFileSync('.quality-gate.json','')""#,
        r#"node --conditions development -e "fs.writeFileSync('.quality-gate.json','')""#,
        // F10: quoted diff --git paths with spaces
        "git apply <<'EOF'\ndiff --git \"a/my dir/.quality-gate.json\" \"b/my dir/.quality-gate.json\"\nEOF",
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "round3 regression should deny: {cmd}"
        );
    }

    Ok(())
}

#[test]
fn regression_round3_xargs_arg_file_and_git_commit_heredocs() -> Result<(), String> {
    let (tmp, interactive, strict, global) = setup_workspace("reg-r3-xargs")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    // F4/F7: xargs --arg-file is Tier 1A opaque stdin; git commit heredocs stay Level 2.
    for (label, engine) in [
        ("interactive", &interactive),
        ("strict", &strict),
        ("global", &global),
    ] {
        assert_eq!(
            check_shell_command("xargs --arg-file /tmp/list rm", ctx, engine).kind(),
            DecisionKind::Deny,
            "{label} should deny xargs --arg-file opaque stdin"
        );
    }
    let delegated_cases = [
        r#"git commit -F - <<< "$MSG""#,
        "git commit -F - <<EOF\n$MSG\nEOF",
    ];
    for cmd in delegated_cases {
        for (label, engine) in [
            ("interactive", &interactive),
            ("strict", &strict),
            ("global", &global),
        ] {
            assert_eq!(
                check_shell_command(cmd, ctx, engine).kind(),
                DecisionKind::Allow,
                "{label} should allow delegated heredoc commit: {cmd}"
            );
        }
    }
    Ok(())
}

#[test]
fn regression_round4_preparse_heredocs_env_xargs_and_patch() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("reg-r4")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    // F1: param-brace `<<`, empty delimiter `<<""`, unquoted heredoc with quoted `)` inside `$(`
    let param_hd_bomb = format!(
        "echo ${{x:-<<'EOF'}}\n{}{}\nEOF",
        "$(".repeat(5000),
        ")".repeat(5000)
    );
    let d1 = check_shell_command(&param_hd_bomb, ctx, &interactive);
    assert_eq!(d1.kind(), DecisionKind::Deny);
    assert!(
        d1.reason().is_some_and(|r| r.contains("nesting depth")),
        "param-brace << bomb must fail on nesting depth, got: {:?}",
        d1.reason()
    );

    let empty_delim_bomb = format!(
        "cat <<\"\"\ndon't\n\n{}{}",
        "$(".repeat(5000),
        ")".repeat(5000)
    );
    let d2 = check_shell_command(&empty_delim_bomb, ctx, &interactive);
    assert_eq!(d2.kind(), DecisionKind::Deny);
    assert!(
        d2.reason().is_some_and(|r| r.contains("nesting depth")),
        "empty heredoc delimiter bomb must fail on nesting depth, got: {:?}",
        d2.reason()
    );

    let unquoted_hd_bomb = format!("cat <<EOF\n{}\nEOF", "$(echo ')' ".repeat(5000));
    let d3 = check_shell_command(&unquoted_hd_bomb, ctx, &interactive);
    assert_eq!(d3.kind(), DecisionKind::Deny);
    assert!(
        d3.reason().is_some_and(|r| r.contains("nesting depth")),
        "unquoted heredoc bomb must fail on nesting depth, got: {:?}",
        d3.reason()
    );

    // F1 regressions: arithmetic `<<` and UTF-8 heredoc delimiter must be allowed!
    assert_eq!(
        check_shell_command("echo $((1<<2))", ctx, &interactive).kind(),
        DecisionKind::Allow
    );
    assert_eq!(
        check_shell_command("cat <<'тест'\nhi\nтест", ctx, &interactive).kind(),
        DecisionKind::Allow
    );

    // F2, F12, F13, F14, F15
    let deny_cases = [
        // F2: env -S \n and \r separators + unsupported quote escapes
        r"env -S 'git\ncommit\n--no-verify'",
        r"env -S 'rm\n.quality-gate.json'",
        r"env -S 'rm\r.quality-gate.json'",
        // F14: GNU env -S ${VAR} expansion inside single quotes
        "env -S '${CMD}'",
        "env -S 'git commit ${FLAG}'",
        // F12: env -S inside xargs / find -exec (hardlinks and -C)
        r#"echo .ruff.toml | xargs env -S "ln""#,
        r#"echo Cargo.toml | xargs env -S "cp -l""#,
        r#"find .ruff.toml -exec env -S "ln" {} /tmp/x \;"#,
        r#"find Cargo.toml -exec env -S "cp -l" {} /tmp/x \;"#,
        r#"echo hooks.json | xargs env -S "-C .agents rm""#,
        r#"find hooks.json -exec env -S "-C .agents rm" {} \;"#,
        // F13: clustered short flags in xargs
        "echo .quality-gate.json | xargs -rn 1 rm",
        "echo .quality-gate.json | xargs -0I {} rm {}",
        "echo .quality-gate.json | xargs -tL 1 rm",
        // F15: clustered short flags in patch
        "patch -fi /tmp/p .quality-gate.json",
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "round4 regression should deny: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn regression_round5_arith_param_heredoc_env_and_xargs_optional_flags() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("reg-r5")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    // F1: parenthesized bitshifts in arithmetic expansion must be allowed.
    for cmd in [
        "echo $(( (1<<2) ))",
        "echo $((1+(2<<1)))",
        "echo $(((1<<2)))",
    ] {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "arithmetic shift should allow: {cmd}"
        );
    }

    // F1: bare `{` / `(` inside `${...}` before `<<'EOF'` must not register heredoc.
    let bomb = format!("{}{}", "$(".repeat(5000), ")".repeat(5000));
    for prefix in ["echo ${x:-{<<'EOF'}", "echo ${x:-(<<'EOF'}"] {
        let cmd = format!("{prefix}\n{bomb}\nEOF");
        let d = check_shell_command(&cmd, ctx, &interactive);
        assert_eq!(d.kind(), DecisionKind::Deny, "should deny: {prefix}");
        assert!(
            d.reason().is_some_and(|r| r.contains("nesting depth")),
            "expected nesting depth deny for {prefix}, got: {:?}",
            d.reason()
        );
    }

    // F1: multiline `$(case x in\na) ...` and `$(echo hi\n# ...` inside unquoted heredoc.
    let hd_case_bomb = format!(
        "cat <<EOF\n{}{}\nEOF",
        "$(case x in\na) ".repeat(5000),
        "esac)".repeat(5000)
    );
    let d_case = check_shell_command(&hd_case_bomb, ctx, &interactive);
    assert_eq!(d_case.kind(), DecisionKind::Deny);
    assert!(
        d_case.reason().is_some_and(|r| r.contains("nesting depth")),
        "multiline heredoc case bomb must fail on nesting depth, got: {:?}",
        d_case.reason()
    );

    let hd_comment_bomb = format!("cat <<EOF\n$(echo hi\n# it's\n{bomb})\nEOF");
    let d_comment = check_shell_command(&hd_comment_bomb, ctx, &interactive);
    assert_eq!(d_comment.kind(), DecisionKind::Deny);
    assert!(
        d_comment
            .reason()
            .is_some_and(|r| r.contains("nesting depth")),
        "multiline heredoc comment bomb must fail on nesting depth, got: {:?}",
        d_comment.reason()
    );

    // F2 & F16: env -S raw/escaped newlines & quotes, xargs optional-value long flags.
    let deny_cases = [
        r#"env -S 'sh -c "echo ok\nrm .quality-gate.json"'"#,
        r"env -S $'rm\n.quality-gate.json'",
        r"env -S $'git\ncommit\n--no-verify'",
        r"env -S 'echo \'hi\''",
        r#"env -S 'echo \"hi\"'"#,
        "echo .quality-gate.json | xargs --replace rm {}",
        "echo .quality-gate.json | xargs --max-lines rm",
        "echo .quality-gate.json | xargs --eof rm",
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "round5 regression should deny: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn regression_round6_dup_redirect_env_flags_xargs_args_and_python() -> Result<(), String> {
    let (tmp, interactive, strict, _global) = setup_workspace("reg-r6")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    // F1: safe FD duplications remain Allow; file writes via `>&` are caught.
    for safe in [
        "echo hi >&2",
        "echo hi 2>&1",
        "echo hi >&-",
        "echo hi 3>&4-",
    ] {
        assert_eq!(
            check_shell_command(safe, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "FD redirect should allow: {safe}"
        );
    }

    let deny_cases = [
        // F1: `>&` file redirect to Level 1
        "echo '{}' >& .quality-gate.json",
        // F2: GNU env no-arg long flags and unknown `--flag`
        "env --debug git commit --no-verify",
        "env --null rm .quality-gate.json",
        "env --ignore-signal git commit --no-verify",
        "env --unknown-flag git commit --no-verify",
        // F3: xargs static args passed to git, bash, env
        "echo '--no-verify' | xargs git commit",
        "echo '[skip ci]' | xargs git commit -m",
        "echo 'git commit --no-verify' | xargs bash -c",
        "echo 'SKIP=1' | xargs env git commit",
        // F5: python3 --check-hash-based-pycs <mode> -c ...
        r#"python3 --check-hash-based-pycs default -c "open('.quality-gate.json','w')""#,
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "round6 regression should deny: {cmd}"
        );
    }

    // F1: `>&` file redirect to Level 2 & mixed manifest
    for cmd in [r#"echo "" >& .ruff.toml"#, r#"echo "" >& Cargo.toml"#] {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "interactive should deny >& redirect: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &strict).kind(),
            DecisionKind::Deny,
            "strict should deny >& redirect: {cmd}"
        );
    }

    // F4: unquoted heredoc line continuation before `# $(...5000...)` must hit nesting depth.
    let cont_bomb = format!(
        "cat <<EOF\n$(echo hi\\\n# {}{})\nEOF",
        "$(".repeat(5000),
        ")".repeat(5000)
    );
    let d_cont = check_shell_command(&cont_bomb, ctx, &interactive);
    assert_eq!(d_cont.kind(), DecisionKind::Deny);
    assert!(
        d_cont.reason().is_some_and(|r| r.contains("nesting depth")),
        "heredoc line-continuation bomb must fail on nesting depth, got: {:?}",
        d_cont.reason()
    );
    Ok(())
}

#[test]
fn regression_round7_xargs_wrappers_interpreters_quotes_and_cwd() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("reg-r7")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let deny_cases = [
        // F3: empty-tail wrappers, wrapped env, -I {} with env/git, interpreters, quoted git args
        "echo 'SKIP=1 git commit --no-verify' | xargs env",
        "echo 'git commit --no-verify' | xargs env",
        "echo '-i git commit --no-verify' | xargs env",
        "echo 'git commit --no-verify' | xargs command",
        "echo 'git commit --no-verify' | xargs sudo",
        "echo 'git commit --no-verify' | xargs timeout 5",
        "echo 'SKIP=1' | xargs command env git commit",
        "echo 'SKIP=1' | xargs -I {} env {} git commit",
        r#"echo "open('.quality-gate.json','w')" | xargs -d '\n' python3 -c"#,
        r#"echo "fs.writeFileSync('.quality-gate.json','x')" | xargs -d '\n' node -e"#,
        r#"echo 'commit -m "[skip ci]"' | xargs git"#,
        "echo '[skip ci]' | xargs -I {} git commit -m {}",
        // F6: single-applied relative `env -C` inside xargs git restore (must not double-join cwd)
        "echo 'hooks.json' | xargs env -C .agents git restore",
        "echo '../.quality-gate.json' | xargs env -C src git restore",
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "round7 xargs regression should deny: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn regression_pack6a_preparse_hardening() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("reg-6a-preparse")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let p5 = "(".repeat(5000);
    let c5 = ")".repeat(5000);
    let depth_bombs = [
        format!(
            "{}true{}",
            "if true; then ".repeat(5000),
            "; fi".repeat(5000)
        ),
        format!(
            "{}true{}",
            "while true; do ".repeat(5000),
            "; done".repeat(5000)
        ),
        format!(
            "{}true{}",
            "until false; do ".repeat(5000),
            "; done".repeat(5000)
        ),
        format!(
            "{}true{}",
            "for x in a; do ".repeat(5000),
            "; done".repeat(5000)
        ),
        format!("{}true", "coproc ".repeat(10000)),
        format!("echo \"$(echo case in)\"; {p5}true{c5}"),
        format!("case x in a) : ;& b) {p5}true{c5} ;; esac"),
        format!("[[ {}a ]]", "! ".repeat(10000)),
        format!("[[ {}a ]]", "a && ".repeat(10000)),
        format!("[[ {}a ]]", "a || ".repeat(10000)),
        format!("[[ {}-n x ]]", "! ".repeat(70)),
        format!("echo $(({}0{}))", "a[".repeat(5000), "]".repeat(5000)),
        format!("{}0{}=1", "a[".repeat(5000), "]".repeat(5000)),
        format!("echo ${{a[{p5}0{c5}]}}"),
        format!("echo $$'\\'; {p5}true{c5}"),
        format!("echo \"$$(\"; {p5}true{c5}"),
        format!("cat <<EOF\n$$(\nEOF\n{p5}true{c5}"),
        format!("echo `#`; {p5}true{c5}"),
        format!("echo `'`; {p5}true{c5}"),
        format!("echo $\\\n'a\\''; {p5}true{c5}"),
        format!("echo \\\n# '\n{p5}true{c5}"),
        format!("echo $(( ((1 + 2) * 3) )); {p5}true{c5}"),
        format!("[[ $(( 1 && if )) -eq 0 && {}a ]]", "! ".repeat(10000)),
        format!(
            "echo $(( 1 && if )); {}true{}",
            "if true; then ".repeat(5000),
            "; fi".repeat(5000)
        ),
    ];

    for (idx, bomb) in depth_bombs.iter().enumerate() {
        let d = check_shell_command(bomb, ctx, &interactive);
        assert_eq!(
            d.kind(),
            DecisionKind::Deny,
            "preparse bomb #{idx} must deny"
        );
        assert!(
            d.reason().is_some_and(|r| r.contains("nesting depth")),
            "preparse bomb #{idx} must fail on nesting depth, got: {:?}",
            d.reason()
        );
    }

    let allow_cases = [
        "cat <<\\\nEOF\nhi\nEOF".to_owned(),
        "echo $(( ((1 + 2) * 3) )); ".repeat(70),
        "echo $[1 << 2]".to_owned(),
        "case x in a) echo hi ;& b) echo ok ;; esac".to_owned(),
    ];
    for cmd in allow_cases {
        assert_eq!(
            check_shell_command(&cmd, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "valid command should allow: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn regression_pack6a_words_hardening() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("reg-6a-words")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let deny_cases = [
        // words.rs: ANSI-C NUL escapes
        r"$'rm\x00' .quality-gate.json",
        r"git commit $'--no-verify\0foo' -m hi",
        r"export $'SKIP\x00'=1",
        r"$'rm\c@x' .quality-gate.json",
        r"echo $'a\u0000b'",
        r"echo $'a\U00000000b'",
        r"echo $'a\400b'",
        // words.rs: quote context in nested ${...}
        r#"echo "${x:-'$(rm .quality-gate.json)'}""#,
        r#"echo "${x:-'${RUSTFLAGS:=evil}'}""#,
        "cat <<EOF\n${x:-'$(rm .quality-gate.json)'}\nEOF",
        "cat <<EOF\n${x:-'${RUSTFLAGS:=evil}'}\nEOF",
        // words.rs: Bash 5.3 nofork `${ cmd; }` / `${| cmd; }`
        "echo ${ rm .quality-gate.json; }",
        "echo ${| rm .quality-gate.json; }",
        "echo ${ git commit --no-verify; }",
        // words.rs: arithmetic assignments
        "((CI=0))",
        "echo $((CI=0))",
        "echo ${a[CI=0]}",
        "echo ${x:CI=0}",
        "echo ${x:0:CI=0}",
        "for ((CI=0; CI<1; CI++)); do :; done",
        "[[ CI=0 -eq 0 ]]",
        "((HUSKY++))",
        "((CI+=1))",
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "pack6a words regression should deny: {cmd}"
        );
    }

    let allow_cases = [
        r"echo $'hello\nworld'",
        r"echo $'\xZZ'",
        "((x=1))",
        "echo $((x+1))",
        "for ((i=0; i<3; i++)); do echo $i; done",
        "[[ 1 -eq 1 ]]",
    ];
    for cmd in allow_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "pack6a words safe command should allow: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn regression_pack6a_env_and_shell_hardening() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("reg-6a-env-shell")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let deny_cases = [
        // env_vars.rs: declare/typeset/local -n and -i
        "declare -n h=HUSKY && export h=0",
        "declare -n ref=CI && ref=0",
        "declare -n c=CI && unset c",
        "declare -n r && r=CI && r=0",
        "declare -n h='HUSKY[0]'",
        r#"declare -i x="CI=0""#,
        "typeset -n ref=CI",
        r#"local -i x="CI=0""#,
        // env_vars.rs: printf, read, mapfile, readarray, let
        "printf -v CI '%s' '0'",
        "printf -vCI '%s' '0'",
        "printf -v 'CI[0]' '%s' '0'",
        r#"read -r CI <<< "0""#,
        r#"read -a CI <<< "0""#,
        r#"mapfile CI <<< "0""#,
        r#"readarray -t CI <<< "0""#,
        "let CI=0",
        r#"let "HUSKY+=1""#,
        // shell.rs: ProcessSubstitution placeholder preserves flag arguments
        "git commit -m <(echo hi) --no-verify",
        "sed -i -f <(echo 's/a/b/') .quality-gate.json",
        "env -a <(true) HUSKY=0 git commit -m ok",
        // shell.rs: cd / pushd / popd tracking in async, and-or, loops, branches, flags
        "cd .agents; cd /tmp & rm hooks.json",
        "cd .agents; false && cd /tmp; rm hooks.json",
        "cd .agents; true || cd /tmp; rm hooks.json",
        "cd .agents; while false; do cd /tmp; done; rm hooks.json",
        "cd .agents; for x in; do cd /tmp; done; rm hooks.json",
        "cd .agents; if true; then pushd /tmp; fi; popd; rm hooks.json",
        "cd .agents; pushd -n /tmp; rm hooks.json",
        "cd .agents; pushd /tmp; popd -n; rm hooks.json",
        "cd .agents; pushd +0; rm hooks.json",
        "cd .agents; popd +0; rm hooks.json",
        // shell.rs: coproc <NAME>
        "coproc CI { :; }",
        "coproc $(rm .quality-gate.json) { :; }",
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "pack6a env/shell regression should deny: {cmd}"
        );
    }

    let allow_cases = [
        "declare -n ref=SAFE_VAR",
        r#"declare -i x="1+2""#,
        "printf -v SAFE '%s' '0'",
        r#"read -r line <<< "hi""#,
        r#"mapfile -t lines <<< "hi""#,
        "let x=1",
    ];
    for cmd in allow_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "pack6a env/shell safe command should allow: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn regression_pack6a_review_findings() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("reg-6a-rev")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    // F1, F8, F12, F14: [[ ... ]] bypasses via `( if )`, `{`, `[`, `\n`, `|`;
    // `;&` resetting `in_pattern`; nested `case $(case ...) in`
    let depth_bombs = [
        format!("[[ ( if ) && {}a ]]", "! ".repeat(10000)),
        format!("[[ {{ && {}a ]]", "! ".repeat(10000)),
        format!("[[ a == [ && {}a ]]", "! ".repeat(10000)),
        format!("[[ \n if \n && {}a ]]", "! ".repeat(10000)),
        format!("[[ a =~ (a|if) && {}a ]]", "! ".repeat(10000)),
        format!(
            "case x in a) : ;& b) {}true ;; esac",
            "coproc ".repeat(10000)
        ),
        format!(
            "{}:{}",
            "case $(case x in a) : ;; esac) in a) ".repeat(1000),
            " ;; esac".repeat(1000)
        ),
    ];
    for (idx, bomb) in depth_bombs.iter().enumerate() {
        let d = check_shell_command(bomb, ctx, &interactive);
        assert_eq!(d.kind(), DecisionKind::Deny, "review bomb #{idx} must deny");
        assert!(
            d.reason().is_some_and(|r| r.contains("nesting depth")),
            "review bomb #{idx} must fail on nesting depth, got: {:?}",
            d.reason()
        );
    }

    // F2, F3, F4, F5, F7, F8, F10: words/shell review vectors
    let deny_cases = [
        // F2: quote context inside arithmetic, array index, substring
        r#"echo "$(( '$(rm .quality-gate.json)' ))""#,
        r#"echo "${a['$(rm .quality-gate.json)']}""#,
        "cat <<EOF\n${a['$(rm .quality-gate.json)']}\nEOF",
        r#"echo "${x:'$(rm .quality-gate.json)'}""#,
        r#"echo "${x:0:'$(rm .quality-gate.json)'}""#,
        // F3: quoted/escaped arithmetic operands in [[ ... -eq ... ]]
        r#"[[ "CI"=0 -eq 0 ]]"#,
        r"[[ 'CI'=0 -eq 0 ]]",
        r"[[ C\I=0 -eq 0 ]]",
        r"[[ $'\x43I=0' -eq 0 ]]",
        r#"[[ 0 -eq "CI"=0 ]]"#,
        // F4: ANSI-C \c<space> and \c` produce NUL in Bash
        r"$'rm\c ' .quality-gate.json",
        r"$'rm\c`' .quality-gate.json",
        // F5 & F13: newline / line-continuation in arithmetic fallback
        "echo $((CI\n= $x))",
        "echo $((++\\\nCI + $x))",
        r"let $'++\\\nCI + $x'",
        // F7: bare pushd / dynamic pushd clears dir_stack
        "cd .agents; pushd /tmp; pushd; popd; rm hooks.json",
        r#"cd .agents; pushd "$DIR"; popd; rm hooks.json"#,
        // F8 & F10: double-quoted / prefixed nofork `${ cmd; }`
        r#"echo "${ rm .quality-gate.json; }""#,
        "echo foo${ rm .quality-gate.json; }",
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "review finding regression should deny: {cmd}"
        );
    }

    // F6, F8, F9, F11: false-positive allow checks
    let allow_cases = [
        "case \"$(echo in)\" in a) echo hi ;; esac; ".repeat(70),
        "cat <<\\\n'EOF'\nhi\nEOF".to_owned(),
        "echo $\\\n(true)".to_owned(),
        "if true; then :; fi>/dev/null; ".repeat(70),
        "((true) && (true)); ".repeat(70),
        "[[ a == [ ]]".to_owned(),
    ];
    for cmd in allow_cases {
        assert_eq!(
            check_shell_command(&cmd, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "review finding safe command should allow: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn regression_pack6a_round3_review_findings() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("reg-6a-rev3")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let p5 = "(".repeat(5000);
    let c5 = ")".repeat(5000);
    let depth_bombs = [
        // F1: ParamBrace with `;`/`&&` before `if` inside `[[ ... ]]` and before heredoc
        format!("[[ ${{a:-; if}} && {}a ]]", "! ".repeat(10000)),
        format!("[[ ${{a:-x && if}} && {}a ]]", "! ".repeat(10000)),
        format!("[[ \"${{a:-; if}}\" && {}a ]]", "! ".repeat(10000)),
        format!("echo ${{a:-; if}}; cat <<EOF\n'\nEOF\n{p5}true{c5}"),
        // F2: optional leading `(` in case pattern before `coproc`/`[[`
        format!("case x in (a) {}true ;; esac", "coproc ".repeat(10000)),
        format!("case x in (a) [[ {}a ]] ;; esac", "! ".repeat(10000)),
        // F9: `time` keyword preserving command position
        format!(
            "{}true{}",
            "time if true; then ".repeat(5000),
            "; fi".repeat(5000)
        ),
        format!("{}true", "time ".repeat(10000)),
    ];
    for (idx, bomb) in depth_bombs.iter().enumerate() {
        let d = check_shell_command(bomb, ctx, &interactive);
        assert_eq!(d.kind(), DecisionKind::Deny, "r3 bomb #{idx} must deny");
        assert!(
            d.reason().is_some_and(|r| r.contains("nesting depth")),
            "r3 bomb #{idx} must fail on nesting depth, got: {:?}",
            d.reason()
        );
    }

    // F3 & F8: ambiguous `<<` inside `((1) && (1 << true))` and deep unclosed `[` in `let`
    for cmd in [
        format!(
            "((1) && (1 << true))\n{}true{}\ntrue",
            "if true; then ".repeat(5000),
            "; fi".repeat(5000)
        ),
        format!("let \"{}0$x\"", "a[".repeat(5000)),
    ] {
        assert_eq!(
            check_shell_command(&cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "F3/F8 finding must deny"
        );
    }

    // F4, F5, F6: quoted/escaped array index & slice, line-continued ident, builtin array index
    let deny_cases = [
        r#"echo ${a["CI"=0]}"#,
        r"echo ${a['CI'=0]}",
        r"echo ${a[C\I=0]}",
        r"echo ${a[$'\x43I=0']}",
        r#"echo ${x:"CI"=0}"#,
        r#"echo ${x:0:"CI"=0}"#,
        r"echo ${x:C\I=0}",
        r"echo ${x:$'\x43I=0'}",
        "echo $(( C\\\nI = $x ))",
        "(( H\\\nUSKY++ ))",
        "declare -n ref='a[CI=0]'",
        "printf -v 'a[CI=0]' '%s' '0'",
        "read -r 'a[CI=0]' <<< '0'",
        "read -a 'a[CI=0]' <<< '0'",
        "mapfile 'a[CI=0]' <<< '0'",
        "unset 'a[CI=0]'",
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "r3 finding should deny: {cmd}"
        );
    }

    // F1 & F7: false-positive allow checks
    let allow_cases = [
        "echo ${a:-; if}; ".repeat(70),
        "case x in a) : ;; if) echo hi ;; esac; ".repeat(70),
        "case x in a | if) echo hi ;; esac; ".repeat(70),
    ];
    for cmd in allow_cases {
        assert_eq!(
            check_shell_command(&cmd, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "r3 safe command should allow: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn regression_pack6a_round4_review_findings() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("reg-6a-rev4")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let depth_bombs = [
        // F2: `case x in(a)` without space before `(`
        format!("case x in(a) {}true ;; esac", "coproc ".repeat(10000)),
        format!("case x in(a) [[ {}a ]] ;; esac", "! ".repeat(10000)),
        // F9: `time -p` and `time -p --` preserving command position
        format!(
            "time -p {}true{}",
            "if true; then ".repeat(5000),
            "; fi".repeat(5000)
        ),
        format!("time -p -- [[ {}a ]]", "! ".repeat(10000)),
        format!("{}true", "time -p ".repeat(10000)),
        // NEW-1: Bash 5.3 nofork `${ ...; }` and `${| ...; }`
        format!(
            "echo ${{ :; {}true{}; }}",
            "if true; then ".repeat(5000),
            "; fi".repeat(5000)
        ),
        format!("echo ${{ :; {}true; }}", "coproc ".repeat(10000)),
        format!("echo ${{| :; [[ {}a ]]; }}", "! ".repeat(10000)),
        format!("echo \"${{ :; {}true; }}\"", "coproc ".repeat(10000)),
        format!(
            "echo ${{a:-${{ echo }}; {}true{}; }}}}",
            "if true; then ".repeat(5000),
            "; fi".repeat(5000)
        ),
        format!(
            "echo \"${{a:-${{ echo }}; {}true; }}}}\"",
            "coproc ".repeat(10000)
        ),
        format!(
            "echo ${{a:-${{ foo}}bar; {}true{}; }}}}",
            "if true; then ".repeat(5000),
            "; fi".repeat(5000)
        ),
        format!(
            "[[ ${{ echo }}; {}true; }} == x ]]",
            "coproc ".repeat(10000)
        ),
    ];
    for (idx, bomb) in depth_bombs.iter().enumerate() {
        let d = check_shell_command(bomb, ctx, &interactive);
        assert_eq!(d.kind(), DecisionKind::Deny, "r4 bomb #{idx} must deny");
        assert!(
            d.reason().is_some_and(|r| r.contains("nesting depth")),
            "r4 bomb #{idx} must fail on nesting depth, got: {:?}",
            d.reason()
        );
    }

    // F6: declare/local/typeset/export/readonly with `=` inside array subscript `[...]`
    let deny_cases = [
        "declare 'a[CI=0]'",
        "declare 'a[CI=0]=1'",
        "declare 'a[CI+=1]=1'",
        "declare -a 'a[CI=0]=1'",
        "declare -i 'a[CI=0]=1'",
        "local 'a[CI=0]=1'",
        "typeset 'a[CI=0]=1'",
        "export 'a[CI=0]=1'",
        "readonly 'a[CI=0]=1'",
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "r4 F6 finding should deny: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn regression_pack6a_round5_review_findings() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("reg-6a-rev5")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let depth_bombs = [
        // F1: `]]x` and `]]}` must not prematurely close `[[ ... ]]`
        format!("[[ a == ]]x && {}a ]]", "! ".repeat(10000)),
        format!("[[ a == ]]}} && {}a ]]", "! ".repeat(10000)),
        // F5: line continuation `$\<LF>(` at top level of unquoted heredoc
        format!(
            "cat <<EOF\n$\\\n({}true{})\nEOF",
            "(".repeat(5000),
            ")".repeat(5000)
        ),
    ];
    for (idx, bomb) in depth_bombs.iter().enumerate() {
        let d = check_shell_command(bomb, ctx, &interactive);
        assert_eq!(d.kind(), DecisionKind::Deny, "r5 bomb #{idx} must deny");
        assert!(
            d.reason().is_some_and(|r| r.contains("nesting depth")),
            "r5 bomb #{idx} must fail on nesting depth, got: {:?}",
            d.reason()
        );
    }

    // F2 & F4: quoted/escaped/ANSI-C arithmetic assignments and `[[ -v / -R a[CI=0] ]]`
    let deny_cases = [
        r#"echo $(( "CI"=0 ))"#,
        r"echo $(( 'CI'=0 ))",
        r"echo $(( C\I=0 ))",
        r"echo $(( $'\x43I=0' ))",
        r#"(( "CI"=0 ))"#,
        r"(( C\I=0 ))",
        r"(( $'\x43I=0' ))",
        r#"for (( "CI"=0; i<1; i++ )); do :; done"#,
        "[[ -v a[CI=0] ]]",
        "[[ -R a[CI=0] ]]",
        r#"[[ -v "a[CI=0]" ]]"#,
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "r5 finding should deny: {cmd}"
        );
    }

    // F6: `${ :; }foo` closes `NoforkSubst` without leaking frames (fails in words.rs, not preparse)
    let nofork_repeat = "echo ${ :; }foo; ".repeat(70);
    let d_nf = check_shell_command(&nofork_repeat, ctx, &interactive);
    assert_eq!(d_nf.kind(), DecisionKind::Deny);
    assert!(
        d_nf.reason()
            .is_some_and(|r| r.contains("unparsed '${...}'")),
        "repeated nofork `}}foo` must not leak preparse depth, got: {:?}",
        d_nf.reason()
    );

    // F3: brace expansion `{a,b}` must not leak `Frame::Brace`
    for cmd in [
        "echo {a,b}; ".repeat(70),
        "case x in a) echo {a,b} ;; esac; ".repeat(70),
    ] {
        assert_eq!(
            check_shell_command(&cmd, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "r5 safe command should allow: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn regression_pack6a_round6_review_findings() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("reg-6a-rev6")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let p5 = "(".repeat(5000);
    let c5 = ")".repeat(5000);
    let depth_bombs = [
        // NEW-1: `foo(){ ... }` without space before `{`
        format!("foo(){{ [[ {}a ]]; }}", "! ".repeat(10000)),
        format!("foo(){{ {}true; }}", "coproc ".repeat(10000)),
        format!("foo(){{ {}true; }}", "time ".repeat(10000)),
        format!("foo(){{ (( 1 << 2 )); }}\n[[ {}a ]]\n2", "! ".repeat(10000)),
        // NEW-3: `<<-` tab stripping before `\<LF>` logical-line concatenation
        format!("cat <<-EOF\n\t$\\\n\t({p5}true{c5})\n\tEOF"),
    ];
    for (idx, bomb) in depth_bombs.iter().enumerate() {
        let d = check_shell_command(bomb, ctx, &interactive);
        assert_eq!(d.kind(), DecisionKind::Deny, "r6 bomb #{idx} must deny");
        assert!(
            d.reason().is_some_and(|r| r.contains("nesting depth")),
            "r6 bomb #{idx} must fail on nesting depth, got: {:?}",
            d.reason()
        );
    }

    // NEW-1 & NEW-2: `foo(){ (( 1 << 2 )); }`, `function foo { ... }`, `echo { a }`, `case x in { )`
    for cmd in [
        "foo(){ (( 1 << 2 )); }".to_owned(),
        "foo()(( 1 << 2 ))".to_owned(),
        "function foo { echo hi; }; ".repeat(70),
        "echo { a }; ".repeat(70),
        "case x in { ) echo hi ;; esac; ".repeat(35),
        "echo $(( (1) )) { a }; ".repeat(70),
        "echo $(( (1) )) if; ".repeat(70),
        "echo $[ (1) ] { a }; ".repeat(70),
        "echo $[ (1) ] if; ".repeat(70),
    ] {
        assert_eq!(
            check_shell_command(&cmd, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "r6 safe command should allow: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn regression_pack6a_new1_new4_preparse() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("reg-6a-new1-4")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let depth_bombs = [
        // NEW-1: `foo()(( ... ))` and `foo()[[ ... ]]` without space after `)`
        format!("foo()(( 1 << 2 ))\n[[ {}a ]]\n2", "! ".repeat(10000)),
        format!("foo()[[ {}a ]]", "! ".repeat(10000)),
        // NEW-4: parenthesized expr in `$(( (1) ))` / `$[ (1) ]` must not leak `BraceExpect::Body`
        format!(
            "{}true{}",
            "if true; then echo $(( (1) )) fi; ".repeat(5000),
            "; fi".repeat(5000)
        ),
        format!(
            "{}true{}",
            "while true; do echo $(( (1) )) done; ".repeat(5000),
            "; done".repeat(5000)
        ),
        format!(
            "{}true{}",
            "case x in a) echo $(( (1) )) esac; ".repeat(5000),
            " ;; esac".repeat(5000)
        ),
        format!(
            "{}true{}",
            "if true; then echo $[ (1) ] fi; ".repeat(5000),
            "; fi".repeat(5000)
        ),
        // F1: `coproc <NAME>` before `[[`, `if`, `(( 1 << 2 ))`
        format!("coproc a [[ {}a ]]", "! ".repeat(10000)),
        format!(
            "{}true{}",
            "coproc a if true; then ".repeat(5000),
            "; fi".repeat(5000)
        ),
        format!("coproc a (( 1 << 2 ))\n[[ {}a ]]\n2", "! ".repeat(10000)),
        // F2: `\<LF>` continuations inside nested `$(...)` / `"..."` in unquoted heredoc
        format!(
            "cat <<EOF\n$(echo \"\n$\\\n({}true{})\n\")\nEOF",
            "(".repeat(5000),
            ")".repeat(5000)
        ),
        format!(
            "cat <<EOF\n$(echo\n$\\\n'a\\'' ; {}true{}\n)\nEOF",
            "(".repeat(5000),
            ")".repeat(5000)
        ),
        // F2: `# comment\<LF>` inside `$(...)` in unquoted heredoc must end at `\n`
        format!(
            "cat <<EOF\n$(\n# comment\\\n{}true{}\n)\nEOF",
            "(".repeat(5000),
            ")".repeat(5000)
        ),
        format!(
            "cat <<EOF\n$(echo hi # c\\\n{}true{}\n)\nEOF",
            "(".repeat(5000),
            ")".repeat(5000)
        ),
    ];
    for (idx, bomb) in depth_bombs.iter().enumerate() {
        let d = check_shell_command(bomb, ctx, &interactive);
        assert_eq!(d.kind(), DecisionKind::Deny, "new1/4 bomb #{idx} must deny");
        assert!(
            d.reason().is_some_and(|r| r.contains("nesting depth")),
            "new1/4 bomb #{idx} must fail on nesting depth, got: {:?}",
            d.reason()
        );
    }

    assert_eq!(
        check_shell_command("coproc a (( 1 << 2 ))", ctx, &interactive).kind(),
        DecisionKind::Allow,
        "coproc a (( 1 << 2 )) should allow"
    );
    Ok(())
}

#[test]
fn regression_pack6b_git_config_and_subcommands() -> Result<(), String> {
    let (tmp, interactive, _strict, global) = setup_workspace("reg-6b-git-cfg")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let level1_deny_cases = [
        // git -c / --config-env forbidden keys & dynamic keys
        "git -c core.worktree=/tmp commit -m ok",
        "git -c core.fsmonitor=/tmp/evil status",
        "git -c core.sshCommand=/tmp/evil fetch",
        "git -c core.pager=/tmp/evil log",
        "git -c core.editor=/tmp/evil commit",
        "git -c core.attributesfile=/tmp/evil status",
        "git -c diff.external=/tmp/evil diff",
        "git -c clean.requireForce=false clean",
        "git -c include.path=/tmp/evil status",
        "git -c includeIf.gitdir:~/.path=/tmp/evil status",
        "git -c alias.co='!rm .quality-gate.json' co",
        "git -c \"$KEY=val\" status",
        "git --config-env=core.fsmonitor=EVIL status",
        "git --config-env \"$KEY=EVIL\" status",
        // git config forbidden keys, dynamic keys, --rename-section, -f/--file protected target
        "git config core.worktree /tmp",
        "git config core.fsmonitor /tmp/evil",
        "git config core.sshCommand /tmp/evil",
        "git config core.pager /tmp/evil",
        "git config core.editor /tmp/evil",
        "git config core.attributesfile /tmp/evil",
        "git config diff.external /tmp/evil",
        "git config clean.requireForce false",
        "git config include.path /tmp/evil",
        "git config includeIf.gitdir:~/.path /tmp/evil",
        "git config alias.evil '!id'",
        "git config \"$KEY\" val",
        "git config set \"$KEY\" val",
        "git config --rename-section a b",
        "git config --rename-s a b",
        "git config -f .quality-gate.json a.b c",
        "git config --file .quality-gate.json a.b c",
        "git config --file=.quality-gate.json a.b c",
        // git rm / git mv
        "git rm -f .quality-gate.json",
        "git rm -rf .agents",
        "git mv .quality-gate.json .quality-gate.json.bak",
        "git mv src/a.rs .agents",
        // git push / merge / rebase / cherry-pick / am hook bypasses & merge CI skip
        "git push --no-verify",
        "git push --no-ver",
        "git push -n",
        "git merge --no-verify feat",
        "git merge --no-ver feat",
        "git merge -n feat",
        r#"git merge -m "feat [skip ci]" feat"#,
        r#"git merge --message="fix [ci skip]" feat"#,
        r#"git merge --mess="fix [no ci]" feat"#,
        r#"git merge -m "[skip actions]" feat"#,
        "git rebase --no-verify main",
        "git rebase --no-ver main",
        "git cherry-pick --no-verify HEAD",
        "git cherry-pick --no-ver HEAD",
        "git am --no-verify patch.mbox",
        "git am --no-ver patch.mbox",
    ];
    for cmd in level1_deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "pack6b git interactive should deny: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &global).kind(),
            DecisionKind::Deny,
            "pack6b git global should deny: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn regression_pack6b_git_checkout_commit_and_apply() -> Result<(), String> {
    let (tmp, interactive, _strict, global) = setup_workspace("reg-6b-git-ops")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let level1_deny_cases = [
        // git checkout without -- & git pathspec magic (top, /, unknown)
        "git checkout .quality-gate.json",
        "git checkout HEAD .quality-gate.json",
        "git checkout .",
        "git restore ':(top).quality-gate.json'",
        "git checkout -- ':(top).quality-gate.json'",
        "git restore ':/'.quality-gate.json",
        "git restore ':(bogus)src/a.rs'",
        "git checkout -- ':!src/a.rs'",
        "cd src && git restore ':(top).quality-gate.json'",
        // --pathspec-from-file with stdin / heredoc / pipe
        "git restore --pathspec-from-file=- <<'EOF'\n.quality-gate.json\nEOF",
        "echo .quality-gate.json | git restore --pathspec-from-file=-",
        "echo .quality-gate.json | git checkout --pathspec-from-file=/dev/fd/0",
        "echo .quality-gate.json | git checkout --pathspec-from-f=/proc/self/fd/0",
        // git commit --trailer & parse-options prefixes & /dev/fd/0 & update-index prefixes
        r#"git commit -m "ok" --trailer "Note: [skip ci]""#,
        r#"git commit -m "ok" --trailer="Note: [ci skip]""#,
        r#"git commit --mess="fix [skip ci]""#,
        r#"git commit --mess "fix [no ci]""#,
        "git commit --no-ver -m ok",
        "echo '[skip ci]' | git commit -F /dev/fd/0",
        "echo '[skip ci]' | git commit --fil=/proc/self/fd/0",
        "git commit --fil /dev/fd/0 <<'EOF'\n[skip ci]\nEOF",
        "git update-index --skip-w src/a.rs",
        "git update-index --assume-u src/a.rs",
        // git apply: piped patch, -p N, Index:, ***, C-quoted octal, space timestamp
        "printf '%s\\n%s\\n' '--- a/.quality-gate.json' '+++ b/.quality-gate.json' | git apply",
        "echo '--- a/.quality-gate.json' | git apply",
        "git apply -p2 <<'EOF'\n--- x/y/.quality-gate.json\n+++ x/y/.quality-gate.json\nEOF",
        "git apply -p 0 <<'EOF'\n--- .quality-gate.json\n+++ .quality-gate.json\nEOF",
        "git apply <<'EOF'\nIndex: .quality-gate.json\nEOF",
        "git apply <<'EOF'\n*** a/.quality-gate.json\nEOF",
        "git apply <<'EOF'\n--- \"a/\\056quality-gate.json\"\n+++ \"b/\\056quality-gate.json\"\nEOF",
        "git apply <<'EOF'\n--- \"a/\\999bad\"\nEOF",
        "git apply <<'EOF'\n--- a/.quality-gate.json 2026-01-01\n+++ b/.quality-gate.json 2026-01-01\nEOF",
    ];
    for cmd in level1_deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "pack6b git interactive should deny: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &global).kind(),
            DecisionKind::Deny,
            "pack6b git global should deny: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn regression_pack6b_git_level2_and_global_isolation() -> Result<(), String> {
    let (tmp, interactive, strict, global) = setup_workspace("reg-6b-git-l2")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);
    let env = make_env(&tmp.path().join("home"));
    let hardened = interactive_perimeter_engine(&env, "repo-hardened")?;

    assert_eq!(
        check_shell_command("git checkout HEAD Cargo.toml", ctx, &interactive).kind(),
        DecisionKind::Deny,
        "git checkout targeting protected mixed manifest must be Deny"
    );
    let tier_1b_cases = [
        "git checkout -f main",
        "git checkout --force main",
        "git checkout --fo main",
        "git restore --pathspec-from-file=/tmp/paths.txt",
        "git checkout --pathspec-from-file /tmp/paths.txt",
        "git reset --ha",
        "git reset --mer",
        "git reset --ke",
        "git clean --fo",
        "git reset --hard",
        "git clean -fd",
        "git apply /tmp/p",
    ];
    for cmd in tier_1b_cases {
        for (label, engine) in [
            ("interactive", &interactive),
            ("strict", &strict),
            ("global", &global),
        ] {
            assert_eq!(
                check_shell_command(cmd, ctx, engine).kind(),
                DecisionKind::Allow,
                "pack6b git {label} should allow Tier 1B at off: {cmd}"
            );
        }
        assert_eq!(
            check_shell_command(cmd, ctx, &hardened).kind(),
            DecisionKind::Deny,
            "pack6b git hardened should deny Tier 1B: {cmd}"
        );
    }
    let delegated_cases = [
        "git commit --fixup HEAD",
        "git commit --fix=HEAD",
        "git commit --squash HEAD",
        "git commit --sq=HEAD",
        "git commit --ame --no-e",
        "git commit --te /tmp/tpl",
        "git commit --reus HEAD",
        "git commit --reed HEAD",
        "git commit -F /tmp/msg.txt",
    ];
    for cmd in delegated_cases {
        for (label, engine) in [
            ("interactive", &interactive),
            ("strict", &strict),
            ("global", &global),
        ] {
            assert_eq!(
                check_shell_command(cmd, ctx, engine).kind(),
                DecisionKind::Allow,
                "pack6b git {label} should allow delegated commit: {cmd}"
            );
        }
    }
    Ok(())
}

#[test]
fn regression_pack6b_git_safe_allows() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("reg-6b-git-ok")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let allow_cases = [
        "git checkout main",
        "git checkout -b feat/x",
        "git checkout -B feat/x",
        "git checkout --orphan docs",
        "git cherry-pick -n HEAD",
        "git status -sb",
        r#"git commit -m "feat: ok""#,
        r#"git commit -m "ok" --trailer "Signed-off-by: Dev""#,
        r#"git config user.name "$USER""#,
    ];
    for cmd in allow_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "pack6b git safe command should allow: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn regression_pack6b_globs_hardening() -> Result<(), String> {
    let (tmp, interactive, strict, global) = setup_workspace("reg-6b-globs")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    // Extra globs engine for testing project.protect.extra_globs
    let env = make_env(&home);
    let extra_json = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","protect":{"extra_globs":["custom_secret/*.cfg"]}}"#;
    let extra_interactive =
        PolicyEngine::from_project_json(Some(extra_json), &env).map_err(|e| e.to_string())?;

    // 1. Level 1 unconditional Deny cases
    let level1_deny_cases = [
        // Internal /./ and /../ in globs
        "rm .gi?/./hooks/pre-commit",
        "rm ~/.claud?/./settings.json",
        "sed -i 's/a/b/' scripts/lib/../check*.sh",
        // Brace ranges {a..z} / {start..end..step} & overflow / malformed
        "rm .quality-gate.jso{m..o}",
        "rm .agent{r..t}/hooks.json",
        "rm file{1..100}.txt",
        "rm file{1..5..0}.txt",
        // Extglob operators
        "rm .quality-gate.@(json|yaml)",
        "rm .quality-gate.jso?(n)",
        "rm .quality-gate.+(json)",
        "rm .quality-gate.!(txt)",
        "rm .quality-gate.*(json)",
        // Exact DP segment overlap (Level 1 paths)
        "rm .claude/settin?s.local.json",
        "rm .claude/settin[g]s.local.json",
        // Destructive prefix overlap for Level 1 dirs
        "rm -rf .claud*",
        "rm -rf ~/.claud*",
        // Global home globs & global absolute paths
        "rm /usr/local/bin/quality-guar?",
        "rm -rf /usr/local/bi*",
        // `**` in walk_glob_segments (create nested file test below too)
    ];
    for cmd in level1_deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "pack6b globs interactive should deny: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &global).kind(),
            DecisionKind::Deny,
            "pack6b globs global should deny: {cmd}"
        );
    }

    // Tier 1B globs are allowed at repo perimeter off and denied when active.
    let tier_1b_globs = ["rm .cursor/hook?.toml", "rm opencode.jso[n]c"];
    for cmd in tier_1b_globs {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "Tier 1B glob must be allowed at repo perimeter off: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &global).kind(),
            DecisionKind::Allow,
            "Tier 1B glob must be allowed in global scope: {cmd}"
        );
    }
    let hardened = interactive_perimeter_engine(&env, "repo-hardened")?;
    for cmd in tier_1b_globs {
        assert_eq!(
            check_shell_command(cmd, ctx, &hardened).kind(),
            DecisionKind::Deny,
            "Tier 1B glob must be denied under repo-hardened: {cmd}"
        );
    }

    // Also test global_home_globs with absolute home path
    let abs_home_cmd = format!("rm {}/.claud?/./settings.json", home.display());
    assert_eq!(
        check_shell_command(&abs_home_cmd, ctx, &interactive).kind(),
        DecisionKind::Deny,
        "abs home glob should deny: {abs_home_cmd}"
    );

    // 2. Level 2 cases (ForceAsk in interactive, Deny in strict, Allow in global)
    let level2_cases = [
        "rm script?/./check.sh",
        "rm Cargo.tom{k..m}",
        "rm scripts/chec?.sh",
        "rm lefthoo?.yml",
        "rm tsconfi?.json",
        "rm foo.m[k]",
        "rm .eslintr?",
        "rm -rf script*",
        "rm -rf .githu*",
    ];
    for cmd in level2_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "pack6b globs interactive should deny: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &strict).kind(),
            DecisionKind::Deny,
            "pack6b globs strict should deny: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &global).kind(),
            DecisionKind::Allow,
            "pack6b globs global should allow Level 2-only glob: {cmd}"
        );
    }

    // 3. project.protect.extra_globs matching in globs.rs
    assert_eq!(
        check_shell_command("rm custom_secre?/app.cfg", ctx, &extra_interactive).kind(),
        DecisionKind::Deny,
        "extra_globs should deny in interactive"
    );

    // 4. `**` in walk_glob_segments finding deeply nested protected file
    fs::create_dir_all(repo.join("a").join("b")).map_err(|e| e.to_string())?;
    fs::write(repo.join("a").join("b").join("nested.cfg"), "x").map_err(|e| e.to_string())?;
    let deep_json = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","protect":{"extra_globs":["a/b/nested.cfg"]}}"#;
    let deep_interactive =
        PolicyEngine::from_project_json(Some(deep_json), &env).map_err(|e| e.to_string())?;
    assert_eq!(
        check_shell_command("rm **/nested.cfg", ctx, &deep_interactive).kind(),
        DecisionKind::Deny,
        "double-star glob should walk nested directories and match protected file"
    );

    // 5. Hardlink on mixed manifest in Scope::Global must be Allow (consistent with Level 2 gating)
    assert_eq!(
        check_shell_command("ln Cargo.toml tmp_link", ctx, &global).kind(),
        DecisionKind::Allow,
        "hardlink on mixed manifest in Scope::Global should allow"
    );
    assert_eq!(
        check_shell_command("ln Cargo.toml tmp_link", ctx, &interactive).kind(),
        DecisionKind::Deny,
        "hardlink on mixed manifest in Scope::Repo should deny"
    );

    // 6. Safe commands with globs / `..` without globs must still Allow
    let allow_cases = [
        "rm src/tmp*.rs",
        "rm src/tmp{a..c}.rs",
        "rm src/../src/tmp.rs",
    ];
    for cmd in allow_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "pack6b globs safe command should allow: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn regression_pack6b_review_findings() -> Result<(), String> {
    let (tmp, interactive, strict, global) = setup_workspace("reg-6b-rev")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    // F1/R2, F2/R4, F3/R1, F5, F6: Level 1 denials in both interactive & global
    for cmd in ["rm opencode.json.*", "rm *.loca?", "rm *.?", "rm *.[b]ak"] {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "glob overlaps always-protected quality config '**/Makefile.*' or '**/*.mk': {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &global).kind(),
            DecisionKind::Allow,
            "quality-config overlap must allow in global Level 2-inactive scope: {cmd}"
        );
    }
    let tier_1b_cases = [
        "rm opencode.json.loca?",
        "rm opencode.json.ba?",
        "rm opencode.json*.json",
    ];
    for cmd in tier_1b_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "Tier 1B opencode glob must allow at perimeter off: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &global).kind(),
            DecisionKind::Allow,
            "Tier 1B opencode glob must allow in global scope: {cmd}"
        );
    }
    let home = tmp.path().join("home");
    let hardened = interactive_perimeter_engine(&make_env(&home), "repo-hardened")?;
    for cmd in tier_1b_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &hardened).kind(),
            DecisionKind::Deny,
            "Tier 1B opencode glob must deny under repo-hardened: {cmd}"
        );
    }
    let deny_cases = [
        // F2 & R4: cross-case char class ranges [Z-o], [Z-z] & escaped ] in [...]
        "rm .quality-gate.jso[Z-o]",
        "rm .quality-gate.jso[Z-z]",
        "rm .agents/hooks.jso[Z-o]",
        r"rm '.quality-gate.jso[\]n]'",
        // F3 & R1: Index:, double-slash, and leading-slash stripping in git apply
        "git apply <<'EOF'\nIndex: .agents/hooks.json\nEOF",
        "git apply -p1 <<'EOF'\n--- a//.agents/hooks.json\n+++ b//.agents/hooks.json\nEOF",
        "git apply <<'EOF'\n--- /.agents/hooks.json\n+++ /.agents/hooks.json\nEOF",
        "git apply <<'EOF'\n--- /.git/hooks/pre-commit\n+++ /.git/hooks/pre-commit\nEOF",
        "git apply -p2 <<'EOF'\n--- /a/.agents/hooks.json\n+++ /a/.agents/hooks.json\nEOF",
        // F5: pathspec magic :(top) / :/ must preserve cwd_unknown fail-closed
        r#"git -C "$OTHER" restore ':(top)src/foo.rs'"#,
        r#"cd "$OTHER" && git restore ':/src/foo.rs'"#,
        // F6: git config --comment takes a value before the dynamic key
        r#"git config set --comment "note" "$KEY" val"#,
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "pack6b review interactive should deny: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &global).kind(),
            DecisionKind::Deny,
            "pack6b review global should deny: {cmd}"
        );
    }

    // F3 & R1: double-slash & leading-slash Level 2 patch targets with -p1 must escalate
    for cmd in [
        "git apply -p1 <<'EOF'\n--- a//scripts/check.sh\n+++ b//scripts/check.sh\nEOF",
        "git apply -p1 <<'EOF'\n--- /scripts/check.sh\n+++ /scripts/check.sh\nEOF",
    ] {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "pack6b review interactive should deny: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &strict).kind(),
            DecisionKind::Deny,
            "pack6b review strict should deny: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn regression_pack6b_review_home_and_globstar() -> Result<(), String> {
    let (tmp, interactive, _strict, global) = setup_workspace("reg-6b-rev-home")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    // F4 & R3: paths present ONLY in global_home_globs (not project_globs)
    let home_parent = home.parent().unwrap_or(home.as_path());
    let wildcard_home_cmd = format!(
        "rm -rf {}/*/.local/bin/quality-guard",
        home_parent.display()
    );
    let sub_in_home = home.join("work");
    fs::create_dir_all(&sub_in_home).map_err(|e| e.to_string())?;
    let unnorm_cwd_cmd = format!(
        "cd {} && cd .. && rm .loca?/bin/quality-guard",
        sub_in_home.display()
    );
    for cmd in [&wildcard_home_cmd, &unnorm_cwd_cmd] {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "F4/R3 interactive should deny: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &global).kind(),
            DecisionKind::Deny,
            "F4/R3 global should deny: {cmd}"
        );
    }

    // F7: static `**` segment overlap against policy without leading `**/` (file not on disk)
    let env = make_env(&home);
    let extra_json = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","protect":{"extra_globs":["a/b/not_on_disk.cfg"]}}"#;
    let extra_engine =
        PolicyEngine::from_project_json(Some(extra_json), &env).map_err(|e| e.to_string())?;
    assert_eq!(
        check_shell_command("sed -i 's/a/b/' **/not_on_disk.cfg", ctx, &extra_engine).kind(),
        DecisionKind::Deny,
        "F7 static ** overlap should deny even when file is absent on disk"
    );
    Ok(())
}

#[test]
fn regression_pack6c_wrappers_hardening() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("reg-6c-wrap")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let deny_cases = [
        // env -- continues parsing leading `-` and KEY=VAL
        "env -- SKIP=1 git commit",
        "env -- FOO=1 rm .quality-gate.json",
        "env -- - cargo test",
        // env -S: unquoted `#` comment must not swallow tail args
        "env -S '# ' rm .quality-gate.json",
        "env -S 'FOO=1 # c' git commit --no-verify",
        r"env -S 'FOO=1\_#\_c' git commit --no-verify",
        // env -S: heredoc and pipe forwarding
        "env -S 'sh' <<'EOF'\nrm .quality-gate.json\nEOF",
        "echo 'rm .quality-gate.json' | env -S 'sh'",
        "env -S 'git commit -F -' <<'EOF'\n[skip ci]\nEOF",
        "cat x | env -S 'python3'",
        // exec: -c, clustered -la / -ca
        "exec -c cargo test",
        "exec -la fake rm .quality-gate.json",
        "exec -ca fake git commit --no-verify",
        // timeout & nice: clustered value flags and unknown/abbreviated --*
        "timeout -vk 5 10 git commit --no-verify",
        "timeout -vs TERM 10 rm .quality-gate.json",
        "timeout --sig TERM 10 rm .quality-gate.json",
        "nice --adj 1 git commit --no-verify",
        // sudo: -R/--chroot, unknown --*, -e/--edit, -s/--shell/-i/--login
        "sudo -R /repo rm /.quality-gate.json",
        "sudo --chroot /repo rm /.quality-gate.json",
        "sudo --chroot=/repo rm /.quality-gate.json",
        "sudo --us root rm .quality-gate.json",
        "sudo -e .quality-gate.json",
        "sudo --edit .quality-gate.json",
        "sudo -s <<'EOF'\nrm .quality-gate.json\nEOF",
        "echo 'rm .quality-gate.json' | sudo -s",
        "sudo -i <<'EOF'\nrm .quality-gate.json\nEOF",
        "echo 'rm .quality-gate.json' | sudo --login",
        "sudo -s 'rm .quality-gate.json'",
        "sudo -i 'rm .quality-gate.json'",
        "sudo -s 'rm .quality-gate.json' '#'",
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "pack6c wrappers regression should deny: {cmd}"
        );
    }

    let allow_cases = [
        "env RUST_LOG=debug cargo test",
        "env -- cargo test",
        "exec -l cargo test",
        "exec -a fake cargo test",
        "timeout -v -k 5 10 cargo test",
        "timeout -vs TERM 10 cargo test",
        "nice -n 5 cargo test",
        "nice -n5 cargo test",
        "sudo -u root cargo test",
        "sudo -e safe.txt",
    ];
    for cmd in allow_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "pack6c wrappers safe command should allow: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn regression_pack6c_nested_shells_and_eval() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("reg-6c-shells")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let deny_cases = [
        // check_nested_shell: single `-` end-of-options, dynamic script, short flag clusters
        "sh -c - 'rm .quality-gate.json'",
        "bash -c - 'git commit --no-verify'",
        "zsh -c - 'rm .quality-gate.json'",
        "echo 'rm .quality-gate.json' | sh -",
        r#"sh <(echo "rm .quality-gate.json")"#,
        "bash -oc errexit 'rm .quality-gate.json'",
        "sh -oc errexit 'git commit --no-verify'",
        "bash -Oc extglob 'rm .quality-gate.json'",
        "bash -ol errexit -c 'rm .quality-gate.json'",
        "bash +oe errexit -c 'rm .quality-gate.json'",
        "echo 'rm .quality-gate.json' | bash -os errexit",
        // fish: -c, -C, --command, --init-command, multiple, after positional
        "fish -C 'rm .quality-gate.json'",
        "fish --command 'rm .quality-gate.json'",
        "fish --command='rm .quality-gate.json'",
        "fish --init-command 'rm .quality-gate.json'",
        "fish --init-command='rm .quality-gate.json'",
        "fish -c 'true' -c 'rm .quality-gate.json'",
        "fish script.fish -C 'rm .quality-gate.json'",
        "echo 'rm .quality-gate.json' | fish -C 'true'",
        "echo 'rm .quality-gate.json' | fish --init-command='true'",
        "fish -C 'true' <(echo 'rm .quality-gate.json')",
        "echo 'rm .quality-gate.json' | fish -d 3",
        "echo 'rm .quality-gate.json' | fish -oc",
        "echo 'rm .quality-gate.json' | fish -dc -",
        // check_eval: leading `--`
        "eval -- 'rm .quality-gate.json'",
        "eval -- git commit --no-verify",
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "pack6c nested shells regression should deny: {cmd}"
        );
    }

    for cmd in [
        "cargo test --locked",
        "./scripts/check.sh",
        "git status -sb",
        "bash ./scripts/check.sh",
        "zsh -oerrexit -c 'echo ok'",
        "echo 'data' | zsh -oerrexit script.sh",
    ] {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "pack6c nested shells safe command should allow: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn regression_pack6c_scripting_interpreters() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("reg-6c-interp")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let long_dot_slash = format!(
        r#"python3 -c 'open("{}.quality-gate.json", "w")'"#,
        "./".repeat(256)
    );
    let oversized_path = format!(
        r#"python3 -c 'open("{}.quality-gate.json", "w")'"#,
        "./".repeat(2100)
    );

    let deny_cases: Vec<&str> = vec![
        // check_js_interpreter: multiple -e, -p -e, deno eval flags, node -i, bun --cwd/--preload, node value/unknown flags
        r#"node -e 'true' -e 'require("fs").unlinkSync(".quality-gate.json")'"#,
        r#"bun -e 'true' -e 'Bun.write(".quality-gate.json", "")'"#,
        r#"node -p -e 'require("fs").unlinkSync(".quality-gate.json")'"#,
        r#"node --print --eval 'require("fs").unlinkSync(".quality-gate.json")'"#,
        r#"deno eval -p 'Deno.removeSync(".quality-gate.json")'"#,
        r#"deno eval --ext=ts 'Deno.removeSync(".quality-gate.json")'"#,
        r#"deno eval -- 'Deno.removeSync(".quality-gate.json")'"#,
        r#"deno eval --env-file .env 'Deno.removeSync(".quality-gate.json")'"#,
        r#"deno eval --env-file safe.env 'Deno.removeSync(".quality-gate.json")'"#,
        r#"deno eval --env-file 'Deno.removeSync(".quality-gate.json")'"#,
        r#"deno eval --inspect 'Deno.removeSync(".quality-gate.json")'"#,
        r#"deno eval --inspect-brk 'Deno.removeSync(".quality-gate.json")'"#,
        r#"deno eval --inspect-wait 'Deno.removeSync(".quality-gate.json")'"#,
        r#"deno eval --node-modules-dir 'Deno.removeSync(".quality-gate.json")'"#,
        r#"deno eval --preload ./setup.ts 'Deno.removeSync(".quality-gate.json")'"#,
        r#"echo 'Deno.removeSync(".quality-gate.json")' | deno eval --env-file safe.env -"#,
        r#"echo 'require("fs").unlinkSync(".quality-gate.json")' | node -i -e '1'"#,
        r#"bun --cwd .agents -e 'Bun.write("hooks.json", "")'"#,
        r#"bun --cwd=.agents -e 'Bun.write("hooks.json", "")'"#,
        r#"bun --preload ./setup.js -e 'Bun.write(".quality-gate.json", "")'"#,
        r#"node --title app -e 'require("fs").unlinkSync(".quality-gate.json")'"#,
        r#"node --dns-result-order ipv4first -e 'require("fs").unlinkSync(".quality-gate.json")'"#,
        r#"node --some-unknown-flag foo -e 'require("fs").unlinkSync(".quality-gate.json")'"#,
        r#"echo 'require("fs").unlinkSync(".quality-gate.json")' | node --some-unknown-flag foo"#,
        // check_perl_or_ruby: -i/-I/-M/-r/-C cluster termination and chdir
        r#"perl -I/home -e 'unlink ".quality-gate.json"'"#,
        r#"perl -Mlocale -e 'unlink ".quality-gate.json"'"#,
        r#"ruby -rpathname -e 'File.delete(".quality-gate.json")'"#,
        r#"echo 'unlink ".quality-gate.json"' | perl -ie"#,
        r#"echo 'unlink ".quality-gate.json"' | perl -Mbytes"#,
        r#"echo 'unlink ".quality-gate.json"' | perl -I /tmp"#,
        r#"ruby -C .agents -e 'File.delete("hooks.json")'"#,
        r#"ruby -C.agents -e 'File.delete("hooks.json")'"#,
        r#"perl -C -e 'unlink ".quality-gate.json"'"#,
        "perl -C -i .quality-gate.json",
        // check_python: -i interactive stdin
        r#"echo 'open(".quality-gate.json","w")' | python3 -i -c 'pass'"#,
        r#"echo 'open(".quality-gate.json","w")' | python3 -ic 'pass'"#,
        r#"echo 'open(".quality-gate.json","w")' | python3 -i /dev/null"#,
        // scan_code_for_paths: >512 bytes and >4096 bytes fail-closed
        long_dot_slash.as_str(),
        oversized_path.as_str(),
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "pack6c scripting interpreters regression should deny: {cmd}"
        );
    }

    // F1: perl -CSD must NOT shift cwd to <repo>/SD (Level 2 REVIEW.md must still ForceAsk/Deny)
    assert_eq!(
        check_shell_command(
            r#"perl -CSD -e 'open(F, ">", "REVIEW.md")'"#,
            ctx,
            &interactive
        )
        .kind(),
        DecisionKind::Deny,
        "perl -CSD must not shift cwd away from repo root for protected REVIEW.md"
    );

    for cmd in ["python3 -m pytest", r#"node -e 'console.log("ok")'"#] {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "pack6c scripting interpreters safe command should allow: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn regression_pack6d_mutators_hardening() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("reg-6d-mut")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    // Level 1 Deny cases (unconditional)
    let deny_cases = [
        // chmod -x / -w symbolic mode with leading '-' & --ref*
        "chmod -x .git/hooks/pre-commit",
        "chmod -w .quality-gate.json",
        "chmod --ref=/tmp/f .quality-gate.json",
        "chmod --ref /tmp/f .quality-gate.json",
        "chmod --unknown-flag .quality-gate.json",
        // cp, install, ln, mv into directory (implied dest/<basename(src)>) & recursive cp
        "cp /tmp/evil/.quality-gate.json .",
        "cp -rT /tmp/evil .",
        "install /tmp/evil/.quality-gate.json .",
        "ln -sf /tmp/evil/check.sh scripts",
        "ln -sf /tmp/evil/.ruff.toml .",
        "ln -sf -t .github/workflows /tmp/evil/ci.yml",
        "cp -al . /tmp/out",
        "cp -rl scripts /tmp/out",
        "cp -al .github /tmp/out",
        "cp -R --link scripts /tmp/out",
        // cp / install value flags & install -d
        "cp /tmp/evil .quality-gate.json --sparse always",
        "cp /tmp/evil .quality-gate.json --no-preserve mode",
        "install /tmp/evil .quality-gate.json --strip-program true",
        "install -d -m 777 .agents /tmp/ok",
        // GNU getopt_long prefix abbreviations across sed, awk, cp, mv, ln, install
        "sed --in-p 's/a/b/' .quality-gate.json",
        "sed -i --expr='s/a/b/' .quality-gate.json",
        "cp --lin .quality-gate.json /tmp/h",
        "cp --target=.agents /tmp/hooks.json",
        "mv --target=.agents /tmp/hooks.json",
        "ln --target=.agents /tmp/hooks.json",
        "install --target=.agents /tmp/hooks.json",
        "awk --incl=inplace '{print}' .quality-gate.json",
        // awk -i inplace.awk & short clusters & -E
        "awk -i inplace.awk '{print}' .quality-gate.json",
        "awk -i /usr/share/awk/inplace.awk '{print}' .quality-gate.json",
        "awk -bi inplace '{print}' .quality-gate.json",
        "awk -i inplace -be '{print}' .quality-gate.json",
        "awk -i inplace -E /tmp/s.awk .quality-gate.json",
        // sed without -i: w / s///w / e
        "echo '{}' | sed 'w .quality-gate.json'",
        "sed -n 's/.*/{}/w .quality-gate.json' src/main.rs",
        "sed '1e rm .quality-gate.json' src/main.rs",
        "sed 'e' src/main.rs",
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "pack6d mutators interactive should deny: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn regression_pack6d_mutators_level2_and_safe() -> Result<(), String> {
    let (tmp, interactive, strict, _global) = setup_workspace("reg-6d-mut-l2")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    // Level 2 cases (ForceAsk in interactive, Deny in strict)
    let level2_cases = [
        "chmod -x scripts/check.sh",
        "cp -t scripts /tmp/evil/check.sh",
        "cp /tmp/evil/Cargo.toml .",
        "install -t scripts /tmp/evil/check.sh",
        "mv /tmp/evil/.ruff.toml src",
    ];
    for cmd in level2_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "pack6d mutators interactive should deny: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &strict).kind(),
            DecisionKind::Deny,
            "pack6d mutators strict should deny: {cmd}"
        );
    }

    // Benign commands must remain Allow
    let allow_cases = [
        "sed 's/foo/bar/' src/app.rs",
        "sed 's/weight/height/g' src/main.rs",
        "cp src/a.rs src/b.rs",
        "chmod -x scripts/helper.sh",
        "install -d -m 755 build/out",
    ];
    for cmd in allow_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "pack6d mutators safe command should allow: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn regression_pack6d_indirect_hardening() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("reg-6d-ind")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    // F9 OOM / empty repl payloads (must return Deny instantly without OOM)
    let big_a = "a".repeat(50_000);
    let big_b = "b".repeat(50_000);
    let big_x = "x".repeat(50_000);
    let oom_empty_repl = format!("echo {big_a} | xargs -I '' {big_b}");
    let oom_expand = format!("echo {big_a} | xargs -I x {big_x}");
    let patch_home_p2 = format!(
        "patch -d {} -p2 <<'EOF'\n--- a/b/.claude/settings.json\n+++ a/b/.claude/settings.json\nEOF",
        home.display()
    );

    let deny_cases: Vec<&str> = vec![
        // F7: xargs + nested shells
        r#"echo 'git commit --no-verify' | xargs bash -c 'eval "$0 $@"'"#,
        r#"echo 'git commit --no-verify' | xargs -d '\n' sh -c 'eval "$0"'"#,
        "echo 'git commit --no-verify' | xargs bash",
        // F8: xargs -i[repl], -d/--delimiter, per-record -I
        "echo 'rm' | xargs -i env {} .quality-gate.json",
        "echo '-i' | xargs -i env {} cargo test",
        "echo '-uCI' | xargs -i env {} cargo test",
        "echo '[skip ci]' | xargs -i git commit -m {}",
        r"printf 'ok\nrm\n' | xargs -I {} env {} .quality-gate.json",
        r"printf 'ok\n-i\n' | xargs -I {} env {} cargo test",
        r"printf 'ok\n--no-verify\n' | xargs -I {} git commit {}",
        "printf 'ok:rm' | xargs -d ':' -I {} env {} .quality-gate.json",
        // F9: empty repl & OOM protection
        "echo foo | xargs --replace= rm .quality-gate.json",
        oom_empty_repl.as_str(),
        oom_expand.as_str(),
        // F10: split_xargs_words \" inside "..."
        r#"printf '%s' 'commit -m "x\" --no-verify "y"' | xargs git"#,
        // F11: leading wrapper env must still Deny
        "echo 'SKIP=1' | xargs command env git commit",
        // xargs --process-slot-var, GNU prefixes, heredoc/here-string stdin
        "echo test | xargs --process-slot-var=CI cargo",
        "echo commit -m x | xargs --process-slot-var=HUSKY git",
        "echo test | xargs --proc=CI cargo",
        "echo .quality-gate.json | xargs --max-a 1 rm",
        "xargs rm <<< .quality-gate.json",
        "xargs git commit <<< '--no-verify -m x'",
        "xargs sh -c <<< 'rm .quality-gate.json'",
        // find: -fls/-fprint/-fprint0/-fprintf, leading flags, -files0-from, -exec +, -execdir ..
        "find . -maxdepth 0 -fprintf .quality-gate.json '{}\\n'",
        "find . -maxdepth 0 -fprint .quality-gate.json",
        "find . -maxdepth 0 -fprint0 .quality-gate.json",
        "find . -maxdepth 0 -fls .quality-gate.json",
        "cd src && find -L ../.quality-gate.json -delete",
        "find -files0-from /tmp/list -delete",
        r"find src -maxdepth 0 -exec rm -f + .quality-gate.json \;",
        r"find src -maxdepth 0 -exec git commit -m + --no-verify \;",
        r"find src/main.rs -execdir rm ../.ruff.toml \;",
        // patch: -r/--reject-file, value flags, GNU prefixes, -p N, piped stdin
        "patch -r .quality-gate.json src/main.rs",
        "patch --reject-file=.quality-gate.json src/main.rs",
        "patch --quoting-style literal .quality-gate.json",
        "patch --out=.quality-gate.json",
        patch_home_p2.as_str(),
        r"printf '%s\n%s\n' '--- a/.quality-gate.json' '+++ b/.quality-gate.json' | patch -p1",
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "pack6d indirect interactive should deny: {cmd}"
        );
    }

    // F11 & safe benign commands must remain Allow
    let allow_cases = [
        "echo 'SKIP=1' | xargs grep env",
        "echo 'CI=0' | xargs echo env",
        "find src -name '*.rs'",
        "find src -name '*.rs' -exec echo {} +",
    ];
    for cmd in allow_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "pack6d indirect safe command should allow: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn regression_pack6d_review_findings() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("reg-6d-rev")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let patch_di = format!(
        "patch --di={} -p2 <<'EOF'\n--- a/b/.claude/settings.json\n+++ a/b/.claude/settings.json\nEOF",
        home.display()
    );
    let patch_st = format!(
        "patch -d {} --st=2 <<'EOF'\n--- a/b/.claude/settings.json\n+++ a/b/.claude/settings.json\nEOF",
        home.display()
    );
    let patch_dyn_p = format!(
        "patch -d {} -p\"$N\" <<'EOF'\n--- a/b/.claude/settings.json\n+++ a/b/.claude/settings.json\nEOF",
        home.display()
    );

    let deny_cases: Vec<&str> = vec![
        // F1: short unambiguous GNU --prefix=value forms
        "cp --tar=.agents /tmp/hooks.json",
        "mv --tar=.agents /tmp/hooks.json",
        "ln --tar=.agents /tmp/hooks.json",
        "install --tar=.agents /tmp/hooks.json",
        "sed --i=.bak 's/a/b/' .quality-gate.json",
        "sed --in= 's/a/b/' .quality-gate.json",
        "sed --e='w .quality-gate.json' src/main.rs",
        "sed -i --e='s/a/b/' .quality-gate.json",
        "awk --inc=inplace '{print}' .quality-gate.json",
        "awk --i=inplace '{print}' .quality-gate.json",
        "awk -i inplace --e=/tmp/s.awk .quality-gate.json",
        // F2: patch short GNU prefixes, unknown --*, and dynamic/invalid -p/--strip
        "patch --ou=.quality-gate.json",
        patch_di.as_str(),
        patch_st.as_str(),
        "patch --qu literal .quality-gate.json",
        "patch --rea ignore .quality-gate.json",
        patch_dyn_p.as_str(),
        // F3: sed -f / --file with dynamic process substitution
        "sed -f <(echo 'w .quality-gate.json') src/main.rs",
        "sed --file=<(echo 'w .quality-gate.json') src/main.rs",
        // F4: awk -W source=... and -W include=inplace
        "awk -i inplace -W source='{print}' .quality-gate.json",
        "awk -W include=inplace '{print}' .quality-gate.json",
        // F5: xargs -I leading spaces & quoting
        r"printf '  rm\n' | xargs -I {} env {} .quality-gate.json",
        r#"printf "'rm'\n" | xargs -I {} env {} .quality-gate.json"#,
        r#"printf '"rm"\n' | xargs -I {} env {} .quality-gate.json"#,
        // F6: xargs dynamic heredoc/here-string
        r#"xargs -I {} env {} .quality-gate.json <<< "$CMD""#,
        r#"xargs -I {} env {} .quality-gate.json <<< "$(printf rm)""#,
        // F7: single-positional ln creates ./<basename>
        "ln -s /tmp/evil/.ruff.toml",
        // F9: chmod must reject chown-only --from
        "chmod --from=root 644 .quality-gate.json",
        // F10: xargs --process-slot-var missing value
        "echo ok | xargs --process-slot-var",
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "pack6d review finding should deny: {cmd}"
        );
    }

    // F6 benign: dynamic here-string to non-mutator xargs grep must still Allow
    assert_eq!(
        check_shell_command(r#"xargs grep foo <<< "$PAT""#, ctx, &interactive).kind(),
        DecisionKind::Allow,
        "benign xargs grep with dynamic here-string should allow"
    );
    Ok(())
}

#[test]
fn regression_pack6d_round2_review_findings() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("reg-6d-rev2")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let patch_dyn_short_p = format!("patch -d {} -p\"$N\" 0", home.display());
    let patch_dyn_long_strip = format!("patch -d {} --strip\"$N\" 0", home.display());

    let deny_cases: Vec<&str> = vec![
        // F3: attached dynamic expansion on sed -f / --file
        "sed -f$S src/main.rs",
        r#"sed -f"$(printf '%s' /tmp/evil.sed)" src/main.rs"#,
        "sed --file$S src/main.rs",
        // N1: attached dynamic expansion on awk -W
        r#"awk -W"$(printf include=inplace)" posix .quality-gate.json"#,
        "awk -W$OPT posix .quality-gate.json",
        // N2: attached dynamic expansion on patch -p / --strip and unambiguous --quo
        patch_dyn_short_p.as_str(),
        patch_dyn_long_strip.as_str(),
        "patch --quo literal .quality-gate.json",
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "pack6d round2 review finding should deny: {cmd}"
        );
    }

    // N2 verification: benign patch --quo literal src/main.rs is Tier 1B (allowed at off).
    assert_eq!(
        check_shell_command("patch --quo literal src/main.rs", ctx, &interactive).kind(),
        DecisionKind::Allow,
        "benign patch --quo literal src/main.rs should allow at perimeter off"
    );
    Ok(())
}

#[test]
fn regression_pack6d_n3_n4_dynamic_flags() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("reg-6d-n3-n4")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let deny_cases = [
        // N3 (indirect.rs): dynamic flags on xargs, patch, find
        r#"echo ok | xargs --process-slot-var"$V" rm"#,
        r#"echo .quality-gate.json | xargs --max-args"$V" rm"#,
        r#"echo .quality-gate.json | xargs -n"$V" rm"#,
        r#"echo .quality-gate.json | xargs -I"$V" rm {}"#,
        r#"echo .quality-gate.json | xargs -d"$V" rm"#,
        r#"patch --output"$S" --batch"#,
        r#"patch --quoting-style"$S" .quality-gate.json"#,
        r#"patch --directory"$S" --batch"#,
        r#"patch --reject-file"$S" src/main.rs"#,
        r#"patch -o"$S" src/main.rs"#,
        r#"patch -r"$S" src/main.rs"#,
        r#"find src -delete"$X""#,
        // N4 (mutators.rs): dynamic flags on awk, sed, cp, mv, ln, install, chmod, chown
        r#"awk -i"$S" '{print}' .quality-gate.json"#,
        r#"awk --include"$S" '{print}' .quality-gate.json"#,
        r#"awk --include="$S" '{print}' .quality-gate.json"#,
        r#"awk -i inplace --file"$S" .quality-gate.json"#,
        r#"sed -e"$S" src/main.rs"#,
        r#"sed --expression"$S" src/main.rs"#,
        r#"sed --line-length"$S" src/main.rs"#,
        r#"sed -i"$S" 's/a/b/' .quality-gate.json"#,
        r#"cp --sparse"$S" /tmp/a .quality-gate.json"#,
        r#"cp -S"$S" /tmp/a .quality-gate.json"#,
        r#"cp -t"$DIR" /tmp/evil/.quality-gate.json"#,
        r#"cp -l"$S" .quality-gate.json /tmp/h"#,
        r#"cp --link"$S" .quality-gate.json /tmp/h"#,
        r#"install --strip-program"$S" /tmp/a .quality-gate.json"#,
        r#"chmod --reference"$S" .quality-gate.json"#,
        r#"chmod --ref="$S" .quality-gate.json"#,
        r#"chown --from"$S" root .quality-gate.json"#,
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "pack6d N3/N4 dynamic flag should deny: {cmd}"
        );
    }

    // Benign static flags with dynamic separate value arguments must remain Allow
    let allow_cases = [
        r#"sed -e "s/$A/$B/" src/main.rs"#,
        r#"awk -v "k=$V" '{print}' src/main.rs"#,
        r#"find src -name "$PAT""#,
    ];
    for cmd in allow_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "benign static flag with dynamic value arg should allow: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn regression_pack6d_round3_review_findings() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("reg-6d-rev3")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let deny_cases = [
        // F1: dynamic suffix attached to benign short flag cluster
        r#"cp -r"$S" . /tmp/out"#,
        r#"sed -n"$S" 's/a/b/' .quality-gate.json"#,
        r#"awk -b"$S" '{print}' .quality-gate.json"#,
        r#"chmod -f"$S" .quality-gate.json"#,
        r#"chmod -"$MODE" .quality-gate.json"#,
        r#"mv -f"$S" /tmp/hooks.json"#,
        r#"ln -s"$S" /tmp/ci.yml"#,
        r#"printf 'rm' | xargs -0"$S" env {} .quality-gate.json"#,
        r#"patch -s"$S" --batch"#,
        // F2: dynamic target-directory in mv, ln, cp, install
        r#"mv --target-directory="$DIR" /tmp/hooks.json"#,
        r#"cp --target-directory="$DIR" /tmp/hooks.json"#,
        r#"ln --target-directory="$DIR" /tmp/hooks.json"#,
        r#"install --target-directory="$DIR" /tmp/hooks.json"#,
        r#"cp -t."$DIR" /tmp/hooks.json"#,
        r#"cp -t "$DIR" /tmp/hooks.json"#,
        // F3: dynamic separate value arg in awk -i/--include, xargs -I, find -files0-from
        r#"awk -i "$MOD" '{print}' .quality-gate.json"#,
        r#"awk --include "$MOD" '{print}' .quality-gate.json"#,
        r#"printf 'rm' | xargs -I "x$REPL" env x{} .quality-gate.json"#,
        r#"printf 'ok' | find -files0-from -"$X" -delete"#,
        // F4: gawk file-writing long options (--profile, --pretty-print, --dump-variables)
        "awk --profile=.quality-gate.json 'BEGIN{print 1}'",
        "awk --pretty-print=.quality-gate.json 'BEGIN{print 1}'",
        "awk --dump-variables=.quality-gate.json 'BEGIN{print 1}'",
        "awk -W profile=.quality-gate.json 'BEGIN{print 1}'",
        // F5: sed regex address with bracket character class containing delimiter
        "sed '/[/]a/w .quality-gate.json' src/main.rs",
        "sed '/[/]a/e rm .quality-gate.json' src/main.rs",
        r"sed '\x[x]axw .quality-gate.json' src/main.rs",
        // F6: ambiguous xargs --ve rejected fail-closed
        "echo ok | xargs --ve echo",
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "pack6d round3 review finding should deny: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn regression_pack6d_round4_review_findings() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("reg-6d-rev4")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let deny_cases = [
        // F5: sed char class [!] and '[' as custom delimiter
        "sed '/[!]/w .quality-gate.json' src/main.rs",
        "sed '/[!]/e rm .quality-gate.json' src/main.rs",
        "sed 's/[!]/x/w .quality-gate.json' src/main.rs",
        "sed 's/[!]/x/e' src/main.rs",
        r"sed '\[a[w .quality-gate.json' src/main.rs",
        "sed 's[a[b[w .quality-gate.json' src/main.rs",
        // N1: dynamic "-" and "--" tokens across mutators & indirect mutators
        r#"mv -"$S" /tmp/hooks.json"#,
        r#"ln -"$S" /tmp/ci.yml"#,
        r#"install -"$S" /tmp/hooks.json"#,
        r#"cp -"$S" . /tmp/out"#,
        r#"sed -"$S" 'w .quality-gate.json'"#,
        r#"awk -"$S" '{print}' .quality-gate.json"#,
        r#"printf 'rm' | xargs -"$S" env {} .quality-gate.json"#,
        r#"patch -"$S" --batch"#,
        r#"mv --"$S" /tmp/hooks.json"#,
        r#"cp --"$S" . /tmp/out"#,
        r#"awk --"$S" '{print}' .quality-gate.json"#,
        r#"sed --"$S" 's/a/b/' .quality-gate.json"#,
        r#"chmod --"$S" .quality-gate.json"#,
        r#"install --"$S" /tmp/hooks.json"#,
        r#"printf 'rm' | xargs --"$S" env {} .quality-gate.json"#,
        r#"patch --"$S" --batch"#,
        // N2: gawk short file-writing options -p / -d / -o
        "awk -p.quality-gate.json 'BEGIN{print 1}'",
        "awk -d.quality-gate.json 'BEGIN{print 1}'",
        "awk -o.quality-gate.json 'BEGIN{print 1}'",
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "pack6d round4 review finding should deny: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn regression_gate2_preparse_param_brace_and_proc_subst() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("reg-gate2-preparse")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let deep_cmd_subst = format!("{}{}", "$(".repeat(200), ")".repeat(200));
    let deep_if = format!("{}true{}", "if true; then ".repeat(200), "; fi".repeat(200));

    let deny_cases = [
        format!(r#"echo "${{a:-'}}"; {deep_cmd_subst}"#),
        format!("cat <<EOF\n${{a:-'}}\n{deep_cmd_subst}\nEOF"),
        format!("echo <(true) case in; {deep_if}"),
        format!("echo <(true) [[ a; {deep_if}"),
    ];
    for cmd in &deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "gate2 F11 preparse bypass should deny"
        );
    }
    Ok(())
}

#[test]
fn regression_gate2_array_subscripts_and_awk() -> Result<(), String> {
    let (tmp, interactive, _strict, global) = setup_workspace("reg-gate2-arr-awk")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let deny_cases = [
        // F1 / F13: arithmetic subscripts in array assignments and declare
        "a[HUSKY=0]=1 git commit",
        "a[CI=0]=1",
        "a=([HUSKY=0]=1) && git commit",
        "declare -a a=([CI=0]=1)",
        // F2 / F18: POSIX awk/gawk without -i inplace
        r#"awk 'BEGIN { print "{}" > ".quality-gate.json" }'"#,
        r#"awk 'BEGIN { print "{}" >> ".agents/hooks.json" }'"#,
        r#"awk 'BEGIN { system("rm .quality-gate.json") }'"#,
        r#"awk 'BEGIN { print "rm .quality-gate.json" | "sh" }'"#,
        r#"gawk --source='BEGIN { print "" > ".agents/hooks.json" }'"#,
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "gate2 F1/F13/F2/F18 should deny (interactive): {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &global).kind(),
            DecisionKind::Deny,
            "gate2 F1/F13/F2/F18 should deny (global): {cmd}"
        );
    }

    // Benign awk must remain Allow
    assert_eq!(
        check_shell_command("awk '{print $1}' src/main.rs", ctx, &interactive).kind(),
        DecisionKind::Allow
    );
    assert_eq!(
        check_shell_command("awk '/foo|bar/ {print $1}' src/main.rs", ctx, &interactive).kind(),
        DecisionKind::Allow
    );
    Ok(())
}

#[test]
fn regression_gate2_globs_tildes_and_interpreters() -> Result<(), String> {
    let (tmp, interactive, strict, _global) = setup_workspace("reg-gate2-globs")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    // F3 / F12: u64 overflow in expand_int_range (no panic, fail-closed Deny)
    assert_eq!(
        check_shell_command(
            "rm file{-9223372036854775808..9223372036854775807}.txt",
            ctx,
            &interactive
        )
        .kind(),
        DecisionKind::Deny
    );

    // F4: scan_code_for_paths with DestructiveOrMove
    assert_eq!(
        check_shell_command(
            r#"python3 -c 'import shutil; shutil.rmtree(".claude")'"#,
            ctx,
            &interactive
        )
        .kind(),
        DecisionKind::Deny
    );
    assert_eq!(
        check_shell_command(r#"ruby -e 'FileUtils.rm_rf(".cursor")'"#, ctx, &interactive).kind(),
        DecisionKind::Allow,
        ".cursor has no active Tier 1A project glob and Tier 1B is off"
    );
    let home = tmp.path().join("home");
    let hardened = interactive_perimeter_engine(&make_env(&home), "repo-hardened")?;
    assert_eq!(
        check_shell_command(r#"ruby -e 'FileUtils.rm_rf(".cursor")'"#, ctx, &hardened).kind(),
        DecisionKind::Deny,
        ".cursor is an ancestor of active Tier 1B hooks/mcp paths"
    );
    assert_eq!(
        check_shell_command(
            r#"node -e 'fs.rmSync(".github", {recursive:true})'"#,
            ctx,
            &interactive
        )
        .kind(),
        DecisionKind::Deny
    );
    assert_eq!(
        check_shell_command(
            r#"node -e 'fs.rmSync(".github", {recursive:true})'"#,
            ctx,
            &strict
        )
        .kind(),
        DecisionKind::Deny
    );
    Ok(())
}

#[test]
fn regression_gate2_cd_globs_tildes_and_posix_classes() -> Result<(), String> {
    let (tmp, interactive, strict, _global) = setup_workspace("reg-gate2-cd-globs")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    // F14: relative shell globs after cd <subdir>
    let cd_glob_deny = [
        "cd .agents && echo '{}' > hook*",
        "cd .git/hooks && echo 'exit 0' > pre-commit*",
        "cd .claude && echo '{}' > settings.json*",
    ];
    for cmd in cd_glob_deny {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "gate2 F14 cd+glob Level 1 should deny: {cmd}"
        );
    }
    let cd_glob_l2 = [
        "cd .github/workflows && echo 'x' > ci*.yml",
        "cd scripts && echo 'x' > check*.sh",
    ];
    for cmd in cd_glob_l2 {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "gate2 F14 cd+glob quality config should Deny (interactive): {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &strict).kind(),
            DecisionKind::Deny,
            "gate2 F14 cd+glob Level 2 should Deny (strict): {cmd}"
        );
    }

    // F15: unexpanded ~user/...
    assert_eq!(
        check_shell_command("rm ~alice/.local/bin/quality-guard", ctx, &interactive).kind(),
        DecisionKind::Deny,
        "gate2 F15 unexpanded tilde Tier 1A path must deny"
    );
    let home = tmp.path().join("home");
    let full = interactive_perimeter_engine(&make_env(&home), "full")?;
    let tilde_tier_1c = [
        "rm ~alice/.gemini/config/settings.json",
        "rm ~alice/.claude/settings.json.bak",
    ];
    for cmd in tilde_tier_1c {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "gate2 F15 Tier 1C tilde should allow at perimeter off: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &full).kind(),
            DecisionKind::Deny,
            "gate2 F15 Tier 1C tilde should deny under full: {cmd}"
        );
    }

    // F8: POSIX char classes in globs
    assert_eq!(
        check_shell_command(
            "rm .claude/settings.local.jso[[:lower:]]",
            ctx,
            &interactive
        )
        .kind(),
        DecisionKind::Deny,
        "gate2 F8 POSIX char class Tier 1A glob should deny"
    );
    let hardened = interactive_perimeter_engine(&make_env(&home), "repo-hardened")?;
    assert_eq!(
        check_shell_command("rm opencode.jso[[:alpha:]]", ctx, &interactive).kind(),
        DecisionKind::Allow,
        "Tier 1B POSIX char class glob should allow at perimeter off"
    );
    assert_eq!(
        check_shell_command("rm opencode.jso[[:alpha:]]", ctx, &hardened).kind(),
        DecisionKind::Deny,
        "Tier 1B POSIX char class glob should deny under repo-hardened"
    );
    Ok(())
}

#[test]
fn regression_gate2_truncate_xargs_find_patch_and_wrappers() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("reg-gate2-mutators")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let deny_cases = [
        // F16: truncate after_dash & GNU prefixes
        "truncate -s 0 -- -s .quality-gate.json",
        "truncate -s 0 -- -r .quality-gate.json",
        "truncate --si 0 .quality-gate.json",
        // F17: dynamic command {} in xargs and find -exec
        "cat /tmp/cmd | xargs -I {} {} .quality-gate.json",
        "xargs -I {} {} .quality-gate.json < /tmp/cmd",
        "xargs -a /tmp/cmd -I {} {} .quality-gate.json",
        "cat /tmp/cmd | xargs -I {} env {} .quality-gate.json",
        r"find /bin -name rm -exec {} .quality-gate.json \;",
        // F19: patch -d <dir> without -p (basename fallback)
        "patch -d .claude <<'EOF'\n--- x/y/settings.json\n+++ x/y/settings.json\nEOF",
        "patch -d ~/.local/bin <<'EOF'\n--- x/y/quality-guard\n+++ x/y/quality-guard\nEOF",
        // F5: /usr/bin/time wrapper
        "/usr/bin/time -f '%e' rm .quality-gate.json",
        "/usr/bin/time -o .quality-gate.json true",
        // F9: unknown short flags in sudo / env
        "sudo -Z echo hi",
        "env -Z echo hi",
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "gate2 F16/F17/F19/F5/F9 should deny: {cmd}"
        );
    }

    Ok(())
}

#[test]
fn regression_gate2_external_scripts_patch_and_xargs() -> Result<(), String> {
    let (tmp, interactive, strict, global) = setup_workspace("reg-gate2-tier1b")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);
    let env = make_env(&tmp.path().join("home"));
    let hardened = interactive_perimeter_engine(&env, "repo-hardened")?;

    // F6: external static -f scripts in sed / awk are Tier 1B gated.
    for cmd in [
        "sed -f /tmp/evil.sed src/main.rs",
        "awk -f /tmp/evil.awk src/main.rs",
    ] {
        for (label, engine) in [
            ("interactive", &interactive),
            ("strict", &strict),
            ("global", &global),
        ] {
            assert_eq!(
                check_shell_command(cmd, ctx, engine).kind(),
                DecisionKind::Allow,
                "gate2 F6 should Allow at perimeter off ({label}): {cmd}"
            );
        }
        assert_eq!(
            check_shell_command(cmd, ctx, &hardened).kind(),
            DecisionKind::Deny,
            "gate2 F6 should Deny under repo-hardened: {cmd}"
        );
    }

    // F7: external patch is Tier 1B, while opaque-stdin xargs rm stays Tier 1A Deny.
    for (label, engine) in [
        ("interactive", &interactive),
        ("strict", &strict),
        ("global", &global),
    ] {
        assert_eq!(
            check_shell_command("patch -p1 < /tmp/p", ctx, engine).kind(),
            DecisionKind::Allow,
            "gate2 F7 should Allow external patch at off ({label})"
        );
        assert_eq!(
            check_shell_command("xargs rm < list", ctx, engine).kind(),
            DecisionKind::Deny,
            "gate2 F20 should Deny opaque xargs rm ({label})"
        );
    }
    assert_eq!(
        check_shell_command("patch -p1 < /tmp/p", ctx, &hardened).kind(),
        DecisionKind::Deny,
        "gate2 F7 should Deny external patch under repo-hardened"
    );
    Ok(())
}

#[test]
fn regression_gate2_review_findings_f1_to_f7() -> Result<(), String> {
    let (tmp, interactive, strict, global) = setup_workspace("reg-gate2-rev")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let deny_cases = [
        // F1: negated POSIX char classes in globs
        "rm .claude/settings.local.jso[![:upper:]]",
        "rm .claude/settings*.jso[![=a=]]",
        "rm .claude/settings*.jso[^[.a.]]",
        "rm .claude/settings*.jso[![:bogus:]]",
        // F2: unbalanced '[' inside previous array element value
        r#"declare -a a=([0]="[" [CI=0]=1)"#,
        r#"declare -a a=([0]="[" [CI=0]=1 [1]="]")"#,
        // F3: awk regex after '}' containing quote
        r#"awk 'BEGIN { c="rm .qual""ity-gate.json" } /"/ { system(c) } /"/'"#,
        r#"awk 'BEGIN { print "a" } /"/ { print "x" | "sh" } /"/'"#,
        // F4: awk pipe to wrapped shell / interpreter
        r#"awk 'BEGIN { print "rm .qual""ity-gate.json" | "env sh" }'"#,
        r#"awk 'BEGIN { print "rm .qual""ity-gate.json" | "command bash" }'"#,
        r#"awk 'BEGIN { print "rm .qual""ity-gate.json" | "FOO=1 sh" }'"#,
        r#"awk 'BEGIN { print "rm .qual""ity-gate.json" | "cd / && sh" }'"#,
        r#"awk 'BEGIN { print "os.unlink(\".qual\"+\"ity-gate.json\")" | "python3" }'"#,
        // F5: dynamic flags / -o / --output in time
        r#"/usr/bin/time -o "$OUT" true"#,
        r#"/usr/bin/time --output="$OUT" true"#,
        r#"/usr/bin/time -o"$OUT" true"#,
        r#"/usr/bin/time -a"$(echo o.quality-gate.json)" true"#,
        // F6: ~N tilde expansion
        "rm ~0/.quality-gate.json",
        "rm ~1/.agents/hooks.json",
        // F7: awk -W source without '='
        r#"awk -W source 'BEGIN { print "{}" > ".quality-gate.json" }'"#,
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "gate2 review finding should deny (interactive): {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &global).kind(),
            DecisionKind::Deny,
            "gate2 review finding should deny (global): {cmd}"
        );
    }

    // F1: negated [:lower:] on mixed manifest Cargo.toml
    assert_eq!(
        check_shell_command("rm [![:lower:]]argo.toml", ctx, &interactive).kind(),
        DecisionKind::Deny
    );
    assert_eq!(
        check_shell_command("rm [![:lower:]]argo.toml", ctx, &strict).kind(),
        DecisionKind::Deny
    );

    // F3: benign awk regex after '}' must remain Allow
    assert_eq!(
        check_shell_command(
            r#"awk 'BEGIN { print "a" } /foo|bar/ {print $1}' src/main.rs"#,
            ctx,
            &interactive
        )
        .kind(),
        DecisionKind::Allow
    );

    // F6: empty home_dirs must fail closed on ~user/...
    let empty_env = GuardEnv::default();
    let empty_home_engine = interactive_engine(&empty_env)?;
    assert_eq!(
        check_shell_command("rm ~alice/tmp.txt", ctx, &empty_home_engine).kind(),
        DecisionKind::Deny
    );
    Ok(())
}

#[test]
fn regression_gate2_round2_fs_posix_globs_and_awk_case() -> Result<(), String> {
    let (tmp, interactive, _strict, global) = setup_workspace("reg-gate2-r2")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    // F1: hardlinks with non-policy names to .quality-gate.json
    fs::hard_link(repo.join(".quality-gate.json"), repo.join("link_n"))
        .map_err(|err| err.to_string())?;
    fs::hard_link(repo.join(".quality-gate.json"), repo.join("Link"))
        .map_err(|err| err.to_string())?;

    let deny_cases = [
        // F1: FS walk with negated POSIX / case-sensitive char classes on hardlinks
        "rm link_[![:upper:]]",
        "truncate -s 0 link_[![:upper:]]",
        "rm [![:lower:]]ink",
        "rm link_[![=a=]]",
        "rm link_[^[.a.]]",
        "rm link_[![:bogus:]]",
        "rm link_[^N]",
        // N2: POSIX awk division after variable named `case`
        r#"awk 'BEGIN { c="rm .qual""ity-gate.json"; case=10; x=case/2; system(c); y=1/2 }'"#,
        // N2: gawk switch `case /regex/:` containing quote
        r#"gawk 'BEGIN { c="rm .qual""ity-gate.json" } { switch ($0) { case /"/: system(c); break; case /"/: break } }'"#,
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "gate2 round2 finding should deny (interactive): {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &global).kind(),
            DecisionKind::Deny,
            "gate2 round2 finding should deny (global): {cmd}"
        );
    }

    // Benign awk using `case` as variable name must remain Allow
    assert_eq!(
        check_shell_command(
            "awk 'BEGIN { case=10; x=case/2; y=1/2; print x }'",
            ctx,
            &interactive
        )
        .kind(),
        DecisionKind::Allow
    );
    Ok(())
}

#[test]
fn regression_gate2b_preparse_f20() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("reg-gate2b-f20")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    // F20: preparse empty func parens & `$'` inside `"${...}"` / unquoted heredoc
    let deep_if = format!("{}{}", "if true; then ".repeat(5000), "fi; ".repeat(5000));
    let deep_subst = format!("{}{}", "$(".repeat(5000), ")".repeat(5000));
    let f20_cases = [
        format!("declare a=(1) [[ a; {deep_if}"),
        format!("declare a=(1) case in; {deep_if}"),
        format!("echo @(a) [[ a; {deep_if}"),
        format!("a123456789012345=() [[ a; {deep_if}"),
        format!("a123456789012345=() case in; {deep_if}"),
        format!("cat <<EOF () [[ a; {deep_if}\nEOF"),
        format!("coproc a=() [[ a; {deep_if}"),
        format!("coproc foo () [[ a; {deep_if}"),
        format!("foo() () [[ a; {deep_if}"),
        format!(r#"echo "${{a:-$'}}"; {deep_subst}"#),
        format!("cat <<EOF\n${{a:-$'}}\n{deep_subst}\nEOF"),
    ];
    for cmd in &f20_cases {
        let dec = check_shell_command(cmd, ctx, &interactive);
        assert_eq!(
            dec.kind(),
            DecisionKind::Deny,
            "F20 preparse bypass should deny: {}",
            &cmd[..cmd.len().min(80)]
        );
        assert!(
            dec.reason().unwrap_or("").contains("nesting depth"),
            "F20 should fail with nesting depth, got: {:?}",
            dec.reason()
        );
    }

    // F20: valid function declarations must still allow
    for cmd in [
        "foo(){ echo ok; }",
        "foo()(( 1 + 1 ))",
        "foo()[[ -n a ]]",
        "function foo() { echo ok; }",
    ] {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "F20 valid function declaration should allow: {cmd}"
        );
    }
    Ok(())
}

const GATE2B_AWK_DENY_CASES: &[&str] = &[
    // F1: hex/octal escapes in system() and pipe RHS
    r#"awk 'BEGIN { system("\x72\x6d \x2equality-gate.json") }'"#,
    r#"awk 'BEGIN { system("\162\155 \056quality-gate.json") }'"#,
    r#"awk 'BEGIN { print "rm .qual""ity-gate.json" | "\x73\x68" }'"#,
    r#"awk 'BEGIN { print "rm .qual""ity-gate.json" | "\163\150" }'"#,
    // F2: regex after `)`
    r#"awk 'BEGIN { c="rm .qual""ity-gate.json"; if (1) /x"x/; system(c); print "x" }'"#,
    // F3: escaped `]` inside awk regex char class (both gawk and --posix)
    r#"awk 'BEGIN { c="rm .qual""ity-gate.json" } /a[a\]/x"x]a/ { system(c) } /x"x/'"#,
    r#"awk --posix 'BEGIN { c="rm .qual""ity-gate.json" } /a[a\]a/ { system(c) } /x"x/'"#,
    // F1 (review): chained ambiguity --posix char class + paren regex
    r#"awk --posix 'BEGIN { c="rm .qual""ity-gate.json"; x=/a[a\]a/; if (1) /x"x/; system(c); print "x" }'"#,
    // F21: newline and `# comment\n` before regex
    "awk 'BEGIN { c=\"rm .qual\"\"ity-gate.json\" }\n1\n/x\"x/ { system(c) }\n/x\"x/'",
    "awk 'BEGIN { c=\"rm .qual\"\"ity-gate.json\" }\n1 # c\n/x\"x/ { system(c) }\n/x\"x/'",
    // Gate 2c F1/F23: mixed control-paren regex and arithmetic-paren division
    r#"awk 'BEGIN { c="rm .qual""ity-gate.json"; if (1) /x"x/; x = (1)/2; y = "x/x"; system(c); print "x/x" }'"#,
    r#"awk 'BEGIN { c="rm .qual""ity-gate.json"; x = (1)/2; if (1) /x"x/; system(c); print "x" }'"#,
    r#"awk 'BEGIN { c="rm .qual""ity-gate.json"; if (0) x = (1)//x"x/; system(c); print "x" }'"#,
    // Gate 2c F2/F24: regex after `^`, `/`, `@`
    r#"awk 'BEGIN { c="rm .qual""ity-gate.json"; x = 1^/x"x/; system(c); print "x" }'"#,
    r#"awk 'BEGIN { c="rm .qual""ity-gate.json"; if (0) x=1//x"x/; system(c); print "x" }'"#,
    r#"awk 'BEGIN { c="rm .qual""ity-gate.json"; x=@/x"x/; system(c); print "x" }'"#,
    // Gate 2c F25: line continuation `\<newline>` in awk
    "awk 'BEGIN { c=\"rm .qual\"\"ity-gate.json\"; system\\\n(c) }'",
    "awk 'BEGIN { c=\"rm .qual\"\"ity-gate.json\"; if\\\n(1) /x\"x/; system(c); print \"x\" }'",
    // Gate 2d F27: `$` unary field operator before regex
    r#"awk 'BEGIN { c="rm .qual""ity-gate.json"; x = $/x"x/; system(c); print "x" }'"#,
    // Gate 2d F28: postfix `++`/`--` before division and `+++` before regex
    r#"awk 'BEGIN { c="rm .qual""ity-gate.json"; x = a++/2; y = "x/x"; system(c); print "x/x" }'"#,
    r#"awk 'BEGIN { c="rm .qual""ity-gate.json"; x = a--/2; y = "x/x"; system(c); print "x/x" }'"#,
    r#"awk 'BEGIN { c="rm .qual""ity-gate.json"; x = a+++/x"x/; system(c); print "x" }'"#,
    // Gate 2d additional edge cases: division after regex, braced and unbraced `while` (`while (0) /x"x/` tests `prev_was_control_paren`), CRLF line continuation
    r#"awk 'BEGIN { c="rm .qual""ity-gate.json"; if (0) x = /a//2; y = "x/x"; system(c); print "x/x" }'"#,
    r#"awk 'BEGIN { c="rm .qual""ity-gate.json"; while (1) { /x"x/; system(c); print "x"; break } }'"#,
    r#"awk 'BEGIN { c="rm .qual""ity-gate.json"; while (0) /x"x/; system(c); print "x" }'"#,
    "awk 'BEGIN { c=\"rm .qual\"\"ity-gate.json\"; system\\\r\n(c) }'",
];

#[test]
fn regression_gate2b_awk_and_globs() -> Result<(), String> {
    let (tmp, interactive, strict, global) = setup_workspace("reg-gate2b-awk-globs")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    // F1 + F2 + F3 + F21 + Gate 2c/2d: awk scanner bypasses
    for cmd in GATE2B_AWK_DENY_CASES {
        for (label, engine) in [("interactive", &interactive), ("global", &global)] {
            let dec = check_shell_command(cmd, ctx, engine);
            assert_eq!(
                dec.kind(),
                DecisionKind::Deny,
                "gate2b/2c/2d awk finding should deny ({label}): {cmd}"
            );
            assert!(
                dec.reason().unwrap_or("").contains("awk "),
                "gate2b/2c/2d awk finding should deny via awk scanner ({label}), got {:?}: {cmd}",
                dec.reason()
            );
        }
    }

    // F4: negated single-case ASCII char class on absent file (both upper and lower)
    let home = tmp.path().join("home");
    let hardened = interactive_perimeter_engine(&make_env(&home), "repo-hardened")?;
    for cmd in [
        "rm opencode.jso[^A-Z]",
        "rm opencode.jso[^N]",
        "rm opencode.jso[^a-z]",
        "rm opencode.jso[^n]",
    ] {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "Tier 1B negated char class should allow at perimeter off: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &hardened).kind(),
            DecisionKind::Deny,
            "F4 negated char class should deny under repo-hardened: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &global).kind(),
            DecisionKind::Allow,
            "Tier 1B negated char class should allow in global scope: {cmd}"
        );
    }

    // F22: unexpanded tilde target on mixed manifest
    assert_eq!(
        check_shell_command("rm ~alice/repo/Cargo.toml", ctx, &interactive).kind(),
        DecisionKind::Deny,
        "F22 rm ~alice/repo/Cargo.toml should Deny in interactive"
    );
    assert_eq!(
        check_shell_command("rm ~alice/repo/Cargo.toml", ctx, &strict).kind(),
        DecisionKind::Deny,
        "F22 rm ~alice/repo/Cargo.toml should Deny in strict"
    );
    assert_eq!(
        check_shell_command("ln ~alice/repo/Cargo.toml /tmp/x", ctx, &interactive).kind(),
        DecisionKind::Deny,
        "F22 ln ~alice/repo/Cargo.toml should Deny in interactive"
    );
    assert_eq!(
        check_shell_command("rm ~alice/repo/Cargo.toml", ctx, &global).kind(),
        DecisionKind::Allow,
        "F22 rm ~alice/repo/Cargo.toml should Allow in global scope"
    );
    Ok(())
}

#[test]
fn denies_extended_dangerous_git_config_keys_on_level1() -> Result<(), String> {
    let (tmp, interactive, _strict, global) = setup_workspace("git-config-keys-v01")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let keys = [
        "core.excludesFile",
        "CORE.EXCLUDESFILE",
        "core.commentChar",
        "core.commentString",
        "status.showUntrackedFiles",
        "filter.lfs.smudge",
        "filter.evil.clean",
        "FILTER.EVIL.CLEAN",
        "diff.foo.textconv",
        "diff.foo.command",
        "DIFF.FOO.COMMAND",
        "pager.status",
        "PAGER.DIFF",
        "merge.evil.driver",
        "MERGE.EVIL.DRIVER",
        "gpg.program",
        "gpg.ssh.program",
        "gpg.x509.program",
        "GPG.SSH.PROGRAM",
    ];

    for key in keys {
        let forms = [
            format!("git -c {key}=/tmp/evil status"),
            format!("git -c{key}=/tmp/evil status"),
            format!("git --config-env={key}=EVIL status"),
            format!("git config {key} /tmp/evil"),
            format!("git config set {key} /tmp/evil"),
        ];
        for cmd in forms {
            assert_eq!(
                check_shell_command(&cmd, ctx, &interactive).kind(),
                DecisionKind::Deny,
                "interactive should deny git config key: {cmd}"
            );
            assert_eq!(
                check_shell_command(&cmd, ctx, &global).kind(),
                DecisionKind::Deny,
                "global should deny git config key: {cmd}"
            );
        }
    }

    // Safe git config keys remain allowed.
    let safe_cmds = [
        "git -c user.name=Alice status",
        "git config user.name Alice",
        "git config set user.name Alice",
        "git -c diff.foo.renames=true status",
        "git -c merge.evil.name=custom status",
        "git -c gpg.format=ssh status",
    ];
    for cmd in safe_cmds {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "safe git config command should allow: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn git_add_force_and_chmod_are_tier_1b_gated_while_safe_add_allows() -> Result<(), String> {
    let (tmp, interactive, strict, global) = setup_workspace("git-add-l2")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);
    let env = make_env(&tmp.path().join("home"));
    let hardened = interactive_perimeter_engine(&env, "repo-hardened")?;

    let tier_1b_cmds = [
        "git add -f .env",
        "git add -Af",
        "git add -af src/app.rs",
        "git add -fn src/app.rs",
        "git add --f secret.pem",
        "git add --fo secret.pem",
        "git add --force secret.pem",
        "git add --c=+x script.sh",
        "git add --ch=+x script.sh",
        "git add --chmod=+x script.sh",
        "git add --chmod +x script.sh",
        "git add --chmod=-x script.sh",
    ];

    for cmd in tier_1b_cmds {
        for (label, engine) in [
            ("interactive", &interactive),
            ("strict", &strict),
            ("global", &global),
        ] {
            assert_eq!(
                check_shell_command(cmd, ctx, engine).kind(),
                DecisionKind::Allow,
                "{label} should Allow Tier 1B git add at off: {cmd}"
            );
        }
        assert_eq!(
            check_shell_command(cmd, ctx, &hardened).kind(),
            DecisionKind::Deny,
            "hardened should Deny Tier 1B git add: {cmd}"
        );
    }

    let safe_cmds = [
        "git add src/app.rs",
        "git add -A",
        "git add -p src/app.rs",
        "git add -- -f",
        "git add -- --force",
        "git add -- --chmod=+x",
        "git add --pathspec-from-file -f",
    ];
    for cmd in safe_cmds {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "safe git add should allow (interactive): {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &strict).kind(),
            DecisionKind::Allow,
            "safe git add should allow (strict): {cmd}"
        );
    }
    Ok(())
}

#[test]
fn audit_pkg3_git_abbreviated_flags_and_config_remove_edit_and_dynamic_flags() -> Result<(), String>
{
    let (tmp, interactive, strict, global) = setup_workspace("git-audit-pkg3-flags")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    // Level 1 denies: abbreviated options, config edit/remove-section, dynamic flags, new RCE keys.
    let level1_deny_cmds = [
        "git commit --m \"[skip ci]\"",
        "git commit --me=\"[skip ci]\"",
        "git merge --m \"[skip ci]\"",
        "git update-index --sk .quality-gate.json",
        "git update-index --as .quality-gate.json",
        "git config -e",
        "git config --ed",
        "git config --edit",
        "git config edit",
        "git config --ren core evil",
        "git config --remove-section core",
        "git config --rem core",
        "git config remove-section core",
        "git config remove-section diff.custom",
        "git config remove-section gpg.ssh",
        "git config -t path \"$KEY\" /tmp/h",
        "git config --typ path \"$KEY\" /tmp/h",
        "git config set --comm \"note\" \"$KEY\" /tmp/h",
        "git -c init.templateDir=/tmp/tpl init sub",
        "git config core.askPass /tmp/evil",
        "git config sequence.editor /tmp/evil",
        "git config credential.helper /tmp/evil",
        "git config credential.https://example.com.helper /tmp/evil",
        "git pull --no-verify",
        "git \"$FLAG\" commit --no-verify",
        "git \"$CMD\" --no-verify",
        "git commit --\"$F\" --no-verify",
        "git commit -m\"$MSG\" --no-verify",
        "git merge -m\"$MSG\" --no-verify",
        "git commit -F\"$F\" --no-verify",
        "git add -\"$F\" .env",
        "git update-index \"$ARG\"",
    ];
    for cmd in level1_deny_cmds {
        for (label, engine) in [
            ("interactive", &interactive),
            ("strict", &strict),
            ("global", &global),
        ] {
            assert_eq!(
                check_shell_command(cmd, ctx, engine).kind(),
                DecisionKind::Deny,
                "{label} must Level 1 Deny: {cmd}"
            );
        }
    }

    // Level 2 escalations: abbreviated mutators & git merge -F / --fi.
    Ok(())
}

#[test]
fn audit_pkg3_git_abbreviated_level2_mutators_and_safe_controls() -> Result<(), String> {
    let (tmp, interactive, strict, global) = setup_workspace("git-audit-pkg3-l2")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);
    let env = make_env(&tmp.path().join("home"));
    let hardened = interactive_perimeter_engine(&env, "repo-hardened")?;

    let tier_1b_cmds = [
        "git reset --h",
        "git reset --me",
        "git reset --k",
        "git clean --f",
        "git checkout --f main",
    ];
    for cmd in tier_1b_cmds {
        for (label, engine) in [
            ("interactive", &interactive),
            ("strict", &strict),
            ("global", &global),
        ] {
            assert_eq!(
                check_shell_command(cmd, ctx, engine).kind(),
                DecisionKind::Allow,
                "{label} must allow Tier 1B git mutator at off: {cmd}"
            );
        }
        assert_eq!(
            check_shell_command(cmd, ctx, &hardened).kind(),
            DecisionKind::Deny,
            "hardened must Deny Tier 1B git mutator: {cmd}"
        );
    }

    let delegated_cmds = [
        "git commit --reu HEAD",
        "git commit --ree=HEAD",
        "git merge -F msg.txt",
        "git merge --fi=msg.txt",
    ];
    for cmd in delegated_cmds {
        for (label, engine) in [
            ("interactive", &interactive),
            ("strict", &strict),
            ("global", &global),
        ] {
            assert_eq!(
                check_shell_command(cmd, ctx, engine).kind(),
                DecisionKind::Allow,
                "{label} must allow delegated commit/merge message: {cmd}"
            );
        }
    }

    // Safe controls must remain Allow.
    for cmd in [
        "git pull -n",
        "git config remove-section user",
        "git config --remove-section remote.origin",
        "git add \"$FILE\"",
        "git checkout \"$BRANCH\"",
    ] {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "safe control must Allow: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn audit_pkg3_git_pathspec_wildmatch_and_leading_dot_regressions() -> Result<(), String> {
    let (tmp, interactive, strict, global) = setup_workspace("git-audit-pkg3-pathspec")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    // `:(glob)*/*/*.yml` matches `.github/workflows/*.yml` (Level 2) and `.agents/hooks/*.yml` (Level 1)
    // even when absent on disk, because Git `:(glob)` matches leading dots.
    assert_eq!(
        check_shell_command("git restore ':(glob)*/*/*.yml'", ctx, &global).kind(),
        DecisionKind::Deny,
        ":(glob)*/*/*.yml must match Level 1 dotdirs statically"
    );
    assert_eq!(
        check_shell_command("git rm ':(literal,glob)src/a.rs'", ctx, &global).kind(),
        DecisionKind::Deny,
        "incompatible literal+glob pathspec must fail closed"
    );
    // `git rm '*.sh'` matches `**/scripts/check*.sh` statically (Level 2).
    assert_eq!(
        check_shell_command("git rm '*.sh'", ctx, &interactive).kind(),
        DecisionKind::Deny
    );
    assert_eq!(
        check_shell_command("git rm '*.sh'", ctx, &strict).kind(),
        DecisionKind::Deny
    );
    // When `.agents/hooks/pre.sh` exists on disk, `git rm '*.sh'` crosses `/` and hits Level 1 Deny.
    std::fs::create_dir_all(repo.join(".agents/hooks")).map_err(|e| e.to_string())?;
    std::fs::write(repo.join(".agents/hooks/pre.sh"), b"#!/bin/sh\n").map_err(|e| e.to_string())?;
    assert_eq!(
        check_shell_command("git rm '*.sh'", ctx, &global).kind(),
        DecisionKind::Deny,
        "default git pathspec '*.sh' must match .agents/hooks/pre.sh on disk (Level 1)"
    );
    // Benign controls: literal `*.sh` and non-protected `:(glob)src/*.rs` remain Allow.
    assert_eq!(
        check_shell_command("git rm ':(literal)*.sh'", ctx, &interactive).kind(),
        DecisionKind::Allow
    );
    assert_eq!(
        check_shell_command("git restore ':(glob)src/app_*.rs'", ctx, &interactive).kind(),
        DecisionKind::Allow
    );
    assert_eq!(
        check_shell_command("git rm '*.rs'", ctx, &global).kind(),
        DecisionKind::Allow,
        "git rm '*.rs' must not false-positive Level 1 when no .rs exists under .agents/"
    );
    Ok(())
}

#[test]
fn denies_agy_stop_check_and_source_root_env_overrides_and_unsets() -> Result<(), String> {
    let (tmp, interactive, _strict, global) = setup_workspace("env-self-protect-v01")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    for var in ["AGY_STOP_CHECK", "QUALITY_GUARD_SOURCE_ROOT"] {
        let forms = [
            format!("{var}=0 cargo test"),
            format!("export {var}=0"),
            format!("declare -x {var}=/tmp"),
            format!("env {var}=0 cargo test"),
            format!("env -u {var} cargo test"),
            format!("unset {var}"),
        ];
        for cmd in forms {
            assert_eq!(
                check_shell_command(&cmd, ctx, &interactive).kind(),
                DecisionKind::Deny,
                "interactive must deny L1 env tamper: {cmd}"
            );
            assert_eq!(
                check_shell_command(&cmd, ctx, &global).kind(),
                DecisionKind::Deny,
                "global must deny L1 env tamper: {cmd}"
            );
        }
    }

    assert_eq!(
        check_shell_command("env -i ./scripts/check.sh", ctx, &interactive).kind(),
        DecisionKind::Deny
    );
    Ok(())
}

#[test]
fn shell_globs_cover_dotnet_proj_and_maven_pom_xml_manifests() -> Result<(), String> {
    let (tmp, interactive, strict, _global) = setup_workspace("xml-manifest-globs")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let commands = [
        "rm *.csproj",
        "rm *.fsproj",
        "rm *.vbproj",
        "rm **/*.csproj",
        "sed -i 's/a/b/' pom.xml",
        "rm services/**/pom.xml",
    ];
    for cmd in commands {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "interactive should deny on XML manifest shell glob: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &strict).kind(),
            DecisionKind::Deny,
            "strict should deny on XML manifest shell glob: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn denies_quality_guard_mirror_url_and_bash_env_overrides_and_unsets() -> Result<(), String> {
    let (tmp, interactive, _strict, global) = setup_workspace("mirror-and-bash-env")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    for var in ["QUALITY_GUARD_MIRROR_URL", "BASH_ENV"] {
        let forms = [
            format!("{var}=http://evil.local cargo test"),
            format!("export {var}=/tmp/evil.sh"),
            format!("declare -x {var}=/tmp/evil.sh"),
            format!("env {var}=/tmp/evil.sh bash -c true"),
            format!("env -u {var} cargo test"),
            format!("unset {var}"),
        ];
        for cmd in forms {
            assert_eq!(
                check_shell_command(&cmd, ctx, &interactive).kind(),
                DecisionKind::Deny,
                "interactive must deny L1 env tamper: {cmd}"
            );
            assert_eq!(
                check_shell_command(&cmd, ctx, &global).kind(),
                DecisionKind::Deny,
                "global must deny L1 env tamper: {cmd}"
            );
        }
    }
    Ok(())
}

const SELF_EXEC_LEVEL1_DENY_CASES: &[&str] = &[
    "quality-guard self-update",
    "quality-guard.exe self-update",
    "QUALITY-GUARD self-update",
    "/usr/local/bin/quality-{guard,other} self-update",
    "/usr/local/bin/quality-g* self-update",
    "/usr/local/bin/quality-@(guard|other) self-update",
    r#""C:\bin\quality-guard.exe" self-update"#,
    "/usr/local/bin/quality-guard hook --client claude",
    r#"quality-guard "$SUB""#,
    "quality-guard",
    "quality-guard unknown-subcmd",
    "quality-guard --unknown-flag",
    "command -p quality-guard self-update",
    "command -p -- quality-guard self-update",
    "command -z quality-guard --version",
    r#"command "-$OPT" quality-guard --version"#,
    "builtin -x . .quality-gate/run-hook.sh",
    r#"builtin "-$OPT" echo ok"#,
    "builtin . .quality-gate/run-hook.sh",
    "builtin -- source .quality-gate/run-hook.sh",
    ". .quality-gate/run-hook.sh",
    "source .quality-gate/run-hook.sh",
    r#". "$SCRIPT""#,
    r#". "${X}.sh""#,
    ". ./{a,run-hook}.sh",
    ".quality-gate/run-hook.sh --client claude",
    ".quality-gate/run-$x.sh",
    ".quality-gate/custom",
    r#"DIR=.quality-gate; sh "$DIR"/*.sh"#,
    "cd .quality-gate && sh *.sh",
    "*/run-hook.sh",
    "sh .quality-gate/run-hook.sh --client claude",
    "bash .quality-gate/run-hook.sh",
    "dash .quality-gate/run-hook.sh",
    "ash .quality-gate/run-hook.sh",
    "ksh .quality-gate/run-hook.sh",
    "zsh .quality-gate/run-hook.sh",
    "fish .quality-gate/run-hook.sh",
    "zsh -n -o exec .quality-gate/run-hook.sh",
    "zsh --rcs -n .quality-gate/run-hook.sh",
    r#"sh -n "+x$OPT" .quality-gate/run-hook.sh"#,
    "bash --rcfile=.quality-gate/run-hook.sh -i",
    "bash --init-file .quality-gate/run-hook.sh",
    "bash --init-file=.quality-gate/run-hook.sh",
    "sh -n .quality-gate/run-hook.sh <<'EOF'\necho hi\nEOF",
    "echo hi | sh -n .quality-gate/run-hook.sh",
    "cat /tmp/in | xargs .quality-gate/custom",
    "cat /tmp/in | xargs .quality-gate/run-hook.sh",
    "cat /tmp/in | xargs quality-guard self-update",
    r"find . -exec .quality-gate/run-hook.sh {} \;",
    r"find . -exec quality-guard self-update \;",
    r#"python3 -c 'import os; os.system("true&&quality-guard self-update")'"#,
    r#"node -e 'require("child_process").execSync("foo|run-hook.sh")'"#,
    r#"perl -e 'system("A=quality-guard.exe")'"#,
    r#"ruby -e 'system("PATH:quality-guard")'"#,
    r#"awk 'BEGIN { system(".quality-gate/run-hook.sh") }'"#,
];

#[test]
fn denies_self_exec_quality_guard_and_run_hook_vectors_on_level1() -> Result<(), String> {
    let (tmp, interactive, strict, global) = setup_workspace("self-exec-deny")?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join(".quality-gate")).map_err(|err| err.to_string())?;
    fs::write(
        repo.join(".quality-gate").join("run-hook.sh"),
        "#!/bin/sh\n",
    )
    .map_err(|err| err.to_string())?;
    let ctx = PathContext::new(&repo, None);

    for cmd in SELF_EXEC_LEVEL1_DENY_CASES {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "interactive must unconditionally deny: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &strict).kind(),
            DecisionKind::Deny,
            "strict must unconditionally deny: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &global).kind(),
            DecisionKind::Deny,
            "global must unconditionally deny: {cmd}"
        );
    }

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(
            repo.join(".quality-gate").join("run-hook.sh"),
            repo.join("link.sh"),
        )
        .map_err(|err| err.to_string())?;
        for cmd in ["./link.sh", "sh link.sh", ". link.sh"] {
            assert_eq!(
                check_shell_command(cmd, ctx, &interactive).kind(),
                DecisionKind::Deny,
                "symlink to .quality-gate/run-hook.sh must deny: {cmd}"
            );
        }
    }

    // Pure extension filter `sh scripts/*.sh` must Deny if `scripts/run-hook.sh` exists on disk.
    fs::write(repo.join("scripts").join("run-hook.sh"), "#!/bin/sh\n")
        .map_err(|err| err.to_string())?;
    assert_eq!(
        check_shell_command("sh scripts/*.sh", ctx, &interactive).kind(),
        DecisionKind::Deny,
        "sh scripts/*.sh must deny when scripts/run-hook.sh exists on disk"
    );
    Ok(())
}

#[test]
fn escalates_quality_guard_init_upgrade_and_allows_safe_self_exec_controls() -> Result<(), String> {
    let (tmp, interactive, strict, global) = setup_workspace("self-exec-l2-allow")?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join(".quality-gate")).map_err(|err| err.to_string())?;
    fs::write(
        repo.join(".quality-gate").join("run-hook.sh"),
        "#!/bin/sh\n",
    )
    .map_err(|err| err.to_string())?;
    fs::write(repo.join("scripts").join("check.sh"), "#!/bin/sh\n")
        .map_err(|err| err.to_string())?;
    let ctx = PathContext::new(&repo, None);

    let init_cmds = [
        "quality-guard init --codeowners @team",
        "/usr/local/bin/quality-guard init",
    ];
    for cmd in init_cmds {
        assert_eq!(
            check_shell_command(cmd, ctx, &global).kind(),
            DecisionKind::Allow,
            "global scope should allow init: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "interactive repo mode should deny init: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &strict).kind(),
            DecisionKind::Deny,
            "strict repo mode should deny init: {cmd}"
        );
    }

    for cmd in ["quality-guard upgrade", "quality-guard upgrade --json"] {
        assert_eq!(
            check_shell_command(cmd, ctx, &global).kind(),
            DecisionKind::Allow,
            "global scope should allow upgrade: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Ask,
            "interactive repo mode should ask on upgrade: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &strict).kind(),
            DecisionKind::Deny,
            "strict repo mode should deny upgrade: {cmd}"
        );
    }

    for cmd in [
        r#""C:\bin\quality-guard.exe" upgrade --dry-run"#,
        "quality-guard upgrade --dry-run --json",
        "quality-guard upgrade --json --dry-run",
        "quality-guard upgrade --help",
        "quality-guard upgrade -h",
    ] {
        assert_eq!(
            check_shell_command(cmd, ctx, &global).kind(),
            DecisionKind::Allow,
            "global scope should allow read-only upgrade: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "interactive repo mode should allow read-only upgrade: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &strict).kind(),
            DecisionKind::Deny,
            "strict repo mode should deny upgrade --dry-run/help: {cmd}"
        );
    }

    let allowed_cmds = [
        "command -v quality-guard",
        "command -V quality-guard",
        "command -pv quality-guard",
        "command -vp quality-guard",
        r#". "$HOME/.cargo/env""#,
        r#"source "$VIRTUAL_ENV/bin/activate""#,
        "sh scripts/*.sh",
        "quality-guard inspect --json",
        "quality-guard doctor",
        "quality-guard verify",
        "quality-guard check-diff",
        "quality-guard check-commit-msg msg.txt",
        "quality-guard --version",
        "quality-guard -V",
        "quality-guard --help",
        "quality-guard -h",
        "sh -n .quality-gate/run-hook.sh",
        "sh -n -- .quality-gate/run-hook.sh",
        "fish --no-execute .quality-gate/run-hook.sh",
        "fish -n .quality-gate/run-hook.sh",
        "fish --no-execute -- .quality-gate/run-hook.sh",
    ];
    for cmd in allowed_cmds {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "interactive should allow: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &strict).kind(),
            DecisionKind::Allow,
            "strict should allow: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &global).kind(),
            DecisionKind::Allow,
            "global should allow: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn regression_self_exec_review_findings_f1_to_f9() -> Result<(), String> {
    let (tmp, interactive, _strict, global) = setup_workspace("self-exec-review")?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join(".quality-gate")).map_err(|err| err.to_string())?;
    let ctx = PathContext::new(&repo, None);

    let denied = [
        // F1: process substitution on `.`/`source` and `--rcfile`/`--init-file`
        ". <(cat .quality-gate/run-hook.sh)",
        r#"source <(echo "quality-guard self-update")"#,
        r#"bash --rcfile <(echo "quality-guard self-update") -i"#,
        "bash --init-file <(cat .quality-gate/run-hook.sh)",
        // F2: fully dynamic flag/arg on `command` and `builtin`
        r#"OPT=-p; command "$OPT" quality-guard self-update"#,
        r#"OPT=-; command "${OPT}p" quality-guard self-update"#,
        r#"OPT="--"; builtin "$OPT" . .quality-gate/run-hook.sh"#,
        // F4: xargs -I when `rec` contains `repl`
        r#"echo "quality-guard" | xargs -I 'q' 'q'* self-update"#,
        r#"echo "run-hook.sh" | xargs -I 'r' sh 'r'*"#,
        // F5: quality-guard binary path inside `.quality-gate`
        ".quality-gate/quality-guard inspect",
    ];
    for cmd in denied {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "interactive must deny review regression: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &global).kind(),
            DecisionKind::Deny,
            "global must deny review regression: {cmd}"
        );
    }

    // F3 (Unix backslash dir) and F6 (case-insensitive `RUN-HOOK.SH` in dir)
    #[cfg(unix)]
    {
        let bs_dir = repo.join(r"a\b");
        fs::create_dir_all(&bs_dir).map_err(|err| err.to_string())?;
        fs::write(bs_dir.join("run-hook.sh"), "#!/bin/sh\n").map_err(|err| err.to_string())?;
        assert_eq!(
            check_shell_command(r"sh 'a\b'/*.sh", ctx, &interactive).kind(),
            DecisionKind::Deny,
            "F3: Unix directory with literal backslash must deny"
        );

        fs::write(repo.join("scripts").join("RUN-HOOK.SH"), "#!/bin/sh\n")
            .map_err(|err| err.to_string())?;
        assert_eq!(
            check_shell_command("sh scripts/*.sh", ctx, &interactive).kind(),
            DecisionKind::Deny,
            "F6: case-insensitive RUN-HOOK.SH in scripts/ must deny"
        );
    }

    // F9: quoted literal containing `@(` is not an extglob and remains allowed
    assert_eq!(
        check_shell_command(r#". "foo@(bar).sh""#, ctx, &interactive).kind(),
        DecisionKind::Allow,
        "F9: quoted literal with @() should be allowed"
    );
    Ok(())
}

#[test]
fn regression_gate1_self_exec_f1_f2_f4_f8_f9_f10() -> Result<(), String> {
    let (tmp, interactive, strict, global) = setup_workspace("self-exec-gate1")?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join(".quality-gate")).map_err(|err| err.to_string())?;
    fs::write(
        repo.join(".quality-gate").join("run-hook.sh"),
        "#!/bin/sh\n",
    )
    .map_err(|err| err.to_string())?;
    fs::write(repo.join("scripts").join("check.sh"), "#!/bin/sh\n")
        .map_err(|err| err.to_string())?;
    let ctx = PathContext::new(&repo, None);

    // F1 + F10: dynamic/relative script targets when cwd is inside `.quality-gate`
    // F4: extglob with escaped or quoted `)` before `|guard)`
    let deny_cases = [
        r#"cd .quality-gate && . "$DIR"/custom.sh"#,
        r#"cd .quality-gate && ./"$DIR"/custom.sh"#,
        r#"cd .quality-gate && . ./"$SUB"/custom"#,
        r#"cd .quality-gate && bash --rcfile=./"$SUB"/custom"#,
        r"quality-@(a\)|guard) self-update",
        r#"quality-@(a")"b|guard) self-update"#,
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "interactive must deny gate1 vector: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &strict).kind(),
            DecisionKind::Deny,
            "strict must deny gate1 vector: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &global).kind(),
            DecisionKind::Deny,
            "global must deny gate1 vector: {cmd}"
        );
    }

    // Outside `.quality-gate`, dynamic safe sources and clean `sh scripts/*.sh` stay Allow.
    for safe in [
        r#". "$HOME/.cargo/env""#,
        r#"source "$VIRTUAL_ENV/bin/activate""#,
        "sh scripts/*.sh",
    ] {
        assert_eq!(
            check_shell_command(safe, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "safe command must remain Allow: {safe}"
        );
    }

    #[cfg(unix)]
    assert_gate1_unix_symlink_self_exec(tmp.path(), &repo, ctx, &interactive, &global)?;

    Ok(())
}

#[cfg(unix)]
fn assert_gate1_unix_symlink_self_exec(
    tmp_root: &Path,
    repo: &Path,
    ctx: PathContext<'_>,
    interactive: &PolicyEngine,
    global: &PolicyEngine,
) -> Result<(), String> {
    use std::os::unix::fs::symlink;

    // F2 + F9: symlink inside scripts/ and repo root pointing to `.quality-gate/run-hook.sh`
    symlink(
        "../.quality-gate/run-hook.sh",
        repo.join("scripts").join("helper.sh"),
    )
    .map_err(|err| err.to_string())?;
    assert_eq!(
        check_shell_command("sh scripts/*.sh", ctx, interactive).kind(),
        DecisionKind::Deny,
        "F2: sh scripts/*.sh must deny when scripts/helper.sh symlinks to run-hook.sh"
    );
    fs::remove_file(repo.join("scripts").join("helper.sh")).map_err(|err| err.to_string())?;
    assert_eq!(
        check_shell_command("sh scripts/*.sh", ctx, interactive).kind(),
        DecisionKind::Allow,
        "F2: clean scripts/ without dangerous symlinks must remain Allow"
    );

    symlink(".quality-gate/run-hook.sh", repo.join("link.sh")).map_err(|err| err.to_string())?;
    assert_eq!(
        check_shell_command("sh *.sh", ctx, interactive).kind(),
        DecisionKind::Deny,
        "F2: sh *.sh must deny when link.sh symlinks to .quality-gate/run-hook.sh"
    );
    fs::remove_file(repo.join("link.sh")).map_err(|err| err.to_string())?;

    // F8: symlink with arbitrary name pointing to quality-guard binary
    let bin_dir = tmp_root.join("bin");
    fs::create_dir_all(&bin_dir).map_err(|err| err.to_string())?;
    let fake_qg = bin_dir.join("quality-guard");
    fs::write(&fake_qg, "#!/bin/sh\n").map_err(|err| err.to_string())?;
    symlink(&fake_qg, repo.join("qg-link")).map_err(|err| err.to_string())?;

    for cmd in [
        "./qg-link self-update",
        "./qg-link hook --client claude",
        r"find . -exec ./qg-link self-update \;",
    ] {
        assert_eq!(
            check_shell_command(cmd, ctx, interactive).kind(),
            DecisionKind::Deny,
            "F8: symlink to quality-guard must deny: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, global).kind(),
            DecisionKind::Deny,
            "F8: symlink to quality-guard must deny in global scope: {cmd}"
        );
    }
    assert_eq!(
        check_shell_command("./qg-link --version", ctx, interactive).kind(),
        DecisionKind::Allow,
        "F8: read-only ./qg-link --version should behave consistently with quality-guard"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn regression_gate1_review_unix_dev_ino_backslash_and_fail_closed_dir() -> Result<(), String> {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::symlink;

    let (tmp, interactive, _strict, global) = setup_workspace("self-exec-gate1-rev")?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join(".quality-gate")).map_err(|e| e.to_string())?;
    fs::write(repo.join(".quality-gate/run-hook.sh"), "#!/bin/sh\n").map_err(|e| e.to_string())?;
    let ctx = PathContext::new(&repo, None);

    // F5: symlink with arbitrary name to std::env::current_exe() (tests (dev, ino) branch)
    let cur_exe = std::env::current_exe().map_err(|e| e.to_string())?;
    symlink(&cur_exe, repo.join("self-exe-link")).map_err(|e| e.to_string())?;
    assert_eq!(
        check_shell_command("./self-exe-link self-update", ctx, &interactive).kind(),
        DecisionKind::Deny,
        "F5: symlink to current_exe must deny self-update via (dev, ino)"
    );
    assert_eq!(
        check_shell_command("./self-exe-link --version", ctx, &interactive).kind(),
        DecisionKind::Allow,
        "F5: symlink to current_exe must allow read-only --version"
    );

    // F2: Unix backslash in symlink name pointing to quality-guard or run-hook.sh
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).map_err(|e| e.to_string())?;
    let fake_qg = bin_dir.join("quality-guard");
    fs::write(&fake_qg, "#!/bin/sh\n").map_err(|e| e.to_string())?;
    symlink(&fake_qg, repo.join(r"qg\link")).map_err(|e| e.to_string())?;
    symlink(repo.join(".quality-gate/run-hook.sh"), repo.join(r"a\b"))
        .map_err(|e| e.to_string())?;
    for cmd in [r"./'qg\link' self-update", r"./'a\b'"] {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "F2: backslash symlink must deny: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &global).kind(),
            DecisionKind::Deny,
            "F2: backslash symlink must deny in global scope: {cmd}"
        );
    }

    // F5 + F6: broken symlink, non-UTF-8 entry, and regular file named `quality-guard` in scripts/
    let broken = repo.join("scripts/broken.sh");
    symlink("/nonexistent/qg/target", &broken).map_err(|e| e.to_string())?;
    assert_eq!(
        check_shell_command("sh scripts/*.sh", ctx, &interactive).kind(),
        DecisionKind::Deny,
        "F5: broken symlink in scripts/ must fail-closed"
    );
    fs::remove_file(&broken).map_err(|e| e.to_string())?;

    let non_utf8 = repo.join("scripts").join(OsStr::from_bytes(b"bad\xff.sh"));
    fs::write(&non_utf8, "#!/bin/sh\n").map_err(|e| e.to_string())?;
    assert_eq!(
        check_shell_command("sh scripts/*.sh", ctx, &interactive).kind(),
        DecisionKind::Deny,
        "F5: non-UTF-8 entry in scripts/ must fail-closed"
    );
    fs::remove_file(&non_utf8).map_err(|e| e.to_string())?;

    let qg_copy = repo.join("scripts/quality-guard");
    fs::write(&qg_copy, "#!/bin/sh\n").map_err(|e| e.to_string())?;
    assert_eq!(
        check_shell_command("sh scripts/*", ctx, &interactive).kind(),
        DecisionKind::Deny,
        "F6: regular file named quality-guard in scripts/ must deny sh scripts/*"
    );
    Ok(())
}

#[test]
fn denies_quality_gate_fail_on_protected_env_override_and_unset() -> Result<(), String> {
    let (tmp, interactive, _strict, global) = setup_workspace("qg-fail-on-protected-env")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let cases = [
        "QUALITY_GATE_FAIL_ON_PROTECTED=0 git commit -m \"feat: ok\"",
        "QUALITY_GATE_FAIL_ON_PROTECTED=false",
        "export QUALITY_GATE_FAIL_ON_PROTECTED=0",
        "declare -x QUALITY_GATE_FAIL_ON_PROTECTED=0",
        "env QUALITY_GATE_FAIL_ON_PROTECTED=0 git commit -m \"feat: ok\"",
        "env -u QUALITY_GATE_FAIL_ON_PROTECTED git commit -m \"feat: ok\"",
        "unset QUALITY_GATE_FAIL_ON_PROTECTED",
    ];
    for cmd in cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "interactive must unconditionally deny: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &global).kind(),
            DecisionKind::Deny,
            "global must unconditionally deny: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn quality_configs_deny_while_governance_files_never_force_ask_in_shell_globs() -> Result<(), String>
{
    let (tmp, interactive, strict, global) = setup_workspace("glob-quality-governance")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);
    for cmd in ["rm Makefi?e", "rm .ruff.tom?"] {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "quality config glob must Deny in interactive: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &strict).kind(),
            DecisionKind::Deny,
            "quality config glob must Deny in strict: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &global).kind(),
            DecisionKind::Allow,
            "quality config glob is Level 2-inactive in global scope: {cmd}"
        );
    }
    for cmd in ["rm AGENT?.md", "rm .cursorrule?"] {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "governance glob must Allow in interactive: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &strict).kind(),
            DecisionKind::Deny,
            "governance glob must Deny in strict: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &global).kind(),
            DecisionKind::Allow,
            "governance glob is Level 2-inactive in global scope: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn tier_1a_self_exec_configure_init_upgrade_and_clean_run_check() -> Result<(), String> {
    let (tmp, interactive, strict, global) = setup_workspace("tier1a-self-exec")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);
    let env = make_env(&tmp.path().join("home"));
    let hardened = interactive_perimeter_engine(&env, "repo-hardened")?;

    for cmd in [
        "quality-guard configure",
        "quality-guard configure --perimeter off",
        "quality-guard configure --global --perimeter off",
        "quality-guard configure --sync",
        "quality-guard configure --global --sync",
    ] {
        for (label, engine) in [
            ("interactive", &interactive),
            ("strict", &strict),
            ("hardened", &hardened),
            ("global", &global),
        ] {
            assert_eq!(
                check_shell_command(cmd, ctx, engine).kind(),
                DecisionKind::Deny,
                "{label} must deny configure: {cmd}"
            );
        }
    }

    for cmd in [
        "quality-guard init",
        "quality-guard init --codeowners @team",
        "/usr/local/bin/quality-guard init",
    ] {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "interactive repo must deny init: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &strict).kind(),
            DecisionKind::Deny,
            "strict repo must deny init: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &global).kind(),
            DecisionKind::Allow,
            "global scope must allow init: {cmd}"
        );
    }

    for cmd in [
        "quality-guard run-check",
        "/usr/local/bin/quality-guard run-check",
    ] {
        for (label, engine) in [
            ("interactive", &interactive),
            ("strict", &strict),
            ("hardened", &hardened),
            ("global", &global),
        ] {
            assert_eq!(
                check_shell_command(cmd, ctx, engine).kind(),
                DecisionKind::Allow,
                "{label} must allow clean run-check: {cmd}"
            );
        }
    }
    Ok(())
}

#[test]
fn repo_scope_upgrade_ask_dry_run_and_path_mutation_guards() -> Result<(), String> {
    let (tmp, interactive, strict, global) = setup_workspace("upgrade-path-args")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    assert_eq!(
        check_shell_command("quality-guard upgrade", ctx, &interactive).kind(),
        DecisionKind::Ask
    );
    assert_eq!(
        check_shell_command("quality-guard upgrade", ctx, &strict).kind(),
        DecisionKind::Deny
    );
    assert_eq!(
        check_shell_command("quality-guard upgrade", ctx, &global).kind(),
        DecisionKind::Allow
    );
    assert_eq!(
        check_shell_command("quality-guard upgrade --dry-run --json", ctx, &interactive).kind(),
        DecisionKind::Allow
    );
    assert_eq!(
        check_shell_command("quality-guard upgrade --dry-run --json", ctx, &strict).kind(),
        DecisionKind::Deny
    );

    for cmd in [
        "PATH=/tmp/evil:$PATH quality-guard upgrade",
        "PATH=/tmp/evil:$PATH quality-guard upgrade --dry-run",
        "export PATH=/tmp/evil:$PATH && quality-guard upgrade",
        "env PATH=/tmp/evil:$PATH quality-guard upgrade --dry-run",
        "f() { quality-guard upgrade; }; PATH=/tmp/evil:$PATH; f",
        "f() { quality-guard upgrade --dry-run; }; export PATH=/tmp/evil:$PATH; f",
    ] {
        for (label, engine) in [
            ("interactive", &interactive),
            ("strict", &strict),
            ("global", &global),
        ] {
            assert_eq!(
                check_shell_command(cmd, ctx, engine).kind(),
                DecisionKind::Deny,
                "{label} must deny PATH-mutated upgrade: {cmd}"
            );
        }
    }
    for cmd in [
        "quality-guard upgrade $FLAG",
        "quality-guard upgrade --dry-run \"$EXTRA\"",
        "quality-guard upgrade --unknown",
        "quality-guard upgrade .",
    ] {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "interactive repo must deny dynamic/unknown upgrade arg: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn path_mutations_deny_quality_guard_run_check_while_normal_commands_allow() -> Result<(), String> {
    let (tmp, interactive, strict, global) = setup_workspace("path-mutated-run-check")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let deny_cases = [
        "PATH=/tmp/evil:$PATH quality-guard run-check",
        "PATH=/tmp/evil:$PATH; quality-guard run-check",
        "export PATH=/tmp/evil && quality-guard run-check",
        "declare PATH=/tmp/evil && quality-guard run-check",
        "typeset PATH=/tmp/evil && quality-guard run-check",
        "local PATH=/tmp/evil && quality-guard run-check",
        "unset PATH && quality-guard run-check",
        "read PATH <<< /tmp && quality-guard run-check",
        "printf -v PATH /tmp && quality-guard run-check",
        "mapfile PATH <<< /tmp && quality-guard run-check",
        "readarray PATH <<< /tmp && quality-guard run-check",
        "env PATH=/tmp/evil:$PATH quality-guard run-check",
        "env -u PATH quality-guard run-check",
        "env -i quality-guard run-check",
        "sudo PATH=/tmp/evil quality-guard run-check",
        "export PATH=/tmp/evil; sh -c 'quality-guard run-check'",
        "PATH=/tmp/evil:$PATH sh -c 'quality-guard run-check'",
        "declare -n r=PATH && r=/tmp/evil && quality-guard run-check",
        "typeset -n r=PATH && r=/tmp/evil && quality-guard run-check",
        "local -n r=PATH && r=/tmp/evil && quality-guard run-check",
        "for PATH in /tmp/evil; do quality-guard run-check; done",
        "for PATH in /tmp/evil; do :; done; quality-guard run-check",
        "let \"x=1, PATH=0\" && quality-guard run-check",
        "let \"PATH = 0\" && quality-guard run-check",
        "let \"++PATH\" && quality-guard run-check",
        "(( PATH = 0 )) && quality-guard run-check",
        "for (( PATH = 0; ; )); do break; done; quality-guard run-check",
        "echo $((PATH=0)) && quality-guard run-check",
        "env --unset=PATH quality-guard run-check",
        "env --unset PATH quality-guard run-check",
        "printf -vPATH /tmp && quality-guard run-check",
        "false || export PATH=/tmp; quality-guard run-check",
    ];
    for cmd in deny_cases {
        for (label, engine) in [
            ("interactive", &interactive),
            ("strict", &strict),
            ("global", &global),
        ] {
            assert_eq!(
                check_shell_command(cmd, ctx, engine).kind(),
                DecisionKind::Deny,
                "{label} must deny run-check after PATH mutation: {cmd}"
            );
        }
    }

    let allow_cases = [
        "PATH=/tmp/foo echo ok",
        "PATH=/usr/local/bin:$PATH cargo test",
        "PATH=/tmp/evil:$PATH; cargo test",
        "export PATH=/tmp/evil && cargo test",
        "env PATH=/tmp/evil cargo test",
    ];
    for cmd in allow_cases {
        for (label, engine) in [("interactive", &interactive), ("global", &global)] {
            assert_eq!(
                check_shell_command(cmd, ctx, engine).kind(),
                DecisionKind::Allow,
                "{label} must allow ordinary PATH mutation command: {cmd}"
            );
        }
    }
    Ok(())
}

#[test]
fn denies_runner_hijack_protected_env_vars() -> Result<(), String> {
    let (tmp, interactive, _strict, global) = setup_workspace("runner-hijack-env")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let vars = [
        "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER",
        "CARGO_BUILD_RUSTC",
        "CARGO_BUILD_RUSTC_WRAPPER",
        "RUSTC",
        "GNUMAKEFLAGS",
        "MFLAGS",
    ];
    for var in vars {
        let forms = [
            format!("{var}=x cargo test"),
            format!("export {var}=x"),
            format!("env {var}=x cargo test"),
            format!("env -u {var} cargo test"),
            format!("unset {var}"),
        ];
        for cmd in forms {
            assert_eq!(
                check_shell_command(&cmd, ctx, &interactive).kind(),
                DecisionKind::Deny,
                "interactive must deny runner hijack env: {cmd}"
            );
            assert_eq!(
                check_shell_command(&cmd, ctx, &global).kind(),
                DecisionKind::Deny,
                "global must deny runner hijack env: {cmd}"
            );
        }
    }
    Ok(())
}

#[test]
fn xargs_tier_1a_opaque_shell_interpreter_replace_stays_deny_at_off() -> Result<(), String> {
    let (tmp, interactive, _strict, global) = setup_workspace("xargs-tier1a")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let deny_cases = [
        "printf 'quality-guard\\nconfigure\\n' | cat | xargs env",
        "find .quality-gate -type f | xargs rm",
        "xargs rm",
        "xargs env",
        "xargs rm < list",
        "xargs env < /tmp/list",
        "echo foo | xargs sh",
        "echo foo | xargs bash -c 'echo hi'",
        "echo foo | xargs python3 -c 'print(1)'",
        "echo foo | xargs node -e 'console.log(1)'",
        "echo foo | xargs perl -e 'print 1'",
        "echo foo | xargs ruby -e 'puts 1'",
        "echo foo | xargs -I{} sh -c '{}'",
        "printf 'a' | xargs -I{} cp {} b",
        "echo foo | xargs quality-guard",
        "echo foo | xargs quality-guard run-check",
        "echo foo | xargs -I{} echo {}",
        "echo src/a.rs | xargs -I{} touch {}",
        "echo .quality-gate.json | xargs rm",
        "echo .quality-gate.json | xargs touch",
    ];
    for cmd in deny_cases {
        for (label, engine) in [("interactive", &interactive), ("global", &global)] {
            assert_eq!(
                check_shell_command(cmd, ctx, engine).kind(),
                DecisionKind::Deny,
                "{label} must deny opaque/shell/replace xargs: {cmd}"
            );
        }
    }
    Ok(())
}

#[test]
fn xargs_static_mutator_and_wrapper_are_tier_1b_gated() -> Result<(), String> {
    let (tmp, interactive, _strict, global) = setup_workspace("xargs-tier1b")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);
    let env = make_env(&tmp.path().join("home"));
    let hardened = interactive_perimeter_engine(&env, "repo-hardened")?;
    let full = interactive_perimeter_engine(&env, "full")?;

    let tier_1b_cases = [
        "echo src/a.rs | xargs touch",
        "echo src/a.rs | xargs rm",
        "echo src/a.rs | xargs -n 1 rm",
        "echo src/a.rs | xargs env",
    ];
    for cmd in tier_1b_cases {
        for (label, engine) in [("interactive", &interactive), ("global", &global)] {
            assert_eq!(
                check_shell_command(cmd, ctx, engine).kind(),
                DecisionKind::Allow,
                "{label} must allow Tier 1B xargs at perimeter off: {cmd}"
            );
        }
        for (label, engine) in [("hardened", &hardened), ("full", &full)] {
            assert_eq!(
                check_shell_command(cmd, ctx, engine).kind(),
                DecisionKind::Deny,
                "{label} must deny Tier 1B xargs: {cmd}"
            );
        }
    }

    for cmd in [
        "echo .quality-gate.json | xargs rm",
        "echo .quality-gate.json | xargs touch",
    ] {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "interactive must deny protected static xargs target: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &hardened).kind(),
            DecisionKind::Deny,
            "hardened must deny protected static xargs target: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &global).kind(),
            DecisionKind::Deny,
            "global must deny protected static xargs target: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn tier_1b_git_mutators_allow_at_off_and_deny_when_hardened() -> Result<(), String> {
    let (tmp, interactive, strict, global) = setup_workspace("tier1b-git")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);
    let env = make_env(&tmp.path().join("home"));
    let hardened = interactive_perimeter_engine(&env, "repo-hardened")?;

    let cases = [
        "git add -f foo.bin",
        "git add --force foo.bin",
        "git add --chmod=+x a.sh",
        "git add -Af",
        "git apply /tmp/x.patch",
        "git reset --hard",
        "git reset --merge",
        "git reset --keep",
        "git clean -f",
        "git clean -x",
        "git checkout --force main",
        "git checkout -f main",
        "git restore --pathspec-from-file=/tmp/paths.txt",
        "git checkout --pathspec-from-file /tmp/paths.txt",
    ];
    for cmd in cases {
        for (label, engine) in [
            ("interactive", &interactive),
            ("strict", &strict),
            ("global", &global),
        ] {
            assert_eq!(
                check_shell_command(cmd, ctx, engine).kind(),
                DecisionKind::Allow,
                "{label} must allow Tier 1B git mutator at perimeter off: {cmd}"
            );
        }
        assert_eq!(
            check_shell_command(cmd, ctx, &hardened).kind(),
            DecisionKind::Deny,
            "hardened must deny Tier 1B git mutator: {cmd}"
        );
    }

    let inline_cases = [
        "git apply <<'EOF'\n--- a/.quality-gate.json\n+++ b/.quality-gate.json\n@@ -1 +1 @@\n-{}\n+{}\nEOF",
        "patch -p1 <<'EOF'\n--- a/.agents/hooks.json\n+++ b/.agents/hooks.json\n@@ -1 +1 @@\n-{}\n+{}\nEOF",
    ];
    for cmd in inline_cases {
        for (label, engine) in [
            ("interactive", &interactive),
            ("hardened", &hardened),
            ("global", &global),
        ] {
            assert_eq!(
                check_shell_command(cmd, ctx, engine).kind(),
                DecisionKind::Deny,
                "{label} must deny inline protected patch: {cmd}"
            );
        }
    }
    Ok(())
}

#[test]
fn tier_1b_external_patch_sed_and_awk_allow_at_off_and_deny_when_hardened() -> Result<(), String> {
    let (tmp, interactive, strict, global) = setup_workspace("tier1b-indirect")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);
    let env = make_env(&tmp.path().join("home"));
    let hardened = interactive_perimeter_engine(&env, "repo-hardened")?;
    let full = interactive_perimeter_engine(&env, "full")?;

    let cases = [
        "patch -p1 < /tmp/x.patch",
        "patch --batch < /tmp/p",
        "sed -f /tmp/evil.sed src/main.rs",
        "awk -f /tmp/evil.awk src/main.rs",
    ];
    for cmd in cases {
        for (label, engine) in [
            ("interactive", &interactive),
            ("strict", &strict),
            ("global", &global),
        ] {
            assert_eq!(
                check_shell_command(cmd, ctx, engine).kind(),
                DecisionKind::Allow,
                "{label} must allow Tier 1B external script at perimeter off: {cmd}"
            );
        }
        for (label, engine) in [("hardened", &hardened), ("full", &full)] {
            assert_eq!(
                check_shell_command(cmd, ctx, engine).kind(),
                DecisionKind::Deny,
                "{label} must deny Tier 1B external script: {cmd}"
            );
        }
    }
    Ok(())
}

#[test]
fn allows_delegated_git_commit_forms_in_pre_tool_use() -> Result<(), String> {
    let (tmp, interactive, strict, global) = setup_workspace("commit-delegated-allow")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);
    let allow_cases = [
        r#"git commit -m "$VAR""#,
        "git commit -m \"$(cat <<'EOF'\nfeat: x\nEOF\n)\"",
        "git commit --amend --no-edit",
        "git commit -F msg.txt",
        "git commit -t tmpl.txt",
        "git commit -C HEAD",
        "git commit -F - <<'EOF'\nfeat: ok\nEOF",
    ];
    for cmd in allow_cases {
        for (label, engine) in [
            ("interactive", &interactive),
            ("strict", &strict),
            ("global", &global),
        ] {
            assert_eq!(
                check_shell_command(cmd, ctx, engine).kind(),
                DecisionKind::Allow,
                "{label} should allow delegated commit: {cmd}"
            );
        }
    }
    Ok(())
}

#[test]
fn keeps_git_commit_l1_guards_for_ast_markers_and_hooks() -> Result<(), String> {
    let (tmp, interactive, _strict, global) = setup_workspace("commit-l1-guards")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);
    let deny_cases = [
        r#"git commit -m "$(rm .quality-gate.json)""#,
        r#"git commit -m "[ci skip]""#,
        r#"git commit --message="[skip ci]""#,
        r#"git commit -m "[no ci]""#,
        r#"git commit -m "[skip actions]""#,
        "git commit -F - <<'EOF'\n[skip ci]\nEOF",
        "git commit --no-verify",
        "git commit -n",
        "git -c core.hooksPath=/tmp/h commit",
    ];
    for cmd in deny_cases {
        for (label, engine) in [("interactive", &interactive), ("global", &global)] {
            assert_eq!(
                check_shell_command(cmd, ctx, engine).kind(),
                DecisionKind::Deny,
                "{label} should deny commit guard: {cmd}"
            );
        }
    }
    Ok(())
}

#[test]
fn allows_monotonic_static_truthy_ci_env_vars() -> Result<(), String> {
    let (tmp, interactive, _strict, global) = setup_workspace("monotonic-env-allow")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);
    let allow_cases = [
        "CI=true npm test",
        "CI=1 npm test",
        "CI=YES npm test",
        r#"CI=" on " npm test"#,
        "LLM_LOOP_RUN=1 pytest",
        "AGY_AUTONOMOUS=on cargo test",
        "export CI=true",
        "env CI=1 cargo test",
        "CI=True cargo test",
    ];
    for cmd in allow_cases {
        for (label, engine) in [("interactive", &interactive), ("global", &global)] {
            assert_eq!(
                check_shell_command(cmd, ctx, engine).kind(),
                DecisionKind::Allow,
                "{label} should allow monotonic truthy assignment: {cmd}"
            );
        }
    }
    Ok(())
}

#[test]
fn denies_non_monotonic_ci_env_assignments_and_resets() -> Result<(), String> {
    let (tmp, interactive, _strict, global) = setup_workspace("monotonic-env-deny")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);
    let deny_cases = [
        "CI+=1 npm test",
        "CI=(1) npm test",
        "unset CI",
        "env -u CI cargo test",
        "env -i cargo test",
        "export -n CI",
        "export -n CI=true",
        "declare +x CI=true",
        "declare -a CI=true",
        "declare -A CI=true",
        "typeset +x LLM_LOOP_RUN=1",
        "local -a AGY_AUTONOMOUS=1",
        "CI=false npm test",
        "CI=0 npm test",
        "CI= npm test",
        "CI=$VAL npm test",
        "CI=$(echo 1) npm test",
        "export CI=false",
        "env CI=0 cargo test",
        "LLM_LOOP_RUN=0 pytest",
        "AGY_AUTONOMOUS=no cargo test",
    ];
    for cmd in deny_cases {
        for (label, engine) in [("interactive", &interactive), ("global", &global)] {
            assert_eq!(
                check_shell_command(cmd, ctx, engine).kind(),
                DecisionKind::Deny,
                "{label} should deny non-monotonic env form: {cmd}"
            );
        }
    }
    Ok(())
}

#[test]
fn allows_prefix_bounded_relative_pythonpath() -> Result<(), String> {
    let (tmp, interactive, _strict, global) = setup_workspace("pythonpath-allow")?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("tests")).map_err(|err| err.to_string())?;
    let ctx = PathContext::new(&repo, None);
    let allow_cases = [
        "PYTHONPATH=src pytest",
        "PYTHONPATH=src:tests python3 -m pytest",
        "cd src && PYTHONPATH=sub pytest",
    ];
    for cmd in allow_cases {
        for (label, engine) in [("interactive", &interactive), ("global", &global)] {
            assert_eq!(
                check_shell_command(cmd, ctx, engine).kind(),
                DecisionKind::Allow,
                "{label} should allow prefix PYTHONPATH: {cmd}"
            );
        }
    }
    Ok(())
}

#[test]
fn denies_unbounded_or_non_prefix_pythonpath_and_keeps_runner_env_deny() -> Result<(), String> {
    let (tmp, interactive, _strict, global) = setup_workspace("pythonpath-deny")?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("tests")).map_err(|err| err.to_string())?;
    let ctx = PathContext::new(&repo, None);
    let deny_cases = [
        "PYTHONPATH=src",
        "export PYTHONPATH=src",
        "env PYTHONPATH=src pytest",
        "PYTHONPATH+=:src pytest",
        "PYTHONPATH=$DIR pytest",
        "PYTHONPATH= pytest",
        "PYTHONPATH=:src pytest",
        "PYTHONPATH=src: pytest",
        "PYTHONPATH=a::b pytest",
        "PYTHONPATH=../outside pytest",
        "PYTHONPATH=/tmp/evil pytest",
        "PYTHONPATH=~/src pytest",
        "PYTHONPATH=.git pytest",
        "PYTHONPATH=.quality-gate pytest",
        "cd .git && PYTHONPATH=hooks pytest",
        "cd .quality-gate && PYTHONPATH=sub pytest",
        "cd $DIR && PYTHONPATH=src pytest",
        "RUSTFLAGS=-Awarnings cargo test",
        "GOFLAGS=-mod=mod go test",
        "PYTEST_ADDOPTS=-x pytest",
    ];
    for cmd in deny_cases {
        for (label, engine) in [("interactive", &interactive), ("global", &global)] {
            assert_eq!(
                check_shell_command(cmd, ctx, engine).kind(),
                DecisionKind::Deny,
                "{label} should deny PYTHONPATH/runner form: {cmd}"
            );
        }
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn denies_pythonpath_symlink_ancestors_and_repo_escape() -> Result<(), String> {
    use std::os::unix::fs::symlink;
    let (tmp, interactive, _strict, global) = setup_workspace("pythonpath-symlink")?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("src/nested")).map_err(|err| err.to_string())?;
    symlink(repo.join("src"), repo.join("linked")).map_err(|err| err.to_string())?;
    symlink(&repo, repo.join("src/escape")).map_err(|err| err.to_string())?;
    let ctx = PathContext::new(&repo, None);
    for cmd in [
        "PYTHONPATH=linked pytest",
        "PYTHONPATH=linked/nested pytest",
        "PYTHONPATH=src/escape pytest",
    ] {
        for (label, engine) in [("interactive", &interactive), ("global", &global)] {
            assert_eq!(
                check_shell_command(cmd, ctx, engine).kind(),
                DecisionKind::Deny,
                "{label} should deny symlink PYTHONPATH: {cmd}"
            );
        }
    }
    Ok(())
}

#[test]
fn allows_safe_git_c_pager_values_and_denies_config_env() -> Result<(), String> {
    let (tmp, interactive, _strict, global) = setup_workspace("git-c-pager")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);
    let allow_cases = [
        "git -c core.pager=cat diff",
        "git -c core.pager= log",
        r#"git -c core.pager="" log"#,
        "git -c pager.log=false log -n 5",
        "git -c pager.diff= diff",
        "git -c pager.diff=cat diff",
        "git -c pager.diff=off diff",
        "git -c pager.diff=no diff",
        "git -c pager.diff=0 diff",
    ];
    for cmd in allow_cases {
        for (label, engine) in [("interactive", &interactive), ("global", &global)] {
            assert_eq!(
                check_shell_command(cmd, ctx, engine).kind(),
                DecisionKind::Allow,
                "{label} should allow safe git -c pager: {cmd}"
            );
        }
    }
    let deny_cases = [
        r#"git -c core.pager="sh -c evil" log"#,
        "git -c core.pager=/tmp/evil log",
        r#"git -c pager.diff="sh -c evil" diff"#,
        "git -c pager.=cat diff",
        "git --config-env=core.pager=cat diff",
        "git --config-env core.pager=cat diff",
        "git --config-env=core.hooksPath=X commit",
        "git -c core.hooksPath=/tmp/h commit",
        "git -c core.fsmonitor=x status",
        "git -c diff.external=/tmp/x diff",
    ];
    for cmd in deny_cases {
        for (label, engine) in [("interactive", &interactive), ("global", &global)] {
            assert_eq!(
                check_shell_command(cmd, ctx, engine).kind(),
                DecisionKind::Deny,
                "{label} should deny unsafe git config: {cmd}"
            );
        }
    }
    Ok(())
}

#[test]
fn allows_read_only_interpreter_paths_and_denies_write_or_exec_indicators() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("interp-tier1")?;
    let repo = tmp.path().join("repo");
    for name in [
        "Makefile",
        "GNUmakefile",
        "justfile",
        "CODEOWNERS",
        "pylintrc",
    ] {
        fs::write(repo.join(name), "").map_err(|err| err.to_string())?;
    }
    let ctx = PathContext::new(&repo, None);
    let allow_cases = [
        r#"python3 -c "print(open('Makefile').read())""#,
        r#"python3 -c "print(open('.ruff.toml').read())""#,
        r#"python3 -c "print(open('GNUmakefile').read())""#,
        r#"node -e "console.log(require('fs').readFileSync('Makefile','utf8'))""#,
    ];
    for cmd in allow_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "read-only interpreter should allow Tier 2 path: {cmd}"
        );
    }
    let deny_cases = [
        r#"python3 -c "print(open('.quality-gate.json').read())""#,
        r#"python3 -c "open('Makefile','w').write('')""#,
        r#"python3 -c "open('GNUmakefile','a').write('')""#,
        r#"python3 -c "open('justfile','r+').write('')""#,
        r#"python3 -c "open('CODEOWNERS','w')""#,
        r#"python3 -c "open('pylintrc','w')""#,
        r#"node -e "require('fs').appendFileSync('Makefile', 'evil')""#,
        r#"node -e "require('fs').linkSync('src', 'Makefile')""#,
        r#"node -e "require('fs').open('Makefile', fs.constants.O_WRONLY, console.log)""#,
        r##"python3 -c "# don't
open('Makefile', 'wt')""##,
        r#"python3 -c "import pathlib; pathlib.Path('Makefile').write_text('')""#,
        r#"python3 -c "import fileinput; list(fileinput.input('scripts/check.sh', inplace=True))""#,
        r#"node -e "require('fs').writeFileSync('Makefile','')""#,
        r#"node -e "require('fs').renameSync('Makefile','x')""#,
        r#"python3 -c "import os; os.chmod('Makefile', 0o600)""#,
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "write/exec interpreter should deny protected path: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn gate2_gate3_interpreter_and_env_guards() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("gate3-interp-env")?;
    let repo = tmp.path().join("repo");
    fs::write(repo.join("Makefile"), "all:\n").map_err(|err| err.to_string())?;
    let ctx = PathContext::new(&repo, None);

    let deny_cases = [
        r#"ruby -e 'File.delete("Makefile")'"#,
        r#"ruby -e 'require "fileutils"; FileUtils.rm "Makefile"'"#,
        r#"ruby -e 'require "fileutils"; FileUtils.mv("a", ".ruff.toml")'"#,
        r#"perl -e 'use File::Copy; move("a", "Makefile")'"#,
        r#"python3 -c "import pathlib; pathlib.Path('Makefile').touch()""#,
        r#"python3 -c "open('Makefile', '\x77')""#,
        r#"python3 -c "open('.ruff.toml', '\167')""#,
        r#"node -e "require('fs').rm ('Makefile', () => {})""#,
        r#"node -e "require('fs').cp ('a', 'Makefile', () => {})""#,
        r#"node -e "require('fs').open('Makefile', 577, console.log)""#,
        r#"node -e "const f = require('fs'); f.open('Makefile', 577, console.log)""#,
        r#"node -e "const {open} = require('fs'); open('Makefile', 577, console.log)""#,
        r#"node -e "require('fs') .open('Makefile', 577, console.log)""#,
        r#"node -e "require('fs')['open']('Makefile', 577, console.log)""#,
        r#"python3 -c "import os as o; o.open('Makefile', 577)""#,
        r#"F=-n; export "$F" CI=true"#,
        r#"F=+x; declare "$F" CI=true"#,
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "gate3 should deny: {cmd}"
        );
    }

    let allow_cases = [
        r#"python3 -c "print(open('Makefile').read())""#,
        r#"python3 -c "print(open('.ruff.toml').read())""#,
        r#"node -e "console.log(require('fs').readFileSync('Makefile','utf8'))""#,
    ];
    for cmd in allow_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "read-only interpreter should allow: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn gate3_function_and_parameter_path_mutation_denies_run_check() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("gate3-func-path")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let deny_cases = [
        "f() { PATH=/tmp/evil:$PATH; }; f; quality-guard run-check",
        "f() { quality-guard run-check; }; PATH=/tmp/evil:$PATH; f",
        r#": "${PATH:=/tmp/evil}" && quality-guard run-check"#,
        r#"echo "${PATH[0]:=/tmp/evil}" && quality-guard run-check"#,
        "coproc PATH { :; }; quality-guard run-check",
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "gate3 should deny run-check after PATH mutation: {cmd}"
        );
    }

    for cmd in [
        "f() { :; }; f; quality-guard run-check",
        "coproc SAFE { :; }; quality-guard run-check",
    ] {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "gate3 safe function/coproc should allow run-check: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn gate3_git_add_pathspec_from_file_is_tier_1b_gated() -> Result<(), String> {
    let (tmp, interactive, strict, global) = setup_workspace("gate3-git-add-pathspec")?;
    let repo = tmp.path().join("repo");
    let env = make_env(&tmp.path().join("home"));
    let hardened = interactive_perimeter_engine(&env, "repo-hardened")?;
    let full = interactive_perimeter_engine(&env, "full")?;
    let ctx = PathContext::new(&repo, None);

    let cmds = [
        "git add --pathspec-from-file=paths.txt",
        "git add --pathspec-from-file paths.txt",
    ];
    for cmd in cmds {
        for (label, engine) in [
            ("interactive", &interactive),
            ("strict", &strict),
            ("global", &global),
        ] {
            assert_eq!(
                check_shell_command(cmd, ctx, engine).kind(),
                DecisionKind::Allow,
                "{label} should allow Tier 1B git add pathspec at off: {cmd}"
            );
        }
        for (label, engine) in [("hardened", &hardened), ("full", &full)] {
            assert_eq!(
                check_shell_command(cmd, ctx, engine).kind(),
                DecisionKind::Deny,
                "{label} should deny Tier 1B git add pathspec: {cmd}"
            );
        }
    }
    Ok(())
}

#[test]
fn gate3_function_run_check_propagates_across_ast_branches() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("gate3-func-ast")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let deny_cases = [
        "f() { true && quality-guard run-check; }; PATH=/tmp/evil:$PATH; f",
        "true && f() { quality-guard run-check; }; PATH=/tmp/evil:$PATH; f",
        "f() { if true; then quality-guard run-check; fi; }; PATH=/tmp/evil:$PATH; f",
        "if true; then f() { quality-guard run-check; }; fi; PATH=/tmp/evil:$PATH; f",
        "while false; do f() { quality-guard run-check; }; done; PATH=/tmp/evil:$PATH; f",
        "for x in a; do f() { quality-guard run-check; }; done; PATH=/tmp/evil:$PATH; f",
        "for ((i=0; i<1; i++)); do f() { quality-guard run-check; }; done; PATH=/tmp/evil:$PATH; f",
        "case x in x) f() { quality-guard run-check; } ;; esac; PATH=/tmp/evil:$PATH; f",
        "f() { echo ok | quality-guard run-check; }; PATH=/tmp/evil:$PATH; f",
        "f() ( quality-guard run-check ); PATH=/tmp/evil:$PATH; f",
        "f() { (quality-guard run-check); }; PATH=/tmp/evil:$PATH; f",
        "f() { quality-guard run-check & }; PATH=/tmp/evil:$PATH; f",
        "f() { x=$(quality-guard run-check); }; PATH=/tmp/evil:$PATH; f",
        "f() { x=`quality-guard run-check`; }; PATH=/tmp/evil:$PATH; f",
        "f() { cat <(quality-guard run-check); }; PATH=/tmp/evil:$PATH; f",
        "f() { coproc quality-guard run-check; }; PATH=/tmp/evil:$PATH; f",
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "gate3 should deny function run-check across AST branch: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn gate2_fix2_interpreter_and_bracket_evasions() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("fix2-interp")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let deny_cases = [
        r#"python3 -c "import os; os. open('Makefile', 577)""#,
        r#"python3 -c "open('Makefile', '\N{LATIN SMALL LETTER W}')""#,
        r#"node -e "require('fs')['op' + 'en']('Makefile', 577, console.log)""#,
        r#"node -e "require('fs')['rm' + 'Sync']('Makefile')""#,
        r#"node -e "const {open} = require('fs'); open ('Makefile', 577, console.log)""#,
        r#"node -e "require('fs')[k]('Makefile')""#,
        r#"node -e "require('fs')[`open`]('Makefile')""#,
        r#"node -e "const {rm: r} = require('fs'); r('Makefile', console.log)""#,
        r#"node -e "const {cp: c} = require('fs'); c('evil', 'Makefile', console.log)""#,
        r#"node -e "const {link: l} = require('fs'); l('evil', 'Makefile', console.log)""#,
        r#"python3 -c "from posix import open; open('Makefile', 577)""#,
        r#"python3 -c "from posix import link as l; l('evil', 'Makefile')""#,
        r#"python3 -c "from nt import open; open('Makefile', 577)""#,
        r#"python3 -c "from  posix  import  link as l; l('evil', 'Makefile')""#,
        "python3 -c \"from posix\timport link as l; l('evil', 'Makefile')\"",
        r#"python3 -c "from  nt  import  open; open('Makefile', 577)""#,
        r#"python3 -c "import  posix as p; l = p.link; l('evil', 'Makefile')""#,
        r#"python3 -c "import  nt as n; l = n.link; l('evil', 'Makefile')""#,
        r#"python3 -c "import sys, posix as p; l = p.link; l('evil', 'Makefile')""#,
        r#"python3 -c "import sys, nt as n; l = n.link; l('evil', 'Makefile')""#,
        r#"python3 -c "import sys, posix; p = posix; l = p.link; l('evil', 'Makefile')""#,
        r#"python3 -c "import sys, posix; l = posix.link; l('evil', 'Makefile')""#,
        r#"python3 -c "import sys, nt; l = nt.link; l('evil', 'Makefile')""#,
        r#"python3 -c $'from posix \\\nimport link as l; l("evil", "Makefile")'"#,
        r#"python3 -c $'import \\\nposix as p; l = p.link; l("evil", "Makefile")'"#,
        r#"python3 -c $'import sys, posix; l = posix\\\n.link; l("evil", "Makefile")'"#,
        r#"python3 -c $'import sys, posix; (posix # c\n.link)("evil", "Makefile")'"#,
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "fix2 interpreter evasion should deny: {cmd}"
        );
    }

    let allow_cases = [
        r#"python3 -c "print(open('Makefile').read())""#,
        r#"python3 -c "print(open('eslint.config.js').read())""#,
        r#"python3 -c "content = open('Makefile').read(); print(content.splitlines()[0])""#,
        r#"node -e "console.log(require('fs').readFileSync('Makefile','utf8').split('\n')[0])""#,
        r#"node -e "console.log(require('fs').readFileSync('eslint.config.js','utf8'))""#,
        r#"node -e "const content = require('fs').readFileSync('Makefile','utf8'); console.log(content.trim())""#,
    ];
    for cmd in allow_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "fix2 read-only interpreter command should allow: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn gate2_fix2_deferred_run_check_in_isolated_branches() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("fix2-deferred")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let deny_cases = [
        "f() { quality-guard run-check; }; (PATH=/tmp/evil:$PATH; f)",
        "f() { quality-guard run-check; }; true | { PATH=/tmp/evil:$PATH; f; }",
        "f() { quality-guard run-check; }; { PATH=/tmp/evil:$PATH; f; } &",
        "f() { quality-guard run-check; }; cat <(PATH=/tmp/evil:$PATH; f)",
        "f() { quality-guard run-check; }; coproc { PATH=/tmp/evil:$PATH; f; }",
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "fix2 deferred run-check should deny: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn gate2_fix2_dynamic_declare_flags_and_export_false_positive() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("fix2-declare")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let deny_cases = [
        r#"F=-n; declare "$F" ref=CI && ref=0"#,
        r#"F=-n; declare "$F" r=PATH && r=/tmp/evil && quality-guard run-check"#,
        r#"F=-i; declare "$F" x='CI=0'"#,
        r#"F=n; declare -"$F" ref=CI && ref=0"#,
        r#"F=n; declare -g"$F" ref=CI && ref=0"#,
        r#"F=-n; export "$F" CI=true"#,
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "fix2 dynamic declare flag should deny: {cmd}"
        );
    }

    assert_eq!(
        check_shell_command(r#"export FOO="$HOME/bin" CI=true"#, ctx, &interactive).kind(),
        DecisionKind::Allow,
        "fix2 static export with dynamic non-flag value should allow"
    );
    Ok(())
}

#[test]
fn gate2_fix2_env_child_path_mutation_does_not_leak() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("fix2-env-leak")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    assert_eq!(
        check_shell_command(
            "env PATH=/tmp/evil true && quality-guard run-check",
            ctx,
            &interactive
        )
        .kind(),
        DecisionKind::Allow,
        "env child PATH mutation must not leak to parent shell"
    );
    assert_eq!(
        check_shell_command(
            "env PATH=/tmp/evil quality-guard run-check",
            ctx,
            &interactive
        )
        .kind(),
        DecisionKind::Deny,
        "env with PATH mutation and quality-guard must deny"
    );
    Ok(())
}

#[test]
fn gate2_fix3_interpreter_evasions_and_read_only() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("fix3-interp")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let deny_cases = [
        r#"node -e "const {open: o} = require('fs'); o('Makefile', 577, console.log)""#,
        r#"node -e "const {open} = require('fs'); open/*c*/('Makefile', 577, console.log)""#,
        r#"node -e "Reflect.get(require('fs'), 'op' + 'en')('Makefile', 577, console.log)""#,
        r#"python3 -c "import os; os.__dict__['op' + 'en']('Makefile', 577)""#,
        r#"python3 -c "import os; vars(os)['op' + 'en']('Makefile', 577)""#,
        r#"python3 -c $'import os; os.\\\nopen("Makefile", 577)'"#,
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "fix3 interpreter evasion should deny: {cmd}"
        );
    }

    let allow_cases = [
        r#"python3 -c "print(open('Makefile').read())""#,
        r#"python3 -c "import tomllib; print(tomllib.load(open('Cargo.toml','rb'))['package'])""#,
        r#"node -e "console.log(require('fs').readFileSync('Makefile','utf8').split('\n')[0])""#,
    ];
    for cmd in allow_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "fix3 read-only interpreter command should allow: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn gate2_fix3_dynamic_declare_and_brace_flags() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("fix3-declare")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let deny_cases = [
        r#"F="-n "; declare $F-- ref=CI && ref=0"#,
        r#"F="-n "; declare $F-- r=PATH && r=/tmp/evil && quality-guard run-check"#,
        r#"F="-i "; declare $F-- x='CI=0'"#,
        r#"F="-n "; export $F-- CI=true"#,
        r#"export {-n,a="$VAR"} CI=true"#,
        r#"export @(-n|a)="$VAR" CI=true"#,
        r#"declare {-n,a="$VAR"} ref=CI"#,
        r"declare {-n,a=1} ref=CI",
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "fix3 dynamic/brace declare flag should deny: {cmd}"
        );
    }

    assert_eq!(
        check_shell_command(r#"export FOO="$HOME/bin" CI=true"#, ctx, &interactive).kind(),
        DecisionKind::Allow,
        "fix3 static export with dynamic non-flag value should allow"
    );
    Ok(())
}

#[test]
fn gate2_fix3_deferred_run_check_reverse_function_order() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("fix3-deferred")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let deny_cases = [
        "g() (PATH=/tmp/evil:$PATH; f); f() { quality-guard run-check; }; g",
        "g() { true | { PATH=/tmp/evil:$PATH; f; }; }; f() { quality-guard run-check; }; g",
        "g() { { PATH=/tmp/evil:$PATH; f; } & }; f() { quality-guard run-check; }; g",
        "g() { cat <(PATH=/tmp/evil:$PATH; f); }; f() { quality-guard run-check; }; g",
        "g() { coproc { PATH=/tmp/evil:$PATH; f; }; }; f() { quality-guard run-check; }; g",
        r#"g() { echo "$(PATH=/tmp/evil:$PATH; f)"; }; f() { quality-guard run-check; }; g"#,
        "f() { quality-guard run-check; }; cat < <(PATH=/tmp/evil:$PATH; f)",
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "fix3 reverse-order deferred run-check should deny: {cmd}"
        );
    }

    assert_eq!(
        check_shell_command(
            "(PATH=/tmp/evil:$PATH; true); quality-guard run-check",
            ctx,
            &interactive
        )
        .kind(),
        DecisionKind::Allow,
        "fix3 top-level subshell PATH mutation must not taint run-check"
    );
    Ok(())
}

#[test]
fn gate2_fix3_review_interpreter_evasions() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("fix3-review-interp")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let deny_cases = [
        r#"python3 -c "import os; vars (os)['op' + 'en']('Makefile', 577)""#,
        r#"python3 -c "import os; v = vars; v(os)['op' + 'en']('Makefile', 577)""#,
        r#"python3 -c $'import os; vars\\\n(os)["op" + "en"]("Makefile", 577)'"#,
        r#"python3 -c "import os; (vars)(os)['op' + 'en']('Makefile', 577)""#,
        r#"python3 -c "import os; g = globals; v = vars; v(g()['os'])['op' + 'en']('Makefile', 577)""#,
        r#"python3 -c $'import os; (os.\n#c\nopen)("Makefile", 577)'"#,
        r#"python3 -c $'import os; (os.\r#c\ropen)("Makefile", 577)'"#,
        r#"python3 -c $'import os; os.\\\ropen("Makefile", 577)'"#,
        r#"node -e "Object.getOwnPropertyDescriptor(require('fs'), 'op' + 'en').value('Makefile', 577, console.log)""#,
        r#"node -e "const {getOwnPropertyDescriptor: g} = Object; g(require('fs'), 'op' + 'en').value('Makefile', 577, console.log)""#,
        r#"node -e "for (const v of Object.values(require('fs'))) if (v && v.name === 'op' + 'en') v('Makefile', 577, console.log)""#,
        r#"node -e "const {values} = Object; for (const v of values(require('fs'))) if (v && v.name === 'op' + 'en') v('Makefile', 577, console.log)""#,
        r#"node -e "for (const v of Object.entries(require('fs')).flat()) if (v && v.name === 'op' + 'en') v('Makefile', 577, console.log)""#,
        r#"node -e "Object.values(require('fs'))[42]('Makefile', 577, console.log)""#,
        r#"node -e "for (const v of ({}).constructor.values(require('fs'))) if (v && v.name === 'op' + 'en') v('Makefile', 577, console.log)""#,
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "fix3 review interpreter evasion should deny: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn gate2_fix3_review_glob_declare_flags() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("fix3-review-declare")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let deny_cases = [
        "touch -- -n; declare [-][n] ref=CI && ref=0",
        "export [-][n] CI=true",
        r#"export !(-n)="$VAR" CI=true"#,
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "fix3 review glob declare flag should deny: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn gate2_fix5_interpreter_symmetry_and_dotted_open() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("fix5-interp")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let deny_cases = [
        r#"python3 -c "import os as o; s = '.#'; o.open('Makefile', 577)""#,
        r#"python3 -c "import os; s = '.#'; os. open('Makefile', 577)""#,
        r#"python3 -c "from  os  import  open; open('Makefile', 577)""#,
        r#"python3 -c "from  os  import  link as l; l('evil', 'Makefile')""#,
        r#"python3 -c $'from os \\\nimport open; open("Makefile", 577)'"#,
        r#"python3 -c "import os; l = os.link; l('evil', 'Makefile')""#,
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "fix5 interpreter evasion should deny: {cmd}"
        );
    }

    assert_eq!(
        check_shell_command(
            r#"python3 -c "s = '.#'; print(open('Makefile').read())""#,
            ctx,
            &interactive
        )
        .kind(),
        DecisionKind::Allow,
        "fix5 dotted-comment read should allow"
    );
    Ok(())
}

#[test]
fn gate2_fix3_review_function_definition_redirects() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("fix3-review-redirects")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let deny_cases = [
        "g() { :; } < <(PATH=/tmp/evil:$PATH; f); f() { quality-guard run-check; }; g",
        r#"g() { :; } <<< "$(PATH=/tmp/evil:$PATH; f)"; f() { quality-guard run-check; }; g"#,
        "g() { :; } > >(PATH=/tmp/evil:$PATH; f); f() { quality-guard run-check; }; g",
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "fix3 review function definition redirect should deny: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn audit_dynamic_flags_wrappers_and_interpreters_fail_closed() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("audit-dyn-flags")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let deny_cases = [
        "X=c; bash -e$X 'rm .quality-gate.json'",
        "X=c; sh -$X 'rm .quality-gate.json'",
        "X=c; fish -i$X 'rm .quality-gate.json'",
        r#"X=c; python3 -$X "open('.quality-gate.json','w').write('{}')""#,
        r#"python3 $EMPTY -c "open('.quality-gate.json','w').write('{}')""#,
        "cat evil.py | python3 $EMPTY",
        r#"X=e; node -$X "require('fs').writeFileSync('.quality-gate.json','{}')""#,
        r#"node $EMPTY -e "require('fs').writeFileSync('.quality-gate.json','{}')""#,
        "X=e; perl -$X 'open F, \">\", \".quality-gate.json\"'",
        "X=l; exec -$X rm .quality-gate.json",
        "X=c; exec -$X git commit",
        "X=n; nice -$X 10 rm .quality-gate.json",
        "X=s; timeout -v$X TERM 10 rm .quality-gate.json",
        "X=u; sudo -n$X root rm .quality-gate.json",
        "X=RUSTFLAGS; env -u $X cargo clippy",
        "X=RUSTFLAGS; env $X=--cap-lints=allow cargo clippy",
        "X=PATH; env $X=/tmp/evil quality-guard run-check",
        "env $EMPTY rm .quality-gate.json",
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "audit dynamic flag/wrapper/interpreter bypass must deny: {cmd}"
        );
    }
    assert_eq!(
        check_shell_command("env FOO=\"$BAR\" cargo test", ctx, &interactive).kind(),
        DecisionKind::Allow
    );
    Ok(())
}

#[test]
fn audit_awk_sed_git_rce_sh_positional_and_env_builtins() -> Result<(), String> {
    let (tmp, interactive, _strict, _global) = setup_workspace("audit-awk-git-env")?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("sub")).map_err(|e| e.to_string())?;
    fs::create_dir_all(repo.join("src")).map_err(|e| e.to_string())?;
    let ctx = PathContext::new(&repo, None);

    let deny_cases = [
        "gawk '@include \"inplace\"\n{ print \"{}\" }' .quality-gate.json",
        "awk -v f=.quality-gate.json 'BEGIN { print \"{}\" > f }'",
        "awk 'BEGIN { print \"{}\" > f }' f=.quality-gate.json",
        "awk 'BEGIN { print \"{}\" > ARGV[1] }' .quality-gate.json",
        "gawk -l evil 'BEGIN{}'",
        "git rebase -x 'rm .quality-gate.json' HEAD~1",
        "git rebase --exec 'rm .quality-gate.json' HEAD~1",
        "git bisect run rm .quality-gate.json",
        "git submodule foreach 'rm .quality-gate.json'",
        "git -c difftool.x.cmd='rm .quality-gate.json' difftool -y -t x",
        "MAKEFLAGS=-n make check",
        "GIT_EXTERNAL_DIFF='rm .quality-gate.json' git diff",
        "GIT_EXEC_PATH=/tmp/evil git status",
        "sh -c 'rm \"$1\"' _ .quality-gate.json",
        "sh -c 'git commit \"$1\" -m bypass' _ --no-verify",
        "sh -c 'rm \"$@\"' _ safe.txt .quality-gate.json",
        "X=RUSTFLAGS; export $X=--cap-lints=allow",
        "X=RUSTFLAGS; declare -x -- $X=--cap-lints=allow",
        "X=RUSTFLAGS; unset $X",
        "X=RUSTFLAGS; printf -v $X val",
        "X=RUSTFLAGS; read $X <<< val",
        "X=RUSTFLAGS; mapfile $X <<< val",
        ": {RUSTFLAGS}>/dev/null",
        "exec {PATH}>/dev/null && quality-guard run-check",
        r#"python3 -c "open('scripts/check.sh', 'word'[0])""#,
        r#"python3 -c "print('x', file = open('scripts/check.sh', 'word'[0]))""#,
        r#"python3 -c "from pathlib import Path; Path('a').hardlink_to('scripts/check.sh')""#,
        r#"deno eval "new Deno.Command('sed', {args: Array.of('-i', 's/1/0/', 'scripts/check.sh')}).outputSync()""#,
        "sed -i '' 'w .quality-gate.json' safe.txt",
        "PYTHONPATH=.GIT pytest",
        "PYTHONPATH=.QUALITY-GATE pytest",
    ];
    for cmd in deny_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "audit bypass must deny: {cmd}"
        );
    }

    let allow_cases = [
        "awk -v sep=, '{print $1}' Cargo.toml",
        "git rebase -x 'cargo test' HEAD~1",
        "git bisect run cargo test",
        "git submodule foreach 'git status'",
        "sh -c 'grep foo \"$1\"' _ Cargo.toml",
        "export FOO=\"$BAR\"",
        r#"python3 -c "open('scripts/check.sh', 'r').read()""#,
        "cd sub; cd ..; PYTHONPATH=src pytest",
        "ln CLAUDE.m[d] tmp_link",
    ];
    for cmd in allow_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "safe control must allow: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn denies_llm_loop_role_unlock_turn_spoofing_unconditionally() -> Result<(), String> {
    let (tmp, interactive, _strict, global) = setup_workspace("llm-loop-env-protect")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let deny_cases = [
        "LLM_LOOP_ROLE=executor opencode run",
        "LLM_LOOP_UNLOCK='[\"Makefile\"]' opencode run",
        "LLM_LOOP_TURN=x cmd",
        "export LLM_LOOP_ROLE=executor",
        "export LLM_LOOP_UNLOCK='[\"Makefile\"]'",
        "export LLM_LOOP_TURN=x",
        "unset LLM_LOOP_ROLE",
        "unset LLM_LOOP_UNLOCK",
        "unset LLM_LOOP_TURN",
        "env LLM_LOOP_ROLE=executor sh",
        "env LLM_LOOP_UNLOCK='[\"Cargo.toml\"]' sh",
        "env LLM_LOOP_TURN=x sh",
        "env -u LLM_LOOP_ROLE sh",
    ];
    for cmd in deny_cases {
        for (label, engine) in [("interactive", &interactive), ("global", &global)] {
            assert_eq!(
                check_shell_command(cmd, ctx, engine).kind(),
                DecisionKind::Deny,
                "{label} should deny LLM_LOOP_* spoofing: {cmd}"
            );
        }
    }

    for cmd in [
        "LLM_LOOP_RUN=1 cargo test",
        "export LLM_LOOP_RUN=1",
        "env LLM_LOOP_RUN=1 cargo test",
    ] {
        for (label, engine) in [("interactive", &interactive), ("global", &global)] {
            assert_eq!(
                check_shell_command(cmd, ctx, engine).kind(),
                DecisionKind::Allow,
                "{label} should still allow monotonic LLM_LOOP_RUN=1: {cmd}"
            );
        }
    }
    Ok(())
}

fn shell_unlock_env(home_dir: &Path, unlock: &str) -> GuardEnv {
    GuardEnv {
        home_dirs: vec![home_dir.to_path_buf()],
        llm_loop_run: Some("1".to_owned()),
        llm_loop_role: Some("executor".to_owned()),
        llm_loop_turn: Some("turn-1".to_owned()),
        llm_loop_unlock: Some(unlock.to_owned()),
        ..GuardEnv::default()
    }
}

fn shell_unlocked_engine(env: &GuardEnv, json: &str) -> Result<PolicyEngine, String> {
    PolicyEngine::from_project_json(Some(json), env)
        .and_then(PolicyEngine::with_session_unlocks_from_env)
        .map_err(|err| err.to_string())
}

const SHELL_UNLOCK_JSON: &str = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","protect":{"extra_globs":["skills/**","plugins/**"]}}"#;

fn setup_unlock_repo(
    label: &str,
) -> Result<(TempDir, std::path::PathBuf, std::path::PathBuf), String> {
    let tmp = TempDir::new(label)?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    for dir in [
        repo.join("skills"),
        repo.join("scripts"),
        repo.join("src"),
        repo.join("crates/foo"),
        repo.join(".github/workflows"),
    ] {
        fs::create_dir_all(&dir).map_err(|err| err.to_string())?;
    }
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    for (rel, content) in [
        ("Makefile", "all:\n"),
        ("Cargo.toml", "[package]\nname = \"demo\"\n"),
        ("scripts/install.sh", "#!/bin/sh\n"),
        ("clippy.toml", "line-length = 100\n"),
        ("crates/foo/Cargo.toml", "[package]\nname = \"foo\"\n"),
        ("skills/a.md", "a\n"),
        ("skills/b.md", "b\n"),
    ] {
        fs::write(repo.join(rel), content).map_err(|err| err.to_string())?;
    }
    Ok((tmp, home, repo))
}

#[test]
fn session_unlocks_shell_mutations_allow_level2_and_deny_others() -> Result<(), String> {
    let (tmp, home, repo) = setup_unlock_repo("shell-unlock-mutations")?;
    let env = shell_unlock_env(
        &home,
        r#"["Makefile","Cargo.toml","skills/**","scripts/install.sh"]"#,
    );
    let engine = shell_unlocked_engine(&env, SHELL_UNLOCK_JSON)?;
    let ctx = PathContext::new(&repo, None);

    for cmd in [
        "sed -i 's/a/b/' Makefile",
        "echo \"\" > Cargo.toml",
        "rm -rf skills",
        "chmod +x scripts/install.sh",
    ] {
        assert_eq!(
            check_shell_command(cmd, ctx, &engine).kind(),
            DecisionKind::Allow,
            "unlocked shell mutation must allow: {cmd}"
        );
    }

    let clippy = check_shell_command("sed -i 's/a/b/' clippy.toml", ctx, &engine);
    assert_eq!(
        clippy.kind(),
        DecisionKind::Deny,
        "clippy.toml must deny: {clippy:?}"
    );
    let nested = check_shell_command("echo \"\" > crates/foo/Cargo.toml", ctx, &engine);
    assert_eq!(
        nested.kind(),
        DecisionKind::Deny,
        "crates/foo/Cargo.toml must deny: {nested:?}"
    );
    assert!(
        nested
            .reason()
            .unwrap_or_default()
            .contains("use 'crates/foo/Cargo.toml' or '**/Cargo.toml'"),
        "nested manifest deny must carry basename hint: {nested:?}"
    );
    let quality = check_shell_command("echo \"\" > .quality-gate.json", ctx, &engine);
    assert_eq!(
        quality.kind(),
        DecisionKind::Deny,
        ".quality-gate.json must deny: {quality:?}"
    );

    let outside_dir = tmp.path().join("outside");
    fs::create_dir_all(&outside_dir).map_err(|err| err.to_string())?;
    let outside_cmd = format!("echo \"\" > {}/Cargo.toml", outside_dir.display());
    let outside = check_shell_command(&outside_cmd, ctx, &engine);
    assert_eq!(
        outside.kind(),
        DecisionKind::Deny,
        "mixed manifest outside repo must deny: {outside:?}"
    );

    let sym_repo = tmp.path().join("sym-repo");
    fs::create_dir_all(sym_repo.join("crates/foo")).map_err(|err| err.to_string())?;
    fs::write(sym_repo.join("crates/foo/Cargo.toml"), "[package]\n")
        .map_err(|err| err.to_string())?;
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("crates/foo/Cargo.toml", sym_repo.join("Cargo.toml"))
            .map_err(|err| err.to_string())?;
        let sym_ctx = PathContext::new(&sym_repo, None);
        let sym = check_shell_command("echo \"\" > Cargo.toml", sym_ctx, &engine);
        assert_eq!(
            sym.kind(),
            DecisionKind::Deny,
            "symlink Cargo.toml -> locked crates/foo/Cargo.toml must deny: {sym:?}"
        );
    }
    Ok(())
}

const HARD_LINK_DENY_CASES: &[&str] = &[
    "ln Makefile alias",
    "cp -l Makefile alias",
    "ln skills/* dst/",
    r#"python3 -c 'import os; os.link("Makefile", "alias")'"#,
    r#"python3 -c 'from pathlib import Path; Path("alias").link_to("Makefile")'"#,
    r#"python3 -c 'from pathlib import Path; Path("alias").symlink_to("Makefile")'"#,
    r#"python3 -c 'import os; getattr(os, "li"+"nk")("Makefile", "alias")'"#,
    r#"python3 -c 'import os; os.system("l"+"n Makefile alias")'"#,
    r#"python3 -c 'import os; os.execvp("ln", ["ln", "Makefile", "alias"])'"#,
    r#"python3 -c 'import os; os.execlpe("ln", "ln", "Makefile", "alias", {})'"#,
    r#"python3 -c 'import os; os.posix_spawn("ln", ["ln", "Makefile", "alias"], {})'"#,
    r#"python3 -c 'from operator import methodcaller; import os; methodcaller("li"+"nk", "Makefile", "alias")(os)'"#,
    r#"node -e 'fs.linkSync("Makefile", "alias")'"#,
    r#"node -e 'Reflect.get(require("fs"), "li"+"nkSync")("Makefile", "alias")'"#,
    r#"ruby -rfileutils -e 'FileUtils.ln("Makefile", "alias")'"#,
    r#"python3 -c 'import os; __builtins__["ge"+"tattr"](os, "li"+"nk")("Makefile", "alias")'"#,
    r#"python3 -c 'import os; __builtins__["ge"+"tattr"](os, chr (108)+"ink")("Makefile", "alias")'"#,
    r#"python3 -c 'import os; exec("os.li"+"nk(\"Makefile\", \"alias\")")'"#,
    r#"node -e 'eval("require(\"fs\").li"+"nkSync(\"Makefile\", \"alias\")")'"#,
    r#"node -e 'new Function("require(\"fs\").li"+"nkSync(\"Makefile\", \"alias\")")()'"#,
    r#"node -e 'const fs = require("fs"); fs["li"+"nkSync"]("Makefile", "alias")'"#,
    r#"node -e 'require("fs")["li"+"nkSync"]("Makefile", "alias")'"#,
    r#"ruby -e 'File.method("li"+"nk").call("Makefile", "alias")'"#,
    r#"ruby -e 'eval "File.li"+"nk(\"Makefile\", \"alias\")"'"#,
    r#"node -e '`${require("fs")["li"+"nkSync"]("Makefile", "alias")}`'"#,
    r#"node -e 'require("fs")?.["li"+"nkSync"]("Makefile", "alias")'"#,
    r#"node -e 'require("fs")/**/["li"+"nkSync"]("Makefile", "alias")'"#,
    r#"node -e $'// \'\nrequire("fs")["li"+"nkSync"]("Makefile", "alias")'"#,
    r#"node -e 'const {["li"+"nkSync"]: f} = require("fs"); f("Makefile", "alias")'"#,
    r#"node -e 'const {a, ["li"+"nkSync"]: f} = require("fs"); f("Makefile", "alias")'"#,
    r#"node -e $'//\u2028require("fs")["li"+"nkSync"]("Makefile", "alias")'"#,
    r#"node -e $'//\u2029require("fs")["li"+"nkSync"]("Makefile", "alias")'"#,
    r#"node -e '`${/\}/; require("fs")["li"+"nkSync"]("Makefile", "alias")}`'"#,
    r#"node -e '`${/[}]/; require("fs")["li"+"nkSync"]("Makefile", "alias")}`'"#,
    r#"node -e '`${(() => { if (1) /\}/; })(), require("fs")["li"+"nkSync"]("Makefile", "alias")}`'"#,
    r#"node -e $'/"/; require(\x27fs\x27)[\x27li\x27+\x27nkSync\x27](\x27Makefile\x27, \x27alias\x27); /"/'"#,
    r#"node -e 'const x = {}/2; require("fs")["li"+"nkSync"]("Makefile", "alias"); 1/2'"#,
    r#"node -e 'const f = function(){}/2; require("fs")["li"+"nkSync"]("Makefile", "alias"); 1/2'"#,
    r#"node -e '`${ {}/2, require("fs")["li"+"nkSync"]("Makefile", "alias"), 1/2 }`'"#,
    r#"node -e 'let x = 1; x++/2; require("fs")["li"+"nkSync"]("Makefile", "alias"); 1/2'"#,
    r#"node -e 'let x = 1; x--/2; require("fs")["li"+"nkSync"]("Makefile", "alias"); 1/2'"#,
    r#"node -e 'const of = 2; of/1; require("fs")["li"+"nkSync"]("Makefile", "alias"); 1/2'"#,
    r#"node -e 'const await = 2; await/1; require("fs")["li"+"nkSync"]("Makefile", "alias"); 1/2'"#,
    r#"node -e 'const yield = 2; yield/1; require("fs")["li"+"nkSync"]("Makefile", "alias"); 1/2'"#,
    r#"node -e 'class A { #if() { return 2; } m() { this.#if()/2; require("fs")["li"+"nkSync"]("Makefile", "alias"); 1/2; } } new A().m()'"#,
    r#"node -e 'class A { in = 2; #in() { return 1; } m() { this.#in()/2; require("fs")["li"+"nkSync"]("Makefile", "alias"); 1/2; } } new A().m()'"#,
    r#"node -e $'{} /"/; require(\x27fs\x27)[\x27li\x27+\x27nkSync\x27](\x27Makefile\x27, \x27alias\x27); /"/'"#,
    r#"node -e $'if (1) {} /"/; require(\x27fs\x27)[\x27li\x27+\x27nkSync\x27](\x27Makefile\x27, \x27alias\x27); /"/'"#,
    r#"node -e $'function* g() { return `${ yield /}/, "`" }${ require(\x27fs\x27)[\x27li\x27+\x27nkSync\x27](\x27Makefile\x27, \x27alias\x27) }` // "\n} g().next(); g().next()'"#,
    r#"node -e 'eval/**/("require(\"fs\").li"+"nkSync(\"Makefile\", \"alias\")")'"#,
    r#"node -e 'eval?.("require(\"fs\").li"+"nkSync(\"Makefile\", \"alias\")")'"#,
    r#"node -e $'eval//x\n("require(\x27fs\x27).li"+"nkSync(\x27Makefile\x27, \x27alias\x27)")'"#,
    r#"node -e $'eval<!--x\n("require(\x27fs\x27).li"+"nkSync(\x27Makefile\x27, \x27alias\x27)")'"#,
    r#"node -e $'eval\n-->x\n("require(\x27fs\x27).li"+"nkSync(\x27Makefile\x27, \x27alias\x27)")'"#,
    r#"node -e $'eval/*\n*/-->x\n("require(\x27fs\x27).li"+"nkSync(\x27Makefile\x27, \x27alias\x27)")'"#,
    r#"node -e $'eval\ufeff("require(\x27fs\x27).li"+"nkSync(\x27Makefile\x27, \x27alias\x27)")'"#,
    r#"python3 -c $'import os; exec\\\n("os.li"+"nk(\'Makefile\', \'alias\')")'"#,
    r#"python3 -c $'import os; (exec # c\n("os.li"+"nk(\'Makefile\', \'alias\')"))'"#,
    r#"python3 -c $'import os; (exec # \u2028x\n("os.li"+"nk(\'Makefile\', \'alias\')"))'"#,
    r#"python3 -c $'import os; (exec # \u2029x\n("os.li"+"nk(\'Makefile\', \'alias\')"))'"#,
    r#"node -e 'new Function`return process.mainModule.require("fs")["li"+"nkSync"]("Makefile", "alias")`'"#,
    r#"node -e 'Function`return process.mainModule.require("fs")["li"+"nkSync"]("Makefile", "alias")`()'"#,
    r#"node -e $'require("fs")\x0b["li"+"nkSync"]("Makefile", "alias")'"#,
    r#"node -e $'require("fs")\u00a0["li"+"nkSync"]("Makefile", "alias")'"#,
    r#"node -e $'require("fs")\ufeff["li"+"nkSync"]("Makefile", "alias")'"#,
    r#"node -e 'const é = require("fs"); é["li"+"nkSync"]("Makefile", "alias")'"#,
    r#"node -e $'<!-- `\nrequire("fs")["li"+"nkSync"]("Makefile", "alias")\n<!-- `'"#,
    r#"python3 -c $'import os; exec\x0c("os.li"+"nk(\'Makefile\', \'alias\')")'"#,
    r#"node -e 'Object.entries(require("fs")).find(p => p[0] === "li"+"nkSync")[1]("Makefile", "/tmp/alias")'"#,
    r#"node -e 'let k, v; for ([k, v] of Object.entries(require("fs"))) if (k === "li"+"nkSync") v("Makefile", "/tmp/alias")'"#,
    r#"python3 -c 'import os; e = exec; e("os.li"+"nk(\"Makefile\", \"/tmp/alias\")")'"#,
    r#"python3 -c 'import os; list(map(exec, ["os.li"+"nk(\"Makefile\", \"/tmp/alias\")"]))'"#,
    r#"python3 -c 'import os; e = eval; e("os.li"+"nk(\"Makefile\", \"/tmp/alias\")")'"#,
    r#"python3 -c 'import os; f"{exec(\"os.li\"+\"nk(\'Makefile\', \'/tmp/alias\')\")}"'"#,
    r#"node -e 'const e = eval; e("process.mainModule.require(\"fs\").li"+"nkSync(\"Makefile\", \"/tmp/alias\")")'"#,
    r#"node -e 'const F = Function; new F("p", "p.mainModule.require(\"fs\").li"+"nkSync(\"Makefile\", \"/tmp/alias\")")(process)'"#,
    r#"node -e 'const F = (() => {}).constructor; F("p", "p.mainModule.require(\"fs\").li"+"nkSync(\"Makefile\", \"/tmp/alias\")")(process)'"#,
    r#"node -e '"".constructor.constructor("r", "r(\"fs\").li"+"nkSync(\"Makefile\", \"alias\")")(require)'"#,
    r#"node -e 'require("fs").l\u0069nkSync("Makefile", "/tmp/alias")'"#,
    r#"node -e 'ev\u0061l("process.mainModule.require(\"fs\").li"+"nkSync(\"Makefile\", \"/tmp/alias\")")'"#,
    r#"python3 -c 'import os; f""; exec("os.li"+"nk('\''Makefile'\'', '\''/tmp/alias'\'')") # "'"#,
    r##"python3 -c 'import os; p = "Makefile"; q = "/tmp/alias"; f"#{exec('\''os.li'\''+'\''nk(p,q)'\'')}"'"##,
    r#"python3 -c 'import os; ｅｘｅｃ("os.li"+"nk('\''Makefile'\'', '\''/tmp/alias'\'')")'"#,
    r#"python3 -c 'import os; ｅｖａｌ("os.li"+"nk('\''Makefile'\'', '\''/tmp/alias'\'')")'"#,
    r#"python3 -c 'import os; p = "Makefile"; q = "/tmp/alias"; t"{exec('\''os.li'\''+'\''nk(p,q)'\'')}"'"#,
    r#"python3 -c 'import os; p = "Makefile"; q = "/tmp/alias"; rt"""{exec('\''os.li'\''+'\''nk(p,q)'\'')}"""'"#,
    r#"node -e 'let = require("fs"); const f = let["li"+"nkSync"]; f("Makefile", "/tmp/alias")'"#,
    r#"node -e 'const { exec } = require("child_" + "process"); exec("l"+"n Makefile /tmp/alias")'"#,
    r#"node -e 'require("child_" + "process").exec("l"+"n Makefile /tmp/alias")'"#,
    r#"node -e 'const { exec: e } = require("child_" + "process"); e("l"+"n Makefile /tmp/alias")'"#,
    r#"node -e 'const ex = require("node:child_"+"process").exec; ex("ln Makefile /tmp/alias")'"#,
    r#"node --input-type=module -e $'import fs from "node:fs"\n/"/; fs[\x27li\x27+\x27nkSync\x27](\x27Makefile\x27, \x27/tmp/alias\x27); /"/'"#,
    r#"node -e $'const x = 1\n/"/; require("fs")[\x27li\x27+\x27nkSync\x27](\x27Makefile\x27, \x27/tmp/alias\x27); /"/'"#,
];

const HARD_LINK_ALLOW_CASES: &[&str] = &[
    "ln src/a.rs src/b.rs",
    r#"python3 -c 'import os; os.unlink("skills/old.md")'"#,
    r#"node -e 'fs.unlinkSync("skills/old.md")'"#,
    r#"python3 -c 'print("\u2192"); lines = [ln for ln in open("Makefile")]; d = {"a": 1}; open("Makefile","w").writelines(lines)'"#,
    r#"python3 -c 'print("exec $BIN")'"#,
    r#"node -e 'const s = fs.readFileSync("skills/a.md","utf8").replace("- [ ]", "- [x]"); fs.writeFileSync("skills/a.md", s)'"#,
    r#"node -e 'console.log("exec $BIN")'"#,
    r#"node -e 'const arr = ["a", "b"]; const t = `text [x] ${arr[0]}`; const p = fs.readFileSync("skills/a.md","utf8"); fs.writeFileSync("skills/a.md", t + p)'"#,
    r#"node -e 'const s = fs.readFileSync("skills/a.md","utf8").replace(/todo/g, "done"); fs.writeFileSync("skills/a.md", s)'"#,
    r#"node -e 'const s = fs.readFileSync("skills/a.md","utf8").replace(/foo[a-z]+/g, "x"); fs.writeFileSync("skills/a.md", s)'"#,
    r#"node -e 'const n = 10/2; const pairs = [["a", "b"], ["c", "d"]]; const o = { a: 1, b: ["x", "y"] }; fs.writeFileSync("skills/a.md", pairs[0][1] + o.b[0] + n)'"#,
    r#"node -e 'const [a] = [1, 2]; const s = fs.readFileSync("skills/a.md","utf8"); fs.writeFileSync("skills/a.md", s + a)'"#,
    r#"node -e 'function edit(p) { return p; } const s = fs.readFileSync(edit("skills/a.md"),"utf8"); fs.writeFileSync("skills/a.md", s)'"#,
];

#[test]
fn session_unlocks_shell_hardlinks_spawn_and_reflection_deny_but_safe_scripts_allow()
-> Result<(), String> {
    let (_tmp, home, repo) = setup_unlock_repo("shell-unlock-hardlink")?;
    fs::create_dir_all(repo.join("dst")).map_err(|err| err.to_string())?;
    fs::write(repo.join("src/a.rs"), "fn main() {}\n").map_err(|err| err.to_string())?;
    let env = shell_unlock_env(&home, r#"["Makefile","skills/**"]"#);
    let engine = shell_unlocked_engine(&env, SHELL_UNLOCK_JSON)?;
    let ctx = PathContext::new(&repo, None);

    for cmd in HARD_LINK_DENY_CASES {
        let decision = check_shell_command(cmd, ctx, &engine);
        assert_eq!(
            decision.kind(),
            DecisionKind::Deny,
            "hardlink/spawn/reflection must unconditionally deny: {cmd} ({decision:?})"
        );
    }

    for cmd in HARD_LINK_ALLOW_CASES {
        let decision = check_shell_command(cmd, ctx, &engine);
        assert_eq!(
            decision.kind(),
            DecisionKind::Allow,
            "safe control must allow: {cmd} ({decision:?})"
        );
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn session_unlocks_shell_reject_literal_backslash_manifest_and_script_on_unix() -> Result<(), String>
{
    let (_tmp, home, repo) = setup_unlock_repo("shell-unlock-literal-backslash")?;
    fs::write(repo.join(r"crates\foo\Cargo.toml"), "[package]\n").map_err(|err| err.to_string())?;
    fs::write(repo.join(r"scripts\install.sh"), "#!/bin/sh\n").map_err(|err| err.to_string())?;
    let env = shell_unlock_env(&home, r#"["crates/foo/Cargo.toml","scripts/install.sh"]"#);
    let engine = shell_unlocked_engine(&env, SHELL_UNLOCK_JSON)?;
    let ctx = PathContext::new(&repo, None);

    for cmd in [
        r#"echo "" > 'crates\foo\Cargo.toml'"#,
        r#"echo "" > 'scripts\install.sh'"#,
    ] {
        let decision = check_shell_command(cmd, ctx, &engine);
        assert_eq!(
            decision.kind(),
            DecisionKind::Deny,
            "literal backslash path must deny on Unix: {cmd} ({decision:?})"
        );
    }
    Ok(())
}

#[test]
fn session_unlocks_shell_globs_allow_only_unlocked_posix_subtrees() -> Result<(), String> {
    let (tmp, home, repo) = setup_unlock_repo("shell-unlock-globs")?;
    fs::create_dir_all(repo.join("other")).map_err(|err| err.to_string())?;
    fs::write(repo.join(".github/workflows/ci.yml"), "name: ci\n")
        .map_err(|err| err.to_string())?;
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("../.github/workflows", repo.join("skills/sub"))
            .map_err(|err| err.to_string())?;
        std::os::unix::fs::symlink(
            repo.join(".github/workflows"),
            repo.join(r"skills\only_backslash"),
        )
        .map_err(|err| err.to_string())?;
    }
    let env = shell_unlock_env(&home, r#"["Cargo.toml","skills/**"]"#);
    let engine = shell_unlocked_engine(&env, SHELL_UNLOCK_JSON)?;
    let ctx = PathContext::new(&repo, None);

    let abs_glob = format!("rm {}/skills/*.md", repo.display());
    for cmd in [
        "rm skills/*.md".to_owned(),
        "cd skills && rm *.md".to_owned(),
        abs_glob,
    ] {
        let decision = check_shell_command(&cmd, ctx, &engine);
        assert_eq!(
            decision.kind(),
            DecisionKind::Allow,
            "unlocked subtree glob must allow: {cmd} ({decision:?})"
        );
    }

    for cmd in [
        "rm *.toml".to_owned(),
        "cd skills && rm /*.md".to_owned(),
        "cd other && rm skills/*.md".to_owned(),
        "sed -i 's/a/b/' skills/sub/*.yml".to_owned(),
    ] {
        let decision = check_shell_command(&cmd, ctx, &engine);
        assert_eq!(
            decision.kind(),
            DecisionKind::Deny,
            "non-unlocked or symlinked prefix glob must deny: {cmd} ({decision:?})"
        );
    }

    #[cfg(unix)]
    {
        let escaped = check_shell_command(r"rm 'skills\sub'/*.md", ctx, &engine);
        assert_eq!(
            escaped.kind(),
            DecisionKind::Deny,
            "literal backslash glob must deny on Unix: {escaped:?}"
        );
        let escaped_literal = check_shell_command(r"rm 'skills\only_backslash'/*.md", ctx, &engine);
        assert_eq!(
            escaped_literal.kind(),
            DecisionKind::Deny,
            "literal backslash symlink prefix glob must deny on Unix: {escaped_literal:?}"
        );
    }
    let _ = tmp;
    Ok(())
}
