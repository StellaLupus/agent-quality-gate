//! Adversarial integration tests for the POSIX/Bash AST shell guard (`src/guards/shell.rs`).

mod common;

use std::fs;
use std::path::Path;

use common::TempDir;
use quality_guard::DecisionKind;
use quality_guard::guards::paths::PathContext;
use quality_guard::guards::shell::{MAX_SHELL_CMD_BYTES, check_shell_command};
use quality_guard::policy::{GuardEnv, PolicyEngine, Scope};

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
    PolicyEngine::load(Scope::Global, Path::new("/nonexistent"), env).map_err(|err| err.to_string())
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

    let level2_cases = [
        "git commit -F /tmp/msg.txt",
        "git commit --file /tmp/msg.txt",
        "git commit -t /tmp/tpl",
        "git commit -C HEAD",
        "git commit --reuse-message=HEAD",
        "git commit --amend --no-edit",
    ];
    for cmd in level2_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::ForceAsk,
            "interactive should force_ask non-static commit: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &strict).kind(),
            DecisionKind::Deny,
            "strict should deny non-static commit: {cmd}"
        );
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
        "PYTHONPATH",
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
            DecisionKind::ForceAsk,
            "interactive should force_ask: {cmd}"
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
        "rm .agents/{a,b}",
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
fn escalates_indirect_and_global_mutators_and_denies_level1_heredoc_patches() -> Result<(), String>
{
    let (tmp, interactive, strict, _global) = setup_workspace("indirect-mutators")?;
    let repo = tmp.path().join("repo");
    let ctx = PathContext::new(&repo, None);

    let indirect = [
        "git apply /tmp/p",
        "patch -p1 < /tmp/p",
        "git reset --hard",
        "git clean -fd",
    ];
    for cmd in indirect {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::ForceAsk,
            "interactive should force_ask indirect mutator: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &strict).kind(),
            DecisionKind::Deny,
            "strict should deny indirect mutator: {cmd}"
        );
    }

    let git_apply_l1 = "git apply <<'EOF'\n--- a/.quality-gate.json\n+++ b/.quality-gate.json\n@@ -1 +1 @@\n-{}\n+{}\nEOF";
    assert_eq!(
        check_shell_command(git_apply_l1, ctx, &interactive).kind(),
        DecisionKind::Deny
    );

    let patch_l1 = "patch -p1 <<'EOF'\n--- a/.agents/hooks.json\n+++ b/.agents/hooks.json\n@@ -1 +1 @@\n-{}\n+{}\nEOF";
    assert_eq!(
        check_shell_command(patch_l1, ctx, &interactive).kind(),
        DecisionKind::Deny
    );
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
        "cp -l -t .agents /tmp/evil",
        "cp -l --target-directory=.agents /tmp/evil",
        "cp /tmp/evil .quality-gate.json -S .bak",
        "ln --target-directory=.agents /tmp/evil",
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
    let level2_cases = [
        "sed -i -fscript.sed Cargo.toml",
        "gawk -i inplace -f script.awk Cargo.toml",
        "git restore .github",
        r#"git commit -m "$(cat /tmp/msg)""#,
        "rm .github/workflo*/*.yml",
        "rm */Cargo.toml",
    ];
    for cmd in level2_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::ForceAsk,
            "interactive should force_ask: {cmd}"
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
        "cp -l -t.agents /tmp/evil",
        "cp -lt.agents /tmp/evil",
        "mv -t.agents /tmp/evil",
        "ln -t.agents /tmp/evil",
        "install -t.agents /tmp/evil",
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
        "echo \\\n# '",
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
    let (tmp, interactive, strict, _global) = setup_workspace("reg-arb-2")?;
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

    // F3: opaque echo/printf piped into `git commit -F -` escalates (ForceAsk in interactive, Deny in strict).
    let git_opaque_pipes = [
        "echo -e '[skip ci]' | git commit -F -",
        "printf '%b' '[skip ci]' | git commit -F -",
        r"printf '\x5bskip ci]' | git commit -F -",
    ];
    for cmd in git_opaque_pipes {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::ForceAsk,
            "interactive should force_ask opaque git commit pipe: {cmd}"
        );
        assert_eq!(
            check_shell_command(cmd, ctx, &strict).kind(),
            DecisionKind::Deny,
            "strict should deny opaque git commit pipe: {cmd}"
        );
    }
    Ok(())
}

#[test]
fn regression_round3_preparse_env_pipes_indirect_and_flags() -> Result<(), String> {
    let (tmp, interactive, strict, _global) = setup_workspace("reg-r3")?;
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

    // F4/F7: xargs --arg-file and dynamic heredoc/here-string in git commit -F -
    let level2_cases = [
        "xargs --arg-file /tmp/list rm",
        r#"git commit -F - <<< "$MSG""#,
        "git commit -F - <<EOF\n$MSG\nEOF",
    ];
    for cmd in level2_cases {
        assert_eq!(
            check_shell_command(cmd, ctx, &interactive).kind(),
            DecisionKind::ForceAsk,
            "interactive should force_ask: {cmd}"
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
            DecisionKind::ForceAsk,
            "interactive should force_ask >& redirect: {cmd}"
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
