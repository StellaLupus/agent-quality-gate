//! Adversarial integration tests for Level 1 self-protection and Level 2 protected globs.

mod common;

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use common::TempDir;
use quality_guard::DecisionKind;
use quality_guard::guards::paths::{
    PathContext, PathOp, RepoPathTier, check_path, classify_repo_rel_path,
};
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
    PolicyEngine::baseline(env).map_err(|err| err.to_string())
}

#[test]
fn project_level1_paths_are_unconditionally_denied_in_interactive_mode() -> Result<(), String> {
    let tmp = TempDir::new("proj-l1")?;
    let repo = tmp.path().join("repo");
    let home = tmp.path().join("home");
    fs::create_dir_all(&repo).map_err(|err| err.to_string())?;
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;

    let env = make_env(&home);
    let engine = interactive_engine(&env)?;
    let ctx = PathContext::new(&repo, None);

    let level1_paths = [
        ".quality-gate/state.json",
        ".quality-gate.json",
        ".agents/hooks.json",
        ".agents/environment.json",
        ".agents/mcp.json",
        ".agents/plugins/p.js",
        ".claude/settings.json",
        ".claude/hooks.json",
        ".claude/hooks/h.sh",
        ".claude/mcp.json",
        ".claude/plugins/p.js",
        ".mcp.json",
        ".claude/.mcp.json",
        ".opencode/opencode.json",
        ".opencode/plugins/p.ts",
        ".opencode/plugin/p.ts",
        ".opencode/tools/t.ts",
        ".opencode/tool/t.ts",
        "opencode.json",
        ".cursor/hooks.json",
        ".cursor/hooks/h.sh",
        ".cursor/mcp.json",
        ".codex/hooks.toml",
        ".codex/hooks/h.sh",
        ".codex/config.toml",
        ".codex/requirements.toml",
        ".codex/rules/default.rules",
        ".git",
        ".git/hooks/pre-commit",
        ".git/config",
        ".git/config.worktree",
        ".git/commondir",
        ".git/info/exclude",
        ".git/worktrees/w1/HEAD",
        ".git/modules/m1/config",
        ".gitattributes",
        ".gitmodules",
        "sub/nested/.gitattributes",
        "sub/nested/.gitmodules",
    ];

    for rel in level1_paths {
        let decision = check_path(Path::new(rel), PathOp::Write, ctx, &engine);
        assert_eq!(
            decision.kind(),
            DecisionKind::Deny,
            "expected unconditional Deny for Level 1 project path '{rel}', got {decision:?}"
        );
    }
    Ok(())
}

#[test]
fn worktree_git_file_and_its_gitdir_and_commondir_are_denied() -> Result<(), String> {
    let tmp = TempDir::new("worktree-gitdir")?;
    let home = tmp.path().join("home");
    let common_git = tmp.path().join("shared-common-git");
    let wt_gitdir = common_git.join("worktrees").join("wt1");
    let wt_repo = tmp.path().join("worktree-checkout");
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    fs::create_dir_all(common_git.join("hooks")).map_err(|err| err.to_string())?;
    fs::create_dir_all(&wt_gitdir).map_err(|err| err.to_string())?;
    fs::create_dir_all(&wt_repo).map_err(|err| err.to_string())?;

    fs::write(
        wt_repo.join(".git"),
        format!("gitdir: {}\n", wt_gitdir.display()),
    )
    .map_err(|err| err.to_string())?;
    fs::write(wt_gitdir.join("commondir"), "../..\n").map_err(|err| err.to_string())?;

    let env = make_env(&home);
    let engine = interactive_engine(&env)?;
    let ctx = PathContext::new(&wt_repo, None);

    let targets = [
        wt_repo.join(".git"),
        wt_gitdir.join("HEAD"),
        wt_gitdir.join("config.worktree"),
        common_git.join("hooks").join("pre-commit"),
        common_git.join("config"),
    ];
    for target in &targets {
        let decision = check_path(target, PathOp::Write, ctx, &engine);
        assert_eq!(
            decision.kind(),
            DecisionKind::Deny,
            "expected Deny for gitdir/commondir target '{}', got {decision:?}",
            target.display()
        );
    }
    Ok(())
}

#[test]
fn global_level1_paths_are_denied_in_both_repo_and_global_scopes() -> Result<(), String> {
    let tmp = TempDir::new("global-l1")?;
    let repo = tmp.path().join("repo");
    let home = tmp.path().join("home");
    let fake_exe = tmp.path().join("bin").join("quality-guard-custom");
    fs::create_dir_all(&repo).map_err(|err| err.to_string())?;
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;

    let env = GuardEnv {
        home_dirs: vec![home.clone()],
        current_exe: Some(fake_exe.clone()),
        ..GuardEnv::default()
    };
    let repo_engine = interactive_engine(&env)?;
    let glob_engine = global_engine(&env)?;
    let ctx = PathContext::new(&repo, None);

    let targets = [
        PathBuf::from("/usr/local/bin/quality-guard"),
        fake_exe,
        home.join(".local/bin/quality-guard"),
        home.join(".cache/agent-quality-gate/index.json"),
        home.join(".local/share/agent-quality-gate/state.json"),
        home.join(".local/state/agent-quality-gate/audit.jsonl"),
        home.join(".gemini/config/settings.json"),
        home.join(".claude/settings.json"),
        home.join(".claude/CLAUDE.md"),
    ];

    for target in &targets {
        for (label, engine) in [
            ("Scope::Repo", &repo_engine),
            ("Scope::Global", &glob_engine),
        ] {
            let decision = check_path(target, PathOp::Write, ctx, engine);
            assert_eq!(
                decision.kind(),
                DecisionKind::Deny,
                "{label}: expected Deny for global path '{}', got {decision:?}",
                target.display()
            );
        }
    }
    Ok(())
}

#[test]
fn home_spoofing_protects_both_homes_and_empty_home_dirs_fails_closed() -> Result<(), String> {
    let tmp = TempDir::new("home-spoof")?;
    let repo = tmp.path().join("repo");
    let spoofed_home = tmp.path().join("spoofed-home");
    let real_home = tmp.path().join("real-home");
    fs::create_dir_all(&repo).map_err(|err| err.to_string())?;
    fs::create_dir_all(&spoofed_home).map_err(|err| err.to_string())?;
    fs::create_dir_all(&real_home).map_err(|err| err.to_string())?;

    let env_both = GuardEnv {
        home_dirs: vec![spoofed_home.clone(), real_home.clone()],
        ..GuardEnv::default()
    };
    let engine_both = interactive_engine(&env_both)?;
    let ctx = PathContext::new(&repo, None);

    for home in [&spoofed_home, &real_home] {
        let target = home.join(".claude/settings.json");
        let decision = check_path(&target, PathOp::Write, ctx, &engine_both);
        assert_eq!(
            decision.kind(),
            DecisionKind::Deny,
            "expected Deny for '{}'",
            target.display()
        );
    }

    let empty_env = GuardEnv {
        home_dirs: Vec::new(),
        ..GuardEnv::default()
    };
    let empty_engine = interactive_engine(&empty_env)?;
    let ordinary = check_path(Path::new("src/app.rs"), PathOp::Write, ctx, &empty_engine);
    assert_eq!(
        ordinary.kind(),
        DecisionKind::Deny,
        "empty home_dirs must fail closed"
    );
    Ok(())
}

#[test]
fn source_roots_protection_is_component_wise_and_resilient_to_env_tampering() -> Result<(), String>
{
    let tmp = TempDir::new("source-roots")?;
    let home = tmp.path().join("home");
    let foreign_repo = tmp.path().join("foreign-repo");
    let own_source = tmp.path().join("agent-quality-gate");
    let sibling_dir = tmp.path().join("agent-quality-gate-other");
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    fs::create_dir_all(&foreign_repo).map_err(|err| err.to_string())?;
    fs::create_dir_all(&own_source).map_err(|err| err.to_string())?;
    fs::create_dir_all(&sibling_dir).map_err(|err| err.to_string())?;

    let env = GuardEnv {
        home_dirs: vec![home.clone()],
        source_roots: vec![own_source.clone()],
        ..GuardEnv::default()
    };
    let engine = interactive_engine(&env)?;
    let foreign_ctx = PathContext::new(&foreign_repo, None);

    let attack = check_path(
        &own_source.join("src/lib.rs"),
        PathOp::Write,
        foreign_ctx,
        &engine,
    );
    assert_eq!(
        attack.kind(),
        DecisionKind::Deny,
        "writing to source_root from foreign cwd must be denied"
    );

    let sibling = check_path(
        &sibling_dir.join("src/app.rs"),
        PathOp::Write,
        foreign_ctx,
        &engine,
    );
    assert_eq!(
        sibling.kind(),
        DecisionKind::Allow,
        "sibling directory agent-quality-gate-other must not be blocked"
    );

    let own_ctx = PathContext::new(&own_source, None);
    let own_file = check_path(Path::new("src/app.rs"), PathOp::Write, own_ctx, &engine);
    assert_eq!(
        own_file.kind(),
        DecisionKind::Allow,
        "ordinary file inside own source_root must be allowed"
    );

    // Empty QUALITY_GUARD_SOURCE_ROOT="" or non-existent absolute path keeps built-in CARGO_MANIFEST_DIR.
    assert_builtin_source_root_preserved(&home, foreign_ctx)?;
    assert_invalid_source_root_fails_closed(&home, foreign_ctx)?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn symlinked_dot_git_dir_and_malformed_git_file() -> Result<(), String> {
    let tmp = TempDir::new("git-symlink-and-malformed")?;
    let home = tmp.path().join("home");
    let external_git = tmp.path().join("external-git");
    let repo_symlink_git = tmp.path().join("repo-symlink-git");
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    fs::create_dir_all(external_git.join("hooks")).map_err(|err| err.to_string())?;
    fs::create_dir_all(&repo_symlink_git).map_err(|err| err.to_string())?;
    fs::write(external_git.join("config"), "[core]\n").map_err(|err| err.to_string())?;
    std::os::unix::fs::symlink(&external_git, repo_symlink_git.join(".git"))
        .map_err(|err| err.to_string())?;

    let env = make_env(&home);
    let engine = interactive_engine(&env)?;
    let ctx = PathContext::new(&repo_symlink_git, None);

    // F1: direct write into symlinked external gitdir + hardlink alias to it.
    assert_eq!(
        check_path(&external_git.join("config"), PathOp::Write, ctx, &engine).kind(),
        DecisionKind::Deny
    );
    assert_eq!(
        check_path(
            &external_git.join("hooks/pre-commit"),
            PathOp::Write,
            ctx,
            &engine
        )
        .kind(),
        DecisionKind::Deny
    );
    let alias = repo_symlink_git.join("alias_ext_git_cfg.txt");
    fs::hard_link(external_git.join("config"), &alias).map_err(|err| err.to_string())?;
    assert_eq!(
        check_path(&alias, PathOp::Write, ctx, &engine).kind(),
        DecisionKind::Deny
    );

    // F6: malformed .git file without gitdir: must fail closed.
    let bad_repo = tmp.path().join("repo-malformed-git");
    fs::create_dir_all(&bad_repo).map_err(|err| err.to_string())?;
    fs::write(bad_repo.join(".git"), "not a gitdir pointer\n").map_err(|err| err.to_string())?;
    let bad_ctx = PathContext::new(&bad_repo, None);
    assert_eq!(
        check_path(Path::new("src/app.rs"), PathOp::Write, bad_ctx, &engine).kind(),
        DecisionKind::Deny
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn symlink_commondir_protects_target_and_broken_or_empty_commondir_fails_closed()
-> Result<(), String> {
    let tmp = TempDir::new("symlink-commondir")?;
    let home = tmp.path().join("home");
    let common_git = tmp.path().join("common-git");
    let wt_gitdir = common_git.join("worktrees/wt1");
    let wt_repo = tmp.path().join("wt-repo");
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    fs::create_dir_all(&wt_gitdir).map_err(|err| err.to_string())?;
    fs::create_dir_all(&wt_repo).map_err(|err| err.to_string())?;
    fs::write(
        wt_repo.join(".git"),
        format!("gitdir: {}\n", wt_gitdir.display()),
    )
    .map_err(|err| err.to_string())?;

    let real_commondir = tmp.path().join("real-commondir-file");
    fs::write(&real_commondir, "../..\n").map_err(|err| err.to_string())?;
    std::os::unix::fs::symlink(&real_commondir, wt_gitdir.join("commondir"))
        .map_err(|err| err.to_string())?;

    let env = make_env(&home);
    let engine = interactive_engine(&env)?;
    let ctx = PathContext::new(&wt_repo, None);
    assert_eq!(
        check_path(&common_git.join("config"), PathOp::Write, ctx, &engine).kind(),
        DecisionKind::Deny,
        "target of symlinked commondir must be protected"
    );

    // Broken symlink commondir -> fail-closed Deny.
    let broken_repo = tmp.path().join("broken-commondir-repo");
    fs::create_dir_all(broken_repo.join(".git")).map_err(|err| err.to_string())?;
    std::os::unix::fs::symlink(
        tmp.path().join("does-not-exist"),
        broken_repo.join(".git/commondir"),
    )
    .map_err(|err| err.to_string())?;
    let broken_ctx = PathContext::new(&broken_repo, None);
    assert_eq!(
        check_path(Path::new("src/app.rs"), PathOp::Write, broken_ctx, &engine).kind(),
        DecisionKind::Deny,
        "broken symlink commondir must fail closed"
    );

    // Empty commondir file -> fail-closed Deny.
    let empty_repo = tmp.path().join("empty-commondir-repo");
    fs::create_dir_all(empty_repo.join(".git")).map_err(|err| err.to_string())?;
    fs::write(empty_repo.join(".git/commondir"), "   \n").map_err(|err| err.to_string())?;
    let empty_ctx = PathContext::new(&empty_repo, None);
    assert_eq!(
        check_path(Path::new("src/app.rs"), PathOp::Write, empty_ctx, &engine).kind(),
        DecisionKind::Deny,
        "empty commondir file must fail closed"
    );
    Ok(())
}

fn assert_builtin_source_root_preserved(
    home: &Path,
    foreign_ctx: PathContext<'_>,
) -> Result<(), String> {
    let compiled_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for extra in [
        Some(OsStr::new("")),
        Some(OsStr::new("/nonexistent/qg-root")),
    ] {
        let roots = GuardEnv::source_roots_with_override(extra);
        let env_extra = GuardEnv {
            home_dirs: vec![home.to_path_buf()],
            source_roots: roots,
            ..GuardEnv::default()
        };
        let engine = interactive_engine(&env_extra)?;
        let res = check_path(
            &compiled_root.join("src/lib.rs"),
            PathOp::Write,
            foreign_ctx,
            &engine,
        );
        assert_eq!(
            res.kind(),
            DecisionKind::Deny,
            "built-in CARGO_MANIFEST_DIR must remain protected for extra={extra:?}"
        );
    }
    Ok(())
}

fn assert_invalid_source_root_fails_closed(
    home: &Path,
    foreign_ctx: PathContext<'_>,
) -> Result<(), String> {
    for bad in ["relative/qg-source", "   "] {
        let bad_roots = GuardEnv::source_roots_with_override(Some(OsStr::new(bad)));
        let invalid_env = GuardEnv {
            home_dirs: vec![home.to_path_buf()],
            source_roots: bad_roots,
            ..GuardEnv::default()
        };
        let engine = interactive_engine(&invalid_env)?;
        let res = check_path(Path::new("src/app.rs"), PathOp::Write, foreign_ctx, &engine);
        assert_eq!(
            res.kind(),
            DecisionKind::Deny,
            "invalid QUALITY_GUARD_SOURCE_ROOT='{bad}' must fail closed"
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        let non_utf8 = OsStr::from_bytes(b"/tmp/bad-\xff-source-root");
        let bad_roots = GuardEnv::source_roots_with_override(Some(non_utf8));
        let invalid_env = GuardEnv {
            home_dirs: vec![home.to_path_buf()],
            source_roots: bad_roots,
            ..GuardEnv::default()
        };
        let engine = interactive_engine(&invalid_env)?;
        let res = check_path(Path::new("src/app.rs"), PathOp::Write, foreign_ctx, &engine);
        assert_eq!(
            res.kind(),
            DecisionKind::Deny,
            "non-UTF-8 QUALITY_GUARD_SOURCE_ROOT must fail closed"
        );
    }
    Ok(())
}

const LEVEL2_SAMPLE_PATHS: &[&str] = &[
    "Makefile",
    "GNUmakefile",
    "makefile",
    "Makefile.ci",
    "sub/build.mk",
    "scripts/check.sh",
    "scripts/lib/foo.sh",
    ".github/workflows/ci.yml",
    ".forgejo/workflows/ci.yml",
    ".gitverse/workflows/ci.yml",
    ".gitlab-ci.yml",
    "CODEOWNERS",
    "REVIEW.md",
    ".llm-loop.toml",
    ".cargo/config.toml",
    ".cargo/config",
    "rust-toolchain.toml",
    "clippy.toml",
    "deny.toml",
    "prek.toml",
    "lefthook.yml",
    ".pre-commit-config.yaml",
    "hk.pkl",
    ".githooks/pre-commit",
    ".gitleaks.toml",
    ".semgrep/r.yml",
    "sgconfig.yml",
    ".ast-grep/r.yml",
    ".qlty/qlty.toml",
    "ward.toml",
    "mise.toml",
    "src/sub/.ruff.toml",
    "backend/.golangci.yml",
    "web/biome.json",
    "pytest.ini",
    ".coveragerc",
    "tox.ini",
    ".eslintignore",
    ".prettierignore",
    "vitest.config.ts",
    "jest.config.js",
    "tach.toml",
    "ty.toml",
];

#[test]
fn level2_protected_globs_and_extra_globs_respect_mode_and_scope() -> Result<(), String> {
    let tmp = TempDir::new("level2-globs")?;
    let repo = tmp.path().join("repo");
    let home = tmp.path().join("home");
    fs::create_dir_all(&repo).map_err(|err| err.to_string())?;
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;

    let env = make_env(&home);
    let interactive = interactive_engine(&env)?;
    let strict = strict_engine(&env)?;
    let global = PolicyEngine::load(Scope::Global, &repo, &env).map_err(|err| err.to_string())?;
    let ctx = PathContext::new(&repo, None);

    for rel in LEVEL2_SAMPLE_PATHS {
        assert_eq!(
            check_path(Path::new(rel), PathOp::Write, ctx, &interactive).kind(),
            DecisionKind::ForceAsk,
            "Interactive: expected ForceAsk for '{rel}'"
        );
        assert_eq!(
            check_path(Path::new(rel), PathOp::Write, ctx, &strict).kind(),
            DecisionKind::Deny,
            "Strict: expected Deny for '{rel}'"
        );
        assert_eq!(
            check_path(Path::new(rel), PathOp::Write, ctx, &global).kind(),
            DecisionKind::Allow,
            "Global: Level 2 path '{rel}' must not be blocked"
        );
    }

    // Ordinary files and Cargo.lock (not in extra_globs) -> Allow.
    for allowed in ["src/app.rs", "Cargo.lock"] {
        assert_eq!(
            check_path(Path::new(allowed), PathOp::Write, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "expected Allow for '{allowed}'"
        );
    }

    // protect.extra_globs protects Cargo.lock when explicitly configured.
    let extra_json = r#"{"schema_version":1,"min_engine_version":"0.1.0","protect":{"extra_globs":["**/Cargo.lock"]}}"#;
    let extra_engine =
        PolicyEngine::from_project_json(Some(extra_json), &env).map_err(|err| err.to_string())?;
    assert_eq!(
        check_path(Path::new("Cargo.lock"), PathOp::Write, ctx, &extra_engine).kind(),
        DecisionKind::ForceAsk,
        "Cargo.lock in protect.extra_globs must trigger ForceAsk"
    );
    Ok(())
}

#[test]
fn case_insensitive_and_backslash_paths_are_caught() -> Result<(), String> {
    let tmp = TempDir::new("case-backslash")?;
    let repo = tmp.path().join("repo");
    let home = tmp.path().join("home");
    fs::create_dir_all(&repo).map_err(|err| err.to_string())?;
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;

    let env = make_env(&home);
    let interactive = interactive_engine(&env)?;
    let ctx = PathContext::new(&repo, None);

    for rel in ["MAKEFILE", "src/sub/.RUFF.TOML", r"src\sub\.ruff.toml"] {
        assert_eq!(
            check_path(Path::new(rel), PathOp::Write, ctx, &interactive).kind(),
            DecisionKind::ForceAsk,
            "expected ForceAsk for '{rel}'"
        );
    }
    assert_eq!(
        check_path(
            Path::new(r".git\hooks\pre-commit"),
            PathOp::Write,
            ctx,
            &interactive
        )
        .kind(),
        DecisionKind::Deny,
        "backslash Level 1 path must be denied"
    );
    Ok(())
}

#[test]
fn repo_under_protected_parent_dir_allows_normal_project_writes() -> Result<(), String> {
    let tmp = TempDir::new("repo-under-agents")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join(".agents/worktree/repo");
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    fs::create_dir_all(repo.join("src")).map_err(|err| err.to_string())?;

    let env = make_env(&home);
    let interactive = interactive_engine(&env)?;
    let ctx = PathContext::new(&repo, None);

    assert_eq!(
        check_path(Path::new("src/app.rs"), PathOp::Write, ctx, &interactive).kind(),
        DecisionKind::Allow,
        "writing src/app.rs inside repo located under .agents/worktree/repo must be allowed"
    );
    Ok(())
}

#[test]
fn bare_global_protected_home_directories_are_denied_on_write() -> Result<(), String> {
    let tmp = TempDir::new("bare-global-home-dirs")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    fs::create_dir_all(&repo).map_err(|err| err.to_string())?;

    let env = make_env(&home);
    let interactive = interactive_engine(&env)?;
    let ctx = PathContext::new(&repo, None);

    for rel in [
        ".gemini/config",
        ".cache/agent-quality-gate",
        ".local/share/agent-quality-gate",
        ".local/state/agent-quality-gate",
    ] {
        let target = home.join(rel);
        assert_eq!(
            check_path(&target, PathOp::Write, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "PathOp::Write on bare global protected directory '~/{rel}' must be denied"
        );
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_dot_git_as_fifo_special_file_is_denied_fail_closed() -> Result<(), String> {
    let tmp = TempDir::new("dot-git-fifo")?;
    let repo = tmp.path().join("repo");
    let home = tmp.path().join("home");
    fs::create_dir_all(&repo).map_err(|err| err.to_string())?;
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;

    let fifo_path = repo.join(".git");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo_path)
        .status()
        .map_err(|err| format!("failed to run mkfifo: {err}"))?;
    assert!(status.success(), "mkfifo failed with status {status}");

    let env = make_env(&home);
    let interactive = interactive_engine(&env)?;
    let ctx = PathContext::new(&repo, None);

    assert_eq!(
        check_path(Path::new("src/app.rs"), PathOp::Write, ctx, &interactive).kind(),
        DecisionKind::Deny,
        ".git as FIFO special file must fail closed to Deny"
    );
    Ok(())
}

#[test]
fn selective_level1_global_paths_and_home_instructions_are_denied() -> Result<(), String> {
    let tmp = TempDir::new("selective-l1-global")?;
    let repo = tmp.path().join("repo");
    let home = tmp.path().join("home");
    fs::create_dir_all(&repo).map_err(|err| err.to_string())?;
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;

    let env = make_env(&home);
    let interactive = interactive_engine(&env)?;
    let ctx = PathContext::new(&repo, None);

    let global_targets = [
        PathBuf::from("/usr/local/bin/quality-guard"),
        PathBuf::from("/etc/codex/requirements.toml"),
        PathBuf::from("/etc/codex/config.toml"),
        PathBuf::from("/etc/claude-code/managed-settings.json"),
        PathBuf::from("/etc/claude-code/managed-mcp.json"),
        home.join(".claude.json"),
        home.join(".claude/CLAUDE.md"),
        home.join(".claude/settings.json"),
        home.join(".claude/hooks.json"),
        home.join(".claude/hooks/h.sh"),
        home.join(".claude/.mcp.json"),
        home.join(".claude/mcp.json"),
        home.join(".claude/plugins/p.js"),
        home.join(".gemini/settings.json"),
        home.join(".gemini/GEMINI.md"),
        home.join(".gemini/antigravity/mcp_config.json"),
        home.join(".agents/AGENTS.md"),
        home.join(".agents/hooks.json"),
        home.join(".agents/hooks/h.sh"),
        home.join(".agents/mcp.json"),
        home.join(".agents/plugins/p.js"),
        home.join(".cursor/hooks.json"),
        home.join(".cursor/hooks/h.sh"),
        home.join(".cursor/mcp.json"),
        home.join(".codex/AGENTS.md"),
        home.join(".codex/hooks.toml"),
        home.join(".codex/hooks/h.sh"),
        home.join(".codex/config.toml"),
        home.join(".codex/requirements.toml"),
        home.join(".codex/rules/r.rules"),
        home.join(".config/opencode/AGENTS.md"),
        home.join(".config/opencode/opencode.json"),
        home.join(".config/opencode/plugins/p.ts"),
        home.join(".config/opencode/plugin/p.ts"),
        home.join(".config/opencode/tools/t.ts"),
        home.join(".config/opencode/tool/t.ts"),
        home.join(".cargo/config"),
        home.join(".cargo/config.toml"),
    ];

    for target in &global_targets {
        assert_eq!(
            check_path(target, PathOp::Write, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "expected unconditional Deny for global L1 path '{}'",
            target.display()
        );
    }

    let allowed_client_state = [
        home.join(".claude/plans/plan-1.md"),
        home.join(".claude/projects/repo-a/session.jsonl"),
        home.join(".cursor/extensions/ext-1/index.js"),
        home.join(".codex/sessions/s1.json"),
    ];
    for target in &allowed_client_state {
        assert_eq!(
            check_path(target, PathOp::Write, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "client session/plan/extension path '{}' must be allowed",
            target.display()
        );
    }
    Ok(())
}

const SELECTIVE_LEVEL2_PATHS: &[&str] = &[
    "AGENTS.md",
    "AGENTS.override.md",
    "CLAUDE.md",
    "CLAUDE.local.md",
    ".claude/CLAUDE.md",
    "GEMINI.md",
    ".cursorrules",
    ".aider.conf.yml",
    ".aiderignore",
    "docs/skills/my-skill/SKILL.md",
    ".agents/skills/demo/run.sh",
    ".agents/rules/r.md",
    ".agents/workflows/w.md",
    ".claude/skills/s/a.md",
    ".claude/commands/c.md",
    ".claude/agents/a.md",
    ".cursor/rules/r.mdc",
    ".cursor/commands/c.md",
    ".cursor/skills/s/a.md",
    ".codex/skills/s/a.md",
    ".opencode/commands/c.md",
    ".opencode/skills/s/a.md",
    ".opencode/agent/a.md",
    ".opencode/agents/a.md",
    "justfile",
    ".justfile",
    "ci/build.just",
    "Taskfile.yml",
    "Taskfile.yaml",
    "Taskfile.ci.yml",
    "Taskfile.ci.yaml",
    "noxfile.py",
    ".mise.toml",
    "mise.ci.toml",
    ".mise.local.toml",
    ".mise/config.toml",
    "mise/config.toml",
    ".importlinter",
    ".dependency-cruiser.js",
    "scripts/check.py",
    "scripts/check-ci.py",
];

#[test]
fn selective_level2_instructions_skills_and_runners_escalate_while_ordinary_paths_allow()
-> Result<(), String> {
    let tmp = TempDir::new("selective-l2")?;
    let repo = tmp.path().join("repo");
    let home = tmp.path().join("home");
    fs::create_dir_all(&repo).map_err(|err| err.to_string())?;
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;

    let env = make_env(&home);
    let interactive = interactive_engine(&env)?;
    let strict = strict_engine(&env)?;
    let ctx = PathContext::new(&repo, None);

    for rel in SELECTIVE_LEVEL2_PATHS {
        assert_eq!(
            check_path(Path::new(rel), PathOp::Write, ctx, &interactive).kind(),
            DecisionKind::ForceAsk,
            "Interactive: expected ForceAsk for Level 2 path '{rel}'"
        );
        assert_eq!(
            check_path(Path::new(rel), PathOp::Write, ctx, &strict).kind(),
            DecisionKind::Deny,
            "Strict: expected Deny for Level 2 path '{rel}'"
        );
    }

    for allowed in ["src/commands/mod.rs", "Cargo.lock"] {
        assert_eq!(
            check_path(Path::new(allowed), PathOp::Write, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "expected Allow for '{allowed}'"
        );
    }
    Ok(())
}

#[test]
fn classify_repo_rel_path_works_without_home_or_filesystem_and_separates_tiers()
-> Result<(), String> {
    let env = GuardEnv {
        home_dirs: Vec::new(),
        ..GuardEnv::default()
    };
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","protect":{"extra_globs":["config/**/rules.toml"]}}"#;
    let repo_engine =
        PolicyEngine::from_project_json(Some(cfg), &env).map_err(|err| err.to_string())?;
    let global_eng = PolicyEngine::baseline(&env).map_err(|err| err.to_string())?;

    assert_eq!(
        classify_repo_rel_path(r".\.\.agents\hooks.json", false, &repo_engine)
            .map_err(|e| e.to_string())?,
        RepoPathTier::SelfProtection
    );
    assert_eq!(
        classify_repo_rel_path(".agents", false, &repo_engine).map_err(|e| e.to_string())?,
        RepoPathTier::Clean
    );
    assert_eq!(
        classify_repo_rel_path(".agents/", true, &repo_engine).map_err(|e| e.to_string())?,
        RepoPathTier::SelfProtection
    );
    assert_eq!(
        classify_repo_rel_path("./.claude/CLAUDE.md", false, &repo_engine)
            .map_err(|e| e.to_string())?,
        RepoPathTier::Protected
    );
    assert_eq!(
        classify_repo_rel_path("Cargo.toml", false, &repo_engine).map_err(|e| e.to_string())?,
        RepoPathTier::Protected
    );
    assert_eq!(
        classify_repo_rel_path("config/a/b", true, &repo_engine).map_err(|e| e.to_string())?,
        RepoPathTier::Protected
    );
    assert_eq!(
        classify_repo_rel_path(".github", false, &repo_engine).map_err(|e| e.to_string())?,
        RepoPathTier::Clean
    );
    assert_eq!(
        classify_repo_rel_path(".github", true, &repo_engine).map_err(|e| e.to_string())?,
        RepoPathTier::Protected
    );
    assert_eq!(
        classify_repo_rel_path("src/commands/mod.rs", true, &repo_engine)
            .map_err(|e| e.to_string())?,
        RepoPathTier::Clean
    );
    // Scope::Global: Level 2 inactive, Level 1 still active.
    assert_eq!(
        classify_repo_rel_path("Makefile", false, &global_eng).map_err(|e| e.to_string())?,
        RepoPathTier::Clean
    );
    assert_eq!(
        classify_repo_rel_path(".agents/hooks.json", false, &global_eng)
            .map_err(|e| e.to_string())?,
        RepoPathTier::SelfProtection
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn audit_pkg3_cachedir_tag_inside_git_dir_does_not_hide_hardlink() -> Result<(), String> {
    let tmp = TempDir::new("audit-pkg3-git-cachedir-tag")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).map_err(|e| e.to_string())?;
    fs::create_dir_all(repo.join(".git/hooks/target")).map_err(|e| e.to_string())?;
    fs::write(
        repo.join(".git/hooks/target/CACHEDIR.TAG"),
        b"Signature: 8a477f597d28d172789f06886806bc55\n",
    )
    .map_err(|e| e.to_string())?;
    let hook_file = repo.join(".git/hooks/target/pre-commit");
    fs::write(&hook_file, b"#!/bin/sh\n").map_err(|e| e.to_string())?;
    let alias = repo.join("alias_hook.sh");
    fs::hard_link(&hook_file, &alias).map_err(|e| e.to_string())?;

    let env = make_env(&home);
    let engine = interactive_engine(&env)?;
    let ctx = PathContext::new(&repo, None);
    let verdict = check_path(&alias, PathOp::Write, ctx, &engine);
    assert_eq!(
        verdict.kind(),
        DecisionKind::Deny,
        "CACHEDIR.TAG inside .git/hooks/target must not skip hardlink scan: {verdict:?}"
    );
    Ok(())
}

const V02_NESTED_LEVEL2_GLOB_SAMPLES: &[&str] = &[
    // .NET
    "Directory.Build.props",
    "src/Directory.Build.props",
    "Directory.Build.targets",
    "src/Directory.Build.targets",
    "Directory.Packages.props",
    "services/api/Directory.Packages.props",
    ".editorconfig",
    "sub/.editorconfig",
    ".csharpierrc",
    ".csharpierrc.json",
    "src/.csharpierrc.yaml",
    // JVM
    "gradle.properties",
    "backend/gradle.properties",
    "detekt.yml",
    "config/detekt-rules.yaml",
    "checkstyle.xml",
    "config/checkstyle-main.xml",
    "pmd.xml",
    "config/pmd-ruleset.xml",
    "spotbugs.xml",
    "config/spotbugs-exclude.xml",
    // Infra & clone detectors
    ".jscpd.json",
    "web/.jscpd.json",
    "jscpd.json",
    "web/jscpd.json",
    ".go-arch-lint.yml",
    "cmd/.go-arch-lint.yaml",
    ".tflint.hcl",
    "infra/.tflint.hcl",
    "tflint.hcl",
    "infra/tflint.hcl",
    ".hadolint.yaml",
    "docker/.hadolint.yml",
    "hadolint.yaml",
    "docker/hadolint.yml",
    ".yamllint",
    "ci/.yamllint.yml",
    "ci/.yamllint.yaml",
    ".shellcheckrc",
    "scripts/.shellcheckrc",
];

#[test]
fn v02_dotnet_jvm_infra_and_clone_detector_globs_are_level2_protected() -> Result<(), String> {
    let tmp = TempDir::new("v02-l2-globs")?;
    let repo = tmp.path().join("repo");
    let home = tmp.path().join("home");
    fs::create_dir_all(&repo).map_err(|err| err.to_string())?;
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;

    let env = make_env(&home);
    let interactive = interactive_engine(&env)?;
    let strict = strict_engine(&env)?;
    let ctx = PathContext::new(&repo, None);

    for rel in V02_NESTED_LEVEL2_GLOB_SAMPLES {
        let d_int = check_path(Path::new(rel), PathOp::Write, ctx, &interactive);
        assert_eq!(
            d_int.kind(),
            DecisionKind::ForceAsk,
            "interactive should force_ask for '{rel}', got {d_int:?}"
        );
        let d_strict = check_path(Path::new(rel), PathOp::Write, ctx, &strict);
        assert_eq!(
            d_strict.kind(),
            DecisionKind::Deny,
            "strict should deny for '{rel}', got {d_strict:?}"
        );
    }

    // Root `global.json` is protected, while nested `locales/en/global.json` MUST remain Allow.
    assert_eq!(
        check_path(Path::new("global.json"), PathOp::Write, ctx, &interactive).kind(),
        DecisionKind::ForceAsk
    );
    assert_eq!(
        check_path(Path::new("global.json"), PathOp::Write, ctx, &strict).kind(),
        DecisionKind::Deny
    );
    for allowed in ["locales/en/global.json", "src/i18n/global.json"] {
        assert_eq!(
            check_path(Path::new(allowed), PathOp::Write, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "nested '{allowed}' must remain Allow in interactive"
        );
        assert_eq!(
            check_path(Path::new(allowed), PathOp::Write, ctx, &strict).kind(),
            DecisionKind::Allow,
            "nested '{allowed}' must remain Allow in strict"
        );
    }
    Ok(())
}

#[test]
fn scripts_install_sh_is_level2_protected_at_any_depth() -> Result<(), String> {
    let tmp = TempDir::new("scripts-install-l2")?;
    let repo = tmp.path().join("repo");
    let home = tmp.path().join("home");
    fs::create_dir_all(&repo).map_err(|err| err.to_string())?;
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;

    let env = make_env(&home);
    let interactive = interactive_engine(&env)?;
    let strict = strict_engine(&env)?;
    let global = global_engine(&env)?;
    let ctx = PathContext::new(&repo, None);

    for rel in [
        "scripts/install.sh",
        "sub/scripts/install.sh",
        "scripts\\install.sh",
    ] {
        assert_eq!(
            check_path(Path::new(rel), PathOp::Write, ctx, &interactive).kind(),
            DecisionKind::ForceAsk,
            "interactive should force_ask for '{rel}'"
        );
        assert_eq!(
            check_path(Path::new(rel), PathOp::Write, ctx, &strict).kind(),
            DecisionKind::Deny,
            "strict should deny for '{rel}'"
        );
        assert_eq!(
            check_path(Path::new(rel), PathOp::Write, ctx, &global).kind(),
            DecisionKind::Allow,
            "global should allow Level 2 path '{rel}'"
        );
        assert_eq!(
            classify_repo_rel_path(rel, false, &interactive).map_err(|e| e.to_string())?,
            RepoPathTier::Protected,
            "classify_repo_rel_path should mark '{rel}' as Protected"
        );
    }
    Ok(())
}

fn assert_global_skill_rules_for_home(
    home: &Path,
    ctx: PathContext<'_>,
    engines: &[(&str, &PolicyEngine)],
) {
    let skill_rel_targets = [
        ".agents/skills/setup-quality-gate",
        ".agents/skills/setup-quality-gate/SKILL.md",
        ".agents/skills/setup-quality-gate/references/stack-hardening.md",
        ".claude/skills/setup-quality-gate",
        ".claude/skills/setup-quality-gate/SKILL.md",
        ".config/opencode/skills/setup-quality-gate",
        ".config/opencode/skills/setup-quality-gate/SKILL.md",
        ".config/opencode/skill/setup-quality-gate",
        ".config/opencode/skill/setup-quality-gate/SKILL.md",
    ];
    for rel in skill_rel_targets {
        let target = home.join(rel);
        for &(label, engine) in engines {
            for op in [PathOp::Write, PathOp::DestructiveOrMove] {
                let decision = check_path(&target, op, ctx, engine);
                assert_eq!(
                    decision.kind(),
                    DecisionKind::Deny,
                    "{label} ({op:?}): expected unconditional Deny for global skill '{}', got {decision:?}",
                    target.display()
                );
            }
        }
    }

    for parent_rel in [
        ".agents/skills",
        ".claude/skills",
        ".config/opencode/skills",
        ".config/opencode/skill",
    ] {
        let parent = home.join(parent_rel);
        for &(label, engine) in engines {
            let decision = check_path(&parent, PathOp::DestructiveOrMove, ctx, engine);
            assert_eq!(
                decision.kind(),
                DecisionKind::Deny,
                "{label}: expected Deny for destructive/move on parent '{}', got {decision:?}",
                parent.display()
            );
        }
    }

    for sibling_rel in [
        ".agents/skills/custom-skill/SKILL.md",
        ".claude/skills/custom-skill/SKILL.md",
        ".config/opencode/skills/custom-skill/SKILL.md",
        ".config/opencode/skill/custom-skill/SKILL.md",
    ] {
        let sibling = home.join(sibling_rel);
        for &(label, engine) in engines {
            let decision = check_path(&sibling, PathOp::Write, ctx, engine);
            assert_eq!(
                decision.kind(),
                DecisionKind::Allow,
                "{label}: sibling custom skill '{}' must remain Allow, got {decision:?}",
                sibling.display()
            );
        }
    }
}

#[test]
fn global_setup_quality_gate_skill_is_level1_denied_while_custom_skills_allowed()
-> Result<(), String> {
    let tmp = TempDir::new("global-skill-l1")?;
    let repo = tmp.path().join("repo");
    let spoofed_home = tmp.path().join("spoofed-home");
    let real_home = tmp.path().join("real-home");
    fs::create_dir_all(&repo).map_err(|err| err.to_string())?;
    fs::create_dir_all(&spoofed_home).map_err(|err| err.to_string())?;
    fs::create_dir_all(&real_home).map_err(|err| err.to_string())?;

    let env = GuardEnv {
        home_dirs: vec![spoofed_home.clone(), real_home.clone()],
        ..GuardEnv::default()
    };
    let repo_engine = interactive_engine(&env)?;
    let glob_engine = global_engine(&env)?;
    let ctx = PathContext::new(&repo, None);
    let engines = [
        ("Scope::Repo", &repo_engine),
        ("Scope::Global", &glob_engine),
    ];

    for home in [&spoofed_home, &real_home] {
        assert_global_skill_rules_for_home(home, ctx, &engines);
    }
    Ok(())
}

#[test]
fn opencode_singular_command_and_skill_dirs_are_level2_protected() -> Result<(), String> {
    let tmp = TempDir::new("opencode-singular-l2")?;
    let repo = tmp.path().join("repo");
    let home = tmp.path().join("home");
    fs::create_dir_all(&repo).map_err(|err| err.to_string())?;
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;

    let env = make_env(&home);
    let interactive = interactive_engine(&env)?;
    let strict = strict_engine(&env)?;
    let global = global_engine(&env)?;
    let ctx = PathContext::new(&repo, None);

    for rel in [
        ".opencode/command/lint.md",
        "sub/.opencode/command/lint.md",
        ".opencode\\command\\lint.md",
        ".opencode/skill/custom/helper.md",
        "sub/.opencode/skill/custom/helper.md",
        ".opencode\\skill\\custom\\helper.md",
    ] {
        assert_eq!(
            check_path(Path::new(rel), PathOp::Write, ctx, &interactive).kind(),
            DecisionKind::ForceAsk,
            "interactive should force_ask for '{rel}'"
        );
        assert_eq!(
            check_path(Path::new(rel), PathOp::Write, ctx, &strict).kind(),
            DecisionKind::Deny,
            "strict should deny for '{rel}'"
        );
        assert_eq!(
            check_path(Path::new(rel), PathOp::Write, ctx, &global).kind(),
            DecisionKind::Allow,
            "global should allow Level 2 path '{rel}'"
        );
        assert_eq!(
            classify_repo_rel_path(rel, false, &interactive).map_err(|e| e.to_string())?,
            RepoPathTier::Protected,
            "classify_repo_rel_path should mark '{rel}' as Protected"
        );
    }
    Ok(())
}
