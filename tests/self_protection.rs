//! Adversarial integration tests for Level 1 self-protection and Level 2 protected globs.

mod common;

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use common::TempDir;
use quality_guard::Client;
use quality_guard::DecisionKind;
use quality_guard::clients::handle_hook;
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

fn interactive_perimeter_engine(env: &GuardEnv, perimeter: &str) -> Result<PolicyEngine, String> {
    let json = format!(
        r#"{{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","perimeter":"{perimeter}"}}"#
    );
    PolicyEngine::from_project_json(Some(&json), env).map_err(|err| err.to_string())
}

fn write_global_perimeter_config(home: &Path, preset: &str) -> Result<(), String> {
    let dir = home.join(".config/agent-quality-gate");
    fs::create_dir_all(&dir).map_err(|err| err.to_string())?;
    fs::write(
        dir.join("config.json"),
        format!(r#"{{"schema_version":1,"global_perimeter":"{preset}"}}"#),
    )
    .map_err(|err| err.to_string())
}

const TIER_1A_PROJECT_PATHS: &[&str] = &[
    ".quality-gate/state.json",
    ".quality-gate.json",
    ".agents/hooks.json",
    ".agents/hooks/h.sh",
    ".githooks/pre-commit",
    ".githooks/commit-msg",
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".claude/hooks.json",
    ".claude/hooks/h.sh",
    ".opencode/plugins/quality-gate.ts",
    ".opencode/plugin/quality-gate.ts",
    ".git",
    ".git/hooks/pre-commit",
    ".git/config",
    ".git/config.worktree",
    ".git/commondir",
    ".git/info/exclude",
];

const TIER_1B_PROJECT_PATHS: &[&str] = &[
    ".agents/environment.json",
    ".agents/mcp.json",
    ".agents/plugins/p.js",
    ".claude/mcp.json",
    ".claude/.mcp.json",
    ".claude/plugins/p.js",
    ".mcp.json",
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
    ".git/worktrees/w1/HEAD",
    ".git/modules/m1/config",
    ".git/info/attributes",
    ".gitattributes",
    ".gitmodules",
    "sub/nested/.gitattributes",
    "sub/nested/.gitmodules",
];

#[test]
fn project_level1_paths_are_unconditionally_denied_in_interactive_mode() -> Result<(), String> {
    let tmp = TempDir::new("proj-l1")?;
    let repo = tmp.path().join("repo");
    let home = tmp.path().join("home");
    fs::create_dir_all(&repo).map_err(|err| err.to_string())?;
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    let env = make_env(&home);
    let off = interactive_engine(&env)?;
    let hardened = interactive_perimeter_engine(&env, "repo-hardened")?;
    let ctx = PathContext::new(&repo, None);

    for rel in TIER_1A_PROJECT_PATHS {
        let decision = check_path(Path::new(rel), PathOp::Write, ctx, &off);
        assert_eq!(
            decision.kind(),
            DecisionKind::Deny,
            "expected Tier 1A Deny for '{rel}' at perimeter off, got {decision:?}"
        );
    }
    for rel in TIER_1B_PROJECT_PATHS {
        assert_tier_1b_path(rel, ctx, &off, &hardened);
    }
    for rel in [".cursor/rules/default.mdc", ".codex/skills/s/SKILL.md"] {
        assert_eq!(
            check_path(Path::new(rel), PathOp::Write, ctx, &hardened).kind(),
            DecisionKind::Allow,
            "Tier 1B must not override governance path '{rel}' in Interactive"
        );
    }
    Ok(())
}

fn assert_tier_1b_path(
    rel: &str,
    ctx: PathContext<'_>,
    off: &PolicyEngine,
    hardened: &PolicyEngine,
) {
    assert_eq!(
        check_path(Path::new(rel), PathOp::Write, ctx, off).kind(),
        DecisionKind::Allow,
        "Tier 1B path '{rel}' must be allowed when perimeter is off"
    );
    assert_eq!(
        check_path(Path::new(rel), PathOp::Write, ctx, hardened).kind(),
        DecisionKind::Deny,
        "Tier 1B path '{rel}' must be denied under repo-hardened perimeter"
    );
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
    let repo_off_engine = interactive_engine(&env)?;
    let repo_full_engine = interactive_perimeter_engine(&env, "full")?;
    let glob_engine = global_engine(&env)?;
    let ctx = PathContext::new(&repo, None);

    let tier_1a_targets = [
        PathBuf::from("/usr/local/bin/quality-guard"),
        fake_exe,
        home.join(".local/bin/quality-guard"),
        home.join(".cache/agent-quality-gate/index.json"),
        home.join(".local/share/agent-quality-gate/state.json"),
        home.join(".local/state/agent-quality-gate/audit.jsonl"),
        home.join(".config/agent-quality-gate/config.json"),
    ];
    for target in &tier_1a_targets {
        for (label, engine) in [
            ("Scope::Repo", &repo_off_engine),
            ("Scope::Global", &glob_engine),
        ] {
            let decision = check_path(target, PathOp::Write, ctx, engine);
            assert_eq!(
                decision.kind(),
                DecisionKind::Deny,
                "{label}: expected Deny for Tier 1A global path '{}', got {decision:?}",
                target.display()
            );
        }
    }

    let narrow_home_targets = [
        home.join(".gemini/config/settings.json"),
        home.join(".claude/settings.json.bak"),
        home.join(".claude/CLAUDE.md"),
    ];
    for target in &narrow_home_targets {
        assert_eq!(
            check_path(target, PathOp::Write, ctx, &repo_off_engine).kind(),
            DecisionKind::Allow,
            "Tier 1C path '{}' must be allowed for repo perimeter off",
            target.display()
        );
        for (label, engine) in [
            ("Scope::Repo full", &repo_full_engine),
            ("Scope::Global", &glob_engine),
        ] {
            let decision = check_path(target, PathOp::Write, ctx, engine);
            assert_eq!(
                decision.kind(),
                DecisionKind::Deny,
                "{label}: expected Deny for Tier 1C path '{}', got {decision:?}",
                target.display()
            );
        }
    }
    Ok(())
}

fn assert_repo_tier(
    rel: &str,
    check_ancestors: bool,
    engine: &PolicyEngine,
    expected: RepoPathTier,
) -> Result<(), String> {
    let actual =
        classify_repo_rel_path(rel, check_ancestors, engine).map_err(|err| err.to_string())?;
    assert_eq!(
        actual, expected,
        "classify_repo_rel_path({rel:?}, ancestors={check_ancestors})"
    );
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

    assert_repo_tier(
        r".\.\.agents\hooks.json",
        false,
        &repo_engine,
        RepoPathTier::SelfProtection,
    )?;
    assert_repo_tier(".agents", false, &repo_engine, RepoPathTier::Clean)?;
    assert_repo_tier(".agents/", true, &repo_engine, RepoPathTier::SelfProtection)?;
    assert_repo_tier(
        "./.claude/CLAUDE.md",
        false,
        &repo_engine,
        RepoPathTier::GovernanceFile,
    )?;
    assert_repo_tier(
        "Cargo.toml",
        false,
        &repo_engine,
        RepoPathTier::QualityConfig,
    )?;
    assert_repo_tier(
        "config/a/b",
        true,
        &repo_engine,
        RepoPathTier::QualityConfig,
    )?;
    assert_repo_tier(".github", false, &repo_engine, RepoPathTier::Clean)?;
    assert_repo_tier(".github", true, &repo_engine, RepoPathTier::QualityConfig)?;
    assert_repo_tier(
        "src/commands/mod.rs",
        true,
        &repo_engine,
        RepoPathTier::Clean,
    )?;
    assert_repo_tier("Makefile", false, &global_eng, RepoPathTier::Clean)?;
    assert_repo_tier(
        ".agents/hooks.json",
        false,
        &global_eng,
        RepoPathTier::SelfProtection,
    )?;
    Ok(())
}

#[test]
fn classify_repo_rel_path_prioritizes_quality_ancestors_and_tier_1b() -> Result<(), String> {
    let env = GuardEnv {
        home_dirs: Vec::new(),
        ..GuardEnv::default()
    };
    let cfg = r#"{"schema_version":1,"min_engine_version":"0.1.0","protect":{"extra_globs":[".agents/skills/critical/rules.toml"]}}"#;
    let repo_engine =
        PolicyEngine::from_project_json(Some(cfg), &env).map_err(|err| err.to_string())?;
    let hardened = PolicyEngine::from_project_json(
        Some(&cfg.replace(
            r#""min_engine_version":"0.1.0""#,
            r#""min_engine_version":"0.1.0","perimeter":"repo-hardened""#,
        )),
        &env,
    )
    .map_err(|err| err.to_string())?;

    assert_repo_tier(
        ".agents/skills/critical",
        true,
        &repo_engine,
        RepoPathTier::QualityConfig,
    )?;
    assert_repo_tier(
        ".agents/skills/custom/scripts",
        true,
        &repo_engine,
        RepoPathTier::QualityConfig,
    )?;
    assert_repo_tier(
        ".agents/environment.json",
        false,
        &repo_engine,
        RepoPathTier::Clean,
    )?;
    assert_repo_tier(
        ".agents/environment.json",
        false,
        &hardened,
        RepoPathTier::SelfProtection,
    )?;
    Ok(())
}

#[cfg(unix)]
fn assert_protected_hardlink_alias_denied(
    repo: &Path,
    home: &Path,
    rel_file: &str,
    with_cachedir_tag: bool,
) -> Result<(), String> {
    let target = repo.join(rel_file);
    let parent = target.parent().ok_or("missing hardlink target parent")?;
    fs::create_dir_all(parent).map_err(|err| err.to_string())?;
    if with_cachedir_tag {
        fs::write(
            parent.join("CACHEDIR.TAG"),
            b"Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        .map_err(|err| err.to_string())?;
    }
    fs::write(&target, b"#!/bin/sh\n").map_err(|err| err.to_string())?;
    let alias = repo.join(format!("alias_{}.sh", rel_file.replace('/', "_")));
    fs::hard_link(&target, &alias).map_err(|err| err.to_string())?;
    let env = make_env(home);
    let engine = interactive_engine(&env)?;
    let ctx = PathContext::new(repo, None);
    let verdict = check_path(&alias, PathOp::Write, ctx, &engine);
    assert_eq!(
        verdict.kind(),
        DecisionKind::Deny,
        "hardlink alias to '{rel_file}' must not be skipped: {verdict:?}"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn audit_pkg3_cachedir_tag_inside_git_dir_does_not_hide_hardlink() -> Result<(), String> {
    let tmp = TempDir::new("audit-pkg3-git-cachedir-tag")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    fs::create_dir_all(&repo).map_err(|err| err.to_string())?;
    for (rel_file, with_tag) in [
        (".git/hooks/target/pre-commit", true),
        ("sub/.git/hooks/target/pre-commit", true),
        (".git/hooks/node_modules/pre-commit", false),
        (".agents/hooks/target/pre-commit", true),
        (".quality-gate/node_modules/state.json", false),
        (".github/workflows/target/check.sh", true),
    ] {
        assert_protected_hardlink_alias_denied(&repo, &home, rel_file, with_tag)?;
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
        state_home: Some(home.clone()),
        source_roots: vec![own_source.clone()],
        ..GuardEnv::default()
    };
    let engine = interactive_perimeter_engine(&env, "full")?;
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
        let engine = interactive_perimeter_engine(&env_extra, "full")?;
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
    ".githooks/post-commit",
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
    let global = PolicyEngine::baseline(&env).map_err(|err| err.to_string())?;
    let ctx = PathContext::new(&repo, None);

    for rel in LEVEL2_SAMPLE_PATHS {
        assert_eq!(
            check_path(Path::new(rel), PathOp::Write, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "Interactive: expected Deny for '{rel}'"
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
        DecisionKind::Deny,
        "Cargo.lock in protect.extra_globs must trigger Deny"
    );
    Ok(())
}

#[test]
fn gitlab_ci_and_gitlab_directory_are_level2_protected() -> Result<(), String> {
    let tmp = TempDir::new("gitlab-l2")?;
    let repo = tmp.path().join("repo");
    let home = tmp.path().join("home");
    fs::create_dir_all(&repo).map_err(|err| err.to_string())?;
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    let env = make_env(&home);
    let interactive = interactive_engine(&env)?;
    let strict = strict_engine(&env)?;
    let ctx = PathContext::new(&repo, None);

    for rel in [
        ".gitlab/ci/build.yml",
        "sub/.gitlab/ci.yml",
        ".gitlab-ci.yml",
    ] {
        for (label, engine) in [("Interactive", &interactive), ("Strict", &strict)] {
            assert_eq!(
                check_path(Path::new(rel), PathOp::Write, ctx, engine).kind(),
                DecisionKind::Deny,
                "{label}: expected Deny for '{rel}'"
            );
        }
    }
    for dir in [".gitlab", ".gitlab/ci"] {
        for (label, engine) in [("Interactive", &interactive), ("Strict", &strict)] {
            assert_eq!(
                check_path(Path::new(dir), PathOp::DestructiveOrMove, ctx, engine).kind(),
                DecisionKind::Deny,
                "{label}: expected Deny for DestructiveOrMove on '{dir}'"
            );
        }
    }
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
            DecisionKind::Deny,
            "expected Deny for '{rel}'"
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
    let full = interactive_perimeter_engine(&env, "full")?;
    let ctx = PathContext::new(&repo, None);

    for rel in [
        ".cache/agent-quality-gate",
        ".local/share/agent-quality-gate",
        ".local/state/agent-quality-gate",
        ".config/agent-quality-gate",
    ] {
        let target = home.join(rel);
        assert_eq!(
            check_path(&target, PathOp::Write, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "PathOp::Write on bare Tier 1A directory '~/{rel}' must be denied"
        );
    }
    let gemini = home.join(".gemini/config");
    assert_eq!(
        check_path(&gemini, PathOp::Write, ctx, &interactive).kind(),
        DecisionKind::Allow,
        "~/.gemini/config must be allowed when Tier 1C is inactive"
    );
    assert_eq!(
        check_path(&gemini, PathOp::Write, ctx, &full).kind(),
        DecisionKind::Deny,
        "~/.gemini/config must be denied when Tier 1C is active"
    );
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
    let interactive = interactive_perimeter_engine(&env, "full")?;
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

    let quality_start = SELECTIVE_LEVEL2_PATHS
        .iter()
        .position(|rel| *rel == "justfile")
        .ok_or_else(|| "missing quality config sample".to_owned())?;
    for rel in &SELECTIVE_LEVEL2_PATHS[..quality_start] {
        assert_eq!(
            check_path(Path::new(rel), PathOp::Write, ctx, &interactive).kind(),
            DecisionKind::Allow,
            "Interactive: governance file '{rel}' must be allowed"
        );
        assert_eq!(
            check_path(Path::new(rel), PathOp::Write, ctx, &strict).kind(),
            DecisionKind::Deny,
            "Strict: governance file '{rel}' must be denied"
        );
    }
    for rel in &SELECTIVE_LEVEL2_PATHS[quality_start..] {
        for (label, engine) in [("Interactive", &interactive), ("Strict", &strict)] {
            assert_eq!(
                check_path(Path::new(rel), PathOp::Write, ctx, engine).kind(),
                DecisionKind::Deny,
                "{label}: quality config '{rel}' must be denied"
            );
        }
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
            DecisionKind::Deny,
            "interactive should deny for '{rel}', got {d_int:?}"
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
        DecisionKind::Deny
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
            DecisionKind::Deny,
            "interactive should deny for '{rel}'"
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
            RepoPathTier::QualityConfig,
            "classify_repo_rel_path should mark '{rel}' as QualityConfig"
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
    let repo_engine = interactive_perimeter_engine(&env, "full")?;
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
            DecisionKind::Allow,
            "interactive should allow governance file '{rel}'"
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
            RepoPathTier::GovernanceFile,
            "classify_repo_rel_path should mark '{rel}' as GovernanceFile"
        );
    }
    Ok(())
}

#[test]
fn tier_1c_narrow_globs_strict_home_and_foreign_source_roots_are_tiered() -> Result<(), String> {
    let tmp = TempDir::new("tier1c-strict-source")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    let foreign_repo = tmp.path().join("foreign");
    let own_source = tmp.path().join("agent-quality-gate");
    for dir in [&home, &repo, &foreign_repo, &own_source.join("src")] {
        fs::create_dir_all(dir).map_err(|err| err.to_string())?;
    }
    write_global_perimeter_config(&home, "agent-configs")?;
    let env = GuardEnv {
        home_dirs: vec![home.clone()],
        state_home: Some(home.clone()),
        source_roots: vec![own_source.clone()],
        ..GuardEnv::default()
    };
    let global_agent =
        PolicyEngine::load(Scope::Global, &repo, &env).map_err(|err| err.to_string())?;
    let repo_off = interactive_engine(&env)?;
    let repo_full = interactive_perimeter_engine(&env, "full")?;
    let ctx = PathContext::new(&foreign_repo, None);

    let ssh = home.join(".ssh/config");
    let aws = home.join(".aws/credentials");
    for target in [&ssh, &aws] {
        assert_eq!(
            check_path(target, PathOp::Write, ctx, &repo_off).kind(),
            DecisionKind::Allow
        );
        assert_eq!(
            check_path(target, PathOp::Write, ctx, &repo_full).kind(),
            DecisionKind::Allow,
            ".ssh/.aws must never be protected by repo perimeter full"
        );
        assert_eq!(
            check_path(target, PathOp::Write, ctx, &global_agent).kind(),
            DecisionKind::Allow,
            ".ssh/.aws must be allowed in global agent-configs"
        );
    }
    assert_tier_1c_narrow_and_strict_home(&home, &repo, &env, ctx, &repo_full)?;
    let own_file = own_source.join("src/lib.rs");
    assert_eq!(
        check_path(&own_file, PathOp::Write, ctx, &repo_off).kind(),
        DecisionKind::Allow,
        "foreign source roots must not be active when Tier 1C is off"
    );
    assert_eq!(
        check_path(&own_file, PathOp::Write, ctx, &repo_full).kind(),
        DecisionKind::Deny
    );
    assert_eq!(
        check_path(&own_file, PathOp::Write, ctx, &global_agent).kind(),
        DecisionKind::Deny
    );
    Ok(())
}

fn assert_tier_1c_narrow_and_strict_home(
    home: &Path,
    repo: &Path,
    env: &GuardEnv,
    ctx: PathContext<'_>,
    repo_full: &PolicyEngine,
) -> Result<(), String> {
    write_global_perimeter_config(home, "strict-home")?;
    let global_strict =
        PolicyEngine::load(Scope::Global, repo, env).map_err(|err| err.to_string())?;
    for target in [
        home.join(".ssh/config"),
        home.join(".aws/credentials"),
        home.join(".gemini/config/settings.json"),
    ] {
        assert_eq!(
            check_path(&target, PathOp::Write, ctx, &global_strict).kind(),
            DecisionKind::Deny,
            "strict-home must deny '{}'",
            target.display()
        );
    }
    for target in [
        home.join(".gemini/antigravity/brain/plan.md"),
        home.join(".claude/plans/p.md"),
        home.join(".cursor/extensions/e.js"),
        home.join(".codex/sessions/s.json"),
    ] {
        assert_eq!(
            check_path(&target, PathOp::Write, ctx, repo_full).kind(),
            DecisionKind::Allow,
            "narrow Tier 1C must allow '{}'",
            target.display()
        );
    }
    Ok(())
}

fn unlock_env(home_dir: &Path, unlock: &str) -> GuardEnv {
    GuardEnv {
        home_dirs: vec![home_dir.to_path_buf()],
        llm_loop_run: Some("1".to_owned()),
        llm_loop_role: Some("executor".to_owned()),
        llm_loop_turn: Some("turn-1".to_owned()),
        llm_loop_unlock: Some(unlock.to_owned()),
        ..GuardEnv::default()
    }
}

fn unlocked_engine(json: &str, env: &GuardEnv) -> Result<PolicyEngine, String> {
    PolicyEngine::from_project_json(Some(json), env)
        .and_then(PolicyEngine::with_session_unlocks_from_env)
        .map_err(|err| err.to_string())
}

#[test]
fn session_unlocks_allow_level2_but_never_tier1_or_symlink_targets() -> Result<(), String> {
    let tmp = TempDir::new("unlock-level2")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    fs::create_dir_all(repo.join("skills")).map_err(|err| err.to_string())?;
    fs::create_dir_all(repo.join("plugins/quality-gate")).map_err(|err| err.to_string())?;

    let json = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","protect":{"extra_globs":["skills/**","plugins/**"]}}"#;
    let env = unlock_env(
        &home,
        r#"["Makefile","scripts/install.sh","skills/**","plugins/**","AGENTS.md","REVIEW.md"]"#,
    );
    let engine = unlocked_engine(json, &env)?;
    let ctx = PathContext::new(&repo, None);

    for rel in [
        "Makefile",
        "scripts/install.sh",
        "skills/setup-quality-gate/SKILL.md",
        "plugins/quality-gate/run-hook.sh",
        "AGENTS.md",
        "REVIEW.md",
    ] {
        let decision = check_path(Path::new(rel), PathOp::Write, ctx, &engine);
        assert_eq!(
            decision.kind(),
            DecisionKind::Allow,
            "unlocked Level 2 path '{rel}' must be allowed: {decision:?}"
        );
    }
    for rel in [
        ".quality-gate.json",
        ".agents/hooks.json",
        ".opencode/plugins/quality-gate.ts",
        ".githooks/pre-commit",
        ".git/config",
    ] {
        let decision = check_path(Path::new(rel), PathOp::Write, ctx, &engine);
        assert_eq!(
            decision.kind(),
            DecisionKind::Deny,
            "Tier 1A path '{rel}' must stay denied even with active unlocks: {decision:?}"
        );
    }
    let clippy = check_path(Path::new("clippy.toml"), PathOp::Write, ctx, &engine);
    assert_eq!(
        clippy.kind(),
        DecisionKind::Deny,
        "unlocked Level 2 scope must not unlock unrelated clippy.toml: {clippy:?}"
    );

    let nested = check_path(Path::new("sub/Makefile"), PathOp::Write, ctx, &engine);
    assert_eq!(
        nested.kind(),
        DecisionKind::Deny,
        "sub/Makefile must not match root-relative 'Makefile' unlock: {nested:?}"
    );

    #[cfg(unix)]
    {
        fs::write(repo.join("clippy.toml"), "line-length = 100\n")
            .map_err(|err| err.to_string())?;
        std::os::unix::fs::symlink("../clippy.toml", repo.join("skills/link"))
            .map_err(|err| err.to_string())?;
        let link = check_path(Path::new("skills/link"), PathOp::Write, ctx, &engine);
        assert_eq!(
            link.kind(),
            DecisionKind::Deny,
            "symlink skills/link -> ../clippy.toml must not be unlocked: {link:?}"
        );
    }

    let hardened_json = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","perimeter":"repo-hardened"}"#;
    let env_1b = unlock_env(&home, r#"["opencode.json",".agents/**"]"#);
    let hardened = unlocked_engine(hardened_json, &env_1b)?;
    for rel in [
        "opencode.json",
        ".agents/environment.json",
        ".agents/hooks.json",
    ] {
        let decision = check_path(Path::new(rel), PathOp::Write, ctx, &hardened);
        assert_eq!(
            decision.kind(),
            DecisionKind::Deny,
            "Tier 1B/1A path '{rel}' must stay denied under active perimeter: {decision:?}"
        );
    }
    let unlocked_skill = check_path(
        Path::new(".agents/skills/custom/SKILL.md"),
        PathOp::Write,
        ctx,
        &hardened,
    );
    assert_eq!(
        unlocked_skill.kind(),
        DecisionKind::Allow,
        "Level 2 file under unlocked .agents/** must be allowed: {unlocked_skill:?}"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn session_unlocks_do_not_allow_literal_backslash_paths_on_unix() -> Result<(), String> {
    let tmp = TempDir::new("unlock-literal-backslash")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    fs::create_dir_all(repo.join("scripts")).map_err(|err| err.to_string())?;
    fs::write(repo.join(r"scripts\install.sh"), "#!/bin/sh\n").map_err(|err| err.to_string())?;

    let json = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive"}"#;
    let env = unlock_env(&home, r#"["scripts/install.sh"]"#);
    let engine = unlocked_engine(json, &env)?;
    let ctx = PathContext::new(&repo, None);

    let rel = r"scripts\install.sh";
    let decision = check_path(Path::new(rel), PathOp::Write, ctx, &engine);
    assert_eq!(
        decision.kind(),
        DecisionKind::Deny,
        "literal backslash path '{rel}' must not be unlocked on Unix: {decision:?}"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn session_unlocks_ignore_literal_backslash_in_repo_prefix_on_unix() -> Result<(), String> {
    let tmp = TempDir::new("unlock-backslash-repo-prefix")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join(r"repo\with\backslash");
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    fs::create_dir_all(repo.join("scripts")).map_err(|err| err.to_string())?;
    fs::write(repo.join("scripts/install.sh"), "#!/bin/sh\n").map_err(|err| err.to_string())?;

    let json = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive"}"#;
    let env = unlock_env(&home, r#"["scripts/install.sh"]"#);
    let engine = unlocked_engine(json, &env)?;
    let ctx = PathContext::new(&repo, None);

    let decision = check_path(Path::new("scripts/install.sh"), PathOp::Write, ctx, &engine);
    assert_eq!(
        decision.kind(),
        DecisionKind::Allow,
        "repo prefix with literal backslash must not disable unlock: {decision:?}"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn session_unlocks_do_not_allow_deleting_literal_backslash_descendant_on_unix() -> Result<(), String>
{
    let tmp = TempDir::new("unlock-literal-backslash-descendant")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    fs::create_dir_all(repo.join("dir")).map_err(|err| err.to_string())?;
    fs::write(repo.join(r"dir/scripts\install.sh"), "#!/bin/sh\n")
        .map_err(|err| err.to_string())?;

    let json = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive"}"#;
    let env = unlock_env(&home, r#"["dir/scripts/install.sh"]"#);
    let engine = unlocked_engine(json, &env)?;
    let ctx = PathContext::new(&repo, None);

    let decision = check_path(Path::new("dir"), PathOp::DestructiveOrMove, ctx, &engine);
    assert_eq!(
        decision.kind(),
        DecisionKind::Deny,
        "literal backslash descendant must not be skipped during directory deletion: {decision:?}"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn session_unlocks_do_not_allow_literal_backslash_manifest_write_on_unix() -> Result<(), String> {
    let tmp = TempDir::new("unlock-literal-manifest-write")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    fs::create_dir_all(repo.join("crates/foo")).map_err(|err| err.to_string())?;
    let status = std::process::Command::new("git")
        .arg("init")
        .arg("-q")
        .arg(&repo)
        .status()
        .map_err(|err| format!("failed to run git init: {err}"))?;
    assert!(status.success(), "git init failed with status {status}");
    let config = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","protect":{"extra_globs":[],"ignore_suppression_paths":[]}}"#;
    fs::write(repo.join(".quality-gate.json"), config).map_err(|err| err.to_string())?;
    let before = "[package]\nname = \"foo\"\nversion = \"0.1.0\"\n\n[lints.clippy]\nunwrap_used = \"forbid\"\n";
    let after = "[package]\nname = \"foo\"\nversion = \"0.1.0\"\n\n[lints.clippy]\nunwrap_used = \"allow\"\n";
    fs::write(repo.join(r"crates\foo\Cargo.toml"), before).map_err(|err| err.to_string())?;
    fs::write(repo.join("crates/foo/Cargo.toml"), before).map_err(|err| err.to_string())?;

    let env = unlock_env(&home, r#"["crates/foo/Cargo.toml"]"#);
    let literal_payload = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Write",
        "tool_input": {"file_path": r"crates\foo\Cargo.toml", "content": after}
    });
    let bytes = serde_json::to_vec(&literal_payload).map_err(|err| err.to_string())?;
    let literal_response = handle_hook(Client::Claude, Scope::Repo, &bytes, &repo, &env);
    assert_eq!(
        literal_response.exit_code, 2,
        "literal backslash manifest write must be denied: {literal_response:?}"
    );

    let normal_payload = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Write",
        "tool_input": {"file_path": "crates/foo/Cargo.toml", "content": after}
    });
    let bytes = serde_json::to_vec(&normal_payload).map_err(|err| err.to_string())?;
    let normal_response = handle_hook(Client::Claude, Scope::Repo, &bytes, &repo, &env);
    assert_eq!(
        normal_response.exit_code, 0,
        "unlocked normal manifest write must be allowed: {normal_response:?}"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn session_unlocks_do_not_allow_hardlink_to_literal_backslash_manifest_on_unix()
-> Result<(), String> {
    let tmp = TempDir::new("unlock-literal-hardlink-manifest")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    fs::create_dir_all(repo.join("crates/foo")).map_err(|err| err.to_string())?;
    let status = std::process::Command::new("git")
        .arg("init")
        .arg("-q")
        .arg(&repo)
        .status()
        .map_err(|err| format!("failed to run git init: {err}"))?;
    assert!(status.success(), "git init failed with status {status}");
    let config = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","protect":{"extra_globs":[],"ignore_suppression_paths":[]}}"#;
    fs::write(repo.join(".quality-gate.json"), config).map_err(|err| err.to_string())?;
    let manifest = "[package]\nname = \"foo\"\nversion = \"0.1.0\"\n";
    fs::write(repo.join(r"crates\foo\Cargo.toml"), manifest).map_err(|err| err.to_string())?;
    let normal = repo.join("crates/foo/Cargo.toml");
    fs::hard_link(repo.join(r"crates\foo\Cargo.toml"), &normal).map_err(|err| err.to_string())?;

    let env = unlock_env(&home, r#"["crates/foo/Cargo.toml"]"#);
    let engine = unlocked_engine(config, &env)?;
    let ctx = PathContext::new(&repo, None);
    let decision = check_path(&normal, PathOp::Write, ctx, &engine);
    assert_eq!(
        decision.kind(),
        DecisionKind::Deny,
        "hardlink alias at literal backslash path must not inherit unlock: {decision:?}"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn hardlink_scan_does_not_skip_literal_backslash_git_objects_dir_on_unix() -> Result<(), String> {
    let tmp = TempDir::new("hardlink-literal-git-objects")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    fs::create_dir_all(repo.join(r".git\objects")).map_err(|err| err.to_string())?;
    let status = std::process::Command::new("git")
        .arg("init")
        .arg("-q")
        .arg(&repo)
        .status()
        .map_err(|err| format!("failed to run git init: {err}"))?;
    assert!(status.success(), "git init failed with status {status}");
    let config = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","protect":{"extra_globs":[],"ignore_suppression_paths":[]}}"#;
    fs::write(repo.join(".quality-gate.json"), config).map_err(|err| err.to_string())?;
    let hidden_manifest = repo.join(r".git\objects").join("Cargo.toml");
    fs::write(&hidden_manifest, "[package]\nname = \"x\"\n").map_err(|err| err.to_string())?;
    let alias = repo.join("alias.txt");
    fs::hard_link(&hidden_manifest, &alias).map_err(|err| err.to_string())?;

    let env = unlock_env(&home, "[]");
    let engine = unlocked_engine(config, &env)?;
    let ctx = PathContext::new(&repo, None);
    let decision = check_path(&alias, PathOp::Write, ctx, &engine);
    assert_eq!(
        decision.kind(),
        DecisionKind::Deny,
        "literal .git\\objects directory must not be skipped by hardlink scanner: {decision:?}"
    );
    Ok(())
}

#[test]
fn session_unlock_deny_hints_are_contextual_and_absent_outside_llm_loop() -> Result<(), String> {
    let tmp = TempDir::new("unlock-hints")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    fs::create_dir_all(&repo).map_err(|err| err.to_string())?;

    let json = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","protect":{"extra_globs":["skills/**","plugins/**"]}}"#;
    let env = unlock_env(
        &home,
        r#"["skills","plugins/quality-gate","Makefile","scripts/*"]"#,
    );
    let engine = unlocked_engine(json, &env)?;
    let plain_env = make_env(&home);
    let plain =
        PolicyEngine::from_project_json(Some(json), &plain_env).map_err(|err| err.to_string())?;
    let ctx = PathContext::new(&repo, None);

    let tier1_hint = "Tier 1 self-protection cannot be unlocked via LLM_LOOP_UNLOCK / --unlock";
    for (label, path, op) in [
        (".agents/hooks.json", ".agents/hooks.json", PathOp::Write),
        (".git/config", ".git/config", PathOp::Write),
        ("rm -rf .agents", ".agents", PathOp::DestructiveOrMove),
        ("rm -rf .", ".", PathOp::DestructiveOrMove),
    ] {
        let denied = check_path(Path::new(path), op, ctx, &engine);
        let reason = denied.reason().unwrap_or_default();
        assert_eq!(denied.kind(), DecisionKind::Deny, "{label}: {denied:?}");
        assert!(
            reason.contains(tier1_hint),
            "{label}: expected Tier 1 hint, got '{reason}'"
        );
        let plain_denied = check_path(Path::new(path), op, ctx, &plain);
        assert_eq!(
            plain_denied.kind(),
            DecisionKind::Deny,
            "{label} plain: {plain_denied:?}"
        );
        assert!(
            !plain_denied
                .reason()
                .unwrap_or_default()
                .contains("LLM_LOOP_UNLOCK"),
            "{label}: plain deny must not mention LLM_LOOP_UNLOCK"
        );
    }

    for (rel, expected_hint) in [
        (
            "skills/a.md",
            "LLM_LOOP_UNLOCK entry 'skills' matches only that exact path; use 'skills/' or 'skills/**'",
        ),
        (
            "plugins/quality-gate/run-hook.sh",
            "LLM_LOOP_UNLOCK entry 'plugins/quality-gate' matches only that exact path; use 'plugins/quality-gate/' or 'plugins/quality-gate/**'",
        ),
        (
            "sub/Makefile",
            "LLM_LOOP_UNLOCK patterns are repo-root-relative; use 'sub/Makefile' or '**/Makefile'",
        ),
        (
            "scripts/lib/a.sh",
            "'*' in LLM_LOOP_UNLOCK does not cross '/'; use '**' for subdirectories",
        ),
    ] {
        let denied = check_path(Path::new(rel), PathOp::Write, ctx, &engine);
        let reason = denied.reason().unwrap_or_default();
        assert_eq!(denied.kind(), DecisionKind::Deny, "{rel}: {denied:?}");
        assert!(
            reason.contains(expected_hint),
            "{rel}: expected hint '{expected_hint}' in '{reason}'"
        );
        let plain_denied = check_path(Path::new(rel), PathOp::Write, ctx, &plain);
        assert_eq!(
            plain_denied.kind(),
            DecisionKind::Deny,
            "{rel} plain: {plain_denied:?}"
        );
        assert!(
            !plain_denied
                .reason()
                .unwrap_or_default()
                .contains("LLM_LOOP_UNLOCK"),
            "{rel}: plain deny must not mention LLM_LOOP_UNLOCK"
        );
    }
    Ok(())
}
