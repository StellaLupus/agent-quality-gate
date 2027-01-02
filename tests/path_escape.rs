//! Adversarial integration tests for path escape, symlinks, parent dirs, and Unix hardlinks.

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use common::TempDir;
use quality_guard::DecisionKind;
use quality_guard::guards::paths::{PathContext, PathOp, check_path};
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

fn full_engine(env: &GuardEnv) -> Result<PolicyEngine, String> {
    let json = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","perimeter":"full"}"#;
    PolicyEngine::from_project_json(Some(json), env).map_err(|err| err.to_string())
}

#[test]
fn resolves_relative_paths_from_effective_cwd_and_symlinked_repo_root() -> Result<(), String> {
    let tmp = TempDir::new("cwd-and-symlink-repo")?;
    let home = tmp.path().join("home");
    let real_repo = tmp.path().join("real-repo");
    let subdir = real_repo.join("src").join("sub");
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    fs::create_dir_all(&subdir).map_err(|err| err.to_string())?;

    let env = make_env(&home);
    let interactive = interactive_engine(&env)?;

    // From subdir, relative `.ruff.toml` resolves to `src/sub/.ruff.toml` (Level 2).
    let sub_ctx = PathContext::new(&real_repo, Some(&subdir));
    assert_eq!(
        check_path(
            Path::new(".ruff.toml"),
            PathOp::Write,
            sub_ctx,
            &interactive
        )
        .kind(),
        DecisionKind::Deny
    );
    // From subdir, `../../.agents/hooks.json` resolves to `.agents/hooks.json` (Level 1).
    assert_eq!(
        check_path(
            Path::new("../../.agents/hooks.json"),
            PathOp::Write,
            sub_ctx,
            &interactive
        )
        .kind(),
        DecisionKind::Deny
    );
    // Ordinary file from subdir -> Allow.
    assert_eq!(
        check_path(Path::new("module.rs"), PathOp::Write, sub_ctx, &interactive).kind(),
        DecisionKind::Allow
    );

    #[cfg(unix)]
    {
        let link_repo = tmp.path().join("link-repo");
        std::os::unix::fs::symlink(&real_repo, &link_repo).map_err(|err| err.to_string())?;
        let link_subdir = link_repo.join("src/sub");
        let link_ctx = PathContext::new(&link_repo, Some(&link_subdir));
        assert_eq!(
            check_path(
                Path::new("../../Makefile"),
                PathOp::Write,
                link_ctx,
                &interactive
            )
            .kind(),
            DecisionKind::Deny
        );
        assert_eq!(
            check_path(Path::new("plain.rs"), PathOp::Write, link_ctx, &interactive).kind(),
            DecisionKind::Allow
        );
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn symlink_dotdot_escape_and_dangling_symlink_and_eloop_are_caught() -> Result<(), String> {
    let tmp = TempDir::new("symlinks")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    fs::create_dir_all(repo.join(".github/workflows/sub")).map_err(|err| err.to_string())?;
    fs::create_dir_all(repo.join(".agents")).map_err(|err| err.to_string())?;

    // sub_link -> .github/workflows/sub; target sub_link/../pwn.yml -> .github/workflows/pwn.yml
    std::os::unix::fs::symlink(".github/workflows/sub", repo.join("sub_link"))
        .map_err(|err| err.to_string())?;
    // dir_link -> .agents; target dir_link/hooks.json (non-existent) -> .agents/hooks.json
    std::os::unix::fs::symlink(".agents", repo.join("dir_link")).map_err(|err| err.to_string())?;
    // dangling symlink bad_link -> .quality-gate.json (non-existent)
    std::os::unix::fs::symlink(".quality-gate.json", repo.join("bad_link"))
        .map_err(|err| err.to_string())?;
    // cyclic symlink a -> b, b -> a (ELOOP)
    std::os::unix::fs::symlink("b", repo.join("a")).map_err(|err| err.to_string())?;
    std::os::unix::fs::symlink("a", repo.join("b")).map_err(|err| err.to_string())?;

    let env = make_env(&home);
    let interactive = interactive_engine(&env)?;
    let strict = strict_engine(&env)?;
    let ctx = PathContext::new(&repo, None);

    assert_eq!(
        check_path(
            Path::new("sub_link/../pwn.yml"),
            PathOp::Write,
            ctx,
            &interactive
        )
        .kind(),
        DecisionKind::Deny,
        "sub_link/../pwn.yml must resolve to .github/workflows/pwn.yml"
    );
    assert_eq!(
        check_path(
            Path::new("sub_link/../pwn.yml"),
            PathOp::Write,
            ctx,
            &strict
        )
        .kind(),
        DecisionKind::Deny
    );
    assert_eq!(
        check_path(
            Path::new("dir_link/hooks.json"),
            PathOp::Write,
            ctx,
            &interactive
        )
        .kind(),
        DecisionKind::Deny,
        "dir_link/hooks.json must resolve to .agents/hooks.json"
    );
    assert_eq!(
        check_path(Path::new("bad_link"), PathOp::Write, ctx, &interactive).kind(),
        DecisionKind::Deny,
        "dangling symlink to .quality-gate.json must be denied"
    );
    assert_eq!(
        check_path(Path::new("a"), PathOp::Write, ctx, &interactive).kind(),
        DecisionKind::Deny,
        "cyclic symlink (ELOOP) must fail closed"
    );
    Ok(())
}

#[test]
fn destructive_or_move_protects_parent_directories_statically_and_dynamically() -> Result<(), String>
{
    let tmp = TempDir::new("ancestors")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    fs::create_dir_all(repo.join("pkg/nested")).map_err(|err| err.to_string())?;
    fs::create_dir_all(repo.join("plain_dir")).map_err(|err| err.to_string())?;
    fs::write(repo.join("pkg/nested/.ruff.toml"), "line-length = 100\n")
        .map_err(|err| err.to_string())?;
    fs::write(repo.join("plain_dir/app.rs"), "fn main() {}\n").map_err(|err| err.to_string())?;

    let env = make_env(&home);
    let interactive = interactive_engine(&env)?;
    let strict = strict_engine(&env)?;
    let ctx = PathContext::new(&repo, None);

    for level1_dir in [".quality-gate", ".agents", ".claude", ".git", ".git/hooks"] {
        assert_eq!(
            check_path(
                Path::new(level1_dir),
                PathOp::DestructiveOrMove,
                ctx,
                &interactive
            )
            .kind(),
            DecisionKind::Deny,
            "DestructiveOrMove on Level 1 ancestor '{level1_dir}' must be Deny"
        );
    }

    for level2_dir in [".github/workflows", "scripts", "pkg"] {
        assert_eq!(
            check_path(
                Path::new(level2_dir),
                PathOp::DestructiveOrMove,
                ctx,
                &interactive
            )
            .kind(),
            DecisionKind::Deny,
            "Interactive DestructiveOrMove on Level 2 ancestor '{level2_dir}' must be Deny"
        );
        assert_eq!(
            check_path(
                Path::new(level2_dir),
                PathOp::DestructiveOrMove,
                ctx,
                &strict
            )
            .kind(),
            DecisionKind::Deny,
            "Strict DestructiveOrMove on Level 2 ancestor '{level2_dir}' must be Deny"
        );
    }

    assert_eq!(
        check_path(
            Path::new("plain_dir"),
            PathOp::DestructiveOrMove,
            ctx,
            &interactive
        )
        .kind(),
        DecisionKind::Allow,
        "ordinary directory without protected descendants must be allowed"
    );
    Ok(())
}

#[test]
fn destructive_or_move_blocks_repo_ancestors_external_git_hooks_and_deep_extra_globs()
-> Result<(), String> {
    let tmp = TempDir::new("ancestors-ext")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    fs::create_dir_all(&repo).map_err(|err| err.to_string())?;

    let env = make_env(&home);
    let interactive = interactive_engine(&env)?;
    let ctx = PathContext::new(&repo, None);

    // F3: DestructiveOrMove on ancestor of repo_root and on external .git/hooks -> Deny.
    assert_eq!(
        check_path(tmp.path(), PathOp::DestructiveOrMove, ctx, &interactive).kind(),
        DecisionKind::Deny,
        "DestructiveOrMove on ancestor of repo_root must be denied"
    );
    let external_hooks = tmp.path().join("other-repo/.git/hooks");
    assert_eq!(
        check_path(
            &external_hooks,
            PathOp::DestructiveOrMove,
            ctx,
            &interactive
        )
        .kind(),
        DecisionKind::Deny,
        "DestructiveOrMove on external .git/hooks must be denied"
    );

    #[cfg(unix)]
    {
        fs::create_dir_all(&external_hooks).map_err(|err| err.to_string())?;
        fs::write(external_hooks.join("pre-commit"), "#!/bin/sh\n")
            .map_err(|err| err.to_string())?;
        std::os::unix::fs::symlink(&external_hooks, repo.join("link_hooks"))
            .map_err(|err| err.to_string())?;
        assert_eq!(
            check_path(
                Path::new("link_hooks"),
                PathOp::DestructiveOrMove,
                ctx,
                &interactive
            )
            .kind(),
            DecisionKind::Deny,
            "DestructiveOrMove via repo symlink to external .git/hooks must be denied"
        );
    }

    // F7: internal `**` in protect.extra_globs detects deep directory ancestors.
    let deep_glob_json = r#"{"schema_version":1,"min_engine_version":"0.1.0","protect":{"extra_globs":["config/**/rules.toml"]}}"#;
    let deep_engine = PolicyEngine::from_project_json(Some(deep_glob_json), &env)
        .map_err(|err| err.to_string())?;
    assert_eq!(
        check_path(
            Path::new("config/sub1/sub2"),
            PathOp::DestructiveOrMove,
            ctx,
            &deep_engine
        )
        .kind(),
        DecisionKind::Deny,
        "deep ancestor under config/**/rules.toml must trigger Deny"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_literal_backslash_and_symlinked_global_hardlinks_are_caught() -> Result<(), String> {
    let tmp = TempDir::new("backslash-and-sym-global")?;
    let home = tmp.path().join("home");
    let dotfiles = tmp.path().join("dotfiles/quality-gate");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    fs::create_dir_all(&dotfiles).map_err(|err| err.to_string())?;
    fs::create_dir_all(home.join(".config")).map_err(|err| err.to_string())?;
    fs::create_dir_all(repo.join(".git")).map_err(|err| err.to_string())?;

    // F5: literal backslash symlink and hardlink on Unix.
    fs::write(repo.join(".git/config"), "[core]\n").map_err(|err| err.to_string())?;
    std::os::unix::fs::symlink(".quality-gate.json", repo.join(r"a\b"))
        .map_err(|err| err.to_string())?;
    fs::hard_link(repo.join(".git/config"), repo.join(r"c\d")).map_err(|err| err.to_string())?;

    // F4: symlinked Tier 1A ~/.config/agent-quality-gate -> dotfiles/config.json hardlinked into repo.
    std::os::unix::fs::symlink(&dotfiles, home.join(".config/agent-quality-gate"))
        .map_err(|err| err.to_string())?;
    let real_settings = dotfiles.join("config.json");
    fs::write(&real_settings, "{}\n").map_err(|err| err.to_string())?;
    let alias_settings = repo.join("alias_sym_global.txt");
    fs::hard_link(&real_settings, &alias_settings).map_err(|err| err.to_string())?;

    // F4: symlinked current_exe hardlinked into repo.
    let real_bin = tmp.path().join("real-qg-bin");
    let sym_bin = tmp.path().join("sym-qg-bin");
    fs::write(&real_bin, "bin").map_err(|err| err.to_string())?;
    std::os::unix::fs::symlink(&real_bin, &sym_bin).map_err(|err| err.to_string())?;
    let alias_bin = repo.join("alias_sym_bin.txt");
    fs::hard_link(&real_bin, &alias_bin).map_err(|err| err.to_string())?;

    let env = GuardEnv {
        home_dirs: vec![home],
        current_exe: Some(sym_bin),
        ..GuardEnv::default()
    };
    let interactive = interactive_engine(&env)?;
    let ctx = PathContext::new(&repo, None);

    for (label, target) in [
        ("literal backslash symlink", Path::new(r"a\b")),
        ("literal backslash hardlink", Path::new(r"c\d")),
        (
            "hardlink to symlinked Tier 1A ~/.config/agent-quality-gate",
            alias_settings.as_path(),
        ),
        ("hardlink to symlinked current_exe", alias_bin.as_path()),
        (
            "direct write to Tier 1A symlink target",
            real_settings.as_path(),
        ),
    ] {
        assert_eq!(
            check_path(target, PathOp::Write, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "{label} must be unconditionally denied"
        );
    }
    Ok(())
}

#[cfg(unix)]
fn create_hardlink_fixture(orig: &Path, content: &str, alias: &Path) -> Result<PathBuf, String> {
    fs::write(orig, content).map_err(|err| err.to_string())?;
    fs::hard_link(orig, alias).map_err(|err| err.to_string())?;
    Ok(alias.to_path_buf())
}

#[cfg(unix)]
#[test]
fn unix_hardlink_aliases_level1_are_denied() -> Result<(), String> {
    let tmp = TempDir::new("hardlinks-l1")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    let src_root = tmp.path().join("qg-src-root");
    fs::create_dir_all(home.join(".claude")).map_err(|err| err.to_string())?;
    fs::create_dir_all(repo.join(".git")).map_err(|err| err.to_string())?;
    fs::create_dir_all(src_root.join("src")).map_err(|err| err.to_string())?;

    let aliases = [
        (
            "Level 1 .git/config",
            create_hardlink_fixture(
                &repo.join(".git/config"),
                "[core]\n",
                &repo.join("alias_git.txt"),
            )?,
        ),
        (
            "Level 1 .quality-gate.json",
            create_hardlink_fixture(
                &repo.join(".quality-gate.json"),
                r#"{"schema_version":1,"min_engine_version":"0.1.0"}"#,
                &repo.join("alias_qg.txt"),
            )?,
        ),
        (
            "Level 1 global ~/.claude/settings.json",
            create_hardlink_fixture(
                &home.join(".claude/settings.json"),
                "{}\n",
                &repo.join("alias_global.txt"),
            )?,
        ),
        (
            "Level 1 source_roots",
            create_hardlink_fixture(
                &src_root.join("src/lib.rs"),
                "pub fn x() {}\n",
                &repo.join("alias_src.txt"),
            )?,
        ),
    ];

    let env = GuardEnv {
        home_dirs: vec![home],
        source_roots: vec![src_root],
        ..GuardEnv::default()
    };
    let interactive = full_engine(&env)?;
    let ctx = PathContext::new(&repo, None);

    for (label, alias) in &aliases {
        assert_eq!(
            check_path(alias, PathOp::Write, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "hardlink alias to {label} must be unconditionally denied"
        );
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_hardlink_aliases_level2_and_mixed_manifests_are_escalated() -> Result<(), String> {
    let tmp = TempDir::new("hardlinks-l2")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    fs::create_dir_all(&repo).map_err(|err| err.to_string())?;

    let aliases = [
        (
            "Level 2 .ruff.toml",
            create_hardlink_fixture(
                &repo.join(".ruff.toml"),
                "line-length = 100\n",
                &repo.join("alias_ruff.txt"),
            )?,
        ),
        (
            "mixed manifest Cargo.toml",
            create_hardlink_fixture(
                &repo.join("Cargo.toml"),
                "[package]\nname = \"demo\"\n",
                &repo.join("alias_cargo.txt"),
            )?,
        ),
        (
            "mixed manifest pyproject.toml",
            create_hardlink_fixture(
                &repo.join("pyproject.toml"),
                "[project]\nname = \"demo\"\n",
                &repo.join("alias_pyproject.txt"),
            )?,
        ),
        (
            "mixed manifest package.json",
            create_hardlink_fixture(
                &repo.join("package.json"),
                "{}\n",
                &repo.join("alias_package.txt"),
            )?,
        ),
    ];

    let env = make_env(&home);
    let interactive = interactive_engine(&env)?;
    let strict = strict_engine(&env)?;
    let ctx = PathContext::new(&repo, None);

    for (label, alias) in &aliases {
        assert_eq!(
            check_path(alias, PathOp::Write, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "Interactive hardlink alias to {label} must be Deny"
        );
        assert_eq!(
            check_path(alias, PathOp::Write, ctx, &strict).kind(),
            DecisionKind::Deny,
            "Strict hardlink alias to {label} must be Deny"
        );
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn direct_access_to_symlinked_global_home_prefix_target_is_denied() -> Result<(), String> {
    let tmp = TempDir::new("symlinked-global-prefix")?;
    let home = tmp.path().join("home");
    let dotfiles = tmp.path().join("dotfiles/claude");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    fs::create_dir_all(&dotfiles).map_err(|err| err.to_string())?;
    fs::create_dir_all(&repo).map_err(|err| err.to_string())?;

    std::os::unix::fs::symlink(&dotfiles, home.join(".claude")).map_err(|err| err.to_string())?;
    let real_settings = dotfiles.join("settings.json");
    fs::write(&real_settings, "{}\n").map_err(|err| err.to_string())?;

    let env = make_env(&home);
    let interactive = full_engine(&env)?;
    let ctx = PathContext::new(&repo, None);

    assert_eq!(
        check_path(&real_settings, PathOp::Write, ctx, &interactive).kind(),
        DecisionKind::Deny,
        "direct Write to symlinked ~/.claude target settings.json (nlink == 1) must be denied"
    );
    assert_eq!(
        check_path(&real_settings, PathOp::DestructiveOrMove, ctx, &interactive).kind(),
        DecisionKind::Deny,
        "direct DestructiveOrMove to symlinked ~/.claude target settings.json must be denied"
    );
    assert_eq!(
        check_path(&dotfiles, PathOp::DestructiveOrMove, ctx, &interactive).kind(),
        DecisionKind::Deny,
        "DestructiveOrMove on symlinked ~/.claude target directory must be denied"
    );

    // F2: ~/.claude is a regular dir, but ~/.claude/settings.json is a symlink file (Stow/chezmoi).
    let home2 = tmp.path().join("home2");
    let dotfiles2 = tmp.path().join("dotfiles2");
    fs::create_dir_all(home2.join(".claude")).map_err(|err| err.to_string())?;
    fs::create_dir_all(&dotfiles2).map_err(|err| err.to_string())?;
    let real_settings2 = dotfiles2.join("settings.json");
    fs::write(&real_settings2, "{}\n").map_err(|err| err.to_string())?;
    std::os::unix::fs::symlink(&real_settings2, home2.join(".claude/settings.json"))
        .map_err(|err| err.to_string())?;

    let env2 = make_env(&home2);
    let interactive2 = full_engine(&env2)?;
    assert_eq!(
        check_path(&real_settings2, PathOp::Write, ctx, &interactive2).kind(),
        DecisionKind::Deny,
        "direct Write to symlinked ~/.claude/settings.json target (nlink == 1) must be denied"
    );
    assert_eq!(
        check_path(
            &real_settings2,
            PathOp::DestructiveOrMove,
            ctx,
            &interactive2
        )
        .kind(),
        DecisionKind::Deny,
        "direct DestructiveOrMove to symlinked ~/.claude/settings.json target must be denied"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_hardlink_aliases_to_symlinked_repo_files_and_dirs_are_caught() -> Result<(), String> {
    let tmp = TempDir::new("hardlinks-symlinked-repo")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    fs::create_dir_all(repo.join("cfg")).map_err(|err| err.to_string())?;
    fs::create_dir_all(repo.join("shared/agents")).map_err(|err| err.to_string())?;
    fs::create_dir_all(repo.join("manifests")).map_err(|err| err.to_string())?;

    // (a) .quality-gate.json -> cfg/policy.json + hardlink alias.txt -> cfg/policy.json => Deny
    let policy_real = repo.join("cfg/policy.json");
    fs::write(
        &policy_real,
        r#"{"schema_version":1,"min_engine_version":"0.1.0"}"#,
    )
    .map_err(|err| err.to_string())?;
    std::os::unix::fs::symlink("cfg/policy.json", repo.join(".quality-gate.json"))
        .map_err(|err| err.to_string())?;
    let alias_policy = repo.join("alias.txt");
    fs::hard_link(&policy_real, &alias_policy).map_err(|err| err.to_string())?;

    // (b) symlink-dir .agents -> shared/agents with hooks.json + hardlink alias2.txt => Deny
    let hooks_real = repo.join("shared/agents/hooks.json");
    fs::write(&hooks_real, "{}\n").map_err(|err| err.to_string())?;
    std::os::unix::fs::symlink("shared/agents", repo.join(".agents"))
        .map_err(|err| err.to_string())?;
    let alias_hooks = repo.join("alias2.txt");
    fs::hard_link(&hooks_real, &alias_hooks).map_err(|err| err.to_string())?;

    // (c) symlink Cargo.toml -> manifests/pkg.toml + hardlink alias3.txt => ForceAsk / Deny
    let cargo_real = repo.join("manifests/pkg.toml");
    fs::write(&cargo_real, "[package]\nname = \"demo\"\n").map_err(|err| err.to_string())?;
    std::os::unix::fs::symlink("manifests/pkg.toml", repo.join("Cargo.toml"))
        .map_err(|err| err.to_string())?;
    let alias_cargo = repo.join("alias3.txt");
    fs::hard_link(&cargo_real, &alias_cargo).map_err(|err| err.to_string())?;

    let env = make_env(&home);
    let interactive = interactive_engine(&env)?;
    let strict = strict_engine(&env)?;
    let ctx = PathContext::new(&repo, None);

    assert_eq!(
        check_path(&alias_policy, PathOp::Write, ctx, &interactive).kind(),
        DecisionKind::Deny,
        "hardlink to symlinked .quality-gate.json target must be denied"
    );
    assert_eq!(
        check_path(&alias_hooks, PathOp::Write, ctx, &interactive).kind(),
        DecisionKind::Deny,
        "hardlink to file inside symlinked .agents directory must be denied"
    );
    assert_eq!(
        check_path(&alias_cargo, PathOp::Write, ctx, &interactive).kind(),
        DecisionKind::Deny,
        "Interactive hardlink to symlinked Cargo.toml target must be Deny"
    );
    assert_eq!(
        check_path(&alias_cargo, PathOp::Write, ctx, &strict).kind(),
        DecisionKind::Deny,
        "Strict hardlink to symlinked Cargo.toml target must be Deny"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_hardlink_aliases_via_self_and_reordered_symlinked_dirs_are_denied() -> Result<(), String> {
    let tmp = TempDir::new("hardlinks-symlinked-order")?;
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    let env = make_env(&home);
    let interactive = interactive_engine(&env)?;

    // F1: .agents -> . (repo_root itself) with hooks.json hardlinked -> must still be Deny.
    let self_link_repo = tmp.path().join("repo-self-agents");
    fs::create_dir_all(&self_link_repo).map_err(|err| err.to_string())?;
    let root_hooks = self_link_repo.join("hooks.json");
    fs::write(&root_hooks, "{}\n").map_err(|err| err.to_string())?;
    std::os::unix::fs::symlink(".", self_link_repo.join(".agents"))
        .map_err(|err| err.to_string())?;
    let alias_root_hooks = self_link_repo.join("alias_root_hooks.txt");
    fs::hard_link(&root_hooks, &alias_root_hooks).map_err(|err| err.to_string())?;
    let self_link_ctx = PathContext::new(&self_link_repo, None);
    assert_eq!(
        check_path(
            &alias_root_hooks,
            PathOp::Write,
            self_link_ctx,
            &interactive
        )
        .kind(),
        DecisionKind::Deny,
        "hardlink to file exposed via .agents -> . symlink must be denied"
    );

    // F1: target dir visited under unprotected prefix (both before and after .agents in read_dir).
    for dir_name in ["!_shared", "zz_shared"] {
        let ord_repo = tmp.path().join(format!("repo-ord-{dir_name}"));
        fs::create_dir_all(ord_repo.join(dir_name).join("agents"))
            .map_err(|err| err.to_string())?;
        let target_hooks = ord_repo.join(dir_name).join("agents/hooks.json");
        fs::write(&target_hooks, "{}\n").map_err(|err| err.to_string())?;
        std::os::unix::fs::symlink(format!("{dir_name}/agents"), ord_repo.join(".agents"))
            .map_err(|err| err.to_string())?;
        let alias_ord = ord_repo.join("alias_ord.txt");
        fs::hard_link(&target_hooks, &alias_ord).map_err(|err| err.to_string())?;
        let ord_ctx = PathContext::new(&ord_repo, None);
        assert_eq!(
            check_path(&alias_ord, PathOp::Write, ord_ctx, &interactive).kind(),
            DecisionKind::Deny,
            "hardlink to file in {dir_name}/agents exposed via .agents symlink must be denied"
        );
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_hardlink_aliases_via_nested_symlink_l1_escalation_are_denied() -> Result<(), String> {
    let tmp = TempDir::new("hardlinks-nested-l1")?;
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    let env = make_env(&home);
    let interactive = interactive_engine(&env)?;

    // Level 1 escalation: repo/.codex -> /outside/d1, /outside/d1/.agents -> .,
    // /outside/d1/.claude -> .
    let outside1 = tmp.path().join("outside-l1");
    let repo1 = tmp.path().join("repo-l1");
    fs::create_dir_all(&outside1).map_err(|err| err.to_string())?;
    fs::create_dir_all(&repo1).map_err(|err| err.to_string())?;
    let hooks = outside1.join("hooks.json");
    let settings = outside1.join("settings.json");
    fs::write(&hooks, "{}\n").map_err(|err| err.to_string())?;
    fs::write(&settings, "{}\n").map_err(|err| err.to_string())?;
    std::os::unix::fs::symlink(&outside1, repo1.join(".codex")).map_err(|err| err.to_string())?;
    std::os::unix::fs::symlink(".", outside1.join(".agents")).map_err(|err| err.to_string())?;
    std::os::unix::fs::symlink(".", outside1.join(".claude")).map_err(|err| err.to_string())?;
    let alias_hooks = repo1.join("alias_hooks.txt");
    let alias_settings = repo1.join("alias_settings.txt");
    fs::hard_link(&hooks, &alias_hooks).map_err(|err| err.to_string())?;
    fs::hard_link(&settings, &alias_settings).map_err(|err| err.to_string())?;
    let ctx1 = PathContext::new(&repo1, None);
    assert_eq!(
        check_path(&alias_hooks, PathOp::Write, ctx1, &interactive).kind(),
        DecisionKind::Deny,
        "hardlink via .codex -> outside + .agents -> . must be denied"
    );
    assert_eq!(
        check_path(&alias_settings, PathOp::Write, ctx1, &interactive).kind(),
        DecisionKind::Deny,
        "hardlink via .codex -> outside + .claude -> . must be denied"
    );

    // Level 1 escalation through nested subdir only (sub/.agents -> .. without root .agents):
    let outside_sub = tmp.path().join("outside-l1-sub");
    let repo_sub = tmp.path().join("repo-l1-sub");
    fs::create_dir_all(outside_sub.join("sub")).map_err(|err| err.to_string())?;
    fs::create_dir_all(&repo_sub).map_err(|err| err.to_string())?;
    let sub_hooks = outside_sub.join("hooks.json");
    fs::write(&sub_hooks, "{}\n").map_err(|err| err.to_string())?;
    std::os::unix::fs::symlink(&outside_sub, repo_sub.join(".codex"))
        .map_err(|err| err.to_string())?;
    std::os::unix::fs::symlink("..", outside_sub.join("sub/.agents"))
        .map_err(|err| err.to_string())?;
    let alias_sub = repo_sub.join("alias_sub.txt");
    fs::hard_link(&sub_hooks, &alias_sub).map_err(|err| err.to_string())?;
    let ctx_sub = PathContext::new(&repo_sub, None);
    assert_eq!(
        check_path(&alias_sub, PathOp::Write, ctx_sub, &interactive).kind(),
        DecisionKind::Deny,
        "hardlink via .codex -> outside + sub/.agents -> .. must be denied"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_hardlink_aliases_via_nested_symlink_l2_escalation_are_caught() -> Result<(), String> {
    let tmp = TempDir::new("hardlinks-nested-l2")?;
    let home = tmp.path().join("home");
    let outside = tmp.path().join("outside-l2");
    let repo = tmp.path().join("repo-l2");
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    fs::create_dir_all(&outside).map_err(|err| err.to_string())?;
    fs::create_dir_all(&repo).map_err(|err| err.to_string())?;

    let env = make_env(&home);
    let interactive = interactive_engine(&env)?;
    let strict = strict_engine(&env)?;

    // Level 2 escalation: repo/.github -> /outside/d2, /outside/d2/workflows -> .
    let ci_yml = outside.join("ci.yml");
    fs::write(&ci_yml, "name: ci\n").map_err(|err| err.to_string())?;
    std::os::unix::fs::symlink(&outside, repo.join(".github")).map_err(|err| err.to_string())?;
    std::os::unix::fs::symlink(".", outside.join("workflows")).map_err(|err| err.to_string())?;
    let alias_ci = repo.join("alias_ci.txt");
    fs::hard_link(&ci_yml, &alias_ci).map_err(|err| err.to_string())?;
    let ctx = PathContext::new(&repo, None);
    assert_eq!(
        check_path(&alias_ci, PathOp::Write, ctx, &interactive).kind(),
        DecisionKind::Deny,
        "Interactive hardlink via .github -> outside + workflows -> . must be Deny"
    );
    assert_eq!(
        check_path(&alias_ci, PathOp::Write, ctx, &strict).kind(),
        DecisionKind::Deny,
        "Strict hardlink via .github -> outside + workflows -> . must be Deny"
    );
    Ok(())
}

#[test]
fn destructive_or_move_protects_parent_directory_containing_mixed_manifest() -> Result<(), String> {
    let tmp = TempDir::new("ancestors-mixed-manifest")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    fs::create_dir_all(repo.join("services/api")).map_err(|err| err.to_string())?;
    fs::create_dir_all(repo.join("services/rust_svc")).map_err(|err| err.to_string())?;
    fs::create_dir_all(repo.join("services/plain/src")).map_err(|err| err.to_string())?;

    fs::write(
        repo.join("services/api/pyproject.toml"),
        "[project]\nname = \"api\"\n",
    )
    .map_err(|err| err.to_string())?;
    fs::write(
        repo.join("services/rust_svc/Cargo.toml"),
        "[package]\nname = \"rust_svc\"\n",
    )
    .map_err(|err| err.to_string())?;
    fs::write(repo.join("services/plain/src/app.rs"), "fn main() {}\n")
        .map_err(|err| err.to_string())?;

    let env = make_env(&home);
    let interactive = interactive_engine(&env)?;
    let strict = strict_engine(&env)?;
    let ctx = PathContext::new(&repo, None);

    for dir in ["services/api", "services/rust_svc"] {
        assert_eq!(
            check_path(Path::new(dir), PathOp::DestructiveOrMove, ctx, &interactive).kind(),
            DecisionKind::Deny,
            "Interactive DestructiveOrMove on '{dir}' containing mixed manifest must be Deny"
        );
        assert_eq!(
            check_path(Path::new(dir), PathOp::DestructiveOrMove, ctx, &strict).kind(),
            DecisionKind::Deny,
            "Strict DestructiveOrMove on '{dir}' containing mixed manifest must be Deny"
        );
    }

    assert_eq!(
        check_path(
            Path::new("services/plain"),
            PathOp::DestructiveOrMove,
            ctx,
            &interactive
        )
        .kind(),
        DecisionKind::Allow,
        "DestructiveOrMove on directory with only src/app.rs must be allowed"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_deep_symlinked_home_entries_are_denied_on_write_and_destructive() -> Result<(), String> {
    let tmp = TempDir::new("deep-home-symlinks")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    let dotfiles_rules = tmp.path().join("dotfiles/rules");
    let dotfiles_skills = tmp.path().join("dotfiles/skills/s");
    let other_dir = tmp.path().join("other");
    fs::create_dir_all(home.join(".gemini/config/rules")).map_err(|err| err.to_string())?;
    fs::create_dir_all(&repo).map_err(|err| err.to_string())?;
    fs::create_dir_all(&dotfiles_rules).map_err(|err| err.to_string())?;
    fs::create_dir_all(&dotfiles_skills).map_err(|err| err.to_string())?;
    fs::create_dir_all(&other_dir).map_err(|err| err.to_string())?;

    // Case 1: ~/.gemini/config/rules is a regular dir; global.md -> <tmp>/dotfiles/rules/global.md
    let target_rule = dotfiles_rules.join("global.md");
    fs::write(&target_rule, "# global rule\n").map_err(|err| err.to_string())?;
    std::os::unix::fs::symlink(&target_rule, home.join(".gemini/config/rules/global.md"))
        .map_err(|err| err.to_string())?;

    // Case 2: ~/.gemini/config/skills -> <tmp>/dotfiles/skills;
    // inside <tmp>/dotfiles/skills/s/SKILL.md -> <tmp>/other/SKILL.md
    let target_skill = other_dir.join("SKILL.md");
    fs::write(&target_skill, "# skill\n").map_err(|err| err.to_string())?;
    std::os::unix::fs::symlink(
        tmp.path().join("dotfiles/skills"),
        home.join(".gemini/config/skills"),
    )
    .map_err(|err| err.to_string())?;
    std::os::unix::fs::symlink(&target_skill, dotfiles_skills.join("SKILL.md"))
        .map_err(|err| err.to_string())?;

    let env = make_env(&home);
    let interactive = full_engine(&env)?;
    let ctx = PathContext::new(&repo, None);

    assert_eq!(
        check_path(&target_rule, PathOp::Write, ctx, &interactive).kind(),
        DecisionKind::Deny,
        "direct Write to deep symlinked ~/.gemini/config/rules/global.md target must be denied"
    );
    assert_eq!(
        check_path(&target_rule, PathOp::DestructiveOrMove, ctx, &interactive).kind(),
        DecisionKind::Deny,
        "DestructiveOrMove on deep symlinked ~/.gemini/config/rules/global.md target must be denied"
    );
    assert_eq!(
        check_path(&target_skill, PathOp::Write, ctx, &interactive).kind(),
        DecisionKind::Deny,
        "direct Write to nested symlink inside symlinked ~/.gemini/config/skills must be denied"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_symlinked_gitfile_with_relative_gitdir_and_hook_symlink_hardlink_are_denied()
-> Result<(), String> {
    let tmp = TempDir::new("gitfile-symlink-and-hook-hardlink")?;
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    let env = make_env(&home);
    let interactive = interactive_engine(&env)?;

    // Case 1: .git -> <ext>/worktree.gitfile with relative `gitdir: ./real_gitdir`
    let ext = tmp.path().join("ext");
    let real_gitdir = ext.join("real_gitdir");
    let repo_wt = tmp.path().join("repo-wt");
    fs::create_dir_all(&real_gitdir).map_err(|err| err.to_string())?;
    fs::create_dir_all(&repo_wt).map_err(|err| err.to_string())?;
    let wt_config = real_gitdir.join("config");
    fs::write(&wt_config, "[core]\n").map_err(|err| err.to_string())?;
    let gitfile = ext.join("worktree.gitfile");
    fs::write(&gitfile, "gitdir: ./real_gitdir\n").map_err(|err| err.to_string())?;
    std::os::unix::fs::symlink(&gitfile, repo_wt.join(".git")).map_err(|err| err.to_string())?;

    let wt_ctx = PathContext::new(&repo_wt, None);
    assert_eq!(
        check_path(&wt_config, PathOp::Write, wt_ctx, &interactive).kind(),
        DecisionKind::Deny,
        "write to relative gitdir target behind symlinked .git file must be denied"
    );

    // Case 2: hardlink alias to target of symlink inside .git/hooks/pre-commit -> <ext>/shared_hook.sh
    let repo_hook = tmp.path().join("repo-hook");
    fs::create_dir_all(repo_hook.join(".git/hooks")).map_err(|err| err.to_string())?;
    let shared_hook = ext.join("shared_hook.sh");
    fs::write(&shared_hook, "#!/bin/sh\nexit 0\n").map_err(|err| err.to_string())?;
    std::os::unix::fs::symlink(&shared_hook, repo_hook.join(".git/hooks/pre-commit"))
        .map_err(|err| err.to_string())?;
    let hook_alias = repo_hook.join("alias_hook.sh");
    fs::hard_link(&shared_hook, &hook_alias).map_err(|err| err.to_string())?;

    let hook_ctx = PathContext::new(&repo_hook, None);
    assert_eq!(
        check_path(&hook_alias, PathOp::Write, hook_ctx, &interactive).kind(),
        DecisionKind::Deny,
        "hardlink alias to target of symlink inside .git/hooks/pre-commit must be denied"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_home_scan_skips_out_of_scope_subdirs_and_enforces_symlink_dir_limit() -> Result<(), String>
{
    let tmp = TempDir::new("home-scope-and-limit")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    let ext = tmp.path().join("ext");
    fs::create_dir_all(home.join(".claude/projects")).map_err(|err| err.to_string())?;
    fs::create_dir_all(&repo).map_err(|err| err.to_string())?;
    fs::create_dir_all(&ext).map_err(|err| err.to_string())?;

    // Out-of-scope subdir ~/.claude/projects must NOT be traversed even with >64 symlink dirs.
    let note = ext.join("note.txt");
    fs::write(&note, "hello\n").map_err(|err| err.to_string())?;
    std::os::unix::fs::symlink(&note, home.join(".claude/projects/unrelated"))
        .map_err(|err| err.to_string())?;
    let unrelated_targets = tmp.path().join("claude-unrelated-targets");
    let unrelated_links = home.join(".claude/projects/links");
    fs::create_dir_all(&unrelated_targets).map_err(|err| err.to_string())?;
    fs::create_dir_all(&unrelated_links).map_err(|err| err.to_string())?;
    for idx in 0..65 {
        let target_dir = unrelated_targets.join(format!("d{idx:02}"));
        fs::create_dir_all(&target_dir).map_err(|err| err.to_string())?;
        std::os::unix::fs::symlink(&target_dir, unrelated_links.join(format!("l{idx:02}")))
            .map_err(|err| err.to_string())?;
    }

    let env = make_env(&home);
    let interactive = full_engine(&env)?;
    let ctx = PathContext::new(&repo, None);
    assert_eq!(
        check_path(&note, PathOp::Write, ctx, &interactive).kind(),
        DecisionKind::Allow,
        "symlink and >64 symlink dirs inside out-of-scope ~/.claude/projects must not be traversed"
    );

    // Exceeding MAX_HOME_SYMLINK_DIR_VISITS (64) under ~/.gemini/config must fail closed to Deny.
    let targets_root = tmp.path().join("home-sym-targets");
    let links_root = home.join(".gemini/config/links");
    fs::create_dir_all(&targets_root).map_err(|err| err.to_string())?;
    fs::create_dir_all(&links_root).map_err(|err| err.to_string())?;
    for idx in 0..65 {
        let target_dir = targets_root.join(format!("d{idx:02}"));
        fs::create_dir_all(&target_dir).map_err(|err| err.to_string())?;
        std::os::unix::fs::symlink(&target_dir, links_root.join(format!("l{idx:02}")))
            .map_err(|err| err.to_string())?;
    }
    assert_eq!(
        check_path(Path::new("src/app.rs"), PathOp::Write, ctx, &interactive).kind(),
        DecisionKind::Deny,
        "exceeding home symlink directory traversal limit must fail closed to Deny"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_hardlink_tree_walk_enforces_symlink_dir_limit() -> Result<(), String> {
    let tmp = TempDir::new("hardlink-tree-sym-limit")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    let ext_gitdir = tmp.path().join("ext_gitdir");
    let targets_root = tmp.path().join("git-sym-targets");
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    fs::create_dir_all(&repo).map_err(|err| err.to_string())?;
    fs::create_dir_all(ext_gitdir.join("links")).map_err(|err| err.to_string())?;
    fs::create_dir_all(&targets_root).map_err(|err| err.to_string())?;
    fs::write(
        repo.join(".git"),
        format!("gitdir: {}\n", ext_gitdir.display()),
    )
    .map_err(|err| err.to_string())?;

    for idx in 0..65 {
        let target_dir = targets_root.join(format!("d{idx:02}"));
        fs::create_dir_all(&target_dir).map_err(|err| err.to_string())?;
        std::os::unix::fs::symlink(&target_dir, ext_gitdir.join(format!("links/l{idx:02}")))
            .map_err(|err| err.to_string())?;
    }

    let normal = repo.join("normal.txt");
    let alias = repo.join("normal_alias.txt");
    fs::write(&normal, "ok\n").map_err(|err| err.to_string())?;
    fs::hard_link(&normal, &alias).map_err(|err| err.to_string())?;

    let env = make_env(&home);
    let interactive = interactive_engine(&env)?;
    let ctx = PathContext::new(&repo, None);
    assert_eq!(
        check_path(&alias, PathOp::Write, ctx, &interactive).kind(),
        DecisionKind::Deny,
        "exceeding symlink dir traversal limit during external gitdir hardlink scan must fail closed to Deny"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_hardlink_inside_external_gitdir_info_and_hooks_objects_subdirs_is_denied()
-> Result<(), String> {
    let tmp = TempDir::new("hardlink-ext-gitdir-objects-subdirs")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    let ext_gitdir = tmp.path().join("ext_gitdir");
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    fs::create_dir_all(&repo).map_err(|err| err.to_string())?;
    fs::create_dir_all(ext_gitdir.join("info/objects")).map_err(|err| err.to_string())?;
    fs::create_dir_all(ext_gitdir.join("hooks/objects")).map_err(|err| err.to_string())?;
    fs::write(
        repo.join(".git"),
        format!("gitdir: {}\n", ext_gitdir.display()),
    )
    .map_err(|err| err.to_string())?;

    let info_obj = ext_gitdir.join("info/objects/exclude_payload");
    let hooks_obj = ext_gitdir.join("hooks/objects/hook_payload");
    fs::write(&info_obj, "# info\n").map_err(|err| err.to_string())?;
    fs::write(&hooks_obj, "#!/bin/sh\n").map_err(|err| err.to_string())?;

    let info_alias = repo.join("alias_info_obj.txt");
    let hooks_alias = repo.join("alias_hooks_obj.txt");
    fs::hard_link(&info_obj, &info_alias).map_err(|err| err.to_string())?;
    fs::hard_link(&hooks_obj, &hooks_alias).map_err(|err| err.to_string())?;

    let env = make_env(&home);
    let interactive = interactive_engine(&env)?;
    let ctx = PathContext::new(&repo, None);

    assert_eq!(
        check_path(&info_alias, PathOp::Write, ctx, &interactive).kind(),
        DecisionKind::Deny,
        "hardlink to file inside <ext_gitdir>/info/objects must be denied"
    );
    assert_eq!(
        check_path(&hooks_alias, PathOp::Write, ctx, &interactive).kind(),
        DecisionKind::Deny,
        "hardlink to file inside <ext_gitdir>/hooks/objects must be denied"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_hardlink_inside_external_gitdir_hooks_objects_with_modules_symlink_is_denied()
-> Result<(), String> {
    let tmp = TempDir::new("hardlink-ext-gitdir-modules-symlink")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    let ext_gitdir = tmp.path().join("ext_gitdir");
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    fs::create_dir_all(&repo).map_err(|err| err.to_string())?;
    fs::create_dir_all(ext_gitdir.join("hooks/objects")).map_err(|err| err.to_string())?;
    fs::create_dir_all(ext_gitdir.join("z_dir/objects")).map_err(|err| err.to_string())?;
    fs::create_dir_all(ext_gitdir.join("modules")).map_err(|err| err.to_string())?;
    fs::write(
        repo.join(".git"),
        format!("gitdir: {}\n", ext_gitdir.display()),
    )
    .map_err(|err| err.to_string())?;

    std::os::unix::fs::symlink("../hooks", ext_gitdir.join("modules/sub"))
        .map_err(|err| err.to_string())?;
    std::os::unix::fs::symlink("../z_dir", ext_gitdir.join("modules/sub2"))
        .map_err(|err| err.to_string())?;

    let hooks_payload = ext_gitdir.join("hooks/objects/payload");
    let z_payload = ext_gitdir.join("z_dir/objects/payload");
    fs::write(&hooks_payload, "#!/bin/sh\n").map_err(|err| err.to_string())?;
    fs::write(&z_payload, "#!/bin/sh\n").map_err(|err| err.to_string())?;

    let hooks_alias = repo.join("alias_hooks_payload.txt");
    let z_alias = repo.join("alias_z_payload.txt");
    fs::hard_link(&hooks_payload, &hooks_alias).map_err(|err| err.to_string())?;
    fs::hard_link(&z_payload, &z_alias).map_err(|err| err.to_string())?;

    let env = make_env(&home);
    let interactive = interactive_engine(&env)?;
    let ctx = PathContext::new(&repo, None);

    assert_eq!(
        check_path(&hooks_alias, PathOp::Write, ctx, &interactive).kind(),
        DecisionKind::Deny,
        "hardlink to <ext_gitdir>/hooks/objects/payload must be denied even with modules/sub -> ../hooks"
    );
    assert_eq!(
        check_path(&z_alias, PathOp::Write, ctx, &interactive).kind(),
        DecisionKind::Deny,
        "hardlink to <ext_gitdir>/z_dir/objects/payload must be denied even with modules/sub2 -> ../z_dir"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_external_gitdir_hook_symlink_hardlink_is_denied() -> Result<(), String> {
    let tmp = TempDir::new("ext-gitdir-hook-symlink-hardlink")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    let ext = tmp.path().join("ext");
    let ext_gitdir = ext.join("gitdir");
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    fs::create_dir_all(&repo).map_err(|err| err.to_string())?;
    fs::create_dir_all(ext_gitdir.join("hooks")).map_err(|err| err.to_string())?;
    fs::write(
        repo.join(".git"),
        format!("gitdir: {}\n", ext_gitdir.display()),
    )
    .map_err(|err| err.to_string())?;

    let shared_hook = ext.join("shared_hook.sh");
    fs::write(&shared_hook, "#!/bin/sh\nexit 0\n").map_err(|err| err.to_string())?;
    std::os::unix::fs::symlink(&shared_hook, ext_gitdir.join("hooks/pre-commit"))
        .map_err(|err| err.to_string())?;

    let hook_alias = repo.join("alias_shared_hook.sh");
    fs::hard_link(&shared_hook, &hook_alias).map_err(|err| err.to_string())?;

    let env = make_env(&home);
    let interactive = interactive_engine(&env)?;
    let ctx = PathContext::new(&repo, None);
    assert_eq!(
        check_path(&hook_alias, PathOp::Write, ctx, &interactive).kind(),
        DecisionKind::Deny,
        "hardlink alias to target of file symlink inside <ext_gitdir>/hooks/pre-commit must be denied"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_home_out_of_scope_5000_subdirs_allows_symlink_and_hardlink_checks() -> Result<(), String> {
    let tmp = TempDir::new("home-5000-out-of-scope")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    let claude_projects = home.join(".claude/projects");
    fs::create_dir_all(&claude_projects).map_err(|err| err.to_string())?;
    fs::create_dir_all(repo.join("src")).map_err(|err| err.to_string())?;

    for idx in 0..5050 {
        fs::create_dir(claude_projects.join(format!("p{idx:04}")))
            .map_err(|err| err.to_string())?;
    }

    let plain = repo.join("src/plain.rs");
    let plain_alias = repo.join("src/plain_alias.rs");
    fs::write(&plain, "pub fn ok() {}\n").map_err(|err| err.to_string())?;
    fs::hard_link(&plain, &plain_alias).map_err(|err| err.to_string())?;

    let env = make_env(&home);
    let interactive = interactive_engine(&env)?;
    let ctx = PathContext::new(&repo, None);

    // Normal repo file (nlink == 1 -> symlink traversal check).
    assert_eq!(
        check_path(
            Path::new("src/new_file.rs"),
            PathOp::Write,
            ctx,
            &interactive
        )
        .kind(),
        DecisionKind::Allow,
        ">5000 out-of-scope dirs under ~/.claude/projects must not break symlink check"
    );

    // Repo file with nlink > 1 -> triggers global home hardlink traversal check.
    assert_eq!(
        check_path(&plain_alias, PathOp::Write, ctx, &interactive).kind(),
        DecisionKind::Allow,
        ">5000 out-of-scope dirs under ~/.claude/projects must not break hardlink check"
    );
    Ok(())
}

#[cfg(unix)]
fn nest_deep_dirs(root: &Path, levels: usize) -> Result<PathBuf, String> {
    let mut deep = root.to_path_buf();
    for idx in 0..levels {
        deep = deep.join(format!("d{idx:02}"));
    }
    fs::create_dir_all(&deep).map_err(|err| err.to_string())?;
    Ok(deep)
}

#[cfg(unix)]
fn populate_skip_dir_with_depth_limit(root: &Path) -> Result<(), String> {
    nest_deep_dirs(root, 34)?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn repo_local_hardlink_scan_skips_build_dirs_and_fails_closed_on_depth_limit() -> Result<(), String>
{
    let tmp = TempDir::new("hardlink-skip-depth")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    for dir in [&home, &repo.join("src")] {
        fs::create_dir_all(dir).map_err(|err| err.to_string())?;
    }
    fs::write(repo.join("src/app.py"), "x = 1\n").map_err(|err| err.to_string())?;
    let alias = repo.join("alias.txt");
    fs::hard_link(repo.join("src/app.py"), &alias).map_err(|err| err.to_string())?;

    for skip_dir in ["node_modules", ".venv", "venv", "target", ".git/objects"] {
        let root = repo.join(skip_dir);
        fs::create_dir_all(&root).map_err(|err| err.to_string())?;
        if skip_dir == "target" {
            fs::write(root.join("CACHEDIR.TAG"), "Signature: cachedir\n")
                .map_err(|err| err.to_string())?;
        }
        populate_skip_dir_with_depth_limit(&root)?;
    }
    let cargo_parent = repo.join("crate");
    let cargo_target = cargo_parent.join("target");
    fs::create_dir_all(&cargo_target).map_err(|err| err.to_string())?;
    fs::write(
        cargo_parent.join("Cargo.toml"),
        "[package]\nname = \"demo\"\n",
    )
    .map_err(|err| err.to_string())?;
    populate_skip_dir_with_depth_limit(&cargo_target)?;

    let env = make_env(&home);
    let interactive = interactive_engine(&env)?;
    let ctx = PathContext::new(&repo, None);
    assert_eq!(
        check_path(&alias, PathOp::Write, ctx, &interactive).kind(),
        DecisionKind::Allow,
        "skipped build/git-object dirs must not trip MAX_REPO_HARDLINK_DEPTH"
    );

    nest_deep_dirs(&repo.join("deep"), 34)?;
    assert_eq!(
        check_path(&alias, PathOp::Write, ctx, &interactive).kind(),
        DecisionKind::Deny,
        "exceeding MAX_REPO_HARDLINK_DEPTH must fail closed to Deny"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_hardlink_to_extra_glob_inside_build_dirs_is_denied() -> Result<(), String> {
    let tmp = TempDir::new("hardlink-extra-in-skipped")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    fs::create_dir_all(&repo).map_err(|err| err.to_string())?;

    fs::create_dir_all(repo.join("target")).map_err(|err| err.to_string())?;
    fs::write(repo.join("target/CACHEDIR.TAG"), "Signature: cachedir\n")
        .map_err(|err| err.to_string())?;
    let alias_target = create_hardlink_fixture(
        &repo.join("target/policy.toml"),
        "x = 1\n",
        &repo.join("alias_target.txt"),
    )?;
    fs::create_dir_all(repo.join("crate/target")).map_err(|err| err.to_string())?;
    fs::write(
        repo.join("crate/Cargo.toml"),
        "[package]\nname = \"demo\"\n",
    )
    .map_err(|err| err.to_string())?;
    let alias_cargo = create_hardlink_fixture(
        &repo.join("crate/target/policy.toml"),
        "x = 1\n",
        &repo.join("alias_cargo_target.txt"),
    )?;
    fs::create_dir_all(repo.join("node_modules/pkg")).map_err(|err| err.to_string())?;
    let alias_nm = create_hardlink_fixture(
        &repo.join("node_modules/pkg/rules.toml"),
        "rule = 1\n",
        &repo.join("alias_nm.txt"),
    )?;

    let json = r#"{"schema_version":1,"min_engine_version":"0.1.0","protect":{"extra_globs":["target/policy.toml","crate/target/policy.toml","node_modules/pkg/rules.toml"]}}"#;
    let env = make_env(&home);
    let engine =
        PolicyEngine::from_project_json(Some(json), &env).map_err(|err| err.to_string())?;
    let ctx = PathContext::new(&repo, None);
    for (label, alias) in [
        ("target/ with CACHEDIR.TAG", &alias_target),
        ("Cargo target with sibling Cargo.toml", &alias_cargo),
        ("node_modules/", &alias_nm),
    ] {
        assert_eq!(
            check_path(alias, PathOp::Write, ctx, &engine).kind(),
            DecisionKind::Deny,
            "hardlink alias to extra_globs file inside {label} must be denied"
        );
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_symlink_cachedir_tag_does_not_skip_target_hardlink_scan() -> Result<(), String> {
    let tmp = TempDir::new("hardlink-symlink-cachedir-tag")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    let outside_tag = tmp.path().join("real_cachedir_tag");
    let ext_gitdir = tmp.path().join("ext_gitdir");
    let target_dir = ext_gitdir.join("z_dir/target");
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    fs::create_dir_all(&repo).map_err(|err| err.to_string())?;
    fs::create_dir_all(&target_dir).map_err(|err| err.to_string())?;
    fs::write(
        repo.join(".git"),
        format!("gitdir: {}\n", ext_gitdir.display()),
    )
    .map_err(|err| err.to_string())?;
    fs::write(&outside_tag, "Signature: cachedir\n").map_err(|err| err.to_string())?;
    std::os::unix::fs::symlink(&outside_tag, target_dir.join("CACHEDIR.TAG"))
        .map_err(|err| err.to_string())?;
    let alias = create_hardlink_fixture(
        &target_dir.join("payload"),
        "payload\n",
        &repo.join("alias_payload.txt"),
    )?;

    let env = make_env(&home);
    let interactive = interactive_engine(&env)?;
    let ctx = PathContext::new(&repo, None);
    assert_eq!(
        check_path(&alias, PathOp::Write, ctx, &interactive).kind(),
        DecisionKind::Deny,
        "symlink CACHEDIR.TAG must not hide hardlink inside target/"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn audit_dir_destructive_check_detects_descendant_hardlink_to_git_hook() -> Result<(), String> {
    let tmp = TempDir::new("audit-dir-desc-hl")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    fs::create_dir_all(repo.join(".git/hooks")).map_err(|err| err.to_string())?;
    fs::create_dir_all(repo.join("dir/sub")).map_err(|err| err.to_string())?;

    let hook = repo.join(".git/hooks/pre-commit");
    fs::write(&hook, "#!/bin/sh\nexit 0\n").map_err(|err| err.to_string())?;
    fs::hard_link(&hook, repo.join("dir/sub/alias")).map_err(|err| err.to_string())?;

    let env = make_env(&home);
    let interactive = interactive_engine(&env)?;
    let ctx = PathContext::new(&repo, None);
    assert_eq!(
        check_path(
            Path::new("dir"),
            PathOp::DestructiveOrMove,
            ctx,
            &interactive
        )
        .kind(),
        DecisionKind::Deny,
        "destructive/chmod op on dir containing hardlink to .git/hooks/pre-commit must deny"
    );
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
fn session_unlocks_destructive_ancestors_allow_covered_subtree_and_non_dir_but_deny_dirs()
-> Result<(), String> {
    let tmp = TempDir::new("unlock-ancestors")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    fs::create_dir_all(repo.join("skills")).map_err(|err| err.to_string())?;
    fs::create_dir_all(repo.join(".agents/hooks")).map_err(|err| err.to_string())?;
    fs::write(repo.join(".agents/hooks/h.sh"), "#!/bin/sh\n").map_err(|err| err.to_string())?;
    fs::write(repo.join("skills/old.md"), "# old\n").map_err(|err| err.to_string())?;

    let json = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive","protect":{"extra_globs":["skills/**"]}}"#;
    let ctx = PathContext::new(&repo, None);

    let subtree_env = unlock_env(&home, r#"["skills/**"]"#);
    let subtree = unlocked_engine(json, &subtree_env)?;
    let decision = check_path(
        Path::new("skills"),
        PathOp::DestructiveOrMove,
        ctx,
        &subtree,
    );
    assert_eq!(
        decision.kind(),
        DecisionKind::Allow,
        "rm -rf/mv skills must be allowed for skills/**: {decision:?}"
    );

    let single_env = unlock_env(&home, r#"["skills/old.md"]"#);
    let single = unlocked_engine(json, &single_env)?;
    let existing = check_path(
        Path::new("skills/old.md"),
        PathOp::DestructiveOrMove,
        ctx,
        &single,
    );
    assert_eq!(
        existing.kind(),
        DecisionKind::Allow,
        "rm existing skills/old.md must be allowed for skills/old.md: {existing:?}"
    );
    fs::remove_file(repo.join("skills/old.md")).map_err(|err| err.to_string())?;
    let absent = check_path(
        Path::new("skills/old.md"),
        PathOp::DestructiveOrMove,
        ctx,
        &single,
    );
    assert_eq!(
        absent.kind(),
        DecisionKind::Allow,
        "rm absent skills/old.md must be allowed for skills/old.md: {absent:?}"
    );
    assert_eq!(
        check_path(Path::new("skills"), PathOp::DestructiveOrMove, ctx, &single).kind(),
        DecisionKind::Deny,
        "rm -rf skills must stay denied for skills/old.md"
    );

    let bare_env = unlock_env(&home, r#"["skills"]"#);
    let bare = unlocked_engine(json, &bare_env)?;
    assert_eq!(
        check_path(Path::new("skills"), PathOp::DestructiveOrMove, ctx, &bare).kind(),
        DecisionKind::Deny,
        "rm -rf skills must stay denied for bare skills"
    );

    let makefile_env = unlock_env(&home, r#"["Makefile"]"#);
    let makefile = unlocked_engine(json, &makefile_env)?;
    assert_eq!(
        check_path(Path::new("."), PathOp::DestructiveOrMove, ctx, &makefile).kind(),
        DecisionKind::Deny,
        "rm -rf . must stay denied for Makefile"
    );

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("skills", repo.join("dir_link"))
            .map_err(|err| err.to_string())?;
        let link_env = unlock_env(&home, r#"["dir_link"]"#);
        let link_engine = unlocked_engine(json, &link_env)?;
        let link = check_path(
            Path::new("dir_link"),
            PathOp::DestructiveOrMove,
            ctx,
            &link_engine,
        );
        assert_eq!(
            link.kind(),
            DecisionKind::Deny,
            "removing symlink to directory dir_link -> skills must stay denied: {link:?}"
        );
    }

    let agents_env = unlock_env(&home, r#"[".agents/**"]"#);
    let agents = unlocked_engine(json, &agents_env)?;
    let agents_dir = check_path(
        Path::new(".agents"),
        PathOp::DestructiveOrMove,
        ctx,
        &agents,
    );
    assert_eq!(
        agents_dir.kind(),
        DecisionKind::Deny,
        "rm -rf .agents must stay denied even for .agents/**: {agents_dir:?}"
    );
    assert!(
        agents_dir
            .reason()
            .unwrap_or_default()
            .contains("Tier 1 self-protection cannot be unlocked"),
        "rm -rf .agents must carry Tier 1 hint: {agents_dir:?}"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn session_unlocks_hardlink_self_match_allows_but_alias_to_protected_is_denied()
-> Result<(), String> {
    let tmp = TempDir::new("unlock-hardlinks")?;
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    fs::create_dir_all(repo.join("scripts")).map_err(|err| err.to_string())?;

    let makefile = repo.join("Makefile");
    fs::write(&makefile, "all:\n").map_err(|err| err.to_string())?;
    fs::hard_link(&makefile, repo.join("unprotected_alias.txt")).map_err(|err| err.to_string())?;

    let check_sh = repo.join("scripts/check.sh");
    fs::write(&check_sh, "#!/bin/sh\n").map_err(|err| err.to_string())?;
    fs::hard_link(&check_sh, repo.join("evil.md")).map_err(|err| err.to_string())?;

    let cargo = repo.join("Cargo.toml");
    fs::write(&cargo, "[package]\nname = \"demo\"\n").map_err(|err| err.to_string())?;
    fs::hard_link(&cargo, repo.join("evil2.md")).map_err(|err| err.to_string())?;

    let json = r#"{"schema_version":1,"min_engine_version":"0.1.0","mode":"interactive"}"#;
    let env = unlock_env(&home, r#"["Makefile","scripts/check.sh","Cargo.toml"]"#);
    let engine = unlocked_engine(json, &env)?;
    let ctx = PathContext::new(&repo, None);

    let self_makefile = check_path(Path::new("Makefile"), PathOp::Write, ctx, &engine);
    assert_eq!(
        self_makefile.kind(),
        DecisionKind::Allow,
        "editing unlocked Makefile with nlink > 1 must be allowed: {self_makefile:?}"
    );
    let self_check = check_path(Path::new("scripts/check.sh"), PathOp::Write, ctx, &engine);
    assert_eq!(
        self_check.kind(),
        DecisionKind::Allow,
        "editing unlocked scripts/check.sh with alias must be allowed: {self_check:?}"
    );
    let evil_script = check_path(Path::new("evil.md"), PathOp::Write, ctx, &engine);
    assert_eq!(
        evil_script.kind(),
        DecisionKind::Deny,
        "writing to hardlink alias evil.md -> scripts/check.sh must be denied: {evil_script:?}"
    );
    let evil_cargo = check_path(Path::new("evil2.md"), PathOp::Write, ctx, &engine);
    assert_eq!(
        evil_cargo.kind(),
        DecisionKind::Deny,
        "writing to hardlink alias evil2.md -> Cargo.toml must be denied: {evil_cargo:?}"
    );
    for (label, decision, pat) in [
        ("evil.md", &evil_script, "scripts/check.sh"),
        ("evil2.md", &evil_cargo, "Cargo.toml"),
    ] {
        let reason = decision.reason().unwrap_or_default();
        assert!(
            !reason.contains(&format!("use '{pat}/'")),
            "{label}: hardlink alias deny must not suggest unlocking '{pat}/': {reason}"
        );
        assert!(
            !reason.contains(&format!("use '{pat}/**'")),
            "{label}: hardlink alias deny must not suggest unlocking '{pat}/**': {reason}"
        );
    }
    Ok(())
}
