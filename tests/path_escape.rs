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
        DecisionKind::ForceAsk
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
            DecisionKind::ForceAsk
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
        DecisionKind::ForceAsk,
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
            DecisionKind::ForceAsk,
            "Interactive DestructiveOrMove on Level 2 ancestor '{level2_dir}' must be ForceAsk"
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
        DecisionKind::ForceAsk,
        "deep ancestor under config/**/rules.toml must trigger ForceAsk"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_literal_backslash_and_symlinked_global_hardlinks_are_caught() -> Result<(), String> {
    let tmp = TempDir::new("backslash-and-sym-global")?;
    let home = tmp.path().join("home");
    let dotfiles = tmp.path().join("dotfiles/claude");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).map_err(|err| err.to_string())?;
    fs::create_dir_all(&dotfiles).map_err(|err| err.to_string())?;
    fs::create_dir_all(repo.join(".git")).map_err(|err| err.to_string())?;

    // F5: literal backslash symlink and hardlink on Unix.
    fs::write(repo.join(".git/config"), "[core]\n").map_err(|err| err.to_string())?;
    std::os::unix::fs::symlink(".quality-gate.json", repo.join(r"a\b"))
        .map_err(|err| err.to_string())?;
    fs::hard_link(repo.join(".git/config"), repo.join(r"c\d")).map_err(|err| err.to_string())?;

    // F4: symlinked ~/.claude directory -> dotfiles/claude/settings.json hardlinked into repo.
    std::os::unix::fs::symlink(&dotfiles, home.join(".claude")).map_err(|err| err.to_string())?;
    let real_settings = dotfiles.join("settings.json");
    fs::write(&real_settings, "{}\n").map_err(|err| err.to_string())?;
    let alias_settings = repo.join("alias_sym_claude.txt");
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
        ("hardlink to symlinked ~/.claude", alias_settings.as_path()),
        ("hardlink to symlinked current_exe", alias_bin.as_path()),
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
    let interactive = interactive_engine(&env)?;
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
            DecisionKind::ForceAsk,
            "Interactive hardlink alias to {label} must be ForceAsk"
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
    let interactive = interactive_engine(&env)?;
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
    let interactive2 = interactive_engine(&env2)?;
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
        DecisionKind::ForceAsk,
        "Interactive hardlink to symlinked Cargo.toml target must be ForceAsk"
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
    let secret = outside1.join("secret.txt");
    let settings = outside1.join("settings.json");
    fs::write(&secret, "secret\n").map_err(|err| err.to_string())?;
    fs::write(&settings, "{}\n").map_err(|err| err.to_string())?;
    std::os::unix::fs::symlink(&outside1, repo1.join(".codex")).map_err(|err| err.to_string())?;
    std::os::unix::fs::symlink(".", outside1.join(".agents")).map_err(|err| err.to_string())?;
    std::os::unix::fs::symlink(".", outside1.join(".claude")).map_err(|err| err.to_string())?;
    let alias_secret = repo1.join("alias_secret.txt");
    let alias_settings = repo1.join("alias_settings.txt");
    fs::hard_link(&secret, &alias_secret).map_err(|err| err.to_string())?;
    fs::hard_link(&settings, &alias_settings).map_err(|err| err.to_string())?;
    let ctx1 = PathContext::new(&repo1, None);
    assert_eq!(
        check_path(&alias_secret, PathOp::Write, ctx1, &interactive).kind(),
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
    let sub_secret = outside_sub.join("secret.txt");
    fs::write(&sub_secret, "secret\n").map_err(|err| err.to_string())?;
    std::os::unix::fs::symlink(&outside_sub, repo_sub.join(".codex"))
        .map_err(|err| err.to_string())?;
    std::os::unix::fs::symlink("..", outside_sub.join("sub/.agents"))
        .map_err(|err| err.to_string())?;
    let alias_sub = repo_sub.join("alias_sub.txt");
    fs::hard_link(&sub_secret, &alias_sub).map_err(|err| err.to_string())?;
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
        DecisionKind::ForceAsk,
        "Interactive hardlink via .github -> outside + workflows -> . must be ForceAsk"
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
            DecisionKind::ForceAsk,
            "Interactive DestructiveOrMove on '{dir}' containing mixed manifest must be ForceAsk"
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
