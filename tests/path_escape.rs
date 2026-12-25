//! Adversarial integration tests for path escape, symlinks, parent dirs, and Unix hardlinks.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use quality_guard::DecisionKind;
use quality_guard::guards::paths::{PathContext, PathOp, check_path};
use quality_guard::policy::{GuardEnv, PolicyEngine};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Result<Self, String> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("qg-pathescape-{label}-{pid}-{seq}"));
        fs::create_dir_all(&path).map_err(|err| format!("create_dir_all failed: {err}"))?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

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
