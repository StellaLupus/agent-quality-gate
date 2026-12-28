//! Integration tests for `quality-guard init` core (tasks 3.1 and 3.2):
//! preflight validation, `.quality-gate.json`, `.quality-gate/run-hook.sh`,
//! deterministic `scripts/check.sh`, 3 native `CODEOWNERS` formats, `REVIEW.md`,
//! `AGENTS.md`, `--merge-governance`, and `.githooks/{pre-commit,commit-msg}`.

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use quality_guard::Client;
use quality_guard::onboarding::init::{
    InitOptions, PLACEHOLDER_CHECK_MARKER, RUN_HOOK_SH_TEMPLATE, init_repo, parse_origin_owner,
};
use quality_guard::policy::{Forge, GuardMode, Profile, ProjectConfig, TestTamperGuard};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempRepo {
    path: PathBuf,
}

impl TempRepo {
    fn new(prefix: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "qg-init-{prefix}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;
        let out = Command::new("git")
            .args(["init", "-q", "-b", "main"])
            .current_dir(&dir)
            .output()?;
        assert!(
            out.status.success(),
            "git init failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let repo = Self { path: dir };
        repo.git(&["config", "user.name", "Test User"])?;
        repo.git(&["config", "user.email", "test@example.com"])?;
        repo.git(&["config", "commit.gpgsign", "false"])?;
        Ok(repo)
    }

    fn git(&self, args: &[&str]) -> Result<String, Box<dyn std::error::Error>> {
        let out = Command::new("git")
            .args(args)
            .current_dir(&self.path)
            .output()?;
        if !out.status.success() {
            return Err(format!(
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            )
            .into());
        }
        Ok(String::from_utf8(out.stdout)?)
    }

    fn write(&self, rel: &str, content: &str) -> Result<(), Box<dyn std::error::Error>> {
        let full = self.path.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&full, content)?;
        Ok(())
    }

    fn read(&self, rel: &str) -> Result<String, Box<dyn std::error::Error>> {
        Ok(fs::read_to_string(self.path.join(rel))?)
    }

    fn commit_all(&self, msg: &str) -> Result<(), Box<dyn std::error::Error>> {
        self.git(&["add", "-A"])?;
        self.git(&["commit", "-q", "-m", msg])?;
        Ok(())
    }
}

impl Drop for TempRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(unix)]
fn file_mode(path: &Path) -> Result<u32, Box<dyn std::error::Error>> {
    Ok(fs::symlink_metadata(path)?.permissions().mode() & 0o777)
}

#[test]
fn init_generates_strict_config_openspec_globs_shim_and_is_idempotent()
-> Result<(), Box<dyn std::error::Error>> {
    let repo = TempRepo::new("strict-config")?;
    repo.write("openspec/config.yaml", "schema: spec-driven\n")?;
    repo.write("openspec/specs/sample/spec.md", "# spec\n")?;

    let opts = InitOptions {
        profile: Some(Profile::BrownfieldRatchet),
        forge: Some(Forge::Forgejo),
        clients: Some("agy,claude".to_owned()),
        codeowners: None,
        merge_governance: false,
    };

    let first = init_repo(&repo.path, &opts)?;
    assert_eq!(first.forge, Forge::Forgejo);
    assert_eq!(first.profile, Profile::BrownfieldRatchet);
    assert_eq!(first.clients, vec![Client::Agy, Client::Claude]);

    let cfg_raw = repo.read(".quality-gate.json")?;
    let cfg: ProjectConfig = serde_json::from_str(&cfg_raw)?;
    assert_eq!(cfg.schema_version, 1);
    assert_eq!(cfg.min_engine_version, env!("CARGO_PKG_VERSION"));
    assert_eq!(cfg.forge, Some(Forge::Forgejo));
    assert_eq!(cfg.profile, Some(Profile::BrownfieldRatchet));
    assert_eq!(cfg.mode, GuardMode::Interactive);
    assert_eq!(cfg.protect.test_tamper_guard, TestTamperGuard::Strict);
    assert_eq!(cfg.protect.max_new_suppressions, 0);
    assert_eq!(
        cfg.protect.extra_mixed_manifests,
        Vec::<serde_json::Value>::new()
    );
    assert_eq!(cfg.protect.ignore_suppression_paths, Vec::<String>::new());
    assert_eq!(cfg.protect.allowed_suppressions, Vec::<String>::new());
    assert_eq!(
        cfg.protect.extra_globs,
        vec![
            "openspec/config.yaml".to_owned(),
            "openspec/config.yml".to_owned(),
            "openspec/schemas/**".to_owned(),
        ]
    );
    assert!(
        !cfg.protect
            .extra_globs
            .iter()
            .any(|g| g.contains("openspec/specs")),
        "openspec/specs/** must never be added to protect.extra_globs"
    );
    assert!(cfg.proof_of_done.require_fresh_check);
    assert_eq!(
        cfg.proof_of_done.check_cmd_patterns,
        vec![
            "./scripts/check.sh".to_owned(),
            "bash scripts/check.sh".to_owned(),
        ]
    );
    assert!(!cfg.proof_of_done.run_check_in_stop_hook);

    assert_eq!(
        repo.read(".quality-gate/run-hook.sh")?,
        RUN_HOOK_SH_TEMPLATE
    );
    #[cfg(unix)]
    {
        assert_eq!(
            file_mode(&repo.path.join(".quality-gate/run-hook.sh"))?,
            0o755
        );
        assert_eq!(file_mode(&repo.path.join("scripts/check.sh"))?, 0o755);
        assert_eq!(file_mode(&repo.path.join(".githooks/pre-commit"))?, 0o755);
        assert_eq!(file_mode(&repo.path.join(".githooks/commit-msg"))?, 0o755);
    }

    // Second run with same options must produce zero diff and no created/updated files.
    let second = init_repo(&repo.path, &opts)?;
    assert!(
        second.created.is_empty(),
        "second init must not create files: {:?}",
        second.created
    );
    assert!(
        second.updated.is_empty(),
        "second init must not update files: {:?}",
        second.updated
    );
    assert_eq!(repo.read(".quality-gate.json")?, cfg_raw);
    Ok(())
}

#[test]
fn init_preserves_compatible_existing_config() -> Result<(), Box<dyn std::error::Error>> {
    let repo = TempRepo::new("preserve-cfg")?;
    let custom_cfg = "{\n  \"schema_version\": 1,\n  \"min_engine_version\": \"0.1.0\",\n  \"mode\": \"strict\",\n  \"protect\": {\n    \"extra_globs\": [\"custom/**\"]\n  }\n}\n";
    repo.write(".quality-gate.json", custom_cfg)?;

    let report = init_repo(&repo.path, &InitOptions::default())?;
    assert!(report.preserved.contains(&".quality-gate.json".to_owned()));
    assert_eq!(repo.read(".quality-gate.json")?, custom_cfg);
    Ok(())
}

#[test]
fn init_preflight_fails_closed_without_writing_anything() -> Result<(), Box<dyn std::error::Error>>
{
    // 1. min_engine_version higher than current binary
    {
        let repo = TempRepo::new("preflight-ver")?;
        repo.write(
            ".quality-gate.json",
            r#"{"schema_version":1,"min_engine_version":"99.0.0"}"#,
        )?;
        let res = init_repo(&repo.path, &InitOptions::default());
        assert!(res.is_err(), "higher min_engine_version must fail-closed");
        assert!(!repo.path.join(".quality-gate/run-hook.sh").exists());
        assert!(!repo.path.join("scripts/check.sh").exists());
        assert!(!repo.path.join("REVIEW.md").exists());
    }

    // 2. Broken JSON in .quality-gate.json
    {
        let repo = TempRepo::new("preflight-broken")?;
        repo.write(".quality-gate.json", "{ not valid json")?;
        assert!(init_repo(&repo.path, &InitOptions::default()).is_err());
        assert!(!repo.path.join(".quality-gate/run-hook.sh").exists());
    }

    // 3. Duplicate keys in .quality-gate.json
    {
        let repo = TempRepo::new("preflight-dup")?;
        repo.write(
            ".quality-gate.json",
            r#"{"schema_version":1,"schema_version":1,"min_engine_version":"0.2.0"}"#,
        )?;
        assert!(init_repo(&repo.path, &InitOptions::default()).is_err());
        assert!(!repo.path.join(".quality-gate/run-hook.sh").exists());
    }

    // 4. Invalid --codeowners tokens
    for bad in [
        "",
        "@alice @bob",
        "@alice#comment",
        "@alice*",
        "@alice?",
        "alice",
        "@org/",
        "@/team",
        "@a/b/c",
        "@alice,,@bob",
        "@alice\n@bob",
        "a@b@c.com",
    ] {
        let repo = TempRepo::new("preflight-co")?;
        let opts = InitOptions {
            codeowners: Some(bad.to_owned()),
            ..InitOptions::default()
        };
        assert!(
            init_repo(&repo.path, &opts).is_err(),
            "invalid --codeowners '{bad}' must fail-closed"
        );
        assert!(!repo.path.join(".quality-gate.json").exists());
        assert!(!repo.path.join(".quality-gate/run-hook.sh").exists());
    }

    // 5. Invalid --clients
    for bad_clients in ["", "agy,", "unknown", "agy,cursor"] {
        let repo = TempRepo::new("preflight-clients")?;
        let opts = InitOptions {
            clients: Some(bad_clients.to_owned()),
            ..InitOptions::default()
        };
        assert!(
            init_repo(&repo.path, &opts).is_err(),
            "invalid --clients '{bad_clients}' must fail-closed"
        );
        assert!(!repo.path.join(".quality-gate.json").exists());
    }

    Ok(())
}

#[test]
fn init_preflight_rejects_broken_markers_and_symlinks() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Broken / duplicate markers in REVIEW.md
    for bad_review in [
        "<!-- BEGIN quality-gate -->\nmissing end\n",
        "<!-- END quality-gate -->\n<!-- BEGIN quality-gate -->\n",
        "<!-- BEGIN quality-gate -->\n<!-- BEGIN quality-gate -->\n<!-- END quality-gate -->\n",
    ] {
        let repo = TempRepo::new("preflight-markers")?;
        repo.write("REVIEW.md", bad_review)?;
        assert!(init_repo(&repo.path, &InitOptions::default()).is_err());
        assert!(!repo.path.join(".quality-gate.json").exists());
        assert!(!repo.path.join(".quality-gate/run-hook.sh").exists());
    }

    // 2. Symlink on target path
    #[cfg(unix)]
    {
        let repo = TempRepo::new("preflight-symlink")?;
        let outside = std::env::temp_dir().join(format!("qg-outside-{}.txt", std::process::id()));
        fs::write(&outside, "outside")?;
        symlink(&outside, repo.path.join("AGENTS.md"))?;
        let res = init_repo(&repo.path, &InitOptions::default());
        let _ = fs::remove_file(&outside);
        assert!(res.is_err(), "symlink at target path must fail-closed");
        assert!(!repo.path.join(".quality-gate.json").exists());
        assert!(!repo.path.join(".quality-gate/run-hook.sh").exists());
    }

    Ok(())
}

#[test]
fn check_sh_is_deterministic_across_path_escapes_quotes_and_preserves_existing()
-> Result<(), Box<dyn std::error::Error>> {
    // 1. Empty repo generates passing placeholder with marker and stderr warning
    let empty_repo = TempRepo::new("empty-check")?;
    let _ = init_repo(&empty_repo.path, &InitOptions::default())?;
    let placeholder = empty_repo.read("scripts/check.sh")?;
    assert!(placeholder.contains(PLACEHOLDER_CHECK_MARKER));
    let out = Command::new("bash")
        .arg("scripts/check.sh")
        .current_dir(&empty_repo.path)
        .output()?;
    assert!(out.status.success(), "placeholder check.sh must exit 0");
    assert!(
        !String::from_utf8_lossy(&out.stderr).trim().is_empty(),
        "placeholder check.sh must emit warning on stderr"
    );

    // 2. Existing scripts/check.sh is preserved byte-for-byte
    let custom_repo = TempRepo::new("custom-check")?;
    let custom_script = "#!/usr/bin/env bash\necho custom-user-check\n";
    custom_repo.write("scripts/check.sh", custom_script)?;
    let report = init_repo(&custom_repo.path, &InitOptions::default())?;
    assert!(report.preserved.contains(&"scripts/check.sh".to_owned()));
    assert_eq!(custom_repo.read("scripts/check.sh")?, custom_script);
    Ok(())
}

#[test]
fn check_sh_python_determinism_single_quote_escaping_and_local_tool_warnings()
-> Result<(), Box<dyn std::error::Error>> {
    // 3. Deterministic across local tool presence + runtime resolvers + POSIX single-quote escaping
    let py_repo = TempRepo::new("py-check")?;
    py_repo.write(
        "apps/my'app/pyproject.toml",
        "[project]\nname = \"demo\"\n[tool.ruff.lint]\nselect = [\"E\", \"F\"]\n[tool.mypy]\nstrict = true\n",
    )?;
    py_repo.write("apps/my'app/uv.lock", "version = 1\n")?;
    py_repo.write("apps/my'app/main.py", "def f() -> int:\n    return 1\n")?;

    let py_report = init_repo(
        &py_repo.path,
        &InitOptions {
            profile: Some(Profile::BrownfieldRatchet),
            ..InitOptions::default()
        },
    )?;
    let py_script = py_repo.read("scripts/check.sh")?;
    assert!(
        !py_script.contains("command -v"),
        "generated check.sh must not silently skip tools via command -v"
    );
    assert!(
        py_script.contains("'apps/my'\\''app'"),
        "stack root with single quote must be POSIX single-quoted:\n{py_script}"
    );
    assert!(
        py_script.contains(".venv/bin/") && py_script.contains("uv run --no-sync"),
        "Python runtime resolver must include .venv/bin and uv run --no-sync:\n{py_script}"
    );
    assert!(
        py_script.contains("--diff-filter=ACMRT"),
        "brownfield-ratchet must filter changed files via --diff-filter=ACMRT"
    );
    // Validate syntax with bash -n
    let syntax = Command::new("bash")
        .args(["-n", "scripts/check.sh"])
        .current_dir(&py_repo.path)
        .output()?;
    assert!(
        syntax.status.success(),
        "generated check.sh has bash syntax error: {}",
        String::from_utf8_lossy(&syntax.stderr)
    );
    // Verify adding a local .venv/bin/ruff suppresses the ruff warning without changing script bytes.
    let py_repo_with_venv = TempRepo::new("py-check-venv")?;
    py_repo_with_venv.write(
        "apps/my'app/pyproject.toml",
        "[project]\nname = \"demo\"\n[tool.ruff.lint]\nselect = [\"E\", \"F\"]\n[tool.mypy]\nstrict = true\n",
    )?;
    py_repo_with_venv.write("apps/my'app/uv.lock", "version = 1\n")?;
    py_repo_with_venv.write("apps/my'app/main.py", "def f() -> int:\n    return 1\n")?;
    py_repo_with_venv.write("apps/my'app/.venv/bin/ruff", "#!/bin/sh\nexit 0\n")?;
    #[cfg(unix)]
    fs::set_permissions(
        py_repo_with_venv.path.join("apps/my'app/.venv/bin/ruff"),
        fs::Permissions::from_mode(0o755),
    )?;
    let py_report_with_venv = init_repo(
        &py_repo_with_venv.path,
        &InitOptions {
            profile: Some(Profile::BrownfieldRatchet),
            ..InitOptions::default()
        },
    )?;
    assert_eq!(
        py_repo_with_venv.read("scripts/check.sh")?,
        py_script,
        "scripts/check.sh must be byte-identical regardless of locally installed tools"
    );
    assert!(
        !py_report_with_venv
            .warnings
            .iter()
            .any(|w| w.contains("tool 'ruff'")),
        "ruff warning must not fire when .venv/bin/ruff exists"
    );
    assert_eq!(py_report.profile, Profile::BrownfieldRatchet);

    Ok(())
}

#[cfg(unix)]
fn find_executable_in_path(name: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let path_var = std::env::var_os("PATH").ok_or("PATH is unset")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if let Ok(meta) = fs::metadata(&candidate)
            && meta.is_file()
            && meta.permissions().mode() & 0o111 != 0
        {
            return Ok(candidate);
        }
    }
    Err(format!("executable '{name}' not found in PATH").into())
}

#[cfg(unix)]
fn setup_python_stack(repo: &TempRepo) -> Result<(), Box<dyn std::error::Error>> {
    repo.write(
        "apps/api/pyproject.toml",
        "[project]\nname = \"api\"\n[tool.ruff.lint]\nselect = [\"E\", \"F\"]\n[tool.mypy]\nstrict = true\n",
    )?;
    repo.write("apps/api/uv.lock", "version = 1\n")?;
    repo.write("apps/api/main.py", "def f() -> int:\n    return 1\n")?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn check_sh_is_deterministic_across_different_path_values_and_warns_missing_tools()
-> Result<(), Box<dyn std::error::Error>> {
    if let Some(repo_env) = std::env::var_os("QG_CHILD_PATH_REPO") {
        let expect_ruff_warn = std::env::var("QG_EXPECT_RUFF_WARN")? == "1";
        let report = init_repo(
            Path::new(&repo_env),
            &InitOptions {
                profile: Some(Profile::BrownfieldRatchet),
                ..InitOptions::default()
            },
        )?;
        assert_eq!(
            report.warnings.iter().any(|w| w.contains("tool 'ruff'")),
            expect_ruff_warn,
            "unexpected ruff warning state (expect={expect_ruff_warn}): {:?}",
            report.warnings
        );
        assert!(
            report.warnings.iter().any(|w| w.contains("tool 'mypy'")),
            "mypy warning must be reported when mypy is absent from PATH and .venv/bin: {:?}",
            report.warnings
        );
        return Ok(());
    }

    let git_bin = find_executable_in_path("git")?;
    let bin_root = TempRepo::new("path-bins")?;
    let git_only_bin = bin_root.path.join("git-only");
    let with_ruff_bin = bin_root.path.join("with-ruff");
    fs::create_dir_all(&git_only_bin)?;
    fs::create_dir_all(&with_ruff_bin)?;
    symlink(&git_bin, git_only_bin.join("git"))?;
    symlink(&git_bin, with_ruff_bin.join("git"))?;
    let fake_ruff = with_ruff_bin.join("ruff");
    fs::write(&fake_ruff, "#!/bin/sh\nexit 0\n")?;
    fs::set_permissions(&fake_ruff, fs::Permissions::from_mode(0o755))?;

    let repo_no_ruff = TempRepo::new("path-no-ruff")?;
    let repo_with_ruff = TempRepo::new("path-with-ruff")?;
    setup_python_stack(&repo_no_ruff)?;
    setup_python_stack(&repo_with_ruff)?;

    let exe = std::env::current_exe()?;
    for (repo_path, path_dir, expect_warn) in [
        (&repo_no_ruff.path, &git_only_bin, "1"),
        (&repo_with_ruff.path, &with_ruff_bin, "0"),
    ] {
        let out = Command::new(&exe)
            .args([
                "--exact",
                "check_sh_is_deterministic_across_different_path_values_and_warns_missing_tools",
                "--nocapture",
            ])
            .env("PATH", path_dir)
            .env("QG_CHILD_PATH_REPO", repo_path)
            .env("QG_EXPECT_RUFF_WARN", expect_warn)
            .output()?;
        assert!(
            out.status.success(),
            "child PATH test (expect_warn={expect_warn}) failed: stdout={}, stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    assert_eq!(
        repo_no_ruff.read("scripts/check.sh")?,
        repo_with_ruff.read("scripts/check.sh")?,
        "scripts/check.sh must be byte-identical across different PATH environments"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn init_repo_preserves_0755_permissions_under_umask_0077() -> Result<(), Box<dyn std::error::Error>>
{
    if std::env::var_os("QG_CHILD_UMASK_077").is_some() {
        let repo = TempRepo::new("umask-077")?;
        let _ = init_repo(&repo.path, &InitOptions::default())?;
        for rel in [
            ".quality-gate/run-hook.sh",
            "scripts/check.sh",
            ".githooks/pre-commit",
            ".githooks/commit-msg",
        ] {
            let mode = file_mode(&repo.path.join(rel))?;
            assert_eq!(
                mode, 0o755,
                "'{rel}' must have mode 0755 under umask 0077, got {mode:04o}"
            );
        }
        let cfg_mode = file_mode(&repo.path.join(".quality-gate.json"))?;
        assert_eq!(
            cfg_mode, 0o644,
            "'.quality-gate.json' must have mode 0644 under umask 0077, got {cfg_mode:04o}"
        );
        return Ok(());
    }

    let exe = std::env::current_exe()?;
    let out = Command::new("sh")
        .arg("-c")
        .arg("umask 0077 && exec \"$1\" --exact init_repo_preserves_0755_permissions_under_umask_0077 --nocapture")
        .arg("sh")
        .arg(&exe)
        .env("QG_CHILD_UMASK_077", "1")
        .output()?;
    assert!(
        out.status.success(),
        "child umask 0077 init_repo test failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

#[test]
fn check_sh_uses_node_and_jvm_offline_resolvers_without_npx()
-> Result<(), Box<dyn std::error::Error>> {
    let poly_repo = TempRepo::new("poly-check")?;
    poly_repo.write(
        "web/package.json",
        r#"{"name":"web","devDependencies":{"biome":"1.9.0","typescript":"5.7.0"}}"#,
    )?;
    poly_repo.write(
        "web/tsconfig.json",
        r#"{"compilerOptions":{"strict":true}}"#,
    )?;
    poly_repo.write("web/biome.json", r#"{"linter":{"enabled":true}}"#)?;
    poly_repo.write("web/src/index.ts", "export const x = 1;\n")?;
    poly_repo.write("jvm/build.gradle.kts", "plugins { java }\n")?;
    poly_repo.write("jvm/gradlew", "#!/bin/sh\nexit 0\n")?;
    let _ = init_repo(
        &poly_repo.path,
        &InitOptions {
            profile: Some(Profile::GreenfieldStrict),
            ..InitOptions::default()
        },
    )?;
    let poly_script = poly_repo.read("scripts/check.sh")?;
    assert!(
        !poly_script.contains("npx "),
        "generated check.sh must never invoke npx"
    );
    assert!(
        poly_script.contains("./node_modules/.bin/"),
        "Node resolver must use ./node_modules/.bin/:\n{poly_script}"
    );
    assert!(
        poly_script.contains("./gradlew"),
        "JVM resolver must use ./gradlew when wrapper is present:\n{poly_script}"
    );
    let poly_syntax = Command::new("bash")
        .args(["-n", "scripts/check.sh"])
        .current_dir(&poly_repo.path)
        .output()?;
    assert!(
        poly_syntax.status.success(),
        "poly check.sh syntax error: {}",
        String::from_utf8_lossy(&poly_syntax.stderr)
    );

    Ok(())
}

#[test]
fn brownfield_ratchet_check_sh_skips_zero_files_and_strips_stack_root_prefix()
-> Result<(), Box<dyn std::error::Error>> {
    let repo = TempRepo::new("ratchet-run")?;
    repo.write(
        "services/api/pyproject.toml",
        "[project]\nname = \"api\"\n[tool.ruff.lint]\nselect = [\"E\", \"F\"]\n",
    )?;
    repo.write("services/api/app.py", "x = 1\n")?;
    // Install a fake offline ruff inside services/api/.venv/bin/ruff that records its args
    let log_file = repo.path.join(".ruff-args.log");
    let fake_ruff = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$@\" >> '{}'\nexit 0\n",
        log_file.display()
    );
    repo.write("services/api/.venv/bin/ruff", &fake_ruff)?;
    #[cfg(unix)]
    fs::set_permissions(
        repo.path.join("services/api/.venv/bin/ruff"),
        fs::Permissions::from_mode(0o755),
    )?;
    repo.write(".gitignore", ".ruff-args.log\n.venv/\n")?;
    repo.commit_all("initial commit")?;

    let _ = init_repo(
        &repo.path,
        &InitOptions {
            profile: Some(Profile::BrownfieldRatchet),
            ..InitOptions::default()
        },
    )?;

    // Run 1: 0 changed .py files -> ruff must be cleanly skipped with exit 0
    let out0 = Command::new("bash")
        .arg("scripts/check.sh")
        .current_dir(&repo.path)
        .output()?;
    assert!(
        out0.status.success(),
        "ratchet check.sh must succeed with 0 changed files; stderr: {}",
        String::from_utf8_lossy(&out0.stderr)
    );
    assert!(
        !log_file.exists(),
        "ruff must not be called when 0 python files changed"
    );

    // Run 2: modify services/api/app.py -> ruff must be invoked with stripped relative path "app.py"
    repo.write("services/api/app.py", "x = 2\n")?;
    let out1 = Command::new("bash")
        .arg("scripts/check.sh")
        .current_dir(&repo.path)
        .output()?;
    assert!(
        out1.status.success(),
        "ratchet check.sh must succeed on changed file; stderr: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let logged = fs::read_to_string(&log_file)?;
    let lines: Vec<&str> = logged.lines().collect();
    assert_eq!(
        lines,
        vec!["check", "app.py"],
        "ruff must receive stripped path 'app.py' inside stack root, got: {lines:?}"
    );
    Ok(())
}

#[test]
fn governance_generates_three_native_codeowners_formats_origin_hint_and_updates_in_place()
-> Result<(), Box<dyn std::error::Error>> {
    // 1. Forgejo with SSH origin hint + UI stack -> REVIEW.md has ui-design, CODEOWNERS has Go regexes
    let fj = TempRepo::new("gov-forgejo")?;
    fj.git(&[
        "remote",
        "add",
        "origin",
        "ssh://git@forgejo.local:2222/my-org/web.git",
    ])?;
    fj.write(
        "package.json",
        r#"{"name":"web","dependencies":{"react":"19.0.0"}}"#,
    )?;
    fj.write("src/App.tsx", "export function App() { return <div/>; }\n")?;

    let _ = init_repo(
        &fj.path,
        &InitOptions {
            forge: Some(Forge::Forgejo),
            ..InitOptions::default()
        },
    )?;

    let co_fj = fj.read(".forgejo/CODEOWNERS")?;
    assert!(co_fj.contains("# BEGIN quality-gate"));
    assert!(co_fj.contains("# END quality-gate"));
    assert!(co_fj.contains("@CHANGE-ME-OWNER"));
    assert!(co_fj.contains("# Hint from origin: @my-org"));
    assert!(co_fj.contains(r"^\.forgejo/"));
    assert!(co_fj.contains(r"(^|/)scripts/check[^/]*\.sh$"));
    assert!(co_fj.contains(r"(^|/)build\.gradle(\.kts)?$"));

    let review_fj = fj.read("REVIEW.md")?;
    assert!(review_fj.contains("<!-- BEGIN quality-gate -->"));
    assert!(review_fj.contains("<!-- END quality-gate -->"));
    assert!(review_fj.contains("Nit <= 5"));
    assert!(review_fj.contains("file:line"));
    assert!(review_fj.contains("ui-design"));
    assert!(review_fj.contains("WCAG 2.2"));

    let agents_fj = fj.read("AGENTS.md")?;
    assert!(agents_fj.contains("<!-- BEGIN quality-gate -->"));
    assert!(agents_fj.contains("./scripts/check.sh"));
    assert!(agents_fj.contains("REVIEW.md"));

    // Re-run with --codeowners @my-org/core WITHOUT --merge-governance -> updates inside markers
    let upd = init_repo(
        &fj.path,
        &InitOptions {
            forge: Some(Forge::Forgejo),
            codeowners: Some("@my-org/core".to_owned()),
            merge_governance: false,
            ..InitOptions::default()
        },
    )?;
    assert!(upd.updated.contains(&".forgejo/CODEOWNERS".to_owned()));
    let co_fj2 = fj.read(".forgejo/CODEOWNERS")?;
    assert!(!co_fj2.contains("@CHANGE-ME-OWNER"));
    assert!(co_fj2.contains("@my-org/core"));

    // Re-run again with same args -> zero diff
    let idem = init_repo(
        &fj.path,
        &InitOptions {
            forge: Some(Forge::Forgejo),
            codeowners: Some("@my-org/core".to_owned()),
            merge_governance: false,
            ..InitOptions::default()
        },
    )?;
    assert_eq!(idem.updated, Vec::<String>::new());
    assert_eq!(idem.created, Vec::<String>::new());

    // Re-run WITHOUT --codeowners -> preserves @my-org/core instead of resetting to @CHANGE-ME-OWNER (F3)
    let rerun_no_flag = init_repo(
        &fj.path,
        &InitOptions {
            forge: Some(Forge::Forgejo),
            codeowners: None,
            merge_governance: false,
            ..InitOptions::default()
        },
    )?;
    assert_eq!(rerun_no_flag.updated, Vec::<String>::new());
    assert_eq!(rerun_no_flag.created, Vec::<String>::new());
    let co_fj3 = fj.read(".forgejo/CODEOWNERS")?;
    assert!(co_fj3.contains("@my-org/core"));
    assert!(!co_fj3.contains("@CHANGE-ME-OWNER"));
    Ok(())
}

#[test]
fn governance_generates_github_and_gitverse_formats_and_rejects_bad_origin_hints()
-> Result<(), Box<dyn std::error::Error>> {
    // 1. GitHub format (leading / globs) + non-UI repo (no ui-design) + reject user:pass@
    let gh = TempRepo::new("gov-github")?;
    gh.git(&[
        "remote",
        "add",
        "origin",
        "https://user:secret@github.com/org/repo.git",
    ])?;
    let _ = init_repo(
        &gh.path,
        &InitOptions {
            forge: Some(Forge::Github),
            ..InitOptions::default()
        },
    )?;
    let github_co = gh.read(".github/CODEOWNERS")?;
    assert!(github_co.contains("/.github/"));
    assert!(github_co.contains("/scripts/check*.sh"));
    assert!(github_co.contains("**/build.gradle*"));
    assert!(
        !github_co.contains("Hint from origin"),
        "origin with user:password@ must be rejected by hint parser"
    );
    let review_gh = gh.read("REVIEW.md")?;
    assert!(
        !review_gh.contains("ui-design"),
        "non-UI repo REVIEW.md must not include ui-design block"
    );

    // 2. GitVerse format (relative paths without leading /) + reject file://
    let gv = TempRepo::new("gov-gitverse")?;
    gv.git(&["remote", "add", "origin", "file:///tmp/some/repo.git"])?;
    let _ = init_repo(
        &gv.path,
        &InitOptions {
            forge: Some(Forge::Gitverse),
            ..InitOptions::default()
        },
    )?;
    let gitverse_co = gv.read(".gitverse/CODEOWNERS")?;
    assert!(gitverse_co.contains(".gitverse/ @CHANGE-ME-OWNER"));
    assert!(gitverse_co.contains(".quality-gate.json @CHANGE-ME-OWNER"));
    assert!(!gitverse_co.contains("Hint from origin"));

    Ok(())
}

#[test]
fn governance_respects_existing_files_and_root_github_codeowners_and_supports_merge()
-> Result<(), Box<dyn std::error::Error>> {
    let repo = TempRepo::new("gov-merge")?;
    let orig_co = "* @existing-team\n";
    let orig_review = "# Custom Review Guide\n\nKeep PRs small.\n";
    let orig_agents = "# Custom Agents\n\nFollow team conventions.\n";
    repo.write("CODEOWNERS", orig_co)?;
    repo.write("REVIEW.md", orig_review)?;
    repo.write("AGENTS.md", orig_agents)?;

    // Without --merge-governance: preserve byte-for-byte and do NOT create .github/CODEOWNERS
    let r1 = init_repo(
        &repo.path,
        &InitOptions {
            forge: Some(Forge::Github),
            merge_governance: false,
            ..InitOptions::default()
        },
    )?;
    assert!(!repo.path.join(".github/CODEOWNERS").exists());
    assert_eq!(repo.read("CODEOWNERS")?, orig_co);
    assert_eq!(repo.read("REVIEW.md")?, orig_review);
    assert_eq!(repo.read("AGENTS.md")?, orig_agents);
    assert!(r1.preserved.contains(&"CODEOWNERS".to_owned()));

    // With --merge-governance: append managed block to existing files
    let r2 = init_repo(
        &repo.path,
        &InitOptions {
            forge: Some(Forge::Github),
            codeowners: Some("@alice".to_owned()),
            merge_governance: true,
            ..InitOptions::default()
        },
    )?;
    assert!(!repo.path.join(".github/CODEOWNERS").exists());
    assert!(r2.updated.contains(&"CODEOWNERS".to_owned()));
    assert!(r2.updated.contains(&"REVIEW.md".to_owned()));
    assert!(r2.updated.contains(&"AGENTS.md".to_owned()));

    let merged_co = repo.read("CODEOWNERS")?;
    assert!(merged_co.starts_with(orig_co));
    assert!(merged_co.contains("# BEGIN quality-gate"));
    assert!(merged_co.contains("/.quality-gate.json @alice"));

    let merged_review = repo.read("REVIEW.md")?;
    assert!(merged_review.starts_with(orig_review));
    assert!(merged_review.contains("<!-- BEGIN quality-gate -->"));

    let merged_agents = repo.read("AGENTS.md")?;
    assert!(merged_agents.starts_with(orig_agents));
    assert!(merged_agents.contains("<!-- BEGIN quality-gate -->"));

    // Repeat with --merge-governance -> idempotent (zero diff)
    let r3 = init_repo(
        &repo.path,
        &InitOptions {
            forge: Some(Forge::Github),
            codeowners: Some("@alice".to_owned()),
            merge_governance: true,
            ..InitOptions::default()
        },
    )?;
    assert_eq!(r3.updated, Vec::<String>::new());
    assert_eq!(r3.created, Vec::<String>::new());

    Ok(())
}

#[test]
fn githooks_installed_in_normal_repo_and_skipped_with_instruction_on_managers_or_worktrees()
-> Result<(), Box<dyn std::error::Error>> {
    // 1. Normal repo -> .githooks/{pre-commit,commit-msg} created and core.hooksPath = .githooks
    let normal = TempRepo::new("hooks-normal")?;
    let r = init_repo(&normal.path, &InitOptions::default())?;
    assert!(r.git_hooks_instruction.is_none());
    let pre_commit = normal.read(".githooks/pre-commit")?;
    let commit_msg = normal.read(".githooks/commit-msg")?;
    assert!(pre_commit.contains("check-diff --staged"));
    assert!(commit_msg.contains("check-commit-msg \"$1\""));
    assert_eq!(
        normal.git(&["config", "--get", "core.hooksPath"])?.trim(),
        ".githooks"
    );

    // 2. External hook managers: prek.toml, lefthook.yml, .pre-commit-config.yaml, hk.pkl
    for mgr_file in [
        "prek.toml",
        "lefthook.yml",
        ".pre-commit-config.yaml",
        "hk.pkl",
    ] {
        let repo = TempRepo::new("hooks-mgr")?;
        repo.write(mgr_file, "# manager config\n")?;
        let rep = init_repo(&repo.path, &InitOptions::default())?;
        assert!(
            rep.git_hooks_instruction.is_some(),
            "must return git hooks integration instruction when {mgr_file} exists"
        );
        assert!(
            repo.git(&["config", "--get", "core.hooksPath"]).is_err(),
            "must not set core.hooksPath when {mgr_file} exists"
        );
    }

    // 3. Foreign core.hooksPath
    let foreign = TempRepo::new("hooks-foreign")?;
    foreign.git(&["config", "core.hooksPath", ".custom-hooks"])?;
    let rep_f = init_repo(&foreign.path, &InitOptions::default())?;
    assert!(rep_f.git_hooks_instruction.is_some());
    assert_eq!(
        foreign.git(&["config", "--get", "core.hooksPath"])?.trim(),
        ".custom-hooks"
    );

    // 4. Linked worktree without extensions.worktreeConfig
    let main_repo = TempRepo::new("hooks-wt-main")?;
    main_repo.write("README.md", "hi\n")?;
    main_repo.commit_all("init")?;
    let wt_dir = main_repo.path.parent().ok_or("no parent")?.join(format!(
        "qg-wt-linked-{}",
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    main_repo.git(&[
        "worktree",
        "add",
        "-q",
        "-b",
        "wt-branch",
        wt_dir.to_str().ok_or("utf8")?,
    ])?;
    let wt_outcome = init_repo(&wt_dir, &InitOptions::default());
    let _ = fs::remove_dir_all(&wt_dir);
    let wt_report = wt_outcome?;
    assert!(
        wt_report.git_hooks_instruction.is_some(),
        "linked worktree without extensions.worktreeConfig must not overwrite shared core.hooksPath"
    );
    assert!(
        main_repo
            .git(&["config", "--get", "core.hooksPath"])
            .is_err(),
        "shared core.hooksPath must remain unset"
    );

    Ok(())
}

#[test]
fn origin_owner_parser_accepts_valid_remotes_and_rejects_ambiguous_or_credentials() {
    assert_eq!(
        parse_origin_owner("ssh://git@forgejo.local:2222/my-org/web.git").as_deref(),
        Some("my-org")
    );
    assert_eq!(
        parse_origin_owner("https://github.com/acme_corp/tool.git").as_deref(),
        Some("acme_corp")
    );
    assert_eq!(
        parse_origin_owner("git@github.com:team-1/service.git").as_deref(),
        Some("team-1")
    );
    for rejected in [
        "file:///tmp/org/repo.git",
        "/local/path/repo.git",
        "https://user:pass@github.com/org/repo.git",
        "https://github.com/org/repo.git?ref=main",
        "https://github.com/org/repo.git#readme",
        "host:2222/org/repo.git",
        "https://github.com/org/sub/repo.git",
        "https://github.com/only-one-segment",
        "https://github.com/-bad/repo.git",
    ] {
        assert_eq!(
            parse_origin_owner(rejected),
            None,
            "must reject remote '{rejected}'"
        );
    }
}

#[test]
fn wrap_freeze_wraps_package_scripts_and_github_respects_docs_codeowners()
-> Result<(), Box<dyn std::error::Error>> {
    let repo = TempRepo::new("wrap-freeze")?;
    repo.write(
        "package.json",
        r#"{"name":"app","scripts":{"lint":"eslint .","test":"vitest run"}}"#,
    )?;
    repo.write("pnpm-lock.yaml", "lockfileVersion: '9.0'\n")?;
    repo.write("docs/CODEOWNERS", "* @docs-team\n")?;

    let _ = init_repo(
        &repo.path,
        &InitOptions {
            profile: Some(Profile::WrapFreeze),
            forge: Some(Forge::Github),
            ..InitOptions::default()
        },
    )?;

    let check = repo.read("scripts/check.sh")?;
    assert!(check.contains("pnpm run 'lint'"));
    assert!(check.contains("pnpm run 'test'"));
    assert!(!repo.path.join(".github/CODEOWNERS").exists());
    assert_eq!(repo.read("docs/CODEOWNERS")?, "* @docs-team\n");
    Ok(())
}

#[test]
fn ratchet_check_sh_fails_closed_on_invalid_base_ref_and_does_not_drop_suffix_paths()
-> Result<(), Box<dyn std::error::Error>> {
    let repo = TempRepo::new("ratchet-f1-f2")?;
    repo.write(
        "pyproject.toml",
        "[project]\nname = \"demo\"\n[tool.ruff.lint]\nselect = [\"E\", \"F\"]\n",
    )?;
    repo.write("src/app.py", "x = 1\n")?;
    repo.write("app.py", "y = 1\n")?;
    let log_file = repo.path.join(".ruff-f2.log");
    let fake_ruff = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$@\" >> '{}'\nexit 0\n",
        log_file.display()
    );
    repo.write(".venv/bin/ruff", &fake_ruff)?;
    #[cfg(unix)]
    fs::set_permissions(
        repo.path.join(".venv/bin/ruff"),
        fs::Permissions::from_mode(0o755),
    )?;
    repo.write(".gitignore", ".ruff-f2.log\n.venv/\n")?;
    repo.commit_all("initial")?;

    let _ = init_repo(
        &repo.path,
        &InitOptions {
            profile: Some(Profile::BrownfieldRatchet),
            ..InitOptions::default()
        },
    )?;

    // F1: invalid QUALITY_GATE_BASE_REF (nonexistent or flag-like) must fail non-zero
    for bad_ref in ["nonexistent-ref-xyz", "--stat"] {
        let out = Command::new("bash")
            .arg("scripts/check.sh")
            .env("QUALITY_GATE_BASE_REF", bad_ref)
            .current_dir(&repo.path)
            .output()?;
        assert!(
            !out.status.success(),
            "check.sh must fail-closed on invalid QUALITY_GATE_BASE_REF='{bad_ref}'"
        );
    }

    // F2: modifying both src/app.py and app.py must pass BOTH to ruff (no substring dedup drop)
    repo.write("src/app.py", "x = 2\n")?;
    repo.write("app.py", "y = 2\n")?;
    let out = Command::new("bash")
        .arg("scripts/check.sh")
        .current_dir(&repo.path)
        .output()?;
    assert!(
        out.status.success(),
        "check.sh failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let logged = fs::read_to_string(&log_file)?;
    let lines: Vec<&str> = logged.lines().collect();
    assert!(
        lines.contains(&"src/app.py") && lines.contains(&"app.py"),
        "both src/app.py and app.py must be passed to ruff, got: {lines:?}"
    );
    Ok(())
}

#[test]
fn preflight_rejects_hardlinked_overwrite_and_detects_lefthook_wildcard_and_github_priority()
-> Result<(), Box<dyn std::error::Error>> {
    // F4: hardlinked REVIEW.md with --merge-governance must fail in preflight with zero writes
    #[cfg(unix)]
    {
        let repo = TempRepo::new("preflight-hardlink")?;
        repo.write("REVIEW.md", "# Custom Review\n")?;
        fs::hard_link(repo.path.join("REVIEW.md"), repo.path.join("REVIEW.link"))?;
        let res = init_repo(
            &repo.path,
            &InitOptions {
                merge_governance: true,
                ..InitOptions::default()
            },
        );
        assert!(
            res.is_err(),
            "hardlinked overwrite target must fail in preflight"
        );
        assert!(!repo.path.join(".quality-gate.json").exists());
        assert!(!repo.path.join(".quality-gate/run-hook.sh").exists());
    }

    // F7: lefthook-ci.yml matches lefthook*.yml
    let lh_repo = TempRepo::new("lefthook-wildcard")?;
    lh_repo.write("lefthook-ci.yml", "pre-commit:\n  commands: {}\n")?;
    let lh_rep = init_repo(&lh_repo.path, &InitOptions::default())?;
    assert!(lh_rep.git_hooks_instruction.is_some());
    assert!(lh_repo.git(&["config", "--get", "core.hooksPath"]).is_err());

    // F6: .github/CODEOWNERS takes priority over stale root CODEOWNERS on GitHub
    let gh_prio = TempRepo::new("github-co-prio")?;
    gh_prio.write("CODEOWNERS", "* @stale-root\n")?;
    gh_prio.write(".github/CODEOWNERS", "* @active-github\n")?;
    let gh_rep = init_repo(
        &gh_prio.path,
        &InitOptions {
            forge: Some(Forge::Github),
            codeowners: Some("@team".to_owned()),
            merge_governance: true,
            ..InitOptions::default()
        },
    )?;
    assert!(gh_rep.updated.contains(&".github/CODEOWNERS".to_owned()));
    assert_eq!(gh_prio.read("CODEOWNERS")?, "* @stale-root\n");
    assert!(gh_prio.read(".github/CODEOWNERS")?.contains("@team"));

    Ok(())
}
