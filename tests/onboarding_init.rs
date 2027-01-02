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
use quality_guard::policy::{
    Forge, GuardMode, PerimeterPreset, Profile, ProjectConfig, ProofOfDoneMode, TestTamperGuard,
};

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
        perimeter: None,
        proof_of_done: None,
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
    assert_eq!(cfg.perimeter, PerimeterPreset::Off);
    assert_eq!(cfg.proof_of_done.mode, Some(ProofOfDoneMode::Off));
    assert_eq!(cfg.proof_of_done.require_fresh_check, None);
    assert_eq!(
        cfg.proof_of_done.check_cmd_patterns,
        vec![
            "./scripts/check.sh".to_owned(),
            "bash scripts/check.sh".to_owned(),
        ]
    );
    assert_eq!(cfg.proof_of_done.run_check_in_stop_hook, None);
    assert!(!cfg_raw.contains("require_fresh_check"));
    assert!(!cfg_raw.contains("run_check_in_stop_hook"));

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
        vec!["check", "--", "./app.py"],
        "ruff must receive '--' and './app.py' inside stack root, got: {lines:?}"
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
        lines.contains(&"--") && lines.contains(&"./src/app.py") && lines.contains(&"./app.py"),
        "both ./src/app.py and ./app.py must be passed after '--' to ruff, got: {lines:?}"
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

fn run_init_bin(
    cwd: &Path,
    args: &[&str],
) -> Result<std::process::Output, Box<dyn std::error::Error>> {
    let mut full_args = vec!["init"];
    full_args.extend_from_slice(args);
    Ok(Command::new(env!("CARGO_BIN_EXE_quality-guard"))
        .args(&full_args)
        .current_dir(cwd)
        .output()?)
}

fn assert_init_cli_fail_closed(output: &std::process::Output, label: &str) {
    assert_eq!(
        output.status.code(),
        Some(2),
        "{label}: expected exit 2, got {:?}\nstdout: {}\nstderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stdout.is_empty(),
        "{label}: stdout must be empty on error, got: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(
        !String::from_utf8_lossy(&output.stderr).trim().is_empty(),
        "{label}: stderr must contain error reason"
    );
}

#[test]
fn client_hooks_are_written_strictly_last_and_filtered_by_clients()
-> Result<(), Box<dyn std::error::Error>> {
    // 1. Default autodetected clients: client hooks appear strictly AFTER core, governance, and .githooks
    let repo = TempRepo::new("client-order")?;
    for marker in [".agents", ".claude", ".opencode"] {
        fs::create_dir_all(repo.path.join(marker))?;
    }
    let report = init_repo(&repo.path, &InitOptions::default())?;
    let client_paths = [
        ".agents/hooks.json",
        ".claude/settings.json",
        ".opencode/plugins/quality-gate.ts",
    ];
    let first_client_idx = report
        .created
        .iter()
        .position(|p| client_paths.contains(&p.as_str()))
        .ok_or("expected client hooks to be created")?;
    for required_before in [
        ".quality-gate.json",
        ".quality-gate/run-hook.sh",
        "scripts/check.sh",
        "REVIEW.md",
        "AGENTS.md",
        ".githooks/pre-commit",
        ".githooks/commit-msg",
    ] {
        let idx = report
            .created
            .iter()
            .position(|p| p == required_before)
            .ok_or_else(|| format!("expected '{required_before}' in created"))?;
        assert!(
            idx < first_client_idx,
            "'{required_before}' (idx={idx}) must be written before client hooks (first_client_idx={first_client_idx}); created={:?}",
            report.created
        );
    }
    for tail in &report.created[first_client_idx..] {
        assert!(
            client_paths.contains(&tail.as_str()),
            "only client hooks may appear after first client hook, found '{tail}' in {:?}",
            report.created
        );
    }

    // 2. --clients agy creates only .agents/hooks.json
    let agy_only = TempRepo::new("clients-agy")?;
    let _ = init_repo(
        &agy_only.path,
        &InitOptions {
            clients: Some("agy".to_owned()),
            ..InitOptions::default()
        },
    )?;
    assert!(agy_only.path.join(".agents/hooks.json").is_file());
    assert!(!agy_only.path.join(".claude/settings.json").exists());
    assert!(
        !agy_only
            .path
            .join(".opencode/plugins/quality-gate.ts")
            .exists()
    );

    // 3. --clients claude,opencode creates claude + opencode without .agents/hooks.json
    let claude_oc = TempRepo::new("clients-claude-oc")?;
    let _ = init_repo(
        &claude_oc.path,
        &InitOptions {
            clients: Some("claude,opencode".to_owned()),
            ..InitOptions::default()
        },
    )?;
    assert!(!claude_oc.path.join(".agents/hooks.json").exists());
    assert!(claude_oc.path.join(".claude/settings.json").is_file());
    assert!(
        claude_oc
            .path
            .join(".opencode/plugins/quality-gate.ts")
            .is_file()
    );

    // 4. Unknown client via CLI -> exit 2, zero files written
    let bad_cli = TempRepo::new("clients-bad-cli")?;
    let out = run_init_bin(&bad_cli.path, &["--clients", "unknown"])?;
    assert_init_cli_fail_closed(&out, "unknown --clients");
    assert!(!bad_cli.path.join(".quality-gate.json").exists());
    assert!(!bad_cli.path.join(".agents/hooks.json").exists());

    Ok(())
}

#[test]
fn agy_hooks_merges_named_group_upgrades_stale_path_and_executes_from_agents_dir()
-> Result<(), Box<dyn std::error::Error>> {
    let repo = TempRepo::new("agy-hooks")?;
    repo.write(
        ".agents/hooks.json",
        r#"{
  "lint-checker": {
    "PreToolUse": [
      {
        "matcher": "run_command",
        "hooks": [
          { "type": "command", "command": "echo lint", "timeout": 10 }
        ]
      }
    ]
  },
  "quality-gate": {
    "PreToolUse": [
      {
        "matcher": "*",
        "hooks": [
          { "type": "command", "command": "./.quality-gate/run-hook.sh --client agy --scope repo", "timeout": 15 }
        ]
      }
    ],
    "Stop": [
      { "type": "command", "command": "./.quality-gate/run-hook.sh --client agy --scope repo", "timeout": 60 }
    ]
  }
}
"#,
    )?;

    let report = init_repo(
        &repo.path,
        &InitOptions {
            clients: Some("agy".to_owned()),
            proof_of_done: Some(ProofOfDoneMode::Receipt),
            ..InitOptions::default()
        },
    )?;
    assert!(report.updated.contains(&".agents/hooks.json".to_owned()));

    let parsed: serde_json::Value = serde_json::from_str(&repo.read(".agents/hooks.json")?)?;
    // User group preserved intact
    assert_eq!(
        parsed["lint-checker"]["PreToolUse"][0]["matcher"],
        "run_command"
    );
    assert_eq!(
        parsed["lint-checker"]["PreToolUse"][0]["hooks"][0]["command"],
        "echo lint"
    );

    // Managed "quality-gate" group updated to canonical schema
    let qg = &parsed["quality-gate"];
    assert_eq!(qg["PreToolUse"][0]["matcher"], "*");
    assert_eq!(qg["PreToolUse"][0]["hooks"][0]["type"], "command");
    assert_eq!(
        qg["PreToolUse"][0]["hooks"][0]["command"],
        "../.quality-gate/run-hook.sh --client agy --scope repo"
    );
    assert_eq!(qg["PreToolUse"][0]["hooks"][0]["timeout"], 15);

    assert_eq!(qg["Stop"][0]["type"], "command");
    assert_eq!(
        qg["Stop"][0]["command"],
        "../.quality-gate/run-hook.sh --client agy --scope repo"
    );
    assert_eq!(qg["Stop"][0]["timeout"], 135);

    // Real execution of the command from `.agents/` working directory proves `../.quality-gate/run-hook.sh` resolves
    let cmd_str = qg["PreToolUse"][0]["hooks"][0]["command"]
        .as_str()
        .ok_or("missing PreToolUse command")?;
    run_agy_hook_from_agents_dir(&repo.path, cmd_str)?;

    Ok(())
}

struct TempPathGuard {
    path: PathBuf,
    is_dir: bool,
}

impl TempPathGuard {
    fn file(prefix: &str, content: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("qg-{prefix}-{}-{seq}.tmp", std::process::id()));
        fs::write(&path, content)?;
        Ok(Self {
            path,
            is_dir: false,
        })
    }

    fn dir(prefix: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("qg-{prefix}-{}-{seq}", std::process::id()));
        fs::create_dir_all(&path)?;
        Ok(Self { path, is_dir: true })
    }
}

impl Drop for TempPathGuard {
    fn drop(&mut self) {
        if self.is_dir {
            let _ = fs::remove_dir_all(&self.path);
        } else {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn run_agy_hook_from_agents_dir(
    repo_root: &Path,
    cmd_str: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut parts = cmd_str.split_whitespace();
    let script = parts.next().ok_or("empty command")?;
    let args: Vec<&str> = parts.collect();

    let fake_home = TempPathGuard::dir("agy-hook-home")?;
    let bin_dir = Path::new(env!("CARGO_BIN_EXE_quality-guard"))
        .parent()
        .ok_or("missing binary parent")?;
    let existing_path = std::env::var_os("PATH").unwrap_or_default();
    let mut path_entries = vec![bin_dir.to_path_buf()];
    path_entries.extend(std::env::split_paths(&existing_path));
    let joined_path = std::env::join_paths(path_entries)?;

    let mut child = Command::new(script)
        .args(&args)
        .current_dir(repo_root.join(".agents"))
        .env("HOME", &fake_home.path)
        .env("PATH", joined_path)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        use std::io::Write as _;
        stdin.write_all(br#"{"hookEventName":"PreToolUse","toolName":"read_file","toolInput":{"Path":"README.md"}}"#)?;
    }
    let out = child.wait_with_output()?;
    assert!(
        out.status.success(),
        "running command from .agents/ must succeed via ../.quality-gate/run-hook.sh; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout)?;
    let agy_resp: serde_json::Value = serde_json::from_str(stdout.trim())?;
    assert_eq!(
        agy_resp["decision"], "allow",
        "expected allow decision from ../.quality-gate/run-hook.sh for read_file, got: {stdout}"
    );
    Ok(())
}

#[test]
fn claude_settings_merges_events_and_root_edit_deny_without_write_rules_at_off()
-> Result<(), Box<dyn std::error::Error>> {
    let repo = TempRepo::new("claude-settings")?;
    repo.write(
        ".claude/settings.json",
        r#"{
  "model": "sonnet",
  "permissions": {
    "allow": ["Bash(cargo test:*)"],
    "deny": ["Bash(rm -rf /:*)"]
  },
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          { "type": "command", "command": "echo user-pre", "timeout": 5 }
        ]
      }
    ],
    "Notification": [
      {
        "hooks": [
          { "type": "command", "command": "echo notify" }
        ]
      }
    ]
  }
}
"#,
    )?;

    let opts = InitOptions {
        clients: Some("claude".to_owned()),
        ..InitOptions::default()
    };
    let r1 = init_repo(&repo.path, &opts)?;
    assert!(r1.updated.contains(&".claude/settings.json".to_owned()));

    let raw1 = repo.read(".claude/settings.json")?;
    let parsed: serde_json::Value = serde_json::from_str(&raw1)?;

    // User top-level keys, permissions, and custom hooks preserved
    assert_eq!(parsed["model"], "sonnet");
    assert_eq!(
        parsed["permissions"]["allow"],
        serde_json::json!(["Bash(cargo test:*)"])
    );
    assert!(
        parsed["permissions"]["deny"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|v| v == "Bash(rm -rf /:*)"))
    );
    assert_eq!(
        parsed["hooks"]["Notification"][0]["hooks"][0]["command"],
        "echo notify"
    );
    assert!(
        parsed["hooks"]["PreToolUse"]
            .as_array()
            .is_some_and(|arr| arr
                .iter()
                .any(|entry| { entry["hooks"][0]["command"] == "echo user-pre" })),
        "existing user PreToolUse hook must be preserved"
    );

    assert_claude_managed_hooks_and_deny(&parsed, false, PerimeterPreset::Off)?;

    // Re-running init must not duplicate hooks or deny entries
    let r2 = init_repo(&repo.path, &opts)?;
    assert_eq!(r2.created, Vec::<String>::new());
    assert_eq!(r2.updated, Vec::<String>::new());
    assert_eq!(repo.read(".claude/settings.json")?, raw1);

    Ok(())
}

fn assert_claude_managed_hooks_and_deny(
    parsed: &serde_json::Value,
    expect_stop: bool,
    perimeter: PerimeterPreset,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut required = vec!["PreToolUse", "ConfigChange"];
    if expect_stop {
        required.extend(["Stop", "TaskCompleted"]);
    }
    for event in required {
        let entries = parsed["hooks"][event]
            .as_array()
            .ok_or_else(|| format!("missing hooks.{event} array"))?;
        let has_qg = entries.iter().any(|entry| {
            entry["hooks"].as_array().is_some_and(|hooks| {
                hooks.iter().any(|h| {
                    h["command"].as_str().is_some_and(|c| {
                        c.contains(".quality-gate/run-hook.sh --client claude --scope repo")
                    })
                })
            })
        });
        assert!(
            has_qg,
            "hooks.{event} must contain quality-gate hook: {entries:?}"
        );
    }
    assert!(
        parsed["hooks"].get("PostToolUse").is_none(),
        "PostToolUse must never be installed: {}",
        parsed["hooks"]
    );
    if expect_stop {
        let stop_timeout = parsed["hooks"]["Stop"]
            .as_array()
            .and_then(|arr| {
                arr.iter().find_map(|entry| {
                    entry["hooks"].as_array().and_then(|hooks| {
                        hooks.iter().find_map(|h| {
                            h["command"]
                                .as_str()
                                .filter(|c| c.contains(".quality-gate/run-hook.sh"))
                                .and_then(|_| h["timeout"].as_u64())
                        })
                    })
                })
            })
            .ok_or("missing Stop timeout")?;
        assert!(
            stop_timeout > 120,
            "Stop timeout must be > 120, got {stop_timeout}"
        );
    } else {
        assert!(parsed["hooks"].get("Stop").is_none());
        assert!(parsed["hooks"].get("TaskCompleted").is_none());
    }

    let deny_arr = parsed["permissions"]["deny"]
        .as_array()
        .ok_or("missing permissions.deny array")?;
    let deny_strs: Vec<&str> = deny_arr
        .iter()
        .map(|v| v.as_str().ok_or("non-string in permissions.deny"))
        .collect::<Result<Vec<_>, _>>()?;
    assert!(
        !deny_strs.iter().any(|s| s.starts_with("Write(")),
        "permissions.deny must NOT contain dead Write(...) rules: {deny_strs:?}"
    );
    let embedded = quality_guard::policy::EmbeddedPolicies::load()?;
    for glob in &embedded.hard_invariants.project_globs {
        let expected_rule = claude_edit_rule(glob);
        assert!(
            deny_strs.contains(&expected_rule.as_str()),
            "permissions.deny missing root Edit rule '{expected_rule}' for project_glob '{glob}'"
        );
    }
    let tier_1b_active = !matches!(perimeter, PerimeterPreset::Off);
    for glob in &embedded.hard_invariants.tier_1b_project_globs {
        let rule = claude_edit_rule(glob);
        assert_eq!(
            deny_strs.contains(&rule.as_str()),
            tier_1b_active,
            "Tier 1B rule '{rule}' presence must match perimeter {perimeter:?}"
        );
    }
    for retired in ["Edit(/.claude/settings*)", "Edit(/.git/info/**)"] {
        assert!(
            !deny_strs.contains(&retired),
            "retired v0.2 rule '{retired}' must be removed"
        );
    }
    Ok(())
}

fn claude_edit_rule(glob: &str) -> String {
    let stripped = glob.strip_prefix("**/").unwrap_or(glob);
    let trimmed = stripped.trim_start_matches('/');
    format!("Edit(/{trimmed})")
}

#[test]
fn opencode_plugin_matches_template_and_preserves_sibling_plugins()
-> Result<(), Box<dyn std::error::Error>> {
    let repo = TempRepo::new("opencode-plugin")?;
    let custom_plugin = "export const CustomPlugin = async () => ({});\n";
    repo.write(".opencode/plugins/custom.ts", custom_plugin)?;

    let opts = InitOptions {
        clients: Some("opencode".to_owned()),
        ..InitOptions::default()
    };
    let r1 = init_repo(&repo.path, &opts)?;
    assert!(
        r1.created
            .contains(&".opencode/plugins/quality-gate.ts".to_owned())
    );

    let expected = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("templates/opencode/quality-gate.ts"),
    )?;
    assert_eq!(repo.read(".opencode/plugins/quality-gate.ts")?, expected);
    assert_eq!(repo.read(".opencode/plugins/custom.ts")?, custom_plugin);

    // Idempotent second run -> preserved
    let r2 = init_repo(&repo.path, &opts)?;
    assert_eq!(r2.created, Vec::<String>::new());
    assert_eq!(r2.updated, Vec::<String>::new());
    assert!(
        r2.preserved
            .contains(&".opencode/plugins/quality-gate.ts".to_owned())
    );

    Ok(())
}

const BAD_CLIENT_HOOK_JSON_CASES: &[(&str, &str, &str)] = &[
    ("agy-broken", ".agents/hooks.json", "{ broken"),
    (
        "agy-dup",
        ".agents/hooks.json",
        r#"{"quality-gate":{},"quality-gate":{}}"#,
    ),
    ("agy-root-arr", ".agents/hooks.json", "[]"),
    (
        "agy-qg-not-obj",
        ".agents/hooks.json",
        r#"{"quality-gate": []}"#,
    ),
    (
        "agy-stop-not-arr",
        ".agents/hooks.json",
        r#"{"quality-gate": {"Stop": {}}}"#,
    ),
    (
        "agy-pre-not-arr",
        ".agents/hooks.json",
        r#"{"quality-gate": {"PreToolUse": {}}}"#,
    ),
    ("claude-broken", ".claude/settings.json", "{ broken"),
    (
        "claude-dup",
        ".claude/settings.json",
        r#"{"hooks":{},"hooks":{}}"#,
    ),
    ("claude-root-arr", ".claude/settings.json", "[]"),
    (
        "claude-perms-arr",
        ".claude/settings.json",
        r#"{"permissions": []}"#,
    ),
    (
        "claude-deny-obj",
        ".claude/settings.json",
        r#"{"permissions": {"deny": {}}}"#,
    ),
    (
        "claude-deny-non-str",
        ".claude/settings.json",
        r#"{"permissions": {"deny": [123]}}"#,
    ),
    (
        "claude-hooks-arr",
        ".claude/settings.json",
        r#"{"hooks": []}"#,
    ),
    (
        "claude-pre-obj",
        ".claude/settings.json",
        r#"{"hooks": {"PreToolUse": {}}}"#,
    ),
    (
        "claude-pre-entry-str",
        ".claude/settings.json",
        r#"{"hooks": {"PreToolUse": ["not-an-object"]}}"#,
    ),
    (
        "claude-pre-hooks-not-arr",
        ".claude/settings.json",
        r#"{"hooks": {"PreToolUse": [{"hooks": "not-an-array"}]}}"#,
    ),
    (
        "claude-pre-hook-elem-int",
        ".claude/settings.json",
        r#"{"hooks": {"PreToolUse": [{"hooks": [123]}]}}"#,
    ),
];

#[test]
fn cli_init_preflight_fails_closed_on_client_hook_symlinks_dups_and_bad_types()
-> Result<(), Box<dyn std::error::Error>> {
    // 1. Broken JSON, duplicate keys, and wrong field types in .agents/hooks.json & .claude/settings.json
    for (label, rel_path, bad_content) in BAD_CLIENT_HOOK_JSON_CASES {
        let repo = TempRepo::new(label)?;
        repo.write(rel_path, bad_content)?;
        let out = run_init_bin(&repo.path, &[])?;
        assert_init_cli_fail_closed(&out, label);
        // Zero writes on preflight failure
        assert!(
            !repo.path.join(".quality-gate.json").exists(),
            "{label}: .quality-gate.json must not be written on preflight error"
        );
        assert!(
            !repo.path.join(".quality-gate/run-hook.sh").exists(),
            "{label}: run-hook.sh must not be written on preflight error"
        );
        assert!(
            !repo.path.join("scripts/check.sh").exists(),
            "{label}: scripts/check.sh must not be written on preflight error"
        );
        assert_eq!(
            repo.read(rel_path)?,
            *bad_content,
            "{label}: existing file must not be modified"
        );
    }

    // 2. Symlinks on target files and ancestor directories
    #[cfg(unix)]
    assert_cli_init_rejects_client_hook_symlinks()?;

    Ok(())
}

#[cfg(unix)]
fn assert_cli_init_rejects_client_hook_symlinks() -> Result<(), Box<dyn std::error::Error>> {
    let outside = TempPathGuard::file("client-sym-outside", "{}\n")?;
    let outside_dir = TempPathGuard::dir("client-sym-dir")?;

    let file_targets = [
        (".agents/hooks.json", "agy"),
        (".claude/settings.json", "claude"),
        (".opencode/plugins/quality-gate.ts", "opencode"),
    ];
    for (rel, client) in file_targets {
        let repo = TempRepo::new("sym-file")?;
        let full = repo.path.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent)?;
        }
        symlink(&outside.path, &full)?;
        let out = run_init_bin(&repo.path, &["--clients", client])?;
        assert_init_cli_fail_closed(&out, &format!("symlink file {rel}"));
        assert!(!repo.path.join(".quality-gate.json").exists());
    }

    let dir_targets = [
        (".agents", "agy"),
        (".claude", "claude"),
        (".opencode", "opencode"),
    ];
    for (rel_dir, client) in dir_targets {
        let repo = TempRepo::new("sym-dir")?;
        symlink(&outside_dir.path, repo.path.join(rel_dir))?;
        let out = run_init_bin(&repo.path, &["--clients", client])?;
        assert_init_cli_fail_closed(&out, &format!("symlink dir {rel_dir}"));
        assert!(!repo.path.join(".quality-gate.json").exists());
    }

    Ok(())
}

#[test]
fn claude_settings_relocates_narrow_matcher_dedups_preserves_mention_and_0600_mode()
-> Result<(), Box<dyn std::error::Error>> {
    let repo = TempRepo::new("claude-regressions")?;
    repo.write(
        ".claude/settings.json",
        r#"{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          { "type": "command", "command": "echo user-bash", "timeout": 5 },
          { "type": "command", "command": ".quality-gate/run-hook.sh --client claude --scope repo", "timeout": 10 }
        ]
      },
      {
        "matcher": "Edit",
        "hooks": [
          { "type": "command", "command": "./.quality-gate/run-hook.sh --client claude --scope repo", "timeout": 10 }
        ]
      },
      {
        "matcher": "Write",
        "hooks": [
          { "type": "command", "command": "echo audit .quality-gate/run-hook.sh", "timeout": 5 }
        ]
      }
    ]
  }
}
"#,
    )?;
    #[cfg(unix)]
    fs::set_permissions(
        repo.path.join(".claude/settings.json"),
        fs::Permissions::from_mode(0o600),
    )?;

    let opts = InitOptions {
        clients: Some("claude".to_owned()),
        ..InitOptions::default()
    };
    let _ = init_repo(&repo.path, &opts)?;
    let parsed: serde_json::Value = serde_json::from_str(&repo.read(".claude/settings.json")?)?;
    let pre = parsed["hooks"]["PreToolUse"]
        .as_array()
        .ok_or("missing PreToolUse")?;

    // User Bash hook preserved without quality-gate attached to narrow Bash matcher
    let bash_entry = pre
        .iter()
        .find(|e| e["matcher"] == "Bash")
        .ok_or("user Bash entry lost")?;
    assert_eq!(bash_entry["hooks"].as_array().map(Vec::len), Some(1));
    assert_eq!(bash_entry["hooks"][0]["command"], "echo user-bash");

    // Stale standalone Edit wrapper removed
    assert!(!pre.iter().any(|e| e["matcher"] == "Edit"));

    // User hook merely mentioning .quality-gate/run-hook.sh in echo preserved intact
    let write_entry = pre
        .iter()
        .find(|e| e["matcher"] == "Write")
        .ok_or("user echo entry mentioning run-hook.sh was clobbered")?;
    assert_eq!(
        write_entry["hooks"][0]["command"],
        "echo audit .quality-gate/run-hook.sh"
    );

    // Exactly one canonical wildcard matcher="*" quality-gate entry
    let star_entries: Vec<_> = pre.iter().filter(|e| e["matcher"] == "*").collect();
    assert_eq!(star_entries.len(), 1);
    assert_eq!(
        star_entries[0]["hooks"][0]["command"],
        "./.quality-gate/run-hook.sh --client claude --scope repo"
    );

    // Existing 0600 permissions preserved and re-run is idempotent
    #[cfg(unix)]
    assert_eq!(file_mode(&repo.path.join(".claude/settings.json"))?, 0o600);
    let r2 = init_repo(&repo.path, &opts)?;
    assert_eq!(r2.updated, Vec::<String>::new());
    #[cfg(unix)]
    assert_eq!(file_mode(&repo.path.join(".claude/settings.json"))?, 0o600);

    Ok(())
}

#[test]
fn cli_init_e2e_creates_all_files_and_second_run_produces_zero_diff()
-> Result<(), Box<dyn std::error::Error>> {
    let repo = TempRepo::new("cli-e2e")?;
    let args = [
        "--profile",
        "brownfield-ratchet",
        "--forge",
        "github",
        "--clients",
        "agy,claude,opencode",
    ];

    let first = run_init_bin(&repo.path, &args)?;
    assert!(
        first.status.success(),
        "first `quality-guard init` failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&first.stdout).trim().is_empty(),
        "first `quality-guard init` must print summary to stdout"
    );

    let expected_files = [
        ".quality-gate.json",
        ".quality-gate/run-hook.sh",
        "scripts/check.sh",
        ".github/CODEOWNERS",
        "REVIEW.md",
        "AGENTS.md",
        ".githooks/pre-commit",
        ".githooks/commit-msg",
        ".agents/hooks.json",
        ".claude/settings.json",
        ".opencode/plugins/quality-gate.ts",
    ];
    let mut snapshot = Vec::new();
    for rel in expected_files {
        let bytes = fs::read(repo.path.join(rel))
            .map_err(|e| format!("missing expected file '{rel}': {e}"))?;
        snapshot.push((rel, bytes));
    }

    let second = run_init_bin(&repo.path, &args)?;
    assert!(
        second.status.success(),
        "second `quality-guard init` failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr)
    );

    for (rel, before_bytes) in snapshot {
        let after_bytes = fs::read(repo.path.join(rel))?;
        assert_eq!(
            after_bytes, before_bytes,
            "second `quality-guard init` must produce zero diff for '{rel}'"
        );
    }

    Ok(())
}

#[test]
fn init_preserves_empty_and_trailing_slash_githooks_path() -> Result<(), Box<dyn std::error::Error>>
{
    // 1. Existing ./.githooks/ or .githooks/ must not be overwritten by configure_git_hooks_path
    for existing in ["./.githooks", ".githooks/", "./.githooks/"] {
        let repo = TempRepo::new("hooks-trailing-slash")?;
        repo.git(&["config", "core.hooksPath", existing])?;
        let report = init_repo(&repo.path, &InitOptions::default())?;
        assert!(
            report.git_hooks_instruction.is_none(),
            "existing `{existing}` should be treated as repo .githooks"
        );
        assert_eq!(
            repo.git(&["config", "--get", "core.hooksPath"])?.trim(),
            existing,
            "configure_git_hooks_path must skip rewriting `{existing}`"
        );
    }

    // 2. Explicit empty core.hooksPath="" must be preserved with instruction (not silently overwritten)
    let empty_repo = TempRepo::new("hooks-empty")?;
    empty_repo.git(&["config", "core.hooksPath", ""])?;
    let report = init_repo(&empty_repo.path, &InitOptions::default())?;
    assert!(
        report.git_hooks_instruction.is_some(),
        "empty core.hooksPath must be preserved with instruction"
    );
    assert_eq!(
        empty_repo
            .git(&["config", "--get", "core.hooksPath"])?
            .trim(),
        ""
    );
    Ok(())
}

#[test]
fn init_check_sh_toml_python_ts_oxlint_eslint_rust_locked_and_make_just_targets()
-> Result<(), Box<dyn std::error::Error>> {
    // 1. Python: commented `# [tool.mypy]` ignored; `[tool.ty]` and `[tool.basedpyright]` emitted
    let py = TempRepo::new("init-py-toml")?;
    py.write(
        "pyproject.toml",
        "# [tool.mypy]\n[project]\nname = \"demo\"\n[tool.ty]\n[tool.basedpyright]\n",
    )?;
    init_repo(&py.path, &InitOptions::default())?;
    let py_sh = py.read("scripts/check.sh")?;
    assert!(
        !py_sh.contains("mypy"),
        "commented mypy must not be emitted"
    );
    assert!(py_sh.contains("qg_py_run direct ty check"), "{py_sh}");
    assert!(py_sh.contains("qg_py_run direct basedpyright"), "{py_sh}");
    assert!(py_sh.contains("cd -- '.'"), "cd must use --: {py_sh}");

    // 2. TS: biome + oxlint (--type-aware) + eslint.config.mts all emitted independently
    let ts = TempRepo::new("init-ts-all-linters")?;
    ts.write("package.json", r#"{"name":"web"}"#)?;
    ts.write("biome.json", "{}\n")?;
    ts.write(".oxlintrc.json", "{}\n")?;
    ts.write("eslint.config.mts", "export default [];\n")?;
    ts.write("tsconfig.json", "{}\n")?;
    init_repo(&ts.path, &InitOptions::default())?;
    let ts_sh = ts.read("scripts/check.sh")?;
    assert!(ts_sh.contains("biome check"), "{ts_sh}");
    assert!(ts_sh.contains("oxlint --type-aware"), "{ts_sh}");
    assert!(ts_sh.contains("eslint"), "{ts_sh}");

    // 3. Rust with Cargo.lock emits `cargo clippy --locked`
    let rs = TempRepo::new("init-rs-locked")?;
    rs.write(
        "Cargo.toml",
        "[package]\nname = \"x\"\nversion = \"0.1.0\"\n",
    )?;
    rs.write("Cargo.lock", "version = 4\n")?;
    init_repo(&rs.path, &InitOptions::default())?;
    assert!(
        rs.read("scripts/check.sh")?
            .contains("cargo clippy --locked")
    );

    // 4. Wrap-freeze Makefile skips `:=` vars and handles multi-target `lint test:`; justfile handles `@check:`
    let mk = TempRepo::new("init-make-targets")?;
    mk.write("Makefile", "check := fake\nlint test:\n\t@echo ok\n")?;
    init_repo(
        &mk.path,
        &InitOptions {
            profile: Some(Profile::WrapFreeze),
            ..InitOptions::default()
        },
    )?;
    let mk_sh = mk.read("scripts/check.sh")?;
    assert!(
        !mk_sh.contains("make 'check'"),
        ":= var is not target: {mk_sh}"
    );
    assert!(
        mk_sh.contains("make 'lint'") && mk_sh.contains("make 'test'"),
        "{mk_sh}"
    );

    let jf = TempRepo::new("init-just-quiet")?;
    jf.write(
        "justfile",
        "check := \"not-a-recipe\"\n@check:\n    echo ok\n",
    )?;
    init_repo(
        &jf.path,
        &InitOptions {
            profile: Some(Profile::WrapFreeze),
            ..InitOptions::default()
        },
    )?;
    assert!(jf.read("scripts/check.sh")?.contains("just 'check'"));
    Ok(())
}

#[test]
fn init_codeowners_strips_inline_comment_and_rejects_corrupt_managed_owner()
-> Result<(), Box<dyn std::error::Error>> {
    // Inline comment in existing managed CODEOWNERS is stripped cleanly on re-init
    let repo = TempRepo::new("co-inline-comment")?;
    repo.write(
        ".github/CODEOWNERS",
        "# BEGIN quality-gate\n/.quality-gate.json @org/team # lead reviewer\n# END quality-gate\n",
    )?;
    init_repo(&repo.path, &InitOptions::default())?;
    let co = repo.read(".github/CODEOWNERS")?;
    assert!(co.contains("/.quality-gate.json @org/team\n"), "{co}");
    assert!(
        !co.contains("lead reviewer"),
        "inline comment must not become owner: {co}"
    );

    // Invalid owner token in managed block fails closed on re-init
    let bad = TempRepo::new("co-bad-owner")?;
    bad.write(
        ".github/CODEOWNERS",
        "# BEGIN quality-gate\n/.quality-gate.json not-a-valid-owner\n# END quality-gate\n",
    )?;
    let err = init_repo(&bad.path, &InitOptions::default())
        .err()
        .ok_or("expected malformed existing managed CODEOWNERS token to fail closed")?;
    assert!(
        err.contains("invalid --codeowners token"),
        "expected codeowners validation error, got: {err}"
    );
    Ok(())
}

#[test]
fn ratchet_check_sh_prefixes_dash_filenames_and_validates_base_ref_on_unborn()
-> Result<(), Box<dyn std::error::Error>> {
    let repo = TempRepo::new("ratchet-dash-and-unborn")?;
    repo.write("pyproject.toml", "[project]\nname = \"demo\"\n")?;
    repo.write("--exclude=evil.py", "x = 1\n")?;
    let log_file = repo.path.join("ruff_args.log");
    let fake_ruff = repo.path.join(".venv/bin/ruff");
    fs::create_dir_all(fake_ruff.parent().ok_or("missing parent")?)?;
    fs::write(
        &fake_ruff,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > {}\n",
            log_file.display()
        ),
    )?;
    #[cfg(unix)]
    fs::set_permissions(&fake_ruff, fs::Permissions::from_mode(0o755))?;

    init_repo(
        &repo.path,
        &InitOptions {
            profile: Some(Profile::BrownfieldRatchet),
            ..InitOptions::default()
        },
    )?;

    // 1. Invalid QUALITY_GATE_BASE_REF must fail closed even on unborn HEAD
    let bad = Command::new("bash")
        .arg("scripts/check.sh")
        .current_dir(&repo.path)
        .env("QUALITY_GATE_BASE_REF", "does-not-exist-ref")
        .output()?;
    assert_eq!(bad.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad.stderr).contains("invalid QUALITY_GATE_BASE_REF"));

    // 2. Dash-prefixed filename is passed after `--` as `./--exclude=evil.py`
    let ok = Command::new("bash")
        .arg("scripts/check.sh")
        .current_dir(&repo.path)
        .output()?;
    assert!(
        ok.status.success(),
        "ratchet check.sh failed: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let logged: Vec<String> = fs::read_to_string(&log_file)?
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(logged, vec!["check", "--", "./--exclude=evil.py"]);
    Ok(())
}

#[test]
fn init_generates_managed_ci_workflow_for_all_three_forges_before_client_hooks_and_inspect_grades_strong()
-> Result<(), Box<dyn std::error::Error>> {
    use quality_guard::onboarding::init::ci::{MANAGED_CI_MARKER, ci_workflow_rel_path};
    use quality_guard::onboarding::inspect::{Grade, inspect_repo};

    let client_paths = [
        ".agents/hooks.json",
        ".claude/settings.json",
        ".opencode/plugins/quality-gate.ts",
    ];

    for forge in [Forge::Github, Forge::Forgejo, Forge::Gitverse] {
        let repo = TempRepo::new("init-ci-forge")?;
        for marker in [".agents", ".claude", ".opencode"] {
            fs::create_dir_all(repo.path.join(marker))?;
        }
        let opts = InitOptions {
            forge: Some(forge),
            ..InitOptions::default()
        };
        let first = init_repo(&repo.path, &opts)?;
        let wf_rel = ci_workflow_rel_path(forge);

        let wf_idx = first
            .created
            .iter()
            .position(|p| p == wf_rel)
            .ok_or_else(|| {
                format!(
                    "{forge:?}: expected '{wf_rel}' in created: {:?}",
                    first.created
                )
            })?;
        let first_client_idx = first
            .created
            .iter()
            .position(|p| client_paths.contains(&p.as_str()))
            .ok_or("expected client hooks to be created")?;
        assert!(
            wf_idx < first_client_idx,
            "{forge:?}: '{wf_rel}' (idx={wf_idx}) must be written before client hooks (idx={first_client_idx})"
        );

        #[cfg(unix)]
        assert_eq!(file_mode(&repo.path.join(wf_rel))?, 0o644);

        let content = repo.read(wf_rel)?;
        assert_eq!(content.lines().next(), Some(MANAGED_CI_MARKER));
        assert!(content.contains(env!("CARGO_PKG_VERSION")));
        assert!(content.contains("  policy-guard:\n"));
        assert!(content.contains("  ci-security:\n"));
        assert!(content.contains("  ci-gate:\n"));
        assert!(!content.contains("./scripts/check.sh"));

        let inspected = inspect_repo(&repo.path)?;
        let ci_layer = inspected
            .layers
            .iter()
            .find(|l| l.layer == "ci_security")
            .ok_or("missing ci_security layer in inspect report")?;
        assert_eq!(
            ci_layer.grade,
            Grade::Strong,
            "{forge:?}: inspect must grade ci_security as Strong after init; reasons={:?}",
            ci_layer.reasons
        );

        // Repeat init must be idempotent and keep ci-gate (not rename its own ci-gate)
        let second = init_repo(&repo.path, &opts)?;
        assert!(second.created.is_empty(), "{forge:?}: {:?}", second.created);
        assert!(second.updated.is_empty(), "{forge:?}: {:?}", second.updated);
        assert_eq!(repo.read(wf_rel)?, content);
    }
    Ok(())
}

#[test]
fn init_renames_aggregator_on_external_ci_gate() -> Result<(), Box<dyn std::error::Error>> {
    // 1. External workflow with job key `ci-gate`
    let repo_key = TempRepo::new("init-ci-ext-key")?;
    repo_key.write(
        ".github/workflows/ci.yml",
        "name: CI\non: [push]\njobs:\n  ci-gate:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
    )?;
    let r1 = init_repo(
        &repo_key.path,
        &InitOptions {
            forge: Some(Forge::Github),
            ..InitOptions::default()
        },
    )?;
    let wf1 = repo_key.read(".github/workflows/quality-gate.yml")?;
    assert!(wf1.contains("  quality-gate:\n"));
    assert!(wf1.contains("    name: quality-gate\n"));
    assert!(!wf1.contains("  ci-gate:\n"));
    assert!(r1.warnings.iter().any(|w| w.contains("quality-gate")));

    // 2. External workflow with job `name: ci-gate` under a different key
    let repo_name = TempRepo::new("init-ci-ext-name")?;
    repo_name.write(
        ".forgejo/workflows/main.yaml",
        "name: Main\non: [push]\njobs:\n  aggregate:\n    name: ci-gate\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
    )?;
    let r2 = init_repo(
        &repo_name.path,
        &InitOptions {
            forge: Some(Forge::Forgejo),
            ..InitOptions::default()
        },
    )?;
    let wf2 = repo_name.read(".forgejo/workflows/quality-gate.yml")?;
    assert!(wf2.contains("  quality-gate:\n"));
    assert!(wf2.contains("    name: quality-gate\n"));
    assert!(r2.warnings.iter().any(|w| w.contains("quality-gate")));

    // F11: inspect_repo must recognize external `name: ci-gate` and grade ci_security as Strong
    let inspected = quality_guard::onboarding::inspect::inspect_repo(&repo_name.path)?;
    let ci_layer = inspected
        .layers
        .iter()
        .find(|l| l.layer == "ci_security")
        .ok_or("missing ci_security layer")?;
    assert_eq!(
        ci_layer.grade,
        quality_guard::onboarding::inspect::Grade::Strong,
        "ci_security must be Strong when external workflow defines `name: ci-gate`, got reasons: {:?}",
        ci_layer.reasons
    );
    Ok(())
}

#[test]
fn init_preserves_unmanaged_ci_workflow_and_rejects_links() -> Result<(), Box<dyn std::error::Error>>
{
    // 1. Unmanaged user quality-gate.yml (with CRLF) is preserved byte-for-byte with warning
    let repo_unmanaged = TempRepo::new("init-ci-unmanaged")?;
    let user_wf =
        "name: Custom Gate\r\non: [push]\r\njobs:\r\n  custom:\r\n    runs-on: ubuntu-latest\r\n";
    repo_unmanaged.write(".github/workflows/quality-gate.yml", user_wf)?;
    let r3 = init_repo(
        &repo_unmanaged.path,
        &InitOptions {
            forge: Some(Forge::Github),
            ..InitOptions::default()
        },
    )?;
    assert_eq!(
        fs::read(
            repo_unmanaged
                .path
                .join(".github/workflows/quality-gate.yml")
        )?,
        user_wf.as_bytes()
    );
    assert!(
        r3.preserved
            .contains(&".github/workflows/quality-gate.yml".to_owned())
    );
    assert!(r3.warnings.iter().any(|w| w.contains("preserved")));

    // 2. Managed quality-gate.yml with CRLF header IS recognized as managed and updated
    let repo_crlf_managed = TempRepo::new("init-ci-crlf-managed")?;
    repo_crlf_managed.write(
        ".github/workflows/quality-gate.yml",
        "# managed-by: quality-guard\r\nname: Old\r\n",
    )?;
    let r4 = init_repo(
        &repo_crlf_managed.path,
        &InitOptions {
            forge: Some(Forge::Github),
            ..InitOptions::default()
        },
    )?;
    assert!(
        r4.updated
            .contains(&".github/workflows/quality-gate.yml".to_owned())
    );

    // 3. Symlink and hardlink on quality-gate.yml fail closed on preflight with zero writes
    #[cfg(unix)]
    {
        let outside = TempPathGuard::file("ci-sym-outside", "name: ext\n")?;
        let repo_sym = TempRepo::new("init-ci-sym")?;
        fs::create_dir_all(repo_sym.path.join(".github/workflows"))?;
        symlink(
            &outside.path,
            repo_sym.path.join(".github/workflows/quality-gate.yml"),
        )?;
        assert!(init_repo(&repo_sym.path, &InitOptions::default()).is_err());
        assert!(!repo_sym.path.join(".quality-gate.json").exists());

        let repo_hl = TempRepo::new("init-ci-hardlink")?;
        repo_hl.write(
            ".github/workflows/quality-gate.yml",
            "name: Custom\non: [push]\n",
        )?;
        fs::hard_link(
            repo_hl.path.join(".github/workflows/quality-gate.yml"),
            repo_hl.path.join("hl.yml"),
        )?;
        assert!(init_repo(&repo_hl.path, &InitOptions::default()).is_err());
        assert!(!repo_hl.path.join(".quality-gate.json").exists());

        let outside_dir = TempPathGuard::dir("ci-sym-wf-dir")?;
        let repo_dir_sym = TempRepo::new("init-ci-dir-sym")?;
        fs::create_dir_all(repo_dir_sym.path.join(".github"))?;
        symlink(
            &outside_dir.path,
            repo_dir_sym.path.join(".github/workflows"),
        )?;
        assert!(init_repo(&repo_dir_sym.path, &InitOptions::default()).is_err());
        assert!(!repo_dir_sym.path.join(".quality-gate.json").exists());
    }
    Ok(())
}

fn assert_codeowners_patterns(
    forge: Forge,
    rel_path: &str,
    expected_patterns: &[&str],
) -> Result<(), Box<dyn std::error::Error>> {
    let repo = TempRepo::new("co-l2")?;
    init_repo(
        &repo.path,
        &InitOptions {
            forge: Some(forge),
            codeowners: Some("@org/core".to_owned()),
            ..InitOptions::default()
        },
    )?;
    let content = repo.read(rel_path)?;
    for pat in expected_patterns {
        assert!(
            content.contains(&format!("{pat} @org/core\n")),
            "{forge:?} CODEOWNERS missing '{pat}':\n{content}"
        );
    }
    Ok(())
}

#[test]
fn governance_codeowners_includes_level2_runners_hooks_and_install_sh_in_three_forges()
-> Result<(), Box<dyn std::error::Error>> {
    assert_codeowners_patterns(
        Forge::Github,
        ".github/CODEOWNERS",
        &[
            "/scripts/install.sh",
            "**/Makefile",
            "**/GNUmakefile",
            "**/justfile",
            "**/.justfile",
            "**/Taskfile*",
            "**/prek.toml",
            "**/lefthook*",
            "**/.pre-commit-config.yaml",
            "**/.gitleaks.toml",
            "**/CLAUDE.md",
            "**/GEMINI.md",
            "**/SKILL.md",
        ],
    )?;
    assert_codeowners_patterns(
        Forge::Forgejo,
        ".forgejo/CODEOWNERS",
        &[
            r"(^|/)scripts/install\.sh$",
            r"(^|/)Makefile$",
            r"(^|/)GNUmakefile$",
            r"(^|/)justfile$",
            r"(^|/)\.justfile$",
            r"(^|/)Taskfile[^/]*$",
            r"(^|/)prek\.toml$",
            r"(^|/)lefthook[^/]*$",
            r"(^|/)\.pre-commit-config\.yaml$",
            r"(^|/)\.gitleaks\.toml$",
            r"(^|/)CLAUDE\.md$",
            r"(^|/)GEMINI\.md$",
            r"(^|/)SKILL\.md$",
        ],
    )?;
    assert_codeowners_patterns(
        Forge::Gitverse,
        ".gitverse/CODEOWNERS",
        &[
            "scripts/install.sh",
            "Makefile",
            "GNUmakefile",
            "justfile",
            ".justfile",
            "Taskfile*",
            "prek.toml",
            "lefthook*",
            ".pre-commit-config.yaml",
            ".gitleaks.toml",
            "CLAUDE.md",
            "GEMINI.md",
            "SKILL.md",
        ],
    )?;
    Ok(())
}

fn assert_posix_shim_hygiene(
    label: &str,
    path: &Path,
    src: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    use quality_guard::guards::shell::audit_posix_shim_script;

    // 1. Offline POSIX AST auditor (zero network calls, no bashisms).
    audit_posix_shim_script(src)
        .map_err(|err| format!("audit_posix_shim_script failed on {label}: {err}"))?;

    // 2. `sh -n` syntax check.
    let sh_out = Command::new("sh").arg("-n").arg(path).output()?;
    assert!(
        sh_out.status.success(),
        "sh -n {label} failed:\n{}",
        String::from_utf8_lossy(&sh_out.stderr)
    );

    // 3. Structural shfmt & shellcheck hygiene checks.
    assert!(!src.contains('\r'), "{label} must use LF line endings");
    assert!(
        !src.contains("for path_dir in ${PATH:-}"),
        "{label} must not use unquoted word-splitting `for path_dir in ${{PATH:-}}` (SC2086)"
    );
    assert!(
        !src.contains("shellcheck disable="),
        "{label} must not rely on shellcheck disable directives"
    );
    assert!(
        !src.contains(">& 2") && !src.contains("2> /dev/null") && !src.contains("< /dev/null"),
        "{label} must not put a space after redirect operators"
    );

    let mut case_indents: Vec<usize> = Vec::new();
    for (idx, line) in src.lines().enumerate() {
        let lineno = idx + 1;
        if line.is_empty() {
            continue;
        }
        assert!(
            !line.starts_with(' '),
            "{label}:{lineno} uses space indentation instead of tabs: {line:?}"
        );
        let tabs = line.bytes().take_while(|&b| b == b'\t').count();
        let trimmed = &line[tabs..];
        if trimmed.starts_with("case ") && trimmed.ends_with(" in") {
            case_indents.push(tabs);
        } else if trimmed == "esac" {
            let expected = case_indents.pop().ok_or("unmatched esac")?;
            assert_eq!(tabs, expected, "{label}:{lineno} esac indent mismatch");
        } else if let Some(&case_tab) = case_indents.last()
            && !trimmed.starts_with('#')
            && trimmed.ends_with(')')
            && !trimmed.ends_with("()")
            && !trimmed.contains("$(")
        {
            assert_eq!(
                tabs, case_tab,
                "{label}:{lineno} case pattern must align with case/esac ({case_tab} tabs): {line:?}"
            );
        }
    }
    assert!(case_indents.is_empty(), "{label}: unclosed case block");

    // 4. Run `shellcheck` if installed in PATH.
    if let Ok(out) = Command::new("shellcheck").arg(path).output() {
        assert!(
            out.status.success(),
            "shellcheck {label} failed:\n{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 5. Run `shfmt -d` if installed in PATH.
    if let Ok(out) = Command::new("shfmt").arg("-d").arg(path).output() {
        assert!(
            out.status.success(),
            "shfmt -d {label} failed:\n{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    Ok(())
}

#[test]
fn shims_and_githooks_pass_posix_audit_shfmt_and_shellcheck_hygiene()
-> Result<(), Box<dyn std::error::Error>> {
    let repo = TempRepo::new("shim-hygiene")?;
    let _ = init_repo(&repo.path, &InitOptions::default())?;

    let manifest_shim =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("templates/shim/run-hook.sh");
    let manifest_shim_src = fs::read_to_string(&manifest_shim)?;
    assert_posix_shim_hygiene(
        "templates/shim/run-hook.sh",
        &manifest_shim,
        &manifest_shim_src,
    )?;

    let pre_commit_path = repo.path.join(".githooks/pre-commit");
    let pre_commit_src = fs::read_to_string(&pre_commit_path)?;
    assert!(
        pre_commit_src.contains(
            "# Offline POSIX sh pre-commit hook for quality-guard (zero network calls, fail-closed)."
        ),
        ".githooks/pre-commit must preserve managed header marker"
    );
    assert_posix_shim_hygiene(".githooks/pre-commit", &pre_commit_path, &pre_commit_src)?;

    let commit_msg_path = repo.path.join(".githooks/commit-msg");
    let commit_msg_src = fs::read_to_string(&commit_msg_path)?;
    assert_posix_shim_hygiene(".githooks/commit-msg", &commit_msg_path, &commit_msg_src)?;
    Ok(())
}

#[cfg(unix)]
fn run_isolated_git_commit(
    repo: &Path,
    fake_home: &Path,
    bin_dir: &Path,
    msg: &str,
    extra_envs: &[(&str, &str)],
) -> Result<std::process::Output, Box<dyn std::error::Error>> {
    let mut cmd = Command::new("git");
    cmd.args(["commit", "-m", msg])
        .current_dir(repo)
        .env("HOME", fake_home)
        .env("PATH", format!("{}:/usr/bin:/bin", bin_dir.display()))
        .env_remove("QUALITY_GATE_FAIL_ON_PROTECTED")
        .env_remove("CI")
        .env_remove("LLM_LOOP_RUN")
        .env_remove("LLM_LOOP_ROLE")
        .env_remove("LLM_LOOP_UNLOCK")
        .env_remove("LLM_LOOP_TURN")
        .env_remove("AGY_AUTONOMOUS")
        .env_remove("QUALITY_GUARD_MODE");
    for &(k, v) in extra_envs {
        cmd.env(k, v);
    }
    Ok(cmd.output()?)
}

#[cfg(unix)]
fn assert_pre_commit_stub_mode_trimming(repo: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let stub_home = TempPathGuard::dir("e2e-pre-commit-stub-home")?;
    let stub_bin_dir = stub_home.path.join(".local/bin");
    fs::create_dir_all(&stub_bin_dir)?;
    let stub_bin = stub_bin_dir.join("quality-guard");
    fs::write(&stub_bin, "#!/bin/sh\nexit 3\n")?;
    fs::set_permissions(&stub_bin, fs::Permissions::from_mode(0o755))?;
    let hook_path = repo.join(".githooks/pre-commit");

    let run_stub = |k: &str, v: &str| -> Result<std::process::Output, Box<dyn std::error::Error>> {
        let out = Command::new(&hook_path)
            .current_dir(repo)
            .env("HOME", &stub_home.path)
            .env("PATH", format!("{}:/usr/bin:/bin", stub_bin_dir.display()))
            .env_remove("QUALITY_GATE_FAIL_ON_PROTECTED")
            .env_remove("CI")
            .env_remove("LLM_LOOP_RUN")
            .env_remove("LLM_LOOP_ROLE")
            .env_remove("LLM_LOOP_UNLOCK")
            .env_remove("LLM_LOOP_TURN")
            .env_remove("AGY_AUTONOMOUS")
            .env_remove("QUALITY_GUARD_MODE")
            .env(k, v)
            .output()?;
        Ok(out)
    };

    for &(k, v) in &[
        ("QUALITY_GUARD_MODE", "strict"),
        ("QUALITY_GUARD_MODE", ""),
        ("QUALITY_GUARD_MODE", "   "),
        ("QUALITY_GUARD_MODE", "invalid"),
    ] {
        let out = run_stub(k, v)?;
        assert_eq!(
            out.status.code(),
            Some(3),
            "pre-commit hook must return exact exit 3 when {k}={v:?}"
        );
    }

    let spaced_ok = run_stub("QUALITY_GUARD_MODE", " \tINTERACTIVE\t ")?;
    assert_eq!(
        spaced_ok.status.code(),
        Some(0),
        "pre-commit hook must allow whitespace-padded QUALITY_GUARD_MODE=' \\tINTERACTIVE\\t '"
    );
    assert!(
        String::from_utf8_lossy(&spaced_ok.stderr).contains("warning:"),
        "pre-commit hook must emit warning to stderr"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn e2e_git_commit_pre_commit_b_refined_contract() -> Result<(), Box<dyn std::error::Error>> {
    let repo = TempRepo::new("e2e-pre-commit-b-refined")?;
    let fake_home = TempPathGuard::dir("e2e-pre-commit-home")?;
    let bin_dir = fake_home.path.join(".local/bin");
    fs::create_dir_all(&bin_dir)?;
    symlink(
        PathBuf::from(env!("CARGO_BIN_EXE_quality-guard")),
        bin_dir.join("quality-guard"),
    )?;

    repo.write("src/app.py", "def ok() -> int:\n    return 1\n")?;
    repo.write("Makefile", "all:\n\t@true\n")?;
    repo.commit_all("chore: initial baseline")?;

    let _ = init_repo(&repo.path, &InitOptions::default())?;
    repo.git(&["add", "-A"])?;
    let init_out = run_isolated_git_commit(
        &repo.path,
        &fake_home.path,
        &bin_dir,
        "chore: onboard quality-guard",
        &[],
    )?;
    assert!(init_out.status.success(), "local onboarding must pass");
    assert!(String::from_utf8_lossy(&init_out.stderr).contains(
        "quality-guard pre-commit: warning: protected or review-required changes staged (exit 3); verify CODEOWNERS review in PR"
    ));

    // 1. Class A violation (`# noqa`) -> unconditional exit 2 (rejected).
    repo.write("src/app.py", "def ok() -> int:\n    return 1  # noqa\n")?;
    repo.git(&["add", "src/app.py"])?;
    let class_a_out =
        run_isolated_git_commit(&repo.path, &fake_home.path, &bin_dir, "feat: add noqa", &[])?;
    assert!(!class_a_out.status.success(), "Class A must be rejected");
    repo.git(&["checkout", "HEAD", "--", "src/app.py"])?;

    // 2. Protected config (`Makefile`) under strict/autonomous env vars -> rejected.
    repo.write("Makefile", "all:\n\t@echo updated\n")?;
    repo.git(&["add", "Makefile"])?;
    for &(key, val) in &[
        ("QUALITY_GATE_FAIL_ON_PROTECTED", "1"),
        ("QUALITY_GATE_FAIL_ON_PROTECTED", "true"),
        ("QUALITY_GATE_FAIL_ON_PROTECTED", "YES"),
        ("QUALITY_GATE_FAIL_ON_PROTECTED", "on"),
        ("QUALITY_GATE_FAIL_ON_PROTECTED", " \tTrUe\t "),
        ("CI", "true"),
        ("LLM_LOOP_RUN", "1"),
        ("AGY_AUTONOMOUS", "true"),
        ("QUALITY_GUARD_MODE", "strict"),
        ("QUALITY_GUARD_MODE", ""),
        ("QUALITY_GUARD_MODE", "invalid"),
    ] {
        let out = run_isolated_git_commit(
            &repo.path,
            &fake_home.path,
            &bin_dir,
            "chore: update Makefile",
            &[(key, val)],
        )?;
        assert!(
            !out.status.success(),
            "protected Makefile commit must be rejected when {key}={val:?}"
        );
    }

    // 3. Protected config in interactive mode (explicit and default) -> passes with warning.
    for extra in [
        &[("QUALITY_GUARD_MODE", "interactive")][..],
        &[("QUALITY_GUARD_MODE", "INTERACTIVE")][..],
        &[][..],
    ] {
        repo.write("Makefile", &format!("all:\n\t@echo ok-{extra:?}\n"))?;
        repo.git(&["add", "Makefile"])?;
        let out = run_isolated_git_commit(
            &repo.path,
            &fake_home.path,
            &bin_dir,
            "chore: update Makefile interactively",
            extra,
        )?;
        assert!(
            out.status.success(),
            "interactive protected commit ({extra:?}) must pass: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stderr).contains("warning:"));
    }

    assert_pre_commit_stub_mode_trimming(&repo.path)
}

#[test]
fn init_v03_autodetects_clients_profile_and_preserves_config_on_reinit()
-> Result<(), Box<dyn std::error::Error>> {
    let empty = TempRepo::new("v03-empty")?;
    let report = init_repo(&empty.path, &InitOptions::default())?;
    let cfg: ProjectConfig = serde_json::from_str(&empty.read(".quality-gate.json")?)?;
    assert_eq!(cfg.profile, Some(Profile::GreenfieldStrict));
    assert_eq!(cfg.perimeter, PerimeterPreset::Off);
    assert_eq!(cfg.proof_of_done.mode, Some(ProofOfDoneMode::Off));
    assert_eq!(report.clients, Vec::<Client>::new());
    assert!(
        report.warnings.iter().any(|w| w.contains("--clients")),
        "expected zero-client hint, warnings={:?}",
        report.warnings
    );
    for rel in [
        ".agents/hooks.json",
        ".claude/settings.json",
        ".opencode/plugins/quality-gate.ts",
    ] {
        assert!(!empty.path.join(rel).exists(), "{rel} must not be created");
    }

    let auto = TempRepo::new("v03-auto")?;
    fs::create_dir_all(auto.path.join(".claude"))?;
    auto.write("opencode.json", "{}\n")?;
    let first = init_repo(
        &auto.path,
        &InitOptions {
            perimeter: Some(PerimeterPreset::Full),
            proof_of_done: Some(ProofOfDoneMode::Receipt),
            ..InitOptions::default()
        },
    )?;
    assert!(first.clients.contains(&Client::Claude));
    assert!(first.clients.contains(&Client::OpenCode));
    assert!(!first.clients.contains(&Client::Agy));
    assert!(!auto.path.join(".agents/hooks.json").exists());
    assert!(auto.path.join(".claude/settings.json").is_file());
    assert!(
        auto.path
            .join(".opencode/plugins/quality-gate.ts")
            .is_file()
    );
    let cfg_full: ProjectConfig = serde_json::from_str(&auto.read(".quality-gate.json")?)?;
    assert_eq!(cfg_full.perimeter, PerimeterPreset::Full);
    assert_eq!(cfg_full.proof_of_done.mode, Some(ProofOfDoneMode::Receipt));
    let claude: serde_json::Value = serde_json::from_str(&auto.read(".claude/settings.json")?)?;
    assert!(claude["hooks"].get("Stop").is_some());
    assert!(claude["hooks"].get("TaskCompleted").is_some());
    assert!(claude["hooks"].get("PostToolUse").is_none());
    let deny_strs: Vec<&str> = claude["permissions"]["deny"]
        .as_array()
        .ok_or("missing permissions.deny")?
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    let tier_1b_rule = claude_edit_rule("**/.mcp.json");
    assert!(
        deny_strs.contains(&tier_1b_rule.as_str()),
        "full perimeter must install Tier 1B rule {tier_1b_rule}"
    );
    assert!(!deny_strs.contains(&"Edit(/.claude/settings*)"));
    assert!(!deny_strs.contains(&"Edit(/.git/info/**)"));

    let second = init_repo(
        &auto.path,
        &InitOptions {
            perimeter: Some(PerimeterPreset::Off),
            proof_of_done: Some(ProofOfDoneMode::Off),
            ..InitOptions::default()
        },
    )?;
    let cfg_after: ProjectConfig = serde_json::from_str(&auto.read(".quality-gate.json")?)?;
    assert_eq!(cfg_after.perimeter, PerimeterPreset::Full);
    assert_eq!(cfg_after.proof_of_done.mode, Some(ProofOfDoneMode::Receipt));
    assert!(second.preserved.contains(&".quality-gate.json".to_owned()));
    assert!(
        second
            .warnings
            .iter()
            .filter(|w| w.contains("quality-guard configure"))
            .count()
            >= 2,
        "expected configure hints, warnings={:?}",
        second.warnings
    );
    let claude_after: serde_json::Value =
        serde_json::from_str(&auto.read(".claude/settings.json")?)?;
    assert!(claude_after["hooks"].get("Stop").is_some());
    Ok(())
}
