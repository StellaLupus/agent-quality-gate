use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempRepo {
    path: PathBuf,
}

impl TempRepo {
    fn new(prefix: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("qg-inspect-{prefix}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path)?;
        let out = Command::new("git")
            .args(["init", "-q", "-b", "main"])
            .current_dir(&path)
            .output()?;
        if !out.status.success() {
            return Err(
                format!("git init failed: {}", String::from_utf8_lossy(&out.stderr)).into(),
            );
        }
        Ok(Self { path })
    }

    fn write(&self, rel: &str, content: &str) -> TestResult {
        let full = self.path.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(full, content)?;
        Ok(())
    }

    fn git(&self, args: &[&str]) -> TestResult {
        let out = Command::new("git")
            .args(args)
            .current_dir(&self.path)
            .output()?;
        if !out.status.success() {
            return Err(format!(
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            )
            .into());
        }
        Ok(())
    }
}

impl Drop for TempRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run_inspect(dir: &Path, args: &[&str]) -> Result<Output, Box<dyn std::error::Error>> {
    let mut full_args = vec!["inspect"];
    full_args.extend_from_slice(args);
    let out = Command::new(env!("CARGO_BIN_EXE_quality-guard"))
        .args(&full_args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()?;
    Ok(out)
}

fn inspect_json(dir: &Path) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let out = run_inspect(dir, &["--json"])?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "inspect --json must exit 0, stderr: {}, stdout: {}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        out.stderr.is_empty(),
        "inspect --json must keep stderr empty, got: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = std::str::from_utf8(&out.stdout)?;
    let parsed: serde_json::Value = serde_json::from_str(stdout)?;
    assert_eq!(parsed["status"], "ok");
    Ok(parsed)
}

fn find_layer<'a>(
    report: &'a serde_json::Value,
    layer: &str,
    scope: Option<&str>,
) -> Option<&'a serde_json::Value> {
    report["layers"].as_array()?.iter().find(|entry| {
        entry["layer"].as_str() == Some(layer)
            && scope.is_none_or(|s| entry["scope"].as_str() == Some(s))
    })
}

#[test]
fn detects_forges_and_works_in_linked_worktree() -> TestResult {
    // 1. Forgejo via .forgejo/workflows/ci.yml
    let forgejo_repo = TempRepo::new("forgejo")?;
    forgejo_repo.write(
        ".forgejo/workflows/ci.yml",
        "name: CI\non: push\njobs: {}\n",
    )?;
    let fj = inspect_json(&forgejo_repo.path)?;
    assert_eq!(fj["forge"], "forgejo");

    // 2. GitVerse via remote origin URL
    let gv_repo = TempRepo::new("gitverse")?;
    gv_repo.git(&[
        "remote",
        "add",
        "origin",
        "https://gitverse.ru/acme/my-service.git",
    ])?;
    let gv = inspect_json(&gv_repo.path)?;
    assert_eq!(gv["forge"], "gitverse");

    // 3. Linked git worktree detection
    gv_repo.write("README.md", "# test\n")?;
    gv_repo.git(&["add", "README.md"])?;
    gv_repo.git(&[
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.com",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-m",
        "init",
    ])?;
    let wt_dir = std::env::temp_dir().join(format!(
        "qg-inspect-wt-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&wt_dir);
    gv_repo.git(&[
        "worktree",
        "add",
        "-q",
        wt_dir.to_str().ok_or("non-utf8 wt")?,
        "-b",
        "wt-branch",
    ])?;
    let wt_res = inspect_json(&wt_dir);
    let _ = fs::remove_dir_all(&wt_dir);
    let wt_json = wt_res?;
    assert_eq!(wt_json["forge"], "gitverse");
    Ok(())
}

#[test]
fn folds_cargo_and_npm_workspaces_skips_fixtures_and_strict_has_ui() -> TestResult {
    let repo = TempRepo::new("monorepo")?;
    // Cargo workspace with crates/*
    repo.write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/*\"]\nresolver = \"2\"\n",
    )?;
    repo.write(
        "crates/core/Cargo.toml",
        "[package]\nname = \"core\"\nversion = \"0.1.0\"\n",
    )?;
    // npm workspace with packages/*
    repo.write(
        "package.json",
        "{\"name\":\"mono\",\"private\":true,\"workspaces\":[\"packages/*\"]}\n",
    )?;
    repo.write(
        "packages/ui/package.json",
        "{\"name\":\"@mono/ui\",\"dependencies\":{\"react\":\"^19.0.0\"}}\n",
    )?;
    // Subproject Go
    repo.write("backend/go.mod", "module example.com/backend\n\ngo 1.24\n")?;
    // Fixture/example/testdata/templates dirs that MUST be ignored
    repo.write(
        "tests/fixtures/python_sample/pyproject.toml",
        "[project]\nname=\"x\"\n",
    )?;
    repo.write("testdata/go_sample/go.mod", "module example.com/fake\n")?;
    repo.write("templates/java_sample/pom.xml", "<project></project>\n")?;
    repo.write("examples/dotnet_sample/App.csproj", "<Project></Project>\n")?;
    // lefthook
    repo.write("lefthook.yml", "pre-commit:\n  commands: {}\n")?;

    let report = inspect_json(&repo.path)?;
    let stacks = report["stacks"].as_array().ok_or("stacks array")?;
    assert_eq!(
        stacks,
        &vec![
            serde_json::json!({"lang": "rust", "root": "."}),
            serde_json::json!({"lang": "ts", "root": "."}),
            serde_json::json!({"lang": "go", "root": "backend"}),
        ]
    );
    assert_eq!(report["has_ui"], true);
    assert_eq!(report["existing"]["git_hook_manager"], "lefthook");

    // Non-UI repo with lone docs/style.css must have has_ui == false
    let non_ui = TempRepo::new("non-ui-css")?;
    non_ui.write("docs/style.css", "body { color: black; }\n")?;
    non_ui.write(
        "package.json",
        "{\"name\":\"cli\",\"dependencies\":{\"zod\":\"^3.0.0\"}}\n",
    )?;
    let non_ui_report = inspect_json(&non_ui.path)?;
    assert_eq!(non_ui_report["has_ui"], false);
    Ok(())
}

#[test]
fn python_strict_stack_is_strong_without_jscpd_and_weak_on_tach_or_basic_ruff() -> TestResult {
    // 1. Strong Python stack without jscpd or qlty
    let strong = TempRepo::new("py-strong")?;
    strong.write(
        "pyproject.toml",
        r#"[project]
name = "demo"
version = "0.1.0"
dependencies = []

[dependency-groups]
dev = ["ruff", "mypy", "vulture", "deptry", "import-linter"]

[tool.ruff.lint]
select = ["E", "F", "B", "BLE", "S", "RET", "PGH004", "C901"]

[tool.mypy]
strict = true
"#,
    )?;
    strong.write(
        ".importlinter",
        "[importlinter]\nroot_package = demo\n\n[importlinter:contract:layers]\nname = Layers\ntype = layers\nlayers =\n  demo.api\n  demo.domain\n",
    )?;
    let report = inspect_json(&strong.path)?;
    assert_eq!(report["existing"]["qlty_optional"], false);
    assert_eq!(
        find_layer(&report, "linting", Some("python:.")).and_then(|l| l["grade"].as_str()),
        Some("strong"),
        "report: {report}"
    );
    assert_eq!(
        find_layer(&report, "typing", Some("python:.")).and_then(|l| l["grade"].as_str()),
        Some("strong"),
        "report: {report}"
    );
    assert_eq!(
        find_layer(&report, "dead_code", Some("python:.")).and_then(|l| l["grade"].as_str()),
        Some("strong"),
        "report: {report}"
    );
    assert_eq!(
        find_layer(&report, "boundaries", Some("python:.")).and_then(|l| l["grade"].as_str()),
        Some("strong"),
        "report: {report}"
    );

    // 2. Weak Python stack: ruff without anti-AI rules + deprecated tach.toml
    let weak = TempRepo::new("py-weak")?;
    weak.write(
        "pyproject.toml",
        "[tool.ruff.lint]\nselect = [\"E\", \"F\"]\n",
    )?;
    weak.write("tach.toml", "source_roots = [\"src\"]\n")?;
    let weak_report = inspect_json(&weak.path)?;
    assert_eq!(
        find_layer(&weak_report, "linting", Some("python:.")).and_then(|l| l["grade"].as_str()),
        Some("weak")
    );
    let boundaries = find_layer(&weak_report, "boundaries", Some("python:."))
        .ok_or("missing boundaries layer")?;
    assert_eq!(boundaries["grade"], "weak");
    let reasons = boundaries["reasons"].to_string().to_ascii_lowercase();
    assert!(
        reasons.contains("tach") && reasons.contains("import-linter"),
        "expected tach deprecation reason, got: {reasons}"
    );
    Ok(())
}

#[test]
fn ts_ui_resolves_tsconfig_extends_ignores_comments_and_tailwind_without_stylelint() -> TestResult {
    // 1. web/tsconfig.json extends ../tsconfig.base.json with commented-out noUncheckedIndexedAccess
    let repo = TempRepo::new("ts-extends")?;
    repo.write(
        "tsconfig.base.json",
        "{\n  \"compilerOptions\": {\n    \"strict\": true\n  }\n}\n",
    )?;
    repo.write(
        "web/package.json",
        r#"{
  "name": "web",
  "dependencies": { "react": "^19.0.0", "tailwindcss": "^4.0.0" },
  "devDependencies": { "@biomejs/biome": "^2.0.0", "oxlint": "^1.0.0", "knip": "^5.0.0", "dependency-cruiser": "^16.0.0" },
  "scripts": { "lint": "biome check . && oxlint --type-aware ." }
}"#,
    )?;
    repo.write(
        "web/tsconfig.json",
        r#"{
  "extends": "../tsconfig.base.json",
  "compilerOptions": {
    // "noUncheckedIndexedAccess": true
  }
}"#,
    )?;
    repo.write(
        "web/biome.jsonc",
        "{ /* biome */ \"linter\": { \"enabled\": true } }\n",
    )?;
    repo.write("web/knip.json", "{ \"entry\": [\"src/index.tsx\"] }\n")?;
    repo.write("web/.dependency-cruiser.cjs", "module.exports = {};\n")?;

    let report = inspect_json(&repo.path)?;
    assert_eq!(report["has_ui"], true);
    let typing = find_layer(&report, "typing", Some("ts:web")).ok_or("ts:web typing")?;
    assert_eq!(
        typing["grade"], "weak",
        "commented-out noUncheckedIndexedAccess must remain weak: {typing}"
    );
    assert!(
        typing["reasons"]
            .to_string()
            .contains("noUncheckedIndexedAccess"),
        "expected noUncheckedIndexedAccess reason: {typing}"
    );
    assert_eq!(
        find_layer(&report, "linting", Some("ts:web")).and_then(|l| l["grade"].as_str()),
        Some("strong")
    );
    assert_eq!(
        find_layer(&report, "dead_code", Some("ts:web")).and_then(|l| l["grade"].as_str()),
        Some("strong")
    );
    assert_eq!(
        find_layer(&report, "boundaries", Some("ts:web")).and_then(|l| l["grade"].as_str()),
        Some("strong")
    );
    // Tailwind-only UI must NOT be downgraded for lacking stylelint
    assert!(
        find_layer(&report, "ui_styles", Some("ts:web")).is_none_or(|l| l["grade"] == "strong"),
        "Tailwind-only project must not require stylelint: {report}"
    );

    // Uncommenting noUncheckedIndexedAccess turns typing into strong
    repo.write(
        "web/tsconfig.json",
        r#"{
  "extends": "../tsconfig.base.json",
  "compilerOptions": {
    "noUncheckedIndexedAccess": true
  }
}"#,
    )?;
    let strong_report = inspect_json(&repo.path)?;
    assert_eq!(
        find_layer(&strong_report, "typing", Some("ts:web")).and_then(|l| l["grade"].as_str()),
        Some("strong")
    );
    Ok(())
}

#[test]
fn go_v1_v2_linters_are_strong_without_dupl_and_respect_disable() -> TestResult {
    // Go v2
    let go_v2 = TempRepo::new("go-v2")?;
    go_v2.write("go.mod", "module example.com/app\n\ngo 1.24\n")?;
    go_v2.write(
        ".golangci.yml",
        r#"version: "2"
linters:
  default: standard
  enable:
    - gosec
    - gocognit
formatters:
  enable:
    - gofmt
"#,
    )?;
    go_v2.write(
        ".go-arch-lint.yml",
        "version: 3\nworkdir: .\ncomponents:\n  api:\n    in: api/**\ndeps:\n  api:\n    mayDependOn: []\n",
    )?;
    let go_v2_report = inspect_json(&go_v2.path)?;
    assert_eq!(
        find_layer(&go_v2_report, "linting", Some("go:.")).and_then(|l| l["grade"].as_str()),
        Some("strong"),
        "go v2 report: {go_v2_report}"
    );
    assert_eq!(
        find_layer(&go_v2_report, "boundaries", Some("go:.")).and_then(|l| l["grade"].as_str()),
        Some("strong")
    );

    // Go v2 with disable: [errcheck, gosec] must be weak
    go_v2.write(
        ".golangci.yml",
        r#"version: "2"
linters:
  default: all
  disable:
    - errcheck
    - gosec
formatters:
  enable:
    - gofmt
"#,
    )?;
    let go_v2_disabled = inspect_json(&go_v2.path)?;
    assert_eq!(
        find_layer(&go_v2_disabled, "linting", Some("go:.")).and_then(|l| l["grade"].as_str()),
        Some("weak")
    );

    // Go v1
    let go_v1 = TempRepo::new("go-v1")?;
    go_v1.write("go.mod", "module example.com/app\n\ngo 1.24\n")?;
    go_v1.write(
        ".golangci.yml",
        r"linters:
  enable:
    - errcheck
    - govet
    - staticcheck
    - gosec
    - gocyclo
    - unused
    - gofmt
    - depguard
",
    )?;
    let go_v1_report = inspect_json(&go_v1.path)?;
    assert_eq!(
        find_layer(&go_v1_report, "linting", Some("go:.")).and_then(|l| l["grade"].as_str()),
        Some("strong"),
        "go v1 report: {go_v1_report}"
    );
    assert_eq!(
        find_layer(&go_v1_report, "boundaries", Some("go:.")).and_then(|l| l["grade"].as_str()),
        Some("strong")
    );
    Ok(())
}

#[test]
fn rust_inline_lints_are_strong_without_jscpd() -> TestResult {
    // Rust with inline tables + clippy.toml + cargo-machete + deny.toml
    let rust = TempRepo::new("rust-strict")?;
    rust.write(
        "Cargo.toml",
        r#"[package]
name = "demo"
version = "0.1.0"
edition = "2024"

[lints.rust]
unsafe_code = "forbid"

[lints.clippy]
pedantic = { level = "warn", priority = -1 }
unwrap_used = { level = "forbid", priority = 1 }
expect_used = "forbid"
panic = "forbid"
"#,
    )?;
    rust.write(
        "clippy.toml",
        "cognitive-complexity-threshold = 20\ntoo-many-lines-threshold = 80\n",
    )?;
    rust.write("deny.toml", "[advisories]\nignore = []\n")?;
    rust.write(
        "scripts/check.sh",
        "#!/usr/bin/env bash\ncargo clippy --all-targets\ncargo machete\n",
    )?;
    let rust_report = inspect_json(&rust.path)?;
    assert_eq!(
        find_layer(&rust_report, "linting", Some("rust:.")).and_then(|l| l["grade"].as_str()),
        Some("strong"),
        "rust report: {rust_report}"
    );
    assert_eq!(
        find_layer(&rust_report, "dead_code", Some("rust:.")).and_then(|l| l["grade"].as_str()),
        Some("strong")
    );
    assert_eq!(
        find_layer(&rust_report, "supply_chain", Some("rust:.")).and_then(|l| l["grade"].as_str()),
        Some("strong")
    );
    Ok(())
}

#[test]
fn jvm_with_checkstyle_doctype_is_strong() -> TestResult {
    // 1. JVM with checkstyle DOCTYPE, spotless, spotbugs, archunit
    let jvm = TempRepo::new("jvm-strict")?;
    jvm.write(
        "pom.xml",
        r#"<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <dependencies>
    <dependency>
      <groupId>com.tngtech.archunit</groupId>
      <artifactId>archunit-junit5</artifactId>
    </dependency>
  </dependencies>
  <build>
    <plugins>
      <plugin><artifactId>spotless-maven-plugin</artifactId></plugin>
      <plugin><artifactId>maven-checkstyle-plugin</artifactId></plugin>
      <plugin><artifactId>spotbugs-maven-plugin</artifactId></plugin>
    </plugins>
  </build>
</project>
"#,
    )?;
    jvm.write(
        "checkstyle.xml",
        r#"<?xml version="1.0"?>
<!DOCTYPE module PUBLIC "-//Checkstyle//DTD Checkstyle Configuration 1.3//EN" "https://checkstyle.org/dtds/configuration_1_3.dtd">
<module name="Checker">
  <module name="TreeWalker"/>
</module>
"#,
    )?;
    let jvm_report = inspect_json(&jvm.path)?;
    assert_eq!(
        find_layer(&jvm_report, "formatting", Some("jvm:.")).and_then(|l| l["grade"].as_str()),
        Some("strong")
    );
    assert_eq!(
        find_layer(&jvm_report, "linting", Some("jvm:.")).and_then(|l| l["grade"].as_str()),
        Some("strong"),
        "checkstyle with DOCTYPE must parse cleanly: {jvm_report}"
    );
    assert_eq!(
        find_layer(&jvm_report, "boundaries", Some("jvm:.")).and_then(|l| l["grade"].as_str()),
        Some("strong")
    );
    Ok(())
}

#[test]
fn dotnet_xml_strong_and_weak_evaluation() -> TestResult {
    // .NET strong vs weak
    let dotnet_strong = TempRepo::new("dotnet-strong")?;
    dotnet_strong.write(
        "Directory.Build.props",
        r#"<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003">
  <PropertyGroup>
    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>
    <Nullable>enable</Nullable>
    <EnableNETAnalyzers>true</EnableNETAnalyzers>
    <AnalysisLevel>latest-all</AnalysisLevel>
  </PropertyGroup>
</Project>
"#,
    )?;
    dotnet_strong.write(
        "App.csproj",
        r#"<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="ArchUnitNET" Version="0.11.0" />
  </ItemGroup>
</Project>
"#,
    )?;
    dotnet_strong.write(".csharpierrc.json", "{\"printWidth\": 100}\n")?;
    let dn_s = inspect_json(&dotnet_strong.path)?;
    assert_eq!(
        find_layer(&dn_s, "linting", Some("dotnet:.")).and_then(|l| l["grade"].as_str()),
        Some("strong"),
        "dotnet strong: {dn_s}"
    );
    assert_eq!(
        find_layer(&dn_s, "formatting", Some("dotnet:.")).and_then(|l| l["grade"].as_str()),
        Some("strong")
    );
    assert_eq!(
        find_layer(&dn_s, "boundaries", Some("dotnet:.")).and_then(|l| l["grade"].as_str()),
        Some("strong")
    );

    let dotnet_weak = TempRepo::new("dotnet-weak")?;
    dotnet_weak.write(
        "App.csproj",
        "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TargetFramework>net9.0</TargetFramework></PropertyGroup></Project>\n",
    )?;
    let dn_w = inspect_json(&dotnet_weak.path)?;
    let dn_lint = find_layer(&dn_w, "linting", Some("dotnet:.")).ok_or("dotnet linting")?;
    assert_eq!(dn_lint["grade"], "weak");
    let reasons = dn_lint["reasons"].to_string();
    assert!(reasons.contains("TreatWarningsAsErrors"));
    assert!(reasons.contains("Nullable"));
    Ok(())
}

#[test]
fn ci_detects_uses_and_run_security_tools_and_ci_gate_and_optional_qlty() -> TestResult {
    let repo = TempRepo::new("ci-gov")?;
    repo.write(
        ".github/workflows/ci.yml",
        r"name: CI
on: [push, pull_request]
jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: gitleaks/gitleaks-action@v2
      - run: zizmor .github/workflows
      - run: actionlint
  ci-gate:
    runs-on: ubuntu-latest
    needs: [security]
    steps:
      - run: echo ok
",
    )?;
    repo.write(".github/CODEOWNERS", "* @acme/core\n")?;
    repo.write("REVIEW.md", "# Review\n")?;
    repo.write("AGENTS.md", "# Agents\n")?;
    repo.write(".quality-gate.json", "{}\n")?;
    repo.write(".quality-gate/run-hook.sh", "#!/bin/sh\n")?;
    repo.write("scripts/check.sh", "#!/usr/bin/env bash\n")?;

    let report = inspect_json(&repo.path)?;
    assert_eq!(report["existing"]["qlty_optional"], false);
    assert_eq!(report["existing"]["codeowners"], true);
    assert_eq!(report["existing"]["review_md"], true);
    assert_eq!(report["existing"]["agents_md"], true);
    assert_eq!(report["existing"]["quality_gate_json"], true);
    assert_eq!(report["existing"]["run_hook_sh"], true);
    assert_eq!(report["existing"]["check_sh"], true);

    assert_eq!(
        find_layer(&report, "ci_security", Some("repo")).and_then(|l| l["grade"].as_str()),
        Some("strong"),
        "ci_security report: {report}"
    );
    assert_eq!(
        find_layer(&report, "governance", Some("repo")).and_then(|l| l["grade"].as_str()),
        Some("strong"),
        "governance report: {report}"
    );
    let top_risks = report["top_risks"].as_array().ok_or("top_risks array")?;
    assert!(top_risks.len() <= 3);
    Ok(())
}

#[cfg(unix)]
#[test]
fn resists_fifo_symlink_escape_yaml_bomb_xml_limit_broken_toml_and_truncation() -> TestResult {
    use std::os::unix::fs::symlink;

    let repo = TempRepo::new("adversarial")?;
    // 1. TS with FIFO tsconfig.json
    repo.write("web/package.json", "{\"name\":\"web\"}\n")?;
    let fifo_path = repo.path.join("web/tsconfig.json");
    let mkfifo_out = Command::new("mkfifo").arg(&fifo_path).output()?;
    assert!(mkfifo_out.status.success(), "mkfifo failed");

    // 2. Go with symlink .golangci.yml -> /etc/passwd
    repo.write("svc/go.mod", "module example.com/svc\n")?;
    symlink("/etc/passwd", repo.path.join("svc/.golangci.yml"))?;

    // 3. Go2 with multi-level YAML Billion Laughs bomb
    repo.write("svc2/go.mod", "module example.com/svc2\n")?;
    repo.write(
        "svc2/.golangci.yml",
        "a: &a [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]\n\
         b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]\n\
         c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]\n\
         d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]\n\
         e: &e [*d, *d, *d, *d, *d, *d, *d, *d, *d, *d]\n\
         f: [*e, *e, *e, *e, *e, *e, *e, *e, *e, *e]\n",
    )?;

    // 4. JVM with > 100_000 XML nodes in checkstyle.xml
    repo.write("java/pom.xml", "<project></project>\n")?;
    let mut big_xml = String::from("<module name=\"Checker\">");
    for _ in 0..100_050 {
        big_xml.push_str("<m/>");
    }
    big_xml.push_str("</module>");
    repo.write("java/checkstyle.xml", &big_xml)?;

    // 5. Python with broken pyproject.toml
    repo.write("py/pyproject.toml", "[tool.ruff\nbroken = [[\n")?;

    // 6. Deep directory triggering walk truncation (> MAX_WALK_DEPTH = 12)
    let mut deep = repo.path.clone();
    for i in 0..15 {
        deep.push(format!("d{i}"));
    }
    fs::create_dir_all(&deep)?;
    fs::write(deep.join("leaf.txt"), "x")?;

    let report = inspect_json(&repo.path)?;
    assert_eq!(
        find_layer(&report, "typing", Some("ts:web")).and_then(|l| l["grade"].as_str()),
        Some("weak")
    );
    assert_eq!(
        find_layer(&report, "linting", Some("go:svc")).and_then(|l| l["grade"].as_str()),
        Some("weak")
    );
    assert_eq!(
        find_layer(&report, "linting", Some("go:svc2")).and_then(|l| l["grade"].as_str()),
        Some("weak")
    );
    assert_eq!(
        find_layer(&report, "linting", Some("jvm:java")).and_then(|l| l["grade"].as_str()),
        Some("weak")
    );
    assert_eq!(
        find_layer(&report, "linting", Some("python:py")).and_then(|l| l["grade"].as_str()),
        Some("weak")
    );
    let gov = find_layer(&report, "governance", Some("repo")).ok_or("governance layer")?;
    assert_eq!(gov["grade"], "weak");
    assert!(
        gov["reasons"]
            .to_string()
            .to_ascii_lowercase()
            .contains("truncat"),
        "expected truncation reason in governance: {gov}"
    );
    let top_risks = report["top_risks"].as_array().ok_or("top_risks")?;
    assert!(!top_risks.is_empty() && top_risks.len() <= 3);
    Ok(())
}

#[test]
fn text_output_and_non_git_error_contracts() -> TestResult {
    let repo = TempRepo::new("text-out")?;
    repo.write("scripts/check.sh", "#!/usr/bin/env bash\n")?;
    repo.write("go.mod", "module example.com/legacy\n")?;

    let text_out = run_inspect(&repo.path, &[])?;
    assert_eq!(text_out.status.code(), Some(0));
    assert_eq!(text_out.stderr, b"");
    let stdout = std::str::from_utf8(&text_out.stdout)?;
    assert!(stdout.contains("Forge:"), "stdout: {stdout}");
    assert!(stdout.contains("Recommended profile:"), "stdout: {stdout}");

    let json_report = inspect_json(&repo.path)?;
    assert_eq!(json_report["recommended_profile"], "wrap-freeze");

    // Outside git: text -> stderr + exit 2, json -> stdout error envelope + exit 2
    let non_git = std::env::temp_dir().join(format!(
        "qg-inspect-nongit-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&non_git);
    fs::create_dir_all(&non_git)?;
    let out_text = run_inspect(&non_git, &[])?;
    assert_eq!(out_text.status.code(), Some(2));
    assert_eq!(out_text.stdout, b"");
    assert_ne!(out_text.stderr, b"");

    let out_json = run_inspect(&non_git, &["--json"])?;
    assert_eq!(out_json.status.code(), Some(2));
    assert_eq!(out_json.stderr, b"");
    let parsed: serde_json::Value = serde_json::from_slice(&out_json.stdout)?;
    assert_eq!(parsed["status"], "error");
    assert_eq!(parsed["exit_code"], 2);
    let _ = fs::remove_dir_all(&non_git);
    Ok(())
}

#[test]
fn regression_forge_pnpm_tsconfig_dag_and_bad_package_json() -> TestResult {
    // F9: github.com URL containing "forgejo" in repo name must stay github
    let gh_repo = TempRepo::new("gh-forgejo-name")?;
    gh_repo.git(&[
        "remote",
        "add",
        "origin",
        "https://github.com/acme/forgejo-plugin.git",
    ])?;
    assert_eq!(inspect_json(&gh_repo.path)?["forge"], "github");

    // F16: pnpm-workspace.yaml folding
    let pnpm = TempRepo::new("pnpm-ws")?;
    pnpm.write("package.json", "{\"name\":\"root\",\"private\":true}\n")?;
    pnpm.write("pnpm-workspace.yaml", "packages:\n  - 'apps/*'\n")?;
    pnpm.write("apps/web/package.json", "{\"name\":\"web\"}\n")?;
    assert_eq!(
        inspect_json(&pnpm.path)?["stacks"],
        serde_json::json!([{"lang": "ts", "root": "."}])
    );

    // F5 + N1 + F8: wide diamond tsconfig DAG completes fast via cache; missing extends -> weak
    let dag = TempRepo::new("ts-dag")?;
    dag.write("package.json", "{\"name\":\"d\"}\n")?;
    dag.write(
        "d8.json",
        "{\"compilerOptions\":{\"strict\":true,\"noUncheckedIndexedAccess\":true}}\n",
    )?;
    for level in (1..=7).rev() {
        let next = format!("\"./d{}.json\"", level + 1);
        let arr = vec![next; 10].join(",");
        dag.write(
            &format!("d{level}.json"),
            &format!("{{\"extends\":[{arr}]}}\n"),
        )?;
    }
    dag.write(
        "tsconfig.json",
        "{\"extends\":[\"./d1.json\",\"./d1.json\"]}\n",
    )?;
    let d_rep = inspect_json(&dag.path)?;
    assert_eq!(
        find_layer(&d_rep, "typing", Some("ts:.")).and_then(|l| l["grade"].as_str()),
        Some("strong"),
        "wide diamond DAG must resolve cleanly via memoization: {d_rep}"
    );
    dag.write("tsconfig.json", "{\"extends\":\"./missing.json\"}\n")?;
    assert_eq!(
        find_layer(&inspect_json(&dag.path)?, "typing", Some("ts:."))
            .and_then(|l| l["grade"].as_str()),
        Some("weak")
    );

    // N3: oversized extends array (> 64) fails closed as weak without hanging/OOM
    let many_extends = vec!["\"./d8.json\""; 80].join(",");
    dag.write(
        "tsconfig.json",
        &format!("{{\"extends\":[{many_extends}]}}\n"),
    )?;
    let oversized_rep = inspect_json(&dag.path)?;
    assert_eq!(
        find_layer(&oversized_rep, "typing", Some("ts:.")).and_then(|l| l["grade"].as_str()),
        Some("weak"),
        "oversized extends array must fail closed as weak: {oversized_rep}"
    );

    // F2: broken package.json marks linting, dead_code, and boundaries as weak
    let bad_pkg = TempRepo::new("bad-pkg")?;
    bad_pkg.write("package.json", "{broken json\n")?;
    let bad_pkg_rep = inspect_json(&bad_pkg.path)?;
    for layer in ["linting", "dead_code", "boundaries"] {
        assert_eq!(
            find_layer(&bad_pkg_rep, layer, Some("ts:.")).and_then(|l| l["grade"].as_str()),
            Some("weak"),
            "broken package.json must mark {layer} weak"
        );
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn regression_fifo_package_json_and_ts_stack_isolation() -> TestResult {
    // F2: FIFO package.json inside ts stack (detected via tsconfig.json) marks layers weak
    let fifo_repo = TempRepo::new("fifo-pkg")?;
    fifo_repo.write("tsconfig.json", "{\"compilerOptions\":{\"strict\":true}}\n")?;
    let mkfifo_out = Command::new("mkfifo")
        .arg(fifo_repo.path.join("package.json"))
        .output()?;
    assert!(mkfifo_out.status.success(), "mkfifo failed");
    let fifo_rep = inspect_json(&fifo_repo.path)?;
    for layer in ["linting", "dead_code", "boundaries"] {
        assert_eq!(
            find_layer(&fifo_rep, layer, Some("ts:.")).and_then(|l| l["grade"].as_str()),
            Some("weak"),
            "FIFO package.json must mark {layer} weak"
        );
    }

    // F10(a): root ts:. has src/root.css (no root UI file), child ts:web has web/src/App.tsx + web/src/app.css.
    // Because stack_has_ui(ts:.) is false, ui_styles must NOT appear on ts:.; if stack_has_ui leaked web/src/App.tsx,
    // src/root.css would trigger ui_styles: missing on ts:..
    let mono = TempRepo::new("ts-isolation")?;
    mono.write("package.json", "{\"name\":\"root\"}\n")?;
    mono.write("src/root.css", "body { color: blue; }\n")?;
    mono.write(
        "web/package.json",
        "{\"name\":\"web\",\"dependencies\":{\"react\":\"^19\",\"tailwindcss\":\"^4\"},\"devDependencies\":{\"@biomejs/biome\":\"^2\",\"oxlint\":\"^1\"}}\n",
    )?;
    mono.write("web/src/App.tsx", "export const App = () => <div/>;\n")?;
    mono.write("web/src/app.css", "body { color: red; }\n")?;
    mono.write(
        "api/package.json",
        "{\"name\":\"api\",\"devDependencies\":{\"@biomejs/biome\":\"^2\",\"oxlint\":\"^1\"}}\n",
    )?;
    mono.write(
        "scripts/check.sh",
        "#!/usr/bin/env bash\noxlint --type-aware web && oxlint api\n",
    )?;
    let mono_rep = inspect_json(&mono.path)?;
    assert!(
        find_layer(&mono_rep, "ui_styles", Some("ts:.")).is_none(),
        "root ts:. must not inherit UI from child ts:web: {mono_rep}"
    );
    assert_eq!(
        find_layer(&mono_rep, "linting", Some("ts:web")).and_then(|l| l["grade"].as_str()),
        Some("strong")
    );
    assert_eq!(
        find_layer(&mono_rep, "linting", Some("ts:api")).and_then(|l| l["grade"].as_str()),
        Some("weak"),
        "oxlint --type-aware web && oxlint api must not credit ts:api: {mono_rep}"
    );

    // F10(b): remove src/root.css and add root src/App.tsx; child web/src/app.css must still be ignored by eval_ui_styles
    fs::remove_file(mono.path.join("src/root.css"))?;
    mono.write("src/App.tsx", "export const RootApp = () => <main/>;\n")?;
    let root_ui_rep = inspect_json(&mono.path)?;
    assert!(
        find_layer(&root_ui_rep, "ui_styles", Some("ts:.")).is_none(),
        "root ts:. with src/App.tsx must ignore child web/src/app.css: {root_ui_rep}"
    );

    // F1: Rust repo without [lints] in Cargo.toml + broken clippy.toml must be weak (not missing)
    let bad_clippy = TempRepo::new("bad-clippy")?;
    bad_clippy.write(
        "Cargo.toml",
        "[package]\nname = \"x\"\nversion = \"0.1.0\"\n",
    )?;
    bad_clippy.write("clippy.toml", "broken = [[\n")?;
    assert_eq!(
        find_layer(&inspect_json(&bad_clippy.path)?, "linting", Some("rust:."))
            .and_then(|l| l["grade"].as_str()),
        Some("weak")
    );
    Ok(())
}

#[test]
fn regression_python_ruff_ignore_mypy_ini_and_empty_configs() -> TestResult {
    // F6: select = ALL + ignore = ALL -> weak; select = ALL + ignore = S101 -> strong
    let py = TempRepo::new("py-ruff-ignore")?;
    py.write(
        "pyproject.toml",
        "[tool.ruff.lint]\nselect = [\"ALL\"]\nignore = [\"ALL\"]\n# vulture deptry\n",
    )?;
    py.write("mypy.ini", "[mypy]\n# strict = true\n")?;
    let weak_rep = inspect_json(&py.path)?;
    assert_eq!(
        find_layer(&weak_rep, "linting", Some("python:.")).and_then(|l| l["grade"].as_str()),
        Some("weak")
    );
    assert_eq!(
        find_layer(&weak_rep, "typing", Some("python:.")).and_then(|l| l["grade"].as_str()),
        Some("weak")
    );
    assert_eq!(
        find_layer(&weak_rep, "dead_code", Some("python:.")).and_then(|l| l["grade"].as_str()),
        Some("missing")
    );

    py.write(
        "pyproject.toml",
        "[tool.ruff.lint]\nselect = [\"ALL\"]\nignore = [\"S101\"]\n[tool.importlinter]\n",
    )?;
    py.write("mypy.ini", "[mypy]\nstrict=true\n")?;
    let strong_rep = inspect_json(&py.path)?;
    assert_eq!(
        find_layer(&strong_rep, "linting", Some("python:.")).and_then(|l| l["grade"].as_str()),
        Some("strong")
    );
    assert_eq!(
        find_layer(&strong_rep, "typing", Some("python:.")).and_then(|l| l["grade"].as_str()),
        Some("strong")
    );
    assert_eq!(
        find_layer(&strong_rep, "boundaries", Some("python:.")).and_then(|l| l["grade"].as_str()),
        Some("weak")
    );
    Ok(())
}

#[test]
fn regression_gradle_strings_jvm_comments_dotnet_fixtures_and_empty_go_arch() -> TestResult {
    // N2: build.gradle.kts with https:// and META-INF/* in strings + real // comment
    let gradle = TempRepo::new("gradle-strings")?;
    gradle.write(
        "build.gradle.kts",
        r#"
repositories { maven { url = uri("https://repo.example.com") } }
// id("archunit")
tasks.jar { exclude("META-INF/*") }
plugins {
  id("com.diffplug.spotless") version "6.25.0"
  id("io.gitlab.arturbosch.detekt") version "1.23.0"
}
"#,
    )?;
    let gr_rep = inspect_json(&gradle.path)?;
    assert_eq!(
        find_layer(&gr_rep, "formatting", Some("jvm:.")).and_then(|l| l["grade"].as_str()),
        Some("strong"),
        "URL/glob strings must not truncate gradle file: {gr_rep}"
    );
    assert_eq!(
        find_layer(&gr_rep, "linting", Some("jvm:.")).and_then(|l| l["grade"].as_str()),
        Some("strong")
    );
    assert_eq!(
        find_layer(&gr_rep, "boundaries", Some("jvm:.")).and_then(|l| l["grade"].as_str()),
        Some("missing")
    );

    // F1 + F3: pom.xml ignores XML comments and tests/fixtures/broken/checkstyle.xml
    let jvm = TempRepo::new("jvm-comments")?;
    jvm.write(
        "pom.xml",
        "<project xmlns=\"http://maven.apache.org/POM/4.0.0\"><!-- spotless archunit pmd --></project>\n",
    )?;
    jvm.write("tests/fixtures/broken/checkstyle.xml", "<broken")?;
    let jvm_rep = inspect_json(&jvm.path)?;
    for layer in ["formatting", "linting", "boundaries"] {
        assert_eq!(
            find_layer(&jvm_rep, layer, Some("jvm:.")).and_then(|l| l["grade"].as_str()),
            Some("missing")
        );
    }

    // F1 + F11: .NET ignores examples/strict/Directory.Build.props and catches false override
    let dn_ex = TempRepo::new("dn-examples")?;
    dn_ex.write(
        "App.csproj",
        "<Project Sdk=\"Microsoft.NET.Sdk\"></Project>\n",
    )?;
    dn_ex.write(
        "examples/strict/Directory.Build.props",
        "<Project><PropertyGroup><TreatWarningsAsErrors>true</TreatWarningsAsErrors><Nullable>enable</Nullable><EnableNETAnalyzers>true</EnableNETAnalyzers></PropertyGroup></Project>\n",
    )?;
    assert_eq!(
        find_layer(&inspect_json(&dn_ex.path)?, "linting", Some("dotnet:."))
            .and_then(|l| l["grade"].as_str()),
        Some("weak")
    );

    let dn_ov = TempRepo::new("dn-override")?;
    dn_ov.write(
        "Directory.Build.props",
        "<Project><PropertyGroup><TreatWarningsAsErrors>true</TreatWarningsAsErrors><Nullable>enable</Nullable><EnableNETAnalyzers>true</EnableNETAnalyzers></PropertyGroup></Project>\n",
    )?;
    dn_ov.write(
        "App.csproj",
        "<Project><PropertyGroup><TreatWarningsAsErrors>false</TreatWarningsAsErrors></PropertyGroup></Project>\n",
    )?;
    assert_eq!(
        find_layer(&inspect_json(&dn_ov.path)?, "linting", Some("dotnet:."))
            .and_then(|l| l["grade"].as_str()),
        Some("weak")
    );

    // F14: empty components/deps in .go-arch-lint.yml -> weak
    let go_empty = TempRepo::new("go-empty-arch")?;
    go_empty.write("go.mod", "module example.com/e\n")?;
    go_empty.write(
        ".go-arch-lint.yml",
        "version: 3\nworkdir: .\ncomponents: {}\ndeps: {}\n",
    )?;
    assert_eq!(
        find_layer(&inspect_json(&go_empty.path)?, "boundaries", Some("go:."))
            .and_then(|l| l["grade"].as_str()),
        Some("weak")
    );
    Ok(())
}

#[test]
fn inspect_dotnet_disabled_analyzers_and_jvm_xml_roots_and_errorprone_prefix() -> TestResult {
    // .NET AnalysisLevel=none / latest-none / EnableNETAnalyzers=false -> weak
    for prop in [
        "<AnalysisLevel>none</AnalysisLevel>",
        "<AnalysisLevel>latest-none</AnalysisLevel>",
        "<EnableNETAnalyzers>false</EnableNETAnalyzers>",
    ] {
        let repo = TempRepo::new("dn-disabled-analyzers")?;
        repo.write(
            "App.csproj",
            &format!(
                "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TreatWarningsAsErrors>true</TreatWarningsAsErrors><Nullable>enable</Nullable>{prop}</PropertyGroup></Project>\n"
            ),
        )?;
        let rep = inspect_json(&repo.path)?;
        assert_eq!(
            find_layer(&rep, "linting", Some("dotnet:.")).and_then(|l| l["grade"].as_str()),
            Some("weak"),
            "{prop} must grade dotnet linting weak: {rep}"
        );
    }

    // JVM: error_prone_core detected; checkstyle-suppressions.xml & BugCollection report ignored
    let jvm = TempRepo::new("jvm-xml-roots")?;
    jvm.write(
        "pom.xml",
        "<project><dependencies><dependency><groupId>com.google.errorprone</groupId><artifactId>error_prone_core</artifactId></dependency></dependencies></project>\n",
    )?;
    jvm.write("checkstyle-suppressions.xml", "<suppressions/>\n")?;
    jvm.write("spotbugs-report.xml", "<BugCollection/>\n")?;
    let rep = inspect_json(&jvm.path)?;
    let lint = find_layer(&rep, "linting", Some("jvm:.")).ok_or("missing jvm linting")?;
    assert_eq!(lint["grade"], "weak");
    assert_eq!(lint["tools"], serde_json::json!(["errorprone"]));
    Ok(())
}

#[test]
fn inspect_golangci_defaults_rust_workspace_lints_clippy_dotfile_and_corrupt_manifests()
-> TestResult {
    // golangci-lint v2 (omitted default => standard) + v1 (omitted disable-all => standard)
    let go_v2 = TempRepo::new("go-v2-default")?;
    go_v2.write("go.mod", "module example.com/v2\n")?;
    go_v2.write(
        ".golangci.yml",
        "version: \"2\"\nlinters:\n  enable: [gosec, gocognit]\nformatters:\n  enable: [gofmt]\n",
    )?;
    assert_eq!(
        find_layer(&inspect_json(&go_v2.path)?, "linting", Some("go:."))
            .and_then(|l| l["grade"].as_str()),
        Some("strong")
    );

    let go_v1 = TempRepo::new("go-v1-default")?;
    go_v1.write("go.mod", "module example.com/v1\n")?;
    go_v1.write(
        ".golangci.yml",
        "linters:\n  enable: [gosec, gocyclo, gofmt]\n",
    )?;
    assert_eq!(
        find_layer(&inspect_json(&go_v1.path)?, "linting", Some("go:."))
            .and_then(|l| l["grade"].as_str()),
        Some("strong")
    );

    // Rust: root [package] + [workspace.lints] WITHOUT [lints] workspace = true must NOT inherit
    let rs_no_inh = TempRepo::new("rs-no-inherit")?;
    rs_no_inh.write(
        "Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[workspace]\nmembers = [\".\"]\n[workspace.lints.rust]\nunsafe_code = \"forbid\"\n[workspace.lints.clippy]\nunwrap_used = \"deny\"\nexpect_used = \"deny\"\n",
    )?;
    rs_no_inh.write(".clippy.toml", "cognitive-complexity-threshold = 15\n")?;
    let rs_rep = inspect_json(&rs_no_inh.path)?;
    let rs_lint = find_layer(&rs_rep, "linting", Some("rust:.")).ok_or("missing rust linting")?;
    assert_eq!(rs_lint["grade"], "weak");
    assert!(
        rs_lint["tools"]
            .as_array()
            .is_some_and(|t| t.iter().any(|v| v == ".clippy.toml")),
        "expected .clippy.toml to be recognized: {rs_lint}"
    );

    // Corrupt Cargo.toml -> dead_code: weak (not missing); corrupt pyproject.toml -> boundaries: weak
    let broken_rs = TempRepo::new("rs-corrupt-deadcode")?;
    broken_rs.write("Cargo.toml", "[package\nbroken")?;
    assert_eq!(
        find_layer(&inspect_json(&broken_rs.path)?, "dead_code", Some("rust:."))
            .and_then(|l| l["grade"].as_str()),
        Some("weak")
    );

    let broken_py = TempRepo::new("py-corrupt-boundaries")?;
    broken_py.write("pyproject.toml", "[tool.ruff\nbroken")?;
    assert_eq!(
        find_layer(
            &inspect_json(&broken_py.path)?,
            "boundaries",
            Some("python:.")
        )
        .and_then(|l| l["grade"].as_str()),
        Some("weak")
    );
    Ok(())
}

#[test]
fn inspect_ts_workspace_subpackage_ui_oxlint_cd_directory_extends_and_lefthook_wildcard()
-> TestResult {
    // Workspace-folded subpackage with Tailwind + CSS, directory tsconfig extends, and lefthook-ci.yml
    let mono = TempRepo::new("ts-ws-ui-extends")?;
    mono.write("lefthook-ci.yml", "pre-commit:\n  commands: {}\n")?;
    mono.write(
        "package.json",
        r#"{"name":"root","workspaces":["apps/*"],"devDependencies":{"@biomejs/biome":"1.9.0","oxlint":"0.15.0"}}"#,
    )?;
    mono.write(
        "config/tsconfig.json",
        r#"{"compilerOptions":{"strict":true,"noUncheckedIndexedAccess":true}}"#,
    )?;
    mono.write("tsconfig.json", r#"{"extends":"./config"}"#)?;
    mono.write(
        "apps/web/package.json",
        r#"{"name":"web","dependencies":{"react":"19.0.0","tailwindcss":"4.0.0"}}"#,
    )?;
    mono.write("apps/web/src/app.css", ".x { color: red; }\n")?;
    mono.write(
        "scripts/check.sh",
        "#!/usr/bin/env bash\n(cd -- '.' && oxlint --type-aware .)\n",
    )?;
    let rep = inspect_json(&mono.path)?;
    assert_eq!(rep["existing"]["git_hook_manager"], "lefthook");
    assert_eq!(
        find_layer(&rep, "typing", Some("ts:.")).and_then(|l| l["grade"].as_str()),
        Some("strong")
    );
    assert_eq!(
        find_layer(&rep, "linting", Some("ts:.")).and_then(|l| l["grade"].as_str()),
        Some("strong")
    );
    // Tailwind in folded workspace subpackage must prevent false missing stylelint
    assert!(
        find_layer(&rep, "ui_styles", Some("ts:.")).is_none(),
        "Tailwind in folded subpackage must not flag missing ui_styles: {rep}"
    );

    // Multi-TS repo with `(cd -- 'web' && oxlint --type-aware .)` scopes strictly to ts:web
    let multi = TempRepo::new("ts-multi-oxlint-cd")?;
    for dir in ["web", "admin"] {
        multi.write(
            &format!("{dir}/package.json"),
            r#"{"name":"p","devDependencies":{"@biomejs/biome":"1.9.0","oxlint":"0.15.0"}}"#,
        )?;
    }
    multi.write(
        "scripts/check.sh",
        "#!/usr/bin/env bash\n(cd -- 'web' && qg_node_run npm oxlint --type-aware .)\n",
    )?;
    let mrep = inspect_json(&multi.path)?;
    assert_eq!(
        find_layer(&mrep, "linting", Some("ts:web")).and_then(|l| l["grade"].as_str()),
        Some("strong")
    );
    assert_eq!(
        find_layer(&mrep, "linting", Some("ts:admin")).and_then(|l| l["grade"].as_str()),
        Some("weak")
    );

    // Duplicate mypy ([tool.mypy] + mypy.ini) deduplicates tools list
    let py = TempRepo::new("py-dedup-mypy")?;
    py.write("pyproject.toml", "[tool.mypy]\nstrict = true\n")?;
    py.write("mypy.ini", "[mypy]\nstrict = true\n")?;
    let py_rep = inspect_json(&py.path)?;
    let py_typ = find_layer(&py_rep, "typing", Some("python:.")).ok_or("missing python typing")?;
    assert_eq!(py_typ["tools"], serde_json::json!(["mypy"]));
    Ok(())
}
