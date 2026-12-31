//! Structural YAML tests, `init::ci` unit/integration tests, and real Git E2E tests
//! for Contour 4 CI workflow templates (`templates/ci/{github,forgejo,gitverse}-quality-gate.yml`).

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use common::TempDir;
use quality_guard::onboarding::init::ci::{
    ci_workflow_rel_path, has_external_ci_gate, is_managed_ci_workflow, render_ci_workflow,
};
use quality_guard::onboarding::workspace::{YamlNode, parse_yaml_bounded};
use quality_guard::policy::Forge;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const BIN_PATH: &str = env!("CARGO_BIN_EXE_quality-guard");
const CHECKOUT_SHA: &str = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1";
const INSTALL_ACTION_SHA: &str = "taiki-e/install-action@72c3ce8c13229c05980c8b8d810f42bc12148908";
const RUST_TOOLCHAIN_SHA: &str = "dtolnay/rust-toolchain@e3de266d830a87de7ef0d2a8fd0427848d6e58f1";
const UPLOAD_ARTIFACT_SHA: &str =
    "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9";
const DOWNLOAD_ARTIFACT_SHA: &str =
    "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333";
const ZERO_SHA: &str = "0000000000000000000000000000000000000000";

fn all_forges() -> [Forge; 3] {
    [Forge::Github, Forge::Forgejo, Forge::Gitverse]
}

fn find_step<'a>(job: &'a YamlNode, name_substr: &str) -> Option<&'a YamlNode> {
    job.get("steps")?.as_seq()?.iter().find(|step| {
        step.get("name")
            .and_then(YamlNode::as_str)
            .is_some_and(|n| n.contains(name_substr))
    })
}

fn extract_policy_guard_run_script(forge: Forge) -> Result<String, Box<dyn std::error::Error>> {
    let rendered = render_ci_workflow(forge, env!("CARGO_PKG_VERSION"), false);
    let doc = parse_yaml_bounded(&rendered)?;
    let job = doc
        .get("jobs")
        .and_then(|j| j.get("policy-guard"))
        .ok_or("missing jobs.policy-guard")?;
    let steps = job
        .get("steps")
        .and_then(YamlNode::as_seq)
        .ok_or("missing steps")?;
    let run = steps
        .iter()
        .find_map(|s| s.get("run").and_then(YamlNode::as_str))
        .ok_or("missing run step in policy-guard")?;
    Ok(run.to_owned())
}

fn is_valid_40_char_sha_uses(uses: &str) -> bool {
    let Some((_, ref_part)) = uses.split_once('@') else {
        return false;
    };
    ref_part.len() == 40 && ref_part.bytes().all(|b| b.is_ascii_hexdigit())
}

fn run_git(repo: &Path, args: &[&str]) -> Result<String, Box<dyn std::error::Error>> {
    let out = Command::new("git")
        .args(["-c", "core.hooksPath=/dev/null"])
        .args(args)
        .current_dir(repo)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "git {args:?} failed in {}: {}",
            repo.display(),
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(String::from_utf8(out.stdout)?.trim().to_owned())
}

fn init_git_repo(dir: &Path) -> TestResult {
    fs::create_dir_all(dir)?;
    run_git(dir, &["init", "-q", "-b", "main"])?;
    run_git(dir, &["config", "user.name", "Test User"])?;
    run_git(dir, &["config", "user.email", "test@example.com"])?;
    run_git(dir, &["config", "commit.gpgsign", "false"])?;
    Ok(())
}

fn write_file(path: &Path, content: &str) -> TestResult {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, content)?;
    Ok(())
}

fn run_policy_guard_script(
    repo: &Path,
    script: &str,
    envs: &[(&str, &str)],
) -> Result<Output, Box<dyn std::error::Error>> {
    let bin_dir = Path::new(BIN_PATH)
        .parent()
        .ok_or("missing quality-guard binary parent")?;
    let existing_path = std::env::var_os("PATH").unwrap_or_default();
    let mut path_entries = vec![bin_dir.to_path_buf()];
    path_entries.extend(std::env::split_paths(&existing_path));
    let joined_path = std::env::join_paths(path_entries)?;

    let mut cmd = Command::new("sh");
    cmd.args(["-c", script])
        .current_dir(repo)
        .env("PATH", joined_path)
        .env("QUALITY_GUARD_VERSION", env!("CARGO_PKG_VERSION"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GITHUB_STEP_SUMMARY")
        .env_remove("QUALITY_GATE_FAIL_ON_PROTECTED")
        .env_remove("CFG_FAIL_ON_PROTECTED")
        .env_remove("QUALITY_GUARD_MIRROR_URL")
        .env_remove("CFG_MIRROR_URL");
    for (k, v) in envs {
        cmd.env(k, v);
    }
    Ok(cmd.output()?)
}

fn minimal_qg_config() -> String {
    format!(
        r#"{{
  "schema_version": 1,
  "min_engine_version": "{}",
  "mode": "strict"
}}
"#,
        env!("CARGO_PKG_VERSION")
    )
}

fn assert_job_steps_security(forge: Forge, key: &str, job_val: &YamlNode) -> TestResult {
    if key == "policy-guard" || key == "ci-security" {
        assert!(
            job_val.get("if").is_none(),
            "{forge:?}: job '{key}' must NOT have job-level if:"
        );
    }
    let steps = job_val
        .get("steps")
        .and_then(YamlNode::as_seq)
        .ok_or("missing steps")?;
    for step in steps {
        if let Some(uses) = step.get("uses").and_then(YamlNode::as_str) {
            assert!(
                is_valid_40_char_sha_uses(uses),
                "{forge:?}/{key}: uses '{uses}' must be pinned to 40-char SHA"
            );
            if uses.starts_with("actions/checkout@") {
                assert_eq!(uses, CHECKOUT_SHA);
                let with = step.get("with").ok_or("checkout missing with:")?;
                assert_eq!(with.get("fetch-depth"), Some(&YamlNode::Int(0)));
                assert_eq!(
                    with.get("persist-credentials"),
                    Some(&YamlNode::Bool(false))
                );
            }
        }
        if key == "policy-guard" || key == "ci-security" {
            let step_if = step
                .get("if")
                .and_then(YamlNode::as_str)
                .ok_or_else(|| format!("{forge:?}/{key}: step missing if:"))?;
            assert!(
                step_if.contains(ZERO_SHA) && step_if.contains("refs/tags/"),
                "{forge:?}/{key}: step if must guard branch deletion and tags: {step_if}"
            );
        }
        if let Some(run) = step.get("run").and_then(YamlNode::as_str) {
            assert!(
                !run.contains("${{"),
                "{forge:?}/{key}: run: must NEVER contain GitHub expression syntax"
            );
            let syntax = Command::new("sh").args(["-n", "-c", run]).output()?;
            assert!(
                syntax.status.success(),
                "{forge:?}/{key}: sh -n syntax error: {}",
                String::from_utf8_lossy(&syntax.stderr)
            );
        }
    }
    Ok(())
}

fn assert_ci_security_job(forge: Forge, doc: &YamlNode, rendered: &str) -> TestResult {
    let ci_sec = doc
        .get("jobs")
        .and_then(|j| j.get("ci-security"))
        .ok_or("missing jobs.ci-security")?;
    if forge == Forge::Github {
        let steps = ci_sec
            .get("steps")
            .and_then(YamlNode::as_seq)
            .ok_or("steps")?;
        let actionlint_step = steps
            .iter()
            .find(|s| {
                s.get("uses").and_then(YamlNode::as_str)
                    == Some("raven-actions/actionlint@b2c081142d48083ced1b35912160cab58b91b816")
            })
            .ok_or("GitHub ci-security must pin raven-actions/actionlint")?;
        assert!(
            actionlint_step.get("if").is_some(),
            "GitHub ci-security actionlint step must carry skip guard"
        );
        let install_step = steps
            .iter()
            .find(|s| s.get("uses").and_then(YamlNode::as_str) == Some(INSTALL_ACTION_SHA))
            .ok_or("GitHub ci-security must pin taiki-e/install-action")?;
        assert_eq!(
            install_step
                .get("with")
                .and_then(|w| w.get("tool"))
                .and_then(YamlNode::as_str),
            Some("zizmor")
        );
        let gl_step = find_step(ci_sec, "gitleaks").ok_or("missing gitleaks step on GitHub")?;
        let gl_env = gl_step.get("env").ok_or("missing gitleaks env")?;
        assert_eq!(
            gl_env.get("GITLEAKS_VERSION").and_then(YamlNode::as_str),
            Some("8.30.1")
        );
        assert_eq!(
            gl_env.get("GITLEAKS_SHA256_X64").and_then(YamlNode::as_str),
            Some("551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb")
        );
        assert_eq!(
            gl_env
                .get("GITLEAKS_SHA256_ARM64")
                .and_then(YamlNode::as_str),
            Some("e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080")
        );
        let gl_run = gl_step
            .get("run")
            .and_then(YamlNode::as_str)
            .ok_or("gitleaks run")?;
        assert!(gl_run.contains("rev-list --count"));
        assert!(gl_run.contains("--log-opts="));
        assert!(gl_run.contains("--connect-timeout 10 --max-time 60"));
        assert!(gl_run.contains("-o \"$gl_archive\" -- \"$gl_url\""));
        assert!(!rendered.contains("GITLEAKS_LICENSE"));
    } else {
        let sec_run = ci_sec
            .get("steps")
            .and_then(YamlNode::as_seq)
            .and_then(|s| {
                s.iter()
                    .find_map(|st| st.get("run").and_then(YamlNode::as_str))
            })
            .ok_or("missing run in Forgejo/GitVerse ci-security")?;
        assert!(sec_run.contains("[ -f \"$wf\" ]"));
        assert!(sec_run.contains("actionlint \"$@\""));
        assert!(sec_run.contains("zizmor --offline \"$@\""));
        assert!(sec_run.contains("QUALITY_GATE_REQUIRE_CI_SECURITY"));
        assert!(!rendered.contains("taiki-e/install-action"));
    }
    Ok(())
}

#[test]
fn all_three_templates_satisfy_yaml_security_and_structural_invariants() -> TestResult {
    for forge in all_forges() {
        let rendered = render_ci_workflow(forge, "0.2.0", false);
        assert!(is_managed_ci_workflow(&rendered));
        assert!(!rendered.contains("__QUALITY_GUARD_VERSION__"));
        assert!(!rendered.contains("./scripts/check.sh"));

        let doc = parse_yaml_bounded(&rendered)?;
        let perms = doc
            .get("permissions")
            .and_then(YamlNode::as_map)
            .ok_or("missing top-level permissions: {}")?;
        assert_eq!(perms, []);

        let on = doc.get("on").ok_or("missing on:")?;
        assert!(on.get("pull_request").is_some());
        assert!(on.get("push").is_some());
        if forge == Forge::Github {
            assert!(on.get("merge_group").is_some());
        }

        let jobs = doc
            .get("jobs")
            .and_then(YamlNode::as_map)
            .ok_or("missing jobs map")?;
        for (job_key, job_val) in jobs {
            let key = job_key.as_str().ok_or("non-string job key")?;
            assert_job_steps_security(forge, key, job_val)?;
        }

        let pg_run = extract_policy_guard_run_script(forge)?;
        for required in [
            "${QUALITY_GUARD_MIRROR_URL:-${CFG_MIRROR_URL:-https://github.com/StellaLupus/agent-quality-gate/releases}}",
            "${QUALITY_GATE_FAIL_ON_PROTECTED:-${CFG_FAIL_ON_PROTECTED:-}}",
            "awk ",
            "sha256sum -c -",
            "tar -xzof",
            "--connect-timeout 10 --max-time 60",
            "-o \"$sums_file\" -- \"$sums_url\"",
            "-o \"$archive_file\" -- \"$archive_url\"",
            "--proto '=https' --proto-redir '=https' --tlsv1.2",
            "--proto '=http,https' --proto-redir '=http,https'",
        ] {
            assert!(pg_run.contains(required), "{forge:?}: missing '{required}'");
        }

        assert_ci_security_job(forge, &doc, &rendered)?;

        let agg = doc
            .get("jobs")
            .and_then(|j| j.get("ci-gate"))
            .ok_or("missing jobs.ci-gate")?;
        assert_eq!(agg.get("if").and_then(YamlNode::as_str), Some("always()"));

        let fallback_rendered = render_ci_workflow(forge, "0.2.0", true);
        let fallback_doc = parse_yaml_bounded(&fallback_rendered)?;
        assert!(
            fallback_doc
                .get("jobs")
                .and_then(|j| j.get("ci-gate"))
                .is_none()
        );
        let fb_agg = fallback_doc
            .get("jobs")
            .and_then(|j| j.get("quality-gate"))
            .ok_or("fallback must rename aggregator key to quality-gate")?;
        assert_eq!(
            fb_agg.get("name").and_then(YamlNode::as_str),
            Some("quality-gate")
        );
        assert_eq!(
            fb_agg.get("if").and_then(YamlNode::as_str),
            Some("always()")
        );
    }
    Ok(())
}

#[test]
fn managed_marker_crlf_paths_and_external_ci_gate_detection_work() -> TestResult {
    assert!(is_managed_ci_workflow(
        "# managed-by: quality-guard\nname: X\n"
    ));
    assert!(is_managed_ci_workflow(
        "# managed-by: quality-guard\r\nname: X\r\n"
    ));
    assert!(!is_managed_ci_workflow("# custom workflow\r\nname: X\r\n"));
    assert!(!is_managed_ci_workflow(
        "name: X\n# managed-by: quality-guard\n"
    ));

    assert_eq!(
        ci_workflow_rel_path(Forge::Github),
        ".github/workflows/quality-gate.yml"
    );
    assert_eq!(
        ci_workflow_rel_path(Forge::Forgejo),
        ".forgejo/workflows/quality-gate.yml"
    );
    assert_eq!(
        ci_workflow_rel_path(Forge::Gitverse),
        ".gitverse/workflows/quality-gate.yml"
    );

    let tmp = TempDir::new("ci-ext-gate")?;
    let repo = tmp.path().join("repo");
    init_git_repo(&repo)?;
    assert!(!has_external_ci_gate(&repo, Forge::Github)?);

    write_file(
        &repo.join(".github/workflows/Quality-Gate.YML"),
        "name: QG\non: [push]\njobs:\n  ci-gate:\n    runs-on: ubuntu-latest\n",
    )?;
    assert!(!has_external_ci_gate(&repo, Forge::Github)?);

    write_file(
        &repo.join(".github/workflows/ci.yaml"),
        "name: CI\non: [push]\njobs:\n  ci-gate:\n    runs-on: ubuntu-latest\n",
    )?;
    assert!(has_external_ci_gate(&repo, Forge::Github)?);

    let repo2 = tmp.path().join("repo2");
    init_git_repo(&repo2)?;
    write_file(
        &repo2.join(".forgejo/workflows/main.yml"),
        "name: Main\non: [push]\njobs:\n  final-check:\n    name: ci-gate\n    runs-on: ubuntu-latest\n",
    )?;
    assert!(has_external_ci_gate(&repo2, Forge::Forgejo)?);
    Ok(())
}

fn run_pg_exit_code(
    repo: &Path,
    script: &str,
    envs: &[(&str, &str)],
) -> Result<Option<i32>, Box<dyn std::error::Error>> {
    Ok(run_policy_guard_script(repo, script, envs)?.status.code())
}

#[test]
fn policy_guard_e2e_single_commit_root_and_brownfield_import() -> TestResult {
    let script = extract_policy_guard_run_script(Forge::Github)?;
    let tmp = TempDir::new("pg-e2e-root")?;

    // 1. Clean 1-commit root repo
    let root_repo = tmp.path().join("root-only");
    init_git_repo(&root_repo)?;
    write_file(&root_repo.join(".quality-gate.json"), &minimal_qg_config())?;
    write_file(&root_repo.join("src/lib.rs"), "pub fn ok() -> i32 { 1 }\n")?;
    run_git(&root_repo, &["add", "-A"])?;
    run_git(&root_repo, &["commit", "-q", "-m", "feat: clean initial"])?;
    let head1 = run_git(&root_repo, &["rev-parse", "HEAD"])?;
    assert_eq!(
        run_pg_exit_code(
            &root_repo,
            &script,
            &[
                ("EVENT_NAME", "push"),
                ("PUSH_BEFORE_SHA", ZERO_SHA),
                ("PUSH_AFTER_SHA", &head1),
                ("PUSH_REF", "refs/heads/main"),
                ("DEFAULT_BRANCH", "main"),
            ],
        )?,
        Some(0)
    );

    // 2. 1-commit root with [ci skip] fails via check-commit-msg
    let root_bad_msg = tmp.path().join("root-bad-msg");
    init_git_repo(&root_bad_msg)?;
    write_file(&root_bad_msg.join("README.md"), "hi\n")?;
    run_git(&root_bad_msg, &["add", "-A"])?;
    run_git(&root_bad_msg, &["commit", "-q", "-m", "chore: [ci skip]"])?;
    let head_bad = run_git(&root_bad_msg, &["rev-parse", "HEAD"])?;
    assert_eq!(
        run_pg_exit_code(
            &root_bad_msg,
            &script,
            &[
                ("EVENT_NAME", "push"),
                ("PUSH_BEFORE_SHA", ZERO_SHA),
                ("PUSH_AFTER_SHA", &head_bad),
                ("PUSH_REF", "refs/heads/main"),
                ("DEFAULT_BRANCH", "main"),
            ],
        )?,
        Some(1)
    );

    // 3. 1-commit root with bare suppression fails via read-tree + check-diff --staged
    let root_bad_tree = tmp.path().join("root-bad-tree");
    init_git_repo(&root_bad_tree)?;
    write_file(
        &root_bad_tree.join(".quality-gate.json"),
        &minimal_qg_config(),
    )?;
    write_file(&root_bad_tree.join("src/app.py"), "x = 1  # noqa\n")?;
    run_git(&root_bad_tree, &["add", "-A"])?;
    run_git(&root_bad_tree, &["commit", "-q", "-m", "feat: add app"])?;
    let head_tree = run_git(&root_bad_tree, &["rev-parse", "HEAD"])?;
    assert_eq!(
        run_pg_exit_code(
            &root_bad_tree,
            &script,
            &[
                ("EVENT_NAME", "push"),
                ("PUSH_BEFORE_SHA", ZERO_SHA),
                ("PUSH_AFTER_SHA", &head_tree),
                ("PUSH_REF", "refs/heads/main"),
                ("DEFAULT_BRANCH", "main"),
            ],
        )?,
        Some(1)
    );
    Ok(())
}

#[test]
fn policy_guard_e2e_brownfield_import_and_branch_topologies() -> TestResult {
    let script = extract_policy_guard_run_script(Forge::Github)?;
    let tmp = TempDir::new("pg-e2e-branches")?;

    // Multi-commit brownfield import diffs HEAD~1..HEAD
    let brownfield = tmp.path().join("brownfield");
    init_git_repo(&brownfield)?;
    write_file(&brownfield.join(".quality-gate.json"), &minimal_qg_config())?;
    write_file(&brownfield.join("src/legacy.py"), "old = 1  # noqa\n")?;
    run_git(&brownfield, &["add", "-A"])?;
    run_git(&brownfield, &["commit", "-q", "-m", "legacy"])?;
    write_file(&brownfield.join("src/clean.py"), "new_val = 2\n")?;
    run_git(&brownfield, &["add", "-A"])?;
    run_git(&brownfield, &["commit", "-q", "-m", "clean second"])?;
    let bf_head = run_git(&brownfield, &["rev-parse", "HEAD"])?;
    assert_eq!(
        run_pg_exit_code(
            &brownfield,
            &script,
            &[
                ("EVENT_NAME", "push"),
                ("PUSH_BEFORE_SHA", ZERO_SHA),
                ("PUSH_AFTER_SHA", &bf_head),
                ("PUSH_REF", "refs/heads/main"),
                ("DEFAULT_BRANCH", "main"),
            ],
        )?,
        Some(0)
    );

    // Origin + clone topology for PR, merge_group, 0-commit push, rebase/force-with-lease, orphan
    let bare = tmp.path().join("origin.git");
    fs::create_dir_all(&bare)?;
    run_git(&bare, &["init", "--bare", "-q", "-b", "main"])?;
    let work = tmp.path().join("work");
    init_git_repo(&work)?;
    run_git(&work, &["remote", "add", "origin", &bare.to_string_lossy()])?;
    write_file(&work.join(".quality-gate.json"), &minimal_qg_config())?;
    write_file(&work.join("src/app.py"), "a = 1\n")?;
    run_git(&work, &["add", "-A"])?;
    run_git(&work, &["commit", "-q", "-m", "base commit"])?;
    run_git(&work, &["push", "-q", "-u", "origin", "main"])?;
    let main_sha = run_git(&work, &["rev-parse", "HEAD"])?;
    assert_branch_pr_merge_group_and_orphan(&work, &script, &main_sha)
}

fn assert_branch_pr_merge_group_and_orphan(
    work: &Path,
    script: &str,
    main_sha: &str,
) -> TestResult {
    let dead_sha = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
    run_git(work, &["checkout", "-q", "-b", "feat/zero"])?;
    assert_eq!(
        run_pg_exit_code(
            work,
            script,
            &[
                ("EVENT_NAME", "push"),
                ("PUSH_BEFORE_SHA", ZERO_SHA),
                ("PUSH_AFTER_SHA", main_sha),
                ("PUSH_REF", "refs/heads/feat/zero"),
                ("DEFAULT_BRANCH", "main"),
            ],
        )?,
        Some(0)
    );

    write_file(&work.join("src/app.py"), "a = 2\n")?;
    run_git(work, &["add", "-A"])?;
    run_git(work, &["commit", "-q", "-m", "feat: update a"])?;
    let feat_sha = run_git(work, &["rev-parse", "HEAD"])?;
    for (envs, expected) in [
        (
            vec![
                ("EVENT_NAME", "push"),
                ("PUSH_BEFORE_SHA", dead_sha),
                ("PUSH_AFTER_SHA", feat_sha.as_str()),
                ("PUSH_REF", "refs/heads/feat/zero"),
                ("DEFAULT_BRANCH", "main"),
            ],
            Some(0),
        ),
        (
            vec![
                ("EVENT_NAME", "pull_request"),
                ("PR_BASE_REF", "main"),
                ("PR_BASE_SHA", dead_sha),
            ],
            Some(0),
        ),
        (
            vec![
                ("EVENT_NAME", "merge_group"),
                ("MERGE_GROUP_BASE_SHA", main_sha),
            ],
            Some(0),
        ),
        (
            vec![
                ("EVENT_NAME", "merge_group"),
                ("MERGE_GROUP_BASE_SHA", dead_sha),
            ],
            Some(1),
        ),
    ] {
        assert_eq!(run_pg_exit_code(work, script, &envs)?, expected);
    }

    run_git(work, &["checkout", "-q", "--orphan", "orphan-branch"])?;
    run_git(work, &["rm", "-rf", "-q", "."])?;
    write_file(&work.join("README.md"), "orphan\n")?;
    run_git(work, &["add", "-A"])?;
    run_git(work, &["commit", "-q", "-m", "orphan commit"])?;
    let orphan_sha = run_git(work, &["rev-parse", "HEAD"])?;
    assert_eq!(
        run_pg_exit_code(
            work,
            script,
            &[
                ("EVENT_NAME", "push"),
                ("PUSH_BEFORE_SHA", ZERO_SHA),
                ("PUSH_AFTER_SHA", &orphan_sha),
                ("PUSH_REF", "refs/heads/orphan-branch"),
                ("DEFAULT_BRANCH", "main"),
            ],
        )?,
        Some(1)
    );
    Ok(())
}

#[test]
fn policy_guard_e2e_exit_codes_0_2_3_step_summary_and_fail_on_protected() -> TestResult {
    let script = extract_policy_guard_run_script(Forge::Github)?;
    let tmp = TempDir::new("pg-e2e-codes")?;
    let repo = tmp.path().join("repo");
    init_git_repo(&repo)?;
    write_file(&repo.join(".quality-gate.json"), &minimal_qg_config())?;
    write_file(&repo.join("src/app.py"), "x = 1\n")?;
    run_git(&repo, &["add", "-A"])?;
    run_git(&repo, &["commit", "-q", "-m", "base"])?;
    let base_sha = run_git(&repo, &["rev-parse", "HEAD"])?;

    // Code 2: Class A violation -> exit 1 + 4-space indented Step Summary without backticks
    write_file(&repo.join("src/app.py"), "x = 2  # noqa\n")?;
    run_git(&repo, &["add", "-A"])?;
    run_git(&repo, &["commit", "-q", "-m", "add bare noqa"])?;
    let summary_2 = tmp.path().join("summary-2.md");
    assert_eq!(
        run_pg_exit_code(
            &repo,
            &script,
            &[
                ("EVENT_NAME", "pull_request"),
                ("PR_BASE_SHA", &base_sha),
                ("GITHUB_STEP_SUMMARY", &summary_2.to_string_lossy()),
            ],
        )?,
        Some(1)
    );
    let sum2_text = fs::read_to_string(&summary_2)?;
    assert!(sum2_text.lines().any(|l| l.starts_with("    ")));
    assert!(!sum2_text.contains("```"));

    // Code 3: protected config change (clippy.toml)
    run_git(&repo, &["reset", "--hard", "-q", &base_sha])?;
    write_file(
        &repo.join("clippy.toml"),
        "cognitive-complexity-threshold = 20\n",
    )?;
    run_git(&repo, &["add", "-A"])?;
    run_git(&repo, &["commit", "-q", "-m", "add clippy.toml"])?;

    let summary_3 = tmp.path().join("summary-3.md");
    let out_3_off = run_policy_guard_script(
        &repo,
        &script,
        &[
            ("EVENT_NAME", "pull_request"),
            ("PR_BASE_SHA", &base_sha),
            ("GITHUB_STEP_SUMMARY", &summary_3.to_string_lossy()),
        ],
    )?;
    assert_eq!(out_3_off.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&out_3_off.stdout)
            .matches("::warning")
            .count(),
        1
    );
    assert!(
        fs::read_to_string(&summary_3)?
            .lines()
            .any(|l| l.starts_with("    "))
    );
    for extra in [
        [
            ("QUALITY_GATE_FAIL_ON_PROTECTED", "1"),
            ("CFG_FAIL_ON_PROTECTED", ""),
        ],
        [
            ("QUALITY_GATE_FAIL_ON_PROTECTED", ""),
            ("CFG_FAIL_ON_PROTECTED", "true"),
        ],
    ] {
        let envs = [
            ("EVENT_NAME", "pull_request"),
            ("PR_BASE_SHA", base_sha.as_str()),
            extra[0],
            extra[1],
        ];
        assert_eq!(run_pg_exit_code(&repo, &script, &envs)?, Some(1));
    }
    Ok(())
}

#[test]
fn optional_actionlint_and_zizmor_pass_on_all_rendered_templates_when_installed() -> TestResult {
    let tmp = TempDir::new("ci-linters")?;
    let wf_dir = tmp.path().join(".github/workflows");
    fs::create_dir_all(&wf_dir)?;

    let mut files: Vec<PathBuf> = Vec::new();
    for (forge, name) in [
        (Forge::Github, "github-quality-gate.yml"),
        (Forge::Forgejo, "forgejo-quality-gate.yml"),
        (Forge::Gitverse, "gitverse-quality-gate.yml"),
    ] {
        let p = wf_dir.join(name);
        fs::write(&p, render_ci_workflow(forge, "0.2.0", false))?;
        files.push(p);
    }
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for wf in [
        ".github/workflows/ci.yml",
        ".github/workflows/policy-guard.yml",
        ".github/workflows/release.yml",
    ] {
        let p = repo_root.join(wf);
        assert!(p.is_file(), "missing workflow file: {}", p.display());
        files.push(p);
    }

    if let Ok(out) = Command::new("actionlint").args(&files).output() {
        assert!(
            out.status.success(),
            "actionlint failed: stdout={}, stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    if let Ok(out) = Command::new("zizmor")
        .arg("--offline")
        .args(&files)
        .output()
    {
        assert!(
            out.status.success(),
            "zizmor --offline failed: stdout={}, stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(())
}

fn extract_ci_security_run_script(forge: Forge) -> Result<String, Box<dyn std::error::Error>> {
    let rendered = render_ci_workflow(forge, env!("CARGO_PKG_VERSION"), false);
    let doc = parse_yaml_bounded(&rendered)?;
    let job = doc
        .get("jobs")
        .and_then(|j| j.get("ci-security"))
        .ok_or("missing jobs.ci-security")?;
    let steps = job
        .get("steps")
        .and_then(YamlNode::as_seq)
        .ok_or("missing steps")?;
    let run = steps
        .iter()
        .find_map(|s| s.get("run").and_then(YamlNode::as_str))
        .ok_or("missing run step in ci-security")?;
    Ok(run.to_owned())
}

#[cfg(unix)]
fn write_executable(path: &Path, content: &str) -> TestResult {
    use std::os::unix::fs::PermissionsExt as _;
    write_file(path, content)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

#[test]
fn policy_guard_e2e_tag_spoofing_force_push_shallow_and_runner_env_override() -> TestResult {
    let script = extract_policy_guard_run_script(Forge::Github)?;
    let tmp = TempDir::new("pg-e2e-reg")?;
    let bare = tmp.path().join("origin.git");
    fs::create_dir_all(&bare)?;
    run_git(&bare, &["init", "--bare", "-q", "-b", "main"])?;

    let work = tmp.path().join("work");
    init_git_repo(&work)?;
    run_git(&work, &["remote", "add", "origin", &bare.to_string_lossy()])?;
    write_file(&work.join(".quality-gate.json"), &minimal_qg_config())?;
    write_file(&work.join("src/app.py"), "x = 1\n")?;
    run_git(&work, &["add", "-A"])?;
    run_git(&work, &["commit", "-q", "-m", "base"])?;
    run_git(&work, &["push", "-q", "-u", "origin", "main"])?;
    let main_sha = run_git(&work, &["rev-parse", "HEAD"])?;

    // F1 regression: tag `origin/main` pointing at HEAD must NOT bypass refs/remotes/origin/main
    run_git(&work, &["checkout", "-q", "-b", "feat/spoof"])?;
    write_file(&work.join("src/app.py"), "x = 2  # noqa\n")?;
    run_git(&work, &["add", "-A"])?;
    run_git(&work, &["commit", "-q", "-m", "feat: add noqa"])?;
    run_git(&work, &["tag", "origin/main", "HEAD"])?;
    let spoof_sha = run_git(&work, &["rev-parse", "HEAD"])?;
    assert_eq!(
        run_pg_exit_code(
            &work,
            &script,
            &[
                ("EVENT_NAME", "push"),
                ("PUSH_BEFORE_SHA", ZERO_SHA),
                ("PUSH_AFTER_SHA", &spoof_sha),
                ("PUSH_REF", "refs/heads/feat/spoof"),
                ("DEFAULT_BRANCH", "main"),
            ],
        )?,
        Some(1),
        "tag origin/main on HEAD must not hide violations from refs/remotes/origin/main"
    );

    // Unreachable PUSH_BEFORE_SHA on default_branch fails closed
    assert_eq!(
        run_pg_exit_code(
            &work,
            &script,
            &[
                ("EVENT_NAME", "push"),
                (
                    "PUSH_BEFORE_SHA",
                    "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
                ),
                ("PUSH_AFTER_SHA", &spoof_sha),
                ("PUSH_REF", "refs/heads/main"),
                ("DEFAULT_BRANCH", "main"),
            ],
        )?,
        Some(1)
    );
    assert_shallow_and_runner_env_override(tmp.path(), &bare, &work, &script, &main_sha)
}

fn assert_shallow_and_runner_env_override(
    tmp_root: &Path,
    bare: &Path,
    work: &Path,
    script: &str,
    main_sha: &str,
) -> TestResult {
    let shallow = tmp_root.join("shallow");
    let bare_url = format!("file://{}", bare.display());
    run_git(
        tmp_root,
        &[
            "clone",
            "--depth",
            "1",
            "-q",
            &bare_url,
            &shallow.to_string_lossy(),
        ],
    )?;
    assert_eq!(
        run_pg_exit_code(
            &shallow,
            script,
            &[
                ("EVENT_NAME", "push"),
                ("PUSH_BEFORE_SHA", ZERO_SHA),
                ("PUSH_AFTER_SHA", main_sha),
                ("PUSH_REF", "refs/heads/main"),
                ("DEFAULT_BRANCH", "main"),
            ],
        )?,
        Some(1)
    );

    run_git(work, &["checkout", "-q", "main"])?;
    write_file(
        &work.join("clippy.toml"),
        "cognitive-complexity-threshold = 20\n",
    )?;
    run_git(work, &["add", "-A"])?;
    run_git(work, &["commit", "-q", "-m", "add clippy"])?;
    assert_eq!(
        run_pg_exit_code(
            work,
            script,
            &[
                ("EVENT_NAME", "pull_request"),
                ("PR_BASE_SHA", main_sha),
                ("QUALITY_GATE_FAIL_ON_PROTECTED", "0"),
                ("CFG_FAIL_ON_PROTECTED", "true"),
            ],
        )?,
        Some(0)
    );
    Ok(())
}

#[cfg(unix)]
fn build_stub_release_fixture(
    fixture_dir: &Path,
    archive_name: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let stage = fixture_dir.join("stage");
    fs::create_dir_all(&stage)?;
    write_executable(
        &stage.join("quality-guard"),
        "#!/bin/sh\nif [ \"${1:-}\" = \"--version\" ]; then printf 'quality-guard 99.99.99\\n'; exit 0; fi\nexit 0\n",
    )?;
    let archive_path = fixture_dir.join(archive_name);
    let tar_out = Command::new("tar")
        .args(["-C", &stage.to_string_lossy(), "-czf"])
        .arg(&archive_path)
        .arg("quality-guard")
        .output()?;
    assert!(tar_out.status.success(), "tar failed");
    let sha_out = Command::new("sha256sum").arg(&archive_path).output()?;
    assert!(sha_out.status.success(), "sha256sum failed");
    let sha = String::from_utf8(sha_out.stdout)?
        .split_whitespace()
        .next()
        .ok_or("missing sha")?
        .to_owned();
    Ok(sha)
}

#[cfg(unix)]
fn run_dl_case(
    repo: &Path,
    script: &str,
    test_path: &str,
    mirror_url: &str,
    base_sha: &str,
) -> Result<Option<i32>, Box<dyn std::error::Error>> {
    run_pg_exit_code(
        repo,
        script,
        &[
            ("PATH", test_path),
            ("QUALITY_GUARD_VERSION", "99.99.99"),
            ("QUALITY_GUARD_MIRROR_URL", mirror_url),
            ("EVENT_NAME", "pull_request"),
            ("PR_BASE_SHA", base_sha),
        ],
    )
}

#[cfg(unix)]
#[test]
fn policy_guard_e2e_sha256sums_crlf_star_dups_bad_hex_and_mirror_validation() -> TestResult {
    let script = extract_policy_guard_run_script(Forge::Github)?;
    let tmp = TempDir::new("pg-e2e-dl")?;
    let repo = tmp.path().join("repo");
    init_git_repo(&repo)?;
    write_file(&repo.join("README.md"), "a\n")?;
    run_git(&repo, &["add", "-A"])?;
    run_git(&repo, &["commit", "-q", "-m", "base"])?;
    let base_sha = run_git(&repo, &["rev-parse", "HEAD"])?;

    let arch_out = Command::new("uname").arg("-m").output()?;
    let target = match String::from_utf8(arch_out.stdout)?.trim() {
        "x86_64" | "amd64" => "x86_64-unknown-linux-musl",
        "aarch64" | "arm64" => "aarch64-unknown-linux-musl",
        _ => return Ok(()),
    };
    let archive_name = format!("quality-guard-{target}.tar.gz");
    let fixture_dir = tmp.path().join("mirror");
    let sha = build_stub_release_fixture(&fixture_dir, &archive_name)?;

    let stub_bin = tmp.path().join("stub-bin");
    let url_log = tmp.path().join("curl-urls.log");
    write_executable(
        &stub_bin.join("curl"),
        &format!(
            "#!/bin/sh\nout=\"\"; url=\"\"\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in -o) out=\"$2\"; shift 2 ;; *) url=\"$1\"; shift ;; esac\ndone\nprintf '%s\\n' \"$url\" >> '{}'\nname=\"${{url##*/}}\"\ncp \"{}/${{name}}\" \"$out\"\n",
            url_log.display(),
            fixture_dir.display()
        ),
    )?;
    let base_path = std::env::var("PATH").unwrap_or_default();
    let test_path = format!("{}:{base_path}", stub_bin.display());

    write_file(
        &fixture_dir.join("SHA256SUMS"),
        &format!("{sha} *{archive_name}\r\n"),
    )?;
    assert_eq!(
        run_dl_case(
            &repo,
            &script,
            &test_path,
            "https://mirror.example/releases/",
            &base_sha
        )?,
        Some(0)
    );

    let truncated = &sha[..63];
    for bad_sums in [
        format!("{sha}  {archive_name}\n{sha}  {archive_name}\n"),
        format!("{truncated}  {archive_name}\n"),
    ] {
        write_file(&fixture_dir.join("SHA256SUMS"), &bad_sums)?;
        assert_eq!(
            run_dl_case(
                &repo,
                &script,
                &test_path,
                "https://mirror.example/releases",
                &base_sha
            )?,
            Some(1)
        );
    }

    write_file(
        &fixture_dir.join("SHA256SUMS"),
        &format!("{sha}  {archive_name}\n"),
    )?;
    assert_mirror_url_validation(&repo, &test_path, &base_sha, &url_log, &archive_name)
}

#[cfg(unix)]
fn assert_mirror_url_validation(
    repo: &Path,
    test_path: &str,
    base_sha: &str,
    url_log: &Path,
    archive_name: &str,
) -> TestResult {
    let expected_prefix = "https://mirror.example/releases/download/v99.99.99/";
    for forge in all_forges() {
        let script = extract_policy_guard_run_script(forge)?;
        for bad_url in [
            "https://mirror.example/releases?token=x",
            "https://mirror.example/releases#frag",
            "https://user:pass@mirror.example/releases",
            "https://mirror.example/bad path",
            "https://:8080/releases",
            r"https://mirror.example\releases",
        ] {
            assert_eq!(
                run_dl_case(repo, &script, test_path, bad_url, base_sha)?,
                Some(1),
                "{forge:?}: bad mirror URL must be rejected: {bad_url}"
            );
        }

        // F1 / F13: trailing slashes before `/download` (e.g. `releases///download/`) must normalize cleanly
        fs::write(url_log, "")?;
        assert_eq!(
            run_dl_case(
                repo,
                &script,
                test_path,
                "https://mirror.example/releases///download/",
                base_sha
            )?,
            Some(0),
            "{forge:?}: normalized mirror URL should succeed"
        );
        let urls: Vec<String> = fs::read_to_string(url_log)?
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(
            urls,
            vec![
                format!("{expected_prefix}SHA256SUMS"),
                format!("{expected_prefix}{archive_name}"),
            ],
            "{forge:?}: unexpected normalized download URLs"
        );
    }
    Ok(())
}

#[cfg(unix)]
fn assert_forgejo_missing_linters(
    repo: &Path,
    script: &str,
    main_sha: &str,
    tmp: &Path,
) -> TestResult {
    let empty_bin = tmp.join("no-linters");
    fs::create_dir_all(&empty_bin)?;
    let sys_path = format!("{}:/usr/bin:/bin", empty_bin.display());
    let has_host_linters = Command::new("sh")
        .args([
            "-c",
            "command -v actionlint >/dev/null && command -v zizmor >/dev/null && command -v gitleaks >/dev/null",
        ])
        .env("PATH", &sys_path)
        .status()?
        .success();
    if !has_host_linters {
        assert_eq!(
            run_pg_exit_code(
                repo,
                script,
                &[
                    ("PATH", &sys_path),
                    ("EVENT_NAME", "pull_request"),
                    ("PR_BASE_SHA", main_sha),
                ],
            )?,
            Some(0)
        );
        assert_eq!(
            run_pg_exit_code(
                repo,
                script,
                &[
                    ("PATH", &sys_path),
                    ("EVENT_NAME", "pull_request"),
                    ("PR_BASE_SHA", main_sha),
                    ("QUALITY_GATE_REQUIRE_CI_SECURITY", "1"),
                ],
            )?,
            Some(1)
        );
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn forgejo_ci_security_e2e_offline_linters_require_flag_and_orphan_rejection() -> TestResult {
    let script = extract_ci_security_run_script(Forge::Forgejo)?;
    let tmp = TempDir::new("fj-ci-sec")?;
    let bare = tmp.path().join("origin.git");
    fs::create_dir_all(&bare)?;
    run_git(&bare, &["init", "--bare", "-q", "-b", "main"])?;

    let repo = tmp.path().join("repo");
    init_git_repo(&repo)?;
    run_git(&repo, &["remote", "add", "origin", &bare.to_string_lossy()])?;
    write_file(
        &repo.join(".forgejo/workflows/quality-gate.yml"),
        &render_ci_workflow(Forge::Forgejo, "0.2.0", false),
    )?;
    run_git(&repo, &["add", "-A"])?;
    run_git(&repo, &["commit", "-q", "-m", "base"])?;
    run_git(&repo, &["push", "-q", "-u", "origin", "main"])?;
    let main_sha = run_git(&repo, &["rev-parse", "HEAD"])?;

    assert_forgejo_missing_linters(&repo, &script, &main_sha, tmp.path())?;

    // 2. Stub linters: verifies explicit `.yml` paths (no literal `*.yaml`), tag-spoof-safe ref, and orphan rejection
    let log_file = tmp.path().join("linters.log");
    let stub_bin = tmp.path().join("stub-linters");
    for tool in ["actionlint", "zizmor", "gitleaks"] {
        write_executable(
            &stub_bin.join(tool),
            &format!(
                "#!/bin/sh\nprintf '%s:%s\\n' '{tool}' \"$*\" >> '{}'\nexit 0\n",
                log_file.display()
            ),
        )?;
    }
    let stub_path = format!("{}:/usr/bin:/bin", stub_bin.display());
    run_git(&repo, &["checkout", "-q", "-b", "feat/check"])?;
    write_file(&repo.join("README.md"), "change\n")?;
    run_git(&repo, &["add", "-A"])?;
    run_git(&repo, &["commit", "-q", "-m", "feat: change"])?;
    run_git(&repo, &["tag", "origin/main", "HEAD"])?;
    let feat_sha = run_git(&repo, &["rev-parse", "HEAD"])?;
    assert_eq!(
        run_pg_exit_code(
            &repo,
            &script,
            &[
                ("PATH", &stub_path),
                ("EVENT_NAME", "push"),
                ("PUSH_BEFORE_SHA", ZERO_SHA),
                ("PUSH_AFTER_SHA", &feat_sha),
                ("PUSH_REF", "refs/heads/feat/check"),
                ("DEFAULT_BRANCH", "main"),
            ],
        )?,
        Some(0)
    );
    let log_text = fs::read_to_string(&log_file)?;
    assert!(log_text.contains("actionlint:.forgejo/workflows/quality-gate.yml"));
    assert!(log_text.contains("zizmor:--offline .forgejo/workflows/quality-gate.yml"));
    assert!(!log_text.contains("*.yaml"));
    assert!(log_text.contains("--log-opts=refs/remotes/origin/main..HEAD"));

    // 3. F3: Orphan branch rejected in ci-security
    run_git(&repo, &["checkout", "-q", "--orphan", "orphan-sec"])?;
    run_git(&repo, &["rm", "-rf", "-q", "."])?;
    write_file(&repo.join("README.md"), "orphan\n")?;
    run_git(&repo, &["add", "-A"])?;
    run_git(&repo, &["commit", "-q", "-m", "orphan"])?;
    let orphan_sha = run_git(&repo, &["rev-parse", "HEAD"])?;
    assert_eq!(
        run_pg_exit_code(
            &repo,
            &script,
            &[
                ("PATH", &stub_path),
                ("EVENT_NAME", "push"),
                ("PUSH_BEFORE_SHA", ZERO_SHA),
                ("PUSH_AFTER_SHA", &orphan_sha),
                ("PUSH_REF", "refs/heads/orphan-sec"),
                ("DEFAULT_BRANCH", "main"),
            ],
        )?,
        Some(1)
    );
    Ok(())
}

fn read_repo_workflow(rel_path: &str) -> Result<(String, YamlNode), Box<dyn std::error::Error>> {
    let full = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel_path);
    let raw =
        fs::read_to_string(&full).map_err(|e| format!("failed to read {}: {e}", full.display()))?;
    let doc = parse_yaml_bounded(&raw)?;
    Ok((raw, doc))
}

fn extract_job_run_script(
    doc: &YamlNode,
    job_name: &str,
    step_substr: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let job = doc
        .get("jobs")
        .and_then(|j| j.get(job_name))
        .ok_or_else(|| format!("missing job '{job_name}'"))?;
    let step = find_step(job, step_substr)
        .ok_or_else(|| format!("missing step '{step_substr}' in job '{job_name}'"))?;
    let run = step
        .get("run")
        .and_then(YamlNode::as_str)
        .ok_or_else(|| format!("missing run: in step '{step_substr}'"))?;
    Ok(run.to_owned())
}

fn assert_policy_guard_steps(job: &YamlNode) -> TestResult {
    let steps = job
        .get("steps")
        .and_then(YamlNode::as_seq)
        .ok_or("missing steps")?;
    for step in steps {
        let step_if = step
            .get("if")
            .and_then(YamlNode::as_str)
            .ok_or("policy-guard step missing if:")?;
        assert!(step_if.contains(ZERO_SHA) && step_if.contains("refs/tags/"));
        if let Some(uses) = step.get("uses").and_then(YamlNode::as_str) {
            assert_eq!(uses, CHECKOUT_SHA);
            let with = step.get("with").ok_or("checkout missing with:")?;
            assert_eq!(with.get("fetch-depth"), Some(&YamlNode::Int(0)));
            assert_eq!(
                with.get("persist-credentials"),
                Some(&YamlNode::Bool(false))
            );
        }
        if let Some(run) = step.get("run").and_then(YamlNode::as_str) {
            assert!(!run.contains("${{"));
            let syntax = Command::new("sh").args(["-n", "-c", run]).output()?;
            assert!(
                syntax.status.success(),
                "policy-guard.yml sh -n failed: {}",
                String::from_utf8_lossy(&syntax.stderr)
            );
        }
    }
    Ok(())
}

#[test]
fn repo_policy_guard_workflow_satisfies_structural_and_security_invariants() -> TestResult {
    let (_raw, doc) = read_repo_workflow(".github/workflows/policy-guard.yml")?;
    assert_eq!(
        doc.get("name").and_then(YamlNode::as_str),
        Some("Policy Guard")
    );
    assert_eq!(
        doc.get("permissions").and_then(YamlNode::as_map),
        Some(&[][..])
    );

    let on = doc.get("on").ok_or("missing on:")?;
    assert!(on.get("pull_request").is_some());
    assert!(on.get("merge_group").is_some());
    assert!(on.get("push").is_some());
    let ver_input = on
        .get("workflow_call")
        .and_then(|w| w.get("inputs"))
        .and_then(|i| i.get("version"))
        .ok_or("missing workflow_call.inputs.version")?;
    assert_eq!(
        ver_input.get("type").and_then(YamlNode::as_str),
        Some("string")
    );
    assert_eq!(ver_input.get("required"), Some(&YamlNode::Bool(false)));
    assert_eq!(
        ver_input.get("default").and_then(YamlNode::as_str),
        Some("")
    );

    let job = doc
        .get("jobs")
        .and_then(|j| j.get("policy-guard"))
        .ok_or("missing jobs.policy-guard")?;
    assert_eq!(
        job.get("if").and_then(YamlNode::as_str),
        Some(
            "!endsWith(github.repository, '/agent-quality-gate') || github.workflow != 'Policy Guard'"
        )
    );
    assert_eq!(
        job.get("permissions")
            .and_then(|p| p.get("contents"))
            .and_then(YamlNode::as_str),
        Some("read")
    );
    assert_policy_guard_steps(job)?;

    let run = extract_job_run_script(&doc, "policy-guard", "policy-guard")?;
    for required in [
        "INPUT_VERSION",
        "/latest/download/VERSION",
        "sha256sum -c -",
        "tar -xzof",
        "--proto '=https' --proto-redir '=https' --tlsv1.2",
        "GITHUB_STEP_SUMMARY",
    ] {
        assert!(
            run.contains(required),
            "policy-guard.yml missing {required}"
        );
    }
    Ok(())
}

#[cfg(unix)]
fn run_policy_guard_wf_version(
    repo: &Path,
    script: &str,
    test_path: &str,
    input_ver: &str,
    mirror_url: &str,
    base_sha: &str,
) -> Result<Option<i32>, Box<dyn std::error::Error>> {
    run_pg_exit_code(
        repo,
        script,
        &[
            ("PATH", test_path),
            ("INPUT_VERSION", input_ver),
            ("QUALITY_GUARD_MIRROR_URL", mirror_url),
            ("EVENT_NAME", "pull_request"),
            ("PR_BASE_SHA", base_sha),
        ],
    )
}

#[cfg(unix)]
#[test]
fn repo_policy_guard_workflow_e2e_version_resolution() -> TestResult {
    let (_raw, doc) = read_repo_workflow(".github/workflows/policy-guard.yml")?;
    let script = extract_job_run_script(&doc, "policy-guard", "policy-guard")?;
    let tmp = TempDir::new("pg-wf-ver")?;
    let repo = tmp.path().join("repo");
    init_git_repo(&repo)?;
    write_file(&repo.join("README.md"), "a\n")?;
    run_git(&repo, &["add", "-A"])?;
    run_git(&repo, &["commit", "-q", "-m", "base"])?;
    let base_sha = run_git(&repo, &["rev-parse", "HEAD"])?;

    let arch_out = Command::new("uname").arg("-m").output()?;
    let target = match String::from_utf8(arch_out.stdout)?.trim() {
        "x86_64" | "amd64" => "x86_64-unknown-linux-musl",
        "aarch64" | "arm64" => "aarch64-unknown-linux-musl",
        _ => return Ok(()),
    };
    let archive_name = format!("quality-guard-{target}.tar.gz");
    let fixture_dir = tmp.path().join("mirror");
    let sha = build_stub_release_fixture(&fixture_dir, &archive_name)?;
    write_file(
        &fixture_dir.join("SHA256SUMS"),
        &format!("{sha}  {archive_name}\n"),
    )?;
    write_file(&fixture_dir.join("VERSION"), "99.99.99\n")?;

    let stub_bin = tmp.path().join("stub-bin");
    let url_log = tmp.path().join("urls.log");
    write_executable(
        &stub_bin.join("curl"),
        &format!(
            "#!/bin/sh\nout=\"\"; url=\"\"\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in -o) out=\"$2\"; shift 2 ;; *) url=\"$1\"; shift ;; esac\ndone\nprintf '%s\\n' \"$url\" >> '{}'\nname=\"${{url##*/}}\"\ncp \"{}/${{name}}\" \"$out\"\n",
            url_log.display(),
            fixture_dir.display()
        ),
    )?;
    let base_path = std::env::var("PATH").unwrap_or_default();
    let test_path = format!("{}:{base_path}", stub_bin.display());
    let mirror = "https://mirror.example/releases";

    for input_ver in ["v99.99.99", "99.99.99"] {
        assert_eq!(
            run_policy_guard_wf_version(&repo, &script, &test_path, input_ver, mirror, &base_sha)?,
            Some(0)
        );
    }
    for bad_ver in ["0.2.0-rc1", "vv0.2.0", "0.2", "../evil"] {
        assert_eq!(
            run_policy_guard_wf_version(&repo, &script, &test_path, bad_ver, mirror, &base_sha)?,
            Some(1)
        );
    }

    fs::write(&url_log, "")?;
    assert_eq!(
        run_policy_guard_wf_version(
            &repo,
            &script,
            &test_path,
            "",
            "https://mirror.example/releases/",
            &base_sha
        )?,
        Some(0)
    );
    assert!(
        fs::read_to_string(&url_log)?
            .contains("https://mirror.example/releases/latest/download/VERSION")
    );

    write_file(&fixture_dir.join("VERSION"), "99.99.99-rc1\n")?;
    assert_eq!(
        run_policy_guard_wf_version(&repo, &script, &test_path, "", mirror, &base_sha)?,
        Some(1)
    );
    Ok(())
}

#[test]
fn repo_release_workflow_satisfies_structural_and_security_invariants() -> TestResult {
    let (raw, doc) = read_repo_workflow(".github/workflows/release.yml")?;
    assert_eq!(doc.get("name").and_then(YamlNode::as_str), Some("Release"));
    assert_eq!(
        doc.get("permissions").and_then(YamlNode::as_map),
        Some(&[][..])
    );
    assert!(!raw.contains("rust-cache"));
    assert!(!raw.contains("actions/cache"));

    let tags = doc
        .get("on")
        .and_then(|o| o.get("push"))
        .and_then(|p| p.get("tags"))
        .and_then(YamlNode::as_seq)
        .ok_or("missing on.push.tags")?;
    assert_eq!(tags, &[YamlNode::Str("v[0-9]*.[0-9]*.[0-9]*".to_owned())]);

    let allowed_uses = [
        CHECKOUT_SHA,
        RUST_TOOLCHAIN_SHA,
        UPLOAD_ARTIFACT_SHA,
        DOWNLOAD_ARTIFACT_SHA,
    ];
    let jobs = doc
        .get("jobs")
        .and_then(YamlNode::as_map)
        .ok_or("missing jobs")?;
    for (job_key, job_val) in jobs {
        let key = job_key.as_str().ok_or("non-string job key")?;
        let expected_contents = if key == "publish" { "write" } else { "read" };
        assert_eq!(
            job_val
                .get("permissions")
                .and_then(|p| p.get("contents"))
                .and_then(YamlNode::as_str),
            Some(expected_contents),
            "release.yml job '{key}' must have permissions.contents = {expected_contents}"
        );
        for step in job_val
            .get("steps")
            .and_then(YamlNode::as_seq)
            .ok_or("missing steps")?
        {
            if let Some(uses) = step.get("uses").and_then(YamlNode::as_str) {
                assert!(
                    allowed_uses.contains(&uses),
                    "release.yml/{key}: unapproved uses '{uses}'"
                );
                if uses == CHECKOUT_SHA {
                    assert_eq!(
                        step.get("with").and_then(|w| w.get("persist-credentials")),
                        Some(&YamlNode::Bool(false))
                    );
                }
            }
            if let Some(run) = step.get("run").and_then(YamlNode::as_str) {
                assert!(!run.contains("${{"));
                let syntax = Command::new("sh").args(["-n", "-c", run]).output()?;
                assert!(
                    syntax.status.success(),
                    "release.yml/{key}: sh -n failed: {}",
                    String::from_utf8_lossy(&syntax.stderr)
                );
            }
        }
    }

    assert_release_matrix_and_publish_structure(&doc)
}

fn assert_release_matrix_and_publish_structure(doc: &YamlNode) -> TestResult {
    let build = doc
        .get("jobs")
        .and_then(|j| j.get("build"))
        .ok_or("missing jobs.build")?;
    let strategy = build.get("strategy").ok_or("missing build.strategy")?;
    assert_eq!(strategy.get("fail-fast"), Some(&YamlNode::Bool(true)));
    let include = strategy
        .get("matrix")
        .and_then(|m| m.get("include"))
        .and_then(YamlNode::as_seq)
        .ok_or("missing build.strategy.matrix.include")?;
    let targets: Vec<&str> = include
        .iter()
        .filter_map(|row| row.get("target").and_then(YamlNode::as_str))
        .collect();
    assert_eq!(
        targets,
        vec![
            "x86_64-unknown-linux-musl",
            "aarch64-unknown-linux-musl",
            "aarch64-apple-darwin",
            "x86_64-pc-windows-msvc",
        ]
    );

    let publish = doc
        .get("jobs")
        .and_then(|j| j.get("publish"))
        .ok_or("missing jobs.publish")?;
    let dl_step = publish
        .get("steps")
        .and_then(YamlNode::as_seq)
        .and_then(|s| {
            s.iter()
                .find(|st| st.get("uses").and_then(YamlNode::as_str) == Some(DOWNLOAD_ARTIFACT_SHA))
        })
        .ok_or("publish missing download-artifact step")?;
    let dl_with = dl_step
        .get("with")
        .ok_or("download-artifact missing with")?;
    assert_eq!(
        dl_with.get("path").and_then(YamlNode::as_str),
        Some("dist-artifacts")
    );
    assert_eq!(dl_with.get("merge-multiple"), Some(&YamlNode::Bool(true)));

    let pub_run = extract_job_run_script(doc, "publish", "Publish")?;
    assert_release_publish_run_script(&pub_run)
}

fn assert_release_publish_run_script(pub_run: &str) -> TestResult {
    assert!(
        !pub_run.contains("${{"),
        "publish step must not interpolate GitHub expressions in run:"
    );
    let pub_syntax = Command::new("sh").args(["-n", "-c", pub_run]).output()?;
    assert!(
        pub_syntax.status.success(),
        "publish step must be valid POSIX sh: {}",
        String::from_utf8_lossy(&pub_syntax.stderr)
    );
    for required in [
        "gh release create",
        "--verify-tag",
        "--title",
        "--generate-notes",
        "SHA256SUMS",
        "dist-artifacts",
        "dist-artifacts/quality-guard-assets.tar.gz",
        "skills/setup-quality-gate",
        "plugins/quality-gate",
        "plugins/quality-gate/run-hook.sh",
        "-ne 5",
    ] {
        assert!(
            pub_run.contains(required),
            "publish step missing {required}"
        );
    }
    let sha_block = pub_run
        .split("sha256sum")
        .nth(1)
        .ok_or("publish step missing sha256sum invocation")?;
    assert!(
        sha_block.contains("quality-guard-assets.tar.gz"),
        "sha256sum block must include quality-guard-assets.tar.gz"
    );
    let gh_block = pub_run
        .split("gh release create")
        .nth(1)
        .ok_or("publish step missing gh release create invocation")?;
    assert!(
        gh_block.contains("dist-artifacts/quality-guard-assets.tar.gz"),
        "gh release create must include dist-artifacts/quality-guard-assets.tar.gz"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn repo_release_workflow_e2e_validate_tag() -> TestResult {
    let (_raw, doc) = read_repo_workflow(".github/workflows/release.yml")?;
    let validate_script = extract_job_run_script(&doc, "validate-tag", "Validate")?;
    let tmp = TempDir::new("rel-e2e-tag")?;
    let work = tmp.path().join("repo");
    fs::create_dir_all(&work)?;

    let version = env!("CARGO_PKG_VERSION");
    let next_patch = version
        .rsplit_once('.')
        .and_then(|(prefix, patch)| patch.parse::<u32>().ok().map(|n| (prefix, n)))
        .map(|(prefix, patch)| format!("{prefix}.{}", patch + 1))
        .ok_or("CARGO_PKG_VERSION must be strict X.Y.Z")?;
    write_file(
        &work.join("Cargo.toml"),
        &format!(
            "[package]\nname = \"quality-guard\"\nrust-version = \"1.98\"\nversion = \"{version}\"\n\n[dependencies]\nfoo = {{ version = \"{next_patch}\" }}\n"
        ),
    )?;

    let valid_tag = format!("v{version}");
    let pre_release_tag = format!("v{version}-rc1");
    let next_tag = format!("v{next_patch}");
    for (tag, expected_code) in [
        (valid_tag.as_str(), Some(0)),
        (pre_release_tag.as_str(), Some(1)),
        (next_tag.as_str(), Some(1)),
        ("v1.98", Some(1)),
        (version, Some(1)),
    ] {
        let out = Command::new("bash")
            .args(["-c", &validate_script])
            .current_dir(&work)
            .env("RELEASE_TAG", tag)
            .output()?;
        assert_eq!(
            out.status.code(),
            expected_code,
            "validate-tag for {tag}: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(())
}

#[cfg(unix)]
fn populate_release_publish_fixture(work: &Path) -> TestResult {
    let dist = work.join("dist-artifacts");
    fs::create_dir_all(&dist)?;
    for archive in [
        "quality-guard-x86_64-unknown-linux-musl.tar.gz",
        "quality-guard-aarch64-unknown-linux-musl.tar.gz",
        "quality-guard-aarch64-apple-darwin.tar.gz",
        "quality-guard-x86_64-pc-windows-msvc.tar.gz",
    ] {
        write_file(&dist.join(archive), &format!("dummy-{archive}\n"))?;
    }
    write_file(&work.join("scripts/install.sh"), "#!/bin/sh\necho ok\n")?;
    write_file(
        &work.join("skills/setup-quality-gate/SKILL.md"),
        "---\nname: setup-quality-gate\ndescription: test\n---\n",
    )?;
    write_file(
        &work.join("skills/setup-quality-gate/references/stack-hardening.md"),
        "# Stack Hardening\n",
    )?;
    write_file(
        &work.join("plugins/quality-gate/plugin.json"),
        "{\"name\":\"quality-gate\"}\n",
    )?;
    write_file(
        &work.join("plugins/quality-gate/hooks.json"),
        "{\"hooks\":{}}\n",
    )?;
    write_file(
        &work.join("plugins/quality-gate/rules/AGENTS.md"),
        "# Rules\n",
    )?;
    write_executable(
        &work.join("plugins/quality-gate/run-hook.sh"),
        "#!/bin/sh\nexit 0\n",
    )?;
    write_file(
        &work.join("plugins/quality-gate/skills/setup-quality-gate/SKILL.md"),
        "---\nname: setup-quality-gate\ndescription: test\n---\n",
    )?;
    Ok(())
}

#[cfg(unix)]
fn run_release_publish_script(
    work: &Path,
    pub_script: &str,
    stub_bin: &Path,
) -> Result<Output, Box<dyn std::error::Error>> {
    let base_path = std::env::var("PATH").unwrap_or_default();
    let out = Command::new("sh")
        .args(["-c", pub_script])
        .current_dir(work)
        .env("PATH", format!("{}:{base_path}", stub_bin.display()))
        .env("RELEASE_TAG", format!("v{}", env!("CARGO_PKG_VERSION")))
        .env("GH_TOKEN", "dummy-token")
        .output()?;
    Ok(out)
}

#[cfg(unix)]
fn assert_assets_tarball_clean(tarball: &Path) -> TestResult {
    assert!(tarball.is_file(), "assets tarball must exist");
    let list_out = Command::new("tar")
        .args(["-tzf"])
        .arg(tarball)
        .env("LC_ALL", "C")
        .output()?;
    assert!(
        list_out.status.success(),
        "tar -tzf failed: {}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    let entries: Vec<String> = String::from_utf8(list_out.stdout)?
        .lines()
        .map(str::to_owned)
        .collect();
    assert!(!entries.is_empty(), "assets tarball must not be empty");
    for entry in &entries {
        assert!(
            !entry.starts_with('/') && !entry.contains("..") && !entry.contains("//"),
            "assets tarball entry has invalid path: {entry}"
        );
        assert!(
            entry == "skills/setup-quality-gate"
                || entry.starts_with("skills/setup-quality-gate/")
                || entry == "plugins/quality-gate"
                || entry.starts_with("plugins/quality-gate/"),
            "unexpected assets tarball entry: {entry}"
        );
    }
    assert!(
        entries
            .iter()
            .any(|e| e == "skills/setup-quality-gate/SKILL.md"),
        "assets tarball missing skills/setup-quality-gate/SKILL.md"
    );
    assert!(
        entries
            .iter()
            .any(|e| e == "plugins/quality-gate/run-hook.sh"),
        "assets tarball missing plugins/quality-gate/run-hook.sh"
    );

    let verbose_out = Command::new("tar")
        .args(["-tvzf"])
        .arg(tarball)
        .env("LC_ALL", "C")
        .output()?;
    assert!(verbose_out.status.success());
    let verbose = String::from_utf8(verbose_out.stdout)?;
    for line in verbose.lines() {
        assert!(
            line.starts_with('-') || line.starts_with('d'),
            "assets tarball contains non-regular/non-dir entry: {line}"
        );
        assert!(
            !line.contains(" -> ") && !line.contains(" link to "),
            "assets tarball contains symlink or hardlink: {line}"
        );
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn repo_release_workflow_e2e_publish_sha256sums() -> TestResult {
    let (_raw, doc) = read_repo_workflow(".github/workflows/release.yml")?;
    let pub_script = extract_job_run_script(&doc, "publish", "Publish")?;
    let tmp = TempDir::new("rel-e2e-pub")?;
    let work = tmp.path().join("repo");
    populate_release_publish_fixture(&work)?;
    let dist = work.join("dist-artifacts");

    let gh_log = tmp.path().join("gh.log");
    let stub_bin = tmp.path().join("stub-gh");
    write_executable(
        &stub_bin.join("gh"),
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" > '{}'\n",
            gh_log.display()
        ),
    )?;
    let pub_out = run_release_publish_script(&work, &pub_script, &stub_bin)?;
    assert!(
        pub_out.status.success(),
        "publish script failed: {}",
        String::from_utf8_lossy(&pub_out.stderr)
    );
    let version = env!("CARGO_PKG_VERSION");
    assert_eq!(
        fs::read_to_string(dist.join("VERSION"))?,
        format!("{version}\n")
    );
    assert!(dist.join("install.sh").is_file());
    assert_assets_tarball_clean(&dist.join("quality-guard-assets.tar.gz"))?;

    let sums = fs::read_to_string(dist.join("SHA256SUMS"))?;
    let lines: Vec<&str> = sums.lines().collect();
    assert_eq!(lines.len(), 6, "SHA256SUMS must have 6 entries");
    let mut fnames = Vec::new();
    for line in &lines {
        let mut parts = line.split_whitespace();
        let hash = parts.next().ok_or("missing hash")?;
        let fname = parts.next().ok_or("missing filename")?;
        assert_eq!(hash.len(), 64);
        assert!(
            !fname.contains('/'),
            "SHA256SUMS filename must be a clean basename without '/': {fname}"
        );
        fnames.push(fname);
    }
    assert!(
        fnames.contains(&"quality-guard-assets.tar.gz"),
        "SHA256SUMS must include quality-guard-assets.tar.gz"
    );
    let verify_sums = Command::new("sha256sum")
        .args(["-c", "SHA256SUMS"])
        .current_dir(&dist)
        .output()?;
    assert!(verify_sums.status.success());

    let gh_args = fs::read_to_string(&gh_log)?;
    let tag = format!("v{version}");
    assert!(gh_args.contains(&format!(
        "release create {tag} --verify-tag --title {tag} --generate-notes"
    )));
    assert!(
        gh_args.contains("dist-artifacts/quality-guard-assets.tar.gz"),
        "gh release create must upload dist-artifacts/quality-guard-assets.tar.gz: {gh_args}"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn repo_release_workflow_e2e_publish_rejects_invalid_archives_and_assets() -> TestResult {
    use std::os::unix::fs::{PermissionsExt, symlink};
    type FixtureMutator = fn(&Path) -> TestResult;

    let (_raw, doc) = read_repo_workflow(".github/workflows/release.yml")?;
    let pub_script = extract_job_run_script(&doc, "publish", "Publish")?;
    let tmp = TempDir::new("rel-e2e-pub-neg")?;
    let stub_bin = tmp.path().join("stub-gh");
    write_executable(&stub_bin.join("gh"), "#!/bin/sh\nexit 0\n")?;

    let cases: [(&str, FixtureMutator); 9] = [
        ("extra-tarball", |w| {
            write_file(&w.join("dist-artifacts/unexpected.tar.gz"), "extra\n")
        }),
        ("preplanted-assets-tarball", |w| {
            write_file(
                &w.join("dist-artifacts/quality-guard-assets.tar.gz"),
                "preplanted\n",
            )
        }),
        ("missing-platform-archive", |w| {
            fs::remove_file(w.join("dist-artifacts/quality-guard-x86_64-pc-windows-msvc.tar.gz"))?;
            Ok(())
        }),
        ("missing-skills-dir", |w| {
            fs::remove_dir_all(w.join("skills/setup-quality-gate"))?;
            Ok(())
        }),
        ("missing-plugins-dir", |w| {
            fs::remove_dir_all(w.join("plugins/quality-gate"))?;
            Ok(())
        }),
        ("symlink-inside-skills", |w| {
            symlink("/etc/passwd", w.join("skills/setup-quality-gate/leak"))?;
            Ok(())
        }),
        ("symlink-inside-plugins", |w| {
            symlink("/etc/passwd", w.join("plugins/quality-gate/leak"))?;
            Ok(())
        }),
        ("top-level-symlink-skills", |w| {
            let real = w.join("real-skill");
            fs::rename(w.join("skills/setup-quality-gate"), &real)?;
            symlink(&real, w.join("skills/setup-quality-gate"))?;
            Ok(())
        }),
        ("non-executable-run-hook", |w| {
            let hook = w.join("plugins/quality-gate/run-hook.sh");
            fs::set_permissions(&hook, fs::Permissions::from_mode(0o644))?;
            Ok(())
        }),
    ];

    for (name, mutate) in cases {
        let work = tmp.path().join(format!("case-{name}"));
        populate_release_publish_fixture(&work)?;
        mutate(&work)?;
        let out = run_release_publish_script(&work, &pub_script, &stub_bin)?;
        assert!(
            !out.status.success(),
            "negative case '{name}' must fail closed, got status {:?}",
            out.status.code()
        );
    }
    Ok(())
}

const RUST_CACHE_SHA: &str = "Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0";

fn assert_ci_all_jobs_security_and_posix(doc: &YamlNode) -> TestResult {
    let jobs = doc
        .get("jobs")
        .and_then(YamlNode::as_map)
        .ok_or("missing jobs map in ci.yml")?;
    for (job_key, job_val) in jobs {
        let key = job_key.as_str().ok_or("non-string job key")?;
        if let Some(perms) = job_val.get("permissions").and_then(YamlNode::as_map) {
            for (pk, pv) in perms {
                assert_ne!(
                    pv.as_str(),
                    Some("write"),
                    "ci.yml/{key}: permission {:?} must not be write",
                    pk.as_str()
                );
            }
        }
        let steps = job_val
            .get("steps")
            .and_then(YamlNode::as_seq)
            .ok_or_else(|| format!("ci.yml/{key}: missing steps"))?;
        for step in steps {
            if let Some(uses) = step.get("uses").and_then(YamlNode::as_str) {
                assert!(
                    is_valid_40_char_sha_uses(uses),
                    "ci.yml/{key}: uses '{uses}' must be pinned to 40-char SHA"
                );
            }
            if let Some(run) = step.get("run").and_then(YamlNode::as_str) {
                assert!(
                    !run.contains("${{"),
                    "ci.yml/{key}: run: must not contain GitHub expression syntax"
                );
                assert!(
                    !run.contains("pipefail") && !run.contains("[["),
                    "ci.yml/{key}: run: must be pure POSIX sh without pipefail or [["
                );
                let syntax = Command::new("sh").args(["-n", "-c", run]).output()?;
                assert!(
                    syntax.status.success(),
                    "ci.yml/{key}: sh -n failed: {}",
                    String::from_utf8_lossy(&syntax.stderr)
                );
            }
        }
    }
    Ok(())
}

fn assert_ci_rust_check_and_shell_lint(doc: &YamlNode) -> TestResult {
    let rust_check = doc
        .get("jobs")
        .and_then(|j| j.get("rust-check"))
        .ok_or("missing jobs.rust-check")?;
    let rc_runs: String = rust_check
        .get("steps")
        .and_then(YamlNode::as_seq)
        .ok_or("missing rust-check steps")?
        .iter()
        .filter_map(|s| s.get("run").and_then(YamlNode::as_str))
        .collect::<Vec<_>>()
        .join("\n");
    for required in [
        "./scripts/check.sh",
        "cargo build --locked --bin quality-guard",
        "./target/debug/quality-guard doctor",
        "./target/debug/quality-guard verify --skip-check",
    ] {
        assert!(
            rc_runs.contains(required),
            "ci.yml/rust-check missing '{required}'"
        );
    }

    let shell_lint = doc
        .get("jobs")
        .and_then(|j| j.get("shell-lint"))
        .ok_or("missing jobs.shell-lint")?;
    let sl_runs: String = shell_lint
        .get("steps")
        .and_then(YamlNode::as_seq)
        .ok_or("missing shell-lint steps")?
        .iter()
        .filter_map(|s| s.get("run").and_then(YamlNode::as_str))
        .collect::<Vec<_>>()
        .join("\n");
    for required in [
        "shellcheck",
        "shfmt -d",
        "scripts/*.sh",
        "templates/shim/run-hook.sh",
        "plugins/quality-gate/run-hook.sh",
        ".quality-gate.json",
        ".quality-gate/run-hook.sh",
        ".githooks/pre-commit",
        ".githooks/commit-msg",
    ] {
        assert!(
            sl_runs.contains(required),
            "ci.yml/shell-lint missing '{required}'"
        );
    }
    Ok(())
}

fn assert_ci_security_and_policy_guard(doc: &YamlNode, raw: &str) -> TestResult {
    assert!(!raw.contains("gitleaks/gitleaks-action"));
    let ci_sec = doc
        .get("jobs")
        .and_then(|j| j.get("ci-security"))
        .ok_or("missing jobs.ci-security")?;
    assert_eq!(
        ci_sec.get("permissions").and_then(YamlNode::as_map),
        Some(
            &[(
                YamlNode::Str("contents".into()),
                YamlNode::Str("read".into())
            )][..]
        )
    );
    let sec_steps = ci_sec
        .get("steps")
        .and_then(YamlNode::as_seq)
        .ok_or("missing ci-security steps")?;
    let sec_runs: String = sec_steps
        .iter()
        .filter_map(|s| s.get("run").and_then(YamlNode::as_str))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        sec_steps.iter().any(|s| {
            s.get("uses").and_then(YamlNode::as_str)
                == Some("raven-actions/actionlint@b2c081142d48083ced1b35912160cab58b91b816")
        }),
        "ci-security must pin raven-actions/actionlint"
    );
    let zizmor_install = sec_steps
        .iter()
        .find(|s| s.get("uses").and_then(YamlNode::as_str) == Some(INSTALL_ACTION_SHA))
        .ok_or("ci-security must pin taiki-e/install-action for zizmor")?;
    assert_eq!(
        zizmor_install
            .get("with")
            .and_then(|w| w.get("tool"))
            .and_then(YamlNode::as_str),
        Some("zizmor")
    );
    assert!(sec_runs.contains("zizmor --offline .github/workflows"));
    let gl_step = find_step(ci_sec, "gitleaks").ok_or("ci-security missing gitleaks step")?;
    let gl_env = gl_step
        .get("env")
        .ok_or("ci-security gitleaks missing env")?;
    assert_eq!(
        gl_env.get("GITLEAKS_VERSION").and_then(YamlNode::as_str),
        Some("8.30.1")
    );
    assert_eq!(
        gl_env.get("GITLEAKS_SHA256_X64").and_then(YamlNode::as_str),
        Some("551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb")
    );
    assert_eq!(
        gl_env
            .get("GITLEAKS_SHA256_ARM64")
            .and_then(YamlNode::as_str),
        Some("e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080")
    );

    assert_ci_policy_guard_job(doc)
}

fn assert_ci_policy_guard_job(doc: &YamlNode) -> TestResult {
    let pg = doc
        .get("jobs")
        .and_then(|j| j.get("policy-guard"))
        .ok_or("missing jobs.policy-guard in ci.yml")?;
    assert_eq!(
        pg.get("permissions")
            .and_then(|p| p.get("contents"))
            .and_then(YamlNode::as_str),
        Some("read")
    );
    let steps = pg
        .get("steps")
        .and_then(YamlNode::as_seq)
        .ok_or("missing policy-guard steps")?;
    let checkout = steps
        .iter()
        .find(|s| s.get("uses").and_then(YamlNode::as_str) == Some(CHECKOUT_SHA))
        .ok_or("policy-guard missing pinned actions/checkout")?;
    let co_with = checkout.get("with").ok_or("checkout missing with:")?;
    assert_eq!(co_with.get("fetch-depth"), Some(&YamlNode::Int(0)));
    assert_eq!(
        co_with.get("persist-credentials"),
        Some(&YamlNode::Bool(false))
    );

    let cache = steps
        .iter()
        .find(|s| s.get("uses").and_then(YamlNode::as_str) == Some(RUST_CACHE_SHA))
        .ok_or("policy-guard missing pinned Swatinem/rust-cache")?;
    let cache_with = cache.get("with").ok_or("rust-cache missing with:")?;
    assert_eq!(
        cache_with
            .get("cache-directories")
            .and_then(YamlNode::as_str),
        Some("/tmp/qg-base-target")
    );
    assert_eq!(
        cache_with.get("cache-targets"),
        Some(&YamlNode::Bool(false))
    );
    assert_eq!(
        cache_with.get("shared-key").and_then(YamlNode::as_str),
        Some("policy-guard-base")
    );

    let pg_run = extract_job_run_script(doc, "policy-guard", "policy-guard")?;
    for required in [
        "${RUNNER_TEMP:-/tmp}",
        "git worktree add --detach \"$tmp_dir/base-src\" \"$base_ref\"",
        "git worktree remove --force \"$tmp_dir/base-src\" >/dev/null 2>&1 || true",
        "rm -rf \"$tmp_dir\"",
        "(cd \"$tmp_dir/base-src\" && cargo build --locked --target-dir /tmp/qg-base-target --bin quality-guard)",
        "/tmp/qg-base-target/debug/quality-guard",
        "check-diff --base \"$base_ref\" --format text",
    ] {
        assert!(
            pg_run.contains(required),
            "ci.yml/policy-guard missing '{required}'"
        );
    }
    let rm_wt_pos = pg_run
        .find("git worktree remove --force \"$tmp_dir/base-src\"")
        .ok_or("missing worktree remove")?;
    let rm_tmp_pos = pg_run
        .find("rm -rf \"$tmp_dir\"")
        .ok_or("missing rm -rf tmp_dir")?;
    assert!(
        rm_wt_pos < rm_tmp_pos,
        "git worktree remove must happen before rm -rf \"$tmp_dir\""
    );
    Ok(())
}

fn assert_ci_gate_job(doc: &YamlNode) -> TestResult {
    let gate = doc
        .get("jobs")
        .and_then(|j| j.get("ci-gate"))
        .ok_or("missing jobs.ci-gate")?;
    assert_eq!(gate.get("if").and_then(YamlNode::as_str), Some("always()"));
    let needs: Vec<&str> = gate
        .get("needs")
        .and_then(YamlNode::as_seq)
        .ok_or("missing ci-gate.needs")?
        .iter()
        .filter_map(YamlNode::as_str)
        .collect();
    assert_eq!(
        needs,
        vec![
            "rust-check",
            "rust-audit",
            "shell-lint",
            "openspec-validate",
            "ci-security",
            "policy-guard",
        ]
    );
    let gate_run = extract_job_run_script(doc, "ci-gate", "Verify")?;
    for job_name in needs {
        assert!(
            gate_run.contains(job_name),
            "ci-gate run script must check job '{job_name}'"
        );
    }
    Ok(())
}

#[test]
fn repo_ci_workflow_satisfies_structural_and_security_invariants() -> TestResult {
    let (raw, doc) = read_repo_workflow(".github/workflows/ci.yml")?;
    assert_eq!(
        doc.get("permissions").and_then(YamlNode::as_map),
        Some(&[][..])
    );
    let on = doc.get("on").ok_or("missing on:")?;
    let push_branches = on
        .get("push")
        .and_then(|p| p.get("branches"))
        .and_then(YamlNode::as_seq)
        .ok_or("missing on.push.branches")?;
    assert_eq!(push_branches, &[YamlNode::Str("main".into())]);
    let pr_branches = on
        .get("pull_request")
        .and_then(|p| p.get("branches"))
        .and_then(YamlNode::as_seq)
        .ok_or("missing on.pull_request.branches")?;
    assert_eq!(pr_branches, &[YamlNode::Str("main".into())]);
    assert!(
        on.get("merge_group").is_some(),
        "ci.yml missing merge_group:"
    );

    assert_ci_all_jobs_security_and_posix(&doc)?;
    assert_ci_rust_check_and_shell_lint(&doc)?;
    assert_ci_security_and_policy_guard(&doc, &raw)?;
    assert_ci_gate_job(&doc)
}

#[cfg(unix)]
fn write_stub_cargo(stub_bin: &Path, cargo_log: &Path) -> TestResult {
    write_executable(
        &stub_bin.join("cargo"),
        &format!(
            r#"#!/bin/sh
set -eu
printf 'PWD=%s ARGS=%s\n' "$PWD" "$*" >> '{}'
target_dir=""
while [ $# -gt 0 ]; do
  case "$1" in
    --target-dir) target_dir="$2"; shift 2 ;;
    *) shift ;;
  esac
done
mkdir -p "${{target_dir}}/debug"
if [ -n "${{MOCK_QG_EXIT:-}}" ]; then
  printf '#!/bin/sh\nprintf "mock-qg exit %s\\n" "%s" >&2\nexit %s\n' "$MOCK_QG_EXIT" "$MOCK_QG_EXIT" "$MOCK_QG_EXIT" > "${{target_dir}}/debug/quality-guard.tmp.$$"
  chmod 0755 "${{target_dir}}/debug/quality-guard.tmp.$$"
else
  cp '{}' "${{target_dir}}/debug/quality-guard.tmp.$$"
  chmod 0755 "${{target_dir}}/debug/quality-guard.tmp.$$"
fi
mv -f "${{target_dir}}/debug/quality-guard.tmp.$$" "${{target_dir}}/debug/quality-guard"
"#,
            cargo_log.display(),
            BIN_PATH
        ),
    )
}

#[cfg(unix)]
fn run_ci_policy_guard(
    work: &Path,
    script: &str,
    stub_path: &str,
    runner_temp: &Path,
    envs: &[(&str, &str)],
) -> Result<Output, Box<dyn std::error::Error>> {
    let mut all_envs = vec![
        ("PATH", stub_path),
        ("RUNNER_TEMP", runner_temp.to_str().ok_or("utf8")?),
    ];
    all_envs.extend_from_slice(envs);
    run_policy_guard_script(work, script, &all_envs)
}

#[cfg(unix)]
fn assert_ci_pg_base_resolution_and_worktree_cleanup(
    work: &Path,
    script: &str,
    stub_path: &str,
    runner_temp: &Path,
    cargo_log: &Path,
    main_sha: &str,
) -> TestResult {
    let dead_sha = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
    fs::write(cargo_log, "")?;
    let out = run_ci_policy_guard(
        work,
        script,
        stub_path,
        runner_temp,
        &[
            ("EVENT_NAME", "pull_request"),
            ("PR_BASE_REF", "main"),
            ("PR_BASE_SHA", dead_sha),
        ],
    )?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "PR run failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let log = fs::read_to_string(cargo_log)?;
    let expected_prefix = format!("PWD={}/qg-policy-guard.", runner_temp.display());
    assert!(
        log.contains(&expected_prefix) && log.contains("/base-src ARGS=build --locked"),
        "cargo must run inside RUNNER_TEMP/qg-policy-guard.*/base-src, got: {log}"
    );
    assert!(
        !log.contains(&format!("PWD={}", work.display())),
        "cargo must NOT run in PR workspace root: {log}"
    );
    let wt_list = run_git(work, &["worktree", "list", "--porcelain"])?;
    assert_eq!(
        wt_list.matches("worktree ").count(),
        1,
        "stale worktree leaked: {wt_list}"
    );
    assert_eq!(
        fs::read_dir(runner_temp)?.count(),
        0,
        "tmp_dir was not cleaned up inside RUNNER_TEMP"
    );
    assert_ci_pg_merge_group_and_push_bases(
        work,
        script,
        stub_path,
        runner_temp,
        main_sha,
        dead_sha,
    )
}

#[cfg(unix)]
fn assert_ci_pg_merge_group_and_push_bases(
    work: &Path,
    script: &str,
    stub_path: &str,
    runner_temp: &Path,
    main_sha: &str,
    dead_sha: &str,
) -> TestResult {
    for (envs, expected) in [
        (
            vec![
                ("EVENT_NAME", "merge_group"),
                ("MERGE_GROUP_BASE_SHA", main_sha),
            ],
            Some(0),
        ),
        (
            vec![
                ("EVENT_NAME", "merge_group"),
                ("MERGE_GROUP_BASE_SHA", dead_sha),
            ],
            Some(1),
        ),
        (
            vec![
                ("EVENT_NAME", "push"),
                ("PUSH_BEFORE_SHA", main_sha),
                ("PUSH_REF", "refs/heads/main"),
                ("DEFAULT_BRANCH", "main"),
            ],
            Some(0),
        ),
        (
            vec![
                ("EVENT_NAME", "push"),
                ("PUSH_BEFORE_SHA", dead_sha),
                ("PUSH_REF", "refs/heads/main"),
                ("DEFAULT_BRANCH", "main"),
            ],
            Some(1),
        ),
    ] {
        let res = run_ci_policy_guard(work, script, stub_path, runner_temp, &envs)?;
        assert_eq!(
            res.status.code(),
            expected,
            "envs={envs:?} stderr={}",
            String::from_utf8_lossy(&res.stderr)
        );
    }
    Ok(())
}

#[cfg(unix)]
fn assert_ci_pg_exit_codes(
    work: &Path,
    script: &str,
    stub_path: &str,
    runner_temp: &Path,
    tmp_root: &Path,
    main_sha: &str,
) -> TestResult {
    // Exit 2 (Class A violation) -> exit 1 + Step Summary
    write_file(&work.join("src/app.py"), "x = 2  # noqa\n")?;
    run_git(work, &["add", "-A"])?;
    run_git(work, &["commit", "-q", "-m", "feat: bare noqa"])?;
    let sum2 = tmp_root.join("ci-pg-sum2.md");
    let out2 = run_ci_policy_guard(
        work,
        script,
        stub_path,
        runner_temp,
        &[
            ("EVENT_NAME", "pull_request"),
            ("PR_BASE_SHA", main_sha),
            ("GITHUB_STEP_SUMMARY", sum2.to_str().ok_or("utf8")?),
        ],
    )?;
    assert_eq!(out2.status.code(), Some(1));
    assert!(
        fs::read_to_string(&sum2)?
            .lines()
            .any(|l| l.starts_with("    "))
    );

    // Exit 3 (protected clippy.toml) -> exit 0 + ::warning:: + Step Summary, or exit 1 when flagged
    run_git(work, &["reset", "--hard", "-q", main_sha])?;
    write_file(
        &work.join("clippy.toml"),
        "cognitive-complexity-threshold = 20\n",
    )?;
    run_git(work, &["add", "-A"])?;
    run_git(work, &["commit", "-q", "-m", "chore: clippy"])?;
    let sum3 = tmp_root.join("ci-pg-sum3.md");
    let out3 = run_ci_policy_guard(
        work,
        script,
        stub_path,
        runner_temp,
        &[
            ("EVENT_NAME", "pull_request"),
            ("PR_BASE_SHA", main_sha),
            ("GITHUB_STEP_SUMMARY", sum3.to_str().ok_or("utf8")?),
        ],
    )?;
    assert_eq!(out3.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&out3.stdout)
            .matches("::warning")
            .count(),
        1
    );
    assert!(
        fs::read_to_string(&sum3)?
            .lines()
            .any(|l| l.starts_with("    "))
    );

    for val in ["1", "true"] {
        let out_fail = run_ci_policy_guard(
            work,
            script,
            stub_path,
            runner_temp,
            &[
                ("EVENT_NAME", "pull_request"),
                ("PR_BASE_SHA", main_sha),
                ("QUALITY_GATE_FAIL_ON_PROTECTED", val),
            ],
        )?;
        assert_eq!(out_fail.status.code(), Some(1));
    }

    // Unexpected exit code (e.g. 4) -> exit 1
    let out_other = run_ci_policy_guard(
        work,
        script,
        stub_path,
        runner_temp,
        &[
            ("EVENT_NAME", "pull_request"),
            ("PR_BASE_SHA", main_sha),
            ("MOCK_QG_EXIT", "4"),
        ],
    )?;
    assert_eq!(out_other.status.code(), Some(1));
    Ok(())
}

#[cfg(unix)]
#[test]
fn repo_ci_workflow_e2e_policy_guard_base_worktree_and_exit_codes() -> TestResult {
    let (_raw, doc) = read_repo_workflow(".github/workflows/ci.yml")?;
    let script = extract_job_run_script(&doc, "policy-guard", "policy-guard")?;
    let tmp = TempDir::new("ci-pg-e2e")?;

    let bare = tmp.path().join("origin.git");
    fs::create_dir_all(&bare)?;
    run_git(&bare, &["init", "--bare", "-q", "-b", "main"])?;

    let work = tmp.path().join("work");
    init_git_repo(&work)?;
    run_git(&work, &["remote", "add", "origin", &bare.to_string_lossy()])?;
    write_file(&work.join(".quality-gate.json"), &minimal_qg_config())?;
    write_file(&work.join("src/app.py"), "x = 1\n")?;
    run_git(&work, &["add", "-A"])?;
    run_git(&work, &["commit", "-q", "-m", "base"])?;
    run_git(&work, &["push", "-q", "-u", "origin", "main"])?;
    let main_sha = run_git(&work, &["rev-parse", "HEAD"])?;

    run_git(&work, &["checkout", "-q", "-b", "feat/clean"])?;
    write_file(&work.join("src/app.py"), "x = 2\n")?;
    run_git(&work, &["add", "-A"])?;
    run_git(&work, &["commit", "-q", "-m", "feat: clean change"])?;

    let stub_bin = tmp.path().join("stub-cargo");
    let cargo_log = tmp.path().join("cargo.log");
    write_stub_cargo(&stub_bin, &cargo_log)?;
    let base_path = std::env::var("PATH").unwrap_or_default();
    let stub_path = format!("{}:{base_path}", stub_bin.display());
    let runner_temp = tmp.path().join("runner-temp");
    fs::create_dir_all(&runner_temp)?;

    assert_ci_pg_base_resolution_and_worktree_cleanup(
        &work,
        &script,
        &stub_path,
        &runner_temp,
        &cargo_log,
        &main_sha,
    )?;
    assert_ci_pg_exit_codes(
        &work,
        &script,
        &stub_path,
        &runner_temp,
        tmp.path(),
        &main_sha,
    )
}

#[cfg(unix)]
#[test]
fn repo_ci_workflow_e2e_ci_gate() -> TestResult {
    let (_raw, doc) = read_repo_workflow(".github/workflows/ci.yml")?;
    let script = extract_job_run_script(&doc, "ci-gate", "Verify")?;
    let all_vars = [
        "RUST_CHECK",
        "RUST_AUDIT",
        "SHELL_LINT",
        "OPENSPEC_VALIDATE",
        "CI_SECURITY",
        "POLICY_GUARD",
    ];

    let mut pass_cmd = Command::new("sh");
    pass_cmd.args(["-c", &script]);
    for v in all_vars {
        pass_cmd.env(v, "success");
    }
    let pass_out = pass_cmd.output()?;
    assert_eq!(
        pass_out.status.code(),
        Some(0),
        "ci-gate all-success failed: {}",
        String::from_utf8_lossy(&pass_out.stderr)
    );

    for bad_var in all_vars {
        for bad_state in ["failure", "skipped", "cancelled"] {
            let mut cmd = Command::new("sh");
            cmd.args(["-c", &script]);
            for v in all_vars {
                cmd.env(v, if v == bad_var { bad_state } else { "success" });
            }
            let out = cmd.output()?;
            assert_eq!(
                out.status.code(),
                Some(1),
                "ci-gate must fail when {bad_var}={bad_state}"
            );
        }
    }
    Ok(())
}
