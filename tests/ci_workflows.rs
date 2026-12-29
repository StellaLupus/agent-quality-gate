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
const INSTALL_ACTION_SHA: &str = "taiki-e/install-action@f3a5dec8ce3745cc672898b7480dc5425573cb87";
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
        let install_step = steps
            .iter()
            .find(|s| s.get("uses").and_then(YamlNode::as_str) == Some(INSTALL_ACTION_SHA))
            .ok_or("GitHub ci-security must pin taiki-e/install-action")?;
        assert_eq!(
            install_step
                .get("with")
                .and_then(|w| w.get("tool"))
                .and_then(YamlNode::as_str),
            Some("actionlint,zizmor")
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
    write_executable(
        &stub_bin.join("curl"),
        &format!(
            "#!/bin/sh\nout=\"\"; url=\"\"\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in -o) out=\"$2\"; shift 2 ;; *) url=\"$1\"; shift ;; esac\ndone\nname=\"${{url##*/}}\"\ncp \"{}/${{name}}\" \"$out\"\n",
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
    assert_mirror_url_validation(&repo, &script, &test_path, &base_sha)
}

#[cfg(unix)]
fn assert_mirror_url_validation(
    repo: &Path,
    script: &str,
    test_path: &str,
    base_sha: &str,
) -> TestResult {
    for bad_url in [
        "https://mirror.example/releases?token=x",
        "https://mirror.example/releases#frag",
        "https://user:pass@mirror.example/releases",
        "https://mirror.example/bad path",
        "https://:8080/releases",
        r"https://mirror.example\releases",
    ] {
        assert_eq!(
            run_dl_case(repo, script, test_path, bad_url, base_sha)?,
            Some(1),
            "bad mirror URL must be rejected: {bad_url}"
        );
    }

    // F13: trailing slashes before `/download` (e.g. `releases///download/`) must be stripped cleanly
    assert_eq!(
        run_dl_case(
            repo,
            script,
            test_path,
            "https://mirror.example/releases///download/",
            base_sha
        )?,
        Some(0)
    );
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
