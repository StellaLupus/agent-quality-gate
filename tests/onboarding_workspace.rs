use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use quality_guard::onboarding::workspace::{
    MAX_YAML_DEPTH, YamlNode, find_repo_root, parse_diagnostic_xml, parse_jsonc_value,
    parse_yaml_bounded, read_repo_file_bytes, read_repo_file_utf8, walk_repo_tree,
    write_repo_file_atomic,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("{prefix}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path)?;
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

fn run_git(dir: &Path, args: &[&str]) -> TestResult {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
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

#[test]
fn find_repo_root_supports_normal_repo_and_linked_worktree() -> TestResult {
    let base = TempDir::new("qg-ws-worktree")?;
    let main_repo = base.path().join("main");
    let linked_wt = base.path().join("linked");
    fs::create_dir_all(&main_repo)?;

    run_git(&main_repo, &["init", "-q", "-b", "main"])?;
    fs::write(main_repo.join("README.md"), "hello\n")?;
    run_git(&main_repo, &["add", "README.md"])?;
    run_git(
        &main_repo,
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "-m",
            "init",
        ],
    )?;

    let nested = main_repo.join("a/b");
    fs::create_dir_all(&nested)?;
    let resolved_main = find_repo_root(&nested)?;
    assert_eq!(
        fs::canonicalize(&resolved_main)?,
        fs::canonicalize(&main_repo)?
    );

    run_git(
        &main_repo,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "wt-branch",
            linked_wt.to_str().ok_or("non-utf8 path")?,
        ],
    )?;
    let resolved_wt = find_repo_root(&linked_wt)?;
    assert_eq!(
        fs::canonicalize(&resolved_wt)?,
        fs::canonicalize(&linked_wt)?
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn read_repo_file_rejects_fifo_without_blocking_and_rejects_external_symlink() -> TestResult {
    use std::os::unix::fs::symlink;

    let base = TempDir::new("qg-ws-fifo")?;
    let repo = base.path().join("repo");
    fs::create_dir_all(&repo)?;
    let outside = base.path().join("secret.txt");
    fs::write(&outside, "secret")?;

    let ext_link = repo.join("ext_link.txt");
    symlink(&outside, &ext_link)?;
    let err = read_repo_file_bytes(&repo, Path::new("ext_link.txt"));
    assert!(err.is_err(), "external symlink must be rejected");

    let fifo_path = repo.join("pipe.fifo");
    let status = Command::new("mkfifo").arg(&fifo_path).status()?;
    assert!(status.success(), "mkfifo must succeed");

    let started = Instant::now();
    let fifo_res = read_repo_file_bytes(&repo, Path::new("pipe.fifo"));
    let elapsed = started.elapsed();
    assert!(fifo_res.is_err(), "FIFO must be rejected");
    assert!(
        elapsed < Duration::from_secs(2),
        "FIFO check must not block, took {elapsed:?}"
    );
    Ok(())
}

#[test]
fn walk_repo_tree_skips_git_and_symlinks_and_reads_regular_files() -> TestResult {
    let base = TempDir::new("qg-ws-walk")?;
    let repo = base.path().join("repo");
    fs::create_dir_all(repo.join(".git/objects"))?;
    fs::write(repo.join(".git/HEAD"), "ref: refs/heads/main\n")?;
    fs::create_dir_all(repo.join("src"))?;
    fs::write(repo.join("src/main.rs"), "fn main() {}\n")?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let outside_dir = base.path().join("outside");
        fs::create_dir_all(&outside_dir)?;
        let outside_file = outside_dir.join("secret.txt");
        fs::write(&outside_file, "secret\n")?;
        symlink(&outside_file, repo.join("link_file.txt"))?;
        symlink(&outside_dir, repo.join("link_dir"))?;
    }

    let walk = walk_repo_tree(&repo)?;
    assert!(!walk.truncated);
    assert_eq!(walk.files, vec!["src/main.rs".to_owned()]);
    assert_eq!(
        read_repo_file_utf8(&repo, Path::new("src/main.rs"))?,
        "fn main() {}\n"
    );
    Ok(())
}

#[test]
fn write_repo_file_atomic_creates_nested_file_and_rejects_symlink_ancestor() -> TestResult {
    let base = TempDir::new("qg-ws-write")?;
    let repo = base.path().join("repo");
    fs::create_dir_all(&repo)?;

    write_repo_file_atomic(
        &repo,
        Path::new("scripts/check.sh"),
        b"#!/bin/sh\nexit 0\n",
        0o755,
        true,
    )?;
    assert_eq!(
        fs::read_to_string(repo.join("scripts/check.sh"))?,
        "#!/bin/sh\nexit 0\n"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let mode = fs::symlink_metadata(repo.join("scripts/check.sh"))?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o755, "expected 0755 mode");

        let outside_dir = base.path().join("outside");
        fs::create_dir_all(&outside_dir)?;
        symlink(&outside_dir, repo.join("linked_dir"))?;
        let res = write_repo_file_atomic(
            &repo,
            Path::new("linked_dir/evil.txt"),
            b"nope",
            0o644,
            false,
        );
        assert!(res.is_err(), "writing through symlink ancestor must fail");
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn write_repo_file_atomic_preserves_0755_under_umask_0077() -> TestResult {
    let exe = std::env::current_exe()?;
    let output = Command::new("sh")
        .arg("-c")
        .arg("umask 0077 && exec \"$1\" --exact child_write_0755_under_umask_0077 --ignored --nocapture")
        .arg("sh")
        .arg(&exe)
        .output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "child umask 0077 test failed: stdout={stdout}, stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        stdout.contains("1 passed"),
        "expected child test to actually execute 1 passed test, got stdout={stdout}"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
#[ignore = "invoked in child process under umask 0077 by write_repo_file_atomic_preserves_0755_under_umask_0077"]
fn child_write_0755_under_umask_0077() -> TestResult {
    use std::os::unix::fs::PermissionsExt as _;

    let base = TempDir::new("qg-ws-umask077")?;
    let repo = base.path().join("repo");
    fs::create_dir_all(&repo)?;

    write_repo_file_atomic(
        &repo,
        Path::new(".quality-gate/run-hook.sh"),
        b"#!/bin/sh\nexit 0\n",
        0o755,
        true,
    )?;
    let mode = fs::symlink_metadata(repo.join(".quality-gate/run-hook.sh"))?
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        mode, 0o755,
        "explicit File::set_permissions must produce 0755 even under umask 0077, got {mode:04o}"
    );
    Ok(())
}

#[test]
fn parse_jsonc_handles_comments_trailing_commas_and_rejects_empty() -> TestResult {
    let input = r#"{
        // single line comment
        "compilerOptions": {
            /* block comment */
            "strict": true,
        },
    }"#;
    let val = parse_jsonc_value(input)?;
    assert_eq!(val["compilerOptions"]["strict"], serde_json::json!(true));

    let empty_only_comments = "// just a comment\n/* another */\n";
    assert!(
        parse_jsonc_value(empty_only_comments).is_err(),
        "comment-only JSONC must return Err so inspect classifies it as weak"
    );
    Ok(())
}

#[test]
fn parse_diagnostic_xml_allows_doctype_and_enforces_nodes_limit() -> TestResult {
    let checkstyle = r#"<?xml version="1.0"?>
<!DOCTYPE module PUBLIC
  "-//Checkstyle//DTD Checkstyle Configuration 1.3//EN"
  "https://checkstyle.org/dtds/configuration_1_3.dtd">
<module name="Checker">
  <module name="TreeWalker"/>
</module>"#;
    let doc = parse_diagnostic_xml(checkstyle)?;
    assert_eq!(doc.root_element().tag_name().name(), "module");

    // Build XML exceeding 100_000 nodes limit.
    let mut huge = String::from("<root>");
    for _ in 0..100_005 {
        huge.push_str("<a/>");
    }
    huge.push_str("</root>");
    let err = parse_diagnostic_xml(&huge)
        .err()
        .ok_or("XML exceeding 100_000 nodes must fail")?;
    assert!(
        err.contains("invalid XML"),
        "expected XML parse error, got: {err}"
    );

    // Internal DTD subset and <!ENTITY> declarations must be rejected (quadratic OOM defense).
    let entity_bomb = r#"<?xml version="1.0"?>
<!DOCTYPE module [
  <!ENTITY a "xxxxxxxxxx">
]>
<module name="Checker">&a;</module>"#;
    let dtd_err = parse_diagnostic_xml(entity_bomb)
        .err()
        .ok_or("internal DTD <!ENTITY> must fail closed")?;
    assert!(
        dtd_err.contains("<!ENTITY>") || dtd_err.contains("internal DTD subset"),
        "expected internal DTD/ENTITY rejection, got: {dtd_err}"
    );

    let internal_subset_only = "<!DOCTYPE module [ <!ELEMENT module EMPTY> ]><module/>";
    let subset_err = parse_diagnostic_xml(internal_subset_only)
        .err()
        .ok_or("internal DTD subset without entity must fail closed")?;
    assert!(
        subset_err.contains("internal DTD subset"),
        "expected internal DTD subset rejection, got: {subset_err}"
    );
    Ok(())
}

#[test]
fn parse_yaml_bounded_keeps_merge_key_and_tags_unexpanded() -> TestResult {
    let input =
        "defaults: &def\n  enabled: true\n  name: !!str ruff\nservice:\n  <<: *def\n  copy: *def\n";
    let parsed = parse_yaml_bounded(input)?;
    let service = parsed.get("service").ok_or("missing service map")?;
    // `<<:` is NOT expanded as a YAML merge key; it remains a literal `"<<"` key.
    assert!(
        service.get("enabled").is_none(),
        "merge key <<: must not be expanded into parent mapping"
    );
    assert_eq!(
        service
            .get("<<")
            .and_then(|m| m.get("enabled"))
            .and_then(YamlNode::as_bool),
        Some(true)
    );
    assert_eq!(
        service
            .get("copy")
            .and_then(|m| m.get("name"))
            .and_then(YamlNode::as_str),
        Some("ruff")
    );
    Ok(())
}

#[test]
fn parse_yaml_bounded_parses_valid_anchors_and_blocks_billion_laughs_and_depth() -> TestResult {
    let valid = "defaults: &def\n  enabled: true\n  name: ruff\nservice:\n  copy: *def\n";
    let parsed = parse_yaml_bounded(valid)?;
    assert!(matches!(parsed, YamlNode::Map(_)));

    // 9-level Billion Laughs bomb (< 1 KiB, 10^9 expanded nodes if naive).
    let bomb = "\
a: &a [\"lol\", \"lol\", \"lol\", \"lol\", \"lol\", \"lol\", \"lol\", \"lol\", \"lol\", \"lol\"]
b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]
c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]
d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]
e: &e [*d, *d, *d, *d, *d, *d, *d, *d, *d, *d]
f: &f [*e, *e, *e, *e, *e, *e, *e, *e, *e, *e]
g: &g [*f, *f, *f, *f, *f, *f, *f, *f, *f, *f]
h: &h [*g, *g, *g, *g, *g, *g, *g, *g, *g, *g]
i: &i [*h, *h, *h, *h, *h, *h, *h, *h, *h, *h]
";
    assert!(bomb.len() < 1024);
    let started = Instant::now();
    let bomb_res = parse_yaml_bounded(bomb);
    let elapsed = started.elapsed();
    assert!(
        bomb_res.is_err(),
        "Billion Laughs YAML bomb must be rejected"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "Billion Laughs rejection must be fast, took {elapsed:?}"
    );

    // Depth > MAX_YAML_DEPTH (64).
    let depth = MAX_YAML_DEPTH + 5;
    let mut deep = String::new();
    for _ in 0..depth {
        deep.push('[');
    }
    deep.push('1');
    for _ in 0..depth {
        deep.push(']');
    }
    let deep_res = parse_yaml_bounded(&deep);
    assert!(
        deep_res.is_err(),
        "YAML deeper than MAX_YAML_DEPTH must be rejected"
    );

    // Nested anchored wrappers around an expanded alias subtree must be charged against budgets
    // before cloning into the anchor table (F1 regression).
    let mut nested_anchors = String::from(
        "a: &a [\"aaaaaaaaaa\", \"aaaaaaaaaa\", \"aaaaaaaaaa\", \"aaaaaaaaaa\", \"aaaaaaaaaa\", \"aaaaaaaaaa\", \"aaaaaaaaaa\", \"aaaaaaaaaa\", \"aaaaaaaaaa\", \"aaaaaaaaaa\"]\n\
         b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]\n\
         c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]\n\
         d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]\n\
         wrap: ",
    );
    for idx in 1..=55 {
        let _ = write!(nested_anchors, "&r{idx} [");
    }
    nested_anchors.push_str("*d, *d, *d");
    for _ in 1..=55 {
        nested_anchors.push(']');
    }
    nested_anchors.push('\n');
    let nested_started = Instant::now();
    let nested_res = parse_yaml_bounded(&nested_anchors);
    let nested_elapsed = nested_started.elapsed();
    assert!(
        nested_res.is_err(),
        "nested anchored wrappers exceeding node budget must be rejected"
    );
    assert!(
        nested_elapsed < Duration::from_secs(2),
        "nested anchored wrapper rejection must be fast, took {nested_elapsed:?}"
    );
    Ok(())
}

#[test]
fn walk_repo_tree_uses_bfs_so_shallow_governance_dirs_precede_truncation() -> TestResult {
    let base = TempDir::new("qg-ws-bfs")?;
    let repo = base.path().join("repo");
    fs::create_dir_all(repo.join(".github/workflows"))?;
    fs::write(repo.join(".github/workflows/ci.yml"), "name: ci\n")?;
    fs::create_dir_all(repo.join("a_shallow"))?;
    fs::write(repo.join("a_shallow/config.toml"), "ok = true\n")?;

    // Under LIFO DFS, `z_heavy` is pushed last and popped first, exhausting MAX_WALK_ENTRIES
    // before `.github/workflows/ci.yml` or `a_shallow/config.toml` are visited.
    // Under BFS, depth-1/depth-2 governance and shallow directories are visited before
    // `z_heavy`'s deep subtrees exhaust MAX_WALK_ENTRIES.
    for bucket in 0..21 {
        let dir = repo.join(format!("z_heavy/b{bucket:02}"));
        fs::create_dir_all(&dir)?;
        for idx in 0..1_000 {
            fs::write(dir.join(format!("f{idx:04}.txt")), "")?;
        }
    }

    let walk = walk_repo_tree(&repo)?;
    assert!(
        walk.truncated,
        "repo with >MAX_WALK_ENTRIES must set truncated"
    );
    assert!(
        walk.files.iter().any(|p| p == ".github/workflows/ci.yml"),
        "BFS must discover shallow .github/workflows/ci.yml before truncation"
    );
    assert!(
        walk.files.iter().any(|p| p == "a_shallow/config.toml"),
        "BFS must discover shallow a_shallow/config.toml before truncation"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn walk_repo_tree_marks_truncated_on_unreadable_subdir_instead_of_failing() -> TestResult {
    use std::os::unix::fs::PermissionsExt as _;

    struct ChmodRestore(PathBuf);
    impl Drop for ChmodRestore {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
        }
    }

    let base = TempDir::new("qg-ws-unreadable")?;
    let repo = base.path().join("repo");
    fs::create_dir_all(repo.join("src"))?;
    fs::write(repo.join("src/lib.rs"), "pub fn ok() {}\n")?;

    let locked = repo.join("locked_dir");
    fs::create_dir_all(&locked)?;
    fs::write(locked.join("hidden.txt"), "secret\n")?;
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000))?;
    let _restore = ChmodRestore(locked.clone());

    // Skip assertion if running with capabilities (e.g. root) that bypass mode 000.
    if fs::read_dir(&locked).is_ok() {
        return Ok(());
    }

    let walk = walk_repo_tree(&repo)?;
    assert!(
        walk.truncated,
        "unreadable subdirectory must set truncated = true"
    );
    assert!(
        walk.files.iter().any(|p| p == "src/lib.rs"),
        "readable files must still be collected when a sibling subdir is unreadable"
    );
    Ok(())
}

#[test]
fn walk_repo_tree_skips_cache_and_dependency_dirs_without_truncation() -> TestResult {
    let base = TempDir::new("qg-ws-cache-prune")?;
    let repo = base.path().join("repo");
    fs::create_dir_all(repo.join("src/target"))?;
    fs::write(repo.join("src/lib.rs"), "pub fn ok() {}\n")?;
    // Ordinary `src/target/config.toml` WITHOUT `CACHEDIR.TAG` must still be traversed.
    fs::write(repo.join("src/target/config.toml"), "ok = true\n")?;

    // 1. Cargo `target/` with `CACHEDIR.TAG` and >MAX_WALK_ENTRIES files must be pruned before budget.
    let target_dir = repo.join("target");
    fs::create_dir_all(&target_dir)?;
    fs::write(
        target_dir.join("CACHEDIR.TAG"),
        "Signature: 8a477f597d28d172789f06886806bc55\n",
    )?;
    for bucket in 0..8 {
        let dir = target_dir.join(format!("b{bucket:02}"));
        fs::create_dir_all(&dir)?;
        for idx in 0..1_000 {
            fs::write(dir.join(format!("f{idx:04}.o")), "")?;
        }
    }

    // 2. `node_modules/` and `.venv/` with >MAX_WALK_ENTRIES total files must be pruned before budget.
    for cache_dir in ["node_modules", ".venv"] {
        for bucket in 0..8 {
            let dir = repo.join(format!("{cache_dir}/b{bucket:02}"));
            fs::create_dir_all(&dir)?;
            for idx in 0..1_000 {
                fs::write(dir.join(format!("f{idx:04}.js")), "")?;
            }
        }
    }

    // 3. Other known cache directories must also be skipped.
    for other_cache in [
        "venv",
        ".next",
        "__pycache__",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
        ".tox",
        ".nox",
    ] {
        let dir = repo.join(other_cache);
        fs::create_dir_all(&dir)?;
        fs::write(dir.join("cached.dat"), "x")?;
    }

    let walk = walk_repo_tree(&repo)?;
    assert!(
        !walk.truncated,
        "cache dirs with >MAX_WALK_ENTRIES files must be pruned before incrementing visited budget"
    );
    assert!(
        walk.files.iter().any(|p| p == "src/lib.rs"),
        "project file src/lib.rs must be discovered"
    );
    assert!(
        walk.files.iter().any(|p| p == "src/target/config.toml"),
        "ordinary src/target/config.toml without CACHEDIR.TAG must still be walked"
    );
    for forbidden_prefix in [
        "target/",
        "node_modules/",
        ".venv/",
        "venv/",
        ".next/",
        "__pycache__/",
        ".mypy_cache/",
        ".ruff_cache/",
        ".pytest_cache/",
        ".tox/",
        ".nox/",
    ] {
        assert!(
            !walk.files.iter().any(|p| p.starts_with(forbidden_prefix)),
            "cache directory '{forbidden_prefix}' must not appear in walked files"
        );
    }
    Ok(())
}
