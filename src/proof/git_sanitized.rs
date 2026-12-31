//! Sanitized absolute Git execution for `quality-guard run-check`.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{BufRead as _, BufReader, ErrorKind, Read as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::git_diff::plumbing::HeadState;

const MAX_MERGE_HEAD_BYTES: u64 = 1024 * 1024;
const ENV_REMOVE_EXACT: &[&str] = &[
    "ENV",
    "BASH_ENV",
    "SHELLOPTS",
    "IFS",
    "CDPATH",
    "PS4",
    "MAKEFLAGS",
    "GNUMAKEFLAGS",
    "MFLAGS",
    "NODE_OPTIONS",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONUSERBASE",
    "RUSTFLAGS",
    "CARGO_HOME",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_BUILD_RUSTFLAGS",
    "RUSTC",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "CLIPPY_CONF_DIR",
    "GOFLAGS",
    "PYTEST_ADDOPTS",
    "PYTEST_DISABLE_PLUGIN_AUTOLOAD",
    "COVERAGE_RCFILE",
    "SKIP",
    "PREK_SKIP",
    "PRE_COMMIT_ALLOW_NO_CONFIG",
];
const ENV_REMOVE_PREFIXES: &[&str] = &[
    "GIT_",
    "BASH_FUNC_",
    "LD_",
    "DYLD_",
    "HUSKY",
    "LEFTHOOK",
    "HK_SKIP",
];

pub(crate) struct SanitizedGit<'a> {
    repo_root: &'a Path,
    binary: &'a Path,
    safe_path: &'a OsStr,
}

impl<'a> SanitizedGit<'a> {
    pub(crate) fn new(repo_root: &'a Path, binary: &'a Path, safe_path: &'a OsStr) -> Self {
        Self {
            repo_root,
            binary,
            safe_path,
        }
    }

    pub(crate) fn command(&self) -> Command {
        let mut cmd = Command::new(self.binary);
        remove_runtime_env(&mut cmd);
        cmd.current_dir(self.repo_root)
            .env("GIT_PAGER", "cat")
            .env("GIT_CONFIG_COUNT", "4")
            .env("GIT_CONFIG_KEY_0", "core.fsmonitor")
            .env("GIT_CONFIG_VALUE_0", "false")
            .env("GIT_CONFIG_KEY_1", "core.quotePath")
            .env("GIT_CONFIG_VALUE_1", "false")
            .env("GIT_CONFIG_KEY_2", "diff.relative")
            .env("GIT_CONFIG_VALUE_2", "false")
            .env("GIT_CONFIG_KEY_3", "log.showSignature")
            .env("GIT_CONFIG_VALUE_3", "false")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_LITERAL_PATHSPECS", "1")
            .env("PATH", self.safe_path)
            .env_remove("GIT_CONFIG_PARAMETERS")
            .env_remove("GIT_GLOB_PATHSPECS")
            .env_remove("GIT_NOGLOB_PATHSPECS")
            .env_remove("GIT_ICASE_PATHSPECS")
            .env_remove("GIT_EXTERNAL_DIFF")
            .env_remove("GIT_DIFF_OPTS");
        cmd
    }

    pub(crate) fn run_bytes(&self, args: &[&str]) -> Result<Vec<u8>, String> {
        let out = self
            .command()
            .args(args)
            .output()
            .map_err(|err| format!("failed to execute git {args:?}: {err}"))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(format!(
                "git {} failed ({}): {}",
                args.first().copied().unwrap_or(""),
                out.status,
                stderr.trim()
            ));
        }
        Ok(out.stdout)
    }

    fn run_output(&self, args: &[&str]) -> Result<std::process::Output, String> {
        self.command()
            .args(args)
            .output()
            .map_err(|err| format!("failed to execute git {args:?}: {err}"))
    }

    pub(crate) fn head_or_empty_tree(&self) -> Result<HeadState, String> {
        if let Ok(sha) = self.resolve_commit("HEAD") {
            return Ok(HeadState::Commit(sha));
        }
        let sym = self.run_output(&["symbolic-ref", "--quiet", "HEAD"])?;
        if !sym.status.success() {
            return Err(
                "HEAD is neither a valid commit nor an unborn symbolic ref (fail-closed)"
                    .to_owned(),
            );
        }
        let symref = String::from_utf8(sym.stdout)
            .map_err(|err| format!("git symbolic-ref HEAD returned invalid UTF-8: {err}"))?;
        let symref = symref.trim();
        if symref.is_empty() {
            return Err("git symbolic-ref HEAD returned empty ref (fail-closed)".to_owned());
        }
        self.verify_symref_is_truly_unborn(symref)?;
        let empty_tree_oid = self.compute_empty_tree_oid()?;
        Ok(HeadState::Unborn { empty_tree_oid })
    }

    pub(crate) fn load_merge_heads(&self) -> Result<Option<Vec<String>>, String> {
        let full_path = self.resolve_git_path("MERGE_HEAD")?;
        let meta = match fs::symlink_metadata(&full_path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(format!(
                    "failed to stat MERGE_HEAD '{}' (fail-closed): {err}",
                    full_path.display()
                ));
            }
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(
                "MERGE_HEAD must be a regular file, not a symlink or directory (fail-closed)"
                    .to_owned(),
            );
        }
        let content = read_merge_head_content(&full_path)?;
        let mut parents = Vec::new();
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if !is_valid_hex_sha(trimmed) {
                return Err(format!(
                    "invalid commit SHA '{trimmed}' in MERGE_HEAD (fail-closed)"
                ));
            }
            parents.push(self.resolve_commit(trimmed)?);
        }
        if parents.is_empty() {
            return Err("MERGE_HEAD is empty (fail-closed)".to_owned());
        }
        Ok(Some(parents))
    }

    fn resolve_commit(&self, rev: &str) -> Result<String, String> {
        let target = format!("{rev}^{{commit}}");
        let out = self.run_bytes(&[
            "rev-parse",
            "--verify",
            "--quiet",
            "--end-of-options",
            &target,
        ])?;
        parse_single_sha(&out, &format!("commit '{rev}'"))
    }

    fn resolve_git_path(&self, sub_path: &str) -> Result<PathBuf, String> {
        let raw = self.run_bytes(&["rev-parse", "--git-path", sub_path])?;
        let text = String::from_utf8(raw)
            .map_err(|err| format!("git --git-path '{sub_path}' returned invalid UTF-8: {err}"))?;
        let candidate = Path::new(text.trim_end_matches(['\r', '\n']));
        if candidate.is_absolute() {
            Ok(candidate.to_path_buf())
        } else {
            Ok(self.repo_root.join(candidate))
        }
    }

    fn verify_symref_is_truly_unborn(&self, symref: &str) -> Result<(), String> {
        let loose_path = self.resolve_git_path(symref)?;
        match fs::symlink_metadata(&loose_path) {
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Ok(_) => {
                return Err(format!(
                    "HEAD target ref '{symref}' exists on disk but failed to resolve (corrupt ref, fail-closed)"
                ));
            }
            Err(err) => {
                return Err(format!(
                    "failed to stat HEAD target ref '{symref}' (fail-closed): {err}"
                ));
            }
        }
        self.check_packed_refs_absent(symref)?;
        let verify = self.run_output(&[
            "rev-parse",
            "--verify",
            "--quiet",
            "--end-of-options",
            symref,
        ])?;
        if verify.status.success() {
            return Err(format!(
                "HEAD target ref '{symref}' exists but is not a valid commit (fail-closed)"
            ));
        }
        Ok(())
    }

    fn check_packed_refs_absent(&self, symref: &str) -> Result<(), String> {
        let packed_path = self.resolve_git_path("packed-refs")?;
        let meta = match fs::symlink_metadata(&packed_path) {
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
            Ok(meta) => meta,
            Err(err) => {
                return Err(format!("failed to stat packed-refs (fail-closed): {err}"));
            }
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(
                "packed-refs must be a regular file, not a symlink or directory (fail-closed)"
                    .to_owned(),
            );
        }
        let file = File::open(&packed_path)
            .map_err(|err| format!("failed to open packed-refs (fail-closed): {err}"))?;
        for line_res in BufReader::new(file).lines() {
            let line = line_res.map_err(|err| {
                format!("failed to read packed-refs as UTF-8 (fail-closed): {err}")
            })?;
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('^') {
                continue;
            }
            if let Some((_, ref_name)) = trimmed.split_once(' ')
                && ref_name.trim() == symref
            {
                return Err(format!(
                    "HEAD target ref '{symref}' exists in packed-refs but failed to resolve (corrupt ref, fail-closed)"
                ));
            }
        }
        Ok(())
    }

    fn compute_empty_tree_oid(&self) -> Result<String, String> {
        let mut child = self
            .command()
            .args(["hash-object", "-t", "tree", "--stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|err| format!("failed to spawn git hash-object: {err}"))?;
        drop(child.stdin.take());
        let output = child
            .wait_with_output()
            .map_err(|err| format!("failed to wait on git hash-object: {err}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("git hash-object failed: {stderr}"));
        }
        parse_single_sha(&output.stdout, "empty tree OID")
    }
}

pub(crate) fn remove_runtime_env(command: &mut Command) {
    for (key, _) in std::env::vars_os() {
        if should_remove_env_key(&key) {
            command.env_remove(&key);
        }
    }
}

fn should_remove_env_key(key: &OsStr) -> bool {
    let bytes = key.as_encoded_bytes();
    if ENV_REMOVE_EXACT
        .iter()
        .any(|name| ascii_eq(bytes, name.as_bytes()))
    {
        return true;
    }
    if ENV_REMOVE_PREFIXES
        .iter()
        .any(|prefix| ascii_starts_with(bytes, prefix.as_bytes()))
    {
        return true;
    }
    (ascii_starts_with(bytes, b"CARGO_") && ascii_ends_with(bytes, b"RUSTFLAGS"))
        || (ascii_starts_with(bytes, b"CARGO_TARGET_") && ascii_ends_with(bytes, b"_RUNNER"))
        || ascii_starts_with(bytes, b"CARGO_BUILD_RUSTC")
        || (ascii_starts_with(bytes, b"RUSTC_") && ascii_ends_with(bytes, b"WRAPPER"))
}

#[cfg(unix)]
fn ascii_eq(left: &[u8], right: &[u8]) -> bool {
    left == right
}

#[cfg(not(unix))]
fn ascii_eq(left: &[u8], right: &[u8]) -> bool {
    left.eq_ignore_ascii_case(right)
}

#[cfg(unix)]
fn ascii_starts_with(haystack: &[u8], prefix: &[u8]) -> bool {
    haystack.starts_with(prefix)
}

#[cfg(not(unix))]
fn ascii_starts_with(haystack: &[u8], prefix: &[u8]) -> bool {
    haystack.len() >= prefix.len()
        && haystack
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

#[cfg(unix)]
fn ascii_ends_with(haystack: &[u8], suffix: &[u8]) -> bool {
    haystack.ends_with(suffix)
}

#[cfg(not(unix))]
fn ascii_ends_with(haystack: &[u8], suffix: &[u8]) -> bool {
    haystack.len() >= suffix.len()
        && haystack
            .get(haystack.len() - suffix.len()..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
}

fn read_merge_head_content(path: &Path) -> Result<String, String> {
    let file = File::open(path)
        .map_err(|err| format!("failed to open MERGE_HEAD (fail-closed): {err}"))?;
    let mut buf = Vec::new();
    file.take(MAX_MERGE_HEAD_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| format!("failed to read MERGE_HEAD (fail-closed): {err}"))?;
    if buf.len() as u64 > MAX_MERGE_HEAD_BYTES {
        return Err("MERGE_HEAD exceeds size limit (fail-closed)".to_owned());
    }
    String::from_utf8(buf)
        .map_err(|err| format!("MERGE_HEAD is not valid UTF-8 (fail-closed): {err}"))
}

fn parse_single_sha(bytes: &[u8], label: &str) -> Result<String, String> {
    let text = std::str::from_utf8(bytes)
        .map_err(|err| format!("git returned non-UTF-8 {label}: {err}"))?;
    let sha = text.trim();
    if !is_valid_hex_sha(sha) {
        return Err(format!("invalid {label} '{sha}' (fail-closed)"));
    }
    Ok(sha.to_owned())
}

fn is_valid_hex_sha(value: &str) -> bool {
    (value.len() == 40 || value.len() == 64) && value.bytes().all(|b| b.is_ascii_hexdigit())
}
