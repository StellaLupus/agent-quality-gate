//! Sanitized check-command execution for `quality-guard run-check` and `verify` Contour A.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::audit::current_timestamp_ms;
use crate::audit::state_dir::{
    StateDirError, check_target_replaceable, probe_dir_writable, resolve_state_dir,
    verify_no_symlink_ancestors,
};
use crate::git_diff::plumbing::GitExec;
use crate::onboarding::workspace::find_repo_root;
use crate::policy::config::validate_project_config;
use crate::policy::{
    EmbeddedPolicies, GuardEnv, ProjectConfig, parse_json_no_duplicates,
    read_verified_regular_bytes,
};

use super::git_sanitized::remove_runtime_env;
use super::stop::compute_receipt_fingerprint_with;
use super::{DEFAULT_CHECK_CMD_PATTERNS, Receipt, write_receipt};

/// Default timeout (`120` seconds) for bounded check-command execution (used by `verify` Contour A).
pub const DEFAULT_STOP_CHECK_TIMEOUT: Duration = Duration::from_secs(120);

const POLL_INTERVAL: Duration = Duration::from_millis(25);
const MAX_CAPTURE_BYTES: usize = 64 * 1024;
const MAX_TAIL_BYTES: usize = 2048;

/// Selects the first non-empty configured check command pattern, or defaults to `./scripts/check.sh`.
#[must_use]
pub fn select_check_command(patterns: &[String]) -> &str {
    patterns
        .iter()
        .map(String::as_str)
        .find(|s| !s.trim().is_empty())
        .unwrap_or(DEFAULT_CHECK_CMD_PATTERNS[0])
}

/// Runs `cmd` via `sh -c` in `repo_root` with a hard `timeout`.
///
/// On timeout, terminates the child process (`kill` + `wait`) and returns `Err`.
/// On non-zero exit, returns `Err` containing up to `2 KiB` of the combined output tail.
///
/// # Errors
///
/// Returns an error if spawning fails, the command times out, or it exits with non-zero status.
pub fn run_check_command_with_timeout(
    repo_root: &Path,
    cmd: &str,
    timeout: Duration,
) -> Result<(), String> {
    run_check_command_with_timeout_env(repo_root, cmd, timeout, &[], &[], &[])
}

/// Runs `cmd` via `sh -c` in `repo_root` with a hard `timeout` and sanitized environment.
///
/// Before applying `env_overrides`, removes every exact variable listed in `env_removals`
/// and every process environment variable whose name starts with any prefix in
/// `env_remove_prefixes` (for example `"GIT_"`).
///
/// # Errors
///
/// Returns an error if spawning fails, the command times out, or it exits with non-zero status.
pub(crate) fn run_check_command_with_timeout_env(
    repo_root: &Path,
    cmd: &str,
    timeout: Duration,
    env_overrides: &[(&str, &OsStr)],
    env_removals: &[&str],
    env_remove_prefixes: &[&str],
) -> Result<(), String> {
    let mut command = Command::new("sh");
    command
        .arg("-c")
        .arg(cmd)
        .current_dir(repo_root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    for key in env_removals {
        command.env_remove(key);
    }
    if !env_remove_prefixes.is_empty() {
        for (key, _) in std::env::vars_os() {
            let key_bytes = key.as_encoded_bytes();
            if env_remove_prefixes
                .iter()
                .any(|prefix| key_bytes.starts_with(prefix.as_bytes()))
            {
                command.env_remove(&key);
            }
        }
    }
    for (key, val) in env_overrides {
        command.env(key, val);
    }

    let mut child = command
        .spawn()
        .map_err(|err| format!("failed to spawn check command '{cmd}': {err}"))?;

    let stdout_rx = child.stdout.take().map(spawn_bounded_reader);
    let stderr_rx = child.stderr.take().map(spawn_bounded_reader);

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "check command '{cmd}' timed out after {}ms (killed)",
                        timeout.as_millis()
                    ));
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                thread::sleep(POLL_INTERVAL.min(remaining));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("failed while waiting for '{cmd}': {err}"));
            }
        }
    };

    let stdout_bytes = drain_reader_by_deadline(stdout_rx, deadline, cmd, timeout)?;
    let stderr_bytes = drain_reader_by_deadline(stderr_rx, deadline, cmd, timeout)?;

    if status.success() {
        return Ok(());
    }

    let tail = format_output_tail(&stdout_bytes, &stderr_bytes);
    if tail.is_empty() {
        Err(format!("check command '{cmd}' failed ({status})"))
    } else {
        Err(format!("check command '{cmd}' failed ({status}): {tail}"))
    }
}

const CONFIG_REL: &str = ".quality-gate.json";
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
#[cfg(unix)]
const UNSAFE_PATH_ROOTS: &[&str] = &["/tmp", "/var/tmp", "/dev/shm"];
#[cfg(not(unix))]
const UNSAFE_PATH_ROOTS: &[&str] = &[];

/// Runs the configured `proof_of_done.check_cmd_patterns[0]` in the repository root,
/// streams its output, verifies the worktree fingerprint is unchanged, and atomically
/// writes a proof-of-done receipt.
///
/// # Errors
///
/// Returns an error if the repository/config is invalid, the command pattern is empty,
/// the command fails or mutates the worktree, or the receipt cannot be persisted.
pub fn run_checked_command(cwd: &Path, env: &GuardEnv) -> Result<(), String> {
    let repo_root = find_repo_root(cwd)?;
    let cfg = load_run_check_config(&repo_root)?;
    let cmd = select_explicit_check_command(&cfg.proof_of_done.check_cmd_patterns)?;
    if env.state_home.is_none() {
        return Err(
            "failed to persist check receipt: no valid HOME/state_home (fail-closed)".to_owned(),
        );
    }
    verify_receipt_storage_writable(env, &repo_root)?;
    let safe_path = build_safe_path(std::env::var_os("PATH").as_deref(), &repo_root)?;
    let git_bin = resolve_safe_git(&safe_path, &repo_root)?;
    let git_exec = GitExec::Explicit {
        binary: &git_bin,
        safe_path: &safe_path,
    };
    let sha_before = compute_receipt_fingerprint_with(&repo_root, git_exec)?;
    run_streaming_shell(&repo_root, cmd, &safe_path)?;
    let sha_after = compute_receipt_fingerprint_with(&repo_root, git_exec)?;
    if sha_before != sha_after {
        return Err(format!(
            "check command '{cmd}' mutated repository worktree (fail-closed)"
        ));
    }
    let receipt = Receipt {
        worktree_sha256: sha_after,
        command: cmd.to_owned(),
        timestamp_ms: current_timestamp_ms(),
    };
    match write_receipt(env, &repo_root, &receipt) {
        Ok(true) => Ok(()),
        Ok(false) => Err(
            "failed to persist check receipt: no valid HOME/state_home (fail-closed)".to_owned(),
        ),
        Err(err) => Err(format!(
            "failed to persist check receipt (fail-closed): {err}"
        )),
    }
}

fn verify_receipt_storage_writable(env: &GuardEnv, repo_root: &Path) -> Result<(), String> {
    let Some(dir) = resolve_state_dir(env, Some(super::RECEIPTS_SUBDIR), true)
        .map_err(|err| format_preflight_error(&err))?
    else {
        return Err(
            "failed to persist check receipt: no valid HOME/state_home (fail-closed)".to_owned(),
        );
    };
    let target = dir.join(super::receipt_filename(repo_root));
    check_target_replaceable(&target).map_err(|err| format_preflight_error(&err))?;
    probe_dir_writable(&dir).map_err(|err| format_preflight_error(&err))?;
    Ok(())
}

fn format_preflight_error(err: &StateDirError) -> String {
    if err.is_readonly_or_permission() {
        format!(
            "failed to persist check receipt (fail-closed): {} — ask the user to allow write access to `~/.local/state/agent-quality-gate` or run `quality-guard run-check` outside the sandbox",
            err.message()
        )
    } else {
        format!(
            "failed to persist check receipt (fail-closed): {}",
            err.message()
        )
    }
}

fn select_explicit_check_command(patterns: &[String]) -> Result<&str, String> {
    patterns
        .first()
        .map(String::as_str)
        .filter(|cmd| !cmd.trim().is_empty())
        .ok_or_else(|| {
            "proof_of_done.check_cmd_patterns[0] is missing or empty (fail-closed)".to_owned()
        })
}

fn load_run_check_config(repo_root: &Path) -> Result<ProjectConfig, String> {
    let path = repo_root.join(CONFIG_REL);
    verify_no_symlink_ancestors(repo_root, &path)?;
    let meta = fs::symlink_metadata(&path)
        .map_err(|err| format!("missing or unreadable {CONFIG_REL} (fail-closed): {err}"))?;
    let bytes = read_verified_regular_bytes(&path, &meta, MAX_CONFIG_BYTES, CONFIG_REL)
        .map_err(|err| err.to_string())?;
    let raw = String::from_utf8(bytes)
        .map_err(|err| format!("{CONFIG_REL} is not valid UTF-8 (fail-closed): {err}"))?;
    let cfg: ProjectConfig = parse_json_no_duplicates(&raw)
        .map_err(|err| format!("invalid {CONFIG_REL} (fail-closed): {err}"))?;
    let embedded = EmbeddedPolicies::load().map_err(|err| err.to_string())?;
    validate_project_config(&cfg, &embedded, env!("CARGO_PKG_VERSION"))
        .map_err(|err| err.to_string())?;
    Ok(cfg)
}

fn run_streaming_shell(repo_root: &Path, cmd: &str, safe_path: &OsStr) -> Result<(), String> {
    #[cfg(unix)]
    let mut command = shell_command(cmd);
    #[cfg(not(unix))]
    let mut command = shell_command(cmd)?;
    command
        .current_dir(repo_root)
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    configure_sanitized_env(&mut command, safe_path);
    let status = command
        .status()
        .map_err(|err| format!("failed to spawn check command '{cmd}': {err}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "check command '{cmd}' failed ({status}, fail-closed)"
        ))
    }
}

#[cfg(unix)]
fn shell_command(cmd: &str) -> Command {
    let mut command = Command::new("/bin/sh");
    command.arg("-c").arg(cmd);
    command
}

#[cfg(not(unix))]
fn shell_command(cmd: &str) -> Result<Command, String> {
    let root = std::env::var_os("SystemRoot")
        .ok_or_else(|| "SystemRoot is not set; cannot resolve absolute cmd.exe".to_owned())?;
    let root_path = std::path::PathBuf::from(&root);
    if !root_path.is_absolute() {
        return Err("SystemRoot is not absolute (fail-closed)".to_owned());
    }
    let full = root_path.join("System32").join("cmd.exe");
    let meta = fs::symlink_metadata(&full)
        .map_err(|err| format!("cannot stat absolute cmd.exe (fail-closed): {err}"))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("absolute cmd.exe is not a regular file (fail-closed)".to_owned());
    }
    let mut command = Command::new(full);
    command.arg("/C").arg(cmd);
    Ok(command)
}

fn configure_sanitized_env(command: &mut Command, safe_path: &OsStr) {
    remove_runtime_env(command);
    command.env("PATH", safe_path);
}

fn resolve_safe_git(safe_path: &OsStr, repo_root: &Path) -> Result<std::path::PathBuf, String> {
    let canonical_repo = match fs::canonicalize(repo_root) {
        Ok(path) => path,
        Err(_) => repo_root.to_path_buf(),
    };
    let exe = if cfg!(windows) { "git.exe" } else { "git" };
    for dir in std::env::split_paths(safe_path) {
        let candidate = dir.join(exe);
        if let Some(resolved) = resolve_safe_git_binary(&candidate, repo_root, &canonical_repo) {
            return Ok(resolved);
        }
    }
    Err("unable to locate safe absolute git executable in sanitized PATH (fail-closed)".to_owned())
}

fn resolve_safe_git_binary(
    path: &Path,
    repo_root: &Path,
    canonical_repo: &Path,
) -> Option<std::path::PathBuf> {
    if !path.is_absolute() {
        return None;
    }
    let meta = fs::symlink_metadata(path).ok()?;
    let (resolved, target_meta) = if meta.file_type().is_symlink() {
        let canonical = fs::canonicalize(path).ok()?;
        if canonical.starts_with(repo_root)
            || canonical.starts_with(canonical_repo)
            || is_under_unsafe_path_root(&canonical)
        {
            return None;
        }
        let canon_meta = fs::metadata(&canonical).ok()?;
        (canonical, canon_meta)
    } else {
        (path.to_path_buf(), meta)
    };
    if !target_meta.file_type().is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if target_meta.permissions().mode() & 0o111 == 0 || is_world_writable(&target_meta) {
            return None;
        }
    }
    Some(resolved)
}

fn build_safe_path(original: Option<&OsStr>, repo_root: &Path) -> Result<OsString, String> {
    let canonical_repo = match fs::canonicalize(repo_root) {
        Ok(path) => path,
        Err(_) => repo_root.to_path_buf(),
    };
    let mut safe: Vec<std::path::PathBuf> = Vec::new();
    if let Some(raw) = original {
        for entry in std::env::split_paths(raw) {
            if is_safe_path_entry(&entry, repo_root, &canonical_repo) {
                safe.push(entry);
            }
        }
    }
    if safe.is_empty() {
        return Ok(default_safe_path());
    }
    std::env::join_paths(&safe)
        .map_err(|err| format!("failed to construct sanitized PATH (fail-closed): {err}"))
}

fn is_safe_path_entry(entry: &Path, repo_root: &Path, canonical_repo: &Path) -> bool {
    if entry.as_os_str().is_empty() || !entry.is_absolute() {
        return false;
    }
    if entry.starts_with(repo_root) || entry.starts_with(canonical_repo) {
        return false;
    }
    if is_under_unsafe_path_root(entry) {
        return false;
    }
    let Ok(meta) = fs::metadata(entry) else {
        return false;
    };
    if !meta.is_dir() || is_world_writable(&meta) {
        return false;
    }
    let Ok(canonical) = fs::canonicalize(entry) else {
        return false;
    };
    if canonical.starts_with(repo_root)
        || canonical.starts_with(canonical_repo)
        || is_under_unsafe_path_root(&canonical)
    {
        return false;
    }
    let Ok(canon_meta) = fs::metadata(&canonical) else {
        return false;
    };
    !is_world_writable(&canon_meta)
}

fn is_under_unsafe_path_root(path: &Path) -> bool {
    UNSAFE_PATH_ROOTS.iter().any(|root| {
        let root_path = Path::new(root);
        if path.starts_with(root_path) {
            return true;
        }
        fs::canonicalize(root_path).is_ok_and(|canon| path.starts_with(&canon))
    })
}

#[cfg(unix)]
fn is_world_writable(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    (meta.permissions().mode() & 0o002) != 0
}

#[cfg(not(unix))]
fn is_world_writable(_meta: &fs::Metadata) -> bool {
    false
}

#[cfg(unix)]
fn default_safe_path() -> OsString {
    OsString::from("/usr/bin:/bin")
}

#[cfg(not(unix))]
fn default_safe_path() -> OsString {
    OsString::from(r"C:\Windows\System32")
}

fn drain_reader_by_deadline(
    rx: Option<mpsc::Receiver<Vec<u8>>>,
    deadline: Instant,
    cmd: &str,
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    let Some(rx) = rx else {
        return Ok(Vec::new());
    };
    let remaining = deadline.saturating_duration_since(Instant::now());
    match rx.recv_timeout(remaining) {
        Ok(bytes) => Ok(bytes),
        Err(mpsc::RecvTimeoutError::Timeout) => Err(format!(
            "check command '{cmd}' timed out after {}ms while draining output pipes",
            timeout.as_millis()
        )),
        Err(mpsc::RecvTimeoutError::Disconnected) => Ok(Vec::new()),
    }
}

fn spawn_bounded_reader<R: Read + Send + 'static>(mut reader: R) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.len() > MAX_CAPTURE_BYTES {
                        let drop_len = buf.len() - MAX_TAIL_BYTES;
                        buf.drain(..drop_len);
                    }
                }
            }
        }
        let _ = tx.send(buf);
    });
    rx
}

fn format_output_tail(stdout_bytes: &[u8], stderr_bytes: &[u8]) -> String {
    let mut combined = String::new();
    let stdout_text = String::from_utf8_lossy(stdout_bytes);
    let stderr_text = String::from_utf8_lossy(stderr_bytes);
    if !stdout_text.trim().is_empty() {
        combined.push_str(stdout_text.trim());
    }
    if !stderr_text.trim().is_empty() {
        if !combined.is_empty() {
            combined.push_str(" | ");
        }
        combined.push_str(stderr_text.trim());
    }
    if combined.len() <= MAX_TAIL_BYTES {
        return combined;
    }
    let mut start = combined.len() - MAX_TAIL_BYTES;
    while start < combined.len() && !combined.is_char_boundary(start) {
        start += 1;
    }
    combined[start..].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn is_safe_git_binary_rejects_world_writable_git() -> Result<(), String> {
        use std::os::unix::fs::PermissionsExt as _;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|err| err.to_string())?
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("qg-safe-git-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).map_err(|err| err.to_string())?;
        let git = dir.join("git");
        let fake_repo = dir.join("repo");
        fs::write(&git, "#!/bin/sh\nexit 0\n").map_err(|err| err.to_string())?;
        fs::set_permissions(&git, fs::Permissions::from_mode(0o777))
            .map_err(|err| err.to_string())?;
        assert!(
            resolve_safe_git_binary(&git, &fake_repo, &fake_repo).is_none(),
            "world-writable git must be rejected"
        );
        fs::set_permissions(&git, fs::Permissions::from_mode(0o755))
            .map_err(|err| err.to_string())?;
        assert!(
            resolve_safe_git_binary(&git, &fake_repo, &fake_repo).is_some(),
            "regular executable git allowed"
        );
        // Symlink pointing into /tmp (unsafe root) must be rejected.
        let bad_link = dir.join("git-link-tmp");
        std::os::unix::fs::symlink(&git, &bad_link).map_err(|err| err.to_string())?;
        assert!(
            resolve_safe_git_binary(&bad_link, &fake_repo, &fake_repo).is_none(),
            "symlink to /tmp git must be rejected"
        );
        // Symlink pointing to safe system git (e.g. /usr/bin/git) must be allowed.
        let sys_git = Path::new("/usr/bin/git");
        if sys_git.is_file() {
            let good_link = dir.join("git-link-sys");
            std::os::unix::fs::symlink(sys_git, &good_link).map_err(|err| err.to_string())?;
            assert!(
                resolve_safe_git_binary(&good_link, &fake_repo, &fake_repo).is_some(),
                "symlink to safe system git must be allowed"
            );
        }
        fs::remove_dir_all(&dir).map_err(|err| err.to_string())?;
        Ok(())
    }

    #[test]
    fn run_check_command_with_timeout_kills_hanging_child() {
        let tmp = std::env::temp_dir();
        let started = Instant::now();
        let res = run_check_command_with_timeout(&tmp, "exec sleep 30", Duration::from_millis(150));
        let elapsed = started.elapsed();
        assert!(res.is_err(), "hanging command must time out");
        if let Err(msg) = res {
            assert!(
                msg.contains("timed out"),
                "expected timeout reason, got: {msg}"
            );
        }
        assert!(
            elapsed < Duration::from_secs(5),
            "timeout must kill child promptly, took {elapsed:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn run_check_command_with_timeout_bounds_pipe_drain_when_grandchild_holds_fd() {
        let tmp = std::env::temp_dir();
        let started = Instant::now();
        // Child spawns a background grandchild that keeps stdout open, then exits immediately.
        let res =
            run_check_command_with_timeout(&tmp, "sleep 20 & exit 0", Duration::from_millis(200));
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(5),
            "pipe drain must not block until grandchild exits, took {elapsed:?}"
        );
        let err = res
            .err()
            .unwrap_or_else(|| "expected fail-closed timeout error".to_owned());
        assert!(
            err.contains("timed out") && err.contains("draining output pipes"),
            "expected fail-closed pipe drain timeout, got: {err}"
        );
    }

    #[test]
    fn run_check_command_with_timeout_env_strips_git_prefixes_and_applies_overrides()
    -> Result<(), Box<dyn std::error::Error>> {
        let exe = std::env::current_exe()?;
        let output = Command::new(&exe)
            .args([
                "--exact",
                "proof::exec::tests::child_verify_git_env_strip",
                "--ignored",
                "--nocapture",
            ])
            .env("GIT_DIR", "/tmp/fake-git-dir")
            .env("GIT_INDEX_FILE", "/tmp/fake-index")
            .env("GIT_WORK_TREE", "/tmp/fake-worktree")
            .env("QG_TEST_REMOVED", "must-be-removed")
            .output()?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "child git env strip test failed: stdout={stdout}, stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            stdout.contains("1 passed"),
            "expected child test to run 1 passed test, got stdout={stdout}"
        );
        Ok(())
    }

    #[test]
    #[ignore = "invoked in child process with GIT_* vars by run_check_command_with_timeout_env_strips_git_prefixes_and_applies_overrides"]
    fn child_verify_git_env_strip() {
        assert_eq!(
            std::env::var("GIT_DIR").ok().as_deref(),
            Some("/tmp/fake-git-dir")
        );
        assert_eq!(
            std::env::var("GIT_INDEX_FILE").ok().as_deref(),
            Some("/tmp/fake-index")
        );
        assert_eq!(
            std::env::var("GIT_WORK_TREE").ok().as_deref(),
            Some("/tmp/fake-worktree")
        );
        assert_eq!(
            std::env::var("QG_TEST_REMOVED").ok().as_deref(),
            Some("must-be-removed")
        );

        let tmp = std::env::temp_dir();
        let res = run_check_command_with_timeout_env(
            &tmp,
            "test -z \"${GIT_DIR:-}\" && test -z \"${GIT_INDEX_FILE:-}\" && test -z \"${GIT_WORK_TREE:-}\" && test -z \"${QG_TEST_REMOVED:-}\" && test \"${QG_TEST_OVERRIDE:-}\" = \"ok\"",
            Duration::from_secs(5),
            &[("QG_TEST_OVERRIDE", OsStr::new("ok"))],
            &["QG_TEST_REMOVED"],
            &["GIT_"],
        );
        assert!(res.is_ok(), "env sanitization check failed: {res:?}");
    }
}
