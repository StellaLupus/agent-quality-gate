//! Direct check-command execution with hard timeout for `AGY_STOP_CHECK=1` /
//! `proof_of_done.run_check_in_stop_hook`.

use std::ffi::OsStr;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use super::DEFAULT_CHECK_CMD_PATTERNS;

/// Default timeout (`120` seconds) for direct check-command execution in `Stop`.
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
