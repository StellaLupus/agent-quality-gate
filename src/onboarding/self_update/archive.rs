//! Isolated temporary directory, `SHA256SUMS` verification, `tar` extraction, and `--version` smoke test.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{ErrorKind, Read as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use semver::Version;
use sha2::{Digest as _, Sha256};

const SMOKE_TIMEOUT: Duration = Duration::from_secs(5);
const POLL_INTERVAL: Duration = Duration::from_millis(25);
const MAX_SMOKE_STDOUT_BYTES: usize = 4096;

/// RAII guard for an isolated `0700` temporary working directory.
pub(crate) struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    pub(crate) fn create(base_override: Option<&Path>) -> Result<Self, String> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let raw_base = base_override.map_or_else(std::env::temp_dir, Path::to_path_buf);
        let base = if raw_base.is_absolute() {
            raw_base
        } else {
            let cwd = std::env::current_dir().map_err(|err| {
                format!("failed to resolve current directory for self-update temp base: {err}")
            })?;
            cwd.join(raw_base)
        };
        let pid = std::process::id();
        for _ in 0..64 {
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = base.join(format!("qg-self-update-{pid}-{seq}"));
            match create_new_dir_0700(&candidate) {
                Ok(()) => {
                    let guard = Self { path: candidate };
                    enforce_dir_mode_0700(&guard.path)?;
                    return Ok(guard);
                }
                Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
                Err(err) => {
                    return Err(format!(
                        "failed to create isolated self-update temp directory '{}': {err}",
                        candidate.display()
                    ));
                }
            }
        }
        Err("failed to allocate unique temporary directory for self-update".to_owned())
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn create_new_dir_0700(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        fs::DirBuilder::new().mode(0o700).create(path)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(path)
    }
}

fn enforce_dir_mode_0700(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|err| {
            format!(
                "failed to enforce 0700 permissions on temp directory '{}': {err}",
                path.display()
            )
        })
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

/// Parses a `SHA256SUMS` manifest (supporting `  `, ` *`, and `CRLF`) and returns
/// the expected lowercase hex digest for `expected_filename`.
///
/// # Errors
///
/// Returns a fail-closed error on malformed lines, duplicate filenames, or missing target entry.
#[doc(hidden)]
pub fn parse_sha256sums(content: &str, expected_filename: &str) -> Result<String, String> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut target_hash: Option<String> = None;

    for (idx, raw_line) in content.lines().enumerate() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let (hex_part, rest) = line
            .split_once(' ')
            .ok_or_else(|| format!("malformed SHA256SUMS line {}", idx + 1))?;
        if hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("invalid SHA-256 hex digest on line {}", idx + 1));
        }
        let filename = rest
            .strip_prefix(' ')
            .or_else(|| rest.strip_prefix('*'))
            .ok_or_else(|| format!("invalid SHA256SUMS separator on line {}", idx + 1))?;
        if filename.is_empty()
            || filename
                .chars()
                .any(|ch| ch == '/' || ch == '\\' || ch.is_control() || ch.is_whitespace())
        {
            return Err(format!(
                "invalid filename '{filename}' in SHA256SUMS line {}",
                idx + 1
            ));
        }
        if !seen.insert(filename.to_owned()) {
            return Err(format!(
                "duplicate filename '{filename}' in SHA256SUMS (fail-closed)"
            ));
        }
        if filename == expected_filename {
            target_hash = Some(hex_part.to_ascii_lowercase());
        }
    }

    target_hash.ok_or_else(|| {
        format!("archive '{expected_filename}' not found in SHA256SUMS (fail-closed)")
    })
}

pub(crate) fn verify_file_sha256(path: &Path, expected_hex: &str) -> Result<(), String> {
    let mut file = File::open(path).map_err(|err| {
        format!(
            "failed to open archive '{}' for hashing: {err}",
            path.display()
        )
    })?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buf)
            .map_err(|err| format!("failed to read archive '{}': {err}", path.display()))?;
        if read == 0 {
            break;
        }
        let slice = buf
            .get(..read)
            .ok_or_else(|| "internal hash buffer slice out of bounds".to_owned())?;
        hasher.update(slice);
    }
    let digest = hasher.finalize();
    let mut actual = String::with_capacity(64);
    for byte in digest {
        let _ = write!(actual, "{byte:02x}");
    }
    if actual != expected_hex {
        return Err(format!(
            "SHA-256 mismatch for '{}': expected {expected_hex}, got {actual} (fail-closed)",
            path.display()
        ));
    }
    Ok(())
}

pub(crate) fn extract_and_smoke_test(
    extract_dir: &Path,
    archive_rel_name: &str,
    bin_name: &str,
    target_version: &Version,
) -> Result<PathBuf, String> {
    let (tar_bin, tar_flag) = if cfg!(windows) {
        ("tar.exe", "-xzf")
    } else {
        ("tar", "-xzof")
    };
    let output = Command::new(tar_bin)
        .current_dir(extract_dir)
        .args([tar_flag, archive_rel_name, bin_name])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|err| format!("failed to execute {tar_bin}: {err}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "{tar_bin} extraction failed ({}): {}",
            output.status,
            stderr.trim()
        ));
    }

    let extracted_bin = extract_dir.join(bin_name);
    verify_extracted_binary_metadata(&extracted_bin)?;
    run_version_smoke_test(&extracted_bin, target_version)?;
    Ok(extracted_bin)
}

fn verify_extracted_binary_metadata(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|err| format!("extracted binary '{}' missing: {err}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "extracted payload '{}' is not a regular file (fail-closed)",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        if meta.nlink() != 1 {
            return Err(format!(
                "extracted binary '{}' has unexpected hardlinks (nlink={}) (fail-closed)",
                path.display(),
                meta.nlink()
            ));
        }
        // Strip suid/sgid and enforce owner-only rwx before running --version smoke test.
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|err| {
            format!(
                "failed to set 0700 permissions on extracted binary '{}': {err}",
                path.display()
            )
        })?;
    }
    Ok(())
}

fn run_version_smoke_test(bin: &Path, target_version: &Version) -> Result<(), String> {
    let mut child = Command::new(bin)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|err| {
            format!(
                "failed to spawn extracted binary '{}': {err}",
                bin.display()
            )
        })?;

    let stdout_rx = child.stdout.take().map(spawn_bounded_stdout_reader);
    let deadline = Instant::now() + SMOKE_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(
                        "extracted binary --version smoke test timed out after 5s".to_owned()
                    );
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                thread::sleep(POLL_INTERVAL.min(remaining));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("failed waiting on extracted binary: {err}"));
            }
        }
    };
    let bytes = match stdout_rx {
        Some(rx) => {
            let remaining = deadline.saturating_duration_since(Instant::now());
            rx.recv_timeout(remaining).map_err(|_| {
                "timed out reading --version stdout from extracted binary".to_owned()
            })?
        }
        None => Vec::new(),
    };
    if !status.success() {
        return Err(format!(
            "extracted binary --version exited with non-zero status ({status})"
        ));
    }
    let stdout = String::from_utf8(bytes)
        .map_err(|_| "extracted binary --version emitted non-UTF-8 output".to_owned())?;
    let expected = format!("quality-guard {target_version}");
    if stdout.trim() != expected {
        return Err(format!(
            "extracted binary --version mismatch: expected '{expected}', got '{}'",
            stdout.trim()
        ));
    }
    Ok(())
}

fn spawn_bounded_stdout_reader<R: std::io::Read + Send + 'static>(
    mut reader: R,
) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buf = Vec::new();
        let mut handle = (&mut reader).take(MAX_SMOKE_STDOUT_BYTES as u64);
        let _ = handle.read_to_end(&mut buf);
        let _ = tx.send(buf);
    });
    rx
}
