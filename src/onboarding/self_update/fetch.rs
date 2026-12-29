//! Mirror URL normalization and bounded `curl` / offline fixture transport.

use std::fs::{self, File};
use std::io::{Read as _, Write as _};
use std::path::Path;
use std::process::{Command, Stdio};

use super::SelfUpdateOptions;

/// Default HTTPS release mirror base URL.
pub const DEFAULT_MIRROR_URL: &str = "https://github.com/StellaLupus/agent-quality-gate/releases";

pub(crate) const MAX_VERSION_BYTES: u64 = 256;
pub(crate) const MAX_SHA256SUMS_BYTES: u64 = 64 * 1024;
pub(crate) const MAX_ARCHIVE_BYTES: u64 = 64 * 1024 * 1024;

/// Normalizes and validates `QUALITY_GUARD_MIRROR_URL`.
///
/// Returns `(normalized_base_url, is_http)`.
///
/// # Errors
///
/// Returns a fail-closed error for disallowed schemes, credentials, queries, fragments,
/// whitespace/control characters, or empty hosts.
#[doc(hidden)]
pub fn normalize_mirror_url(raw: &str) -> Result<(String, bool), String> {
    if raw.is_empty()
        || raw
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace() || ch == '?' || ch == '#' || ch == '\\')
    {
        return Err(format!(
            "invalid QUALITY_GUARD_MIRROR_URL '{raw}': must not be empty or contain spaces, control chars, '?', '#', or '\\'"
        ));
    }

    let (scheme, rest, is_http) = if let Some(rest) = raw.strip_prefix("https://") {
        ("https", rest, false)
    } else if let Some(rest) = raw.strip_prefix("http://") {
        ("http", rest, true)
    } else {
        return Err(format!(
            "invalid QUALITY_GUARD_MIRROR_URL '{raw}': only https:// and http:// schemes are permitted"
        ));
    };

    let (authority, path) = match rest.split_once('/') {
        Some((auth, tail)) => (auth, tail),
        None => (rest, ""),
    };
    validate_authority(authority, raw)?;

    let trimmed_path = path.trim_end_matches('/');
    let stripped = trimmed_path
        .strip_suffix("/download")
        .or_else(|| (trimmed_path == "download").then_some(""))
        .unwrap_or(trimmed_path)
        .trim_end_matches('/');

    let normalized = if stripped.is_empty() {
        format!("{scheme}://{authority}")
    } else {
        format!("{scheme}://{authority}/{stripped}")
    };
    Ok((normalized, is_http))
}

fn validate_authority(authority: &str, raw: &str) -> Result<(), String> {
    if authority.is_empty() {
        return Err(format!(
            "invalid QUALITY_GUARD_MIRROR_URL '{raw}': empty host"
        ));
    }
    if authority.contains('@') {
        return Err(format!(
            "invalid QUALITY_GUARD_MIRROR_URL '{raw}': embedded credentials are forbidden"
        ));
    }
    if let Some(ipv6_rest) = authority.strip_prefix('[') {
        let Some((host, after)) = ipv6_rest.split_once(']') else {
            return Err(format!(
                "invalid QUALITY_GUARD_MIRROR_URL '{raw}': malformed IPv6 host"
            ));
        };
        if host.is_empty() {
            return Err(format!(
                "invalid QUALITY_GUARD_MIRROR_URL '{raw}': empty IPv6 host"
            ));
        }
        if let Some(port) = after.strip_prefix(':') {
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!(
                    "invalid QUALITY_GUARD_MIRROR_URL '{raw}': invalid port"
                ));
            }
        } else if !after.is_empty() {
            return Err(format!(
                "invalid QUALITY_GUARD_MIRROR_URL '{raw}': invalid authority"
            ));
        }
        return Ok(());
    }
    if let Some((host, port)) = authority.split_once(':')
        && (host.is_empty() || port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(format!(
            "invalid QUALITY_GUARD_MIRROR_URL '{raw}': invalid host or port"
        ));
    }
    Ok(())
}

pub(crate) fn resolve_mirror_url(opts: &SelfUpdateOptions) -> Result<(String, bool), String> {
    if let Some(explicit) = &opts.mirror_url {
        return normalize_mirror_url(explicit);
    }
    match std::env::var("QUALITY_GUARD_MIRROR_URL") {
        Ok(val) if !val.is_empty() => normalize_mirror_url(&val),
        Ok(_) | Err(std::env::VarError::NotPresent) => normalize_mirror_url(DEFAULT_MIRROR_URL),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err("QUALITY_GUARD_MIRROR_URL contains non-UTF-8 characters (fail-closed)".to_owned())
        }
    }
}

/// Builds deterministic `curl` / `curl.exe` arguments without shell single-quoting.
#[doc(hidden)]
#[must_use]
pub fn build_curl_args(
    url: &str,
    output_path: &Path,
    is_http: bool,
    max_bytes: u64,
) -> Vec<String> {
    let mut args = vec![
        "--fail".to_owned(),
        "--silent".to_owned(),
        "--show-error".to_owned(),
        "--location".to_owned(),
        "--max-redirs".to_owned(),
        "5".to_owned(),
        "--retry".to_owned(),
        "3".to_owned(),
        "--retry-delay".to_owned(),
        "2".to_owned(),
        "--connect-timeout".to_owned(),
        "10".to_owned(),
        "--max-time".to_owned(),
        "60".to_owned(),
    ];
    if is_http {
        args.extend([
            "--proto".to_owned(),
            "=http,https".to_owned(),
            "--proto-redir".to_owned(),
            "=http,https".to_owned(),
        ]);
    } else {
        args.extend([
            "--proto".to_owned(),
            "=https".to_owned(),
            "--proto-redir".to_owned(),
            "=https".to_owned(),
            "--tlsv1.2".to_owned(),
        ]);
    }
    args.extend([
        "--max-filesize".to_owned(),
        max_bytes.to_string(),
        "--output".to_owned(),
        output_path.to_string_lossy().into_owned(),
        "--".to_owned(),
        url.to_owned(),
    ]);
    args
}

pub(crate) fn fetch_artifact(
    base_url: &str,
    rel_path: &str,
    is_http: bool,
    out_path: &Path,
    max_bytes: u64,
    opts: &SelfUpdateOptions,
) -> Result<(), String> {
    if let Some(mirror_dir) = &opts.local_mirror_dir {
        return copy_bounded(&mirror_dir.join(rel_path), out_path, max_bytes);
    }
    let full_url = format!("{base_url}/{rel_path}");
    let curl_bin = if cfg!(windows) { "curl.exe" } else { "curl" };
    let args = build_curl_args(&full_url, Path::new("-"), is_http, max_bytes);
    let mut child = Command::new(curl_bin)
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("failed to execute {curl_bin} for '{full_url}': {err}"))?;

    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!(
            "failed to capture {curl_bin} stdout for '{full_url}'"
        ));
    };

    // Drain stderr concurrently (bounded to 8 KiB retained) to prevent pipe-buffer deadlock.
    let stderr_handle = child.stderr.take().map(|mut stderr| {
        std::thread::spawn(move || {
            let mut captured = Vec::new();
            let _ = std::io::copy(&mut stderr.by_ref().take(8192), &mut captured);
            let _ = std::io::copy(&mut stderr, &mut std::io::sink());
            captured
        })
    });

    let copy_res = stream_bounded_to_file(stdout, out_path, max_bytes, rel_path);
    if let Err(err) = copy_res {
        let _ = child.kill();
        let _ = child.wait();
        if let Some(handle) = stderr_handle {
            let _ = handle.join();
        }
        let _ = fs::remove_file(out_path);
        return Err(err);
    }

    let status = child
        .wait()
        .map_err(|err| format!("failed to wait on {curl_bin} for '{full_url}': {err}"))?;
    let stderr_bytes = stderr_handle
        .and_then(|handle| handle.join().ok())
        .unwrap_or_default();
    if !status.success() {
        let _ = fs::remove_file(out_path);
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        return Err(format!(
            "{curl_bin} failed for '{full_url}' ({status}): {}",
            stderr.trim()
        ));
    }
    Ok(())
}

fn stream_bounded_to_file<R: std::io::Read>(
    reader: R,
    dst: &Path,
    max_bytes: u64,
    label: &str,
) -> Result<(), String> {
    let mut limited = reader.take(max_bytes.saturating_add(1));
    let mut writer = File::create(dst).map_err(|err| {
        format!(
            "failed to create download target '{}': {err}",
            dst.display()
        )
    })?;
    let mut buf = [0u8; 8192];
    let mut total: u64 = 0;
    loop {
        let read = match limited.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(format!(
                    "failed to read downloaded artifact '{label}': {err}"
                ));
            }
        };
        total = total.saturating_add(read as u64);
        if total > max_bytes {
            return Err(format!(
                "downloaded artifact '{label}' exceeds maximum size of {max_bytes} bytes"
            ));
        }
        let slice = buf
            .get(..read)
            .ok_or_else(|| "internal buffer slice out of bounds".to_owned())?;
        writer
            .write_all(slice)
            .map_err(|err| format!("failed to write '{}': {err}", dst.display()))?;
    }
    Ok(())
}

fn copy_bounded(src: &Path, dst: &Path, max_bytes: u64) -> Result<(), String> {
    let reader = File::open(src).map_err(|err| {
        format!(
            "failed to open local mirror artifact '{}': {err}",
            src.display()
        )
    })?;
    stream_bounded_to_file(reader, dst, max_bytes, &src.display().to_string())
}

#[cfg(test)]
mod tests {
    use super::stream_bounded_to_file;
    use std::fs;
    use std::io::Cursor;

    #[test]
    fn stream_bounded_to_file_accepts_exact_limit_and_rejects_overflow() -> Result<(), String> {
        let dir = std::env::temp_dir().join(format!("qg-fetch-stream-test-{}", std::process::id()));
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let ok_path = dir.join("exact.bin");
        let over_path = dir.join("over.bin");

        let exact = vec![b'a'; 16];
        stream_bounded_to_file(Cursor::new(&exact), &ok_path, 16, "exact")?;
        assert_eq!(fs::read(&ok_path).map_err(|e| e.to_string())?, exact);

        let over = vec![b'b'; 17];
        let err = stream_bounded_to_file(Cursor::new(&over), &over_path, 16, "over")
            .err()
            .ok_or_else(|| "expected overflow error".to_owned())?;
        assert!(
            err.contains("exceeds maximum size of 16 bytes"),
            "got: {err}"
        );
        let written_len = fs::metadata(&over_path).map_err(|e| e.to_string())?.len();
        assert!(
            written_len <= 16,
            "must write at most max_bytes, got {written_len}"
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
