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
            .any(|ch| ch.is_control() || ch.is_whitespace() || ch == '?' || ch == '#')
    {
        return Err(format!(
            "invalid QUALITY_GUARD_MIRROR_URL '{raw}': must not be empty or contain spaces, control chars, '?' or '#'"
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
    let args = build_curl_args(&full_url, out_path, is_http, max_bytes);
    let output = Command::new(curl_bin)
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|err| format!("failed to execute {curl_bin} for '{full_url}': {err}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "{curl_bin} failed for '{full_url}' ({}): {}",
            output.status,
            stderr.trim()
        ));
    }
    let meta = fs::metadata(out_path).map_err(|err| {
        format!(
            "failed to stat downloaded file '{}': {err}",
            out_path.display()
        )
    })?;
    if meta.len() > max_bytes {
        return Err(format!(
            "downloaded artifact '{rel_path}' exceeds maximum size of {max_bytes} bytes"
        ));
    }
    Ok(())
}

fn copy_bounded(src: &Path, dst: &Path, max_bytes: u64) -> Result<(), String> {
    let mut reader = File::open(src).map_err(|err| {
        format!(
            "failed to open local mirror artifact '{}': {err}",
            src.display()
        )
    })?;
    let mut writer = File::create(dst).map_err(|err| {
        format!(
            "failed to create download target '{}': {err}",
            dst.display()
        )
    })?;
    let mut buf = [0u8; 8192];
    let mut total: u64 = 0;
    loop {
        let read = reader
            .read(&mut buf)
            .map_err(|err| format!("failed to read '{}': {err}", src.display()))?;
        if read == 0 {
            break;
        }
        total = total.saturating_add(read as u64);
        if total > max_bytes {
            return Err(format!(
                "artifact '{}' exceeds maximum allowed size of {max_bytes} bytes",
                src.display()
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
