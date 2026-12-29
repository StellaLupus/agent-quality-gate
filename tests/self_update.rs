//! Hermetic offline integration tests for `quality-guard self-update`.

mod common;

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::Command;
use std::sync::{Arc, Mutex};

use common::TempDir;
use quality_guard::onboarding::self_update::{
    SelfUpdateOptions, SelfUpdateStatus, build_curl_args, format_self_update_json,
    format_self_update_text, map_release_target, normalize_mirror_url, parse_sha256sums,
    replace_windows_two_step_with_ops, self_update_with_options,
};
use serde_json::Value;
#[cfg(unix)]
use sha2::{Digest as _, Sha256};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const TEST_ARCHIVE: &str = "quality-guard-x86_64-unknown-linux-musl.tar.gz";

#[cfg(unix)]
fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn write_mock_binary(path: &Path, version_output: &str, exit_code: u8) -> TestResult {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let script = format!("#!/bin/sh\nprintf '%s\\n' '{version_output}'\nexit {exit_code}\n");
    fs::write(path, script)?;
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

#[cfg(unix)]
fn build_tar_gz_from_dir(src_dir: &Path, archive_path: &Path, member: &str) -> TestResult {
    if let Some(parent) = archive_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let out = Command::new("tar")
        .arg("-C")
        .arg(src_dir)
        .arg("-czf")
        .arg(archive_path)
        .arg(member)
        .output()?;
    assert!(
        out.status.success(),
        "tar failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

#[cfg(unix)]
fn setup_release_mirror(
    mirror_root: &Path,
    version: &str,
    version_stdout: &str,
    exit_code: u8,
    crlf_star_sums: bool,
    payload_mode: u32,
) -> TestResult {
    let latest_dir = mirror_root.join("latest").join("download");
    fs::create_dir_all(&latest_dir)?;
    fs::write(latest_dir.join("VERSION"), format!("{version}\n"))?;

    let stage = mirror_root.join("_stage");
    fs::create_dir_all(&stage)?;
    let bin = stage.join("quality-guard");
    write_mock_binary(&bin, version_stdout, exit_code)?;
    fs::set_permissions(&bin, fs::Permissions::from_mode(payload_mode))?;

    let dl_dir = mirror_root.join("download").join(format!("v{version}"));
    let archive_path = dl_dir.join(TEST_ARCHIVE);
    build_tar_gz_from_dir(&stage, &archive_path, "quality-guard")?;
    let archive_bytes = fs::read(&archive_path)?;
    let digest = sha256_hex(&archive_bytes);
    let sums = if crlf_star_sums {
        format!(
            "{digest} *{TEST_ARCHIVE}\r\n\
             0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef *install.sh\r\n"
        )
    } else {
        format!(
            "{digest}  {TEST_ARCHIVE}\n\
             0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  install.sh\n"
        )
    };
    fs::write(dl_dir.join("SHA256SUMS"), sums)?;
    fs::remove_dir_all(&stage)?;
    Ok(())
}

fn base_options(exe: &Path, mirror_dir: &Path, temp_base: &Path) -> SelfUpdateOptions {
    SelfUpdateOptions {
        current_exe: Some(exe.to_path_buf()),
        usr_local_bin: Some(temp_base.join("nonexistent-usr-local-bin/quality-guard")),
        effective_uid: Some(1000),
        exe_uid: Some(1000),
        parent_uid: Some(1000),
        target_os: Some("linux".to_owned()),
        target_arch: Some("x86_64".to_owned()),
        target_triple: None,
        current_version: Some("0.2.0".to_owned()),
        mirror_url: Some("https://mirror.example.test/releases".to_owned()),
        local_mirror_dir: Some(mirror_dir.to_path_buf()),
        temp_base_dir: Some(temp_base.to_path_buf()),
        warnings_out: None,
    }
}

#[test]
fn platform_mapping_supports_four_targets_and_rejects_others() -> TestResult {
    assert_eq!(
        map_release_target("linux", "x86_64")?,
        "x86_64-unknown-linux-musl"
    );
    assert_eq!(
        map_release_target("linux", "aarch64")?,
        "aarch64-unknown-linux-musl"
    );
    assert_eq!(
        map_release_target("macos", "aarch64")?,
        "aarch64-apple-darwin"
    );
    assert_eq!(
        map_release_target("windows", "x86_64")?,
        "x86_64-pc-windows-msvc"
    );

    for (os, arch) in [
        ("macos", "x86_64"),
        ("linux", "arm"),
        ("windows", "aarch64"),
        ("freebsd", "x86_64"),
    ] {
        assert!(
            map_release_target(os, arch).is_err(),
            "expected ({os}, {arch}) to be rejected fail-closed"
        );
    }
    Ok(())
}

#[test]
fn mirror_url_normalization_and_curl_args() -> TestResult {
    assert_eq!(
        normalize_mirror_url("https://github.com/StellaLupus/agent-quality-gate/releases/")?,
        (
            "https://github.com/StellaLupus/agent-quality-gate/releases".to_owned(),
            false
        )
    );
    assert_eq!(
        normalize_mirror_url(
            "https://github.com/StellaLupus/agent-quality-gate/releases/download///"
        )?,
        (
            "https://github.com/StellaLupus/agent-quality-gate/releases".to_owned(),
            false
        )
    );
    assert_eq!(
        normalize_mirror_url("http://lan-mirror.internal:8080/qg/download")?,
        ("http://lan-mirror.internal:8080/qg".to_owned(), true)
    );

    for bad in [
        "",
        "ftp://mirror.local/releases",
        "file:///etc/passwd",
        "https://",
        "http://:8080/releases",
        "https://user:pass@mirror.local/releases",
        "https://mirror.local/releases?token=1",
        "https://mirror.local/releases#frag",
        "https://mirror.local/re leases",
        "https://mirror.local/releases\n",
        r"https://mirror.local\releases",
    ] {
        assert!(
            normalize_mirror_url(bad).is_err(),
            "expected invalid mirror URL '{bad}' to be rejected"
        );
    }

    let out = Path::new("/tmp/out.bin");
    let https_args = build_curl_args("https://mirror.test/VERSION", out, false, 256);
    assert!(https_args.windows(2).any(|w| w == ["--proto", "=https"]));
    assert!(
        https_args
            .windows(2)
            .any(|w| w == ["--proto-redir", "=https"])
    );
    assert!(https_args.iter().any(|a| a == "--tlsv1.2"));
    assert!(https_args.windows(2).any(|w| w == ["--retry", "3"]));
    assert!(!https_args.iter().any(|a| a.contains('\'')));

    let http_args = build_curl_args("http://mirror.local/VERSION", out, true, 256);
    assert!(
        http_args
            .windows(2)
            .any(|w| w == ["--proto", "=http,https"])
    );
    assert!(
        http_args
            .windows(2)
            .any(|w| w == ["--proto-redir", "=http,https"])
    );
    assert!(!http_args.iter().any(|a| a == "--tlsv1.2"));
    assert!(!http_args.iter().any(|a| a.contains('\'')));
    Ok(())
}

#[test]
fn check_mode_is_read_only_and_emits_expected_json_schema() -> TestResult {
    let tmp = TempDir::new("self-update-check")?;
    let mirror = tmp.path().join("mirror");
    let latest_dir = mirror.join("latest").join("download");
    fs::create_dir_all(&latest_dir)?;
    fs::write(latest_dir.join("VERSION"), "0.3.0\n")?;

    // Even from target/debug and with a shadowing /usr/local/bin/quality-guard, --check succeeds.
    let target_debug_exe = tmp
        .path()
        .join("repo")
        .join("target")
        .join("debug")
        .join("quality-guard");
    write_mock_binary(&target_debug_exe, "quality-guard 0.2.0", 0)?;
    let usr_local = tmp.path().join("usr_local/quality-guard");
    write_mock_binary(&usr_local, "quality-guard 0.2.0", 0)?;

    let mut opts = base_options(&target_debug_exe, &mirror, tmp.path());
    opts.usr_local_bin = Some(usr_local);

    let report = self_update_with_options(true, None, &opts)?;
    assert_eq!(report.status, SelfUpdateStatus::UpdateAvailable);
    assert_eq!(report.exit_code, 0);
    assert_eq!(report.current_version, "0.2.0");
    assert_eq!(report.target_version, "0.3.0");
    assert!(!report.updated);

    let json_str = format_self_update_json(&report)?;
    let parsed: Value = serde_json::from_str(&json_str)?;
    assert_eq!(parsed.as_object().map(serde_json::Map::len), Some(5));
    assert_eq!(parsed["status"], "update_available");
    assert_eq!(parsed["exit_code"], 0);
    assert_eq!(parsed["current_version"], "0.2.0");
    assert_eq!(parsed["target_version"], "0.3.0");
    assert_eq!(parsed["updated"], false);

    let text = format_self_update_text(&report);
    assert!(text.contains("0.2.0") && text.contains("0.3.0"));
    Ok(())
}

#[test]
fn equal_version_is_idempotent_without_downloading_archive_and_downgrade_fails() -> TestResult {
    let tmp = TempDir::new("self-update-semver")?;
    let mirror = tmp.path().join("mirror");
    let latest_dir = mirror.join("latest").join("download");
    fs::create_dir_all(&latest_dir)?;
    fs::write(latest_dir.join("VERSION"), "0.2.0\n")?;

    let exe = tmp.path().join("bin").join("quality-guard");
    write_mock_binary(&exe, "quality-guard 0.2.0", 0)?;
    let opts = base_options(&exe, &mirror, tmp.path());

    // Equal version succeeds with up_to_date even though no archive exists in mirror.
    let report = self_update_with_options(false, Some("v0.2.0"), &opts)?;
    assert_eq!(report.status, SelfUpdateStatus::UpToDate);
    assert!(!report.updated);
    let parsed: Value = serde_json::from_str(&format_self_update_json(&report)?)?;
    assert_eq!(parsed["status"], "up_to_date");
    assert_eq!(parsed["updated"], false);

    // Downgrade via --version is refused.
    let err = self_update_with_options(false, Some("0.1.9"), &opts)
        .err()
        .ok_or("expected downgrade via --version to fail")?;
    assert!(err.to_lowercase().contains("downgrade"));

    // Downgrade via mirror VERSION is refused even in --check mode.
    fs::write(latest_dir.join("VERSION"), "0.1.0\n")?;
    let err = self_update_with_options(true, None, &opts)
        .err()
        .ok_or("expected downgrade via mirror to fail")?;
    assert!(err.to_lowercase().contains("downgrade"));

    // Invalid semver strings are refused.
    for bad in ["vv0.3.0", "0.3.0-rc.1", "0.3.0+meta", "../0.3.0", "0.3"] {
        assert!(
            self_update_with_options(true, Some(bad), &opts).is_err(),
            "expected invalid version '{bad}' to fail"
        );
    }

    // Oversized single-line VERSION file (> 256 bytes) is refused by size limit.
    fs::write(latest_dir.join("VERSION"), "0".repeat(257))?;
    let size_err = self_update_with_options(true, None, &opts)
        .err()
        .ok_or("expected oversized VERSION to fail")?;
    assert!(
        size_err.contains("exceeds maximum"),
        "expected size-limit error, got: {size_err}"
    );
    Ok(())
}

#[test]
fn http_mirror_emits_warning_only_on_network_use() -> TestResult {
    let tmp = TempDir::new("self-update-http-warn")?;
    let mirror = tmp.path().join("mirror");
    let latest_dir = mirror.join("latest").join("download");
    fs::create_dir_all(&latest_dir)?;
    fs::write(latest_dir.join("VERSION"), "0.2.0\n")?;

    let exe = tmp.path().join("bin").join("quality-guard");
    write_mock_binary(&exe, "quality-guard 0.2.0", 0)?;

    let warnings = Arc::new(Mutex::new(Vec::new()));
    let mut opts = base_options(&exe, &mirror, tmp.path());
    opts.mirror_url = Some("http://lan-mirror.internal/releases/download/".to_owned());
    opts.warnings_out = Some(Arc::clone(&warnings));

    // Offline downgrade / up_to_date with explicit --version must NOT emit http:// warning.
    assert!(self_update_with_options(true, Some("0.1.0"), &opts).is_err());
    assert_eq!(
        self_update_with_options(true, Some("0.2.0"), &opts)?.status,
        SelfUpdateStatus::UpToDate
    );
    assert!(
        warnings.lock().map_err(|_| "mutex poisoned")?.is_empty(),
        "no http warning expected when mirror was not contacted"
    );

    // Fetching VERSION from http:// mirror emits warning.
    let report = self_update_with_options(true, None, &opts)?;
    assert_eq!(report.status, SelfUpdateStatus::UpToDate);
    let captured = warnings.lock().map_err(|_| "mutex poisoned")?.join("\n");
    assert!(
        captured.contains("warning:") && captured.contains("http://"),
        "expected http:// warning, got: {captured:?}"
    );
    Ok(())
}

#[test]
fn mutating_preflight_blocks_target_dirs_and_nix_store() -> TestResult {
    let tmp = TempDir::new("self-update-preflight-paths")?;
    let empty_mirror = tmp.path().join("empty_mirror");

    let target_paths = [
        tmp.path().join("repo/target/debug/quality-guard"),
        tmp.path().join("repo/target/release/quality-guard"),
        tmp.path()
            .join("repo/target/x86_64-unknown-linux-musl/debug/quality-guard"),
        tmp.path()
            .join("repo/target/x86_64-unknown-linux-musl/release/quality-guard"),
        tmp.path().join("repo/target/a/b/../../debug/quality-guard"),
    ];
    for path in target_paths {
        write_mock_binary(&path, "quality-guard 0.2.0", 0)?;
        let opts = base_options(&path, &empty_mirror, tmp.path());
        let err = self_update_with_options(false, Some("0.3.0"), &opts)
            .err()
            .ok_or("expected target/ path to be blocked")?;
        assert!(
            err.contains("Cargo target/"),
            "expected Cargo target/ refusal for {}, got: {err}",
            path.display()
        );
    }

    for nix_path in [
        PathBuf::from("/nix/store/000000-quality-guard/bin/quality-guard"),
        PathBuf::from("/nix/foo/../store/000000-quality-guard/bin/quality-guard"),
    ] {
        let opts = base_options(&nix_path, &empty_mirror, tmp.path());
        let err = self_update_with_options(false, Some("0.3.0"), &opts)
            .err()
            .ok_or("expected /nix/store path to be blocked")?;
        assert!(
            err.contains("/nix/store"),
            "expected /nix/store refusal for {}, got: {err}",
            nix_path.display()
        );
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_preflight_blocks_shadowing_non_root_usr_local_and_mixed_root_ownership() -> TestResult {
    let tmp = TempDir::new("self-update-preflight-unix")?;
    let empty_mirror = tmp.path().join("empty_mirror");

    let user_exe = tmp.path().join("home_bin/quality-guard");
    let usr_local = tmp.path().join("usr_local_bin/quality-guard");
    write_mock_binary(&user_exe, "quality-guard 0.2.0", 0)?;
    write_mock_binary(&usr_local, "quality-guard 0.2.0", 0)?;

    // 1. Shadowing by /usr/local/bin/quality-guard under non-root fails closed.
    let mut opts = base_options(&user_exe, &empty_mirror, tmp.path());
    opts.usr_local_bin = Some(usr_local.clone());
    let err = self_update_with_options(false, Some("0.3.0"), &opts)
        .err()
        .ok_or("expected shadowing error")?;
    assert!(err.contains("sudo /usr/local/bin/quality-guard self-update"));

    // 2. Updating /usr/local/bin/quality-guard itself without root fails closed.
    let mut opts_usr = base_options(&usr_local, &empty_mirror, tmp.path());
    opts_usr.usr_local_bin = Some(usr_local);
    opts_usr.effective_uid = Some(1000);
    let err = self_update_with_options(false, Some("0.3.0"), &opts_usr)
        .err()
        .ok_or("expected requires-root error")?;
    assert!(err.contains("requires root"), "got: {err}");

    // 3. Symlink at /usr/local/bin/quality-guard -> user_exe must NOT bypass root ownership check.
    let sym_usr_local = tmp.path().join("sym_usr_local/quality-guard");
    fs::create_dir_all(sym_usr_local.parent().ok_or("no parent")?)?;
    symlink(&user_exe, &sym_usr_local)?;
    let mut opts_sym_usr = base_options(&user_exe, &empty_mirror, tmp.path());
    opts_sym_usr.usr_local_bin = Some(sym_usr_local);
    opts_sym_usr.effective_uid = Some(0);
    let err = self_update_with_options(false, Some("0.3.0"), &opts_sym_usr)
        .err()
        .ok_or("expected symlink /usr/local/bin to fail closed")?;
    assert!(err.contains("shadows current executable"), "got: {err}");

    // 4. Root on non-root-owned binary OR parent directory fails closed (both combinations).
    for (exe_uid, parent_uid) in [(1000, 1000), (0, 1000), (1000, 0)] {
        let mut opts_sudo = base_options(&user_exe, &empty_mirror, tmp.path());
        opts_sudo.effective_uid = Some(0);
        opts_sudo.exe_uid = Some(exe_uid);
        opts_sudo.parent_uid = Some(parent_uid);
        let err = self_update_with_options(false, Some("0.3.0"), &opts_sudo)
            .err()
            .ok_or("expected non-root ownership error")?;
        assert!(err.contains("non-root-owned"), "got: {err}");
    }
    Ok(())
}

#[test]
fn sha256sums_parser_handles_crlf_star_and_rejects_malformed_or_duplicates() -> TestResult {
    let h1 = "a".repeat(64);
    let h2 = "b".repeat(64);
    let valid_crlf = format!("{h1} *{TEST_ARCHIVE}\r\n{h2}  install.sh\r\n");
    assert_eq!(parse_sha256sums(&valid_crlf, TEST_ARCHIVE)?, h1);

    let duplicate = format!("{h1}  {TEST_ARCHIVE}\n{h2}  {TEST_ARCHIVE}\n");
    assert!(parse_sha256sums(&duplicate, TEST_ARCHIVE).is_err());

    let missing = format!("{h2}  install.sh\n");
    assert!(parse_sha256sums(&missing, TEST_ARCHIVE).is_err());

    let bad_hex = format!("{}  {TEST_ARCHIVE}\n", "z".repeat(64));
    assert!(parse_sha256sums(&bad_hex, TEST_ARCHIVE).is_err());

    let bad_line = format!("{h1}  {TEST_ARCHIVE}\ngarbage line\n");
    assert!(parse_sha256sums(&bad_line, TEST_ARCHIVE).is_err());
    Ok(())
}

#[cfg(unix)]
#[test]
fn full_offline_update_sets_0555_for_user_0755_for_root_and_cleans_temp_dir() -> TestResult {
    let tmp = TempDir::new("self-update-e2e")?;
    let mirror = tmp.path().join("mirror");
    // Pack payload with mode 0644 to verify set_permissions(0o700) before --version smoke test.
    setup_release_mirror(&mirror, "0.3.0", "quality-guard 0.3.0", 0, true, 0o644)?;

    // 1. Non-root user installation -> 0555
    let user_exe = tmp.path().join("user_bin/quality-guard");
    write_mock_binary(&user_exe, "quality-guard 0.2.0", 0)?;
    let work_tmp = tmp.path().join("work_tmp");
    fs::create_dir_all(&work_tmp)?;

    let opts = base_options(&user_exe, &mirror, &work_tmp);
    let report = self_update_with_options(false, None, &opts)?;
    assert_eq!(report.status, SelfUpdateStatus::Updated);
    assert!(report.updated);
    assert_eq!(report.target_version, "0.3.0");

    let json: Value = serde_json::from_str(&format_self_update_json(&report)?)?;
    assert_eq!(json.as_object().map(serde_json::Map::len), Some(5));
    assert_eq!(json["status"], "updated");
    assert_eq!(json["updated"], true);

    let mode = fs::symlink_metadata(&user_exe)?.permissions().mode() & 0o777;
    assert_eq!(mode, 0o555, "user binary must have mode 0555");
    assert!(
        fs::read_dir(&work_tmp)?.next().is_none(),
        "RAII temp dir must be cleaned up after update"
    );

    // 2. Root container installation in /opt/bin with leading 'v' in --version -> 0755
    let opt_exe = tmp.path().join("opt_bin/quality-guard");
    write_mock_binary(&opt_exe, "quality-guard 0.2.0", 0)?;
    let mut root_opts = base_options(&opt_exe, &mirror, &work_tmp);
    root_opts.effective_uid = Some(0);
    root_opts.exe_uid = Some(0);
    root_opts.parent_uid = Some(0);
    let root_report = self_update_with_options(false, Some("v0.3.0"), &root_opts)?;
    assert_eq!(root_report.status, SelfUpdateStatus::Updated);
    let root_mode = fs::symlink_metadata(&opt_exe)?.permissions().mode() & 0o777;
    assert_eq!(root_mode, 0o755, "root binary must have mode 0755");
    assert!(fs::read_dir(&work_tmp)?.next().is_none());

    // 3. Updating /usr/local/bin/quality-guard itself as root -> 0755
    let usr_local_exe = tmp.path().join("usr_local/quality-guard");
    write_mock_binary(&usr_local_exe, "quality-guard 0.2.0", 0)?;
    let mut usr_local_opts = base_options(&usr_local_exe, &mirror, &work_tmp);
    usr_local_opts.usr_local_bin = Some(usr_local_exe.clone());
    usr_local_opts.effective_uid = Some(0);
    let usr_local_report = self_update_with_options(false, Some("0.3.0"), &usr_local_opts)?;
    assert_eq!(usr_local_report.status, SelfUpdateStatus::Updated);
    let usr_local_mode = fs::symlink_metadata(&usr_local_exe)?.permissions().mode() & 0o777;
    assert_eq!(
        usr_local_mode, 0o755,
        "/usr/local/bin binary must have mode 0755"
    );
    assert!(fs::read_dir(&work_tmp)?.next().is_none());
    Ok(())
}

#[cfg(unix)]
#[test]
fn update_rejects_sha_mismatch_symlink_payload_and_bad_smoke_version() -> TestResult {
    let tmp = TempDir::new("self-update-adversarial")?;
    let work_tmp = tmp.path().join("work_tmp");
    fs::create_dir_all(&work_tmp)?;

    let exe = tmp.path().join("bin/quality-guard");
    write_mock_binary(&exe, "quality-guard 0.2.0", 0)?;
    let original_bytes = fs::read(&exe)?;

    // 1. SHA-256 mismatch
    let bad_sha_mirror = tmp.path().join("bad_sha");
    setup_release_mirror(
        &bad_sha_mirror,
        "0.3.0",
        "quality-guard 0.3.0",
        0,
        false,
        0o755,
    )?;
    fs::write(
        bad_sha_mirror.join("download/v0.3.0/SHA256SUMS"),
        format!("{}  {TEST_ARCHIVE}\n", "0".repeat(64)),
    )?;
    let opts = base_options(&exe, &bad_sha_mirror, &work_tmp);
    let err = self_update_with_options(false, Some("0.3.0"), &opts)
        .err()
        .ok_or("expected sha mismatch")?;
    assert!(err.contains("SHA-256 mismatch"), "got: {err}");
    assert_eq!(fs::read(&exe)?, original_bytes);
    assert!(fs::read_dir(&work_tmp)?.next().is_none());

    // 2. Wrong --version smoke output
    let bad_ver_mirror = tmp.path().join("bad_ver");
    setup_release_mirror(
        &bad_ver_mirror,
        "0.3.0",
        "quality-guard 0.9.9",
        0,
        false,
        0o755,
    )?;
    let opts = base_options(&exe, &bad_ver_mirror, &work_tmp);
    let err = self_update_with_options(false, Some("0.3.0"), &opts)
        .err()
        .ok_or("expected version mismatch")?;
    assert!(err.contains("--version mismatch"), "got: {err}");
    assert_eq!(fs::read(&exe)?, original_bytes);
    assert!(fs::read_dir(&work_tmp)?.next().is_none());

    // 3. Symlink member inside tar.gz
    let sym_mirror = tmp.path().join("sym_mirror");
    let stage = sym_mirror.join("_stage");
    fs::create_dir_all(&stage)?;
    symlink("/bin/sh", stage.join("quality-guard"))?;
    let dl_dir = sym_mirror.join("download/v0.3.0");
    let archive = dl_dir.join(TEST_ARCHIVE);
    build_tar_gz_from_dir(&stage, &archive, "quality-guard")?;
    let digest = sha256_hex(&fs::read(&archive)?);
    fs::write(
        dl_dir.join("SHA256SUMS"),
        format!("{digest}  {TEST_ARCHIVE}\n"),
    )?;
    let opts = base_options(&exe, &sym_mirror, &work_tmp);
    let err = self_update_with_options(false, Some("0.3.0"), &opts)
        .err()
        .ok_or("expected symlink payload refusal")?;
    assert!(err.contains("not a regular file"), "got: {err}");
    assert_eq!(fs::read(&exe)?, original_bytes);
    assert!(fs::read_dir(&work_tmp)?.next().is_none());

    // 4. Non-zero exit from --version smoke test
    let fail_exit_mirror = tmp.path().join("fail_exit");
    setup_release_mirror(
        &fail_exit_mirror,
        "0.3.0",
        "quality-guard 0.3.0",
        1,
        false,
        0o755,
    )?;
    let opts = base_options(&exe, &fail_exit_mirror, &work_tmp);
    let err = self_update_with_options(false, Some("0.3.0"), &opts)
        .err()
        .ok_or("expected non-zero smoke exit")?;
    assert!(err.contains("non-zero status"), "got: {err}");
    assert_eq!(fs::read(&exe)?, original_bytes);
    assert!(fs::read_dir(&work_tmp)?.next().is_none());
    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_preflight_rejects_symlink_exe_symlink_parent_and_hardlink_exe() -> TestResult {
    let tmp = TempDir::new("self-update-sym-hardlink")?;
    let empty_mirror = tmp.path().join("empty_mirror");
    let exe = tmp.path().join("bin/quality-guard");
    write_mock_binary(&exe, "quality-guard 0.2.0", 0)?;

    let sym_exe = tmp.path().join("bin/qg-link");
    symlink(&exe, &sym_exe)?;
    let opts = base_options(&sym_exe, &empty_mirror, tmp.path());
    let err = self_update_with_options(false, Some("0.3.0"), &opts)
        .err()
        .ok_or("expected symlink exe refusal")?;
    assert!(err.contains("not a regular file"), "got: {err}");

    let sym_parent = tmp.path().join("bin_link");
    symlink(tmp.path().join("bin"), &sym_parent)?;
    let opts = base_options(&sym_parent.join("quality-guard"), &empty_mirror, tmp.path());
    let err = self_update_with_options(false, Some("0.3.0"), &opts)
        .err()
        .ok_or("expected symlink parent refusal")?;
    assert!(err.contains("not a real directory"), "got: {err}");

    let hardlink_exe = tmp.path().join("bin/qg-hardlink");
    fs::hard_link(&exe, &hardlink_exe)?;
    let opts = base_options(&hardlink_exe, &empty_mirror, tmp.path());
    let err = self_update_with_options(false, Some("0.3.0"), &opts)
        .err()
        .ok_or("expected hardlink exe refusal")?;
    assert!(err.contains("hardlinks"), "got: {err}");
    Ok(())
}

#[test]
fn windows_two_step_swap_normal_and_locked_old_fallback() -> TestResult {
    let cur = PathBuf::from("C:/bin/quality-guard.exe");
    let tmp = PathBuf::from("C:/bin/quality-guard.exe.tmp");
    let old = PathBuf::from("C:/bin/quality-guard.exe.old");
    let old_pid = PathBuf::from("C:/bin/quality-guard.exe.old.4242");

    // 1. Normal swap
    let files: RefCell<BTreeMap<PathBuf, &'static str>> =
        RefCell::new(BTreeMap::from([(cur.clone(), "v1"), (tmp.clone(), "v2")]));
    let backup = replace_windows_two_step_with_ops(
        &cur,
        &tmp,
        4242,
        |from, to| {
            let mut map = files.borrow_mut();
            let val = map
                .remove(from)
                .ok_or_else(|| std::io::Error::new(ErrorKind::NotFound, "missing"))?;
            map.insert(to.to_path_buf(), val);
            Ok(())
        },
        |p| {
            files.borrow_mut().remove(p);
            Ok(())
        },
    )?;
    assert_eq!(backup, old);
    assert_eq!(files.borrow().get(&cur), Some(&"v2"));

    // 2. Fallback to .exe.old.<pid> when .exe.old is held/locked
    let files2: RefCell<BTreeMap<PathBuf, &'static str>> = RefCell::new(BTreeMap::from([
        (cur.clone(), "v1"),
        (tmp.clone(), "v2"),
        (old.clone(), "locked-old"),
    ]));
    let backup2 = replace_windows_two_step_with_ops(
        &cur,
        &tmp,
        4242,
        |from, to| {
            if to == old {
                return Err(std::io::Error::new(ErrorKind::PermissionDenied, "locked"));
            }
            let mut map = files2.borrow_mut();
            let val = map
                .remove(from)
                .ok_or_else(|| std::io::Error::new(ErrorKind::NotFound, "missing"))?;
            map.insert(to.to_path_buf(), val);
            Ok(())
        },
        |p| {
            if p == old {
                return Err(std::io::Error::new(ErrorKind::PermissionDenied, "locked"));
            }
            files2.borrow_mut().remove(p);
            Ok(())
        },
    )?;
    assert_eq!(backup2, old_pid);
    assert_eq!(files2.borrow().get(&cur), Some(&"v2"));
    Ok(())
}

#[test]
fn windows_two_step_swap_rolls_back_on_second_rename_failure() {
    let cur = PathBuf::from("C:/bin/quality-guard.exe");
    let tmp = PathBuf::from("C:/bin/quality-guard.exe.tmp");

    let files: RefCell<BTreeMap<PathBuf, &'static str>> =
        RefCell::new(BTreeMap::from([(cur.clone(), "v1"), (tmp.clone(), "v2")]));
    let res = replace_windows_two_step_with_ops(
        &cur,
        &tmp,
        4242,
        |from, to| {
            if from == tmp && to == cur {
                return Err(std::io::Error::new(
                    ErrorKind::PermissionDenied,
                    "swap fail",
                ));
            }
            let mut map = files.borrow_mut();
            let val = map
                .remove(from)
                .ok_or_else(|| std::io::Error::new(ErrorKind::NotFound, "missing"))?;
            map.insert(to.to_path_buf(), val);
            Ok(())
        },
        |p| {
            files.borrow_mut().remove(p);
            Ok(())
        },
    );
    assert!(res.is_err());
    assert_eq!(
        files.borrow().get(&cur),
        Some(&"v1"),
        "original binary must be restored on rollback"
    );
    if let Err(err) = res {
        assert!(err.contains("(rolled back)"), "got: {err}");
    }
}

#[test]
fn windows_two_step_swap_reports_backup_path_when_rollback_fails() {
    let cur = PathBuf::from("C:/bin/quality-guard.exe");
    let tmp = PathBuf::from("C:/bin/quality-guard.exe.tmp");
    let old = PathBuf::from("C:/bin/quality-guard.exe.old");

    let res = replace_windows_two_step_with_ops(
        &cur,
        &tmp,
        4242,
        |from, to| {
            if from == cur && to == old {
                return Ok(());
            }
            Err(std::io::Error::new(
                ErrorKind::PermissionDenied,
                "rename denied",
            ))
        },
        |_| Ok(()),
    );
    assert!(res.is_err());
    if let Err(err) = res {
        assert!(
            err.contains("rollback from") && err.contains("quality-guard.exe.old"),
            "expected rollback failure with backup path, got: {err}"
        );
        assert!(!err.contains("(rolled back)"), "got: {err}");
    }
}

#[cfg(unix)]
#[test]
fn unix_preflight_fails_closed_on_usr_local_bin_stat_errors_like_enotdir() -> TestResult {
    let tmp = TempDir::new("self-update-enotdir")?;
    let empty_mirror = tmp.path().join("empty_mirror");
    let exe = tmp.path().join("bin/quality-guard");
    write_mock_binary(&exe, "quality-guard 0.2.0", 0)?;

    // Regular file at `<tmp>/not-a-dir`, so `<tmp>/not-a-dir/quality-guard` yields ENOTDIR.
    let not_a_dir = tmp.path().join("not-a-dir");
    fs::write(&not_a_dir, "file")?;

    let mut opts = base_options(&exe, &empty_mirror, tmp.path());
    opts.usr_local_bin = Some(not_a_dir.join("quality-guard"));
    let err = self_update_with_options(false, Some("0.3.0"), &opts)
        .err()
        .ok_or("expected ENOTDIR on usr_local_bin to fail closed")?;
    assert!(
        err.contains("failed to stat") && err.contains("fail-closed"),
        "expected fail-closed stat error, got: {err}"
    );
    Ok(())
}

#[test]
fn offline_check_with_explicit_version_does_not_create_temp_dir() -> TestResult {
    let tmp = TempDir::new("self-update-lazy-tmp")?;
    let empty_mirror = tmp.path().join("empty_mirror");
    let exe = tmp.path().join("bin/quality-guard");
    write_mock_binary(&exe, "quality-guard 0.2.0", 0)?;

    // Point temp_base_dir at a regular file so any TempDirGuard::create call MUST fail.
    let blocker = tmp.path().join("not-a-dir");
    fs::write(&blocker, "blocker")?;

    let mut opts = base_options(&exe, &empty_mirror, tmp.path());
    opts.temp_base_dir = Some(blocker);

    let report_avail = self_update_with_options(true, Some("0.3.0"), &opts)?;
    assert_eq!(report_avail.status, SelfUpdateStatus::UpdateAvailable);

    let report_same = self_update_with_options(true, Some("0.2.0"), &opts)?;
    assert_eq!(report_same.status, SelfUpdateStatus::UpToDate);
    Ok(())
}

#[cfg(unix)]
#[test]
fn curl_streaming_limit_kills_oversized_stream_and_cleans_temp_file() -> TestResult {
    let tmp = TempDir::new("self-update-curl-stream")?;
    let stub_bin = tmp.path().join("stub-bin");
    fs::create_dir_all(&stub_bin)?;
    let curl_stub = stub_bin.join("curl");
    // Emit 1 KiB (> MAX_VERSION_BYTES = 256) to stdout without Content-Length.
    fs::write(&curl_stub, "#!/bin/sh\nprintf '%01024d' 0\nexit 0\n")?;
    fs::set_permissions(&curl_stub, fs::Permissions::from_mode(0o755))?;

    let base_path = std::env::var("PATH").unwrap_or_default();
    let test_path = format!("{}:{base_path}", stub_bin.display());
    let work_tmp = tmp.path().join("work_tmp");
    fs::create_dir_all(&work_tmp)?;

    let out = Command::new(env!("CARGO_BIN_EXE_quality-guard"))
        .args(["self-update", "--check"])
        .env("PATH", test_path)
        .env("TMPDIR", &work_tmp)
        .env(
            "QUALITY_GUARD_MIRROR_URL",
            "https://mirror.example.test/releases",
        )
        .output()?;
    assert!(
        !out.status.success(),
        "oversized curl stream must fail closed; stdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("exceeds maximum size of 256 bytes"),
        "expected streaming size-limit error, got: {stderr}"
    );
    assert!(
        fs::read_dir(&work_tmp)?.next().is_none(),
        "temp directory must be cleaned up after streaming overflow"
    );
    Ok(())
}
