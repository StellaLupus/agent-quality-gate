//! Integration tests for `audit_posix_shell_script` and `scripts/install.sh`.

mod common;

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use quality_guard::guards::shell::{audit_posix_shell_script, audit_posix_shim_script};
use sha2::{Digest as _, Sha256};

use common::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const INSTALL_SCRIPT_REL: &str = "scripts/install.sh";
const SHIM_SCRIPT_REL: &str = "templates/shim/run-hook.sh";
const DEFAULT_MIRROR_URL: &str = "https://github.com/StellaLupus/agent-quality-gate/releases";

fn repo_file(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(rel)
}

fn write_executable(path: &Path, content: &str) -> TestResult {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, content)?;
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn host_target_triple() -> Result<&'static str, String> {
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    match (os, arch) {
        ("linux", "x86_64") => Ok("x86_64-unknown-linux-musl"),
        ("linux", "aarch64") => Ok("aarch64-unknown-linux-musl"),
        ("macos", "aarch64") => Ok("aarch64-apple-darwin"),
        _ => Err(format!("unsupported host platform for test: {os}/{arch}")),
    }
}

/// Offline fixture that builds a local mirror directory + mock `curl` (and optional mock `id`/`uname`/`tar`).
struct OfflineInstallFixture {
    tmp: TempDir,
    mirror_root: PathBuf,
    mock_bin: PathBuf,
    curl_log: PathBuf,
    tar_log: PathBuf,
    home_dir: PathBuf,
    work_tmp: PathBuf,
}

impl OfflineInstallFixture {
    fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let tmp = TempDir::new(label)?;
        let mirror_root = tmp.path().join("mirror");
        let mock_bin = tmp.path().join("mock-bin");
        let curl_log = tmp.path().join("curl.log");
        let tar_log = tmp.path().join("tar.log");
        let home_dir = tmp.path().join("home");
        let work_tmp = tmp.path().join("work-tmp");
        fs::create_dir_all(&mirror_root)?;
        fs::create_dir_all(&mock_bin)?;
        fs::create_dir_all(&home_dir)?;
        fs::create_dir_all(&work_tmp)?;

        let fixture = Self {
            tmp,
            mirror_root,
            mock_bin,
            curl_log,
            tar_log,
            home_dir,
            work_tmp,
        };
        fixture.install_mock_curl()?;
        Ok(fixture)
    }

    fn install_mock_curl(&self) -> TestResult {
        let mock_curl = format!(
            r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >>"{curl_log}"
out=""
url=""
while [ "$#" -gt 0 ]; do
	case "$1" in
	-o)
		out="$2"
		shift 2
		;;
	--)
		shift
		url="$1"
		shift
		;;
	-*)
		case "$1" in
		--proto | --proto-redir | --max-redirs | --retry | --retry-delay | --connect-timeout | --max-time)
			shift 2
			;;
		*)
			shift
			;;
		esac
		;;
	*)
		url="$1"
		shift
		;;
	esac
done
rel="${{url#*://}}"
rel="${{rel#*/}}"
src="{mirror_root}/${{rel}}"
if [ ! -f "$src" ]; then
	printf 'mock curl: 404 %s\n' "$url" >&2
	exit 22
fi
if [ -n "$out" ]; then
	cp "$src" "$out"
else
	cat "$src"
fi
"#,
            curl_log = self.curl_log.display(),
            mirror_root = self.mirror_root.display(),
        );
        write_executable(&self.mock_bin.join("curl"), &mock_curl)
    }

    fn install_mock_id(&self, uid: &str) -> TestResult {
        let script = format!("#!/bin/sh\nprintf '%s\\n' '{uid}'\n");
        write_executable(&self.mock_bin.join("id"), &script)
    }

    fn install_mock_uname(&self, os: &str, arch: &str) -> TestResult {
        let script = format!(
            "#!/bin/sh\ncase \"${{1:-}}\" in\n-s) printf '%s\\n' '{os}' ;;\n-m) printf '%s\\n' '{arch}' ;;\n*) exit 1 ;;\nesac\n"
        );
        write_executable(&self.mock_bin.join("uname"), &script)
    }

    fn install_tar_spy(&self) -> TestResult {
        let real_tar = Command::new("sh").args(["-c", "command -v tar"]).output()?;
        let real_tar_path = String::from_utf8_lossy(&real_tar.stdout).trim().to_owned();
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >>\"{log}\"\nexec \"{real_tar}\" \"$@\"\n",
            log = self.tar_log.display(),
            real_tar = real_tar_path,
        );
        write_executable(&self.mock_bin.join("tar"), &script)
    }

    fn publish_release(
        &self,
        version: &str,
        triple: &str,
        reported_version_output: &str,
        sums_override: Option<&str>,
    ) -> Result<String, Box<dyn std::error::Error>> {
        let staging = self.tmp.path().join(format!("pkg-{version}-{triple}"));
        fs::create_dir_all(&staging)?;
        let fake_bin = staging.join("quality-guard");
        let bin_script = format!(
            "#!/bin/sh\nif [ \"${{1:-}}\" = \"--version\" ]; then\n\tprintf '%s\\n' '{reported_version_output}'\n\texit 0\nfi\nexit 0\n"
        );
        write_executable(&fake_bin, &bin_script)?;

        let release_dir = self
            .mirror_root
            .join(format!("releases/download/v{version}"));
        fs::create_dir_all(&release_dir)?;
        let archive_name = format!("quality-guard-{triple}.tar.gz");
        let archive_path = release_dir.join(&archive_name);

        let tar_out = Command::new("tar")
            .arg("-C")
            .arg(&staging)
            .arg("-czf")
            .arg(&archive_path)
            .arg("quality-guard")
            .output()?;
        assert!(
            tar_out.status.success(),
            "failed to create test archive: {}",
            String::from_utf8_lossy(&tar_out.stderr)
        );

        let sha = sha256_hex(&fs::read(&archive_path)?);
        let sums_content = match sums_override {
            Some(custom) => custom.to_owned(),
            None => format!(
                "0000000000000000000000000000000000000000000000000000000000000000  install.sh\n{sha}  {archive_name}\n"
            ),
        };
        fs::write(release_dir.join("SHA256SUMS"), sums_content)?;

        let latest_dir = self.mirror_root.join("releases/latest/download");
        fs::create_dir_all(&latest_dir)?;
        fs::write(latest_dir.join("VERSION"), format!("{version}\n"))?;

        Ok(sha)
    }

    fn isolated_script(&self) -> Result<(PathBuf, PathBuf), Box<dyn std::error::Error>> {
        let src = fs::read_to_string(repo_file(INSTALL_SCRIPT_REL))?;
        let fake_usr_local_bin = self.tmp.path().join("usr-local-bin");
        let isolated_src = src.replace("/usr/local/bin", &fake_usr_local_bin.to_string_lossy());
        let script_path = self.tmp.path().join("isolated-install.sh");
        write_executable(&script_path, &isolated_src)?;
        Ok((script_path, fake_usr_local_bin))
    }

    fn path_env(&self) -> String {
        let host_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_owned());
        format!("{}:{host_path}", self.mock_bin.display())
    }

    fn run_script(
        &self,
        script: &Path,
        args: &[&str],
        home: Option<&str>,
        mirror_url: Option<&str>,
        umask: Option<&str>,
        pipe_stdin: bool,
    ) -> Result<Output, Box<dyn std::error::Error>> {
        let mut cmd = if let Some(mask) = umask {
            let mut c = Command::new("sh");
            let mut shell_cmd = format!("umask {mask}; ");
            if pipe_stdin {
                shell_cmd.push_str("exec sh -s -- \"$@\"");
            } else {
                shell_cmd.push_str("exec sh \"$0\" \"$@\"");
            }
            c.arg("-c").arg(shell_cmd);
            if !pipe_stdin {
                c.arg(script);
            }
            c.args(args);
            c
        } else if pipe_stdin {
            let mut c = Command::new("sh");
            c.arg("-s").arg("--").args(args);
            c
        } else {
            let mut c = Command::new("sh");
            c.arg(script).args(args);
            c
        };

        cmd.env("PATH", self.path_env())
            .env("TMPDIR", &self.work_tmp)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        match home {
            Some(h) => {
                cmd.env("HOME", h);
            }
            None => {
                cmd.env_remove("HOME");
            }
        }
        match mirror_url {
            Some(url) => {
                cmd.env("QUALITY_GUARD_MIRROR_URL", url);
            }
            None => {
                cmd.env_remove("QUALITY_GUARD_MIRROR_URL");
            }
        }

        if pipe_stdin {
            use std::io::Write as _;
            let script_bytes = fs::read(script)?;
            cmd.stdin(Stdio::piped());
            let mut child = cmd.spawn()?;
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(&script_bytes);
            }
            Ok(child.wait_with_output()?)
        } else {
            cmd.stdin(Stdio::null());
            Ok(cmd.output()?)
        }
    }

    fn assert_work_tmp_clean(&self) -> TestResult {
        let entries: Vec<_> = fs::read_dir(&self.work_tmp)?.collect::<Result<Vec<_>, _>>()?;
        assert!(
            entries.is_empty(),
            "TMPDIR should be empty after install.sh exits, leftover: {:?}",
            entries.iter().map(fs::DirEntry::path).collect::<Vec<_>>()
        );
        Ok(())
    }

    fn assert_no_staging_files(dir: &Path) -> TestResult {
        if !dir.exists() {
            return Ok(());
        }
        let leftovers: Vec<_> = fs::read_dir(dir)?
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(".quality-guard.tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "install dir {} has leftover staging files: {leftovers:?}",
            dir.display()
        );
        Ok(())
    }
}

#[test]
fn audit_posix_shell_script_allows_curl_and_rejects_bashisms_while_shim_audit_unchanged()
-> TestResult {
    let install_path = repo_file(INSTALL_SCRIPT_REL);
    assert!(
        install_path.is_file(),
        "{INSTALL_SCRIPT_REL} must exist as a regular file"
    );
    #[cfg(unix)]
    {
        let mode = fs::metadata(&install_path)?.permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o755,
            "{INSTALL_SCRIPT_REL} must have permissions 0755, got {mode:04o}"
        );
    }

    let install_src = fs::read_to_string(&install_path)?;
    assert!(
        install_src.starts_with("#!/bin/sh\n"),
        "{INSTALL_SCRIPT_REL} must start with #!/bin/sh"
    );
    assert!(
        install_src.contains(DEFAULT_MIRROR_URL),
        "{INSTALL_SCRIPT_REL} must contain default mirror URL"
    );

    if let Err(err) = audit_posix_shell_script(&install_src) {
        return Err(
            format!("audit_posix_shell_script failed on {INSTALL_SCRIPT_REL}: {err}").into(),
        );
    }

    // audit_posix_shell_script permits curl, while audit_posix_shim_script still forbids curl.
    let curl_snippet = "#!/bin/sh\nset -eu\ncurl -fsSL https://example.com/file\n";
    assert!(
        audit_posix_shell_script(curl_snippet).is_ok(),
        "audit_posix_shell_script must allow curl"
    );
    assert!(
        audit_posix_shim_script(curl_snippet).is_err(),
        "audit_posix_shim_script must still forbid curl"
    );

    // Existing zero-network shim still passes audit_posix_shim_script.
    let shim_src = fs::read_to_string(repo_file(SHIM_SCRIPT_REL))?;
    assert!(
        audit_posix_shim_script(&shim_src).is_ok(),
        "audit_posix_shim_script must still pass on {SHIM_SCRIPT_REL}"
    );

    // audit_posix_shell_script still rejects bashisms, eval, nested shells, interpreters, nohup, timeout.
    for bad in [
        "local x=1\n",
        "set -o pipefail\n",
        "[[ -n \"$x\" ]]\n",
        "eval \"echo hi\"\n",
        "sh -c 'echo hi'\n",
        "bash -c 'echo hi'\n",
        "python3 -c 'print(1)'\n",
        "timeout 5 true\n",
        "nohup true\n",
        "wget https://example.com/file\n",
        "cat <(echo hi)\n",
        "echo hi &> /tmp/out\n",
        "cat <<< hi\n",
    ] {
        assert!(
            audit_posix_shell_script(bad).is_err(),
            "audit_posix_shell_script must reject: {bad:?}"
        );
    }

    Ok(())
}

#[test]
fn install_script_passes_sh_n_shfmt_rules_and_optional_linters() -> TestResult {
    let install_path = repo_file(INSTALL_SCRIPT_REL);
    let src = fs::read_to_string(&install_path)?;

    // 1. POSIX syntax check via `sh -n`.
    let sh_n = Command::new("sh").arg("-n").arg(&install_path).output()?;
    assert!(
        sh_n.status.success(),
        "sh -n {INSTALL_SCRIPT_REL} failed: {}",
        String::from_utf8_lossy(&sh_n.stderr)
    );

    // 2. Deterministic shfmt default formatting checks:
    //    - tabs for indentation (no leading spaces on non-empty lines)
    //    - case labels aligned with case/esac (same tab count)
    //    - no space after >&2, 2>/dev/null, </dev/null
    assert!(
        !src.contains('\r'),
        "{INSTALL_SCRIPT_REL} must use LF line endings"
    );
    assert!(
        !src.contains(">& 2") && !src.contains("2> /dev/null") && !src.contains("< /dev/null"),
        "{INSTALL_SCRIPT_REL} must not put a space after redirect operators"
    );

    let mut case_indents: Vec<usize> = Vec::new();
    for (idx, line) in src.lines().enumerate() {
        let lineno = idx + 1;
        if line.is_empty() {
            continue;
        }
        assert!(
            !line.starts_with(' '),
            "{INSTALL_SCRIPT_REL}:{lineno} uses space indentation instead of tabs: {line:?}"
        );
        let tabs = line.bytes().take_while(|&b| b == b'\t').count();
        let trimmed = &line[tabs..];
        if trimmed.starts_with("case ") && trimmed.ends_with(" in") {
            case_indents.push(tabs);
        } else if trimmed == "esac" {
            let expected = case_indents.pop().ok_or("unmatched esac")?;
            assert_eq!(
                tabs, expected,
                "{INSTALL_SCRIPT_REL}:{lineno} esac indent mismatch"
            );
        } else if let Some(&case_tab) = case_indents.last()
            && !trimmed.starts_with('#')
            && trimmed.ends_with(')')
            && !trimmed.ends_with("()")
            && !trimmed.contains("$(")
        {
            assert_eq!(
                tabs, case_tab,
                "{INSTALL_SCRIPT_REL}:{lineno} case pattern must align with case/esac ({case_tab} tabs): {line:?}"
            );
        }
    }
    assert!(case_indents.is_empty(), "unclosed case block");

    // 3. Run `shellcheck` if installed in PATH.
    if let Ok(out) = Command::new("shellcheck").arg(&install_path).output() {
        assert!(
            out.status.success(),
            "shellcheck {INSTALL_SCRIPT_REL} failed:\n{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 4. Run `shfmt -d` if installed in PATH.
    if let Ok(out) = Command::new("shfmt").arg("-d").arg(&install_path).output() {
        assert!(
            out.status.success(),
            "shfmt -d {INSTALL_SCRIPT_REL} failed:\n{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    Ok(())
}

#[test]
fn cli_help_version_validation_and_unknown_args() -> TestResult {
    let fx = OfflineInstallFixture::new("cli-args")?;
    let (script, _) = fx.isolated_script()?;

    // --help and -h succeed with exit 0 and print usage to stdout.
    for flag in ["--help", "-h"] {
        let out = fx.run_script(
            &script,
            &[flag],
            Some(fx.home_dir.to_str().unwrap_or("/tmp")),
            None,
            None,
            false,
        )?;
        assert_eq!(out.status.code(), Some(0), "{flag} should exit 0");
        assert!(
            !out.stdout.is_empty(),
            "{flag} should print usage to stdout"
        );
    }

    // Invalid versions, unknown args, duplicates, empty values -> exit 2.
    let invalid_invocations: &[&[&str]] = &[
        &["--version"],
        &["--version", ""],
        &["--version="],
        &["--version", "v1.2.3-rc1"],
        &["--version", "1.2.3-alpha.1"],
        &["--version", "../evil"],
        &["--version", "abc"],
        &["--version", "vv0.2.0"],
        &["--version", "0.2"],
        &["--version", "0.2.0.1"],
        &["--version", "0.2.0", "--version", "0.2.1"],
        &["--install-dir"],
        &["--install-dir", ""],
        &["--install-dir="],
        &["--install-dir", "/tmp/a", "--install-dir", "/tmp/b"],
        &["--unknown-flag"],
        &["positional-arg"],
    ];

    let home = fx.home_dir.to_string_lossy().into_owned();
    for args in invalid_invocations {
        let out = fx.run_script(&script, args, Some(&home), None, None, false)?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for args {args:?}, got {:?}, stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    Ok(())
}

#[test]
fn offline_user_install_creates_local_bin_resolves_latest_and_supports_piped_stdin() -> TestResult {
    let triple = host_target_triple()?;
    let fx = OfflineInstallFixture::new("user-install")?;
    let (script, _) = fx.isolated_script()?;
    fx.install_mock_id("1000")?;

    // Use CRLF and `*` binary marker in SHA256SUMS to test parser robustness.
    let sha = fx.publish_release("0.2.0", triple, "quality-guard 0.2.0", None)?;
    let archive_name = format!("quality-guard-{triple}.tar.gz");
    let crlf_sums = format!(
        "0000000000000000000000000000000000000000000000000000000000000000 *install.sh\r\n{sha} *{archive_name}\r\n"
    );
    fs::write(
        fx.mirror_root.join("releases/download/v0.2.0/SHA256SUMS"),
        crlf_sums,
    )?;

    let home = fx.home_dir.to_string_lossy().into_owned();
    // Pipe script via stdin (`sh -s --`) under umask 0077 with non-existent ~/.local/bin.
    let out = fx.run_script(
        &script,
        &[],
        Some(&home),
        Some("https://mirror.example.test/releases"),
        Some("0077"),
        true,
    )?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "install failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let installed = fx.home_dir.join(".local/bin/quality-guard");
    assert!(
        installed.is_file(),
        "binary must be installed at ~/.local/bin/quality-guard"
    );
    #[cfg(unix)]
    {
        let mode = fs::metadata(&installed)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o555, "user install binary mode must be 0555");
    }

    let curl_log = fs::read_to_string(&fx.curl_log)?;
    assert!(
        curl_log.contains("--proto =https")
            && curl_log.contains("--proto-redir =https")
            && curl_log.contains("--tlsv1.2"),
        "HTTPS mirror must enforce strict TLS curl flags, log:\n{curl_log}"
    );
    assert!(
        curl_log.contains("https://mirror.example.test/releases/latest/download/VERSION"),
        "default run must fetch latest/download/VERSION, log:\n{curl_log}"
    );

    fx.assert_work_tmp_clean()?;
    OfflineInstallFixture::assert_no_staging_files(&fx.home_dir.join(".local/bin"))?;
    Ok(())
}

#[test]
fn offline_http_mirror_trailing_slash_and_download_suffix_with_v_version() -> TestResult {
    let triple = host_target_triple()?;
    let fx = OfflineInstallFixture::new("http-mirror")?;
    let (script, _) = fx.isolated_script()?;
    fx.install_mock_id("1000")?;
    fx.publish_release("0.2.1", triple, "quality-guard 0.2.1", None)?;

    let custom_dir = fx.tmp.path().join("custom-bin");
    let custom_dir_str = custom_dir.to_string_lossy().into_owned();
    let home = fx.home_dir.to_string_lossy().into_owned();

    let out = fx.run_script(
        &script,
        &[
            "--version=v0.2.1",
            &format!("--install-dir={custom_dir_str}"),
        ],
        Some(&home),
        Some("http://lan-mirror.internal:8080/releases/download///"),
        None,
        false,
    )?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "http mirror install failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("warning:"),
        "http:// mirror must emit warning: to stderr, got: {stderr}"
    );

    let curl_log = fs::read_to_string(&fx.curl_log)?;
    assert!(
        curl_log.contains("--proto =http,https") && curl_log.contains("--proto-redir =http,https"),
        "http:// mirror must pass --proto =http,https and --proto-redir =http,https, log:\n{curl_log}"
    );
    assert!(
        curl_log.contains("http://lan-mirror.internal:8080/releases/download/v0.2.1/SHA256SUMS"),
        "mirror URL normalization failed, log:\n{curl_log}"
    );
    assert!(
        !curl_log.contains("/latest/download/VERSION"),
        "explicit --version should not fetch VERSION, log:\n{curl_log}"
    );

    let installed = custom_dir.join("quality-guard");
    assert!(installed.is_file());
    #[cfg(unix)]
    {
        let mode = fs::metadata(&installed)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o555);
    }
    fx.assert_work_tmp_clean()?;
    OfflineInstallFixture::assert_no_staging_files(&custom_dir)?;
    Ok(())
}

#[test]
fn offline_root_install_sets_0755_on_usr_local_bin_and_binary_under_umask_0077() -> TestResult {
    let triple = host_target_triple()?;
    let fx = OfflineInstallFixture::new("root-install")?;
    let (script, fake_usr_local_bin) = fx.isolated_script()?;
    fx.install_mock_id("0")?;
    fx.publish_release("0.2.0", triple, "quality-guard 0.2.0", None)?;

    let out = fx.run_script(
        &script,
        &["--version", "0.2.0"],
        None, // root default path does not need HOME
        Some("https://mirror.example.test/releases"),
        Some("0077"),
        false,
    )?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "root install failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    let installed = fake_usr_local_bin.join("quality-guard");
    assert!(installed.is_file());
    #[cfg(unix)]
    {
        let dir_mode = fs::metadata(&fake_usr_local_bin)?.permissions().mode() & 0o777;
        let bin_mode = fs::metadata(&installed)?.permissions().mode() & 0o777;
        assert_eq!(
            dir_mode, 0o755,
            "root install must chmod /usr/local/bin to 0755 against umask 0077"
        );
        assert_eq!(bin_mode, 0o755, "root install binary mode must be 0755");
    }
    fx.assert_work_tmp_clean()?;
    OfflineInstallFixture::assert_no_staging_files(&fake_usr_local_bin)?;
    Ok(())
}

#[test]
fn fail_closed_on_home_and_shadowing() -> TestResult {
    let triple = host_target_triple()?;
    let fx = OfflineInstallFixture::new("fail-closed-env")?;
    let (script, fake_usr_local_bin) = fx.isolated_script()?;
    fx.install_mock_id("1000")?;
    fx.publish_release("0.2.0", triple, "quality-guard 0.2.0", None)?;

    // 1. Empty and relative HOME -> exit 2.
    for bad_home in [None, Some(""), Some("relative/home")] {
        let out = fx.run_script(
            &script,
            &["--version", "0.2.0"],
            bad_home,
            Some("https://mirror.example.test/releases"),
            None,
            false,
        )?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "bad HOME {bad_home:?} must fail with exit 2"
        );
    }

    // 2. Shadowing existing /usr/local/bin/quality-guard under non-root -> exit 2.
    let home = fx.home_dir.to_string_lossy().into_owned();
    write_executable(
        &fake_usr_local_bin.join("quality-guard"),
        "#!/bin/sh\nexit 0\n",
    )?;
    let out = fx.run_script(
        &script,
        &["--version", "0.2.0"],
        Some(&home),
        Some("https://mirror.example.test/releases"),
        None,
        false,
    )?;
    assert_eq!(
        out.status.code(),
        Some(2),
        "non-root default install must fail when /usr/local/bin/quality-guard exists"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("sudo"),
        "shadowing error must mention sudo"
    );
    assert!(
        !fx.home_dir.join(".local/bin/quality-guard").exists(),
        "must not create shadowed copy in ~/.local/bin"
    );
    fs::remove_file(fake_usr_local_bin.join("quality-guard"))?;

    // 3. Target path is a directory -> exit 2.
    fx.assert_work_tmp_clean()?;
    Ok(())
}

#[test]
fn fail_closed_on_directory_and_symlink_target() -> TestResult {
    let triple = host_target_triple()?;
    let fx = OfflineInstallFixture::new("fail-closed-target")?;
    let (script, _) = fx.isolated_script()?;
    fx.install_mock_id("1000")?;
    fx.publish_release("0.2.0", triple, "quality-guard 0.2.0", None)?;
    let home = fx.home_dir.to_string_lossy().into_owned();

    // Target path is a directory -> exit 2.
    let dir_target_parent = fx.tmp.path().join("dir-target");
    fs::create_dir_all(dir_target_parent.join("quality-guard"))?;
    let out = fx.run_script(
        &script,
        &[
            "--version",
            "0.2.0",
            "--install-dir",
            &dir_target_parent.to_string_lossy(),
        ],
        Some(&home),
        Some("https://mirror.example.test/releases"),
        None,
        false,
    )?;
    assert_eq!(
        out.status.code(),
        Some(2),
        "directory target must fail with exit 2"
    );

    // 4. Target path is a symlink -> exit 2.
    #[cfg(unix)]
    {
        let sym_target_parent = fx.tmp.path().join("sym-target");
        fs::create_dir_all(&sym_target_parent)?;
        symlink(
            "/nonexistent/target",
            sym_target_parent.join("quality-guard"),
        )?;
        let out = fx.run_script(
            &script,
            &[
                "--version",
                "0.2.0",
                "--install-dir",
                &sym_target_parent.to_string_lossy(),
            ],
            Some(&home),
            Some("https://mirror.example.test/releases"),
            None,
            false,
        )?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "symlink target must fail with exit 2"
        );
    }

    // 5. Invalid mirror URLs -> exit 2.
    fx.assert_work_tmp_clean()?;
    Ok(())
}

#[test]
fn fail_closed_on_invalid_mirror_url_and_unsupported_platform() -> TestResult {
    let triple = host_target_triple()?;
    let fx = OfflineInstallFixture::new("fail-closed-url-plat")?;
    let (script, _) = fx.isolated_script()?;
    fx.install_mock_id("1000")?;
    fx.publish_release("0.2.0", triple, "quality-guard 0.2.0", None)?;
    let home = fx.home_dir.to_string_lossy().into_owned();

    // Invalid mirror URLs -> exit 2.
    for bad_url in [
        "ftp://mirror.example.test/releases",
        "file:///tmp/releases",
        "https://user:pass@mirror.example.test/releases",
        "https://mirror.example.test/releases?foo=bar",
        "https://mirror.example.test/releases#frag",
        "https://mirror.example.test/rel eases",
        "https://:8080/releases",
        "https:///releases",
    ] {
        let out = fx.run_script(
            &script,
            &["--version", "0.2.0"],
            Some(&home),
            Some(bad_url),
            None,
            false,
        )?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "invalid mirror URL {bad_url:?} must fail with exit 2"
        );
    }

    // 6. Unsupported platform -> exit 2.
    for (os, arch) in [
        ("Linux", "riscv64"),
        ("Darwin", "x86_64"),
        ("FreeBSD", "x86_64"),
    ] {
        fx.install_mock_uname(os, arch)?;
        let out = fx.run_script(
            &script,
            &["--version", "0.2.0"],
            Some(&home),
            Some("https://mirror.example.test/releases"),
            None,
            false,
        )?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "unsupported platform {os}/{arch} must fail with exit 2"
        );
    }

    fx.assert_work_tmp_clean()?;
    Ok(())
}

#[test]
fn fail_closed_on_sha256_mismatch_duplicate_missing_and_bad_version_with_cleanup() -> TestResult {
    let triple = host_target_triple()?;
    let archive_name = format!("quality-guard-{triple}.tar.gz");

    // A. SHA256 mismatch, duplicate, missing -> exit 2 AND `tar` is NEVER invoked.
    for (case_name, sums) in [
        (
            "mismatch",
            format!(
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff  {archive_name}\n"
            ),
        ),
        (
            "missing",
            "0000000000000000000000000000000000000000000000000000000000000000  other.tar.gz\n"
                .to_owned(),
        ),
    ] {
        let fx = OfflineInstallFixture::new(&format!("sha-{case_name}"))?;
        let (script, _) = fx.isolated_script()?;
        fx.install_mock_id("1000")?;
        fx.install_tar_spy()?;
        fx.publish_release("0.2.0", triple, "quality-guard 0.2.0", Some(&sums))?;

        let home = fx.home_dir.to_string_lossy().into_owned();
        let out = fx.run_script(
            &script,
            &["--version", "0.2.0"],
            Some(&home),
            Some("https://mirror.example.test/releases"),
            None,
            false,
        )?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "SHA256SUMS {case_name} must fail with exit 2"
        );
        assert!(
            !fx.tar_log.exists(),
            "tar must NOT be invoked when SHA256SUMS verification fails ({case_name})"
        );
        fx.assert_work_tmp_clean()?;
    }

    // Duplicate entry in SHA256SUMS -> exit 2 and tar never invoked.
    {
        let fx = OfflineInstallFixture::new("sha-dup")?;
        let (script, _) = fx.isolated_script()?;
        fx.install_mock_id("1000")?;
        fx.install_tar_spy()?;
        let sha = fx.publish_release("0.2.0", triple, "quality-guard 0.2.0", None)?;
        let dup_sums = format!("{sha}  {archive_name}\n{sha}  {archive_name}\n");
        fs::write(
            fx.mirror_root.join("releases/download/v0.2.0/SHA256SUMS"),
            dup_sums,
        )?;
        let home = fx.home_dir.to_string_lossy().into_owned();
        let out = fx.run_script(
            &script,
            &["--version", "0.2.0"],
            Some(&home),
            Some("https://mirror.example.test/releases"),
            None,
            false,
        )?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "duplicate SHA256SUMS must fail with exit 2"
        );
        assert!(
            !fx.tar_log.exists(),
            "tar must NOT be invoked on duplicate SHA256SUMS"
        );
        fx.assert_work_tmp_clean()?;
    }

    // B. Extracted binary outputs wrong `--version` -> exit 2, existing binary untouched, staging cleaned up.
    Ok(())
}

#[test]
fn fail_closed_on_bad_version_output_preserves_existing_binary_and_cleans_staging() -> TestResult {
    let triple = host_target_triple()?;
    {
        let fx = OfflineInstallFixture::new("bad-ver-output")?;
        let (script, _) = fx.isolated_script()?;
        fx.install_mock_id("1000")?;
        fx.publish_release("0.2.0", triple, "quality-guard 9.9.9", None)?;

        let install_dir = fx.tmp.path().join("bin");
        let existing_bin = install_dir.join("quality-guard");
        write_executable(&existing_bin, "#!/bin/sh\necho original-binary\n")?;

        let home = fx.home_dir.to_string_lossy().into_owned();
        let out = fx.run_script(
            &script,
            &[
                "--version",
                "0.2.0",
                "--install-dir",
                &install_dir.to_string_lossy(),
            ],
            Some(&home),
            Some("https://mirror.example.test/releases"),
            None,
            false,
        )?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "mismatched --version output must fail with exit 2"
        );
        assert_eq!(
            fs::read_to_string(&existing_bin)?,
            "#!/bin/sh\necho original-binary\n",
            "existing binary must remain untouched on failed --version check"
        );
        fx.assert_work_tmp_clean()?;
        OfflineInstallFixture::assert_no_staging_files(&install_dir)?;
    }

    Ok(())
}
