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

/// Minimal POSIX ustar tar entry specification for building valid and adversarial archives.
struct TarEntrySpec<'a> {
    name: &'a str,
    typeflag: u8,
    mode: u32,
    linkname: &'a str,
    data: &'a [u8],
}

impl<'a> TarEntrySpec<'a> {
    const fn dir(name: &'a str) -> Self {
        Self {
            name,
            typeflag: b'5',
            mode: 0o755,
            linkname: "",
            data: b"",
        }
    }

    const fn file(name: &'a str, data: &'a [u8]) -> Self {
        Self {
            name,
            typeflag: b'0',
            mode: 0o644,
            linkname: "",
            data,
        }
    }

    const fn symlink(name: &'a str, target: &'a str) -> Self {
        Self {
            name,
            typeflag: b'2',
            mode: 0o777,
            linkname: target,
            data: b"",
        }
    }

    const fn hardlink(name: &'a str, target: &'a str) -> Self {
        Self {
            name,
            typeflag: b'1',
            mode: 0o644,
            linkname: target,
            data: b"",
        }
    }

    const fn fifo(name: &'a str) -> Self {
        Self {
            name,
            typeflag: b'6',
            mode: 0o644,
            linkname: "",
            data: b"",
        }
    }
}

fn write_tar_octal(buf: &mut [u8], val: u64) {
    let width = buf.len().saturating_sub(1);
    let formatted = format!("{val:0width$o}");
    let bytes = formatted.as_bytes();
    let start = bytes.len().saturating_sub(width);
    buf[..width].copy_from_slice(&bytes[start..]);
    if let Some(last) = buf.last_mut() {
        *last = 0;
    }
}

fn build_ustar_archive_gz(entries: &[TarEntrySpec<'_>], dest_gz: &Path) -> TestResult {
    let mut tar_bytes: Vec<u8> = Vec::new();
    for entry in entries {
        let mut header = [0u8; 512];
        let name_bytes = entry.name.as_bytes();
        assert!(
            name_bytes.len() <= 100,
            "test tar entry name too long: {}",
            entry.name
        );
        header[..name_bytes.len()].copy_from_slice(name_bytes);
        write_tar_octal(&mut header[100..108], u64::from(entry.mode));
        write_tar_octal(&mut header[108..116], 1000);
        write_tar_octal(&mut header[116..124], 1000);
        let size = if entry.typeflag == b'0' {
            entry.data.len() as u64
        } else {
            0
        };
        write_tar_octal(&mut header[124..136], size);
        write_tar_octal(&mut header[136..148], 1_700_000_000);
        header[148..156].fill(b' ');
        header[156] = entry.typeflag;
        let link_bytes = entry.linkname.as_bytes();
        assert!(
            link_bytes.len() <= 100,
            "test tar linkname too long: {}",
            entry.linkname
        );
        header[157..157 + link_bytes.len()].copy_from_slice(link_bytes);
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        header[265..269].copy_from_slice(b"user");
        header[297..302].copy_from_slice(b"group");

        let checksum: u64 = header.iter().map(|&b| u64::from(b)).sum();
        write_tar_octal(&mut header[148..155], checksum);
        header[155] = b' ';

        tar_bytes.extend_from_slice(&header);
        if entry.typeflag == b'0' && !entry.data.is_empty() {
            tar_bytes.extend_from_slice(entry.data);
            let rem = entry.data.len() % 512;
            if rem != 0 {
                tar_bytes.extend(std::iter::repeat_n(0u8, 512 - rem));
            }
        }
    }
    // Two 512-byte zero blocks mark end-of-archive.
    tar_bytes.extend(std::iter::repeat_n(0u8, 1024));

    if let Some(parent) = dest_gz.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut child = Command::new("gzip")
        .arg("-c")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        use std::io::Write as _;
        stdin.write_all(&tar_bytes)?;
    }
    let out = child.wait_with_output()?;
    assert!(
        out.status.success(),
        "gzip failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    fs::write(dest_gz, out.stdout)?;
    Ok(())
}

fn valid_assets_entries() -> Vec<TarEntrySpec<'static>> {
    vec![
        TarEntrySpec::dir("skills/setup-quality-gate/"),
        TarEntrySpec::file(
            "skills/setup-quality-gate/SKILL.md",
            b"# setup-quality-gate v0.2.1\n",
        ),
        TarEntrySpec::dir("skills/setup-quality-gate/references/"),
        TarEntrySpec::file(
            "skills/setup-quality-gate/references/stack-hardening.md",
            b"# stack hardening\n",
        ),
        TarEntrySpec::dir("plugins/quality-gate/"),
        TarEntrySpec::file(
            "plugins/quality-gate/plugin.json",
            b"{\"name\":\"quality-gate\",\"version\":\"0.2.1\"}\n",
        ),
        // Intentionally 0644 in archive to verify installer normalizes run-hook.sh to 0755.
        TarEntrySpec::file(
            "plugins/quality-gate/run-hook.sh",
            b"#!/bin/sh\nset -eu\nexit 0\n",
        ),
        TarEntrySpec::dir("plugins/quality-gate/rules/"),
        TarEntrySpec::file("plugins/quality-gate/rules/AGENTS.md", b"# global rules\n"),
        TarEntrySpec::dir("plugins/quality-gate/skills/"),
        TarEntrySpec::dir("plugins/quality-gate/skills/setup-quality-gate/"),
        TarEntrySpec::file(
            "plugins/quality-gate/skills/setup-quality-gate/SKILL.md",
            b"# setup-quality-gate v0.2.1\n",
        ),
    ]
}

fn publish_release_with_assets(
    fx: &OfflineInstallFixture,
    version: &str,
    triple: &str,
    reported_version_output: &str,
    assets_entries: &[TarEntrySpec<'_>],
) -> Result<(String, String), Box<dyn std::error::Error>> {
    let bin_sha = fx.publish_release(version, triple, reported_version_output, None)?;
    let release_dir = fx.mirror_root.join(format!("releases/download/v{version}"));
    let assets_path = release_dir.join("quality-guard-assets.tar.gz");
    build_ustar_archive_gz(assets_entries, &assets_path)?;
    let assets_sha = sha256_hex(&fs::read(&assets_path)?);
    let archive_name = format!("quality-guard-{triple}.tar.gz");
    let sums = format!(
        "0000000000000000000000000000000000000000000000000000000000000000  install.sh\n{bin_sha}  {archive_name}\n{assets_sha}  quality-guard-assets.tar.gz\n"
    );
    fs::write(release_dir.join("SHA256SUMS"), sums)?;
    Ok((bin_sha, assets_sha))
}

fn publish_release_with_real_binary_and_assets(
    fx: &OfflineInstallFixture,
    version: &str,
    triple: &str,
    assets_entries: &[TarEntrySpec<'_>],
) -> TestResult {
    let staging = fx.tmp.path().join(format!("pkg-real-{version}-{triple}"));
    fs::create_dir_all(&staging)?;
    let fake_bin = staging.join("quality-guard");
    fs::copy(Path::new(env!("CARGO_BIN_EXE_quality-guard")), &fake_bin)?;
    #[cfg(unix)]
    fs::set_permissions(&fake_bin, fs::Permissions::from_mode(0o755))?;

    let release_dir = fx.mirror_root.join(format!("releases/download/v{version}"));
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
        "failed to create real test archive: {}",
        String::from_utf8_lossy(&tar_out.stderr)
    );
    let bin_sha = sha256_hex(&fs::read(&archive_path)?);
    let assets_path = release_dir.join("quality-guard-assets.tar.gz");
    build_ustar_archive_gz(assets_entries, &assets_path)?;
    let assets_sha = sha256_hex(&fs::read(&assets_path)?);
    let sums = format!(
        "0000000000000000000000000000000000000000000000000000000000000000  install.sh\n{bin_sha}  {archive_name}\n{assets_sha}  quality-guard-assets.tar.gz\n"
    );
    fs::write(release_dir.join("SHA256SUMS"), sums)?;
    let latest_dir = fx.mirror_root.join("releases/latest/download");
    fs::create_dir_all(&latest_dir)?;
    fs::write(latest_dir.join("VERSION"), format!("{version}\n"))?;
    Ok(())
}

fn write_machine_config(home: &Path, contents: &[u8]) -> TestResult {
    let dir = home.join(".config/agent-quality-gate");
    fs::create_dir_all(&dir)?;
    fs::write(dir.join("config.json"), contents)?;
    Ok(())
}

fn seed_old_global_hooks(home: &Path) -> TestResult {
    let plugin_dir = home.join(".gemini/config/plugins/quality-gate");
    fs::create_dir_all(&plugin_dir)?;
    fs::write(plugin_dir.join("hooks.json"), "{\"v02\":true}\n")?;
    Ok(())
}

fn assert_canonical_global_hooks(home: &Path) -> TestResult {
    let hooks = fs::read_to_string(home.join(".gemini/config/plugins/quality-gate/hooks.json"))?;
    assert!(
        hooks.contains("\"quality-gate-global\"")
            && hooks.contains("./run-hook.sh --client agy --scope global"),
        "canonical global hooks.json expected, got: {hooks}"
    );
    Ok(())
}

fn assert_no_stage_or_bak_entries(parent: &Path) -> TestResult {
    if !parent.exists() {
        return Ok(());
    }
    let leftovers: Vec<_> = fs::read_dir(parent)?
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(".stage.") || name.contains(".bak."))
        .collect();
    assert!(
        leftovers.is_empty(),
        "directory {} has leftover stage/bak entries: {leftovers:?}",
        parent.display()
    );
    Ok(())
}

#[cfg(unix)]
fn assert_global_asset_modes(home: &Path) -> TestResult {
    let agents_skill = home.join(".agents/skills/setup-quality-gate");
    let claude_skill = home.join(".claude/skills/setup-quality-gate");
    let gemini_plugin = home.join(".gemini/config/plugins/quality-gate");
    assert_eq!(
        fs::metadata(gemini_plugin.join("run-hook.sh"))?
            .permissions()
            .mode()
            & 0o777,
        0o755,
        "run-hook.sh must be 0755"
    );
    for file in [
        agents_skill.join("SKILL.md"),
        claude_skill.join("SKILL.md"),
        gemini_plugin.join("plugin.json"),
        gemini_plugin.join("rules/AGENTS.md"),
        gemini_plugin.join("skills/setup-quality-gate/SKILL.md"),
    ] {
        let mode = fs::metadata(&file)?.permissions().mode() & 0o777;
        assert_eq!(
            mode,
            0o644,
            "{} must be 0644, got {mode:04o}",
            file.display()
        );
    }
    for dir in [
        agents_skill,
        claude_skill,
        gemini_plugin.clone(),
        gemini_plugin.join("rules"),
        gemini_plugin.join("skills/setup-quality-gate"),
    ] {
        let mode = fs::metadata(&dir)?.permissions().mode() & 0o777;
        assert_eq!(
            mode,
            0o755,
            "{} must be 0755, got {mode:04o}",
            dir.display()
        );
    }
    Ok(())
}

#[test]
fn default_mode_without_global_does_not_fetch_assets_or_create_global_dirs() -> TestResult {
    let triple = host_target_triple()?;
    let fx = OfflineInstallFixture::new("default-no-global")?;
    let (script, _) = fx.isolated_script()?;
    fx.install_mock_id("1000")?;
    publish_release_with_assets(
        &fx,
        "0.2.1",
        triple,
        "quality-guard 0.2.1",
        &valid_assets_entries(),
    )?;

    let home = fx.home_dir.to_string_lossy().into_owned();
    let out = fx.run_script(
        &script,
        &["--version", "0.2.1"],
        Some(&home),
        Some("https://mirror.example.test/releases"),
        None,
        false,
    )?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "default install failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(fx.home_dir.join(".local/bin/quality-guard").is_file());
    assert!(
        !fx.home_dir.join(".agents").exists()
            && !fx.home_dir.join(".claude").exists()
            && !fx.home_dir.join(".gemini").exists(),
        "default mode without --global must not create ~/.agents, ~/.claude, or ~/.gemini"
    );
    let curl_log = fs::read_to_string(&fx.curl_log)?;
    assert!(
        !curl_log.contains("quality-guard-assets.tar.gz"),
        "default mode must not download quality-guard-assets.tar.gz, log:\n{curl_log}"
    );
    fx.assert_work_tmp_clean()?;
    Ok(())
}

#[test]
fn global_primary_install_non_root_sets_expected_layout_and_permissions() -> TestResult {
    let triple = host_target_triple()?;
    let fx = OfflineInstallFixture::new("global-primary")?;
    let (script, _) = fx.isolated_script()?;
    fx.install_mock_id("1000")?;
    publish_release_with_assets(
        &fx,
        "0.2.1",
        triple,
        "quality-guard 0.2.1",
        &valid_assets_entries(),
    )?;

    let home = fx.home_dir.to_string_lossy().into_owned();
    let out = fx.run_script(
        &script,
        &["--global", "--version", "0.2.1"],
        Some(&home),
        Some("https://mirror.example.test/releases"),
        Some("0077"),
        false,
    )?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "--global primary install failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let bin = fx.home_dir.join(".local/bin/quality-guard");
    assert!(bin.is_file());
    #[cfg(unix)]
    {
        assert_eq!(fs::metadata(&bin)?.permissions().mode() & 0o777, 0o555);
        assert_global_asset_modes(&fx.home_dir)?;
    }

    let curl_log = fs::read_to_string(&fx.curl_log)?;
    assert!(curl_log.contains("quality-guard-assets.tar.gz"));
    assert!(curl_log.contains(&format!("quality-guard-{triple}.tar.gz")));
    fx.assert_work_tmp_clean()?;
    OfflineInstallFixture::assert_no_staging_files(&fx.home_dir.join(".local/bin"))?;
    assert_no_stage_or_bak_entries(&fx.home_dir.join(".agents/skills"))?;
    assert_no_stage_or_bak_entries(&fx.home_dir.join(".claude/skills"))?;
    assert_no_stage_or_bak_entries(&fx.home_dir.join(".gemini/config/plugins"))?;
    Ok(())
}

#[test]
fn global_install_with_custom_install_dir_and_http_mirror() -> TestResult {
    let triple = host_target_triple()?;
    let fx = OfflineInstallFixture::new("global-custom-dir")?;
    let (script, _) = fx.isolated_script()?;
    fx.install_mock_id("1000")?;
    publish_release_with_assets(
        &fx,
        "0.2.1",
        triple,
        "quality-guard 0.2.1",
        &valid_assets_entries(),
    )?;

    let custom_dir = fx.tmp.path().join("custom-global-bin");
    let out = fx.run_script(
        &script,
        &[
            "--global",
            "--version=0.2.1",
            "--install-dir",
            &custom_dir.to_string_lossy(),
        ],
        Some(&fx.home_dir.to_string_lossy()),
        Some("http://lan-mirror.internal:8080/releases/"),
        None,
        false,
    )?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "--global --install-dir failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(custom_dir.join("quality-guard").is_file());
    assert!(!fx.home_dir.join(".local/bin/quality-guard").exists());
    assert!(
        fx.home_dir
            .join(".agents/skills/setup-quality-gate/SKILL.md")
            .is_file()
    );
    assert!(
        fx.home_dir
            .join(".claude/skills/setup-quality-gate/SKILL.md")
            .is_file()
    );
    assert!(
        fx.home_dir
            .join(".gemini/config/plugins/quality-gate/run-hook.sh")
            .is_file()
    );
    fx.assert_work_tmp_clean()?;
    Ok(())
}

#[test]
fn global_reinstall_removes_stale_and_readonly_files_without_nesting() -> TestResult {
    let triple = host_target_triple()?;
    let fx = OfflineInstallFixture::new("global-reinstall")?;
    let (script, _) = fx.isolated_script()?;
    fx.install_mock_id("1000")?;
    publish_release_with_assets(
        &fx,
        "0.2.1",
        triple,
        "quality-guard 0.2.1",
        &valid_assets_entries(),
    )?;

    let targets = [
        fx.home_dir.join(".agents/skills/setup-quality-gate"),
        fx.home_dir.join(".claude/skills/setup-quality-gate"),
        fx.home_dir.join(".gemini/config/plugins/quality-gate"),
    ];
    for dir in &targets {
        let ro_sub = dir.join("old-ro-sub");
        fs::create_dir_all(&ro_sub)?;
        fs::write(dir.join("stale.txt"), "stale-marker\n")?;
        let ro_file = ro_sub.join("readonly.txt");
        fs::write(&ro_file, "readonly-marker\n")?;
        #[cfg(unix)]
        {
            fs::set_permissions(&ro_file, fs::Permissions::from_mode(0o444))?;
            fs::set_permissions(&ro_sub, fs::Permissions::from_mode(0o555))?;
        }
    }

    let home = fx.home_dir.to_string_lossy().into_owned();
    let out = fx.run_script(
        &script,
        &["--global", "--version", "0.2.1"],
        Some(&home),
        Some("https://mirror.example.test/releases"),
        None,
        false,
    )?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "--global reinstall failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    for dir in &targets {
        assert!(!dir.join("stale.txt").exists(), "stale.txt must be removed");
        assert!(
            !dir.join("old-ro-sub").exists(),
            "old-ro-sub must be removed"
        );
    }
    assert!(
        !fx.home_dir
            .join(".gemini/config/plugins/quality-gate/quality-gate")
            .exists(),
        "must not nest plugin dir inside existing plugin dir"
    );
    assert!(
        !fx.home_dir
            .join(".agents/skills/setup-quality-gate/setup-quality-gate")
            .exists(),
        "must not nest skill dir inside existing skill dir"
    );
    #[cfg(unix)]
    assert_global_asset_modes(&fx.home_dir)?;
    assert_no_stage_or_bak_entries(&fx.home_dir.join(".agents/skills"))?;
    assert_no_stage_or_bak_entries(&fx.home_dir.join(".claude/skills"))?;
    assert_no_stage_or_bak_entries(&fx.home_dir.join(".gemini/config/plugins"))?;
    fx.assert_work_tmp_clean()?;
    Ok(())
}

#[test]
fn global_usr_local_bin_matching_skips_binary_and_installs_assets() -> TestResult {
    let triple = host_target_triple()?;
    let fx = OfflineInstallFixture::new("global-usr-local-match")?;
    let (script, fake_usr_local_bin) = fx.isolated_script()?;
    fx.install_mock_id("1000")?;
    publish_release_with_assets(
        &fx,
        "0.2.1",
        triple,
        "quality-guard 0.2.1",
        &valid_assets_entries(),
    )?;

    let sys_bin = fake_usr_local_bin.join("quality-guard");
    write_executable(
        &sys_bin,
        "#!/bin/sh\nif [ \"${1:-}\" = \"--version\" ]; then printf 'quality-guard 0.2.1\\n'; exit 0; fi\nexit 0\n",
    )?;
    let home = fx.home_dir.to_string_lossy().into_owned();
    let out = fx.run_script(
        &script,
        &["--global", "--version", "0.2.1"],
        Some(&home),
        Some("https://mirror.example.test/releases"),
        None,
        false,
    )?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "--global with matching /usr/local/bin/quality-guard should succeed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !fx.home_dir.join(".local/bin/quality-guard").exists(),
        "must skip duplicate binary in ~/.local/bin when /usr/local/bin/quality-guard matches"
    );
    assert!(
        fx.home_dir
            .join(".agents/skills/setup-quality-gate/SKILL.md")
            .is_file()
    );
    assert!(
        fx.home_dir
            .join(".claude/skills/setup-quality-gate/SKILL.md")
            .is_file()
    );
    assert!(
        fx.home_dir
            .join(".gemini/config/plugins/quality-gate/run-hook.sh")
            .is_file()
    );
    let curl_log = fs::read_to_string(&fx.curl_log)?;
    assert!(
        !curl_log.contains(&format!("quality-guard-{triple}.tar.gz")),
        "must not download binary archive when /usr/local/bin matches, log:\n{curl_log}"
    );
    fx.assert_work_tmp_clean()?;
    Ok(())
}

fn prepare_bad_usr_local_bin(sys_bin: &Path, case: &str) -> TestResult {
    if sys_bin.exists() || sys_bin.symlink_metadata().is_ok() {
        if sys_bin.is_dir() && !sys_bin.is_symlink() {
            fs::remove_dir_all(sys_bin)?;
        } else {
            fs::remove_file(sys_bin)?;
        }
    }
    match case {
        "stale" => write_executable(
            sys_bin,
            "#!/bin/sh\nprintf 'quality-guard 0.1.0\\n'\nexit 0\n",
        )?,
        "broken" => write_executable(sys_bin, "#!/bin/sh\nexit 1\n")?,
        "broken-after-print" => write_executable(
            sys_bin,
            "#!/bin/sh\nprintf 'quality-guard 0.2.1\\n'\nexit 1\n",
        )?,
        "non-exec" => {
            if let Some(parent) = sys_bin.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(sys_bin, "#!/bin/sh\nprintf 'quality-guard 0.2.1\\n'\n")?;
            #[cfg(unix)]
            fs::set_permissions(sys_bin, fs::Permissions::from_mode(0o644))?;
        }
        "symlink" => {
            #[cfg(unix)]
            symlink("/nonexistent/bin", sys_bin)?;
        }
        "dir" => fs::create_dir_all(sys_bin)?,
        _ => {}
    }
    Ok(())
}

#[test]
fn global_usr_local_bin_stale_or_broken_fails_closed_without_mutating_home() -> TestResult {
    let triple = host_target_triple()?;
    let fx = OfflineInstallFixture::new("global-usr-local-bad")?;
    let (script, fake_usr_local_bin) = fx.isolated_script()?;
    fx.install_mock_id("1000")?;
    publish_release_with_assets(
        &fx,
        "0.2.1",
        triple,
        "quality-guard 0.2.1",
        &valid_assets_entries(),
    )?;

    let sys_bin = fake_usr_local_bin.join("quality-guard");
    for case in [
        "stale",
        "broken",
        "broken-after-print",
        "non-exec",
        "symlink",
        "dir",
    ] {
        let fresh_home = fx.tmp.path().join(format!("home-{case}"));
        fs::create_dir_all(&fresh_home)?;
        prepare_bad_usr_local_bin(&sys_bin, case)?;

        let out = fx.run_script(
            &script,
            &["--global", "--version", "0.2.1"],
            Some(&fresh_home.to_string_lossy()),
            Some("https://mirror.example.test/releases"),
            None,
            false,
        )?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "/usr/local/bin case '{case}' must fail with exit 2, stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !fresh_home.join(".local").exists()
                && !fresh_home.join(".agents").exists()
                && !fresh_home.join(".claude").exists()
                && !fresh_home.join(".gemini").exists(),
            "HOME must not be mutated on /usr/local/bin case '{case}'"
        );
    }

    fx.assert_work_tmp_clean()?;
    Ok(())
}

#[test]
fn global_fail_closed_on_root_duplicate_flag_and_bad_home() -> TestResult {
    let triple = host_target_triple()?;
    let fx = OfflineInstallFixture::new("global-fail-env")?;
    let (script, _) = fx.isolated_script()?;
    publish_release_with_assets(
        &fx,
        "0.2.1",
        triple,
        "quality-guard 0.2.1",
        &valid_assets_entries(),
    )?;
    let home = fx.home_dir.to_string_lossy().into_owned();

    // 1. uid == 0 with --global -> exit 2.
    fx.install_mock_id("0")?;
    let out = fx.run_script(
        &script,
        &["--global", "--version", "0.2.1"],
        Some(&home),
        Some("https://mirror.example.test/releases"),
        None,
        false,
    )?;
    assert_eq!(
        out.status.code(),
        Some(2),
        "uid 0 with --global must exit 2"
    );

    // 2. Duplicate --global --global -> exit 2.
    fx.install_mock_id("1000")?;
    let out = fx.run_script(
        &script,
        &["--global", "--global", "--version", "0.2.1"],
        Some(&home),
        Some("https://mirror.example.test/releases"),
        None,
        false,
    )?;
    assert_eq!(out.status.code(), Some(2), "duplicate --global must exit 2");

    // 3. Empty/unset/relative/root HOME with --global (including with --install-dir) -> exit 2.
    let custom_dir = fx.tmp.path().join("custom-dir");
    let custom_dir_str = custom_dir.to_string_lossy().into_owned();
    for bad_home in [None, Some(""), Some("relative/home"), Some("/")] {
        for args in [
            vec!["--global", "--version", "0.2.1"],
            vec![
                "--global",
                "--version",
                "0.2.1",
                "--install-dir",
                &custom_dir_str,
            ],
        ] {
            let out = fx.run_script(
                &script,
                &args,
                bad_home,
                Some("https://mirror.example.test/releases"),
                None,
                false,
            )?;
            assert_eq!(
                out.status.code(),
                Some(2),
                "bad HOME {bad_home:?} with args {args:?} must exit 2"
            );
        }
    }
    fx.assert_work_tmp_clean()?;
    Ok(())
}

#[test]
fn global_fail_closed_on_bad_assets_sha_preserves_existing_binary() -> TestResult {
    let triple = host_target_triple()?;
    let fx = OfflineInstallFixture::new("global-fail-sha")?;
    let (script, _) = fx.isolated_script()?;
    fx.install_mock_id("1000")?;

    let home = fx.home_dir.to_string_lossy().into_owned();
    let existing_bin = fx.home_dir.join(".local/bin/quality-guard");
    write_executable(&existing_bin, "#!/bin/sh\necho original-binary\n")?;
    let bin_sha = fx.publish_release("0.2.1", triple, "quality-guard 0.2.1", None)?;
    let archive_name = format!("quality-guard-{triple}.tar.gz");
    let release_dir = fx.mirror_root.join("releases/download/v0.2.1");
    build_ustar_archive_gz(
        &valid_assets_entries(),
        &release_dir.join("quality-guard-assets.tar.gz"),
    )?;

    for (label, sums) in [
        (
            "mismatch",
            format!(
                "{bin_sha}  {archive_name}\nffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff  quality-guard-assets.tar.gz\n"
            ),
        ),
        ("missing", format!("{bin_sha}  {archive_name}\n")),
    ] {
        fs::write(release_dir.join("SHA256SUMS"), sums)?;
        let out = fx.run_script(
            &script,
            &["--global", "--version", "0.2.1"],
            Some(&home),
            Some("https://mirror.example.test/releases"),
            None,
            false,
        )?;
        assert_eq!(out.status.code(), Some(2), "assets SHA {label} must exit 2");
        assert_eq!(
            fs::read_to_string(&existing_bin)?,
            "#!/bin/sh\necho original-binary\n",
            "existing binary must NOT be overwritten when assets SHA {label} fails"
        );
        OfflineInstallFixture::assert_no_staging_files(&fx.home_dir.join(".local/bin"))?;
        fx.assert_work_tmp_clean()?;
    }

    Ok(())
}

fn with_extra_entry(extra: TarEntrySpec<'static>) -> Vec<TarEntrySpec<'static>> {
    let mut entries = valid_assets_entries();
    entries.push(extra);
    entries
}

fn without_entry(name: &str) -> Vec<TarEntrySpec<'static>> {
    valid_assets_entries()
        .into_iter()
        .filter(|e| e.name != name)
        .collect()
}

fn adversarial_assets_cases() -> Vec<(&'static str, Vec<TarEntrySpec<'static>>, bool)> {
    let mut cases: Vec<(&'static str, Vec<TarEntrySpec<'static>>, bool)> = [
        ("traversal-root", "../evil"),
        ("traversal-nested", "skills/setup-quality-gate/../../evil"),
        ("leading-slash", "/etc/passwd"),
        ("double-slash", "skills/setup-quality-gate//SKILL.md"),
        ("dot-segment", "skills/setup-quality-gate/./SKILL.md"),
        ("leading-dot", "./skills/setup-quality-gate/SKILL.md"),
        ("backslash", "skills/setup-quality-gate/a\\b"),
        ("bad-char", "skills/setup-quality-gate/bad$file"),
        ("outside-prefix", "other/SKILL.md"),
    ]
    .into_iter()
    .map(|(label, path)| (label, vec![TarEntrySpec::file(path, b"evil")], true))
    .collect();

    cases.extend([
        (
            "symlink",
            with_extra_entry(TarEntrySpec::symlink(
                "skills/setup-quality-gate/link",
                "/etc/passwd",
            )),
            true,
        ),
        (
            "self-symlink",
            with_extra_entry(TarEntrySpec::symlink(
                "skills/setup-quality-gate/selflink",
                "skills/setup-quality-gate/selflink",
            )),
            true,
        ),
        (
            "hardlink",
            with_extra_entry(TarEntrySpec::hardlink(
                "skills/setup-quality-gate/hard",
                "skills/setup-quality-gate/SKILL.md",
            )),
            true,
        ),
        (
            "fifo-special",
            with_extra_entry(TarEntrySpec::fifo("skills/setup-quality-gate/myfifo")),
            true,
        ),
        (
            "missing-run-hook",
            without_entry("plugins/quality-gate/run-hook.sh"),
            false,
        ),
        (
            "missing-rules-agents",
            without_entry("plugins/quality-gate/rules/AGENTS.md"),
            false,
        ),
        (
            "missing-skill-md",
            without_entry("skills/setup-quality-gate/SKILL.md"),
            false,
        ),
    ]);
    cases
}

#[test]
fn global_fail_closed_adversarial_assets_archives_rejected_before_extract() -> TestResult {
    let triple = host_target_triple()?;
    for (case_name, entries, must_reject_before_extract) in adversarial_assets_cases() {
        let fx = OfflineInstallFixture::new(&format!("adv-assets-{case_name}"))?;
        let (script, _) = fx.isolated_script()?;
        fx.install_mock_id("1000")?;
        fx.install_tar_spy()?;
        publish_release_with_assets(&fx, "0.2.1", triple, "quality-guard 0.2.1", &entries)?;

        let existing_bin = fx.home_dir.join(".local/bin/quality-guard");
        write_executable(&existing_bin, "#!/bin/sh\necho original-binary\n")?;
        let home = fx.home_dir.to_string_lossy().into_owned();

        let out = fx.run_script(
            &script,
            &["--global", "--version", "0.2.1"],
            Some(&home),
            Some("https://mirror.example.test/releases"),
            None,
            false,
        )?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "adversarial archive '{case_name}' must exit 2, stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            fs::read_to_string(&existing_bin)?,
            "#!/bin/sh\necho original-binary\n",
            "existing binary must not be overwritten for '{case_name}'"
        );
        assert!(
            !fx.home_dir.join(".agents").exists()
                && !fx.home_dir.join(".claude").exists()
                && !fx.home_dir.join(".gemini").exists(),
            "HOME global dirs must not be created for '{case_name}'"
        );
        if must_reject_before_extract {
            let tar_log = fs::read_to_string(&fx.tar_log).unwrap_or_default();
            assert!(
                tar_log.lines().any(|line| line.contains("-tzf")),
                "pre-extraction tar -tzf must have been invoked for '{case_name}', tar_log:\n{tar_log}"
            );
            assert!(
                !tar_log.lines().any(|line| {
                    line.contains("-xzof") && line.contains("quality-guard-assets.tar.gz")
                }),
                "tar -xzof must NOT be invoked on adversarial archive '{case_name}', tar_log:\n{tar_log}"
            );
        } else {
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.contains("missing required file"),
                "expected missing required file error for '{case_name}', got: {stderr}"
            );
        }
        fx.assert_work_tmp_clean()?;
        OfflineInstallFixture::assert_no_staging_files(&fx.home_dir.join(".local/bin"))?;
    }

    Ok(())
}

#[test]
fn global_fail_closed_on_symlink_or_file_in_home_ancestors_or_targets() -> TestResult {
    let triple = host_target_triple()?;
    for case in [
        "symlink-ancestor",
        "symlink-target",
        "file-target",
        "file-ancestor",
    ] {
        let fx = OfflineInstallFixture::new(&format!("global-sym-{case}"))?;
        let (script, _) = fx.isolated_script()?;
        fx.install_mock_id("1000")?;
        publish_release_with_assets(
            &fx,
            "0.2.1",
            triple,
            "quality-guard 0.2.1",
            &valid_assets_entries(),
        )?;

        let existing_bin = fx.home_dir.join(".local/bin/quality-guard");
        write_executable(&existing_bin, "#!/bin/sh\necho original-binary\n")?;
        let outside = fx.tmp.path().join("outside-target");
        fs::create_dir_all(&outside)?;

        match case {
            "symlink-ancestor" => {
                fs::create_dir_all(fx.home_dir.join(".claude"))?;
                #[cfg(unix)]
                symlink(&outside, fx.home_dir.join(".claude/skills"))?;
            }
            "symlink-target" => {
                fs::create_dir_all(fx.home_dir.join(".gemini/config/plugins"))?;
                #[cfg(unix)]
                symlink(
                    &outside,
                    fx.home_dir.join(".gemini/config/plugins/quality-gate"),
                )?;
            }
            "file-target" => {
                fs::create_dir_all(fx.home_dir.join(".agents/skills"))?;
                fs::write(
                    fx.home_dir.join(".agents/skills/setup-quality-gate"),
                    "not-a-dir\n",
                )?;
            }
            "file-ancestor" => {
                fs::create_dir_all(fx.home_dir.join(".gemini"))?;
                fs::write(fx.home_dir.join(".gemini/config"), "not-a-dir\n")?;
            }
            _ => {}
        }

        let home = fx.home_dir.to_string_lossy().into_owned();
        let out = fx.run_script(
            &script,
            &["--global", "--version", "0.2.1"],
            Some(&home),
            Some("https://mirror.example.test/releases"),
            None,
            false,
        )?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "HOME '{case}' must fail with exit 2, stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            fs::read_to_string(&existing_bin)?,
            "#!/bin/sh\necho original-binary\n",
            "existing binary must remain untouched on '{case}'"
        );
        let outside_entries: Vec<_> = fs::read_dir(&outside)?.collect::<Result<Vec<_>, _>>()?;
        assert!(
            outside_entries.is_empty(),
            "installer must never write through symlink on '{case}'"
        );
        fx.assert_work_tmp_clean()?;
    }

    Ok(())
}

fn install_failing_mv_mock(
    fx: &OfflineInstallFixture,
    real_mv: &str,
    fail_on_swap_mv: u32,
) -> TestResult {
    let count_file = fx.tmp.path().join("mv-count");
    let mock_mv = format!(
        r#"#!/bin/sh
set -eu
case "$*" in
*quality-gate* | *setup-quality-gate*)
	c=0
	if [ -f "{count_file}" ]; then
		c="$(cat "{count_file}")"
	fi
	c=$((c + 1))
	printf '%s\n' "$c" >"{count_file}"
	if [ "$c" -eq {fail_on_swap_mv} ]; then
		printf 'mock mv: simulated failure on move %s\n' "$c" >&2
		exit 1
	fi
	;;
esac
exec "{real_mv}" "$@"
"#,
        count_file = count_file.display(),
    );
    write_executable(&fx.mock_bin.join("mv"), &mock_mv)
}

#[test]
fn global_backup_swap_rolls_back_on_second_and_third_swap_failure() -> TestResult {
    let triple = host_target_triple()?;
    let real_mv_out = Command::new("sh").args(["-c", "command -v mv"]).output()?;
    let real_mv = String::from_utf8_lossy(&real_mv_out.stdout)
        .trim()
        .to_owned();

    for fail_on_swap_mv in [4u32, 6u32] {
        let fx = OfflineInstallFixture::new(&format!("global-rollback-{fail_on_swap_mv}"))?;
        let (script, _) = fx.isolated_script()?;
        fx.install_mock_id("1000")?;
        publish_release_with_assets(
            &fx,
            "0.2.1",
            triple,
            "quality-guard 0.2.1",
            &valid_assets_entries(),
        )?;

        let t1 = fx.home_dir.join(".gemini/config/plugins/quality-gate");
        let t2 = fx.home_dir.join(".agents/skills/setup-quality-gate");
        let t3 = fx.home_dir.join(".claude/skills/setup-quality-gate");
        for (dir, marker) in [(&t1, "orig-t1"), (&t2, "orig-t2"), (&t3, "orig-t3")] {
            fs::create_dir_all(dir)?;
            fs::write(dir.join("marker.txt"), marker)?;
        }
        install_failing_mv_mock(&fx, &real_mv, fail_on_swap_mv)?;

        let home = fx.home_dir.to_string_lossy().into_owned();
        let out = fx.run_script(
            &script,
            &["--global", "--version", "0.2.1"],
            Some(&home),
            Some("https://mirror.example.test/releases"),
            None,
            false,
        )?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "simulated mv failure ({fail_on_swap_mv}) must exit 2, stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("mock mv: simulated failure"),
            "mock mv failure must have been triggered ({fail_on_swap_mv}), stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );

        for (dir, marker) in [(&t1, "orig-t1"), (&t2, "orig-t2"), (&t3, "orig-t3")] {
            assert_eq!(
                fs::read_to_string(dir.join("marker.txt"))?,
                marker,
                "{} must be rolled back on move failure {fail_on_swap_mv}",
                dir.display()
            );
        }
        assert_no_stage_or_bak_entries(&fx.home_dir.join(".gemini/config/plugins"))?;
        assert_no_stage_or_bak_entries(&fx.home_dir.join(".agents/skills"))?;
        assert_no_stage_or_bak_entries(&fx.home_dir.join(".claude/skills"))?;
        fx.assert_work_tmp_clean()?;
    }

    Ok(())
}

#[cfg(unix)]
#[test]
fn global_install_without_config_or_off_removes_v02_hooks() -> TestResult {
    let triple = host_target_triple()?;
    let version = env!("CARGO_PKG_VERSION");
    for (label, perimeter) in [("no-config", None), ("off", Some("off"))] {
        let fx = OfflineInstallFixture::new(&format!("global-hooks-{label}"))?;
        let (script, _) = fx.isolated_script()?;
        fx.install_mock_id("1000")?;
        publish_release_with_real_binary_and_assets(&fx, version, triple, &valid_assets_entries())?;
        seed_old_global_hooks(&fx.home_dir)?;
        if let Some(p) = perimeter {
            write_machine_config(
                &fx.home_dir,
                format!("{{\"schema_version\":1,\"global_perimeter\":\"{p}\"}}\n").as_bytes(),
            )?;
        }
        let home = fx.home_dir.to_string_lossy().into_owned();
        let out = fx.run_script(
            &script,
            &["--global", "--version", version],
            Some(&home),
            Some("https://mirror.example.test/releases"),
            None,
            false,
        )?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "{label}: install failed: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            fx.home_dir.join(".local/bin/quality-guard").is_file(),
            "{label}: binary must be installed"
        );
        assert!(
            !fx.home_dir
                .join(".gemini/config/plugins/quality-gate/hooks.json")
                .exists(),
            "{label}: stale v0.2 hooks.json must be removed"
        );
        assert_no_stage_or_bak_entries(&fx.home_dir.join(".gemini/config/plugins"))?;
        fx.assert_work_tmp_clean()?;
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn global_install_valid_config_syncs_hooks_through_staging() -> TestResult {
    let triple = host_target_triple()?;
    let version = env!("CARGO_PKG_VERSION");
    let cases: [(&str, &[u8]); 2] = [
        (
            "agent-configs-multiline",
            b"{\n  \"schema_version\": 1,\n  \"global_perimeter\": \"agent-configs\"\n}\n",
        ),
        (
            "strict-home",
            b"{\"schema_version\":1,\"global_perimeter\":\"strict-home\"}\n",
        ),
    ];
    for (label, config) in cases {
        let fx = OfflineInstallFixture::new(&format!("global-config-{label}"))?;
        let (script, _) = fx.isolated_script()?;
        fx.install_mock_id("1000")?;
        publish_release_with_real_binary_and_assets(&fx, version, triple, &valid_assets_entries())?;
        write_machine_config(&fx.home_dir, config)?;
        let home = fx.home_dir.to_string_lossy().into_owned();
        let out = fx.run_script(
            &script,
            &["--global", "--version", version],
            Some(&home),
            Some("https://mirror.example.test/releases"),
            None,
            false,
        )?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "{label}: install failed: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            fx.home_dir.join(".local/bin/quality-guard").is_file(),
            "{label}: binary must be installed"
        );
        assert_canonical_global_hooks(&fx.home_dir)?;
        assert_no_stage_or_bak_entries(&fx.home_dir.join(".gemini/config/plugins"))?;
        fx.assert_work_tmp_clean()?;
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn global_install_bad_or_non_regular_config_fails_closed_without_overwriting_binary() -> TestResult
{
    let triple = host_target_triple()?;
    let version = env!("CARGO_PKG_VERSION");
    for case in [
        "broken-json",
        "symlink-config-dir",
        "symlink-gate-dir",
        "symlink-config-file",
        "fifo-config",
    ] {
        let fx = OfflineInstallFixture::new(&format!("global-badcfg-{case}"))?;
        let (script, _) = fx.isolated_script()?;
        fx.install_mock_id("1000")?;
        publish_release_with_real_binary_and_assets(&fx, version, triple, &valid_assets_entries())?;
        seed_old_global_hooks(&fx.home_dir)?;
        let existing_bin = fx.home_dir.join(".local/bin/quality-guard");
        write_executable(&existing_bin, "#!/bin/sh\necho original-binary\n")?;
        let outside = fx.tmp.path().join("outside");
        fs::create_dir_all(&outside)?;
        fs::write(outside.join("keep.txt"), "keep\n")?;
        let config_dir = fx.home_dir.join(".config/agent-quality-gate");
        match case {
            "broken-json" => write_machine_config(&fx.home_dir, b"{broken json\n")?,
            "symlink-config-dir" => symlink(&outside, fx.home_dir.join(".config"))?,
            "symlink-gate-dir" => {
                fs::create_dir_all(fx.home_dir.join(".config"))?;
                symlink(&outside, &config_dir)?;
            }
            "symlink-config-file" => {
                fs::create_dir_all(&config_dir)?;
                symlink(outside.join("keep.txt"), config_dir.join("config.json"))?;
            }
            "fifo-config" => {
                fs::create_dir_all(&config_dir)?;
                let status = Command::new("mkfifo")
                    .arg(config_dir.join("config.json"))
                    .status()?;
                assert!(status.success(), "mkfifo failed for config.json");
            }
            _ => {}
        }
        let home = fx.home_dir.to_string_lossy().into_owned();
        let out = fx.run_script(
            &script,
            &["--global", "--version", version],
            Some(&home),
            Some("https://mirror.example.test/releases"),
            None,
            false,
        )?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "case '{case}' must fail with exit 2, stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            fs::read_to_string(&existing_bin)?,
            "#!/bin/sh\necho original-binary\n",
            "case '{case}' must not overwrite existing binary"
        );
        assert_eq!(
            fs::read_to_string(
                fx.home_dir
                    .join(".gemini/config/plugins/quality-gate/hooks.json")
            )?,
            "{\"v02\":true}\n",
            "case '{case}' must restore previous hooks.json"
        );
        assert_eq!(
            fs::read_to_string(outside.join("keep.txt"))?,
            "keep\n",
            "case '{case}' must not modify symlink target"
        );
        assert_no_stage_or_bak_entries(&fx.home_dir.join(".gemini/config/plugins"))?;
        OfflineInstallFixture::assert_no_staging_files(&fx.home_dir.join(".local/bin"))?;
        fx.assert_work_tmp_clean()?;
    }
    Ok(())
}

fn install_real_binary_at(path: &Path) -> TestResult {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::copy(Path::new(env!("CARGO_BIN_EXE_quality-guard")), path)?;
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn global_usr_local_matching_skips_binary_and_syncs_valid_config() -> TestResult {
    let triple = host_target_triple()?;
    let version = env!("CARGO_PKG_VERSION");
    let fx = OfflineInstallFixture::new("global-usr-local-config")?;
    let (script, fake_usr_local_bin) = fx.isolated_script()?;
    fx.install_mock_id("1000")?;
    publish_release_with_real_binary_and_assets(&fx, version, triple, &valid_assets_entries())?;
    install_real_binary_at(&fake_usr_local_bin.join("quality-guard"))?;
    write_machine_config(
        &fx.home_dir,
        b"{\"schema_version\":1,\"global_perimeter\":\"agent-configs\"}\n",
    )?;
    let home = fx.home_dir.to_string_lossy().into_owned();
    let out = fx.run_script(
        &script,
        &["--global", "--version", version],
        Some(&home),
        Some("https://mirror.example.test/releases"),
        None,
        false,
    )?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "skip_binary valid config failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !fx.home_dir.join(".local/bin/quality-guard").exists(),
        "must not install duplicate binary when /usr/local/bin matches"
    );
    assert_canonical_global_hooks(&fx.home_dir)?;
    let curl_log = fs::read_to_string(&fx.curl_log)?;
    assert!(
        !curl_log.contains(&format!("quality-guard-{triple}.tar.gz")),
        "must not download binary archive when /usr/local/bin matches, log:\n{curl_log}"
    );
    assert_no_stage_or_bak_entries(&fx.home_dir.join(".gemini/config/plugins"))?;
    fx.assert_work_tmp_clean()?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn global_usr_local_matching_broken_config_fails_closed_and_rolls_back() -> TestResult {
    let triple = host_target_triple()?;
    let version = env!("CARGO_PKG_VERSION");
    let fx = OfflineInstallFixture::new("global-usr-local-bad-config")?;
    let (script, fake_usr_local_bin) = fx.isolated_script()?;
    fx.install_mock_id("1000")?;
    publish_release_with_real_binary_and_assets(&fx, version, triple, &valid_assets_entries())?;
    let sys_bin = fake_usr_local_bin.join("quality-guard");
    install_real_binary_at(&sys_bin)?;
    let sys_bytes = fs::read(&sys_bin)?;
    seed_old_global_hooks(&fx.home_dir)?;
    write_machine_config(&fx.home_dir, b"{broken json\n")?;
    let home = fx.home_dir.to_string_lossy().into_owned();
    let out = fx.run_script(
        &script,
        &["--global", "--version", version],
        Some(&home),
        Some("https://mirror.example.test/releases"),
        None,
        false,
    )?;
    assert_eq!(
        out.status.code(),
        Some(2),
        "skip_binary broken config must exit 2, stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::read_to_string(
            fx.home_dir
                .join(".gemini/config/plugins/quality-gate/hooks.json")
        )?,
        "{\"v02\":true}\n",
        "broken config must restore previous hooks.json"
    );
    assert!(
        !fx.home_dir.join(".local/bin/quality-guard").exists(),
        "must not install duplicate binary when /usr/local/bin matches"
    );
    assert_eq!(
        fs::read(&sys_bin)?,
        sys_bytes,
        "existing /usr/local/bin binary must remain unchanged"
    );
    assert_no_stage_or_bak_entries(&fx.home_dir.join(".gemini/config/plugins"))?;
    fx.assert_work_tmp_clean()?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn audit_install_rejects_symlink_install_dir_and_local_bin() -> TestResult {
    use std::os::unix::fs::symlink;
    let triple = host_target_triple()?;
    let version = env!("CARGO_PKG_VERSION");

    // 1. Symlink --install-dir target must fail closed with zero writes inside target.
    let fx = OfflineInstallFixture::new("audit-sym-install-dir")?;
    let (script, _) = fx.isolated_script()?;
    fx.install_mock_id("1000")?;
    publish_release_with_real_binary_and_assets(&fx, version, triple, &valid_assets_entries())?;
    let real_dir = fx.tmp.path().join("real-target");
    fs::create_dir_all(&real_dir)?;
    let link_dir = fx.tmp.path().join("link-target");
    symlink(&real_dir, &link_dir)?;
    let home = fx.home_dir.to_string_lossy().into_owned();
    let link_arg = link_dir.to_string_lossy().into_owned();
    let out = fx.run_script(
        &script,
        &["--install-dir", &link_arg, "--version", version],
        Some(&home),
        Some("https://mirror.example.test/releases"),
        None,
        false,
    )?;
    assert_eq!(out.status.code(), Some(2));
    assert!(!real_dir.join("quality-guard").exists());
    fx.assert_work_tmp_clean()?;

    // 2. Symlink ~/.local/bin in --global mode must fail closed before staging/copying.
    let fx2 = OfflineInstallFixture::new("audit-sym-local-bin")?;
    let (script2, _) = fx2.isolated_script()?;
    fx2.install_mock_id("1000")?;
    publish_release_with_real_binary_and_assets(&fx2, version, triple, &valid_assets_entries())?;
    let ext = fx2.tmp.path().join("ext-bin");
    fs::create_dir_all(&ext)?;
    fs::create_dir_all(fx2.home_dir.join(".local"))?;
    symlink(&ext, fx2.home_dir.join(".local/bin"))?;
    let home2 = fx2.home_dir.to_string_lossy().into_owned();
    let out2 = fx2.run_script(
        &script2,
        &["--global", "--version", version],
        Some(&home2),
        Some("https://mirror.example.test/releases"),
        None,
        false,
    )?;
    assert_eq!(out2.status.code(), Some(2));
    assert!(!ext.join("quality-guard").exists());
    fx2.assert_work_tmp_clean()?;
    Ok(())
}
