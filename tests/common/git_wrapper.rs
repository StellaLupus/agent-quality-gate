//! Shared `git-ro` wrapper helper for integration tests.

#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::path::Path;

/// Installs a fake `git` wrapper in `dir` and returns a `PATH` value with it first.
///
/// When `reject_cli_flags` is `true`, the wrapper rejects `-c`, `-C`, `--no-pager`,
/// leaked `GIT_CONFIG_PARAMETERS` / `GIT_CONFIG_KEY_9` / `GIT_CONFIG_VALUE_9`, enforces
/// `GIT_CONFIG_COUNT == 4` (or `>= 4` when `exact_four == false`), and delegates to the
/// real `git` otherwise. When `false`, it always exits 99.
#[cfg(unix)]
pub fn install_git_wrapper_with_count(
    dir: &Path,
    reject_cli_flags: bool,
    exact_four: bool,
) -> Result<String, String> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::create_dir_all(dir).map_err(|err| err.to_string())?;
    let body = if reject_cli_flags {
        let real_git = std::env::var("PATH")
            .unwrap_or_default()
            .split(':')
            .map(|entry| Path::new(entry).join("git"))
            .find(|candidate| candidate.is_file())
            .ok_or_else(|| "git executable not found in PATH".to_owned())?;
        let count_check = if exact_four {
            "if [ \"${GIT_CONFIG_COUNT:-}\" != \"4\" ]; then echo \"git-ro requires GIT_CONFIG_COUNT=4\" >&2; exit 98; fi\n"
        } else {
            concat!(
                "count=\"${GIT_CONFIG_COUNT:-}\"\n",
                "case \"$count\" in ''|*[!0-9]*) echo \"git-ro requires numeric GIT_CONFIG_COUNT\" >&2; exit 98 ;; esac\n",
                "if [ \"$count\" -lt 4 ]; then echo \"git-ro requires GIT_CONFIG_COUNT >= 4\" >&2; exit 98; fi\n"
            )
        };
        format!(
            concat!(
                "#!/bin/sh\n",
                "if [ \"${{GIT_CONFIG_PARAMETERS+x}}\" = x ]; then echo \"git-ro rejects inherited GIT_CONFIG_PARAMETERS\" >&2; exit 98; fi\n",
                "{count_check}",
                "if [ \"${{GIT_CONFIG_KEY_9+x}}\" = x ] || [ \"${{GIT_CONFIG_VALUE_9+x}}\" = x ]; then echo \"git-ro rejects inherited GIT_CONFIG_KEY_9/VALUE_9\" >&2; exit 98; fi\n",
                "for a in \"$@\"; do\n",
                "  case \"$a\" in\n",
                "    -c|-C|--no-pager) echo \"git-ro rejects $a\" >&2; exit 99 ;;\n",
                "  esac\n",
                "done\n",
                "exec \"{real_git}\" \"$@\"\n"
            ),
            count_check = count_check,
            real_git = real_git.display()
        )
    } else {
        "#!/bin/sh\nexit 99\n".to_owned()
    };
    let path = dir.join("git");
    fs::write(&path, body).map_err(|err| err.to_string())?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).map_err(|err| err.to_string())?;
    Ok(format!(
        "{}:{}",
        dir.display(),
        std::env::var("PATH").unwrap_or_default()
    ))
}
