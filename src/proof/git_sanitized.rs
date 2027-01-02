//! Runtime environment sanitization for `quality-guard run-check` and explicit Git execution.

use std::ffi::OsStr;
use std::process::Command;

const ENV_REMOVE_EXACT: &[&str] = &[
    "ENV",
    "BASH_ENV",
    "SHELLOPTS",
    "IFS",
    "CDPATH",
    "PS4",
    "XDG_CONFIG_HOME",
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
    "LLM_LOOP_",
];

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
pub(crate) fn ascii_starts_with(haystack: &[u8], prefix: &[u8]) -> bool {
    haystack.starts_with(prefix)
}

#[cfg(not(unix))]
pub(crate) fn ascii_starts_with(haystack: &[u8], prefix: &[u8]) -> bool {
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
