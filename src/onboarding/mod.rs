//! Repository onboarding and maintenance commands (`inspect`, `init`, `doctor`, `verify`,
//! `upgrade`, `self-update`) and workspace helpers.

pub mod configure;
pub mod doctor;
pub mod init;
pub mod inspect;
pub mod self_update;
pub mod upgrade;
pub mod verify;
pub mod workspace;

use std::fs;

use crate::escape_json_string;

/// Formats a fail-closed onboarding JSON error envelope (`exit_code: 2`) with trailing newline.
#[must_use]
pub fn format_onboarding_json_error(message: &str) -> String {
    let clean = if message.trim().is_empty() {
        "onboarding command failed (fail-closed)"
    } else {
        message
    };
    let escaped = escape_json_string(clean);
    format!("{{\"status\":\"error\",\"exit_code\":2,\"error\":\"{escaped}\"}}\n")
}

pub(crate) fn same_file_identity(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        a.dev() == b.dev() && a.ino() == b.ino()
    }
    #[cfg(not(unix))]
    {
        let _ = (a, b);
        false
    }
}

pub(crate) fn is_executable_meta(meta: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        true
    }
}
