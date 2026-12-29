//! Offline repository upgrade command (`quality-guard upgrade`).

use std::path::Path;

/// Executes `quality-guard upgrade` for the repository containing `cwd`.
///
/// # Errors
///
/// Currently returns a fail-closed error until the offline upgrade workflow is implemented.
pub fn run_upgrade_cli(cwd: &Path, dry_run: bool, json: bool) -> Result<String, String> {
    let _ = (cwd, dry_run, json);
    Err("quality-guard upgrade is not implemented yet (fail-closed)".to_owned())
}
