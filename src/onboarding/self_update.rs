//! Verified binary self-update command (`quality-guard self-update`).

/// Executes `quality-guard self-update`.
///
/// # Errors
///
/// Currently returns a fail-closed error until the verified self-update workflow is implemented.
pub fn run_self_update_cli(
    check: bool,
    version: Option<&str>,
    json: bool,
) -> Result<String, String> {
    let _ = (check, version, json);
    Err("quality-guard self-update is not implemented yet (fail-closed)".to_owned())
}
