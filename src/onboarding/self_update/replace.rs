//! Atomic binary replacement for Unix (`rename`) and Windows (two-step `.old` swap).

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

struct StagingFileGuard {
    path: PathBuf,
    active: bool,
}

impl StagingFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, active: true }
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for StagingFileGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub(crate) fn replace_binary_atomically(
    extracted_bin: &Path,
    current_exe: &Path,
    target_mode: u32,
) -> Result<(), String> {
    let parent = current_exe.parent().ok_or_else(|| {
        format!(
            "cannot replace '{}': missing parent directory",
            current_exe.display()
        )
    })?;
    let (mut staging_file, staging_path) = create_staging_file(parent)?;
    let mut guard = StagingFileGuard::new(staging_path.clone());
    copy_file_contents(extracted_bin, &mut staging_file)?;
    staging_file.sync_all().map_err(|err| {
        format!(
            "failed to sync staging binary '{}': {err}",
            staging_path.display()
        )
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        staging_file
            .set_permissions(fs::Permissions::from_mode(target_mode))
            .map_err(|err| {
                format!(
                    "failed to set mode {:04o} on staging binary '{}': {err}",
                    target_mode,
                    staging_path.display()
                )
            })?;
        drop(staging_file);
        fs::rename(&staging_path, current_exe).map_err(|err| {
            format!(
                "failed to atomically replace '{}' with '{}': {err}",
                current_exe.display(),
                staging_path.display()
            )
        })?;
        guard.disarm();
        Ok(())
    }

    #[cfg(not(unix))]
    {
        let _ = target_mode;
        drop(staging_file);
        cleanup_stale_windows_backups(current_exe);
        replace_windows_two_step_with_ops(
            current_exe,
            &staging_path,
            std::process::id(),
            |from, to| fs::rename(from, to),
            |path| fs::remove_file(path),
        )?;
        guard.disarm();
        Ok(())
    }
}

/// Performs the Windows two-step executable swap (`current -> .old` or `.old.<pid>`, then
/// `staging -> current`) with rollback on second-rename failure.
///
/// # Errors
///
/// Returns an error if the current binary cannot be moved aside or if the final swap fails.
#[doc(hidden)]
pub fn replace_windows_two_step_with_ops<F, R>(
    current_exe: &Path,
    staging_path: &Path,
    pid: u32,
    mut rename_fn: F,
    mut remove_fn: R,
) -> Result<PathBuf, String>
where
    F: FnMut(&Path, &Path) -> std::io::Result<()>,
    R: FnMut(&Path) -> std::io::Result<()>,
{
    let old_primary = append_os_suffix(current_exe, ".old");
    let old_pid = append_os_suffix(current_exe, &format!(".old.{pid}"));

    let _ = remove_fn(&old_primary);
    let backup = if rename_fn(current_exe, &old_primary).is_ok() {
        old_primary
    } else {
        rename_fn(current_exe, &old_pid).map_err(|err| {
            format!(
                "failed to move current binary '{}' to backup '{}': {err}",
                current_exe.display(),
                old_pid.display()
            )
        })?;
        old_pid
    };

    if let Err(err) = rename_fn(staging_path, current_exe) {
        return match rename_fn(&backup, current_exe) {
            Ok(()) => Err(format!(
                "failed to move staged binary '{}' into '{}' (rolled back): {err}",
                staging_path.display(),
                current_exe.display()
            )),
            Err(rb_err) => Err(format!(
                "failed to move staged binary '{}' into '{}': {err}; rollback from '{}' also failed: {rb_err}",
                staging_path.display(),
                current_exe.display(),
                backup.display()
            )),
        };
    }

    let _ = remove_fn(&backup);
    Ok(backup)
}

fn append_os_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os: OsString = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

#[cfg(not(unix))]
fn cleanup_stale_windows_backups(current_exe: &Path) {
    let Some(parent) = current_exe.parent() else {
        return;
    };
    let Some(base_name) = current_exe.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let prefix = format!("{base_name}.old");
    let Ok(entries) = fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if let Some(name_str) = name.to_str()
            && (name_str == prefix || name_str.starts_with(&format!("{prefix}.")))
        {
            let _ = fs::remove_file(entry.path());
        }
    }
}

fn create_staging_file(parent: &Path) -> Result<(File, PathBuf), String> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let pid = std::process::id();
    for _ in 0..64 {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".quality-guard.tmp.{pid}.{seq}"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => return Ok((file, candidate)),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
            Err(err) => {
                return Err(format!(
                    "failed to create staging file '{}' in target directory: {err}",
                    candidate.display()
                ));
            }
        }
    }
    Err("failed to allocate unique staging file in target directory".to_owned())
}

fn copy_file_contents(src: &Path, dst: &mut File) -> Result<(), String> {
    let mut reader = File::open(src)
        .map_err(|err| format!("failed to open extracted binary '{}': {err}", src.display()))?;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let read = reader
            .read(&mut buf)
            .map_err(|err| format!("failed to read extracted binary '{}': {err}", src.display()))?;
        if read == 0 {
            break;
        }
        let slice = buf
            .get(..read)
            .ok_or_else(|| "internal copy buffer slice out of bounds".to_owned())?;
        dst.write_all(slice)
            .map_err(|err| format!("failed to write staging binary: {err}"))?;
    }
    Ok(())
}
