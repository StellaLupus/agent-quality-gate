//! Two-phase pure `std::fs` protection for `<state_home>/.local/state/agent-quality-gate/`.
//!
//! Rejects symlinks (dangling or live) on directory segments and target files, hardlinks
//! (`nlink > 1`), and special files (FIFO/socket/device) without `libc` or `unsafe`.

use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{ErrorKind, Read as _, Write as _};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::policy::GuardEnv;

const BASE_SEGMENTS: [&str; 3] = [".local", "state", "agent-quality-gate"];
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Error returned while validating, creating, or probing the state directory.
#[derive(Debug)]
pub(crate) struct StateDirError {
    io_kind: Option<ErrorKind>,
    message: String,
}

impl StateDirError {
    pub(crate) fn from_io(kind: ErrorKind, message: String) -> Self {
        Self {
            io_kind: Some(kind),
            message,
        }
    }

    pub(crate) fn from_io_err(err: &std::io::Error, message: String) -> Self {
        Self::from_io(err.kind(), message)
    }

    pub(crate) fn policy(message: String) -> Self {
        Self {
            io_kind: None,
            message,
        }
    }

    pub(crate) fn is_readonly_or_permission(&self) -> bool {
        matches!(
            self.io_kind,
            Some(ErrorKind::ReadOnlyFilesystem | ErrorKind::PermissionDenied)
        )
    }

    pub(crate) fn message(&self) -> &str {
        &self.message
    }
}

impl From<StateDirError> for String {
    fn from(err: StateDirError) -> Self {
        err.message
    }
}

/// Validates (and optionally creates with `0700`) `<state_home>/.local/state/agent-quality-gate[/subdir]`.
///
/// Returns `Ok(None)` when `env.state_home` is `None` or (when `create == false`) any
/// segment does not exist yet.
///
/// # Errors
///
/// Returns an error if `state_home` is relative, or any segment below `state_home` is
/// a symlink, non-directory, or cannot be stat'd/created.
pub(crate) fn resolve_state_dir(
    env: &GuardEnv,
    subdir: Option<&str>,
    create: bool,
) -> Result<Option<PathBuf>, StateDirError> {
    let Some(home) = env.state_home.as_deref() else {
        return Ok(None);
    };
    if !home.is_absolute() {
        return Err(StateDirError::policy(format!(
            "state_home '{}' must be an absolute path (fail-closed)",
            home.display()
        )));
    }

    let mut cur = home.to_path_buf();
    for seg in BASE_SEGMENTS {
        cur.push(seg);
        if !ensure_dir_segment(&cur, create)? {
            return Ok(None);
        }
    }
    if let Some(sub) = subdir {
        cur.push(sub);
        if !ensure_dir_segment(&cur, create)? {
            return Ok(None);
        }
    }
    Ok(Some(cur))
}

fn ensure_dir_segment(path: &Path, create: bool) -> Result<bool, StateDirError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            check_is_real_dir(path, &meta)?;
            Ok(true)
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            if !create {
                return Ok(false);
            }
            create_dir_0700(path)?;
            let meta = fs::symlink_metadata(path).map_err(|e| {
                StateDirError::from_io_err(
                    &e,
                    format!(
                        "failed to stat state dir '{}' after create: {e}",
                        path.display()
                    ),
                )
            })?;
            check_is_real_dir(path, &meta)?;
            Ok(true)
        }
        Err(err) => Err(StateDirError::from_io_err(
            &err,
            format!(
                "failed to stat state dir segment '{}': {err}",
                path.display()
            ),
        )),
    }
}

fn check_is_real_dir(path: &Path, meta: &Metadata) -> Result<(), StateDirError> {
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(StateDirError::policy(format!(
            "state dir segment '{}' must be a real directory, not a symlink or file",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(unix)]
fn create_dir_0700(path: &Path) -> Result<(), StateDirError> {
    use std::os::unix::fs::DirBuilderExt as _;
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    match builder.create(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::AlreadyExists => Ok(()),
        Err(err) => Err(StateDirError::from_io_err(
            &err,
            format!("failed to create state dir '{}': {err}", path.display()),
        )),
    }
}

#[cfg(not(unix))]
fn create_dir_0700(path: &Path) -> Result<(), StateDirError> {
    match fs::create_dir(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::AlreadyExists => Ok(()),
        Err(err) => Err(StateDirError::from_io_err(
            &err,
            format!("failed to create state dir '{}': {err}", path.display()),
        )),
    }
}

fn open_create_new_0600(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    opts.open(path)
}

fn verify_link_meta_regular_single(path: &Path, meta: &Metadata) -> Result<(), String> {
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "state file '{}' must be a regular file, not a symlink or special file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if meta.nlink() != 1 {
            return Err(format!(
                "state file '{}' must not be a hardlink (nlink={})",
                path.display(),
                meta.nlink()
            ));
        }
    }
    Ok(())
}

fn verify_fd_matches_link_meta(
    path: &Path,
    file: &File,
    link_meta: &Metadata,
) -> Result<(), String> {
    let fd_meta = file
        .metadata()
        .map_err(|err| format!("failed to stat open fd for '{}': {err}", path.display()))?;
    if !fd_meta.file_type().is_file() {
        return Err(format!(
            "open state file '{}' is not a regular file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if fd_meta.nlink() != 1 {
            return Err(format!(
                "open state file '{}' has nlink={} (expected 1)",
                path.display(),
                fd_meta.nlink()
            ));
        }
        if fd_meta.dev() != link_meta.dev() || fd_meta.ino() != link_meta.ino() {
            return Err(format!(
                "state file '{}' changed identity between stat and open",
                path.display()
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = link_meta;
    Ok(())
}

pub(crate) fn check_target_replaceable(target: &Path) -> Result<(), StateDirError> {
    match fs::symlink_metadata(target) {
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Ok(meta) => verify_link_meta_regular_single(target, &meta).map_err(StateDirError::policy),
        Err(err) => Err(StateDirError::from_io_err(
            &err,
            format!(
                "failed to stat target state file '{}': {err}",
                target.display()
            ),
        )),
    }
}

/// Verifies that `dir` accepts creating and removing a new `0600` probe file.
///
/// # Errors
///
/// Returns an error if creating the probe file or removing it fails.
pub(crate) fn probe_dir_writable(dir: &Path) -> Result<(), StateDirError> {
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let probe_path = dir.join(format!(".probe-{pid}-{nanos}-{seq}"));
    let file = open_create_new_0600(&probe_path).map_err(|err| {
        StateDirError::from_io_err(
            &err,
            format!(
                "failed to create probe file '{}': {err}",
                probe_path.display()
            ),
        )
    })?;
    drop(file);
    fs::remove_file(&probe_path).map_err(|err| {
        StateDirError::from_io_err(
            &err,
            format!(
                "failed to remove probe file '{}': {err}",
                probe_path.display()
            ),
        )
    })?;
    Ok(())
}

/// Verifies that every path segment from `root` to `target` (including `target` when it
/// exists) contains no symlinks (live or dangling) and that every existing intermediate
/// segment is a real directory.
///
/// # Errors
///
/// Returns an error if `target` is outside `root`, contains `..` components, or has any
/// symlink segment or non-directory intermediate segment.
pub(crate) fn verify_no_symlink_ancestors(root: &Path, target: &Path) -> Result<(), String> {
    let rel = target.strip_prefix(root).map_err(|_| {
        format!(
            "target '{}' is outside root '{}' (fail-closed)",
            target.display(),
            root.display()
        )
    })?;

    let mut segments = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => segments.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "target '{}' contains disallowed path component (fail-closed)",
                    target.display()
                ));
            }
        }
    }

    let last_idx = segments.len().saturating_sub(1);
    let mut cur = root.to_path_buf();
    for (idx, seg) in segments.iter().enumerate() {
        cur.push(seg);
        let is_final = idx == last_idx;
        match fs::symlink_metadata(&cur) {
            Err(err) if err.kind() == ErrorKind::NotFound => {
                // If an intermediate directory does not exist yet, nothing beneath it exists.
                return Ok(());
            }
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "path segment '{}' must not be a symlink (fail-closed)",
                        cur.display()
                    ));
                }
                if !is_final && !meta.file_type().is_dir() {
                    return Err(format!(
                        "intermediate path segment '{}' must be a directory (fail-closed)",
                        cur.display()
                    ));
                }
            }
            Err(err) => {
                return Err(format!(
                    "failed to stat path segment '{}': {err}",
                    cur.display()
                ));
            }
        }
    }
    Ok(())
}

/// Atomically writes `bytes` to `dir/filename` via `.tmp-<pid>-<nanos>-<seq>` (`0600`) + `rename`.
///
/// # Errors
///
/// Returns an error if `target` is a symlink/hardlink/special file or IO fails.
pub(crate) fn write_file_atomic(dir: &Path, filename: &str, bytes: &[u8]) -> Result<(), String> {
    write_file_atomic_with_mode(dir, filename, bytes, 0o600, false)
}

/// Atomically writes `bytes` to `dir/filename` with explicit Unix permissions (`unix_mode`)
/// applied on the open temporary file descriptor (immune to `umask` and TOCTOU), optionally
/// calling `sync_all()` before renaming.
///
/// # Errors
///
/// Returns an error if `target` is a symlink/hardlink/special file or IO fails.
pub(crate) fn write_file_atomic_with_mode(
    dir: &Path,
    filename: &str,
    bytes: &[u8],
    unix_mode: u32,
    sync: bool,
) -> Result<(), String> {
    let target = dir.join(filename);
    check_target_replaceable(&target)?;

    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = dir.join(format!(".tmp-{pid}-{nanos}-{seq}"));

    let mut tmp_file = open_create_new_0600(&tmp_path)
        .map_err(|err| format!("failed to create temp file '{}': {err}", tmp_path.display()))?;

    if let Err(err) = write_and_finalize_temp_file(&mut tmp_file, bytes, unix_mode, sync) {
        drop(tmp_file);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to write temp file '{}': {err}",
            tmp_path.display()
        ));
    }
    drop(tmp_file);

    if let Err(err) = check_target_replaceable(&target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    if let Err(err) = fs::rename(&tmp_path, &target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to rename '{}' to '{}': {err}",
            tmp_path.display(),
            target.display()
        ));
    }
    Ok(())
}

/// Atomically creates `dir/filename` only if it does not already exist (never clobbering an
/// existing file). Returns `Ok(true)` if this call created the file, or `Ok(false)` if another
/// writer already created `dir/filename`.
///
/// # Errors
///
/// Returns an error if temp-file creation, writing, or linking fails for reasons other than
/// `ErrorKind::AlreadyExists`.
pub(crate) fn write_file_atomic_create_new(
    dir: &Path,
    filename: &str,
    bytes: &[u8],
) -> Result<bool, String> {
    let target = dir.join(filename);
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = dir.join(format!(".tmp-{pid}-{nanos}-{seq}"));

    let mut tmp_file = open_create_new_0600(&tmp_path)
        .map_err(|err| format!("failed to create temp file '{}': {err}", tmp_path.display()))?;
    if let Err(err) = write_and_finalize_temp_file(&mut tmp_file, bytes, 0o600, false) {
        drop(tmp_file);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to write temp file '{}': {err}",
            tmp_path.display()
        ));
    }
    drop(tmp_file);

    let link_res = fs::hard_link(&tmp_path, &target);
    let _ = fs::remove_file(&tmp_path);
    match link_res {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == ErrorKind::AlreadyExists => Ok(false),
        Err(err) => Err(format!(
            "failed to publish new file '{}': {err}",
            target.display()
        )),
    }
}

fn write_and_finalize_temp_file(
    file: &mut File,
    bytes: &[u8],
    unix_mode: u32,
    sync: bool,
) -> std::io::Result<()> {
    file.write_all(bytes)?;
    file.flush()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(fs::Permissions::from_mode(unix_mode))?;
    }
    #[cfg(not(unix))]
    let _ = unix_mode;
    if sync {
        file.sync_all()?;
    }
    Ok(())
}

/// Safely appends `line_bytes` to `dir/filename` using two-phase `symlink_metadata` + fd verification.
///
/// # Errors
///
/// Returns an error if `target` is a dangling/live symlink, hardlink, FIFO, or IO fails.
pub(crate) fn append_file_line(
    dir: &Path,
    filename: &str,
    line_bytes: &[u8],
) -> Result<(), String> {
    let target = dir.join(filename);
    match fs::symlink_metadata(&target) {
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let mut file = open_create_new_0600(&target)
                .map_err(|e| format!("failed to create state file '{}': {e}", target.display()))?;
            file.write_all(line_bytes)
                .map_err(|e| format!("failed to write state file '{}': {e}", target.display()))
        }
        Ok(link_meta) => {
            verify_link_meta_regular_single(&target, &link_meta)?;
            match OpenOptions::new().append(true).open(&target) {
                Ok(mut file) => {
                    verify_fd_matches_link_meta(&target, &file, &link_meta)?;
                    file.write_all(line_bytes).map_err(|e| {
                        format!("failed to append state file '{}': {e}", target.display())
                    })
                }
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    let mut file = open_create_new_0600(&target).map_err(|e| {
                        format!(
                            "failed to create state file '{}' after race: {e}",
                            target.display()
                        )
                    })?;
                    file.write_all(line_bytes).map_err(|e| {
                        format!("failed to write state file '{}': {e}", target.display())
                    })
                }
                Err(err) => Err(format!(
                    "failed to open state file '{}' for append: {err}",
                    target.display()
                )),
            }
        }
        Err(err) => Err(format!(
            "failed to stat state file '{}': {err}",
            target.display()
        )),
    }
}

/// Safely reads `dir/filename` up to `max_bytes` after verifying it is a regular single-link file.
///
/// Returns `Ok(None)` when the file does not exist.
///
/// # Errors
///
/// Returns an error if `target` is a symlink, hardlink, FIFO, oversized, or IO fails.
pub(crate) fn read_file_bounded(
    dir: &Path,
    filename: &str,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>, String> {
    let target = dir.join(filename);
    let link_meta = match fs::symlink_metadata(&target) {
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Ok(meta) => meta,
        Err(err) => {
            return Err(format!(
                "failed to stat state file '{}': {err}",
                target.display()
            ));
        }
    };
    verify_link_meta_regular_single(&target, &link_meta)?;

    let file = OpenOptions::new()
        .read(true)
        .open(&target)
        .map_err(|err| format!("failed to open state file '{}': {err}", target.display()))?;
    verify_fd_matches_link_meta(&target, &file, &link_meta)?;

    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| format!("failed to read state file '{}': {err}", target.display()))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!(
            "state file '{}' exceeds max size of {max_bytes} bytes",
            target.display()
        ));
    }
    Ok(Some(buf))
}

/// Safely removes `dir/filename` only if it is a regular single-link file.
///
/// Returns `Ok(false)` if the file does not exist.
///
/// # Errors
///
/// Returns an error if `target` is a symlink, hardlink, special file, or removal fails.
pub(crate) fn remove_file_safe(dir: &Path, filename: &str) -> Result<bool, String> {
    let target = dir.join(filename);
    let link_meta = match fs::symlink_metadata(&target) {
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
        Ok(meta) => meta,
        Err(err) => {
            return Err(format!(
                "failed to stat state file '{}': {err}",
                target.display()
            ));
        }
    };
    verify_link_meta_regular_single(&target, &link_meta)?;
    match fs::remove_file(&target) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(format!(
            "failed to remove state file '{}': {err}",
            target.display()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_dir_error_is_readonly_or_permission_classifies_kinds() {
        for kind in [ErrorKind::ReadOnlyFilesystem, ErrorKind::PermissionDenied] {
            assert!(
                StateDirError::from_io(kind, "msg".to_owned()).is_readonly_or_permission(),
                "expected {kind:?} to classify as readonly/permission"
            );
        }
        assert!(!StateDirError::policy("msg".to_owned()).is_readonly_or_permission());
        for kind in [
            ErrorKind::NotFound,
            ErrorKind::AlreadyExists,
            ErrorKind::InvalidInput,
        ] {
            assert!(
                !StateDirError::from_io(kind, "msg".to_owned()).is_readonly_or_permission(),
                "expected {kind:?} not to classify as readonly/permission"
            );
        }
        let err = StateDirError::policy("policy message".to_owned());
        assert_eq!(err.message(), "policy message");
        assert_eq!(String::from(err), "policy message");
    }

    fn unique_unit_temp_dir(label: &str) -> Result<PathBuf, String> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "qg-state-dir-unit-{label}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        Ok(dir)
    }

    #[test]
    fn probe_dir_writable_succeeds_cleanly_and_checks_target_replaceable() -> Result<(), String> {
        let dir = unique_unit_temp_dir("probe-and-target")?;
        let res = (|| -> Result<(), String> {
            probe_dir_writable(&dir).map_err(String::from)?;
            let remaining: Vec<_> = fs::read_dir(&dir)
                .map_err(|e| e.to_string())?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| e.to_string())?;
            assert!(
                remaining.is_empty(),
                "probe_dir_writable must leave no probe files behind"
            );

            let missing = dir.join("missing.json");
            check_target_replaceable(&missing).map_err(String::from)?;

            let regular = dir.join("regular.json");
            fs::write(&regular, "{}\n").map_err(|e| e.to_string())?;
            check_target_replaceable(&regular).map_err(String::from)?;

            #[cfg(unix)]
            {
                use std::os::unix::fs::{PermissionsExt as _, symlink};

                let sym = dir.join("sym.json");
                symlink(&regular, &sym).map_err(|e| e.to_string())?;
                let sym_err = check_target_replaceable(&sym);
                assert!(
                    sym_err
                        .as_ref()
                        .is_err_and(|e| !e.is_readonly_or_permission()),
                    "symlink target must fail as policy error: {sym_err:?}"
                );

                let hard = dir.join("hard.json");
                fs::hard_link(&regular, &hard).map_err(|e| e.to_string())?;
                let hard_err = check_target_replaceable(&hard);
                assert!(
                    hard_err
                        .as_ref()
                        .is_err_and(|e| !e.is_readonly_or_permission()),
                    "hardlink target must fail as policy error: {hard_err:?}"
                );

                let ro_dir = dir.join("ro");
                fs::create_dir_all(&ro_dir).map_err(|e| e.to_string())?;
                fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o500))
                    .map_err(|e| e.to_string())?;
                let probe_res = probe_dir_writable(&ro_dir);
                let _ = fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o700));
                if let Err(err) = probe_res {
                    assert!(
                        err.is_readonly_or_permission(),
                        "readonly dir probe failure must classify as readonly/permission: {err:?}"
                    );
                }
            }
            Ok(())
        })();
        let _ = fs::remove_dir_all(&dir);
        res
    }
}
