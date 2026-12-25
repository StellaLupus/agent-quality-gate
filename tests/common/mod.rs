//! Shared test helpers for integration tests.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Temporary directory removed automatically on drop.
pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    /// Creates a uniquely named temporary directory under `std::env::temp_dir()`.
    ///
    /// # Errors
    ///
    /// Returns an error string if directory creation fails.
    pub fn new(label: &str) -> Result<Self, String> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("qg-test-{label}-{pid}-{seq}"));
        fs::create_dir_all(&path).map_err(|err| format!("create_dir_all failed: {err}"))?;
        Ok(Self { path })
    }

    /// Returns the path to this temporary directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}
