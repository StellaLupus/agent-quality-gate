//! Streaming `git cat-file --batch` reader with bounded memory and in-memory blob caching.

use std::collections::HashMap;
use std::io::{self, BufRead as _, BufReader, BufWriter, Read as _, Write as _};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Stdio};
use std::sync::Arc;

use super::plumbing::git_cmd;

/// Maximum source blob size read into memory (`16 MiB`).
pub const MAX_SOURCE_BLOB_BYTES: u64 = 16 * 1024 * 1024;

/// Number of leading bytes inspected for NUL to detect binary assets in oversized blobs.
pub const BINARY_SNIFF_BYTES: usize = 8000;

/// Cached result of reading a Git blob via `git cat-file --batch`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CachedBlob {
    /// Blob within [`MAX_SOURCE_BLOB_BYTES`], shared via `Arc<[u8]>` to avoid repeated copies.
    Small(Arc<[u8]>),
    /// Blob larger than [`MAX_SOURCE_BLOB_BYTES`], streamed to `io::sink()` in `O(1)` RAM.
    Oversized {
        has_nul_in_prefix: bool,
        starts_with_shebang: bool,
        size: u64,
    },
}

/// Long-lived `git cat-file --batch` worker scoped to a single `check_diff` invocation.
pub struct CatFileBatch {
    child: Child,
    stdin: Option<BufWriter<ChildStdin>>,
    stdout: Option<BufReader<ChildStdout>>,
    poisoned: bool,
    cache: HashMap<String, CachedBlob>,
}

impl CatFileBatch {
    /// Spawns a `git cat-file --batch` process isolated to `repo_root`.
    ///
    /// # Errors
    ///
    /// Returns an error if the child process cannot be spawned or pipes cannot be attached.
    pub fn spawn(repo_root: &Path) -> Result<Self, String> {
        let mut child = git_cmd(repo_root)
            .args(["cat-file", "--batch"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|err| format!("failed to spawn git cat-file --batch: {err}"))?;

        let Some(stdin) = child.stdin.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err("git cat-file --batch missing stdin pipe (fail-closed)".to_owned());
        };
        let Some(stdout) = child.stdout.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err("git cat-file --batch missing stdout pipe (fail-closed)".to_owned());
        };

        Ok(Self {
            child,
            stdin: Some(BufWriter::new(stdin)),
            stdout: Some(BufReader::new(stdout)),
            poisoned: false,
            cache: HashMap::new(),
        })
    }

    /// Reads and caches a Git `blob` object by OID.
    ///
    /// Rejects `missing` objects and non-`blob` objects (`tree`, `commit`, `tag`),
    /// draining non-blob payloads to keep the batch pipe synchronized.
    ///
    /// # Errors
    ///
    /// Returns an error if the OID is malformed, missing, not a `blob`, or if pipe I/O fails.
    pub fn get_blob(&mut self, oid: &str) -> Result<CachedBlob, String> {
        if let Some(cached) = self.cache.get(oid) {
            return Ok(cached.clone());
        }
        if self.poisoned {
            return Err("cat-file --batch pipe is poisoned after prior protocol error".to_owned());
        }
        if oid.is_empty() || oid.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err(format!("invalid git object id '{oid}' (fail-closed)"));
        }

        self.write_query(oid)?;
        let header = self.read_header_line(oid)?;
        let trimmed = header.trim_end_matches(['\r', '\n']);
        let parts: Vec<&str> = trimmed.split_ascii_whitespace().collect();
        if parts.len() == 2 && parts[1] == "missing" {
            return Err(format!("git object '{oid}' is missing (fail-closed)"));
        }
        if parts.len() != 3 {
            self.poisoned = true;
            return Err(format!(
                "malformed cat-file --batch header '{trimmed}' (fail-closed)"
            ));
        }

        let obj_type = parts[1];
        let size: u64 = parts[2].parse().map_err(|err| {
            self.poisoned = true;
            format!("invalid object size '{}' in cat-file: {err}", parts[2])
        })?;

        if obj_type != "blob" {
            self.drain_exact(size)?;
            self.expect_trailing_newline()?;
            return Err(format!(
                "expected git blob for '{oid}', got '{obj_type}' (fail-closed)"
            ));
        }

        let blob = if size <= MAX_SOURCE_BLOB_BYTES {
            self.read_small_blob(size)?
        } else {
            self.read_oversized_blob(size)?
        };
        self.cache.insert(oid.to_owned(), blob.clone());
        Ok(blob)
    }

    fn write_query(&mut self, oid: &str) -> Result<(), String> {
        let Some(stdin) = self.stdin.as_mut() else {
            self.poisoned = true;
            return Err("cat-file --batch stdin already closed (fail-closed)".to_owned());
        };
        if let Err(err) = writeln!(stdin, "{oid}").and_then(|()| stdin.flush()) {
            self.poisoned = true;
            return Err(format!("failed to query cat-file --batch: {err}"));
        }
        Ok(())
    }

    fn read_header_line(&mut self, oid: &str) -> Result<String, String> {
        let Some(stdout) = self.stdout.as_mut() else {
            self.poisoned = true;
            return Err("cat-file --batch stdout already closed (fail-closed)".to_owned());
        };
        let mut header = String::new();
        let bytes_read = stdout.read_line(&mut header).map_err(|err| {
            self.poisoned = true;
            format!("failed to read cat-file --batch header: {err}")
        })?;
        if bytes_read == 0 {
            self.poisoned = true;
            return Err(format!(
                "unexpected EOF from git cat-file --batch for '{oid}' (fail-closed)"
            ));
        }
        Ok(header)
    }

    fn read_small_blob(&mut self, size: u64) -> Result<CachedBlob, String> {
        let len =
            usize::try_from(size).map_err(|err| format!("blob size overflow ({size}): {err}"))?;
        let mut buf = vec![0u8; len];
        let Some(stdout) = self.stdout.as_mut() else {
            self.poisoned = true;
            return Err("cat-file --batch stdout closed (fail-closed)".to_owned());
        };
        if let Err(err) = stdout.read_exact(&mut buf) {
            self.poisoned = true;
            return Err(format!("failed to read blob payload ({size} bytes): {err}"));
        }
        self.expect_trailing_newline()?;
        Ok(CachedBlob::Small(Arc::from(buf)))
    }

    fn read_oversized_blob(&mut self, size: u64) -> Result<CachedBlob, String> {
        let mut prefix = [0u8; BINARY_SNIFF_BYTES];
        let Some(stdout) = self.stdout.as_mut() else {
            self.poisoned = true;
            return Err("cat-file --batch stdout closed (fail-closed)".to_owned());
        };
        if let Err(err) = stdout.read_exact(&mut prefix) {
            self.poisoned = true;
            return Err(format!("failed to sniff oversized blob prefix: {err}"));
        }
        let has_nul_in_prefix = prefix.contains(&0);
        let starts_with_shebang = prefix.starts_with(b"#!");
        let remaining = size.saturating_sub(BINARY_SNIFF_BYTES as u64);
        self.drain_exact(remaining)?;
        self.expect_trailing_newline()?;
        Ok(CachedBlob::Oversized {
            has_nul_in_prefix,
            starts_with_shebang,
            size,
        })
    }

    fn drain_exact(&mut self, byte_count: u64) -> Result<(), String> {
        let Some(stdout) = self.stdout.as_mut() else {
            self.poisoned = true;
            return Err("cat-file --batch stdout closed (fail-closed)".to_owned());
        };
        let mut limited = stdout.take(byte_count);
        let copied = io::copy(&mut limited, &mut io::sink()).map_err(|err| {
            self.poisoned = true;
            format!("failed to drain git object payload: {err}")
        })?;
        if copied != byte_count {
            self.poisoned = true;
            return Err(format!(
                "truncated git object payload: expected {byte_count} bytes, got {copied}"
            ));
        }
        Ok(())
    }

    fn expect_trailing_newline(&mut self) -> Result<(), String> {
        let Some(stdout) = self.stdout.as_mut() else {
            self.poisoned = true;
            return Err("cat-file --batch stdout closed (fail-closed)".to_owned());
        };
        let mut nl = [0u8; 1];
        if let Err(err) = stdout.read_exact(&mut nl) {
            self.poisoned = true;
            return Err(format!(
                "missing trailing newline in cat-file --batch: {err}"
            ));
        }
        if nl[0] != b'\n' {
            self.poisoned = true;
            return Err("protocol desync in git cat-file --batch (expected LF)".to_owned());
        }
        Ok(())
    }
}

impl Drop for CatFileBatch {
    fn drop(&mut self) {
        drop(self.stdin.take());
        drop(self.stdout.take());
        if self.poisoned {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}
