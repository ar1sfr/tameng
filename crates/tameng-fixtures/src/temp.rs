//! A temporary directory that is removed when it goes out of scope.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::{fs, io};

use crate::FixtureError;
use crate::error::io_error;

/// A new, private directory, deleted on drop. Links inside it are removed,
/// never followed.
#[derive(Debug)]
pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    /// Creates a directory that did not exist before.
    pub fn new() -> Result<Self, FixtureError> {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        // Canonical, because the macOS temporary directory is behind a link.
        let base = std::env::temp_dir();
        let base = base.canonicalize().map_err(io_error("resolving", &base))?;
        loop {
            // Short, because Unix socket paths are limited to about 100 bytes.
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!("tf-{}-{n}", std::process::id()));
            // `create_dir` fails if the path exists, so nobody can prepare it.
            match create_private(&path) {
                Ok(()) => return Ok(Self { path }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(io_error("creating", path)(e)),
            }
        }
    }

    /// The directory.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        // Nothing useful can be done about a failure while cleaning up.
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(unix)]
fn create_private(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(path)
}

#[cfg(not(unix))]
fn create_private(path: &Path) -> io::Result<()> {
    fs::create_dir(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directories_are_separate_and_removed_on_drop() {
        let a = TempDir::new().unwrap();
        let b = TempDir::new().unwrap();
        assert_ne!(a.path(), b.path());
        let path = a.path().to_path_buf();
        fs::write(path.join("file"), "x").unwrap();
        drop(a);
        assert!(!path.exists());
        assert!(b.path().is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn removal_does_not_follow_links() {
        let kept = TempDir::new().unwrap();
        fs::write(kept.path().join("file"), "x").unwrap();
        let dir = TempDir::new().unwrap();
        std::os::unix::fs::symlink(kept.path(), dir.path().join("link")).unwrap();
        drop(dir);
        assert!(kept.path().join("file").exists());
    }
}
