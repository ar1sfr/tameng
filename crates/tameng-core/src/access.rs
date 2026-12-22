//! Opening files and directories by handle (design §16.2, G-2).
//!
//! A path can start to mean something else between a check and its use. An open
//! handle cannot. So the scan root is opened once, and everything below it is
//! opened from the handle of its parent, one name at a time, without ever
//! following a symbolic link.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags, openat, statat};

/// What a directory entry is, without following symbolic links.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    File,
    Directory,
    Symlink,
    /// FIFOs, sockets, devices: never opened.
    Other,
}

impl From<FileType> for Kind {
    fn from(file_type: FileType) -> Self {
        match file_type {
            FileType::RegularFile => Self::File,
            FileType::Directory => Self::Directory,
            FileType::Symlink => Self::Symlink,
            _ => Self::Other,
        }
    }
}

/// An open directory.
#[derive(Debug)]
pub(crate) struct DirHandle(OwnedFd);

impl DirHandle {
    /// Opens the scan root. `path` must already be canonical.
    pub(crate) fn open_root(path: &Path) -> io::Result<Self> {
        Ok(Self(openat(CWD, path, dir_flags(), Mode::empty())?))
    }

    /// Opens a directory in this one. Fails if the name is a symbolic link.
    pub(crate) fn open_dir(&self, name: &OsStr) -> io::Result<Self> {
        let fd = openat(&self.0, single_name(name)?, dir_flags(), Mode::empty())?;
        Ok(Self(fd))
    }

    /// Opens a file in this directory. Fails if the name is a symbolic link.
    ///
    /// `NONBLOCK` means that a FIFO does not wait for a writer. The caller must
    /// still check on the handle that it is a regular file.
    pub(crate) fn open_file(&self, name: &OsStr) -> io::Result<File> {
        let flags =
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
        let fd = openat(&self.0, single_name(name)?, flags, Mode::empty())?;
        Ok(File::from(fd))
    }

    /// What a name in this directory is, without following or opening it.
    pub(crate) fn kind_of(&self, name: &OsStr) -> io::Result<Kind> {
        let stat = statat(&self.0, single_name(name)?, AtFlags::SYMLINK_NOFOLLOW)?;
        Ok(FileType::from_raw_mode(stat.st_mode).into())
    }

    /// Lists the entries, in the order of the file system. An entry whose kind
    /// cannot be read has the kind `None`.
    pub(crate) fn entries(
        &self,
    ) -> io::Result<impl Iterator<Item = io::Result<(OsString, Option<Kind>)>>> {
        let entries = rustix::fs::Dir::read_from(&self.0)?;
        Ok(entries.filter_map(|entry| {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => return Some(Err(error.into())),
            };
            let name = OsStr::from_bytes(entry.file_name().to_bytes());
            if name == "." || name == ".." {
                return None;
            }
            // Some file systems do not say what an entry is; then ask.
            let kind = match entry.file_type() {
                FileType::Unknown => self.kind_of(name).ok(),
                known => Some(known.into()),
            };
            Some(Ok((name.to_owned(), kind)))
        }))
    }
}

fn dir_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

/// Refuses anything that is not one plain name, because the system would
/// resolve the rest without our checks.
fn single_name(name: &OsStr) -> io::Result<&OsStr> {
    if name.is_empty() || name == "." || name == ".." || name.as_bytes().contains(&b'/') {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tameng_fixtures::hostile;

    #[test]
    fn only_single_names_are_opened() {
        let scene = hostile::links().unwrap();
        let root = DirHandle::open_root(&scene.project()).unwrap();
        for bad in ["", ".", "..", "../outside", "real/x", "/etc"] {
            let error = root.open_dir(OsStr::new(bad)).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{bad}");
        }
        assert!(root.open_dir(OsStr::new("real")).is_ok());
    }

    #[test]
    fn links_are_never_opened() {
        let scene = hostile::links().unwrap();
        let root = DirHandle::open_root(&scene.project()).unwrap();
        for name in ["dir-out", "dir-in", "loop-a"] {
            assert!(root.open_dir(OsStr::new(name)).is_err(), "{name}");
        }
        assert!(root.open_file(OsStr::new("file-out")).is_err());
        assert_eq!(root.kind_of(OsStr::new("file-out")).unwrap(), Kind::Symlink);
    }

    #[test]
    fn a_handle_keeps_its_directory_when_the_name_is_swapped() {
        let made = hostile::swapped_directory().unwrap();
        let root = DirHandle::open_root(&made.scene.project()).unwrap();
        let victim = root.open_dir(OsStr::new("victim")).unwrap();
        made.swap_in().unwrap();
        assert!(victim.open_file(OsStr::new("inside.txt")).is_ok());
        assert!(victim.open_file(OsStr::new("private.txt")).is_err());
        assert!(root.open_dir(OsStr::new("victim")).is_err());
    }
}
