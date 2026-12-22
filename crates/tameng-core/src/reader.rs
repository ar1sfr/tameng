//! The bounded file reader (ADR-008 D2, design §16.2). It is the only way to get
//! the content of a project file.

use std::fmt;
use std::io::Read;

use crate::access::{DirHandle, Kind};
use crate::budget::Usage;
use crate::{BudgetLimit, BudgetLimits, ProjectPath, ScanRoot};

/// The content of a project file. Untrusted, and possibly secret: it has no
/// `Display`, and `Debug` shows only the length.
#[derive(Clone, PartialEq, Eq)]
pub struct FileContent(Vec<u8>);

impl FileContent {
    /// The bytes, for analysis. Never for output: use the sanitiser.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for FileContent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FileContent(<{} bytes>)", self.0.len())
    }
}

/// Why a file was not read. The reader has already recorded it: the running
/// detector becomes partial without having to do anything.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ReadError {
    /// Larger than `max_file_bytes`.
    #[error("the file is too large")]
    TooLarge,
    /// A link, directory, FIFO, socket or device.
    #[error("not a regular file")]
    NotRegular,
    /// It is gone, was replaced, or may not be read.
    #[error("the file could not be read")]
    Unavailable,
    /// `max_total_bytes` does not allow reading it.
    #[error("the scan has read as much as it may")]
    BudgetExhausted,
}

/// Reads a whole file, or nothing.
pub(crate) fn read(
    root: &ScanRoot,
    limits: &BudgetLimits,
    usage: &Usage,
    path: &ProjectPath,
) -> Result<FileContent, ReadError> {
    let result = read_unrecorded(root.handle(), limits, usage, path);
    if let Err(error) = result {
        usage.record_skipped(match error {
            ReadError::TooLarge => Some(BudgetLimit::FileBytes),
            ReadError::BudgetExhausted => Some(BudgetLimit::TotalBytes),
            ReadError::NotRegular | ReadError::Unavailable => None,
        });
    }
    result
}

fn read_unrecorded(
    root: &DirHandle,
    limits: &BudgetLimits,
    usage: &Usage,
    path: &ProjectPath,
) -> Result<FileContent, ReadError> {
    let unavailable = |_| ReadError::Unavailable;

    // Down to the parent directory, one name at a time.
    let mut names = path.components();
    let name = names.next_back().ok_or(ReadError::Unavailable)?;
    let mut parent: Option<DirHandle> = None;
    for directory in names {
        let next = parent.as_ref().unwrap_or(root).open_dir(directory);
        parent = Some(next.map_err(unavailable)?);
    }
    let parent = parent.as_ref().unwrap_or(root);

    // Opening a device can have side effects, so look first. The answer that
    // counts is the one from the open file below.
    if parent.kind_of(name).map_err(unavailable)? != Kind::File {
        return Err(ReadError::NotRegular);
    }
    let file = parent.open_file(name).map_err(unavailable)?;
    let metadata = file.metadata().map_err(unavailable)?;
    if !metadata.is_file() {
        return Err(ReadError::NotRegular);
    }

    let left = usage.bytes_left(limits);
    let check = |size: u64| {
        if size > limits.max_file_bytes {
            Err(ReadError::TooLarge)
        } else if size > left {
            Err(ReadError::BudgetExhausted)
        } else {
            Ok(())
        }
    };
    check(metadata.len())?;

    // One byte more than allowed: if it arrives, the file grew after the check.
    let allowed = limits.max_file_bytes.min(left);
    let mut bytes = Vec::new();
    let result = file.take(allowed.saturating_add(1)).read_to_end(&mut bytes);
    let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    usage.charge_bytes(size);
    result.map_err(unavailable)?;
    check(size)?;
    Ok(FileContent(bytes))
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::{Duration, Instant};

    use super::*;
    use crate::testutil::TempDir;
    use crate::{Config, Incompleteness, ScanEnv};
    use tameng_fixtures::hostile;

    fn path(text: &str) -> ProjectPath {
        ProjectPath::from_relative(Path::new(text)).unwrap()
    }

    #[test]
    fn reads_whole_files_in_nested_directories() {
        let dir = TempDir::new("read");
        dir.write("a/b/c.txt", b"text\xff", 0o644);
        let root = ScanRoot::open(&dir.0).unwrap();
        let config = Config::default();
        let env = ScanEnv::new(&root, &config);
        let content = env.read(&path("a/b/c.txt")).unwrap();
        assert_eq!(content.as_bytes(), b"text\xff");
        assert_eq!(format!("{content:?}"), "FileContent(<5 bytes>)");
        assert!(env.usage().take_skipped().is_empty());
    }

    #[test]
    fn limits_apply_exactly_and_are_recorded() {
        let dir = TempDir::new("read-limits");
        dir.write("ten", &[b'x'; 10], 0o644);
        dir.write("eleven", &[b'x'; 11], 0o644);
        let root = ScanRoot::open(&dir.0).unwrap();
        let mut config = Config::default();
        config.budget.max_file_bytes = 10;
        config.budget.max_total_bytes = 25;
        let env = ScanEnv::new(&root, &config);
        assert_eq!(env.read(&path("eleven")), Err(ReadError::TooLarge));
        assert!(env.read(&path("ten")).is_ok());
        assert!(env.read(&path("ten")).is_ok());
        assert_eq!(env.read(&path("ten")), Err(ReadError::BudgetExhausted));
        assert_eq!(
            env.usage().take_skipped(),
            [
                Incompleteness::LimitReached(BudgetLimit::FileBytes),
                Incompleteness::LimitReached(BudgetLimit::TotalBytes),
                Incompleteness::SkippedFiles { count: 2 },
            ]
        );
        assert!(env.usage().take_skipped().is_empty());
    }

    #[test]
    fn links_and_special_files_are_refused_without_waiting() {
        let config = Config::default();
        let scene = hostile::links().unwrap();
        let root = ScanRoot::open(&scene.project()).unwrap();
        let env = ScanEnv::new(&root, &config);
        assert_eq!(env.read(&path("file-out")), Err(ReadError::NotRegular));
        for through_link in ["dir-out/private.txt", "dir-in/x", "loop-a/x"] {
            let result = env.read(&path(through_link));
            assert_eq!(result, Err(ReadError::Unavailable), "{through_link}");
        }

        let scene = hostile::special_manifests().unwrap();
        let root = ScanRoot::open(&scene.project()).unwrap();
        let env = ScanEnv::new(&root, &config);
        for special in ["fifo/pom.xml", "socket/pom.xml", "fifo"] {
            assert_eq!(env.read(&path(special)), Err(ReadError::NotRegular));
        }
    }

    /// G-2: while a directory is swapped for a link, neither the walk nor the
    /// reader may ever see anything outside.
    #[test]
    fn a_swapped_directory_never_leads_outside() {
        let made = hostile::swapped_directory().unwrap();
        let root = ScanRoot::open(&made.scene.project()).unwrap();
        let config = Config::default();
        let maven = crate::testutil::FakeEcosystem::maven();
        let (inside, outside) = (path("victim/inside.txt"), path("victim/private.txt"));
        let swapper = made.swap_repeatedly();
        let start = Instant::now();
        let (mut rounds, mut seen_inside) = (0, 0);
        while rounds < 2_000 || swapper.swaps() < 2_000 {
            assert!(start.elapsed() < Duration::from_secs(60), "too few swaps");
            let env = ScanEnv::new(&root, &config);
            let inventory = crate::detect_projects(&env, &[&maven]).unwrap();
            assert_eq!(inventory.manifests.len(), 1, "a pom.xml from outside");
            assert!(!inventory.files.contains(&outside));
            assert!(env.read(&outside).is_err());
            seen_inside += u32::from(env.read(&inside).is_ok());
            rounds += 1;
        }
        assert!(seen_inside > 0, "the race never let a real read through");
    }
}
