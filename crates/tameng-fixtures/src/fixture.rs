//! Writes a committed fixture into a temporary directory, with the canaries
//! filled in (design §3).

use std::fs;
use std::path::{Path, PathBuf};

use crate::canary::fill_line;
use crate::error::io_error;
use crate::{AnswerKey, Canary, FixtureError, TempDir};

/// The committed fixtures.
pub const FIXTURES: [&str; 2] = ["orders", "webshop"];

/// A committed fixture: its answer key and its files with placeholders.
#[derive(Debug, Clone)]
pub struct Fixture {
    source: PathBuf,
    /// The answer key.
    pub key: AnswerKey,
}

/// A fixture written to disk, ready to scan. Deleted on drop.
#[derive(Debug)]
pub struct WrittenFixture {
    dir: TempDir,
    /// The answer key.
    pub key: AnswerKey,
    /// Every fake secret in the project.
    pub canaries: Vec<Canary>,
}

impl WrittenFixture {
    /// The project directory to scan.
    pub fn project(&self) -> PathBuf {
        self.dir.path().join("project")
    }
}

/// The root of the Tameng repository.
pub fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

impl Fixture {
    /// Loads a fixture by its directory name.
    pub fn load(name: &str) -> Result<Self, FixtureError> {
        let dir = workspace_root().join("fixtures").join(name);
        let path = dir.join("answer-key.toml");
        let text = fs::read_to_string(&path).map_err(io_error("reading", &path))?;
        Ok(Self {
            source: dir.join("project"),
            key: AnswerKey::parse(&text)?,
        })
    }

    /// Writes the project into a new temporary directory.
    pub fn write(&self) -> Result<WrittenFixture, FixtureError> {
        let dir = TempDir::new()?;
        let canaries = self.write_to(&dir.path().join("project"))?;
        Ok(WrittenFixture {
            dir,
            key: self.key.clone(),
            canaries,
        })
    }

    /// Writes the project to `target`, which must not exist yet and must not
    /// lie inside the repository: a filled-in copy must never be committed.
    pub fn write_to(&self, target: &Path) -> Result<Vec<Canary>, FixtureError> {
        let refuse = |reason| FixtureError::Destination {
            path: target.to_path_buf(),
            reason,
        };
        let parent = match target.parent() {
            Some(p) if p.as_os_str().is_empty() => Path::new("."),
            Some(p) => p,
            None => return Err(refuse("it has no parent directory")),
        };
        let parent = parent
            .canonicalize()
            .map_err(io_error("resolving", parent))?;
        let root = workspace_root();
        let root = root.canonicalize().map_err(io_error("resolving", &root))?;
        if parent.starts_with(&root) {
            return Err(refuse("it is inside the repository"));
        }
        let name = target.file_name().ok_or_else(|| refuse("it has no name"))?;
        let target = parent.join(name);
        if target.symlink_metadata().is_ok() {
            return Err(refuse("it already exists"));
        }
        let mut canaries = Vec::new();
        copy_dir(&self.source, &target, &mut canaries)?;
        canaries.sort_by_key(Canary::placeholder);
        canaries.dedup();
        Ok(canaries)
    }
}

/// Copies a directory of text files and fills in the placeholders.
fn copy_dir(from: &Path, to: &Path, canaries: &mut Vec<Canary>) -> Result<(), FixtureError> {
    fs::create_dir(to).map_err(io_error("creating", to))?;
    for entry in fs::read_dir(from).map_err(io_error("listing", from))? {
        let entry = entry.map_err(io_error("listing", from))?;
        let (source, target) = (entry.path(), to.join(entry.file_name()));
        if source.is_dir() {
            copy_dir(&source, &target, canaries)?;
            continue;
        }
        let text = fs::read_to_string(&source).map_err(io_error("reading", &source))?;
        let mut filled = Vec::new();
        for (i, line) in text.split('\n').enumerate() {
            let line = fill_line(line, canaries).ok_or_else(|| FixtureError::Placeholder {
                path: source.clone(),
                line: i + 1,
            })?;
            filled.push(line);
        }
        fs::write(&target, filled.join("\n")).map_err(io_error("writing", &target))?;
    }
    Ok(())
}
