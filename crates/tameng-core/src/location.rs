//! Where a finding is: a file, a dependency chain, or Git history (design §3.3).

use std::path::{Component, Path};

use crate::{CommitId, UntrustedText, ValidationError};

/// A path relative to the scan root, with `/` as the separator.
///
/// It is built only from paths that stay inside the scan root, so absolute
/// paths of the user's machine never reach a report (ADR-008 D4.5).
///
/// This check is *lexical*: it looks at the path's text. Whether the real file
/// is inside the scan root (symlinks, files that change between check and
/// open) is checked by the bounded reader when it opens the file (ADR-008 D2,
/// plan step P2.6).
///
/// File names come from the project, so they are untrusted: there is no
/// `Display`, and the sanitiser neutralises control characters before terminal
/// output. `Debug` is safe, because Rust escapes control characters in it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProjectPath(String);

impl ProjectPath {
    /// Accepts a relative path made only of normal components. `.` components
    /// are dropped; `..`, absolute paths and empty paths are rejected.
    ///
    /// A file name that is not valid UTF-8 is stored with replacement
    /// characters (`U+FFFD`). Such names are rare in Java projects.
    pub fn from_relative(path: &Path) -> Result<Self, ValidationError> {
        let mut parts: Vec<String> = Vec::new();
        for component in path.components() {
            match component {
                Component::Normal(name) => parts.push(name.to_string_lossy().into_owned()),
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(ValidationError::ProjectPath);
                }
            }
        }
        if parts.is_empty() {
            return Err(ValidationError::ProjectPath);
        }
        Ok(Self(parts.join("/")))
    }

    /// Makes `path` relative to `scan_root`. Fails if `path` is not below it.
    pub fn from_scan_root(scan_root: &Path, path: &Path) -> Result<Self, ValidationError> {
        let relative = path
            .strip_prefix(scan_root)
            .map_err(|_| ValidationError::ProjectPath)?;
        Self::from_relative(relative)
    }
}

/// An inclusive range of lines, counted from 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LineSpan {
    start: u32,
    end: u32,
}

impl LineSpan {
    /// Creates a span. Lines start at 1, and `start` may not be after `end`.
    pub fn new(start: u32, end: u32) -> Result<Self, ValidationError> {
        if start == 0 || start > end {
            return Err(ValidationError::LineSpan);
        }
        Ok(Self { start, end })
    }

    /// A span of a single line.
    pub fn line(line: u32) -> Result<Self, ValidationError> {
        Self::new(line, line)
    }

    /// The first line.
    pub const fn start(&self) -> u32 {
        self.start
    }

    /// The last line.
    pub const fn end(&self) -> u32 {
        self.end
    }
}

/// A package ecosystem.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EcosystemId {
    /// Maven Central and other Maven repositories.
    Maven,
}

/// A package at a version. Names and versions come from the project or from
/// downloaded data, so they are untrusted. Identity rules (for example Maven
/// `groupId:artifactId`) are defined in the tameng-deps design (P4.2).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PackageRef {
    /// The ecosystem.
    pub ecosystem: EcosystemId,
    /// The package name, e.g. `org.apache.logging.log4j:log4j-core`.
    pub name: UntrustedText,
    /// The version.
    pub version: UntrustedText,
}

/// Where a finding is.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Location {
    /// A file in the working tree.
    File {
        /// The file.
        path: ProjectPath,
        /// The lines, when known.
        span: Option<LineSpan>,
    },
    /// A dependency, with the chain from a direct dependency (FR-DEP-003).
    Dependency {
        /// From the direct dependency (first) to the affected package (last).
        chain: Vec<PackageRef>,
        /// The build file that declares the direct dependency, when known.
        declared_in: Option<ProjectPath>,
    },
    /// Content found in Git history (detailed in the tameng-secrets design, P4.4).
    GitHistory {
        /// The commit.
        commit: CommitId,
        /// The file in that commit.
        path: ProjectPath,
        /// The lines, when known.
        span: Option<LineSpan>,
    },
}

impl Location {
    /// The file this location points to, if any. Used for ranking (design §5.3).
    pub fn path(&self) -> Option<&ProjectPath> {
        match self {
            Self::File { path, .. } | Self::GitHistory { path, .. } => Some(path),
            Self::Dependency { declared_in, .. } => declared_in.as_ref(),
        }
    }

    /// The first line, if known.
    pub fn first_line(&self) -> Option<u32> {
        match self {
            Self::File { span, .. } | Self::GitHistory { span, .. } => span.map(|s| s.start()),
            Self::Dependency { .. } => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rel(text: &str) -> Result<ProjectPath, ValidationError> {
        ProjectPath::from_relative(Path::new(text))
    }

    #[test]
    fn normalises_relative_paths() {
        assert_eq!(
            rel("./src/main/App.java").unwrap(),
            rel("src/main/App.java").unwrap()
        );
        assert_eq!(rel("a//b/./c").unwrap(), rel("a/b/c").unwrap());
    }

    #[test]
    fn rejects_paths_that_leave_the_root() {
        for bad in ["", ".", "/etc/passwd", "../secret", "src/../../x"] {
            assert_eq!(rel(bad), Err(ValidationError::ProjectPath), "{bad}");
        }
    }

    #[test]
    fn relative_to_scan_root() {
        let root = Path::new("/home/user/project");
        let ok = ProjectPath::from_scan_root(root, Path::new("/home/user/project/pom.xml"));
        assert_eq!(ok.unwrap(), rel("pom.xml").unwrap());
        assert!(ProjectPath::from_scan_root(root, Path::new("/home/user/other/pom.xml")).is_err());
        assert!(ProjectPath::from_scan_root(root, Path::new("/home/user/project-evil/x")).is_err());
    }

    #[test]
    fn debug_escapes_control_characters() {
        let path = rel("evil\u{1b}[2Jname.java").unwrap();
        assert!(!format!("{path:?}").contains('\u{1b}'));
    }

    #[test]
    fn line_spans() {
        assert!(LineSpan::new(3, 7).is_ok());
        assert_eq!(LineSpan::new(0, 1), Err(ValidationError::LineSpan));
        assert_eq!(LineSpan::new(5, 4), Err(ValidationError::LineSpan));
    }
}
