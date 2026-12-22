//! Where a finding is: a file, a dependency chain, or Git history (design §3.3).

use std::ffi::OsStr;
use std::fmt;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path};

use crate::{CommitId, UntrustedText, ValidationError};

/// A path relative to the scan root, with `/` as the separator.
///
/// It holds only normal components, so absolute paths of the user's machine
/// never reach a report (ADR-008 D4.5). This check is *lexical*. Whether the
/// real file is inside the scan root is decided when it is opened, one
/// component at a time (design §16.2).
///
/// The exact bytes of the name are kept, so two different names are never
/// equal, even if they are not valid UTF-8 (G-7).
///
/// File names come from the project, so they are untrusted: there is no
/// `Display`, and `Debug` shows only the length. The sanitiser is the only way
/// to output a path.
///
/// ```compile_fail
/// let path = tameng_core::ProjectPath::from_relative("pom.xml".as_ref()).unwrap();
/// println!("{path}");
/// ```
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProjectPath(Vec<u8>);

impl ProjectPath {
    /// Accepts a relative path made only of normal components. `.` components
    /// are dropped; `..`, absolute paths and empty paths are rejected.
    pub fn from_relative(path: &Path) -> Result<Self, ValidationError> {
        let mut bytes = Vec::new();
        for component in path.components() {
            match component {
                Component::Normal(name) => {
                    if !bytes.is_empty() {
                        bytes.push(b'/');
                    }
                    bytes.extend_from_slice(name.as_bytes());
                }
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(ValidationError::ProjectPath);
                }
            }
        }
        if bytes.is_empty() {
            return Err(ValidationError::ProjectPath);
        }
        Ok(Self(bytes))
    }

    /// The exact bytes, for comparison and for [`FindingKey`](crate::FindingKey)
    /// parts. Never for output: use the sanitiser.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Whether the file name is exactly `name`.
    pub fn name_is(&self, name: &str) -> bool {
        self.components().next_back() == Some(OsStr::new(name))
    }

    /// Whether the file name ends with `.` and `extension`, ignoring ASCII case.
    pub fn extension_is(&self, extension: &str) -> bool {
        self.components()
            .next_back()
            .and_then(|name| Path::new(name).extension())
            .is_some_and(|e| e.eq_ignore_ascii_case(extension))
    }

    /// The names from the scan root down to the file.
    pub(crate) fn components(&self) -> impl DoubleEndedIterator<Item = &OsStr> {
        self.0.split(|b| *b == b'/').map(OsStr::from_bytes)
    }
}

impl fmt::Debug for ProjectPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ProjectPath(<{} bytes>)", self.0.len())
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EcosystemId {
    /// Maven Central and other Maven repositories.
    Maven,
}

/// A package at a version. Names and versions come from the project or from
/// downloaded data, so they are untrusted. Identity rules (for example Maven
/// `groupId:artifactId`) are defined in the tameng-deps design (P4.2).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
    fn different_bytes_are_different_paths() {
        let path = |bytes: &[u8]| ProjectPath::from_relative(Path::new(OsStr::from_bytes(bytes)));
        assert_ne!(path(b"x\xfe").unwrap(), path(b"x\xff").unwrap());
    }

    #[test]
    fn debug_hides_the_name() {
        let path = rel("AKIA_CANARY/pom.xml").unwrap();
        assert_eq!(format!("{path:?}"), "ProjectPath(<19 bytes>)");
    }

    #[test]
    fn names_and_extensions() {
        let path = rel("a.b/App.JAVA").unwrap();
        assert!(path.name_is("App.JAVA") && !path.name_is("a.b"));
        assert!(path.extension_is("java") && !path.extension_is("b"));
        assert!(!rel("java").unwrap().extension_is("java"));
    }

    #[test]
    fn line_spans() {
        assert!(LineSpan::new(3, 7).is_ok());
        assert_eq!(LineSpan::new(0, 1), Err(ValidationError::LineSpan));
        assert_eq!(LineSpan::new(5, 4), Err(ValidationError::LineSpan));
    }
}
