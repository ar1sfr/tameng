//! The scan root and project detection (design §15.2, §15.3; FR-GEN-003).
//!
//! Detection walks the scan root and lists build manifests **by file name
//! only**: it reads directory listings and file types, never file content. It
//! never follows symbolic links and ignores special files such as FIFOs.

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::{BudgetLimit, BudgetLimits, Ecosystem, EcosystemId, ProjectPath};

/// The directory being scanned: absolute, canonical, and a directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanRoot {
    path: PathBuf,
}

/// Why a scan root could not be used. Messages never contain the path: the
/// CLI shows it through the sanitiser.
#[derive(Debug, thiserror::Error)]
pub enum ScanRootError {
    /// Nothing exists at the path.
    #[error("the directory to scan does not exist")]
    NotFound,
    /// The path is not a directory.
    #[error("the path to scan is not a directory")]
    NotADirectory,
    /// Another I/O error, such as missing permission.
    #[error("the directory to scan could not be opened")]
    Io(#[source] io::Error),
}

impl ScanRoot {
    /// Canonicalises `path` (resolving `..` and symbolic links once, here) and
    /// checks that it is a directory.
    pub fn open(path: &Path) -> Result<Self, ScanRootError> {
        let path = fs::canonicalize(path).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => ScanRootError::NotFound,
            _ => ScanRootError::Io(e),
        })?;
        let metadata = fs::metadata(&path).map_err(ScanRootError::Io)?;
        if !metadata.is_dir() {
            return Err(ScanRootError::NotADirectory);
        }
        Ok(Self { path })
    }

    /// The canonical path.
    pub fn as_path(&self) -> &Path {
        &self.path
    }
}

/// Why a result is incomplete. Every output lists these (design principle 3).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Incompleteness {
    /// A budget limit was reached (ADR-008 D3).
    LimitReached(BudgetLimit),
    /// Some directories could not be listed, for example for lack of permission.
    UnreadableDirectories {
        /// How many.
        count: u64,
    },
    /// Project detection was incomplete, so build manifests may be missing.
    ProjectDetection,
    /// A dependency graph is partial, or an ecosystem failed to resolve.
    DependencyResolution,
}

/// Whether a result is complete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Completeness {
    /// Nothing was skipped.
    Complete,
    /// Something was skipped; the reasons are listed.
    Partial {
        /// The reasons, sorted and without duplicates.
        reasons: Vec<Incompleteness>,
    },
}

impl Completeness {
    /// Builds the status from a list of reasons: complete when it is empty.
    pub fn from_reasons(mut reasons: Vec<Incompleteness>) -> Self {
        reasons.sort();
        reasons.dedup();
        if reasons.is_empty() {
            Self::Complete
        } else {
            Self::Partial { reasons }
        }
    }

    /// Whether it is complete.
    pub fn is_complete(&self) -> bool {
        matches!(self, Self::Complete)
    }
}

/// A build manifest of a supported ecosystem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedManifest {
    /// The ecosystem that claimed it.
    pub ecosystem: EcosystemId,
    /// Where it is.
    pub path: ProjectPath,
}

/// A build manifest that Tameng recognises but does not support in v1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsupportedManifest {
    /// Tameng's own name for the ecosystem, e.g. `"Gradle"`. Trusted text.
    pub label: &'static str,
    /// Where it is.
    pub path: ProjectPath,
}

/// What detection found under the scan root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectInventory {
    /// Manifests of supported ecosystems, sorted by path.
    pub manifests: Vec<DetectedManifest>,
    /// Recognised but unsupported manifests, sorted by path.
    pub unsupported: Vec<UnsupportedManifest>,
    /// Symbolic links that were not followed (O-11).
    pub skipped_symlinks: u64,
    /// Whether the walk covered the whole tree.
    pub completeness: Completeness,
}

impl ProjectInventory {
    /// Whether any supported manifest was found.
    pub fn has_supported_project(&self) -> bool {
        !self.manifests.is_empty()
    }

    /// The manifests of one ecosystem, in path order.
    pub fn manifests_of(&self, ecosystem: EcosystemId) -> Vec<ProjectPath> {
        self.manifests
            .iter()
            .filter(|m| m.ecosystem == ecosystem)
            .map(|m| m.path.clone())
            .collect()
    }
}

/// Manifests that Tameng recognises but does not support in v1 (design §15.3).
/// When an ecosystem gains support, its row moves to that ecosystem's
/// `manifest_names`; an ecosystem's claim always takes precedence over this table.
pub const UNSUPPORTED_MANIFESTS: &[(&str, &[&str])] = &[
    (
        "Gradle",
        &[
            "build.gradle",
            "build.gradle.kts",
            "settings.gradle",
            "settings.gradle.kts",
        ],
    ),
    ("npm (Node.js)", &["package.json"]),
    ("Go modules", &["go.mod"]),
    ("Cargo (Rust)", &["Cargo.toml"]),
    (
        "Python",
        &["pyproject.toml", "requirements.txt", "setup.py", "Pipfile"],
    ),
    ("Ruby", &["Gemfile"]),
    ("Composer (PHP)", &["composer.json"]),
];

/// Directories that detection does not enter (O-9): version-control data,
/// build output and downloaded dependencies. `target/` in particular can hold
/// copies of third-party `pom.xml` files.
pub const SKIPPED_DIRECTORIES: &[&str] = &[".git", "target", "build", "node_modules", ".gradle"];

/// Walks the scan root and lists build manifests (design §15.3).
///
/// Only a failure to list the scan root itself is an error. Everything else
/// that is skipped (deep directories, too many files, unreadable directories)
/// makes the inventory partial, with the reasons.
pub fn detect_projects(
    root: &ScanRoot,
    limits: &BudgetLimits,
    ecosystems: &[&dyn Ecosystem],
) -> Result<ProjectInventory, io::Error> {
    let mut walk = Walk {
        root: root.as_path(),
        limits,
        ecosystems,
        files_seen: 0,
        skipped_symlinks: 0,
        unreadable_dirs: 0,
        reasons: Vec::new(),
        manifests: Vec::new(),
        unsupported: Vec::new(),
    };

    // The root must be listable; anything below it may fail without
    // stopping the scan.
    let root_entries = sorted_entries(root.as_path())?;
    // Depth-first, in name order. The stack holds directories still to visit.
    let mut stack: Vec<(PathBuf, u64)> = Vec::new();
    walk.visit(root_entries, 1, &mut stack);
    while let Some((dir, depth)) = stack.pop() {
        if walk.files_exhausted() {
            // Directories remain unvisited, so files may have been missed.
            walk.reasons
                .push(Incompleteness::LimitReached(BudgetLimit::Files));
            break;
        }
        match sorted_entries(&dir) {
            Ok(entries) => walk.visit(entries, depth + 1, &mut stack),
            Err(_) => walk.unreadable_dirs += 1,
        }
    }

    let mut reasons = walk.reasons;
    if walk.unreadable_dirs > 0 {
        reasons.push(Incompleteness::UnreadableDirectories {
            count: walk.unreadable_dirs,
        });
    }
    let mut manifests = walk.manifests;
    manifests.sort_by(|a, b| a.path.cmp(&b.path));
    let mut unsupported = walk.unsupported;
    unsupported.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(ProjectInventory {
        manifests,
        unsupported,
        skipped_symlinks: walk.skipped_symlinks,
        completeness: Completeness::from_reasons(reasons),
    })
}

/// The state of one detection walk.
struct Walk<'a> {
    root: &'a Path,
    limits: &'a BudgetLimits,
    ecosystems: &'a [&'a dyn Ecosystem],
    files_seen: u64,
    skipped_symlinks: u64,
    unreadable_dirs: u64,
    reasons: Vec<Incompleteness>,
    manifests: Vec<DetectedManifest>,
    unsupported: Vec<UnsupportedManifest>,
}

impl Walk<'_> {
    fn files_exhausted(&self) -> bool {
        self.files_seen >= self.limits.max_files
    }

    /// Handles the entries of one directory. `depth` is the depth of the
    /// entries themselves: 1 for entries directly in the scan root.
    fn visit(&mut self, entries: Vec<Entry>, depth: u64, stack: &mut Vec<(PathBuf, u64)>) {
        let mut subdirectories = Vec::new();
        for entry in entries {
            match entry.kind {
                Kind::Symlink => self.skipped_symlinks += 1,
                Kind::Other => {}
                Kind::Directory => {
                    if is_skipped_directory(&entry.name) {
                        continue;
                    }
                    if depth >= self.limits.max_dir_depth {
                        self.reasons
                            .push(Incompleteness::LimitReached(BudgetLimit::DirDepth));
                        continue;
                    }
                    subdirectories.push(entry.path);
                }
                Kind::File => {
                    if self.files_exhausted() {
                        self.reasons
                            .push(Incompleteness::LimitReached(BudgetLimit::Files));
                        return;
                    }
                    self.files_seen += 1;
                    self.classify(&entry.name, &entry.path);
                }
            }
        }
        // Pushed in reverse so that the first name is visited first.
        for dir in subdirectories.into_iter().rev() {
            stack.push((dir, depth));
        }
    }

    /// Records the file if its name is a known manifest.
    fn classify(&mut self, name: &OsString, path: &Path) {
        let Some(name) = name.to_str() else {
            return; // no manifest name is non-UTF-8
        };
        let Ok(project_path) = ProjectPath::from_scan_root(self.root, path) else {
            return; // cannot happen for paths built from the root; skipped if it does
        };
        if let Some(ecosystem) = self
            .ecosystems
            .iter()
            .find(|e| e.manifest_names().contains(&name))
        {
            self.manifests.push(DetectedManifest {
                ecosystem: ecosystem.id(),
                path: project_path,
            });
        } else if let Some((label, _)) = UNSUPPORTED_MANIFESTS
            .iter()
            .find(|(_, names)| names.contains(&name))
        {
            self.unsupported.push(UnsupportedManifest {
                label,
                path: project_path,
            });
        }
    }
}

fn is_skipped_directory(name: &OsString) -> bool {
    name.to_str()
        .is_some_and(|n| SKIPPED_DIRECTORIES.contains(&n))
}

/// What a directory entry is, without following symbolic links.
enum Kind {
    File,
    Directory,
    Symlink,
    /// FIFOs, sockets, devices: never opened.
    Other,
}

struct Entry {
    name: OsString,
    path: PathBuf,
    kind: Kind,
}

/// Lists a directory, sorted by name. Entries whose type cannot be read are
/// treated as `Other` and skipped.
fn sorted_entries(dir: &Path) -> io::Result<Vec<Entry>> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        // `DirEntry::file_type` does not follow symbolic links: it describes
        // the link itself, like `symlink_metadata`.
        let kind = match entry.file_type() {
            Ok(t) if t.is_symlink() => Kind::Symlink,
            Ok(t) if t.is_dir() => Kind::Directory,
            Ok(t) if t.is_file() => Kind::File,
            _ => Kind::Other,
        };
        entries.push(Entry {
            name: entry.file_name(),
            path: entry.path(),
            kind,
        });
    }
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{FakeEcosystem, TempDir};

    fn maven() -> FakeEcosystem {
        FakeEcosystem::maven()
    }

    fn detect(dir: &TempDir, limits: &BudgetLimits) -> ProjectInventory {
        let root = ScanRoot::open(&dir.0).unwrap();
        let eco = maven();
        detect_projects(&root, limits, &[&eco]).unwrap()
    }

    fn paths(inv: &ProjectInventory) -> Vec<String> {
        inv.manifests
            .iter()
            .map(|m| format!("{:?}", m.path))
            .collect()
    }

    #[test]
    fn scan_root_must_exist_and_be_a_directory() {
        let dir = TempDir::new("root");
        let file = dir.touch("file.txt");
        assert!(matches!(
            ScanRoot::open(&dir.0.join("missing")),
            Err(ScanRootError::NotFound)
        ));
        assert!(matches!(
            ScanRoot::open(&file),
            Err(ScanRootError::NotADirectory)
        ));
        let sub = dir.mkdir("a/b");
        let root = ScanRoot::open(&sub.join("..")).unwrap();
        assert_eq!(root.as_path(), fs::canonicalize(dir.0.join("a")).unwrap());
    }

    #[test]
    fn finds_root_and_nested_manifests_in_order() {
        let dir = TempDir::new("nested");
        dir.touch("pom.xml");
        dir.touch("backend/pom.xml");
        dir.touch("backend/module-b/pom.xml");
        dir.touch("backend/module-a/pom.xml");
        dir.touch("frontend/package.json");
        dir.touch("README.md");
        let inv = detect(&dir, &BudgetLimits::default());
        assert_eq!(
            paths(&inv),
            [
                "ProjectPath(\"backend/module-a/pom.xml\")",
                "ProjectPath(\"backend/module-b/pom.xml\")",
                "ProjectPath(\"backend/pom.xml\")",
                "ProjectPath(\"pom.xml\")",
            ]
        );
        assert!(
            inv.manifests
                .iter()
                .all(|m| m.ecosystem == EcosystemId::Maven)
        );
        assert_eq!(inv.unsupported.len(), 1);
        assert_eq!(inv.unsupported[0].label, "npm (Node.js)");
        assert!(inv.completeness.is_complete());
        assert!(inv.has_supported_project());
    }

    #[test]
    fn skipped_directories_are_not_entered() {
        let dir = TempDir::new("skipped");
        for name in SKIPPED_DIRECTORIES {
            dir.touch(&format!("{name}/pom.xml"));
            dir.touch(&format!("app/{name}/lib/pom.xml"));
        }
        let inv = detect(&dir, &BudgetLimits::default());
        assert!(inv.manifests.is_empty(), "{:?}", paths(&inv));
        assert!(inv.completeness.is_complete());
    }

    #[test]
    fn unsupported_only_and_empty_projects() {
        let dir = TempDir::new("gradle");
        dir.touch("build.gradle.kts");
        dir.touch("settings.gradle.kts");
        let inv = detect(&dir, &BudgetLimits::default());
        assert!(!inv.has_supported_project());
        assert_eq!(inv.unsupported.len(), 2);
        assert!(inv.unsupported.iter().all(|u| u.label == "Gradle"));

        let empty = TempDir::new("empty");
        let inv = detect(&empty, &BudgetLimits::default());
        assert!(inv.manifests.is_empty() && inv.unsupported.is_empty());
        assert!(inv.completeness.is_complete());
    }

    #[test]
    fn an_ecosystem_claim_takes_precedence_over_the_unsupported_table() {
        let dir = TempDir::new("claim");
        dir.touch("package.json");
        let root = ScanRoot::open(&dir.0).unwrap();
        let npm = FakeEcosystem::new(EcosystemId::Maven, &["package.json"]);
        let inv = detect_projects(&root, &BudgetLimits::default(), &[&npm]).unwrap();
        assert_eq!(inv.manifests.len(), 1);
        assert!(inv.unsupported.is_empty());
    }

    #[test]
    fn depth_limit_marks_the_inventory_partial() {
        let dir = TempDir::new("depth");
        dir.touch("a/pom.xml"); // depth 2
        dir.touch("a/b/c/pom.xml"); // depth 4
        let limits = BudgetLimits {
            max_dir_depth: 2,
            ..BudgetLimits::default()
        };
        let inv = detect(&dir, &limits);
        assert_eq!(paths(&inv), ["ProjectPath(\"a/pom.xml\")"]);
        assert_eq!(
            inv.completeness,
            Completeness::Partial {
                reasons: vec![Incompleteness::LimitReached(BudgetLimit::DirDepth)]
            }
        );
    }

    #[test]
    fn file_limit_marks_the_inventory_partial() {
        let dir = TempDir::new("files");
        dir.touch("a.txt");
        dir.touch("b.txt");
        dir.touch("pom.xml");
        let limits = BudgetLimits {
            max_files: 2,
            ..BudgetLimits::default()
        };
        let inv = detect(&dir, &limits);
        assert!(inv.manifests.is_empty());
        assert_eq!(
            inv.completeness,
            Completeness::Partial {
                reasons: vec![Incompleteness::LimitReached(BudgetLimit::Files)]
            }
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_never_followed_and_are_counted() {
        use std::os::unix::fs::symlink;
        let outside = TempDir::new("outside");
        outside.touch("pom.xml");
        let dir = TempDir::new("links");
        dir.touch("real/pom.xml");
        symlink(&outside.0, dir.0.join("to-outside")).unwrap();
        symlink(dir.0.join("real"), dir.0.join("to-inside")).unwrap();
        symlink(dir.0.join("real/pom.xml"), dir.0.join("pom.xml")).unwrap();
        let inv = detect(&dir, &BudgetLimits::default());
        assert_eq!(paths(&inv), ["ProjectPath(\"real/pom.xml\")"]);
        assert_eq!(inv.skipped_symlinks, 3);
        assert!(inv.completeness.is_complete());
    }

    #[cfg(unix)]
    #[test]
    fn special_files_named_like_manifests_are_ignored() {
        use std::os::unix::net::UnixListener;
        let dir = TempDir::new("special");
        let _socket = UnixListener::bind(dir.0.join("pom.xml")).unwrap();
        // A FIFO would block a reader that opened it. `mkfifo` is used when
        // available, because creating one from Rust needs `unsafe` or `libc`.
        let fifo = dir.0.join("sub/pom.xml");
        fs::create_dir_all(dir.0.join("sub")).unwrap();
        let _ = std::process::Command::new("mkfifo").arg(&fifo).status();
        let inv = detect(&dir, &BudgetLimits::default());
        assert!(inv.manifests.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_directories_mark_the_inventory_partial() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new("unreadable");
        let locked = dir.mkdir("locked");
        dir.touch("locked/pom.xml");
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        let readable = fs::read_dir(&locked).is_ok(); // true when running as root
        let inv = detect(&dir, &BudgetLimits::default());
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
        if !readable {
            assert_eq!(
                inv.completeness,
                Completeness::Partial {
                    reasons: vec![Incompleteness::UnreadableDirectories { count: 1 }]
                }
            );
        }
    }
}
