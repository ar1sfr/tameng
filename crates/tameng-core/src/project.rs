//! The scan root and project detection (design §15.2, §15.3; FR-GEN-003).
//!
//! Detection walks the scan root and lists build manifests **by file name
//! only**: it reads directory listings and file types, never file content. It
//! never follows symbolic links and ignores special files such as FIFOs.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::access::{DirHandle, Kind};
use crate::{BudgetLimit, Ecosystem, EcosystemId, ProjectPath, ScanEnv};

/// The directory being scanned. It is opened once; everything in it is reached
/// through this open handle (design §16.2).
pub struct ScanRoot {
    path: PathBuf,
    handle: DirHandle,
}

impl fmt::Debug for ScanRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ScanRoot(..)")
    }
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
    #[error("the directory to scan could not be opened: {0}")]
    Io(io::ErrorKind),
}

impl ScanRoot {
    /// Canonicalises `path` (resolving `..` and symbolic links once, here) and
    /// opens it.
    pub fn open(path: &Path) -> Result<Self, ScanRootError> {
        let error = |e: io::Error| match e.kind() {
            io::ErrorKind::NotFound => ScanRootError::NotFound,
            io::ErrorKind::NotADirectory => ScanRootError::NotADirectory,
            kind => ScanRootError::Io(kind),
        };
        let path = fs::canonicalize(path).map_err(error)?;
        let handle = DirHandle::open_root(&path).map_err(error)?;
        Ok(Self { path, handle })
    }

    /// The canonical path. It is the user's own input, not project data.
    pub fn as_path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn handle(&self) -> &DirHandle {
        &self.handle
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
    /// The kind of some directory entries could not be determined.
    UnreadableEntries {
        /// How many.
        count: u64,
    },
    /// Some files could not be read, or were too large.
    SkippedFiles {
        /// How many.
        count: u64,
    },
    /// The detector does not have all of its planned rules yet (design §17).
    LimitedRules,
    /// The walk was incomplete, so files or build manifests may be missing.
    ProjectDetection,
    /// A dependency graph is partial, or an ecosystem failed to resolve.
    DependencyResolution,
    /// Some build manifests are in no dependency graph.
    UnresolvedManifests {
        /// How many.
        count: u64,
    },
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
    /// Every regular file that was seen, sorted by path. Detectors use this list
    /// instead of walking the tree again.
    pub files: Vec<ProjectPath>,
    /// Symbolic links that were not followed (O-11).
    pub skipped_symlinks: u64,
    /// Directories that were not entered: see [`SKIPPED_DIRECTORIES`] and
    /// [`BUILD_OUTPUT_DIRECTORIES`].
    pub skipped_directories: u64,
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

/// Directories that are never entered (O-9): version-control data and
/// downloaded dependencies.
pub const SKIPPED_DIRECTORIES: &[&str] = &[".git", "node_modules", ".gradle"];

/// Directories that are not entered when they are next to a build manifest,
/// where they hold build output, such as copies of third-party `pom.xml` files.
/// Elsewhere they are ordinary: `com/example/build` is a Java package (O-16).
pub const BUILD_OUTPUT_DIRECTORIES: &[&str] = &["target", "build"];

/// Walks the scan root and lists its files and build manifests (design §15.3,
/// §16.2, §16.3).
///
/// Only a failure to list the scan root itself is an error. Everything else
/// that is skipped (deep directories, too many entries, unreadable directories)
/// makes the inventory partial, with the reasons.
pub fn detect_projects(
    env: &ScanEnv<'_>,
    ecosystems: &[&dyn Ecosystem],
) -> Result<ProjectInventory, io::ErrorKind> {
    let mut walk = Walk {
        env,
        ecosystems,
        unreadable_dirs: 0,
        unreadable_entries: 0,
        reasons: Vec::new(),
        inventory: ProjectInventory {
            manifests: Vec::new(),
            unsupported: Vec::new(),
            files: Vec::new(),
            skipped_symlinks: 0,
            skipped_directories: 0,
            completeness: Completeness::Complete,
        },
    };

    // Depth-first, in name order. Each level keeps its directory open, because
    // the next one is opened from it. The root must be listable; anything
    // below it may fail without stopping the scan.
    let root = env.root().handle();
    let mut levels: Vec<Level> = Vec::new();
    match walk.list(root, Path::new("")).map_err(|e| e.kind())? {
        Listing::Subdirectories(names) => levels.push(Level {
            handle: None,
            path: PathBuf::new(),
            names: names.into_iter(),
        }),
        Listing::BudgetUsedUp => {}
    }
    loop {
        // The depth of the names in the last level: 1 directly in the root.
        let depth = u64::try_from(levels.len()).unwrap_or(u64::MAX);
        let Some(level) = levels.last_mut() else {
            break;
        };
        let Some(name) = level.names.next() else {
            levels.pop();
            continue;
        };
        if depth >= env.config().budget.max_dir_depth {
            walk.reasons
                .push(Incompleteness::LimitReached(BudgetLimit::DirDepth));
            levels.pop();
            continue;
        }
        let path = level.path.join(&name);
        let parent = level.handle.as_ref().unwrap_or(root);
        let listed = parent
            .open_dir(&name)
            .and_then(|handle| Ok((walk.list(&handle, &path)?, handle)));
        match listed {
            Ok((Listing::Subdirectories(names), handle)) => levels.push(Level {
                handle: Some(handle),
                path,
                names: names.into_iter(),
            }),
            Ok((Listing::BudgetUsedUp, _)) => break,
            Err(_) => walk.unreadable_dirs += 1,
        }
    }
    Ok(walk.finish())
}

/// One open directory on the way down, with the subdirectories still to visit.
struct Level {
    /// `None` for the scan root, whose handle belongs to [`ScanRoot`].
    handle: Option<DirHandle>,
    path: PathBuf,
    names: std::vec::IntoIter<OsString>,
}

/// The result of listing one directory.
enum Listing {
    /// Listed; these subdirectories should be entered, in this order.
    Subdirectories(Vec<OsString>),
    /// The entry budget ran out in this directory.
    BudgetUsedUp,
}

/// The state of one walk.
struct Walk<'a> {
    env: &'a ScanEnv<'a>,
    ecosystems: &'a [&'a dyn Ecosystem],
    unreadable_dirs: u64,
    unreadable_entries: u64,
    reasons: Vec<Incompleteness>,
    inventory: ProjectInventory,
}

/// Who knows a manifest name.
enum Claim {
    Supported(EcosystemId),
    Unsupported(&'static str),
}

impl Walk<'_> {
    /// Lists one directory and records its files.
    fn list(&mut self, dir: &DirHandle, path: &Path) -> io::Result<Listing> {
        let mut entries = Vec::new();
        for entry in dir.entries()? {
            let entry = entry?;
            // Charged before it is stored, so a huge directory cannot fill the
            // memory first (G-4).
            if !self.env.usage().charge_entry(&self.env.config().budget) {
                self.budget_used_up(dir, path);
                return Ok(Listing::BudgetUsedUp);
            }
            entries.push(entry);
        }
        entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));

        let has_manifest = entries
            .iter()
            .any(|(name, kind)| *kind == Some(Kind::File) && self.claim(name).is_some());
        let mut subdirectories = Vec::new();
        for (name, kind) in entries {
            match kind {
                Some(Kind::File) => self.record_file(&name, path),
                Some(Kind::Directory) => {
                    let listed = |names: &[&str]| names.iter().any(|n| name == *n);
                    if listed(SKIPPED_DIRECTORIES)
                        || (has_manifest && listed(BUILD_OUTPUT_DIRECTORIES))
                    {
                        self.inventory.skipped_directories += 1;
                    } else {
                        subdirectories.push(name);
                    }
                }
                Some(Kind::Symlink) => self.inventory.skipped_symlinks += 1,
                Some(Kind::Other) => {}
                None => self.unreadable_entries += 1,
            }
        }
        Ok(Listing::Subdirectories(subdirectories))
    }

    /// The system lists names in no fixed order, so the names seen so far would
    /// differ between machines. They are discarded, and only the known manifest
    /// names are looked up (design §16.3).
    fn budget_used_up(&mut self, dir: &DirHandle, path: &Path) {
        self.reasons
            .push(Incompleteness::LimitReached(BudgetLimit::Entries));
        let supported = self.ecosystems.iter().flat_map(|e| e.manifest_names());
        let unsupported = UNSUPPORTED_MANIFESTS.iter().flat_map(|(_, names)| *names);
        let mut names: Vec<&str> = supported.chain(unsupported).copied().collect();
        names.sort_unstable();
        names.dedup();
        for name in names.into_iter().map(OsStr::new) {
            if matches!(dir.kind_of(name), Ok(Kind::File)) {
                self.record_file(name, path);
            }
        }
    }

    /// Records a file, and also as a manifest if its name is a known one.
    fn record_file(&mut self, name: &OsStr, directory: &Path) {
        let Ok(path) = ProjectPath::from_relative(&directory.join(name)) else {
            self.unreadable_entries += 1; // cannot happen for a listed name
            return;
        };
        match self.claim(name) {
            Some(Claim::Supported(ecosystem)) => self.inventory.manifests.push(DetectedManifest {
                ecosystem,
                path: path.clone(),
            }),
            Some(Claim::Unsupported(label)) => {
                self.inventory.unsupported.push(UnsupportedManifest {
                    label,
                    path: path.clone(),
                });
            }
            None => {}
        }
        self.inventory.files.push(path);
    }

    fn claim(&self, name: &OsStr) -> Option<Claim> {
        let name = name.to_str()?; // no manifest name is non-UTF-8
        if let Some(e) = self
            .ecosystems
            .iter()
            .find(|e| e.manifest_names().contains(&name))
        {
            return Some(Claim::Supported(e.id()));
        }
        UNSUPPORTED_MANIFESTS
            .iter()
            .find(|(_, names)| names.contains(&name))
            .map(|(label, _)| Claim::Unsupported(label))
    }

    fn finish(self) -> ProjectInventory {
        let mut reasons = self.reasons;
        if self.unreadable_dirs > 0 {
            reasons.push(Incompleteness::UnreadableDirectories {
                count: self.unreadable_dirs,
            });
        }
        if self.unreadable_entries > 0 {
            reasons.push(Incompleteness::UnreadableEntries {
                count: self.unreadable_entries,
            });
        }
        let mut inventory = self.inventory;
        inventory.manifests.sort_by(|a, b| a.path.cmp(&b.path));
        inventory.unsupported.sort_by(|a, b| a.path.cmp(&b.path));
        inventory.files.sort();
        inventory.completeness = Completeness::from_reasons(reasons);
        inventory
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{FakeEcosystem, TempDir};
    use crate::{BudgetLimits, Config};
    use tameng_fixtures::hostile;

    fn maven() -> FakeEcosystem {
        FakeEcosystem::maven()
    }

    fn detect_in(path: &Path, limits: &BudgetLimits) -> ProjectInventory {
        let root = ScanRoot::open(path).unwrap();
        let config = Config {
            budget: *limits,
            ..Config::default()
        };
        detect_projects(&ScanEnv::new(&root, &config), &[&maven()]).unwrap()
    }

    fn detect(dir: &TempDir, limits: &BudgetLimits) -> ProjectInventory {
        detect_in(&dir.0, limits)
    }

    fn entry_limit(max_entries: u64) -> BudgetLimits {
        BudgetLimits {
            max_entries,
            ..BudgetLimits::default()
        }
    }

    fn paths(inv: &ProjectInventory) -> Vec<String> {
        inv.manifests
            .iter()
            .map(|m| String::from_utf8(m.path.as_bytes().to_vec()).unwrap())
            .collect()
    }

    fn partial(reason: Incompleteness) -> Completeness {
        Completeness::from_reasons(vec![reason])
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
                "backend/module-a/pom.xml",
                "backend/module-b/pom.xml",
                "backend/pom.xml",
                "pom.xml",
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
        assert!(inv.manifests.is_empty() && inv.files.is_empty());
        assert_eq!(inv.skipped_directories, 6);
        assert!(inv.completeness.is_complete());
    }

    #[test]
    fn build_output_is_skipped_only_next_to_a_manifest() {
        let dir = TempDir::new("output");
        dir.touch("pom.xml");
        dir.touch("target/classes/pom.xml");
        dir.touch("src/com/example/build/Tool.java");
        dir.touch("src/com/example/target/Goal.java");
        let inv = detect(&dir, &BudgetLimits::default());
        assert_eq!(paths(&inv), ["pom.xml"]);
        assert_eq!(inv.files.len(), 3);
        assert_eq!(inv.skipped_directories, 1);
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
        let config = Config::default();
        let inv = detect_projects(&ScanEnv::new(&root, &config), &[&npm]).unwrap();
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
        assert_eq!(paths(&inv), ["a/pom.xml"]);
        assert_eq!(
            inv.completeness,
            Completeness::Partial {
                reasons: vec![Incompleteness::LimitReached(BudgetLimit::DirDepth)]
            }
        );
    }

    #[test]
    fn a_leaf_at_the_depth_limit_is_complete() {
        let dir = TempDir::new("leaf");
        dir.touch("a/pom.xml");
        let limits = BudgetLimits {
            max_dir_depth: 2,
            ..BudgetLimits::default()
        };
        assert!(detect(&dir, &limits).completeness.is_complete());
        let deep = hostile::deep_tree(70).unwrap();
        let inv = detect_in(&deep.project(), &BudgetLimits::default());
        assert_eq!(
            inv.completeness,
            partial(Incompleteness::LimitReached(BudgetLimit::DirDepth))
        );
    }

    /// G-4: every entry counts, and an exact fit is still complete.
    #[test]
    fn empty_directories_count_towards_the_budget() {
        let scene = hostile::many_directories(300).unwrap();
        let inv = detect_in(&scene.project(), &entry_limit(299));
        assert_eq!(
            inv.completeness,
            partial(Incompleteness::LimitReached(BudgetLimit::Entries))
        );
        let inv = detect_in(&scene.project(), &entry_limit(300));
        assert!(inv.completeness.is_complete());
    }

    /// G-6: a manifest is found even if its directory does not fit the budget.
    #[test]
    fn manifests_are_looked_up_when_the_budget_runs_out() {
        let scene = hostile::manifest_after_files(20).unwrap();
        let inv = detect_in(&scene.project(), &entry_limit(5));
        assert_eq!(paths(&inv), ["pom.xml"]);
        assert_eq!(inv.files.len(), 1, "names from a partial listing were kept");
        assert!(!inv.completeness.is_complete());
    }

    /// G-7.
    #[cfg(target_os = "linux")]
    #[test]
    fn names_that_are_not_utf8_stay_distinct() {
        let scene = hostile::non_utf8_names().unwrap();
        let inv = detect_in(&scene.project(), &BudgetLimits::default());
        assert_eq!(inv.manifests.len(), 2);
        assert_ne!(inv.manifests[0].path, inv.manifests[1].path);
    }

    #[test]
    fn symlinks_are_never_followed_and_are_counted() {
        let scene = hostile::links().unwrap();
        let inv = detect_in(&scene.project(), &BudgetLimits::default());
        assert_eq!(paths(&inv), ["pom.xml"]);
        assert_eq!((inv.files.len(), inv.skipped_symlinks), (1, 5));
        assert!(inv.completeness.is_complete());
    }

    #[test]
    fn special_files_named_like_manifests_are_ignored() {
        let scene = hostile::special_manifests().unwrap();
        let inv = detect_in(&scene.project(), &BudgetLimits::default());
        assert!(inv.manifests.is_empty() && inv.files.is_empty());
    }

    /// Permission bits do not stop the root user, so this test would prove
    /// nothing there. It fails instead of passing silently (G-9).
    #[test]
    fn unreadable_directories_mark_the_inventory_partial() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new("unreadable");
        let locked = dir.mkdir("locked");
        dir.touch("locked/pom.xml");
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        let readable = fs::read_dir(&locked).is_ok();
        let inv = detect(&dir, &BudgetLimits::default());
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(!readable, "run the tests as an ordinary user, not as root");
        assert_eq!(
            inv.completeness,
            partial(Incompleteness::UnreadableDirectories { count: 1 })
        );
    }
}
