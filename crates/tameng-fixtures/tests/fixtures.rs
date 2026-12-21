//! Checks the committed fixtures themselves (design §9).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use tameng_fixtures::{
    Canary, CanaryKind, DETECTORS, Expect, FIXTURES, Fixture, FixtureError, Place, TempDir,
    find_leaks, workspace_root,
};

#[allow(clippy::unwrap_used)] // a test helper, outside a #[test] function
fn files(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(files(&path));
        } else {
            found.push(path);
        }
    }
    found
}

#[test]
fn every_fixture_directory_is_listed() {
    let found: BTreeSet<String> = fs::read_dir(workspace_root().join("fixtures"))
        .unwrap()
        .map(|e| e.unwrap())
        .filter(|e| e.path().is_dir())
        .map(|e| e.file_name().into_string().unwrap())
        .collect();
    assert_eq!(found, FIXTURES.map(String::from).into());
}

#[test]
fn every_file_case_points_at_its_text() {
    for name in FIXTURES {
        let written = Fixture::load(name).unwrap().write().unwrap();
        for case in &written.key.cases {
            if let Place::File {
                path,
                line,
                contains,
            } = &case.at
            {
                let text = fs::read_to_string(written.project().join(path)).unwrap();
                let index = usize::try_from(*line).unwrap() - 1;
                let actual = text.lines().nth(index).unwrap_or_default();
                assert!(
                    !contains.is_empty() && actual.contains(contains.as_str()),
                    "{name} {}: line {line} of {path} does not contain `{contains}`",
                    case.id
                );
            }
        }
    }
}

#[test]
fn every_detector_has_a_finding_and_a_trap() {
    for detector in DETECTORS {
        for expect in [Expect::Finding, Expect::NoFinding] {
            let count: usize = FIXTURES
                .iter()
                .map(|f| Fixture::load(f).unwrap())
                .map(|f| {
                    f.key
                        .cases_of(detector)
                        .filter(|c| c.expect == expect)
                        .count()
                })
                .sum();
            assert!(count > 0, "{detector} has no {expect:?} case");
        }
    }
}

/// A planted secret without a case would later look like a false positive, and
/// a case without a planted secret could never be found.
#[test]
fn every_canary_has_its_secrets_case() {
    for name in FIXTURES {
        let written = Fixture::load(name).unwrap().write().unwrap();
        let mut planted = BTreeSet::new();
        for path in files(&written.project()) {
            let relative = path.strip_prefix(written.project()).unwrap();
            for (canary, _) in find_leaks(&fs::read(&path).unwrap(), &written.canaries) {
                planted.insert((
                    relative.to_str().unwrap().to_owned(),
                    canary.kind().name().to_owned(),
                ));
            }
        }
        let cases: BTreeSet<_> = written
            .key
            .cases_of("secrets")
            .filter(|c| c.expect == Expect::Finding)
            .filter_map(|c| match &c.at {
                Place::File { path, .. } => Some((path.clone(), c.class.clone())),
                _ => None,
            })
            .collect();
        assert!(!planted.is_empty());
        assert_eq!(planted, cases, "{name}");
    }
}

#[test]
fn committed_files_hold_placeholders_only() {
    let canaries: Vec<Canary> = CanaryKind::ALL
        .into_iter()
        .flat_map(|kind| (0..100).map(move |n| Canary::new(kind, n)))
        .collect();
    for path in files(&workspace_root().join("fixtures")) {
        let leaks = find_leaks(&fs::read(&path).unwrap(), &canaries);
        assert!(leaks.is_empty(), "{}", path.display());
    }
}

#[test]
fn a_written_fixture_has_no_placeholders_left() {
    for name in FIXTURES {
        let written = Fixture::load(name).unwrap().write().unwrap();
        for path in files(&written.project()) {
            let text = fs::read_to_string(&path).unwrap();
            assert!(!text.contains("@@"), "{}", path.display());
        }
    }
}

#[test]
fn a_fixture_is_never_written_into_the_repository_or_over_something() {
    let fixture = Fixture::load("orders").unwrap();
    let inside = workspace_root().join("fixtures/written-copy");
    assert!(matches!(
        fixture.write_to(&inside),
        Err(FixtureError::Destination { .. })
    ));
    assert!(!inside.exists());
    let dir = TempDir::new().unwrap();
    assert!(matches!(
        fixture.write_to(dir.path()),
        Err(FixtureError::Destination { .. })
    ));
}
