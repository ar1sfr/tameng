//! The detector against the fixtures and against files made for one question.
#![allow(clippy::unwrap_used, clippy::panic)] // tests should fail loudly

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use tameng_core::{
    BudgetLimit, Confidence, Config, Detector, DetectorRunStatus, Finding, Incompleteness,
    Location, Reference, ScanEnv, ScanOutcome, ScanRoot, SecretRules, Selection, Severity,
    run_scan,
};
use tameng_fixtures as fixtures;
use tameng_fixtures::{Canary, CanaryKind, Fixture, Observed, ObservedAt, TempDir, evaluate};
use tameng_secrets::SecretsDetector;

fn scan_with(project: &Path, config: &Config) -> ScanOutcome {
    let root = ScanRoot::open(project).unwrap();
    let detector = SecretsDetector::new(SecretRules::new().unwrap());
    let detectors: [&dyn Detector; 1] = [&detector];
    run_scan(
        &ScanEnv::new(&root, config),
        &[],
        &detectors,
        Selection::All,
    )
    .unwrap()
}

fn scan(project: &Path) -> ScanOutcome {
    scan_with(project, &Config::default())
}

/// A project with these files.
fn project(files: &[(&str, &[u8])]) -> TempDir {
    let dir = TempDir::new().unwrap();
    for (name, content) in files {
        let path = dir.path().join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }
    dir
}

fn key(number: u32) -> String {
    Canary::new(CanaryKind::AwsAccessKey, number).value()
}

fn place(finding: &Finding) -> (String, u32) {
    let Location::File { path, span } = &finding.location else {
        panic!("not a file");
    };
    let path = String::from_utf8(path.as_bytes().to_vec()).unwrap();
    (path, span.unwrap().start())
}

fn reasons(outcome: &ScanOutcome) -> &[Incompleteness] {
    match &outcome.runs[0].status {
        DetectorRunStatus::Partial { reasons } => reasons,
        other => panic!("{other:?}"),
    }
}

fn observed(finding: &Finding) -> Observed {
    let (path, line) = place(finding);
    Observed {
        class: finding
            .rule
            .as_str()
            .strip_prefix("secrets.")
            .unwrap()
            .to_owned(),
        severity: match finding.severity {
            Severity::High => fixtures::Severity::High,
            other => panic!("{other:?}"),
        },
        cwes: finding
            .references
            .iter()
            .filter_map(|r| match r {
                Reference::Cwe(n) => Some(*n),
                _ => None,
            })
            .collect(),
        at: ObservedAt::File { path, line },
    }
}

/// The cases without a rule are listed one by one: a new rule in P4.4 breaks
/// this test, so none of them can be forgotten.
#[test]
fn answer_keys() {
    for (name, found, missed) in [
        (
            "webshop",
            vec!["SEC-001"],
            vec!["SEC-002", "SEC-003", "SEC-004"],
        ),
        ("orders", vec![], vec!["ORD-001"]),
    ] {
        let fixture = Fixture::load(name).unwrap().write().unwrap();
        let outcome = scan(&fixture.project());
        let seen: Vec<Observed> = outcome.findings.iter().map(observed).collect();
        let report = evaluate(&fixture.key, "secrets", fixtures::Status::Partial, &seen);
        assert_eq!(report.found, found, "{name}");
        assert_eq!(report.missed, missed, "{name}");
        assert_eq!(report.flagged_traps, Vec::<String>::new(), "{name}");
        assert_eq!(report.unexpected, [], "{name}");
        assert_eq!(report.mismatches, [], "{name}");
        // The key asks for "complete", which is not true before P4.4.
        assert!(!report.status_ok());
        assert_eq!(reasons(&outcome), [Incompleteness::LimitedRules]);
    }
}

/// FR-SEC-006: no build file, and several languages.
#[test]
fn any_language_and_any_kind_of_file() {
    let k = key(1);
    let files = [
        (".env", format!("AWS_ACCESS_KEY_ID={k}\n")),
        ("app/main.py", format!("KEY = '{k}'\n")),
        ("config/application.yml", format!("aws:\n  key: {k}\n")),
        (
            "src/App.java",
            format!("class App {{\n\n  String k = \"{k}\";\n}}\n"),
        ),
        ("web/index.js", format!("const k = `{k}`;\n")),
    ];
    let files: Vec<(&str, &[u8])> = files.iter().map(|(n, c)| (*n, c.as_bytes())).collect();
    let dir = project(&files);
    let outcome = scan(dir.path());
    assert!(!outcome.inventory.has_supported_project());
    let mut places: Vec<_> = outcome.findings.iter().map(place).collect();
    places.sort();
    let expected = [
        (".env", 1),
        ("app/main.py", 1),
        ("config/application.yml", 2),
        ("src/App.java", 3),
        ("web/index.js", 1),
    ];
    assert_eq!(places, expected.map(|(p, l)| (p.to_owned(), l)));
}

#[test]
fn line_numbers() {
    let (a, b) = (key(1), key(2));
    for (text, lines) in [
        (a.clone(), vec![1]),
        (format!("{a}\n{b}"), vec![1, 2]),
        (format!("\r\n\r\n{a}\r\n{b}\r\n"), vec![3, 4]),
        (format!("\n{a} {b}\n"), vec![2]), // one line, one finding
        (format!("{a}\n\n\n{a}"), vec![1, 4]),
    ] {
        let dir = project(&[("f", text.as_bytes())]);
        let outcome = scan(dir.path());
        let found: Vec<u32> = outcome.findings.iter().map(|f| place(f).1).collect();
        assert_eq!(found, lines);
    }
}

#[test]
fn a_match_inside_a_longer_code_has_low_confidence() {
    let k = key(1);
    for (text, confidence) in [
        (format!("\"{k}\""), Confidence::High),
        (format!("x_{k}/"), Confidence::High),
        (format!("Z{k}"), Confidence::Low),
        (format!("{k}9"), Confidence::Low),
        // The certain one decides for the line.
        (format!("Z{k} {k}"), Confidence::High),
    ] {
        let dir = project(&[("f", text.as_bytes())]);
        let found: Vec<_> = scan(dir.path())
            .findings
            .iter()
            .map(|f| f.confidence)
            .collect();
        assert_eq!(found, [confidence]);
    }
}

#[test]
fn bytes_that_are_not_text_do_not_matter() {
    let text = [b"\xff\x00\n\xfe", key(1).as_bytes(), b"\xff"].concat();
    let dir = project(&[("f.bin", &text)]);
    assert_eq!(
        place(&scan(dir.path()).findings[0]),
        ("f.bin".to_owned(), 2)
    );
}

#[test]
fn files_that_cannot_be_read_are_reported_and_the_rest_is_searched() {
    let dir = project(&[
        ("a-large", &[b'x'; 200]),
        ("b-locked", b"x"),
        ("c", key(1).as_bytes()),
    ]);
    let locked = dir.path().join("b-locked");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    assert!(fs::read(&locked).is_err(), "run the tests as a normal user");
    let mut config = Config::default();
    config.budget.max_file_bytes = 100;
    let outcome = scan_with(dir.path(), &config);
    assert_eq!(outcome.findings.len(), 1);
    let reasons = reasons(&outcome);
    assert!(reasons.contains(&Incompleteness::LimitReached(BudgetLimit::FileBytes)));
    assert!(reasons.contains(&Incompleteness::LimitedRules));
    assert!(
        reasons
            .iter()
            .any(|r| matches!(r, Incompleteness::SkippedFiles { .. })),
        "{reasons:?}"
    );
}

/// Every kind with a shared rule is redacted, even those not reported yet, and
/// even when the finding limit stops the search.
#[test]
fn every_match_is_registered() {
    let token = Canary::new(CanaryKind::GithubToken, 1).value();
    let text = format!("{}\n{}\n{token}\n", key(1), key(2));
    let dir = project(&[("f", text.as_bytes())]);
    let mut config = Config::default();
    config.budget.max_findings = 1;
    let outcome = scan_with(dir.path(), &config);
    assert_eq!((outcome.findings.len(), outcome.findings_dropped), (1, 1));
    assert_eq!(outcome.secrets.len(), 3);
    assert!(reasons(&outcome).contains(&Incompleteness::LimitReached(BudgetLimit::Findings)));
}

#[test]
fn findings_hold_no_value() {
    let fixture = Fixture::load("webshop").unwrap().write().unwrap();
    let outcome = scan(&fixture.project());
    assert_eq!(outcome.findings.len(), 1);
    fixtures::assert_no_canary(format!("{outcome:?}").as_bytes(), &fixture.canaries);
}
