//! Tests that need checks that do not exist yet, or an output that fails.

use std::cell::Cell;
use std::ffi::OsStr;
use std::path::Path;

use tameng_core::*;
use tameng_fixtures::{Canary, CanaryKind, TempDir, assert_no_canary, hostile};

use super::*;

/// Reports what it is given.
struct Fake {
    findings: Cell<Vec<Finding>>,
    result: Cell<Option<Result<RunStatus, DetectorError>>>,
}

impl Detector for Fake {
    fn id(&self) -> DetectorId {
        DetectorId::new("fake")
    }
    fn needs(&self) -> Needs {
        Needs::NOTHING
    }
    fn run(&self, _: &ScanContext<'_>, sink: &mut FindingSink) -> Result<RunStatus, DetectorError> {
        for finding in self.findings.take() {
            let _ = sink.push(finding);
        }
        self.result.take().unwrap()
    }
}

fn project_path(path: &str) -> ProjectPath {
    ProjectPath::from_relative(Path::new(path)).unwrap()
}

fn finding(location: Location) -> Finding {
    let text = |t: &str| Text::Untrusted(UntrustedText::new(t));
    Finding {
        rule: RuleId::new("test.rule"),
        key: FindingKey::new(RuleId::new("test.rule"), &[]),
        category: Category::Code,
        severity: Severity::Medium,
        exploitation: Exploitation::NotApplicable,
        confidence: Confidence::Medium,
        scope: Scope::Production,
        location,
        title: text("A title\u{1b}[2J"),
        description: text("Why it matters."),
        evidence: Evidence::Snippet(SourceSnippet::new("raw source")),
        mitigation: Mitigation {
            short_term: text("Fix it."),
            long_term: None,
        },
        references: vec![],
    }
}

/// Scans an empty project with a fake check; returns exit code and output.
fn fake(findings: Vec<Finding>, result: Result<RunStatus, DetectorError>) -> (u8, String) {
    let dir = TempDir::new().unwrap();
    let config = TempDir::new().unwrap();
    let file = config.path().join("config.toml");
    std::fs::write(&file, "").unwrap();
    let args = ScanArgs {
        path: dir.path().to_path_buf(),
        only: None,
        config: Some(file),
    };
    let (findings, result) = (Cell::new(findings), Cell::new(Some(result)));
    let detectors = |_: &SecretRules| -> Vec<Box<dyn Detector>> {
        vec![Box::new(Fake {
            findings: Cell::new(findings.take()),
            result: Cell::new(result.take()),
        })]
    };
    let mut err = Vec::new();
    let (outcome, sanitiser) = scan(&args, detectors, &mut err).unwrap();
    assert!(err.is_empty());
    let mut out = Vec::new();
    terminal::write(&mut out, &outcome, &sanitiser).unwrap();
    (exit_code(&outcome), String::from_utf8(out).unwrap())
}

fn in_file() -> Location {
    Location::File {
        path: project_path("a/B.java"),
        span: Some(LineSpan::line(7).unwrap()),
    }
}

fn last_line(output: &str) -> &str {
    output.lines().last().unwrap()
}

const REST: &str = "
Project
  0 files
  no supported build file (Maven) found

";

#[test]
fn only_a_complete_scan_without_findings_ends_with_0() {
    let (code, output) = fake(vec![], Ok(RunStatus::Complete));
    assert_eq!(code, 0);
    let end = "No issues found. All selected checks were complete.\n";
    assert_eq!(output, format!("Checks\n  fake  complete\n{REST}{end}"));
}

#[test]
fn findings_end_with_1_and_are_shown_like_this() {
    let (code, output) = fake(vec![finding(in_file())], Ok(RunStatus::Complete));
    assert_eq!(code, 1);
    let expected = "\
P3  MEDIUM  A title\\u{1b}[2J
    where       a/B.java:7
    rule        test.rule
    confidence  medium
    evidence    not shown; open the file to see it
    why         Why it matters.
    fix now     Fix it.

Checks
  fake  complete
";
    let end = "1 finding. All selected checks were complete.\n";
    assert_eq!(output, format!("{expected}{REST}{end}"));
}

#[test]
fn an_incomplete_scan_never_says_that_there_are_no_issues() {
    let partial = || {
        Ok(RunStatus::Partial {
            reasons: vec![Incompleteness::SkippedFiles { count: 1 }],
        })
    };
    let failed = || Err(DetectorError::Internal("a test"));
    let missing = || {
        Ok(RunStatus::Unavailable {
            reason: UnavailableCheck::NotBuiltYet,
        })
    };
    for (result, status) in [
        (partial(), "partial: 1 file could not be read or too large"),
        (failed(), "failed: internal error in a detector: a test"),
        (missing(), "not run: not built yet"),
    ] {
        let (code, output) = fake(vec![], result);
        assert_eq!(code, 3);
        assert!(output.contains(&format!("  fake  {status}\n")), "{output}");
        assert!(!output.contains("No issues"));
        assert!(last_line(&output).starts_with("Review incomplete: no findings so far"));
    }
    // Findings win.
    let (code, output) = fake(vec![finding(in_file())], failed());
    assert_eq!(code, 1);
    assert!(last_line(&output).starts_with("Review incomplete: 1 finding,"));
}

#[test]
fn every_kind_of_location_and_reference_is_cleaned() {
    let canary = Canary::new(CanaryKind::GithubToken, 1);
    let bad = format!("{}\u{1b}\n", canary.value());
    let package = |name: &str| PackageRef {
        ecosystem: EcosystemId::Maven,
        name: UntrustedText::new(name),
        version: UntrustedText::new("1.0"),
    };
    let locations = [
        Location::File {
            path: project_path(&bad),
            span: None,
        },
        Location::GitHistory {
            commit: CommitId::parse(&"a".repeat(40)).unwrap(),
            path: project_path(&bad),
            span: None,
        },
        Location::Dependency {
            chain: vec![package("g:direct"), package(&bad)],
            declared_in: Some(project_path(&bad)),
        },
    ];
    for location in locations {
        let mut finding = finding(location);
        finding.references = vec![
            Reference::Cwe(89),
            Reference::Url(UntrustedUrl::new(format!("https://x/{bad}"))),
        ];
        finding.description = Text::Untrusted(UntrustedText::new(&bad));
        let io_error = Err(DetectorError::Io {
            path: project_path(&bad),
            kind: std::io::ErrorKind::Other,
        });
        let (_, output) = fake(vec![finding], io_error);
        assert_no_canary(output.as_bytes(), std::slice::from_ref(&canary));
        assert!(output.contains("see         CWE-89, https://x/[REDACTED:github-token]"));
        assert!(output.contains("failed: could not read a project file: [REDACTED"));
        assert!(!output.contains('\u{1b}'));
    }
}

#[test]
fn a_message_without_text_is_visible() {
    let mut finding = finding(in_file());
    finding.title = Text::message(MessageId::new("no-such-message"));
    let (_, output) = fake(vec![finding], Ok(RunStatus::Complete));
    assert!(output.contains("(missing text: no-such-message)"));
}

/// Fails every write in the same way.
struct Broken(ErrorKind);

impl Write for Broken {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(self.0.into())
    }
    fn flush(&mut self) -> io::Result<()> {
        Err(self.0.into())
    }
}

#[test]
fn a_result_that_does_not_arrive_is_a_failure_unless_the_reader_left() {
    let dir = TempDir::new().unwrap();
    let config = dir.path().join("config.toml");
    std::fs::write(&config, "").unwrap();
    let project = TempDir::new().unwrap();
    let scan: [&OsStr; 5] = [
        "tameng".as_ref(),
        "scan".as_ref(),
        project.path().as_ref(),
        "--config".as_ref(),
        config.as_ref(),
    ];
    let help: [&OsStr; 2] = ["tameng".as_ref(), "--help".as_ref()];
    for (args, code) in [(&scan[..], 3), (&help[..], 0)] {
        let run_with = |kind| {
            let mut err = Vec::new();
            let args = args.iter().map(|a| a.to_os_string());
            let code = run(args, &mut Broken(kind), &mut err);
            (code, String::from_utf8(err).unwrap())
        };
        assert_eq!(run_with(ErrorKind::BrokenPipe), (code, String::new()));
        let (code, message) = run_with(ErrorKind::StorageFull);
        assert_eq!(code, 2);
        assert!(message.starts_with("error: cannot write the output: "));
    }
}

/// The help text names the checks; it must not fall behind.
#[test]
fn the_help_text_names_every_check() {
    let mut help = Vec::new();
    let args = ["tameng", "scan", "--help"].map(OsString::from);
    assert_eq!(run(args.into_iter(), &mut help, &mut Vec::new()), 0);
    let help = String::from_utf8(help).unwrap();
    for detector in registry::detectors(&SecretRules::new().unwrap()) {
        assert!(help.contains(detector.id().as_str()), "{help}");
    }
}

/// Many build files of an ecosystem that is not supported stay one line.
#[test]
fn unsupported_projects_are_named() {
    let scene = hostile::many_directories(1).unwrap();
    for dir in ["a", "b"] {
        let dir = scene.project().join(dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("package.json"), "{}").unwrap();
    }
    let root = ScanRoot::open(&scene.project()).unwrap();
    let config = Config::default();
    let env = ScanEnv::new(&root, &config);
    let detectors = registry::detectors(&SecretRules::new().unwrap());
    let detectors: Vec<&dyn Detector> = detectors.iter().map(AsRef::as_ref).collect();
    let outcome = run_scan(&env, &[&Maven], &detectors, Selection::All).unwrap();
    let mut out = Vec::new();
    let clean = Sanitiser::new(SecretRules::new().unwrap(), []);
    terminal::write(&mut out, &outcome, &clean).unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(
        out.contains("  not supported yet: npm (Node.js) (2 build files)\n"),
        "{out}"
    );
}
