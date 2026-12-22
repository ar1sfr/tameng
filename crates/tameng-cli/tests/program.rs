//! The real program, started like a user would.
#![allow(clippy::unwrap_used, clippy::panic)] // tests should fail loudly

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};

use tameng_fixtures::{
    Canary, CanaryKind, Fixture, TempDir, WrittenFixture, assert_no_canary, hostile,
};

struct Run {
    code: i32,
    out: String,
    err: String,
}

impl Run {
    fn all(&self) -> String {
        format!("{}{}", self.out, self.err)
    }
}

/// Never sees the configuration of whoever runs the tests.
fn command(home: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_tameng"));
    command
        .env_clear()
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home)
        .current_dir(home);
    command
}

fn tameng<S: AsRef<OsStr>>(args: &[S]) -> Run {
    let home = TempDir::new().unwrap();
    let output = command(home.path()).args(args).output().unwrap();
    Run {
        code: output.status.code().unwrap(),
        out: String::from_utf8(output.stdout).unwrap(),
        err: String::from_utf8(output.stderr).unwrap(),
    }
}

fn scan(path: &Path, more: &[&str]) -> Run {
    let mut args = vec![OsString::from("scan"), path.into()];
    args.extend(more.iter().map(OsString::from));
    tameng(&args)
}

fn webshop() -> WrittenFixture {
    Fixture::load("webshop").unwrap().write().unwrap()
}

/// Nothing in it can control a terminal.
fn assert_plain(text: &str) {
    assert!(
        text.chars().all(|c| c == '\n' || !c.is_control()),
        "{text:?}"
    );
    assert!(!text.contains(['\u{202e}', '\u{200b}']), "{text:?}");
}

/// The first result of the whole path (CP-1).
#[test]
fn a_planted_secret_is_found_and_redacted() {
    let fixture = webshop();
    let run = scan(&fixture.project(), &[]);
    assert_eq!((run.code, run.err.as_str()), (1, ""));
    let start = "P2  HIGH  AWS access key ID in a project file\n    \
                 where       shop-web/src/main/resources/application.properties:4\n";
    assert!(run.out.starts_with(start), "{}", run.out);
    assert!(run.out.contains("evidence    [REDACTED:aws-access-key]\n"));
    assert!(!run.out.contains("missing text"));
    assert!(run.out.lines().all(|l| l.chars().count() <= 80));
    let end = "Review incomplete: 1 finding, but not everything was checked.\n";
    assert!(run.out.ends_with(end));
}

/// FR-SEC-003, in every way to run a scan.
#[test]
fn no_secret_is_ever_shown() {
    let fixture = webshop();
    let project = fixture.project();
    let config = TempDir::new().unwrap();
    let small = config.path().join("small.toml");
    fs::write(&small, "[budget]\nmax_total_bytes = 1500\n").unwrap();
    let locked = project.join("shop-web/config");
    let mut runs = vec![
        scan(&project, &[]),
        scan(&project, &["--only", "secrets"]),
        scan(&project, &["--only", "code"]),
        scan(&project, &["--only", "nothing"]),
        scan(&project, &["--config", small.to_str().unwrap()]),
    ];
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    runs.push(scan(&project, &[]));
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
    let codes: Vec<i32> = runs.iter().map(|r| r.code).collect();
    assert_eq!(codes[..4], [1, 1, 3, 2]);
    assert!(runs[4].out.contains("limit reached (max_total_bytes)"));
    assert!(
        runs[5]
            .out
            .contains("incomplete: 1 directory could not be opened")
    );
    for run in &runs {
        assert_no_canary(run.all().as_bytes(), &fixture.canaries);
        assert_plain(&run.all());
    }
}

#[test]
fn hostile_names_are_shown_safely() {
    let key = Canary::new(CanaryKind::AwsAccessKey, 1);
    let mut names: Vec<Vec<u8>> = vec![
        b"\x1b[31mred".to_vec(),
        b"line\nNo issues found.".to_vec(),
        "gpj.\u{202e}exe".into(),
        Canary::new(CanaryKind::GithubToken, 2).value().into(),
        key.value().into(),
    ];
    // macOS refuses such names.
    if cfg!(target_os = "linux") {
        names.push(b"x\xff".to_vec());
    }
    let dir = TempDir::new().unwrap();
    for name in &names {
        fs::write(dir.path().join(OsStr::from_bytes(name)), key.value()).unwrap();
    }
    let run = scan(dir.path(), &[]);
    assert_eq!(run.code, 1);
    assert_eq!(run.out.matches("    where ").count(), names.len());
    assert_plain(&run.all());
    let canaries = [key, Canary::new(CanaryKind::GithubToken, 2)];
    assert_no_canary(run.all().as_bytes(), &canaries);
    for shown in [
        "\\u{1b}[31mred:1",
        "line\\u{a}No",
        "[REDACTED:github-token]:1",
    ] {
        assert!(run.out.contains(shown), "{}", run.out);
    }
}

/// A password has no shape of its own. It is recognised in a file name only
/// because the scan found it elsewhere, here in a URL.
#[test]
fn what_the_scan_found_is_redacted_in_names_too() {
    let password = "correct-horse-battery";
    let dir = TempDir::new().unwrap();
    let key = Canary::new(CanaryKind::AwsAccessKey, 1).value();
    fs::write(dir.path().join(format!("{password}.txt")), key).unwrap();
    let url = format!("https://shop:{password}@db.example.com/\n");
    fs::write(dir.path().join("url"), url).unwrap();
    let run = scan(dir.path(), &[]);
    assert!(
        run.out.contains("[REDACTED:url-credentials].txt:1"),
        "{}",
        run.out
    );
    assert!(!run.all().contains(password));
}

#[test]
fn findings_beyond_the_limit_are_mentioned() {
    let home = TempDir::new().unwrap();
    let config = home.path().join("c.toml");
    fs::write(&config, "[budget]\nmax_findings = 1\n").unwrap();
    let project = TempDir::new().unwrap();
    let key = Canary::new(CanaryKind::AwsAccessKey, 1).value();
    fs::write(project.path().join("f"), format!("{key}\n").repeat(5)).unwrap();
    let run = scan(project.path(), &["--config", config.to_str().unwrap()]);
    assert_eq!(run.code, 1);
    assert!(
        run.out
            .contains("a limit was reached: at least 1 finding\n")
    );
}

/// `tameng scan *`: the shell puts file names of the project here (design §7).
#[test]
fn arguments_are_never_repeated_as_they_are() {
    let token = Canary::new(CanaryKind::GithubToken, 1);
    let dir = TempDir::new().unwrap();
    let project = dir.path().to_str().unwrap();
    for bad in [
        format!("\u{1b}[31m{}", token.value()),
        format!("a\n{}\u{202e}", token.value()),
        format!("--{}\u{1b}", token.value()),
        format!("--only=\u{1b}{}", token.value()),
    ] {
        let bad = bad.as_str();
        for args in [
            vec![bad],
            vec!["scan", bad],
            vec!["scan", project, bad],
            vec!["scan", "--only", bad],
            vec!["scan", project, "--only", bad],
            vec!["scan", project, "--config", bad],
            vec!["scan", "--", bad],
        ] {
            let run = tameng(&args);
            assert!(run.code == 2 || args == ["scan", bad], "{args:?}");
            assert_plain(&run.all());
            assert_no_canary(run.all().as_bytes(), std::slice::from_ref(&token));
        }
    }
    let not_utf8 = [OsStr::new("scan"), OsStr::from_bytes(b"\xff\x1b")];
    let run = tameng(&not_utf8);
    assert_eq!(run.code, 2);
    assert!(
        run.err.contains("cannot scan \\xFF\\u{1b}: "),
        "{}",
        run.err
    );
}

#[test]
fn unusable_input_ends_with_2_and_a_reason() {
    let dir = TempDir::new().unwrap();
    let file = dir.path().join("file");
    fs::write(&file, "").unwrap();
    let missing = dir.path().join("missing");
    for (run, reason) in [
        (tameng::<&str>(&[]), "Usage: tameng"),
        (scan(&missing, &[]), "does not exist"),
        (scan(&file, &[]), "is not a directory"),
        (
            scan(dir.path(), &["--only", "x"]),
            "valid detectors are: code, dependencies",
        ),
        (
            scan(dir.path(), &["--config", missing.to_str().unwrap()]),
            "configuration file not found",
        ),
    ] {
        assert_eq!((run.code, run.out.as_str()), (2, ""));
        assert!(run.err.contains(reason), "{}", run.err);
    }
    let version = tameng(&["--version"]);
    assert_eq!((version.code, version.err.as_str()), (0, ""));
}

/// The project cannot configure Tameng, not even through a link (ADR-008 D1).
#[test]
fn a_configuration_from_the_project_is_refused() {
    let scene = hostile::config_linked_into_project().unwrap();
    let run = scan(
        &scene.scene.project(),
        &["--config", scene.config.to_str().unwrap()],
    );
    assert_eq!(run.code, 2);
    assert!(
        run.err.contains("inside the scanned directory"),
        "{}",
        run.err
    );
}

#[test]
fn settings_without_effect_are_mentioned() {
    let home = TempDir::new().unwrap();
    fs::create_dir(home.path().join("tameng")).unwrap();
    let project = TempDir::new().unwrap();
    let file = home.path().join("tameng/config.toml");
    fs::write(&file, "[report]\nlanguage = \"id\"\nformats = [\"pdf\"]\n").unwrap();
    let run = scan(project.path(), &["--config", file.to_str().unwrap()]);
    assert_eq!(run.code, 3);
    assert!(run.err.contains("only English text"));
    assert!(run.err.contains("report files are not available"));
}

/// Copies in the build output are not reported again.
#[test]
fn build_output_is_not_scanned() {
    let fixture = webshop();
    let copy = fixture.project().join("shop-web/target/classes");
    fs::create_dir_all(&copy).unwrap();
    let key = Canary::new(CanaryKind::AwsAccessKey, 1).value();
    fs::write(copy.join("application.properties"), key).unwrap();
    let run = scan(&fixture.project(), &[]);
    assert_eq!(run.out.matches("    where ").count(), 1);
    assert!(run.out.contains("not entered: 1 directory"));
}

/// The reader takes a few bytes and leaves, as `head` does.
#[test]
fn a_closed_pipe_is_not_an_error() {
    let dir = TempDir::new().unwrap();
    let key = Canary::new(CanaryKind::AwsAccessKey, 1).value();
    // Far more output than a pipe holds.
    fs::write(dir.path().join("keys"), format!("{key}\n").repeat(2000)).unwrap();
    let home = TempDir::new().unwrap();
    let mut child = command(home.path())
        .arg("scan")
        .arg(dir.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = child.stdout.take().unwrap();
    out.read_exact(&mut [0; 10]).unwrap();
    drop(out);
    let end = child.wait_with_output().unwrap();
    assert_eq!(end.status.code(), Some(1));
    assert_eq!(end.stderr, b"");
}
