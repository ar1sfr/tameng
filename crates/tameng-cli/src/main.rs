//! The `tameng` command-line program. Design: `docs/design/tameng-cli.md`.

#![forbid(unsafe_code)]

mod args;
mod messages;
mod registry;
mod terminal;
#[cfg(test)]
mod tests;

use std::ffi::OsString;
use std::io::{self, BufWriter, ErrorKind, Write};
use std::process::ExitCode;

use clap::Parser;
use tameng_core::{
    Config, ConfigError, ConfigSource, Detector, Language, ReportConfig, Sanitiser, ScanEnv,
    ScanError, ScanOutcome, ScanRoot, ScanRootError, SecretRules, SecretRulesError, Selection,
    Verdict, load_config, run_scan,
};

use args::{Args, Command, ScanArgs};
use registry::Maven;

/// Everything selected was checked, and nothing was found: the only "all clear".
const CLEAN: u8 = 0;
/// There are findings.
const FINDINGS: u8 = 1;
/// The scan could not be done. `clap` uses the same code for wrong arguments.
const FAILED: u8 = 2;
/// Nothing was found, but not everything was checked.
const INCOMPLETE: u8 = 3;

/// Why there is no result. Each message is chosen here, because the text of an
/// arbitrary error may contain project content (design §9).
#[derive(Debug, thiserror::Error)]
enum CliError {
    #[error(transparent)]
    Rules(#[from] SecretRulesError),
    #[error("cannot scan {path}: {error}")]
    Root {
        path: tameng_core::SafeText,
        error: ScanRootError,
    },
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Scan(#[from] ScanError),
}

fn main() -> ExitCode {
    let mut out = BufWriter::new(io::stdout().lock());
    let code = run(std::env::args_os(), &mut out, &mut io::stderr().lock());
    ExitCode::from(code)
}

/// The whole program, with its outputs as parameters so that tests can see them.
fn run(args: impl Iterator<Item = OsString>, out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    // The program's own name appears in help texts. It is set here, because
    // whoever starts the program can choose it.
    let args = std::iter::once(OsString::from("tameng")).chain(args.skip(1));
    let command = match Args::try_parse_from(args) {
        Ok(args) => args.command,
        Err(message) if message.use_stderr() => {
            let _ = write!(err, "{message}");
            return FAILED;
        }
        // `--help` and `--version`.
        Err(message) => {
            let written = write!(out, "{message}").and_then(|()| out.flush());
            return after_writing(written, CLEAN, err);
        }
    };
    let Command::Scan(args) = command;
    match scan(&args, registry::detectors, err) {
        Ok((outcome, sanitiser)) => {
            let written = terminal::write(out, &outcome, &sanitiser).and_then(|()| out.flush());
            after_writing(written, exit_code(&outcome), err)
        }
        Err(error) => {
            let _ = writeln!(err, "error: {error}");
            FAILED
        }
    }
}

/// Runs the scan. The sanitiser knows every secret that was found, so nothing
/// from the project may be written before this returns.
fn scan(
    args: &ScanArgs,
    detectors: impl Fn(&SecretRules) -> Vec<Box<dyn Detector>>,
    err: &mut dyn Write,
) -> Result<(ScanOutcome, Sanitiser), CliError> {
    let rules = SecretRules::new()?;
    let root = ScanRoot::open(&args.path).map_err(|error| CliError::Root {
        path: Sanitiser::new(rules.clone(), []).argument(args.path.as_os_str()),
        error,
    })?;
    let (config, source) = load_config(args.config.as_deref(), &root)?;
    if source != ConfigSource::Default {
        mention_unused_settings(&config, err);
    }

    let detectors = detectors(&rules);
    let detectors: Vec<&dyn Detector> = detectors.iter().map(AsRef::as_ref).collect();
    let selection = args.only.as_deref().map_or(Selection::All, Selection::Only);
    let env = ScanEnv::new(&root, &config);
    let outcome = run_scan(&env, &[&Maven], &detectors, selection)?;
    let sanitiser = Sanitiser::new(rules, &outcome.secrets);
    Ok((outcome, sanitiser))
}

/// Settings that are valid but have no effect yet (design §8).
fn mention_unused_settings(config: &Config, err: &mut dyn Write) {
    if config.report.language != Language::En {
        let _ = writeln!(err, "note: only English text is available so far");
    }
    if config.report.formats != ReportConfig::default().formats {
        let _ = writeln!(err, "note: report files are not available yet");
    }
}

fn exit_code(outcome: &ScanOutcome) -> u8 {
    if !outcome.findings.is_empty() || outcome.findings_dropped > 0 {
        FINDINGS
    } else if outcome.verdict() == Verdict::Complete {
        CLEAN
    } else {
        INCOMPLETE
    }
}

/// A reader that stops early, as in `tameng scan | head`, is not an error. Any
/// other problem is: the result did not arrive.
fn after_writing(written: io::Result<()>, code: u8, err: &mut dyn Write) -> u8 {
    match written {
        Err(error) if error.kind() != ErrorKind::BrokenPipe => {
            let _ = writeln!(err, "error: cannot write the output: {}", error.kind());
            FAILED
        }
        _ => code,
    }
}
