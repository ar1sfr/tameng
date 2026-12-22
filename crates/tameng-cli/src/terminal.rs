//! The result of a scan as plain text (design §4). No colour and no escape
//! sequences: the output is the same in a terminal, a file and a CI log.

use std::collections::BTreeMap;
use std::io::{self, Write};

use tameng_core::{
    Category, Completeness, Confidence, DetectorError, DetectorRunStatus, EcosystemId, Evidence,
    Finding, Incompleteness, LineSpan, Location, Priority, ProjectInventory, Reference, Sanitiser,
    ScanOutcome, Severity, Text, UnavailableCheck, Verdict, priority,
};

use crate::messages;

/// Lines of Tameng's own text are broken before this column. Text from the
/// project is not: its length is limited by the sanitiser.
const WIDTH: usize = 80;
/// Where the values of a finding start.
const INDENT: usize = 16;

/// Writes the findings first and the conclusion last, because the end is what
/// stays visible.
pub fn write(out: &mut dyn Write, outcome: &ScanOutcome, clean: &Sanitiser) -> io::Result<()> {
    for finding in &outcome.findings {
        write_finding(out, finding, clean)?;
    }

    writeln!(out, "Checks")?;
    let width = outcome.runs.iter().map(|r| r.id.as_str().len()).max();
    for run in &outcome.runs {
        let status = status(&run.status, clean);
        let width = width.unwrap_or(0) + 2;
        writeln!(out, "  {:width$}{status}", run.id.as_str())?;
    }
    writeln!(out)?;

    write_project(out, &outcome.inventory)?;
    // At least: a check stops at the limit, so nobody counts the rest.
    if outcome.findings_dropped > 0 {
        let dropped = count(outcome.findings_dropped, "finding", "findings");
        writeln!(
            out,
            "Not shown because a limit was reached: at least {dropped}\n"
        )?;
    }
    writeln!(out, "{}", conclusion(outcome))
}

fn write_finding(out: &mut dyn Write, finding: &Finding, clean: &Sanitiser) -> io::Result<()> {
    let priority = match priority(finding) {
        Priority::P1 => "P1",
        Priority::P2 => "P2",
        Priority::P3 => "P3",
        Priority::P4 => "P4",
    };
    let severity = match finding.severity {
        Severity::Critical => "CRITICAL",
        Severity::High => "HIGH",
        Severity::Medium => "MEDIUM",
        Severity::Low => "LOW",
        Severity::Unknown => "SEVERITY UNKNOWN",
    };
    let title = text(&finding.title, clean);
    writeln!(out, "{priority}  {severity}  {title}")?;

    let confidence = match finding.confidence {
        Confidence::High => "high",
        Confidence::Medium => "medium",
        Confidence::Low => "low",
    };
    let references: Vec<String> = finding
        .references
        .iter()
        .map(|r| reference(r, clean))
        .collect();
    field(out, "where", &location(&finding.location, clean))?;
    field(out, "rule", finding.rule.as_str())?;
    field(out, "confidence", confidence)?;
    if let Some(evidence) = evidence(finding) {
        field(out, "evidence", &evidence)?;
    }
    own_text(out, "why", &finding.description, clean)?;
    own_text(out, "fix now", &finding.mitigation.short_term, clean)?;
    if let Some(lasting) = &finding.mitigation.long_term {
        own_text(out, "fix lasting", lasting, clean)?;
    }
    if !references.is_empty() {
        field(out, "see", &references.join(", "))?;
    }
    writeln!(out)
}

fn field(out: &mut dyn Write, label: &str, value: &str) -> io::Result<()> {
    writeln!(out, "    {label:12}{value}")
}

/// A field with a longer text, broken into lines between words.
fn own_text(out: &mut dyn Write, label: &str, value: &Text, clean: &Sanitiser) -> io::Result<()> {
    let value = text(value, clean);
    let mut label = label;
    let mut line = String::new();
    for word in value.split(' ') {
        let length = line.chars().count() + 1 + word.chars().count();
        if !line.is_empty() && INDENT + length > WIDTH {
            field(out, label, &line)?;
            label = "";
            line.clear();
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    field(out, label, &line)
}

fn text(text: &Text, clean: &Sanitiser) -> String {
    match text {
        Text::Message { id, .. } => match messages::text(*id) {
            Some(text) => text.to_owned(),
            None => format!("(missing text: {})", id.as_str()),
        },
        Text::Untrusted(text) => clean.text(text).to_string(),
    }
}

fn location(location: &Location, clean: &Sanitiser) -> String {
    let line = |span: &Option<LineSpan>| match span {
        Some(span) => format!(":{}", span.start()),
        None => String::new(),
    };
    match location {
        Location::File { path, span } => format!("{}{}", clean.path(path), line(span)),
        Location::GitHistory { commit, path, span } => {
            format!("{}{} in commit {commit}", clean.path(path), line(span))
        }
        Location::Dependency { chain, declared_in } => {
            let chain: Vec<String> = chain.iter().map(|p| clean.package(p).to_string()).collect();
            let declared = match declared_in {
                Some(path) => format!(" (declared in {})", clean.path(path)),
                None => String::new(),
            };
            format!("{}{declared}", chain.join(" > "))
        }
        _ => "(a place this version cannot show)".to_owned(),
    }
}

/// What can be said about the evidence. The value of a secret is never part of
/// a finding, so its kind is named instead (ADR-008 D4).
fn evidence(finding: &Finding) -> Option<String> {
    if finding.category == Category::Secret {
        let rule = finding.rule.as_str();
        let kind = rule.strip_prefix("secrets.").unwrap_or(rule);
        return Some(format!("[REDACTED:{kind}]"));
    }
    match finding.evidence {
        Evidence::None => None,
        Evidence::Snippet(_) | Evidence::Omitted(_) => {
            Some("not shown; open the file to see it".to_owned())
        }
    }
}

fn reference(reference: &Reference, clean: &Sanitiser) -> String {
    match reference {
        Reference::Cve(id) => id.to_string(),
        Reference::Ghsa(id) => id.to_string(),
        Reference::OsvId(id) => id.to_string(),
        Reference::Cwe(number) => format!("CWE-{number}"),
        Reference::Owasp(entry) => format!("OWASP {entry}"),
        Reference::Url(url) => clean.url(url).to_string(),
        _ => "(a reference this version cannot show)".to_owned(),
    }
}

fn status(status: &DetectorRunStatus, clean: &Sanitiser) -> String {
    match status {
        DetectorRunStatus::Complete => "complete".to_owned(),
        DetectorRunStatus::Partial { reasons } => format!("partial: {}", list(reasons)),
        DetectorRunStatus::Unavailable { reason } => format!("not run: {}", unavailable(*reason)),
        DetectorRunStatus::Failed { error } => match error {
            DetectorError::Io { path, .. } => format!("failed: {error}: {}", clean.path(path)),
            _ => format!("failed: {error}"),
        },
    }
}

fn unavailable(reason: UnavailableCheck) -> &'static str {
    match reason {
        UnavailableCheck::NotBuiltYet => "not built yet",
        UnavailableCheck::NoSupportedProject => "no supported build file in this project",
        UnavailableCheck::DiscoveryIncomplete => {
            "no supported build file found, but not everything was looked at"
        }
        UnavailableCheck::NoUsableGraph => "the build files gave no dependency list",
        UnavailableCheck::DependencyResolutionFailed => "the dependencies could not be resolved",
        UnavailableCheck::Database(_) => "the vulnerability database cannot be used",
        _ => "for a reason this version cannot name",
    }
}

fn list(reasons: &[Incompleteness]) -> String {
    let reasons: Vec<String> = reasons.iter().map(|r| incomplete(*r)).collect();
    reasons.join("; ")
}

fn incomplete(reason: Incompleteness) -> String {
    match reason {
        Incompleteness::LimitReached(limit) => format!("limit reached ({})", limit.key()),
        Incompleteness::UnreadableDirectories { count: n } => {
            format!(
                "{} could not be opened",
                count(n, "directory", "directories")
            )
        }
        Incompleteness::UnreadableEntries { count: n } => {
            format!("{} could not be examined", count(n, "entry", "entries"))
        }
        Incompleteness::SkippedFiles { count: n } => {
            format!(
                "{} could not be read or too large",
                count(n, "file", "files")
            )
        }
        Incompleteness::LimitedRules => "only some of the planned rules exist".to_owned(),
        Incompleteness::ProjectDetection => "not every file was found".to_owned(),
        Incompleteness::DependencyResolution => "some dependencies are unknown".to_owned(),
        Incompleteness::UnresolvedManifests { count: n } => {
            let files = count(n, "build file", "build files");
            format!("no dependency list for {files}")
        }
        _ => "a reason this version cannot name".to_owned(),
    }
}

/// What was looked at, and what was not (FR-GEN-003).
fn write_project(out: &mut dyn Write, inventory: &ProjectInventory) -> io::Result<()> {
    writeln!(out, "Project")?;
    writeln!(out, "  {}", count(inventory.files.len(), "file", "files"))?;
    if inventory.has_supported_project() {
        let maven = inventory.manifests_of(EcosystemId::Maven).len();
        let files = count(maven, "build file", "build files");
        writeln!(out, "  Maven: {files}")?;
    } else {
        writeln!(out, "  no supported build file (Maven) found")?;
    }
    let mut unsupported: BTreeMap<&str, usize> = BTreeMap::new();
    for manifest in &inventory.unsupported {
        *unsupported.entry(manifest.label).or_default() += 1;
    }
    for (label, n) in unsupported {
        let files = count(n, "build file", "build files");
        writeln!(out, "  not supported yet: {label} ({files})")?;
    }
    if inventory.skipped_directories > 0 {
        let n = count(inventory.skipped_directories, "directory", "directories");
        let which = "version control, downloaded packages or build output";
        writeln!(out, "  not entered: {n} ({which})")?;
    }
    if inventory.skipped_symlinks > 0 {
        let n = count(
            inventory.skipped_symlinks,
            "symbolic link",
            "symbolic links",
        );
        writeln!(out, "  not followed: {n}")?;
    }
    if let Completeness::Partial { reasons } = &inventory.completeness {
        writeln!(out, "  incomplete: {}", list(reasons))?;
    }
    writeln!(out)
}

/// The last line. "No issues" is said only when everything was checked.
fn conclusion(outcome: &ScanOutcome) -> String {
    let n = outcome.findings.len();
    let findings = count(n, "finding", "findings");
    match (outcome.verdict(), n, outcome.findings_dropped) {
        (Verdict::Complete, 0, _) => {
            "No issues found. All selected checks were complete.".to_owned()
        }
        (Verdict::Complete, ..) => format!("{findings}. All selected checks were complete."),
        (Verdict::Incomplete, 0, 0) => {
            "Review incomplete: no findings so far, but not everything was checked.".to_owned()
        }
        (Verdict::Incomplete, 0, _) => {
            "Review incomplete: there are findings, but a limit prevented showing them.".to_owned()
        }
        (Verdict::Incomplete, ..) => {
            format!("Review incomplete: {findings}, but not everything was checked.")
        }
    }
}

fn count<N: PartialEq + From<u8> + std::fmt::Display>(n: N, one: &str, many: &str) -> String {
    let noun = if n == N::from(1) { one } else { many };
    format!("{n} {noun}")
}
