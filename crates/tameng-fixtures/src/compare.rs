//! Compares a detector's findings with the answer key (design §4.1, §4.2).

use crate::{AnswerKey, Case, Expect, Place, Severity, Status};

/// How far a finding's line may be from the planted line (ADR-006 A2).
const LINE_TOLERANCE: u32 = 2;

/// At most this share of the traps may be flagged, in percent (ADR-006 A2).
const MAX_FLAGGED_TRAPS_PERCENT: usize = 20;

/// A finding, converted by the test of the crate that produced it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observed {
    /// The kind of weakness.
    pub class: String,
    /// Its severity.
    pub severity: Severity,
    /// Its CWE numbers.
    pub cwes: Vec<u32>,
    /// Where it is.
    pub at: ObservedAt,
}

/// Where a finding is.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum ObservedAt {
    File {
        path: String,
        line: u32,
    },
    Dependency {
        package: String,
        version: String,
        /// The advisory's ID and aliases.
        advisories: Vec<String>,
    },
    Git {
        commit: String,
        path: String,
        line: u32,
    },
}

/// A finding at the right place with the wrong rating.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mismatch {
    /// The case.
    pub case: String,
    /// What differs.
    pub what: &'static str,
}

/// The result for one detector on one fixture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// The status the key requires, or `None` if the key does not name the detector.
    pub expected_status: Option<Status>,
    /// The status the detector reported.
    pub status: Status,
    /// Cases that were found.
    pub found: Vec<String>,
    /// Cases that were missed (false negatives).
    pub missed: Vec<String>,
    /// Traps that were reported (false positives).
    pub flagged_traps: Vec<String>,
    /// All traps of this detector.
    pub traps: usize,
    /// Findings that match no case.
    pub unexpected: Vec<Observed>,
    /// Found, but rated differently.
    pub mismatches: Vec<Mismatch>,
}

impl Report {
    /// Whether the detector reported the status the key requires. If not, the
    /// other numbers mean nothing: a silent detector flags no trap.
    pub fn status_ok(&self) -> bool {
        self.expected_status == Some(self.status)
    }

    /// Whether every gate of design §4.2 is met.
    pub fn passes(&self) -> bool {
        self.status_ok()
            && self.missed.is_empty()
            && self.unexpected.is_empty()
            && self.mismatches.is_empty()
            && self.flagged_traps.len() * 100 <= self.traps * MAX_FLAGGED_TRAPS_PERCENT
    }
}

/// Compares the findings of `detector` with the key.
pub fn evaluate(key: &AnswerKey, detector: &str, status: Status, observed: &[Observed]) -> Report {
    let cases: Vec<&Case> = key.cases_of(detector).collect();
    let matched = assign(&cases, observed);

    let mut report = Report {
        expected_status: key.status.get(detector).copied(),
        status,
        found: Vec::new(),
        missed: Vec::new(),
        flagged_traps: Vec::new(),
        traps: cases
            .iter()
            .filter(|c| c.expect == Expect::NoFinding)
            .count(),
        unexpected: Vec::new(),
        mismatches: Vec::new(),
    };
    for (case, finding) in cases.iter().zip(&matched) {
        let id = case.id.clone();
        match (case.expect, finding.and_then(|i| observed.get(i))) {
            (Expect::Finding, Some(finding)) => {
                if case.severity != Some(finding.severity) {
                    report.mismatches.push(Mismatch {
                        case: id.clone(),
                        what: "severity",
                    });
                }
                if case.cwe.is_some_and(|cwe| !finding.cwes.contains(&cwe)) {
                    report.mismatches.push(Mismatch {
                        case: id.clone(),
                        what: "cwe",
                    });
                }
                report.found.push(id);
            }
            (Expect::Finding, None) => report.missed.push(id),
            (Expect::NoFinding, Some(_)) => report.flagged_traps.push(id),
            (Expect::NoFinding, None) => {}
        }
    }
    report.unexpected = observed
        .iter()
        .enumerate()
        .filter(|(i, _)| !matched.contains(&Some(*i)))
        .map(|(_, finding)| finding.clone())
        .collect();
    report
}

/// Gives each case at most one finding, and each finding to at most one case.
///
/// 1. Exact places first, so a finding on a trap's own line counts for the
///    trap and not for a planted weakness next to it.
/// 2. Then nearby lines, for planted weaknesses before traps.
fn assign(cases: &[&Case], observed: &[Observed]) -> Vec<Option<usize>> {
    let mut matched = vec![None; cases.len()];
    for (c, case) in cases.iter().enumerate() {
        let free = (0..observed.len()).find(|o| {
            !matched.contains(&Some(*o))
                && observed
                    .get(*o)
                    .is_some_and(|f| distance(case, f) == Some(0))
        });
        if let Some(slot) = matched.get_mut(c) {
            *slot = free;
        }
    }
    let exact: Vec<usize> = matched.iter().flatten().copied().collect();
    for expect in [Expect::Finding, Expect::NoFinding] {
        for (c, case) in cases.iter().enumerate() {
            if case.expect == expect && matched.get(c) == Some(&None) {
                let mut tried = exact.clone();
                place_nearby(c, cases, observed, &mut matched, &mut tried);
            }
        }
    }
    matched
}

/// Finds a nearby finding for case `c`. If the finding is taken, its case is
/// asked to move to another one (an "augmenting path"). This way the result
/// does not depend on the order of cases or findings.
fn place_nearby(
    c: usize,
    cases: &[&Case],
    observed: &[Observed],
    matched: &mut Vec<Option<usize>>,
    tried: &mut Vec<usize>,
) -> bool {
    let Some(case) = cases.get(c) else {
        return false;
    };
    let mut candidates: Vec<(u32, usize)> = observed
        .iter()
        .enumerate()
        .filter_map(|(o, finding)| Some((distance(case, finding)?, o)))
        .collect();
    candidates.sort_unstable();
    for (_, o) in candidates {
        if tried.contains(&o) {
            continue;
        }
        tried.push(o);
        let holder = matched.iter().position(|m| *m == Some(o));
        if holder.is_none_or(|h| place_nearby(h, cases, observed, matched, tried)) {
            if let Some(slot) = matched.get_mut(c) {
                *slot = Some(o);
            }
            return true;
        }
    }
    false
}

/// The number of lines between a case and a finding, or `None` if they cannot
/// be the same thing.
fn distance(case: &Case, finding: &Observed) -> Option<u32> {
    if case.class != finding.class {
        return None;
    }
    let near = |a: u32, b: u32| Some(a.abs_diff(b)).filter(|d| *d <= LINE_TOLERANCE);
    match (&case.at, &finding.at) {
        (
            Place::File { path, line, .. },
            ObservedAt::File {
                path: seen_path,
                line: seen,
            },
        ) if path == seen_path => near(*line, *seen),
        (
            Place::Git { commit, path, line },
            ObservedAt::Git {
                commit: seen_commit,
                path: seen_path,
                line: seen,
            },
        ) if commit == seen_commit && path == seen_path => near(*line, *seen),
        (
            Place::Dependency {
                package,
                version,
                advisories,
            },
            ObservedAt::Dependency {
                package: seen_package,
                version: seen_version,
                advisories: seen,
            },
        ) if package == seen_package && version == seen_version => {
            let shared = advisories.is_empty() || advisories.iter().any(|a| seen.contains(a));
            shared.then_some(0)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A key for `code` with findings (`+line`) and traps (`-line`) in `A.java`.
    fn key(lines: &[i32]) -> AnswerKey {
        let mut text = String::from("schema = 1\n");
        for line in lines {
            let (expect, severity) = if *line > 0 {
                ("finding", "severity = \"high\"\ncwe = 89")
            } else {
                ("no-finding", "")
            };
            let n = line.abs();
            text.push_str(&format!(
                "[[case]]\nid = \"L{n}\"\nexpect = \"{expect}\"\ndetector = \"code\"\nclass = \"sql\"\n\
                 {severity}\nwhy = \"\"\nat = {{ kind = \"file\", path = \"A.java\", line = {n}, contains = \"\" }}\n"
            ));
        }
        text.push_str("[status]\ncode = \"complete\"\n");
        AnswerKey::parse(&text).unwrap()
    }

    fn at(line: u32) -> Observed {
        Observed {
            class: "sql".into(),
            severity: Severity::High,
            cwes: vec![89],
            at: ObservedAt::File {
                path: "A.java".into(),
                line,
            },
        }
    }

    fn run(cases: &[i32], findings: &[u32]) -> Report {
        let observed: Vec<Observed> = findings.iter().map(|l| at(*l)).collect();
        evaluate(&key(cases), "code", Status::Complete, &observed)
    }

    #[test]
    fn all_found_passes() {
        let report = run(&[10, 20, -30], &[10, 21]);
        assert_eq!(report.found, ["L10", "L20"]);
        assert!(report.passes(), "{report:?}");
    }

    #[test]
    fn the_line_tolerance_is_two() {
        assert!(run(&[10], &[8]).passes());
        assert!(run(&[10], &[12]).passes());
        let report = run(&[10], &[13]);
        assert_eq!(report.missed, ["L10"]);
        assert_eq!(report.unexpected.len(), 1);
    }

    #[test]
    fn one_finding_never_satisfies_two_neighbouring_cases() {
        let report = run(&[10, 11], &[10]);
        assert_eq!(report.found, ["L10"]);
        assert_eq!(report.missed, ["L11"]);
        assert!(run(&[10, 11], &[10, 11]).passes());
    }

    #[test]
    fn two_findings_never_share_one_case() {
        let report = run(&[10], &[10, 11]);
        assert_eq!(report.found, ["L10"]);
        assert_eq!(report.unexpected, [at(11)]);
        assert!(!report.passes());
    }

    #[test]
    fn a_case_gives_way_when_that_lets_both_be_found() {
        // Line 4 is near both cases; line 1 is near case 3 only.
        for findings in [[4, 1], [1, 4]] {
            assert!(run(&[3, 5], &findings).passes());
            assert!(run(&[5, 3], &findings).passes());
        }
    }

    #[test]
    fn a_finding_on_the_trap_counts_for_the_trap() {
        let report = run(&[10, -12], &[12]);
        assert_eq!(report.missed, ["L10"]);
        assert_eq!(report.flagged_traps, ["L12"]);
    }

    #[test]
    fn a_silent_detector_does_not_pass() {
        let key = key(&[-10]);
        let report = evaluate(&key, "code", Status::Unavailable, &[]);
        assert!(report.flagged_traps.is_empty());
        assert!(!report.passes());
        assert!(!evaluate(&key, "secrets", Status::Complete, &[]).passes());
    }

    #[test]
    fn at_most_a_fifth_of_the_traps_may_be_flagged() {
        let traps = [-10, -20, -30, -40, -50];
        assert!(run(&traps, &[10]).passes());
        assert!(!run(&traps, &[10, 20]).passes());
        assert!(!run(&traps[..4], &[10]).passes());
    }

    #[test]
    fn a_wrong_rating_is_a_mismatch_not_a_miss() {
        let mut finding = at(10);
        finding.severity = Severity::Low;
        finding.cwes.clear();
        let report = evaluate(&key(&[10]), "code", Status::Complete, &[finding]);
        assert_eq!(report.found, ["L10"]);
        let what: Vec<_> = report.mismatches.iter().map(|m| m.what).collect();
        assert_eq!(what, ["severity", "cwe"]);
        assert!(!report.passes());
    }

    #[test]
    fn a_different_class_or_file_is_unexpected() {
        let mut class = at(10);
        class.class = "xxe".into();
        let mut file = at(10);
        file.at = ObservedAt::File {
            path: "B.java".into(),
            line: 10,
        };
        let report = evaluate(&key(&[10]), "code", Status::Complete, &[class, file]);
        assert_eq!(report.missed, ["L10"]);
        assert_eq!(report.unexpected.len(), 2);
    }

    #[test]
    fn dependencies_match_on_version_and_a_shared_advisory() {
        let key = AnswerKey::parse(
            r#"
schema = 1
[[case]]
id = "D"
expect = "finding"
detector = "dependencies"
class = "vulnerable-dependency"
severity = "critical"
why = ""
at = { kind = "dependency", package = "g:a", version = "1", advisories = ["CVE-1", "GHSA-1"] }
[status]
dependencies = "complete"
"#,
        )
        .unwrap();
        let passes = |version: &str, advisory: &str| {
            let finding = Observed {
                class: "vulnerable-dependency".into(),
                severity: Severity::Critical,
                cwes: vec![],
                at: ObservedAt::Dependency {
                    package: "g:a".into(),
                    version: version.into(),
                    advisories: vec![advisory.into(), "OTHER".into()],
                },
            };
            evaluate(&key, "dependencies", Status::Complete, &[finding]).passes()
        };
        assert!(passes("1", "GHSA-1"));
        assert!(!passes("2", "GHSA-1"));
        assert!(!passes("1", "CVE-2"));
    }
}
