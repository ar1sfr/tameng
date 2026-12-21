//! The answer key: what a scanner must and must not find (design §4).

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;

use crate::FixtureError;

/// The detectors an answer key may name (tameng-core design §15.4).
pub const DETECTORS: [&str; 5] = [
    "code",
    "dependencies",
    "dependency-sources",
    "malicious",
    "secrets",
];

const SCHEMA: u32 = 1;

/// The answer key of one fixture.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnswerKey {
    schema: u32,
    /// The cases, in file order.
    #[serde(rename = "case")]
    pub cases: Vec<Case>,
    /// The status each detector must report.
    pub status: BTreeMap<String, Status>,
}

/// One planted weakness, or one trap.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    /// Stable identifier, never reused.
    pub id: String,
    /// Whether a finding is wanted here.
    pub expect: Expect,
    /// The detector it belongs to.
    pub detector: String,
    /// The kind of weakness, e.g. `sql-injection`.
    pub class: String,
    /// The expected severity. Present for findings, absent for traps.
    pub severity: Option<Severity>,
    /// The expected CWE number, if one applies.
    pub cwe: Option<u32>,
    /// One line for the reader.
    pub why: String,
    /// Where it is.
    pub at: Place,
}

/// What a case expects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Expect {
    /// The scanner must report it.
    Finding,
    /// A trap: safe code that looks dangerous. The scanner must stay silent.
    NoFinding,
}

/// Expected severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[allow(missing_docs)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Unknown,
}

/// How complete a detector's run was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[allow(missing_docs)]
pub enum Status {
    Complete,
    Partial,
    Unavailable,
    Failed,
}

/// Where a case is.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Place {
    /// A line in a file.
    File {
        /// Relative to the project, with `/`.
        path: String,
        /// The line, from 1.
        line: u32,
        /// Text on that line, so that an edit cannot shift the line unnoticed.
        contains: String,
    },
    /// A resolved dependency.
    Dependency {
        /// `groupId:artifactId`.
        package: String,
        /// The version.
        version: String,
        /// Accepted advisory IDs and aliases. Empty when none applies.
        advisories: Vec<String>,
    },
    /// A line in a file of an earlier commit. Used from P4.4.
    Git {
        /// The label of the commit in the fixture's history script.
        commit: String,
        /// Relative to the project, with `/`.
        path: String,
        /// The line, from 1.
        line: u32,
    },
}

impl AnswerKey {
    /// Reads and checks a key.
    pub fn parse(text: &str) -> Result<Self, FixtureError> {
        let key: Self = toml::from_str(text).map_err(|e| FixtureError::Key(e.to_string()))?;
        key.check().map_err(FixtureError::Key)?;
        Ok(key)
    }

    /// The cases of one detector.
    pub fn cases_of(&self, detector: &str) -> impl Iterator<Item = &Case> {
        self.cases.iter().filter(move |c| c.detector == detector)
    }

    fn check(&self) -> Result<(), String> {
        if self.schema != SCHEMA {
            return Err(format!("schema {} is not supported", self.schema));
        }
        for detector in self.status.keys() {
            if !DETECTORS.contains(&detector.as_str()) {
                return Err(format!("[status]: unknown detector `{detector}`"));
            }
        }
        let mut ids = BTreeSet::new();
        for case in &self.cases {
            let id = &case.id;
            if !ids.insert(id) {
                return Err(format!("{id}: the ID is used twice"));
            }
            if !DETECTORS.contains(&case.detector.as_str()) {
                return Err(format!("{id}: unknown detector `{}`", case.detector));
            }
            if !self.status.contains_key(&case.detector) {
                return Err(format!("{id}: [status] has no `{}`", case.detector));
            }
            match case.expect {
                Expect::Finding if case.severity.is_none() => {
                    return Err(format!("{id}: a finding needs a severity"));
                }
                Expect::NoFinding if case.severity.is_some() || case.cwe.is_some() => {
                    return Err(format!("{id}: a trap has no severity or CWE"));
                }
                _ => {}
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = r#"
schema = 1
[[case]]
id = "A-1"
expect = "finding"
detector = "secrets"
class = "password"
severity = "high"
cwe = 798
why = "x"
at = { kind = "file", path = "a.txt", line = 1, contains = "p" }
[status]
secrets = "complete"
"#;

    fn error(text: &str) -> String {
        AnswerKey::parse(text).unwrap_err().to_string()
    }

    #[test]
    fn a_valid_key_is_read() {
        let key = AnswerKey::parse(GOOD).unwrap();
        assert_eq!(key.cases.len(), 1);
        assert_eq!(key.status["secrets"], Status::Complete);
        assert_eq!(key.cases_of("secrets").count(), 1);
        assert_eq!(key.cases_of("code").count(), 0);
    }

    #[test]
    fn mistakes_are_rejected() {
        let cases = [
            ("schema = 1", "schema = 2", "schema 2"),
            ("cwe = 798", "cew = 798", "cew"),
            ("line = 1", "lien = 1", "lien"),
            ("severity = \"high\"", "", "needs a severity"),
            ("\"finding\"", "\"no-finding\"", "a trap has no severity"),
            (
                "detector = \"secrets\"",
                "detector = \"x\"",
                "unknown detector",
            ),
            ("secrets = \"complete\"", "", "has no `secrets`"),
            (
                "secrets = \"complete\"",
                "secret = \"complete\"",
                "`secret`",
            ),
        ];
        for (from, to, expected) in cases {
            assert!(GOOD.contains(from), "{from}");
            let message = error(&GOOD.replace(from, to));
            assert!(message.contains(expected), "{expected}: {message}");
        }
    }

    #[test]
    fn ids_are_unique() {
        let case = &GOOD[GOOD.find("[[case]]").unwrap()..GOOD.find("[status]").unwrap()];
        let twice = GOOD.replace("[status]", &format!("{case}[status]"));
        assert!(error(&twice).contains("used twice"));
    }
}
