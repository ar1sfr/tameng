//! Secrets with a known shape (design §16.5). The sanitiser and the secrets
//! detector use the same rules, so whatever is detected is also redacted.

use std::fmt;
use std::ops::Range;

use regex::bytes::{Regex, RegexBuilder};

/// The kind of a secret, e.g. `aws-access-key`. Compiled into Tameng, so it is
/// safe to show.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SecretKind(&'static str);

impl SecretKind {
    /// Creates a kind.
    pub const fn new(name: &'static str) -> Self {
        Self(name)
    }

    /// The name.
    pub const fn as_str(&self) -> &'static str {
        self.0
    }
}

/// A secret found in the project. A detector hands it to the sink, so that the
/// sanitiser removes it from everything that is shown. `Debug` hides it.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SecretValue {
    kind: SecretKind,
    value: Vec<u8>,
}

impl SecretValue {
    /// Wraps the exact bytes found in a file.
    pub fn new(kind: SecretKind, value: &[u8]) -> Self {
        Self {
            kind,
            value: value.to_vec(),
        }
    }

    /// Its kind.
    pub fn kind(&self) -> SecretKind {
        self.kind
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.value
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SecretValue({}, <{} bytes>)",
            self.kind.0,
            self.value.len()
        )
    }
}

/// Where a rule matched: the bytes of the secret itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretMatch {
    /// What it is.
    pub kind: SecretKind,
    /// Where it is in the searched bytes.
    pub range: Range<usize>,
}

/// The rules could not be compiled. This is a bug in Tameng; without rules
/// nothing may be shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("internal error: the secret rules are not valid")]
pub struct SecretRulesError;

/// Kind and pattern. If a pattern has a group, the group is the secret.
///
/// The patterns prefer matching too much over too little: a wrong redaction
/// costs some readability, a missed one leaks a secret.
const PATTERNS: &[(&str, &str)] = &[
    ("aws-access-key", "(?:AKIA|ASIA)[A-Z0-9]{16}"),
    (
        "github-token",
        "(?:gh[pousr]_[A-Za-z0-9_]{36,}|github_pat_[A-Za-z0-9_]{22,})",
    ),
    // Up to the end of the text if the closing line is missing.
    (
        "private-key",
        r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----|\z)",
    ),
    // To the last `@`, because a password may contain one.
    ("url-credentials", r#"://[^\s/:@"'<>]*:([^\s"'<>]+)@"#),
];

/// The compiled rules. Matching takes time proportional to the input, whatever
/// the input is (O-13), so hostile text cannot stall a scan.
#[derive(Debug, Clone)]
pub struct SecretRules {
    rules: Vec<(SecretKind, Regex)>,
}

impl SecretRules {
    /// Compiles the rules.
    pub fn new() -> Result<Self, SecretRulesError> {
        let rules = PATTERNS
            .iter()
            .map(|(name, pattern)| {
                let regex = RegexBuilder::new(pattern)
                    .unicode(false)
                    .dot_matches_new_line(true)
                    .build()
                    .map_err(|_| SecretRulesError)?;
                Ok((SecretKind(name), regex))
            })
            .collect::<Result<_, _>>()?;
        Ok(Self { rules })
    }

    /// Every match, by position. Matches of different rules may overlap.
    pub fn find(&self, text: &[u8]) -> Vec<SecretMatch> {
        let mut found: Vec<SecretMatch> = self
            .rules
            .iter()
            .flat_map(|(kind, regex)| {
                regex.captures_iter(text).filter_map(|captures| {
                    let secret = captures.get(1).or_else(|| captures.get(0))?;
                    Some(SecretMatch {
                        kind: *kind,
                        range: secret.range(),
                    })
                })
            })
            .collect();
        found.sort_by_key(|m| (m.range.start, m.range.end, m.kind));
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tameng_fixtures::{Canary, CanaryKind};

    fn find(text: &[u8]) -> Vec<(&'static str, String)> {
        SecretRules::new()
            .unwrap()
            .find(text)
            .into_iter()
            .map(|m| {
                let secret = String::from_utf8_lossy(&text[m.range]).into_owned();
                (m.kind.as_str(), secret)
            })
            .collect()
    }

    #[test]
    fn known_shapes_are_found_between_arbitrary_bytes() {
        for kind in [
            CanaryKind::AwsAccessKey,
            CanaryKind::GithubToken,
            CanaryKind::PrivateKey,
        ] {
            let value = Canary::new(kind, 1).value();
            let text = [b"\xff key=", value.as_bytes(), b"; \xfe"].concat();
            assert_eq!(find(&text), [(kind.name(), value)]);
        }
    }

    #[test]
    fn only_the_password_of_a_url_is_the_secret() {
        let password = Canary::new(CanaryKind::Password, 1).value();
        let url = format!("jdbc:postgresql://shop:{password}@db/shop");
        assert_eq!(find(url.as_bytes()), [("url-credentials", password)]);
        assert_eq!(
            find(b"http://u:p@ss@host/"),
            [("url-credentials", "p@ss".to_owned())]
        );
    }

    #[test]
    fn an_unfinished_private_key_is_found_to_the_end() {
        let value = Canary::new(CanaryKind::PrivateKey, 1).value();
        let start = &value[..100];
        assert_eq!(find(start.as_bytes()), [("private-key", start.to_owned())]);
    }

    #[test]
    fn ordinary_text_has_no_matches() {
        for text in [
            "AKIA",
            "-----BEGIN CERTIFICATE-----",
            "http://maven.apache.org/POM/4.0.0",
            "https://localhost:8080/a",
            "ghp_short",
            "src/main/java/App.java",
        ] {
            assert!(find(text.as_bytes()).is_empty(), "{text}");
        }
    }

    #[test]
    fn debug_hides_the_value() {
        let value = SecretValue::new(SecretKind::new("password"), b"CANARY");
        assert_eq!(format!("{value:?}"), "SecretValue(password, <6 bytes>)");
    }
}
