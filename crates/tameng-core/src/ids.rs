//! Identifiers: rules, findings, advisories, weaknesses and commits.
//!
//! Advisory identifiers come from downloaded data, but they are validated
//! against a strict character set, so a valid identifier is safe to display.

use std::fmt;

use crate::ValidationError;

/// Identifier of a Tameng rule, e.g. `secrets.aws-access-key`. Compiled into Tameng.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RuleId(&'static str);

impl RuleId {
    /// Creates a rule identifier.
    pub const fn new(id: &'static str) -> Self {
        Self(id)
    }

    /// The identifier.
    pub const fn as_str(&self) -> &'static str {
        self.0
    }
}

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

/// The stable identity of a finding: the same issue has the same key in every
/// scan (design §3.5). It is the last tie-breaker of the ranking, which makes
/// the order total.
///
/// The key is built from the rule and *parts* chosen by the detector, such as
/// a path or a package identity. A secret finding must never use the secret
/// value as a part. Because parts can be untrusted, the key has no `Display`
/// and its `Debug` output hides the parts.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FindingKey(Vec<u8>);

impl FindingKey {
    /// Builds a key. Each part is written with its length in front
    /// (`3:abc`), so different part lists can never produce the same key:
    /// `["a:b", "c"]` and `["a", "b:c"]` stay distinct.
    ///
    /// Parts are bytes, so that names that are not valid UTF-8 stay distinct.
    pub fn new(rule: RuleId, parts: &[&[u8]]) -> Self {
        let mut key = rule.as_str().as_bytes().to_vec();
        for part in parts {
            key.push(b'|');
            key.extend_from_slice(part.len().to_string().as_bytes());
            key.push(b':');
            key.extend_from_slice(part);
        }
        Self(key)
    }
}

impl fmt::Debug for FindingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FindingKey(<{} bytes>)", self.0.len())
    }
}

/// A CVE identifier, e.g. `CVE-2021-44228`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CveId(String);

impl CveId {
    /// Parses `CVE-YYYY-NNNN…` (at least four digits in the sequence number).
    /// Lowercase `cve-` is accepted and normalised.
    pub fn parse(text: &str) -> Result<Self, ValidationError> {
        let rest = text
            .get(..4)
            .filter(|p| p.eq_ignore_ascii_case("CVE-"))
            .and_then(|_| text.get(4..))
            .ok_or(ValidationError::CveId)?;
        let (year, number) = rest.split_once('-').ok_or(ValidationError::CveId)?;
        let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
        if year.len() != 4 || !digits(year) || !(4..=19).contains(&number.len()) || !digits(number)
        {
            return Err(ValidationError::CveId);
        }
        Ok(Self(format!("CVE-{year}-{number}")))
    }

    /// The identifier.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CveId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A GitHub Security Advisory identifier, e.g. `GHSA-jfh8-c2jp-5v3q`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GhsaId(String);

impl GhsaId {
    /// Parses `GHSA-xxxx-xxxx-xxxx` (letters and digits). The groups are
    /// normalised to lowercase, as GitHub writes them.
    pub fn parse(text: &str) -> Result<Self, ValidationError> {
        let rest = text
            .get(..5)
            .filter(|p| p.eq_ignore_ascii_case("GHSA-"))
            .and_then(|_| text.get(5..))
            .ok_or(ValidationError::GhsaId)?;
        let groups: Vec<&str> = rest.split('-').collect();
        let valid = groups.len() == 3
            && groups
                .iter()
                .all(|g| g.len() == 4 && g.bytes().all(|b| b.is_ascii_alphanumeric()));
        if !valid {
            return Err(ValidationError::GhsaId);
        }
        Ok(Self(format!("GHSA-{}", rest.to_ascii_lowercase())))
    }

    /// The identifier.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for GhsaId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Any other OSV identifier, e.g. `MAL-2025-1234` for a malicious package.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OsvId(String);

impl OsvId {
    /// Parses an identifier of the form `PREFIX-rest`: 3–64 characters, ASCII
    /// letters, digits and `-._:` only, starting with a letter.
    pub fn parse(text: &str) -> Result<Self, ValidationError> {
        let allowed = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b':');
        let valid = (3..=64).contains(&text.len())
            && text.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
            && text.contains('-')
            && text.bytes().all(allowed);
        if !valid {
            return Err(ValidationError::OsvId);
        }
        Ok(Self(text.to_owned()))
    }

    /// The identifier.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for OsvId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A Git commit ID: 40 (SHA-1) or 64 (SHA-256) hexadecimal characters.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CommitId(String);

impl CommitId {
    /// Parses a full commit ID. It is normalised to lowercase.
    pub fn parse(text: &str) -> Result<Self, ValidationError> {
        if !matches!(text.len(), 40 | 64) || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ValidationError::CommitId);
        }
        Ok(Self(text.to_ascii_lowercase()))
    }

    /// The commit ID.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CommitId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// An entry of an OWASP Top 10 edition, e.g. `A05:2025`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OwaspTop10 {
    year: u16,
    rank: u8,
}

impl OwaspTop10 {
    /// Creates an entry: rank 1–10 of the edition published in `year`.
    pub fn new(year: u16, rank: u8) -> Result<Self, ValidationError> {
        if !(2003..=2100).contains(&year) || !(1..=10).contains(&rank) {
            return Err(ValidationError::OwaspId);
        }
        Ok(Self { year, rank })
    }

    /// Parses `Ann:YYYY`.
    pub fn parse(text: &str) -> Result<Self, ValidationError> {
        let (entry, year) = text.split_once(':').ok_or(ValidationError::OwaspId)?;
        let rank = entry
            .strip_prefix('A')
            .filter(|r| r.len() == 2 && r.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|r| r.parse::<u8>().ok())
            .ok_or(ValidationError::OwaspId)?;
        let year = Some(year)
            .filter(|y| y.len() == 4 && y.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|y| y.parse::<u16>().ok())
            .ok_or(ValidationError::OwaspId)?;
        Self::new(year, rank)
    }
}

impl fmt::Display for OwaspTop10 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "A{:02}:{}", self.rank, self.year)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finding_key_parts_cannot_collide() {
        let rule = RuleId::new("test.rule");
        assert_ne!(
            FindingKey::new(rule, &[b"a:b", b"c"]),
            FindingKey::new(rule, &[b"a", b"b:c"])
        );
        assert_ne!(
            FindingKey::new(rule, &[b"ab"]),
            FindingKey::new(rule, &[b"a", b"b"])
        );
        assert_eq!(
            FindingKey::new(rule, &[b"x"]),
            FindingKey::new(rule, &[b"x"])
        );
    }

    #[test]
    fn finding_key_debug_hides_parts() {
        let key = FindingKey::new(RuleId::new("r"), &[b"CANARY"]);
        assert!(!format!("{key:?}").contains("CANARY"));
    }

    #[test]
    fn cve_ids() {
        assert_eq!(
            CveId::parse("CVE-2021-44228").unwrap().as_str(),
            "CVE-2021-44228"
        );
        assert_eq!(
            CveId::parse("cve-2021-44228").unwrap().as_str(),
            "CVE-2021-44228"
        );
        assert!(CveId::parse("CVE-2024-1234567").is_ok());
        for bad in [
            "",
            "CVE-21-44228",
            "CVE-2021-123",
            "CVE-2021-4422a",
            "CVE2021-44228",
            "CVE-2021-44228\n",
            "ÇVE-2021-44228",
        ] {
            assert_eq!(CveId::parse(bad), Err(ValidationError::CveId), "{bad:?}");
        }
    }

    #[test]
    fn ghsa_ids() {
        assert_eq!(
            GhsaId::parse("GHSA-JFH8-c2jp-5v3q").unwrap().as_str(),
            "GHSA-jfh8-c2jp-5v3q"
        );
        for bad in [
            "GHSA-jfh8-c2jp",
            "GHSA-jfh8-c2jp-5v3",
            "GHSA-jfh8-c2jp-5v3q-aaaa",
            "GHSA-jf_8-c2jp-5v3q",
            "GHSB-jfh8-c2jp-5v3q",
        ] {
            assert_eq!(GhsaId::parse(bad), Err(ValidationError::GhsaId), "{bad}");
        }
    }

    #[test]
    fn osv_ids() {
        assert!(OsvId::parse("MAL-2025-1234").is_ok());
        for bad in ["", "MAL", "-MAL-1", "MAL-1 2", "MAL-\u{1b}[31m"] {
            assert_eq!(OsvId::parse(bad), Err(ValidationError::OsvId), "{bad:?}");
        }
    }

    #[test]
    fn commit_ids() {
        assert!(CommitId::parse(&"A".repeat(40)).is_ok());
        assert!(CommitId::parse(&"0".repeat(64)).is_ok());
        assert!(CommitId::parse(&"0".repeat(41)).is_err());
        assert!(CommitId::parse(&"g".repeat(40)).is_err());
    }

    #[test]
    fn owasp_ids() {
        assert_eq!(
            OwaspTop10::parse("A05:2025").unwrap().to_string(),
            "A05:2025"
        );
        for bad in [
            "A5:2025", "A11:2025", "A00:2025", "B05:2025", "A05:25", "A05-2025",
        ] {
            assert_eq!(
                OwaspTop10::parse(bad),
                Err(ValidationError::OwaspId),
                "{bad}"
            );
        }
    }
}
