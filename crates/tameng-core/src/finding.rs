//! The finding model (FR-GEN-004, design §3).

use crate::{
    Confidence, CveId, Exploitation, FindingKey, GhsaId, Location, OsvId, OwaspTop10, RuleId,
    Scope, Severity, Text, UntrustedText, UntrustedUrl,
};

/// The detection category of a finding.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Category {
    /// (b) A known-malicious (FR-MAL-001) or suspicious (FR-MAL-002) package.
    MaliciousPackage,
    /// (a) A dependency with a known vulnerability (FR-DEP-*).
    VulnerableDependency,
    /// (b) Insecure repository configuration (FR-MAL-003).
    DependencySource,
    /// (c) A secret in files or Git history (FR-SEC-*).
    Secret,
    /// (d) A weakness in the project's own source code (FR-CODE-*).
    Code,
}

/// Why evidence was left out.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OmitReason {
    /// The content is binary.
    Binary,
    /// The content could not be decoded as text.
    NotDecodable,
    /// Redaction could not be applied safely (ADR-008 D4.1).
    RedactionNotPossible,
}

/// The evidence for a finding.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Evidence {
    /// No evidence beyond the location.
    None,
    /// A snippet from the project. The sanitiser redacts it before any output.
    Snippet(UntrustedText),
    /// Evidence existed but was left out; outputs say so.
    Omitted(OmitReason),
}

/// How to fix the issue.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Mitigation {
    /// What to do now, e.g. upgrade to the nearest fixed version.
    pub short_term: Text,
    /// A lasting improvement, where applicable (FR-DEP-006).
    pub long_term: Option<Text>,
}

/// A reference to an external identifier or document.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Reference {
    /// A CVE.
    Cve(CveId),
    /// A GitHub Security Advisory.
    Ghsa(GhsaId),
    /// Another OSV identifier, e.g. `MAL-…` for malicious packages.
    OsvId(OsvId),
    /// A CWE weakness; `CWE-89` is stored as `89`.
    Cwe(u32),
    /// An OWASP Top 10 entry.
    Owasp(OwaspTop10),
    /// A URL, rendered as inert text.
    Url(UntrustedUrl),
}

/// One finding (FR-GEN-004).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Finding {
    /// The rule that produced it.
    pub rule: RuleId,
    /// Its stable identity (design §3.5).
    pub key: FindingKey,
    /// Its category.
    pub category: Category,
    /// Its severity (design §4.1).
    pub severity: Severity,
    /// Evidence of exploitation in the wild (design §4.2).
    pub exploitation: Exploitation,
    /// How certain the detection is (design §4.3).
    pub confidence: Confidence,
    /// Production or test-only (design §4.4).
    pub scope: Scope,
    /// Where it is.
    pub location: Location,
    /// A one-line title.
    pub title: Text,
    /// The explanation.
    pub description: Text,
    /// The evidence.
    pub evidence: Evidence,
    /// How to fix it.
    pub mitigation: Mitigation,
    /// CVE, CWE, OWASP and other references.
    pub references: Vec<Reference>,
}
