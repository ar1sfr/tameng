//! The finding model (FR-GEN-004, design §3).

use crate::rank::rank_key;
use crate::{
    ArgValue, Confidence, CveId, Exploitation, FindingKey, GhsaId, Location, OsvId, OwaspTop10,
    RuleId, Scope, Severity, SourceSnippet, Text, UntrustedUrl,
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OmitReason {
    /// The content is binary.
    Binary,
    /// The content could not be decoded as text.
    NotDecodable,
    /// Redaction could not be applied safely (ADR-008 D4.1).
    RedactionNotPossible,
}

/// The evidence for a finding.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Evidence {
    /// No evidence beyond the location.
    None,
    /// A snippet from the project. Outputs say that it exists, but do not show
    /// it (O-14).
    Snippet(SourceSnippet),
    /// Evidence existed but was left out; outputs say so.
    Omitted(OmitReason),
}

/// How to fix the issue.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Mitigation {
    /// What to do now, e.g. upgrade to the nearest fixed version.
    pub short_term: Text,
    /// A lasting improvement, where applicable (FR-DEP-006).
    pub long_term: Option<Text>,
}

/// A reference to an external identifier or document. The order (CVE first, URLs
/// last) is the order in which merged references are listed.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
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

impl Finding {
    /// Combines two findings with the same key (design §16.7): the more urgent
    /// one is kept and gains the references of the other. The result does not
    /// depend on which came first.
    pub(crate) fn merge(self, other: Self) -> Self {
        let (mut kept, dropped) = if other.merge_order() < self.merge_order() {
            (other, self)
        } else {
            (self, other)
        };
        kept.references.extend(dropped.references);
        kept.references.sort();
        kept.references.dedup();
        kept
    }

    /// The ranking, then the remaining fields, so that a difference in any of
    /// them decides the same way every time. A shorter dependency chain is
    /// preferred. `exploitation` is left out beyond its rank: one scan looks a
    /// CVE up in one database, so it cannot differ.
    fn merge_order(&self) -> impl Ord {
        let chain_length = match &self.location {
            Location::Dependency { chain, .. } => chain.len(),
            _ => 0,
        };
        (
            rank_key(self),
            chain_length,
            &self.location,
            (&self.title, &self.description),
            (&self.evidence, &self.mitigation),
        )
    }

    /// The bytes of text it holds that came from outside Tameng, for
    /// `max_evidence_bytes`.
    pub(crate) fn untrusted_bytes(&self) -> u64 {
        let text = |t: &Text| match t {
            Text::Untrusted(t) => t.len(),
            Text::Message { args, .. } => args
                .iter()
                .map(|(_, arg)| match arg {
                    ArgValue::Untrusted(t) => t.len(),
                    ArgValue::Number(_) | ArgValue::Message(_) => 0,
                })
                .sum(),
        };
        let path = self.location.path().map_or(0, |p| p.as_bytes().len());
        let chain = match &self.location {
            Location::Dependency { chain, .. } => chain
                .iter()
                .map(|p| p.name.len() + p.version.len())
                .sum::<usize>(),
            _ => 0,
        };
        let evidence = match &self.evidence {
            Evidence::Snippet(s) => s.len(),
            Evidence::None | Evidence::Omitted(_) => 0,
        };
        let references = self.references.iter().map(|r| match r {
            Reference::Url(url) => url.as_text().len(),
            _ => 0,
        });
        let total = path
            + chain
            + evidence
            + references.sum::<usize>()
            + text(&self.title)
            + text(&self.description)
            + text(&self.mitigation.short_term)
            + self.mitigation.long_term.as_ref().map_or(0, text);
        u64::try_from(total).unwrap_or(u64::MAX)
    }
}
