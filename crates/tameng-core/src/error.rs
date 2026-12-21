//! Validation errors for identifiers and values.

/// A value did not meet the rules of its type.
///
/// The error names the *kind* of problem only. It never contains the rejected
/// value, because that value may come from an untrusted zone (ADR-008 D4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ValidationError {
    /// Not of the form `CVE-YYYY-NNNN`.
    #[error("not a valid CVE identifier")]
    CveId,
    /// Not of the form `GHSA-xxxx-xxxx-xxxx`.
    #[error("not a valid GitHub advisory identifier")]
    GhsaId,
    /// Not a plausible OSV identifier.
    #[error("not a valid OSV identifier")]
    OsvId,
    /// Not a 40- or 64-character hexadecimal Git object ID.
    #[error("not a valid Git commit identifier")]
    CommitId,
    /// Not an OWASP Top 10 entry such as `A05:2025`.
    #[error("not a valid OWASP Top 10 identifier")]
    OwaspId,
    /// A CVSS score outside 0.0–10.0 or with more than one decimal.
    #[error("not a valid CVSS score")]
    CvssScore,
    /// An EPSS value outside 0–1 or with more than five decimals.
    #[error("not a valid EPSS value")]
    EpssValue,
    /// Not a real calendar date in `YYYY-MM-DD` form.
    #[error("not a valid date")]
    Date,
    /// A line span with line 0, or with its start after its end.
    #[error("not a valid line span")]
    LineSpan,
    /// A path that is empty, absolute, or leaves the scan root.
    #[error("not a valid path inside the scan root")]
    ProjectPath,
}
