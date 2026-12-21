//! Severity and its normalisation from advisory data (design §4.1).

use crate::ValidationError;

/// How severe an issue is.
///
/// `Unknown` means no severity was available. It is ranked like `Medium`
/// (design O-1), so missing data neither hides nor inflates a finding, and it
/// is displayed as "Unknown".
///
/// This enum deliberately does **not** derive `Ord`. A derived order follows
/// the order of the variants in the source code, which would make the ranking
/// change silently if someone reordered them. The ranking uses an explicit
/// table instead (`rank.rs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Severity {
    /// CVSS 9.0–10.0, or a rule rated critical.
    Critical,
    /// CVSS 7.0–8.9.
    High,
    /// CVSS 4.0–6.9.
    Medium,
    /// CVSS 0.0–3.9.
    Low,
    /// No severity information was available.
    Unknown,
}

impl Severity {
    /// Maps a CVSS base score to its qualitative band. The bands are the same
    /// in CVSS v3.x and v4.0. A score of 0.0 ("None") becomes `Low`, so it is
    /// never hidden.
    pub const fn from_cvss(score: CvssScore) -> Self {
        match score.tenths() {
            90..=100 => Self::Critical,
            70..=89 => Self::High,
            40..=69 => Self::Medium,
            _ => Self::Low,
        }
    }

    /// Reads an advisory's own label, e.g. GitHub's `CRITICAL`, `HIGH`,
    /// `MODERATE`, `LOW`. Case is ignored; `MODERATE` and `MEDIUM` both
    /// become `Medium`. Anything else gives `None`.
    pub fn from_advisory_label(label: &str) -> Option<Self> {
        let label = label.trim();
        [
            ("CRITICAL", Self::Critical),
            ("HIGH", Self::High),
            ("MODERATE", Self::Medium),
            ("MEDIUM", Self::Medium),
            ("LOW", Self::Low),
        ]
        .into_iter()
        .find(|(name, _)| label.eq_ignore_ascii_case(name))
        .map(|(_, severity)| severity)
    }
}

/// A CVSS base score, stored as an integer number of tenths (7.5 is `75`).
///
/// Integers instead of `f64`: comparisons are exact, so a score of 6.9 can
/// never be rounded across the 7.0 band edge, and the type can implement
/// `Ord` (`f64` cannot, because NaN is not comparable to anything).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CvssScore(u8);

impl CvssScore {
    /// Creates a score from tenths, 0–100.
    pub const fn from_tenths(tenths: u8) -> Result<Self, ValidationError> {
        if tenths > 100 {
            return Err(ValidationError::CvssScore);
        }
        Ok(Self(tenths))
    }

    /// Parses `7`, `7.5` or `10.0`: at most one decimal, no sign, no spaces.
    pub fn parse(text: &str) -> Result<Self, ValidationError> {
        let (whole, fraction) = text.split_once('.').unwrap_or((text, "0"));
        let digit_ok = |s: &str, max_len: usize| {
            (1..=max_len).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
        };
        if !digit_ok(whole, 2) || !digit_ok(fraction, 1) {
            return Err(ValidationError::CvssScore);
        }
        let whole: u8 = whole.parse().map_err(|_| ValidationError::CvssScore)?;
        let fraction: u8 = fraction.parse().map_err(|_| ValidationError::CvssScore)?;
        let tenths = whole
            .checked_mul(10)
            .and_then(|w| w.checked_add(fraction))
            .ok_or(ValidationError::CvssScore)?;
        Self::from_tenths(tenths)
    }

    /// The score in tenths.
    pub const fn tenths(self) -> u8 {
        self.0
    }
}

/// Where a normalised severity came from. Reports name the source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SeveritySource {
    /// A CVSS v4.0 base score.
    CvssV4,
    /// A CVSS v3.x base score.
    CvssV3,
    /// The advisory's own qualitative label.
    AdvisoryLabel,
    /// Nothing was available.
    None,
}

/// The severity information one advisory provides.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AdvisorySeverity {
    /// CVSS v4.0 base score, if given.
    pub cvss_v4: Option<CvssScore>,
    /// CVSS v3.x base score, if given.
    pub cvss_v3: Option<CvssScore>,
    /// The advisory's label, already read with [`Severity::from_advisory_label`].
    pub label: Option<Severity>,
}

/// A severity together with its source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NormalisedSeverity {
    /// The severity.
    pub severity: Severity,
    /// Where it came from.
    pub source: SeveritySource,
}

impl AdvisorySeverity {
    /// Picks the first available source: CVSS v4.0, then v3.x, then the
    /// label, otherwise `Unknown` (design §4.1).
    pub fn normalise(&self) -> NormalisedSeverity {
        let (severity, source) = match (self.cvss_v4, self.cvss_v3, self.label) {
            (Some(score), _, _) => (Severity::from_cvss(score), SeveritySource::CvssV4),
            (None, Some(score), _) => (Severity::from_cvss(score), SeveritySource::CvssV3),
            (None, None, Some(label)) => (label, SeveritySource::AdvisoryLabel),
            (None, None, None) => (Severity::Unknown, SeveritySource::None),
        };
        NormalisedSeverity { severity, source }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn score(text: &str) -> CvssScore {
        CvssScore::parse(text).unwrap()
    }

    #[test]
    fn band_edges() {
        let cases = [
            ("0.0", Severity::Low),
            ("0.1", Severity::Low),
            ("3.9", Severity::Low),
            ("4.0", Severity::Medium),
            ("6.9", Severity::Medium),
            ("7.0", Severity::High),
            ("8.9", Severity::High),
            ("9.0", Severity::Critical),
            ("10.0", Severity::Critical),
        ];
        for (text, expected) in cases {
            assert_eq!(Severity::from_cvss(score(text)), expected, "{text}");
        }
    }

    #[test]
    fn parses_scores() {
        assert_eq!(score("7").tenths(), 70);
        assert_eq!(score("7.5").tenths(), 75);
        assert_eq!(score("10").tenths(), 100);
        for bad in [
            "", "10.1", "11", "7.55", "-1", " 7.5", "7.", ".5", "7,5", "NaN", "１.0",
        ] {
            assert_eq!(
                CvssScore::parse(bad),
                Err(ValidationError::CvssScore),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn v4_is_preferred_over_v3_and_label() {
        let input = AdvisorySeverity {
            cvss_v4: Some(score("9.3")),
            cvss_v3: Some(score("5.0")),
            label: Some(Severity::Low),
        };
        let n = input.normalise();
        assert_eq!(
            (n.severity, n.source),
            (Severity::Critical, SeveritySource::CvssV4)
        );
    }

    #[test]
    fn v3_then_label_then_unknown() {
        let v3 = AdvisorySeverity {
            cvss_v3: Some(score("7.5")),
            label: Some(Severity::Low),
            ..Default::default()
        };
        assert_eq!(v3.normalise().source, SeveritySource::CvssV3);
        assert_eq!(v3.normalise().severity, Severity::High);

        let label = AdvisorySeverity {
            label: Severity::from_advisory_label("moderate"),
            ..Default::default()
        };
        assert_eq!(label.normalise().severity, Severity::Medium);
        assert_eq!(label.normalise().source, SeveritySource::AdvisoryLabel);

        let none = AdvisorySeverity::default().normalise();
        assert_eq!(
            (none.severity, none.source),
            (Severity::Unknown, SeveritySource::None)
        );
    }

    #[test]
    fn labels() {
        assert_eq!(
            Severity::from_advisory_label("CRITICAL"),
            Some(Severity::Critical)
        );
        assert_eq!(
            Severity::from_advisory_label(" High "),
            Some(Severity::High)
        );
        assert_eq!(
            Severity::from_advisory_label("MEDIUM"),
            Some(Severity::Medium)
        );
        assert_eq!(Severity::from_advisory_label("severe"), None);
    }
}
