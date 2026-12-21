//! Exploitation evidence, confidence and scope: the ranking inputs besides
//! severity (design §4.2–4.4).

use crate::{Date, ValidationError};

/// One EPSS value as published (five decimals), stored as an integer number
/// of parts per 100,000: `0.94532` is `94_532`. See `CvssScore` for why
/// integers are used instead of `f64`.
const EPSS_SCALE: u32 = 100_000;

/// An EPSS score by FIRST: the probability that a CVE is exploited in the next
/// 30 days, and its percentile among all scored CVEs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Epss {
    probability: u32,
    percentile: u32,
    score_date: Date,
}

impl Epss {
    /// Creates a score from values in parts per 100,000 (0–100,000 each).
    pub fn new(
        probability: u32,
        percentile: u32,
        score_date: Date,
    ) -> Result<Self, ValidationError> {
        if probability > EPSS_SCALE || percentile > EPSS_SCALE {
            return Err(ValidationError::EpssValue);
        }
        Ok(Self {
            probability,
            percentile,
            score_date,
        })
    }

    /// Parses an EPSS value as written in FIRST's CSV, e.g. `0.94532` or `1`,
    /// into parts per 100,000. At most five decimals.
    pub fn parse_fraction(text: &str) -> Result<u32, ValidationError> {
        let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
        let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
        if whole.len() != 1 || !digits(whole) || fraction.len() > 5 || !digits(fraction) {
            return Err(ValidationError::EpssValue);
        }
        let padded = format!("{fraction:0<5}");
        let whole: u32 = whole.parse().map_err(|_| ValidationError::EpssValue)?;
        let fraction: u32 = padded.parse().map_err(|_| ValidationError::EpssValue)?;
        let value = whole * EPSS_SCALE + fraction;
        if value > EPSS_SCALE {
            return Err(ValidationError::EpssValue);
        }
        Ok(value)
    }

    /// Probability in parts per 100,000.
    pub const fn probability(&self) -> u32 {
        self.probability
    }

    /// Percentile in parts per 100,000.
    pub const fn percentile(&self) -> u32 {
        self.percentile
    }

    /// The date FIRST computed the score.
    pub const fn score_date(&self) -> Date {
        self.score_date
    }
}

/// Why exploitation data was not available (FR-DB-005).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnavailableReason {
    /// The local vulnerability database does not exist yet.
    DatabaseMissing,
    /// The database exists but could not be used.
    DatabaseUnusable,
    /// The database has no KEV or EPSS data.
    SourceMissing,
}

/// Evidence of exploitation in the wild (design §4.2).
///
/// The variants keep apart five different facts that review finding F-16
/// asked not to confuse. In particular, "not in KEV" (`NotListed`) never means
/// "not exploited", and missing data (`Unavailable`) is never treated as good
/// news.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Exploitation {
    /// Listed in CISA KEV: known to be exploited in the wild.
    KnownExploited {
        /// The day CISA added it to KEV.
        kev_date_added: Date,
        /// The EPSS score, if available.
        epss: Option<Epss>,
    },
    /// Has at least one CVE, KEV data was available, and no CVE is listed.
    NotListed {
        /// The EPSS score, if available.
        epss: Option<Epss>,
    },
    /// A dependency advisory without a CVE alias, so KEV and EPSS cannot be consulted.
    NoCveToLookUp,
    /// KEV and EPSS data were missing or unusable for this scan.
    Unavailable {
        /// Why.
        reason: UnavailableReason,
    },
    /// The category has no exploitation data by nature: secrets, code, configuration.
    NotApplicable,
}

impl Exploitation {
    /// The EPSS score, if there is one.
    pub const fn epss(&self) -> Option<&Epss> {
        match self {
            Self::KnownExploited { epss, .. } | Self::NotListed { epss } => epss.as_ref(),
            Self::NoCveToLookUp | Self::Unavailable { .. } | Self::NotApplicable => None,
        }
    }
}

/// How certain a detection is (design §4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Confidence {
    /// The evidence directly establishes the issue.
    High,
    /// A pattern that depends on context Tameng cannot fully see.
    Medium,
    /// A heuristic, e.g. typosquatting.
    Low,
}

/// Whether the issue affects production (design §4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scope {
    /// Shipped or run in production. Maven `compile`, `runtime`, `provided`.
    Production,
    /// Only in tests: Maven `test` scope, or a test source root.
    TestOnly,
    /// Not known. Ranked like `Production`.
    Unknown,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_epss_fractions() {
        assert_eq!(Epss::parse_fraction("0.94532"), Ok(94_532));
        assert_eq!(Epss::parse_fraction("0.1"), Ok(10_000));
        assert_eq!(Epss::parse_fraction("0.00043"), Ok(43));
        assert_eq!(Epss::parse_fraction("1"), Ok(100_000));
        assert_eq!(Epss::parse_fraction("1.00000"), Ok(100_000));
        for bad in ["", "1.00001", "2", "0.123456", "-0.1", "0,5", ".5", "0.1e2"] {
            assert_eq!(
                Epss::parse_fraction(bad),
                Err(ValidationError::EpssValue),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn epss_range_is_checked() {
        let date = Date::new(2026, 12, 1).unwrap();
        assert!(Epss::new(100_000, 100_000, date).is_ok());
        assert!(Epss::new(100_001, 0, date).is_err());
    }
}
