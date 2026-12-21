//! Shared vocabulary of Tameng: the finding model, severity and exploitation
//! signals, the ranking contract, user configuration and scan-budget values.
//!
//! Design: `docs/design/tameng-core.md`. This crate depends on no other Tameng
//! crate, performs no network access and runs no detection.

#![forbid(unsafe_code)]

mod budget;
mod config;
mod date;
mod error;
mod finding;
mod ids;
mod location;
mod rank;
mod severity;
mod signals;
mod text;

#[cfg(test)]
mod testutil;

pub use budget::BudgetLimits;
pub use config::{
    Config, ConfigError, ConfigSource, DatabaseConfig, Language, MAX_CONFIG_BYTES, OutputFormat,
    ReportConfig, load_config,
};
pub use date::Date;
pub use error::ValidationError;
pub use finding::{Category, Evidence, Finding, Mitigation, OmitReason, Reference};
pub use ids::{CommitId, CveId, FindingKey, GhsaId, OsvId, OwaspTop10, RuleId};
pub use location::{EcosystemId, LineSpan, Location, PackageRef, ProjectPath};
pub use rank::{EPSS_RAISE_THRESHOLD, Priority, RankKey, priority, rank, rank_key};
pub use severity::{AdvisorySeverity, CvssScore, NormalisedSeverity, Severity, SeveritySource};
pub use signals::{Confidence, Epss, Exploitation, Scope, UnavailableReason};
pub use text::{ArgValue, MessageId, Text, UntrustedText, UntrustedUrl};
