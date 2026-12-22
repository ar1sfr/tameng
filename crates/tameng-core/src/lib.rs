//! Shared vocabulary of Tameng: the finding model, severity and exploitation
//! signals, the ranking contract, user configuration, the trust-boundary
//! components (bounded reader, scan budget, sanitiser; ADR-008), and
//! the extension points (`Ecosystem`, `Detector`) with project detection and
//! the scan runner.
//!
//! Design: `docs/design/tameng-core.md`. This crate depends on no other Tameng
//! crate, performs no network access and runs no detection.

#![forbid(unsafe_code)]

#[cfg(not(unix))]
compile_error!("Tameng supports Linux (including WSL) and macOS only (NFR-PLAT-001)");

mod access;
mod budget;
mod config;
mod date;
mod error;
mod finding;
mod graph;
mod ids;
mod location;
mod project;
mod rank;
mod reader;
mod sanitise;
mod scan;
mod secrets;
mod severity;
mod signals;
mod text;

#[cfg(test)]
mod testutil;

pub use budget::{BudgetLimit, BudgetLimits};
pub use config::{
    Config, ConfigError, ConfigSource, DatabaseConfig, Language, MAX_CONFIG_BYTES, OutputFormat,
    ReportConfig, load_config,
};
pub use date::Date;
pub use error::ValidationError;
pub use finding::{Category, Evidence, Finding, Mitigation, OmitReason, Reference};
pub use graph::{
    DependencyGraph, DependencyNode, GraphError, NodeId, ResolutionGap, ResolutionStatus,
};
pub use ids::{CommitId, CveId, FindingKey, GhsaId, OsvId, OwaspTop10, RuleId};
pub use location::{EcosystemId, LineSpan, Location, PackageRef, ProjectPath};
pub use project::{
    BUILD_OUTPUT_DIRECTORIES, Completeness, DetectedManifest, Incompleteness, ProjectInventory,
    SKIPPED_DIRECTORIES, ScanRoot, ScanRootError, UNSUPPORTED_MANIFESTS, UnsupportedManifest,
    detect_projects,
};
pub use rank::{EPSS_RAISE_THRESHOLD, Priority, RankKey, priority, rank, rank_key};
pub use reader::{FileContent, ReadError};
pub use sanitise::{SafeText, Sanitiser};
pub use scan::{
    Detector, DetectorError, DetectorId, DetectorRun, DetectorRunStatus, Ecosystem, EcosystemError,
    FindingSink, Needs, ResolutionRecord, RunStatus, ScanContext, ScanEnv, ScanError, ScanOutcome,
    Selection, UnavailableCheck, Verdict, run_scan,
};
pub use secrets::{SecretKind, SecretMatch, SecretRules, SecretRulesError, SecretValue};
pub use severity::{AdvisorySeverity, CvssScore, NormalisedSeverity, Severity, SeveritySource};
pub use signals::{Confidence, Epss, Exploitation, Scope, UnavailableReason};
pub use text::{ArgValue, MessageId, SourceSnippet, Text, UntrustedText, UntrustedUrl};
