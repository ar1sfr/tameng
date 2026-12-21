//! Synthetic fixtures for testing Tameng: projects with known weaknesses, an
//! answer key, fake secrets ("canaries") and hostile input.
//!
//! Design: `docs/design/fixtures.md`. Test-only: other crates may use this
//! crate only as a dev-dependency, and it depends on no Tameng crate, because
//! it judges their results.

#![forbid(unsafe_code)]

mod canary;
mod compare;
mod error;
mod fixture;
#[cfg(unix)]
pub mod hostile;
mod key;
mod temp;

pub use canary::{Canary, CanaryKind, Leak, assert_no_canary, find_leaks};
pub use compare::{Mismatch, Observed, ObservedAt, Report, evaluate};
pub use error::FixtureError;
pub use fixture::{FIXTURES, Fixture, WrittenFixture, workspace_root};
pub use key::{AnswerKey, Case, DETECTORS, Expect, Place, Severity, Status};
pub use temp::TempDir;
