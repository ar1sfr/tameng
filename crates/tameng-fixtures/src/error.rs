//! What can go wrong while preparing a fixture.

use std::io;
use std::path::PathBuf;

/// A fixture could not be prepared. Always a problem with the test setup,
/// never with the scanner under test.
#[derive(Debug, thiserror::Error)]
pub enum FixtureError {
    /// A file operation failed.
    #[error("{action} failed for {}", path.display())]
    Io {
        /// What was attempted.
        action: &'static str,
        /// The path.
        path: PathBuf,
        /// The cause.
        #[source]
        source: io::Error,
    },
    /// A helper program is missing or failed. Never skipped silently (G-9).
    #[error("the helper program `{0}` is missing or failed")]
    Helper(&'static str),
    /// The answer key is not valid.
    #[error("answer key: {0}")]
    Key(String),
    /// A placeholder is malformed or names an unknown kind of secret.
    #[error("bad placeholder in {}, line {line}", path.display())]
    Placeholder {
        /// The fixture file.
        path: PathBuf,
        /// The line, from 1.
        line: usize,
    },
    /// The destination already exists or lies inside the repository.
    #[error("refusing to write to {}: {reason}", path.display())]
    Destination {
        /// The destination.
        path: PathBuf,
        /// Why.
        reason: &'static str,
    },
}

/// Adds the action and path to an I/O error.
pub(crate) fn io_error(
    action: &'static str,
    path: impl Into<PathBuf>,
) -> impl FnOnce(io::Error) -> FixtureError {
    let path = path.into();
    move |source| FixtureError::Io {
        action,
        path,
        source,
    }
}
