//! What the user typed (design §2).

use std::path::PathBuf;

use clap::{Parser, Subcommand};

/// Local, privacy-first security scanner for software projects.
#[derive(Debug, Parser)]
#[command(name = "tameng", version)]
pub struct Args {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Scan a project. Nothing leaves this computer.
    ///
    /// Exit codes: 0 everything was checked and nothing was found, 1 there are
    /// findings, 2 the scan could not be done, 3 nothing was found but not
    /// everything was checked.
    Scan(ScanArgs),
}

#[derive(Debug, clap::Args)]
pub struct ScanArgs {
    /// Directory to scan
    #[arg(default_value = ".")]
    pub path: PathBuf,
    /// Run one check only: code, dependencies, dependency-sources, malicious or secrets
    #[arg(long, value_name = "CHECK")]
    pub only: Option<String>,
    /// Use this configuration file instead of the standard one
    #[arg(long, value_name = "FILE")]
    pub config: Option<PathBuf>,
}
