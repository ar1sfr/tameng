//! The `tameng` command-line program.
//!
//! Skeleton created in plan step P2.1. Commands arrive in P2.4.

#![forbid(unsafe_code)]

fn main() {
    println!(
        "tameng {} (pre-alpha: no commands yet)",
        env!("CARGO_PKG_VERSION")
    );
}
