//! Writes a filled-in copy of a fixture, for reference tools and manual scans.

#![forbid(unsafe_code)]

use std::path::Path;
use std::process::ExitCode;

use tameng_fixtures::{FIXTURES, Fixture};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [name, target] = args.as_slice() else {
        eprintln!("usage: tameng-fixtures <fixture> <new directory>");
        eprintln!("fixtures: {}", FIXTURES.join(", "));
        return ExitCode::from(2);
    };
    if !FIXTURES.contains(&name.as_str()) {
        eprintln!("unknown fixture; available: {}", FIXTURES.join(", "));
        return ExitCode::from(2);
    }
    match Fixture::load(name).and_then(|f| f.write_to(Path::new(target))) {
        Ok(canaries) => {
            println!("written, with {} fake secrets", canaries.len());
            println!("This project is vulnerable on purpose. Do not run or publish it.");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
