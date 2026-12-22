//! Scans a fixture and prints what was found, sanitised. `scripts/egress.sh`
//! runs it to show that a scan opens no network connection.

use std::error::Error;

use tameng_core::{
    Config, DependencyGraph, Detector, DetectorError, DetectorId, Ecosystem, EcosystemError,
    EcosystemId, FindingSink, Needs, ProjectPath, RunStatus, Sanitiser, ScanContext, ScanEnv,
    ScanRoot, SecretRules, SecretValue, Selection, run_scan,
};
use tameng_fixtures::Fixture;

struct Maven;

impl Ecosystem for Maven {
    fn id(&self) -> EcosystemId {
        EcosystemId::Maven
    }
    fn manifest_names(&self) -> &'static [&'static str] {
        &["pom.xml"]
    }
    fn resolve(
        &self,
        _: &ScanEnv<'_>,
        manifests: &[ProjectPath],
    ) -> Result<Vec<DependencyGraph>, EcosystemError> {
        let graph = |m: &ProjectPath| DependencyGraph::new(EcosystemId::Maven, m.clone());
        Ok(manifests.iter().map(graph).collect())
    }
}

/// Reads every file and registers the secrets in it.
struct ReadEverything(SecretRules);

impl Detector for ReadEverything {
    fn id(&self) -> DetectorId {
        DetectorId::new("read-everything")
    }
    fn needs(&self) -> Needs {
        Needs::DEPENDENCY_GRAPH
    }
    fn run(
        &self,
        ctx: &ScanContext<'_>,
        sink: &mut FindingSink,
    ) -> Result<RunStatus, DetectorError> {
        for path in &ctx.inventory().files {
            let Ok(content) = ctx.env().read(path) else {
                continue; // recorded by the reader
            };
            for found in self.0.find(content.as_bytes()) {
                if let Some(value) = content.as_bytes().get(found.range) {
                    sink.register_secret(SecretValue::new(found.kind, value));
                }
            }
        }
        Ok(RunStatus::Complete)
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let fixture = Fixture::load("webshop")?.write()?;
    let root = ScanRoot::open(&fixture.project())?;
    let config = Config::default();
    let rules = SecretRules::new()?;
    let detector = ReadEverything(rules.clone());
    let env = ScanEnv::new(&root, &config);
    let outcome = run_scan(&env, &[&Maven], &[&detector], Selection::All)?;

    let sanitiser = Sanitiser::new(rules, &outcome.secrets);
    for path in &outcome.inventory.files {
        println!("{}", sanitiser.path(path));
    }
    println!(
        "{} files, {} secrets, {:?}",
        outcome.inventory.files.len(),
        outcome.secrets.len(),
        outcome.verdict()
    );
    Ok(())
}
