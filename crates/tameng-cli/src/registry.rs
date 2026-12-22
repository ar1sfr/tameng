//! Which ecosystems and checks exist (design §3.1).

use tameng_core::{
    DependencyGraph, Detector, DetectorError, DetectorId, Ecosystem, EcosystemError, EcosystemId,
    FindingSink, Needs, ProjectPath, RunStatus, ScanContext, ScanEnv, SecretRules,
    UnavailableCheck,
};
use tameng_secrets::SecretsDetector;

/// Recognises Maven projects, so that the walk skips their build output. P4.1
/// replaces it with `tameng-java`.
#[derive(Debug)]
pub struct Maven;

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
        _: &[ProjectPath],
    ) -> Result<Vec<DependencyGraph>, EcosystemError> {
        // Not called: no check that exists needs a dependency graph.
        Err(EcosystemError::Internal(
            "dependency resolution is not built yet",
        ))
    }
}

/// A planned check. It says that it did not run, so a scan without it can never
/// claim to be complete (CL-3).
#[derive(Debug)]
struct NotBuiltYet(&'static str);

impl Detector for NotBuiltYet {
    fn id(&self) -> DetectorId {
        DetectorId::new(self.0)
    }

    fn needs(&self) -> Needs {
        Needs::NOTHING
    }

    fn run(&self, _: &ScanContext<'_>, _: &mut FindingSink) -> Result<RunStatus, DetectorError> {
        Ok(RunStatus::Unavailable {
            reason: UnavailableCheck::NotBuiltYet,
        })
    }
}

/// Every check of version 1.
pub fn detectors(rules: &SecretRules) -> Vec<Box<dyn Detector>> {
    vec![
        Box::new(NotBuiltYet("code")),
        Box::new(NotBuiltYet("dependencies")),
        Box::new(NotBuiltYet("dependency-sources")),
        Box::new(NotBuiltYet("malicious")),
        Box::new(SecretsDetector::new(rules.clone())),
    ]
}
