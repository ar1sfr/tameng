//! Helpers for building findings in tests.

use std::path::Path;

use proptest::prelude::*;

use crate::{
    Category, Confidence, Date, Epss, Evidence, Exploitation, Finding, FindingKey, LineSpan,
    Location, MessageId, Mitigation, ProjectPath, RuleId, Scope, Severity, Text, UnavailableReason,
};

/// The ranking-relevant parts of a finding.
#[derive(Debug, Clone)]
pub struct FindingSpec {
    pub category: Category,
    pub severity: Severity,
    pub exploitation: Exploitation,
    pub confidence: Confidence,
    pub scope: Scope,
    pub file: Option<(String, u32)>,
}

impl FindingSpec {
    pub fn new(
        category: Category,
        severity: Severity,
        exploitation: Exploitation,
        confidence: Confidence,
        scope: Scope,
    ) -> Self {
        Self {
            category,
            severity,
            exploitation,
            confidence,
            scope,
            file: None,
        }
    }

    pub fn with_file(mut self, path: &str, line: u32) -> Self {
        self.file = Some((path.to_owned(), line));
        self
    }

    /// Builds a finding whose key is made from `key`.
    pub fn build(self, key: &str) -> Finding {
        let rule = RuleId::new("test.rule");
        let location = match self.file {
            Some((path, line)) => Location::File {
                path: ProjectPath::from_relative(Path::new(&path)).unwrap(),
                span: Some(LineSpan::line(line).unwrap()),
            },
            None => Location::Dependency {
                chain: Vec::new(),
                declared_in: None,
            },
        };
        let text = Text::message(MessageId::new("test-message"));
        Finding {
            rule,
            key: FindingKey::new(rule, &[key]),
            category: self.category,
            severity: self.severity,
            exploitation: self.exploitation,
            confidence: self.confidence,
            scope: self.scope,
            location,
            title: text.clone(),
            description: text.clone(),
            evidence: Evidence::None,
            mitigation: Mitigation {
                short_term: text,
                long_term: None,
            },
            references: Vec::new(),
        }
    }
}

pub fn date() -> Date {
    Date::new(2026, 12, 1).unwrap()
}

pub fn epss(probability: u32) -> Epss {
    Epss::new(probability, 50_000, date()).unwrap()
}

pub fn kev(epss: Option<Epss>) -> Exploitation {
    Exploitation::KnownExploited {
        kev_date_added: date(),
        epss,
    }
}

fn any_epss() -> impl Strategy<Value = Option<Epss>> {
    prop_oneof![
        Just(None),
        (0u32..=100_000).prop_map(|p| Some(epss(p))),
        // Values right at the threshold are the interesting ones.
        (9_990u32..=10_010).prop_map(|p| Some(epss(p))),
    ]
}

fn any_exploitation() -> impl Strategy<Value = Exploitation> {
    prop_oneof![
        any_epss().prop_map(kev),
        any_epss().prop_map(|epss| Exploitation::NotListed { epss }),
        Just(Exploitation::NoCveToLookUp),
        Just(Exploitation::Unavailable {
            reason: UnavailableReason::DatabaseMissing
        }),
        Just(Exploitation::NotApplicable),
    ]
}

pub fn any_spec() -> impl Strategy<Value = FindingSpec> {
    let category = prop_oneof![
        Just(Category::MaliciousPackage),
        Just(Category::VulnerableDependency),
        Just(Category::DependencySource),
        Just(Category::Secret),
        Just(Category::Code),
    ];
    let severity = prop_oneof![
        Just(Severity::Critical),
        Just(Severity::High),
        Just(Severity::Medium),
        Just(Severity::Low),
        Just(Severity::Unknown),
    ];
    let confidence = prop_oneof![
        Just(Confidence::High),
        Just(Confidence::Medium),
        Just(Confidence::Low)
    ];
    let scope = prop_oneof![
        Just(Scope::Production),
        Just(Scope::TestOnly),
        Just(Scope::Unknown)
    ];
    let file = proptest::option::of(("[ab]{1,2}\\.java", 1u32..4));
    (
        category,
        severity,
        any_exploitation(),
        confidence,
        scope,
        file,
    )
        .prop_map(
            |(category, severity, exploitation, confidence, scope, file)| FindingSpec {
                category,
                severity,
                exploitation,
                confidence,
                scope,
                file,
            },
        )
}

/// A small deterministic shuffle (xorshift + Fisher–Yates), so tests need no
/// random-number crate.
pub fn shuffle<T>(items: &mut [T], mut seed: u64) {
    seed |= 1;
    for i in (1..items.len()).rev() {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let j = usize::try_from(seed % (u64::try_from(i).unwrap() + 1)).unwrap();
        items.swap(i, j);
    }
}

/// A fresh directory for one test, removed when dropped.
pub struct TempDir(pub std::path::PathBuf);

impl TempDir {
    pub fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("tameng-core-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    /// Writes a file (creating parent directories) and sets its Unix mode.
    pub fn write(&self, name: &str, content: &[u8], mode: u32) -> std::path::PathBuf {
        let path = self.0.join(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&path, content).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        #[cfg(not(unix))]
        let _ = mode;
        path
    }

    /// Creates an empty file with ordinary permissions.
    pub fn touch(&self, name: &str) -> std::path::PathBuf {
        self.write(name, b"", 0o644)
    }

    /// Creates a directory and its parents.
    pub fn mkdir(&self, name: &str) -> std::path::PathBuf {
        let path = self.0.join(name);
        std::fs::create_dir_all(&path).unwrap();
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A simple code finding with the given key.
pub fn finding(key: &str) -> Finding {
    FindingSpec::new(
        Category::Code,
        Severity::High,
        Exploitation::NotApplicable,
        Confidence::High,
        Scope::Production,
    )
    .with_file("src/App.java", 1)
    .build(key)
}

/// What a [`FakeEcosystem`] returns from `resolve`.
#[derive(Debug, Clone, Copy)]
pub enum FakeResolve {
    /// One complete, empty graph per manifest.
    CompleteGraphs,
    /// One graph with a gap.
    PartialGraph,
    /// An error.
    Fail,
}

/// An `Ecosystem` for tests: claims the given manifest names and counts calls.
pub struct FakeEcosystem {
    id: crate::EcosystemId,
    names: &'static [&'static str],
    resolve: FakeResolve,
    calls: std::cell::Cell<u32>,
}

impl FakeEcosystem {
    pub fn new(id: crate::EcosystemId, names: &'static [&'static str]) -> Self {
        Self {
            id,
            names,
            resolve: FakeResolve::CompleteGraphs,
            calls: std::cell::Cell::new(0),
        }
    }

    pub fn maven() -> Self {
        Self::new(crate::EcosystemId::Maven, &["pom.xml"])
    }

    pub fn resolving(mut self, resolve: FakeResolve) -> Self {
        self.resolve = resolve;
        self
    }

    pub fn resolve_calls(&self) -> u32 {
        self.calls.get()
    }
}

impl crate::Ecosystem for FakeEcosystem {
    fn id(&self) -> crate::EcosystemId {
        self.id
    }

    fn manifest_names(&self) -> &'static [&'static str] {
        self.names
    }

    fn resolve(
        &self,
        _env: &crate::ScanEnv<'_>,
        manifests: &[ProjectPath],
    ) -> Result<Vec<crate::DependencyGraph>, crate::EcosystemError> {
        self.calls.set(self.calls.get() + 1);
        match self.resolve {
            FakeResolve::CompleteGraphs => Ok(manifests
                .iter()
                .map(|m| crate::DependencyGraph::new(self.id, m.clone()))
                .collect()),
            FakeResolve::PartialGraph => {
                let mut graph = crate::DependencyGraph::new(self.id, manifests[0].clone());
                graph.add_gap(crate::ResolutionGap::LimitReached(
                    crate::BudgetLimit::GraphNodes,
                ));
                Ok(vec![graph])
            }
            FakeResolve::Fail => Err(crate::EcosystemError::Internal("fake failure")),
        }
    }
}

/// What a [`FakeDetector`] returns after pushing its findings.
#[derive(Debug, Clone, Copy)]
enum FakeOutcome {
    Complete,
    Fail,
    Unavailable(crate::UnavailableCheck),
}

/// A `Detector` for tests: pushes findings with the given keys, stops at
/// `Break`, and counts calls.
pub struct FakeDetector {
    id: crate::DetectorId,
    needs: crate::Needs,
    keys: Vec<String>,
    outcome: FakeOutcome,
    calls: std::cell::Cell<u32>,
}

impl FakeDetector {
    pub fn new(id: &'static str, needs: crate::Needs) -> Self {
        Self {
            id: crate::DetectorId::new(id),
            needs,
            keys: Vec::new(),
            outcome: FakeOutcome::Complete,
            calls: std::cell::Cell::new(0),
        }
    }

    pub fn with_findings(mut self, keys: &[&str]) -> Self {
        self.keys = keys.iter().map(|k| (*k).to_owned()).collect();
        self
    }

    pub fn failing(mut self) -> Self {
        self.outcome = FakeOutcome::Fail;
        self
    }

    pub fn unavailable(mut self, reason: crate::UnavailableCheck) -> Self {
        self.outcome = FakeOutcome::Unavailable(reason);
        self
    }

    pub fn run_calls(&self) -> u32 {
        self.calls.get()
    }
}

impl crate::Detector for FakeDetector {
    fn id(&self) -> crate::DetectorId {
        self.id
    }

    fn needs(&self) -> crate::Needs {
        self.needs
    }

    fn run(
        &self,
        _ctx: &crate::ScanContext<'_>,
        sink: &mut crate::FindingSink,
    ) -> Result<crate::RunStatus, crate::DetectorError> {
        self.calls.set(self.calls.get() + 1);
        if let FakeOutcome::Unavailable(reason) = self.outcome {
            return Ok(crate::RunStatus::Unavailable { reason });
        }
        for key in &self.keys {
            if sink.push(finding(key)).is_break() {
                return Ok(crate::RunStatus::Partial {
                    reasons: vec![crate::Incompleteness::LimitReached(
                        crate::BudgetLimit::Findings,
                    )],
                });
            }
        }
        match self.outcome {
            FakeOutcome::Fail => Err(crate::DetectorError::Internal("fake failure")),
            _ => Ok(crate::RunStatus::Complete),
        }
    }
}
