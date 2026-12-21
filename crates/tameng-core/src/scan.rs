//! The extension points and the scan runner (design §15.4–§15.8; NFR-EXT-001,
//! FR-GEN-002, FR-DB-005).
//!
//! A scan has four phases: detect projects, resolve dependencies, run
//! detectors, rank findings. [`run_scan`] runs them. Every detector reports a
//! status, and a failed, unavailable or partial detector is never presented as
//! "no findings" (design principle 3).

use std::collections::HashSet;
use std::fmt;
use std::io;
use std::ops::ControlFlow;

use crate::{
    BudgetLimit, Completeness, Config, DependencyGraph, EcosystemId, Finding, FindingKey,
    Incompleteness, ProjectInventory, ProjectPath, ScanRoot, UnavailableReason, detect_projects,
    rank,
};

/// The user-facing name of a detector, e.g. `secrets` (design §15.4, O-10).
/// Compiled into Tameng: lowercase ASCII letters and single inner `-` only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DetectorId(&'static str);

impl DetectorId {
    /// Creates an identifier. [`run_scan`] rejects one that is not valid.
    pub const fn new(id: &'static str) -> Self {
        Self(id)
    }

    /// The identifier.
    pub const fn as_str(&self) -> &'static str {
        self.0
    }

    /// Whether it follows the naming rule.
    pub fn is_valid(&self) -> bool {
        let id = self.0;
        !id.is_empty()
            && !id.starts_with('-')
            && !id.ends_with('-')
            && !id.contains("--")
            && id.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
    }
}

impl fmt::Display for DetectorId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

/// What a detector needs before it can run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Needs {
    /// It reads dependency graphs, so phase 2 must run.
    pub dependency_graph: bool,
}

impl Needs {
    /// Needs nothing beyond the scan root.
    pub const NOTHING: Needs = Needs {
        dependency_graph: false,
    };
    /// Needs dependency graphs.
    pub const DEPENDENCY_GRAPH: Needs = Needs {
        dependency_graph: true,
    };
}

/// Why a check could not run at all (FR-DB-005).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnavailableCheck {
    /// No build manifest of a supported ecosystem was found.
    NoSupportedProject,
    /// Every ecosystem that found manifests failed to resolve them.
    DependencyResolutionFailed,
    /// The local vulnerability database cannot be used.
    Database(UnavailableReason),
}

/// How complete a detector's own run was.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunStatus {
    /// It checked everything it was meant to.
    Complete,
    /// It stopped early or skipped something; the reasons are listed.
    Partial {
        /// The reasons.
        reasons: Vec<Incompleteness>,
    },
    /// A prerequisite is missing, so it did not run.
    Unavailable {
        /// The prerequisite.
        reason: UnavailableCheck,
    },
}

/// A detector failure. No variant carries text from the project (design §8).
#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum DetectorError {
    /// A project file could not be read.
    #[error("could not read a project file")]
    Io {
        /// The file.
        path: ProjectPath,
        /// The cause.
        #[source]
        source: io::Error,
    },
    /// A bug or an impossible state inside the detector. Tameng's own text only.
    #[error("internal error in a detector: {0}")]
    Internal(&'static str),
}

/// An ecosystem failure. No variant carries text from the project (design §8).
#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum EcosystemError {
    /// A build file could not be read.
    #[error("could not read a build file")]
    Io {
        /// The file.
        path: ProjectPath,
        /// The cause.
        #[source]
        source: io::Error,
    },
    /// A bug or an impossible state inside the ecosystem. Tameng's own text only.
    #[error("internal error while resolving dependencies: {0}")]
    Internal(&'static str),
}

/// One check, such as secrets or vulnerable dependencies (design §15.4).
///
/// Prerequisites that core cannot name, such as the vulnerability database,
/// are given to the detector when the CLI builds it. A detector whose
/// prerequisite is missing returns [`RunStatus::Unavailable`].
pub trait Detector {
    /// Stable, user-facing name, used to run one detector alone (FR-GEN-002).
    fn id(&self) -> DetectorId;
    /// What the detector needs before it can run.
    fn needs(&self) -> Needs;
    /// Runs the check. Findings go into the sink; the return value says how
    /// complete the run was. When `sink.push` returns `Break`, the detector
    /// should stop and return [`RunStatus::Partial`].
    fn run(
        &self,
        ctx: &ScanContext<'_>,
        sink: &mut FindingSink,
    ) -> Result<RunStatus, DetectorError>;
}

/// A package ecosystem, such as Maven (design §15.5). Adding one needs no
/// change to the traits, the walk, the ranking or the runner (NFR-EXT-001).
pub trait Ecosystem {
    /// Its identifier.
    fn id(&self) -> EcosystemId;
    /// File names that mark a project of this ecosystem, e.g. `["pom.xml"]`.
    fn manifest_names(&self) -> &'static [&'static str];
    /// Turns all manifests of this ecosystem into dependency graphs, one per
    /// top-level project. Only the ecosystem knows how manifests group (for
    /// example Maven modules), so it receives all of them at once.
    fn resolve(
        &self,
        env: &ScanEnv<'_>,
        manifests: &[ProjectPath],
    ) -> Result<Vec<DependencyGraph>, EcosystemError>;
}

/// What every phase may use. Plan step P2.6 adds the bounded reader and the
/// budget here, without changing the trait signatures.
#[derive(Debug, Clone, Copy)]
pub struct ScanEnv<'a> {
    root: &'a ScanRoot,
    config: &'a Config,
}

impl<'a> ScanEnv<'a> {
    /// Creates the environment.
    pub fn new(root: &'a ScanRoot, config: &'a Config) -> Self {
        Self { root, config }
    }

    /// The scan root.
    pub fn root(&self) -> &'a ScanRoot {
        self.root
    }

    /// The user configuration.
    pub fn config(&self) -> &'a Config {
        self.config
    }
}

/// What a detector sees: the environment plus the results of phases 1 and 2.
#[derive(Debug, Clone, Copy)]
pub struct ScanContext<'a> {
    env: &'a ScanEnv<'a>,
    inventory: &'a ProjectInventory,
    graphs: &'a [DependencyGraph],
}

impl<'a> ScanContext<'a> {
    /// Creates a context. The runner does this; detector tests may too.
    pub fn new(
        env: &'a ScanEnv<'a>,
        inventory: &'a ProjectInventory,
        graphs: &'a [DependencyGraph],
    ) -> Self {
        Self {
            env,
            inventory,
            graphs,
        }
    }

    /// The environment.
    pub fn env(&self) -> &'a ScanEnv<'a> {
        self.env
    }

    /// What project detection found.
    pub fn inventory(&self) -> &'a ProjectInventory {
        self.inventory
    }

    /// The dependency graphs; empty when no selected detector needs them.
    pub fn graphs(&self) -> &'a [DependencyGraph] {
        self.graphs
    }
}

/// Collects the findings of all detectors in one scan (design §15.7). It
/// enforces the finding limit (§7) while detectors run, and ignores a finding
/// whose key was already seen.
#[derive(Debug)]
pub struct FindingSink {
    findings: Vec<Finding>,
    keys: HashSet<FindingKey>,
    limit: u64,
    duplicates: u64,
    dropped: u64,
}

impl FindingSink {
    /// A sink that accepts at most `limit` findings.
    pub fn new(limit: u64) -> Self {
        Self {
            findings: Vec::new(),
            keys: HashSet::new(),
            limit,
            duplicates: 0,
            dropped: 0,
        }
    }

    /// Adds a finding. Returns `Break` when the limit has been reached: the
    /// finding was dropped, and the detector should stop.
    pub fn push(&mut self, finding: Finding) -> ControlFlow<()> {
        if self.keys.contains(&finding.key) {
            self.duplicates += 1;
            return ControlFlow::Continue(());
        }
        if self.is_full() {
            self.dropped += 1;
            return ControlFlow::Break(());
        }
        self.keys.insert(finding.key.clone());
        self.findings.push(finding);
        ControlFlow::Continue(())
    }

    /// Whether the limit has been reached.
    pub fn is_full(&self) -> bool {
        u64::try_from(self.findings.len()).map_or(true, |n| n >= self.limit)
    }

    /// Findings accepted so far.
    pub fn len(&self) -> usize {
        self.findings.len()
    }

    /// Whether no finding was accepted.
    pub fn is_empty(&self) -> bool {
        self.findings.is_empty()
    }

    /// Findings ignored because their key was already seen.
    pub fn duplicates(&self) -> u64 {
        self.duplicates
    }

    /// Findings dropped because the limit was reached.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }
}

/// Which detectors to run (FR-GEN-001, FR-GEN-002).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Selection<'a> {
    /// Every registered detector.
    All,
    /// One detector, by its user-facing name.
    Only(&'a str),
}

/// What happened when one ecosystem resolved its manifests.
#[derive(Debug)]
pub enum ResolutionRecord {
    /// Graphs were produced (each may still be partial).
    Resolved {
        /// The ecosystem.
        ecosystem: EcosystemId,
        /// How many graphs.
        graphs: usize,
    },
    /// The ecosystem failed.
    Failed {
        /// The ecosystem.
        ecosystem: EcosystemId,
        /// The failure.
        error: EcosystemError,
    },
}

/// The final status of one detector in a scan.
#[derive(Debug)]
pub enum DetectorRunStatus {
    /// It checked everything.
    Complete,
    /// It, or an input it depends on, is incomplete.
    Partial {
        /// The reasons, sorted.
        reasons: Vec<Incompleteness>,
    },
    /// It could not run.
    Unavailable {
        /// Why.
        reason: UnavailableCheck,
    },
    /// It failed. Findings it produced before failing are kept.
    Failed {
        /// The failure.
        error: DetectorError,
    },
}

/// One detector's entry in the scan outcome.
#[derive(Debug)]
pub struct DetectorRun {
    /// The detector.
    pub id: DetectorId,
    /// Its status.
    pub status: DetectorRunStatus,
}

/// Everything a scan produced. Every output shows the statuses, not only the
/// findings.
#[derive(Debug)]
pub struct ScanOutcome {
    /// Phase 1.
    pub inventory: ProjectInventory,
    /// Phase 2, per ecosystem that had manifests; empty when not needed.
    pub resolutions: Vec<ResolutionRecord>,
    /// Phase 2 graphs.
    pub graphs: Vec<DependencyGraph>,
    /// Phase 3, per selected detector, ordered by id.
    pub runs: Vec<DetectorRun>,
    /// Phase 4: the findings, ranked (§5).
    pub findings: Vec<Finding>,
    /// Findings ignored because their key had already been reported.
    pub duplicates_ignored: u64,
    /// Findings dropped because the finding limit was reached.
    pub findings_dropped: u64,
}

/// A problem with the scan as a whole. Everything else is a status inside
/// [`ScanOutcome`].
#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    /// The scan root could not be listed.
    #[error("the directory to scan could not be listed")]
    RootUnreadable(#[source] io::Error),
    /// The selected detector does not exist.
    #[error("unknown detector; valid detectors are: {}", .valid.join(", "))]
    UnknownDetector {
        /// The valid names, sorted.
        valid: Vec<&'static str>,
    },
    /// A registered detector has an invalid id (a Tameng bug).
    #[error("invalid detector id `{0}`")]
    InvalidDetectorId(&'static str),
    /// Two registered detectors share an id (a Tameng bug).
    #[error("two detectors are named `{0}`")]
    DuplicateDetector(&'static str),
    /// Two registered ecosystems share an id (a Tameng bug).
    #[error("two ecosystems have the same id")]
    DuplicateEcosystem,
}

/// Runs a scan: detect projects, resolve dependencies when a selected
/// detector needs them, run the selected detectors in id order, and rank the
/// findings (design §15.7).
pub fn run_scan(
    env: &ScanEnv<'_>,
    ecosystems: &[&dyn Ecosystem],
    detectors: &[&dyn Detector],
    selection: Selection<'_>,
) -> Result<ScanOutcome, ScanError> {
    let selected = select_detectors(detectors, selection)?;
    check_ecosystems(ecosystems)?;

    // Phase 1: detect projects.
    let inventory = detect_projects(env.root(), &env.config().budget, ecosystems)
        .map_err(ScanError::RootUnreadable)?;

    // Phase 2: resolve, only if a selected detector needs graphs.
    let needs_graphs = selected.iter().any(|d| d.needs().dependency_graph);
    let mut resolutions = Vec::new();
    let mut graphs = Vec::new();
    if needs_graphs {
        for ecosystem in ecosystems {
            let manifests = inventory.manifests_of(ecosystem.id());
            if manifests.is_empty() {
                continue;
            }
            match ecosystem.resolve(env, &manifests) {
                Ok(found) => {
                    resolutions.push(ResolutionRecord::Resolved {
                        ecosystem: ecosystem.id(),
                        graphs: found.len(),
                    });
                    graphs.extend(found);
                }
                Err(error) => resolutions.push(ResolutionRecord::Failed {
                    ecosystem: ecosystem.id(),
                    error,
                }),
            }
        }
    }
    let any_failed = resolutions
        .iter()
        .any(|r| matches!(r, ResolutionRecord::Failed { .. }));
    let all_failed = any_failed
        && resolutions
            .iter()
            .all(|r| matches!(r, ResolutionRecord::Failed { .. }));
    let graph_inputs = GraphInputs {
        has_project: inventory.has_supported_project(),
        all_failed,
        resolution_incomplete: any_failed || graphs.iter().any(|g| !g.is_complete()),
        detection_incomplete: !inventory.completeness.is_complete(),
    };

    // Phase 3: run the detectors, in id order.
    let mut sink = FindingSink::new(env.config().budget.max_findings);
    let ctx = ScanContext::new(env, &inventory, &graphs);
    let runs = selected
        .iter()
        .map(|detector| DetectorRun {
            id: detector.id(),
            status: run_one(*detector, &ctx, &mut sink, &graph_inputs),
        })
        .collect();

    // Phase 4: rank.
    let FindingSink {
        mut findings,
        duplicates,
        dropped,
        ..
    } = sink;
    rank(&mut findings);
    Ok(ScanOutcome {
        inventory,
        resolutions,
        graphs,
        runs,
        findings,
        duplicates_ignored: duplicates,
        findings_dropped: dropped,
    })
}

/// The state of phase 1 and 2 that affects detectors needing graphs.
struct GraphInputs {
    has_project: bool,
    all_failed: bool,
    resolution_incomplete: bool,
    detection_incomplete: bool,
}

fn run_one(
    detector: &dyn Detector,
    ctx: &ScanContext<'_>,
    sink: &mut FindingSink,
    graph_inputs: &GraphInputs,
) -> DetectorRunStatus {
    let needs_graph = detector.needs().dependency_graph;
    if needs_graph && !graph_inputs.has_project {
        return DetectorRunStatus::Unavailable {
            reason: UnavailableCheck::NoSupportedProject,
        };
    }
    if needs_graph && graph_inputs.all_failed {
        return DetectorRunStatus::Unavailable {
            reason: UnavailableCheck::DependencyResolutionFailed,
        };
    }

    let mut reasons = Vec::new();
    if needs_graph && graph_inputs.resolution_incomplete {
        reasons.push(Incompleteness::DependencyResolution);
    }
    if needs_graph && graph_inputs.detection_incomplete {
        reasons.push(Incompleteness::ProjectDetection);
    }
    let findings_limit = Incompleteness::LimitReached(BudgetLimit::Findings);
    if sink.is_full() {
        // Every finding would be dropped, so the detector is not run.
        reasons.push(findings_limit);
        return partial(reasons);
    }

    let dropped_before = sink.dropped();
    let result = detector.run(ctx, sink);
    if sink.dropped() > dropped_before {
        reasons.push(findings_limit);
    }
    match result {
        Ok(RunStatus::Complete) => partial(reasons),
        Ok(RunStatus::Partial { reasons: own }) => {
            reasons.extend(own);
            partial(reasons)
        }
        Ok(RunStatus::Unavailable { reason }) => DetectorRunStatus::Unavailable { reason },
        Err(error) => DetectorRunStatus::Failed { error },
    }
}

/// `Complete` when there are no reasons, otherwise `Partial`.
fn partial(reasons: Vec<Incompleteness>) -> DetectorRunStatus {
    match Completeness::from_reasons(reasons) {
        Completeness::Complete => DetectorRunStatus::Complete,
        Completeness::Partial { reasons } => DetectorRunStatus::Partial { reasons },
    }
}

/// Checks the registered detectors and returns the selected ones, by id.
fn select_detectors<'d>(
    detectors: &[&'d dyn Detector],
    selection: Selection<'_>,
) -> Result<Vec<&'d dyn Detector>, ScanError> {
    let mut sorted = detectors.to_vec();
    sorted.sort_by_key(|d| d.id());
    for pair in sorted.windows(2) {
        if let [a, b] = pair
            && a.id() == b.id()
        {
            return Err(ScanError::DuplicateDetector(a.id().as_str()));
        }
    }
    if let Some(bad) = sorted.iter().find(|d| !d.id().is_valid()) {
        return Err(ScanError::InvalidDetectorId(bad.id().as_str()));
    }
    match selection {
        Selection::All => Ok(sorted),
        Selection::Only(name) => match sorted.iter().find(|d| d.id().as_str() == name) {
            Some(d) => Ok(vec![*d]),
            None => Err(ScanError::UnknownDetector {
                valid: sorted.iter().map(|d| d.id().as_str()).collect(),
            }),
        },
    }
}

fn check_ecosystems(ecosystems: &[&dyn Ecosystem]) -> Result<(), ScanError> {
    let mut seen = HashSet::new();
    if ecosystems.iter().all(|e| seen.insert(e.id())) {
        Ok(())
    } else {
        Err(ScanError::DuplicateEcosystem)
    }
}

/// Both traits must stay usable as trait objects (`dyn`), because the CLI
/// keeps detectors of different types in one list (design §15.8). This
/// function does nothing; it only fails to compile if that ever breaks.
#[allow(dead_code)]
fn assert_dyn_compatible(_: &dyn Detector, _: &dyn Ecosystem) {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{FakeDetector, FakeEcosystem, FakeResolve, TempDir, finding};

    struct Fixture {
        _dir: TempDir,
        root: ScanRoot,
        config: Config,
    }

    /// A project with a root `pom.xml`, unless `pom` is false.
    fn fixture(name: &str, pom: bool) -> Fixture {
        let dir = TempDir::new(name);
        if pom {
            dir.touch("pom.xml");
        }
        dir.touch("src/App.java");
        let root = ScanRoot::open(&dir.0).unwrap();
        Fixture {
            _dir: dir,
            root,
            config: Config::default(),
        }
    }

    impl Fixture {
        fn scan(
            &self,
            ecosystems: &[&dyn Ecosystem],
            detectors: &[&dyn Detector],
            selection: Selection<'_>,
        ) -> Result<ScanOutcome, ScanError> {
            let env = ScanEnv::new(&self.root, &self.config);
            run_scan(&env, ecosystems, detectors, selection)
        }
    }

    fn ids(outcome: &ScanOutcome) -> Vec<&'static str> {
        outcome.runs.iter().map(|r| r.id.as_str()).collect()
    }

    #[test]
    fn detector_ids_follow_the_naming_rule() {
        for ok in ["code", "dependency-sources", "secrets"] {
            assert!(DetectorId::new(ok).is_valid(), "{ok}");
        }
        for bad in ["", "-a", "a-", "a--b", "Secrets", "a_b", "a1"] {
            assert!(!DetectorId::new(bad).is_valid(), "{bad}");
        }
    }

    #[test]
    fn detectors_run_in_id_order_whatever_the_registration_order() {
        let f = fixture("order", true);
        let maven = FakeEcosystem::maven();
        let a = FakeDetector::new("secrets", Needs::NOTHING);
        let b = FakeDetector::new("code", Needs::NOTHING);
        let c = FakeDetector::new("dependencies", Needs::DEPENDENCY_GRAPH);
        let outcome = f.scan(&[&maven], &[&a, &b, &c], Selection::All).unwrap();
        assert_eq!(ids(&outcome), ["code", "dependencies", "secrets"]);
        assert!(
            outcome
                .runs
                .iter()
                .all(|r| matches!(r.status, DetectorRunStatus::Complete))
        );
        assert_eq!(maven.resolve_calls(), 1);
    }

    #[test]
    fn a_single_detector_runs_alone_and_skips_resolution_when_not_needed() {
        let f = fixture("only", true);
        let maven = FakeEcosystem::maven();
        let secrets = FakeDetector::new("secrets", Needs::NOTHING);
        let deps = FakeDetector::new("dependencies", Needs::DEPENDENCY_GRAPH);
        let outcome = f
            .scan(&[&maven], &[&secrets, &deps], Selection::Only("secrets"))
            .unwrap();
        assert_eq!(ids(&outcome), ["secrets"]);
        assert_eq!(deps.run_calls(), 0);
        assert_eq!(maven.resolve_calls(), 0);
        assert!(outcome.resolutions.is_empty());
    }

    #[test]
    fn an_unknown_detector_lists_the_valid_ones() {
        let f = fixture("unknown", true);
        let a = FakeDetector::new("secrets", Needs::NOTHING);
        let b = FakeDetector::new("code", Needs::NOTHING);
        let err = f
            .scan(&[], &[&a, &b], Selection::Only("secret"))
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "unknown detector; valid detectors are: code, secrets"
        );
    }

    #[test]
    fn registration_mistakes_are_errors() {
        let f = fixture("registration", true);
        let a = FakeDetector::new("code", Needs::NOTHING);
        let b = FakeDetector::new("code", Needs::NOTHING);
        assert!(matches!(
            f.scan(&[], &[&a, &b], Selection::All),
            Err(ScanError::DuplicateDetector("code"))
        ));
        let bad = FakeDetector::new("Code", Needs::NOTHING);
        assert!(matches!(
            f.scan(&[], &[&bad], Selection::All),
            Err(ScanError::InvalidDetectorId("Code"))
        ));
        let m1 = FakeEcosystem::maven();
        let m2 = FakeEcosystem::maven();
        assert!(matches!(
            f.scan(&[&m1, &m2], &[&a], Selection::All),
            Err(ScanError::DuplicateEcosystem)
        ));
    }

    #[test]
    fn without_a_supported_project_graph_detectors_are_unavailable_and_others_run() {
        let f = fixture("noproject", false);
        let maven = FakeEcosystem::maven();
        let secrets = FakeDetector::new("secrets", Needs::NOTHING).with_findings(&["s1"]);
        let deps = FakeDetector::new("dependencies", Needs::DEPENDENCY_GRAPH);
        let outcome = f
            .scan(&[&maven], &[&secrets, &deps], Selection::All)
            .unwrap();
        assert!(matches!(
            outcome.runs[0].status,
            DetectorRunStatus::Unavailable {
                reason: UnavailableCheck::NoSupportedProject
            }
        ));
        assert!(matches!(
            outcome.runs[1].status,
            DetectorRunStatus::Complete
        ));
        assert_eq!(deps.run_calls(), 0);
        assert_eq!(outcome.findings.len(), 1);
    }

    #[test]
    fn a_failing_or_unavailable_detector_does_not_stop_the_others() {
        let f = fixture("failing", true);
        let failing = FakeDetector::new("code", Needs::NOTHING)
            .with_findings(&["c1"])
            .failing();
        let no_db = FakeDetector::new("dependencies", Needs::DEPENDENCY_GRAPH).unavailable(
            UnavailableCheck::Database(UnavailableReason::DatabaseMissing),
        );
        let secrets = FakeDetector::new("secrets", Needs::NOTHING).with_findings(&["s1"]);
        let maven = FakeEcosystem::maven();
        let outcome = f
            .scan(&[&maven], &[&failing, &no_db, &secrets], Selection::All)
            .unwrap();
        assert!(matches!(
            outcome.runs[0].status,
            DetectorRunStatus::Failed { .. }
        ));
        assert!(matches!(
            outcome.runs[1].status,
            DetectorRunStatus::Unavailable {
                reason: UnavailableCheck::Database(UnavailableReason::DatabaseMissing)
            }
        ));
        assert!(matches!(
            outcome.runs[2].status,
            DetectorRunStatus::Complete
        ));
        // Findings produced before the failure are kept.
        assert_eq!(outcome.findings.len(), 2);
    }

    #[test]
    fn resolution_failures_and_partial_graphs_reach_the_detector_status() {
        let f = fixture("resolution", true);
        let deps = FakeDetector::new("dependencies", Needs::DEPENDENCY_GRAPH);
        let secrets = FakeDetector::new("secrets", Needs::NOTHING);

        let failing = FakeEcosystem::maven().resolving(FakeResolve::Fail);
        let outcome = f
            .scan(&[&failing], &[&deps, &secrets], Selection::All)
            .unwrap();
        assert!(matches!(
            outcome.runs[0].status,
            DetectorRunStatus::Unavailable {
                reason: UnavailableCheck::DependencyResolutionFailed
            }
        ));
        assert!(matches!(
            outcome.runs[1].status,
            DetectorRunStatus::Complete
        ));
        assert!(matches!(
            outcome.resolutions[0],
            ResolutionRecord::Failed { .. }
        ));

        let partial_graph = FakeEcosystem::maven().resolving(FakeResolve::PartialGraph);
        let outcome = f.scan(&[&partial_graph], &[&deps], Selection::All).unwrap();
        match &outcome.runs[0].status {
            DetectorRunStatus::Partial { reasons } => {
                assert_eq!(reasons, &[Incompleteness::DependencyResolution]);
            }
            other => panic!("expected partial, got {other:?}"),
        }
        assert_eq!(outcome.graphs.len(), 1);
    }

    #[test]
    fn the_finding_limit_marks_the_scan_partial() {
        let mut f = fixture("limit", true);
        f.config.budget.max_findings = 2;
        let code = FakeDetector::new("code", Needs::NOTHING).with_findings(&["c1", "c2", "c3"]);
        let secrets = FakeDetector::new("secrets", Needs::NOTHING).with_findings(&["s1"]);
        let outcome = f.scan(&[], &[&code, &secrets], Selection::All).unwrap();
        let limit = vec![Incompleteness::LimitReached(BudgetLimit::Findings)];
        for run in &outcome.runs {
            match &run.status {
                DetectorRunStatus::Partial { reasons } => assert_eq!(reasons, &limit),
                other => panic!("expected partial, got {other:?}"),
            }
        }
        assert_eq!(outcome.findings.len(), 2);
        assert_eq!(outcome.findings_dropped, 1);
        // The second detector was not run: everything would have been dropped.
        assert_eq!(secrets.run_calls(), 0);
    }

    #[test]
    fn duplicate_keys_are_ignored_and_counted() {
        let f = fixture("dupes", true);
        let a = FakeDetector::new("code", Needs::NOTHING).with_findings(&["same", "other"]);
        let b = FakeDetector::new("secrets", Needs::NOTHING).with_findings(&["same"]);
        let outcome = f.scan(&[], &[&a, &b], Selection::All).unwrap();
        assert_eq!(outcome.findings.len(), 2);
        assert_eq!(outcome.duplicates_ignored, 1);
    }

    #[test]
    fn sink_signals_break_at_the_limit() {
        let mut sink = FindingSink::new(1);
        assert_eq!(sink.push(finding("a")), ControlFlow::Continue(()));
        assert_eq!(sink.push(finding("a")), ControlFlow::Continue(()));
        assert_eq!(sink.push(finding("b")), ControlFlow::Break(()));
        assert_eq!((sink.len(), sink.duplicates(), sink.dropped()), (1, 1, 1));
    }

    #[test]
    fn findings_are_ranked() {
        let f = fixture("ranked", true);
        let d = FakeDetector::new("code", Needs::NOTHING).with_findings(&["z", "a", "m"]);
        let outcome = f.scan(&[], &[&d], Selection::All).unwrap();
        let mut expected = outcome.findings.clone();
        rank(&mut expected);
        assert_eq!(outcome.findings, expected);
    }
}
