//! The extension points and the scan runner (design §15.4–§15.8; NFR-EXT-001,
//! FR-GEN-002, FR-DB-005).
//!
//! A scan has four phases: detect projects, resolve dependencies, run
//! detectors, rank findings. [`run_scan`] runs them. Every detector reports a
//! status, and a failed, unavailable or partial detector is never presented as
//! "no findings" (design principle 3).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::io;
use std::ops::ControlFlow;

use crate::budget::Usage;
use crate::{
    BudgetLimit, BudgetLimits, Completeness, Config, DependencyGraph, EcosystemId, FileContent,
    Finding, FindingKey, Incompleteness, ProjectInventory, ProjectPath, ReadError, ScanRoot,
    SecretValue, UnavailableReason, detect_projects, rank,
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

/// What a detector needs before it can run. The two needs are independent.
///
/// Every detector looks at the files of the project, so an incomplete walk makes
/// every detector partial, whatever it needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Needs {
    /// It checks build manifests, so there must be at least one.
    pub manifests: bool,
    /// It reads dependency graphs, so phase 2 must run.
    pub dependency_graph: bool,
}

impl Needs {
    /// Needs nothing beyond the scan root.
    pub const NOTHING: Needs = Needs {
        manifests: false,
        dependency_graph: false,
    };
    /// Needs build manifests, but no dependency graph.
    pub const MANIFESTS: Needs = Needs {
        manifests: true,
        dependency_graph: false,
    };
    /// Needs dependency graphs, and so the manifests they are built from.
    pub const DEPENDENCY_GRAPH: Needs = Needs {
        manifests: true,
        dependency_graph: true,
    };
}

/// Why a check could not run at all (FR-DB-005).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnavailableCheck {
    /// The whole project was looked at, and it has no build manifest of a
    /// supported ecosystem.
    NoSupportedProject,
    /// No build manifest was found, but not everything was looked at.
    DiscoveryIncomplete,
    /// There are build manifests, but no dependency graph came out of them.
    NoUsableGraph,
    /// Every ecosystem that found manifests failed to resolve them.
    DependencyResolutionFailed,
    /// The check is planned, but does not exist yet (design §17).
    NotBuiltYet,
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
        /// The kind of the cause. Not the original error: its text may contain
        /// a path.
        kind: io::ErrorKind,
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
        /// The kind of the cause. Not the original error: its text may contain
        /// a path.
        kind: io::ErrorKind,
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

/// What every phase may use: the scan root, the configuration, and the bounded
/// reader with its budget. Create a new one for each scan, because it counts
/// what the scan has used.
#[derive(Debug)]
pub struct ScanEnv<'a> {
    root: &'a ScanRoot,
    config: &'a Config,
    usage: Usage,
}

impl<'a> ScanEnv<'a> {
    /// Creates the environment.
    pub fn new(root: &'a ScanRoot, config: &'a Config) -> Self {
        Self {
            root,
            config,
            usage: Usage::default(),
        }
    }

    /// Reads a project file, within the budget and without following links
    /// (design §16.2). A file that is not read is recorded automatically and
    /// makes the running detector partial, so the caller may simply go on with
    /// the next file.
    pub fn read(&self, path: &ProjectPath) -> Result<FileContent, ReadError> {
        crate::reader::read(self.root, &self.config.budget, &self.usage, path)
    }

    pub(crate) fn usage(&self) -> &Usage {
        &self.usage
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

/// What keeping one secret costs besides its own bytes, roughly. Without it,
/// millions of tiny secrets would seem to cost almost nothing.
const SECRET_OVERHEAD_BYTES: u64 = 64;

/// Collects the findings of all detectors in one scan (design §15.7). It
/// enforces `max_findings` and `max_evidence_bytes` while detectors run, and
/// merges findings with the same key (design §16.7).
#[derive(Debug)]
pub struct FindingSink {
    findings: Vec<Finding>,
    by_key: HashMap<FindingKey, usize>,
    secrets: BTreeSet<SecretValue>,
    secret_bytes: u64,
    secrets_dropped: u64,
    max_findings: u64,
    max_evidence_bytes: u64,
    evidence_bytes: u64,
    evidence_full: bool,
    duplicates: u64,
    dropped: u64,
}

impl FindingSink {
    /// A sink with the limits of a scan.
    pub fn new(limits: &BudgetLimits) -> Self {
        Self {
            findings: Vec::new(),
            by_key: HashMap::new(),
            secrets: BTreeSet::new(),
            secret_bytes: 0,
            secrets_dropped: 0,
            max_findings: limits.max_findings,
            max_evidence_bytes: limits.max_evidence_bytes,
            evidence_bytes: 0,
            evidence_full: false,
            duplicates: 0,
            dropped: 0,
        }
    }

    /// Adds a finding, or merges it into the one with the same key. Returns
    /// `Break` when a limit has been reached: the finding was dropped, and the
    /// detector should stop.
    pub fn push(&mut self, finding: Finding) -> ControlFlow<()> {
        let existing = self
            .by_key
            .get(&finding.key)
            .and_then(|i| self.findings.get_mut(*i));
        if let Some(existing) = existing {
            let merged = existing.clone().merge(finding);
            let bytes = self
                .evidence_bytes
                .saturating_sub(existing.untrusted_bytes())
                .saturating_add(merged.untrusted_bytes());
            if bytes > self.max_evidence_bytes {
                self.evidence_full = true;
                self.dropped += 1;
                return ControlFlow::Break(());
            }
            *existing = merged;
            self.evidence_bytes = bytes;
            self.duplicates += 1;
            return ControlFlow::Continue(());
        }

        let bytes = self
            .evidence_bytes
            .saturating_add(finding.untrusted_bytes());
        if bytes > self.max_evidence_bytes {
            self.evidence_full = true;
        }
        if self.is_full() {
            self.dropped += 1;
            return ControlFlow::Break(());
        }
        self.evidence_bytes = bytes;
        self.by_key.insert(finding.key.clone(), self.findings.len());
        self.findings.push(finding);
        ControlFlow::Continue(())
    }

    /// Registers a secret value, so that the sanitiser removes it from every
    /// output. Call this for every secret, even if its finding was dropped.
    ///
    /// All of them together may take up `max_evidence_bytes`. Beyond that they
    /// are not kept, and the running detector becomes partial. The rules of the
    /// sanitiser still redact every secret with a known shape.
    pub fn register_secret(&mut self, secret: SecretValue) {
        if self.secrets.contains(&secret) {
            return;
        }
        let size = u64::try_from(secret.as_bytes().len()).unwrap_or(u64::MAX);
        let bytes = self
            .secret_bytes
            .saturating_add(size)
            .saturating_add(SECRET_OVERHEAD_BYTES);
        if bytes > self.max_evidence_bytes {
            self.secrets_dropped += 1;
            return;
        }
        self.secret_bytes = bytes;
        self.secrets.insert(secret);
    }

    /// Whether a limit has been reached.
    pub fn is_full(&self) -> bool {
        self.evidence_full || self.count_reached()
    }

    fn count_reached(&self) -> bool {
        u64::try_from(self.findings.len()).map_or(true, |n| n >= self.max_findings)
    }

    /// The limits that have been reached.
    fn limits_reached(&self) -> Vec<Incompleteness> {
        let mut reached = Vec::new();
        if self.count_reached() {
            reached.push(Incompleteness::LimitReached(BudgetLimit::Findings));
        }
        if self.evidence_full {
            reached.push(Incompleteness::LimitReached(BudgetLimit::EvidenceBytes));
        }
        reached
    }

    /// Findings accepted so far.
    pub fn len(&self) -> usize {
        self.findings.len()
    }

    /// Whether no finding was accepted.
    pub fn is_empty(&self) -> bool {
        self.findings.is_empty()
    }

    /// Findings merged into another one with the same key.
    pub fn duplicates(&self) -> u64 {
        self.duplicates
    }

    /// Findings dropped because a limit was reached.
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
    /// Findings merged into another one with the same key.
    pub duplicates_merged: u64,
    /// Findings dropped because a limit was reached.
    pub findings_dropped: u64,
    /// The secrets that were found, for the sanitiser.
    pub secrets: BTreeSet<SecretValue>,
}

/// Whether the scan checked everything it was asked to (design §16.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Every selected detector was complete. Only then may an output say that
    /// there are no issues.
    Complete,
    /// Something was not checked. Without findings, an output says "review
    /// incomplete", never "no issues".
    Incomplete,
}

impl ScanOutcome {
    /// The overall verdict. A scan without detectors checked nothing, so it is
    /// not complete.
    pub fn verdict(&self) -> Verdict {
        let complete = |r: &DetectorRun| matches!(r.status, DetectorRunStatus::Complete);
        if !self.runs.is_empty() && self.runs.iter().all(complete) {
            Verdict::Complete
        } else {
            Verdict::Incomplete
        }
    }
}

/// A problem with the scan as a whole. Everything else is a status inside
/// [`ScanOutcome`].
#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    /// The scan root could not be listed.
    #[error("the directory to scan could not be listed: {0}")]
    RootUnreadable(io::ErrorKind),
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
    let inventory = detect_projects(env, ecosystems).map_err(ScanError::RootUnreadable)?;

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
    let mut graph_reasons = env.usage().take_skipped();
    let failed = |r: &ResolutionRecord| matches!(r, ResolutionRecord::Failed { .. });
    if resolutions.iter().any(failed) || graphs.iter().any(|g| !g.is_complete()) {
        graph_reasons.push(Incompleteness::DependencyResolution);
    }
    let covered: HashSet<&ProjectPath> = graphs.iter().flat_map(|g| g.manifests()).collect();
    let unresolved = inventory
        .manifests
        .iter()
        .filter(|m| !covered.contains(&m.path))
        .count();
    if unresolved > 0 {
        graph_reasons.push(Incompleteness::UnresolvedManifests {
            count: u64::try_from(unresolved).unwrap_or(u64::MAX),
        });
    }
    let walk_complete = inventory.completeness.is_complete();
    let inputs = Inputs {
        walk_complete,
        no_manifests: (!inventory.has_supported_project()).then_some(if walk_complete {
            UnavailableCheck::NoSupportedProject
        } else {
            UnavailableCheck::DiscoveryIncomplete
        }),
        no_graph: graphs
            .is_empty()
            .then_some(if resolutions.iter().all(failed) {
                UnavailableCheck::DependencyResolutionFailed
            } else {
                UnavailableCheck::NoUsableGraph
            }),
        graph_reasons,
    };

    // Phase 3: run the detectors, in id order.
    let mut sink = FindingSink::new(&env.config().budget);
    let ctx = ScanContext::new(env, &inventory, &graphs);
    let runs = selected
        .iter()
        .map(|detector| DetectorRun {
            id: detector.id(),
            status: run_one(*detector, &ctx, &mut sink, &inputs),
        })
        .collect();

    // Phase 4: rank.
    let FindingSink {
        mut findings,
        secrets,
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
        duplicates_merged: duplicates,
        findings_dropped: dropped,
        secrets,
    })
}

/// The results of phases 1 and 2 that affect the status of a detector. The
/// detector cannot know what it was never given, so the runner adds this.
struct Inputs {
    walk_complete: bool,
    /// Why there are no manifests, if there are none.
    no_manifests: Option<UnavailableCheck>,
    /// Why there is no graph, if there is none.
    no_graph: Option<UnavailableCheck>,
    /// Why the graphs are incomplete.
    graph_reasons: Vec<Incompleteness>,
}

fn run_one(
    detector: &dyn Detector,
    ctx: &ScanContext<'_>,
    sink: &mut FindingSink,
    inputs: &Inputs,
) -> DetectorRunStatus {
    let needs = detector.needs();
    let missing = inputs
        .no_manifests
        .filter(|_| needs.manifests || needs.dependency_graph)
        .or(inputs.no_graph.filter(|_| needs.dependency_graph));
    if let Some(reason) = missing {
        return DetectorRunStatus::Unavailable { reason };
    }

    let mut reasons = Vec::new();
    if !inputs.walk_complete {
        reasons.push(Incompleteness::ProjectDetection);
    }
    if needs.dependency_graph {
        reasons.extend(&inputs.graph_reasons);
    }
    if sink.is_full() {
        // Every finding would be dropped, so the detector is not run.
        reasons.extend(sink.limits_reached());
        return partial(reasons);
    }

    let dropped_before = sink.dropped();
    let secrets_dropped_before = sink.secrets_dropped;
    let result = detector.run(ctx, sink);
    reasons.extend(ctx.env().usage().take_skipped());
    if sink.dropped() > dropped_before {
        reasons.extend(sink.limits_reached());
    }
    if sink.secrets_dropped > secrets_dropped_before {
        reasons.push(Incompleteness::LimitReached(BudgetLimit::EvidenceBytes));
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
    use crate::testutil::{
        FakeDetector, FakeEcosystem, FakeResolve, FindingSpec, TempDir, finding, shuffle,
    };
    use crate::{
        Category, Confidence, Evidence, Exploitation, Reference, Sanitiser, Scope, SecretKind,
        SecretRules, Severity, SourceSnippet, UntrustedUrl,
    };
    use tameng_fixtures::{Canary, CanaryKind, assert_no_canary, hostile};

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
    fn duplicate_keys_are_merged_and_counted() {
        let f = fixture("dupes", true);
        let a = FakeDetector::new("code", Needs::NOTHING).with_findings(&["same", "other"]);
        let b = FakeDetector::new("secrets", Needs::NOTHING).with_findings(&["same"]);
        let outcome = f.scan(&[], &[&a, &b], Selection::All).unwrap();
        assert_eq!(outcome.findings.len(), 2);
        assert_eq!(outcome.duplicates_merged, 1);
    }

    #[test]
    fn sink_signals_break_at_the_limit() {
        let mut sink = FindingSink::new(&BudgetLimits {
            max_findings: 1,
            ..BudgetLimits::default()
        });
        assert_eq!(sink.push(finding("a")), ControlFlow::Continue(()));
        assert_eq!(sink.push(finding("a")), ControlFlow::Continue(()));
        assert_eq!(sink.push(finding("b")), ControlFlow::Break(()));
        assert_eq!((sink.len(), sink.duplicates(), sink.dropped()), (1, 1, 1));
    }

    /// The expected order is written out, so a wrong `rank()` fails too (G-9).
    #[test]
    fn findings_are_ranked() {
        let f = fixture("ranked", true);
        let make = |severity, key: &str| {
            let (na, high) = (Exploitation::NotApplicable, Confidence::High);
            FindingSpec::new(Category::Code, severity, na, high, Scope::Production).build(key)
        };
        let ordered = [
            make(Severity::Critical, "z"),
            make(Severity::High, "a"),
            make(Severity::High, "b"),
            make(Severity::Low, "c"),
        ];
        let [first, second, third, fourth] = ordered.clone();
        let d = FakeDetector::new("code", Needs::NOTHING).with(vec![third, fourth, second, first]);
        let outcome = f.scan(&[], &[&d], Selection::All).unwrap();
        assert_eq!(outcome.findings, ordered);
    }

    fn reasons(outcome: &ScanOutcome) -> &[Incompleteness] {
        match &outcome.runs[0].status {
            DetectorRunStatus::Partial { reasons } => reasons,
            other => panic!("expected partial, got {other:?}"),
        }
    }

    fn unavailable(outcome: &ScanOutcome) -> UnavailableCheck {
        match outcome.runs[0].status {
            DetectorRunStatus::Unavailable { reason } => reason,
            ref other => panic!("expected unavailable, got {other:?}"),
        }
    }

    /// G-6: "no project" is only said after looking everywhere.
    #[test]
    fn an_incomplete_walk_without_manifests_is_not_no_project() {
        let mut f = fixture("discovery", false);
        let maven = FakeEcosystem::maven();
        let sources = FakeDetector::new("dependency-sources", Needs::MANIFESTS);
        let secrets = FakeDetector::new("secrets", Needs::NOTHING);
        let scan = |f: &Fixture, d: &dyn Detector| f.scan(&[&maven], &[d], Selection::All).unwrap();

        assert_eq!(
            unavailable(&scan(&f, &sources)),
            UnavailableCheck::NoSupportedProject
        );
        assert_eq!(scan(&f, &secrets).verdict(), Verdict::Complete);

        f.config.budget.max_dir_depth = 1;
        let outcome = scan(&f, &sources);
        assert_eq!(unavailable(&outcome), UnavailableCheck::DiscoveryIncomplete);
        assert_eq!(outcome.verdict(), Verdict::Incomplete);
        // Every detector works on the files that were found.
        let outcome = scan(&f, &secrets);
        assert_eq!(reasons(&outcome), [Incompleteness::ProjectDetection]);
        assert_eq!(outcome.verdict(), Verdict::Incomplete);
    }

    /// G-6: a resolver that returns nothing has not checked anything.
    #[test]
    fn manifests_without_a_graph_are_never_complete() {
        let f = fixture("nograph", true);
        f._dir.touch("lib/pom.xml");
        let deps = FakeDetector::new("dependencies", Needs::DEPENDENCY_GRAPH);
        let scan = |resolve| {
            let maven = FakeEcosystem::maven().resolving(resolve);
            f.scan(&[&maven], &[&deps], Selection::All).unwrap()
        };
        assert_eq!(
            unavailable(&scan(FakeResolve::NoGraph)),
            UnavailableCheck::NoUsableGraph
        );
        assert_eq!(
            reasons(&scan(FakeResolve::FirstOnly)),
            [Incompleteness::UnresolvedManifests { count: 1 }]
        );
        assert_eq!(scan(FakeResolve::Modules).verdict(), Verdict::Complete);
        assert_eq!(
            scan(FakeResolve::CompleteGraphs).verdict(),
            Verdict::Complete
        );
    }

    #[test]
    fn a_scan_without_detectors_is_not_complete() {
        let f = fixture("nothing", true);
        let outcome = f.scan(&[], &[], Selection::All).unwrap();
        assert_eq!(outcome.verdict(), Verdict::Incomplete);
    }

    #[test]
    fn a_failed_read_makes_only_that_detector_partial() {
        let f = fixture("reads", true);
        let careless = FakeDetector::new("code", Needs::NOTHING)
            .reading("missing.java")
            .reading("src");
        let careful = FakeDetector::new("secrets", Needs::NOTHING).reading("src/App.java");
        let outcome = f.scan(&[], &[&careless, &careful], Selection::All).unwrap();
        assert_eq!(
            reasons(&outcome),
            [Incompleteness::SkippedFiles { count: 2 }]
        );
        assert!(matches!(
            outcome.runs[1].status,
            DetectorRunStatus::Complete
        ));
    }

    /// G-12: the more urgent duplicate wins, whatever the order.
    #[test]
    fn duplicates_are_merged_in_any_order() {
        let make = |severity, url: &str| {
            let mut finding = finding("same");
            finding.severity = severity;
            finding.references = vec![Reference::Url(UntrustedUrl::new(url)), Reference::Cwe(89)];
            finding
        };
        let all = [
            make(Severity::Low, "a"),
            make(Severity::Critical, "b"),
            make(Severity::Low, "c"),
        ];
        let mut expected = make(Severity::Critical, "a");
        expected.references = vec![
            Reference::Cwe(89),
            Reference::Url(UntrustedUrl::new("a")),
            Reference::Url(UntrustedUrl::new("b")),
            Reference::Url(UntrustedUrl::new("c")),
        ];
        for seed in 0..20 {
            let mut findings = all.to_vec();
            shuffle(&mut findings, seed);
            // A limit of one: improving a finding needs no room.
            let mut sink = FindingSink::new(&BudgetLimits {
                max_findings: 1,
                ..BudgetLimits::default()
            });
            for finding in findings {
                assert!(sink.push(finding).is_continue());
            }
            assert_eq!(sink.findings, [expected.clone()]);
            assert_eq!(sink.duplicates(), 2);
        }
    }

    #[test]
    fn evidence_is_limited_in_bytes() {
        let mut f = fixture("evidence", true);
        f.config.budget.max_evidence_bytes = 100;
        let make = |key: &str| {
            let mut finding = finding(key);
            finding.evidence = Evidence::Snippet(SourceSnippet::new("x".repeat(60)));
            finding
        };
        let code = FakeDetector::new("code", Needs::NOTHING).with(vec![make("a"), make("b")]);
        let outcome = f.scan(&[], &[&code], Selection::All).unwrap();
        assert_eq!(outcome.findings.len(), 1);
        assert_eq!(outcome.findings_dropped, 1);
        assert!(
            reasons(&outcome).contains(&Incompleteness::LimitReached(BudgetLimit::EvidenceBytes))
        );
    }

    /// G-5: names with secrets and escape sequences, through a whole scan. The
    /// whole outcome is searched, as `Debug` and as sanitised text.
    #[test]
    fn hostile_names_reach_no_output() {
        let maven = FakeEcosystem::maven();
        for mut scene in [
            hostile::secrets_in_names().unwrap(),
            hostile::terminal_escapes().unwrap(),
        ] {
            // A password has no known shape: only the detector knows it.
            let password = Canary::new(CanaryKind::Password, 77);
            let file = scene.project().join("readme.txt");
            std::fs::write(file, "x").unwrap();
            let folder = password.value().replace('/', "%2F");
            std::fs::create_dir(scene.project().join(&folder)).unwrap();
            std::fs::write(scene.project().join(&folder).join("pom.xml"), "x").unwrap();
            scene.canaries.push(password.clone());

            let root = ScanRoot::open(&scene.project()).unwrap();
            let config = Config::default();
            let kind = SecretKind::new("password");
            let secrets = FakeDetector::new("secrets", Needs::MANIFESTS)
                .with_secret(SecretValue::new(kind, folder.as_bytes()));
            let env = ScanEnv::new(&root, &config);
            let outcome = run_scan(&env, &[&maven], &[&secrets], Selection::All).unwrap();
            assert!(outcome.inventory.manifests.len() >= 2);

            let sanitiser = Sanitiser::new(SecretRules::new().unwrap(), &outcome.secrets);
            let shown: String = outcome
                .inventory
                .files
                .iter()
                .map(|path| sanitiser.path(path).to_string() + "\n")
                .collect();
            assert!(shown.contains("readme.txt"));
            assert!(!shown.contains('\u{1b}'));
            assert_eq!(shown.lines().count(), outcome.inventory.files.len());
            assert_no_canary(shown.as_bytes(), &scene.canaries);
            assert_no_canary(format!("{outcome:?} {root:?}").as_bytes(), &scene.canaries);
        }
    }

    #[test]
    fn registered_secrets_are_limited_and_the_run_becomes_partial() {
        let mut f = fixture("secret-limit", true);
        f.config.budget.max_evidence_bytes = 200;
        let secrets = ["one-secret", "one-secret", "two-secret", "three-secret"]
            .map(|s| SecretValue::new(SecretKind::new("x"), s.as_bytes()));
        let mut sink = FindingSink::new(&f.config.budget);
        for secret in secrets {
            sink.register_secret(secret);
        }
        // The repeated one is free; two fit, the third does not.
        assert_eq!((sink.secrets.len(), sink.secrets_dropped), (2, 1));

        struct Greedy;
        impl Detector for Greedy {
            fn id(&self) -> DetectorId {
                DetectorId::new("greedy")
            }
            fn needs(&self) -> Needs {
                Needs::NOTHING
            }
            fn run(
                &self,
                _: &ScanContext<'_>,
                sink: &mut FindingSink,
            ) -> Result<RunStatus, DetectorError> {
                sink.register_secret(SecretValue::new(SecretKind::new("x"), &[b'x'; 500]));
                Ok(RunStatus::Complete)
            }
        }
        let env = ScanEnv::new(&f.root, &f.config);
        let outcome = run_scan(&env, &[], &[&Greedy], Selection::All).unwrap();
        assert!(matches!(
            &outcome.runs[0].status,
            DetectorRunStatus::Partial { reasons }
                if *reasons == [Incompleteness::LimitReached(BudgetLimit::EvidenceBytes)]
        ));
    }
}
