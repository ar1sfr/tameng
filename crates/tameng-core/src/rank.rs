//! The ranking contract (FR-GEN-005, review finding F-16, design §5).
//!
//! Two parts: a priority class (P1–P4) that reports group by, and a fixed
//! order inside each class. Every input is an integer or an enum, so the
//! result is identical on every platform and every run.

use std::cmp::{Ordering, Reverse};

use crate::{
    Category, Confidence, Exploitation, Finding, FindingKey, ProjectPath, Scope, Severity,
};

/// EPSS probability at or above which a finding is raised by one class:
/// 10%, in parts per 100,000 (design O-2). A Tameng constant, not a user
/// setting, so every user and report ranks the same way.
pub const EPSS_RAISE_THRESHOLD: u32 = 10_000;

/// The priority class of a finding. P1 is fixed first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Priority {
    /// Fix first.
    P1,
    /// Fix soon.
    P2,
    /// Plan a fix.
    P3,
    /// Fix when convenient.
    P4,
}

impl Priority {
    /// 0 for P1 … 3 for P4.
    pub const fn index(self) -> u8 {
        match self {
            Self::P1 => 0,
            Self::P2 => 1,
            Self::P3 => 2,
            Self::P4 => 3,
        }
    }

    /// One class more urgent; P1 stays P1.
    const fn raised(self) -> Self {
        match self {
            Self::P1 | Self::P2 => Self::P1,
            Self::P3 => Self::P2,
            Self::P4 => Self::P3,
        }
    }

    /// One class less urgent; P4 stays P4.
    const fn lowered(self) -> Self {
        match self {
            Self::P1 => Self::P2,
            Self::P2 => Self::P3,
            Self::P3 | Self::P4 => Self::P4,
        }
    }
}

/// Step 1 of design §5.1: the class from severity alone.
const fn base_priority(severity: Severity) -> Priority {
    match severity {
        Severity::Critical => Priority::P1,
        Severity::High => Priority::P2,
        Severity::Medium | Severity::Unknown => Priority::P3,
        Severity::Low => Priority::P4,
    }
}

/// A known-malicious package (FR-MAL-001). A suspicious package (FR-MAL-002)
/// shares the category but always has `Confidence::Low` (design §4.3).
fn is_known_malicious(f: &Finding) -> bool {
    f.category == Category::MaliciousPackage && f.confidence == Confidence::High
}

/// The scope used for ranking. Secrets have no test-only exemption: a real
/// credential in a test file is still a real credential (design §4.4, O-3).
fn ranking_scope(f: &Finding) -> Scope {
    if f.category == Category::Secret {
        Scope::Production
    } else {
        f.scope
    }
}

fn epss_at_or_above_threshold(e: &Exploitation) -> bool {
    e.epss()
        .is_some_and(|s| s.probability() >= EPSS_RAISE_THRESHOLD)
}

/// The priority class of a finding (design §5.1). The four steps always run
/// in this order.
pub fn priority(f: &Finding) -> Priority {
    // Step 1: base class from severity.
    let mut class = base_priority(f.severity);

    // Step 2: exploitation evidence. KEV outranks EPSS (ADR-004 D2).
    if matches!(f.exploitation, Exploitation::KnownExploited { .. }) {
        class = Priority::P1;
    } else if epss_at_or_above_threshold(&f.exploitation) {
        class = class.raised();
    }

    // Step 3: a known-malicious package is P1 and is never reduced: test
    // dependencies run on developer machines and CI servers during the build.
    if is_known_malicious(f) {
        return Priority::P1;
    }

    // Step 4: reductions, one class each.
    if f.confidence == Confidence::Low {
        class = class.lowered();
    }
    if ranking_scope(f) == Scope::TestOnly {
        class = class.lowered();
    }
    class
}

const fn exploitation_rank(e: &Exploitation) -> u8 {
    match e {
        Exploitation::KnownExploited { .. } => 0,
        _ => 2,
    }
}

const fn severity_rank(s: Severity) -> u8 {
    match s {
        Severity::Critical => 0,
        Severity::High => 1,
        Severity::Medium => 2,
        Severity::Unknown => 3,
        Severity::Low => 4,
    }
}

const fn confidence_rank(c: Confidence) -> u8 {
    match c {
        Confidence::High => 0,
        Confidence::Medium => 1,
        Confidence::Low => 2,
    }
}

const fn scope_rank(s: Scope) -> u8 {
    match s {
        Scope::Production => 0,
        Scope::Unknown => 1,
        Scope::TestOnly => 2,
    }
}

const fn category_rank(c: Category) -> u8 {
    match c {
        Category::MaliciousPackage => 0,
        Category::VulnerableDependency => 1,
        Category::Secret => 2,
        Category::Code => 3,
        Category::DependencySource => 4,
    }
}

/// `None` after every `Some`. The derived order of `Option` is the opposite
/// (`None < Some`), so the flag comes first.
fn present_first<T>(value: Option<T>) -> (bool, Option<T>) {
    (value.is_none(), value)
}

/// The sort key of a finding (design §5.3). Comparing two keys compares
/// their fields from top to bottom; the first field that differs decides.
///
/// Here deriving `Ord` is intended: the field order *is* the contract, and
/// each field is already a rank where smaller means more urgent.
///
/// The key borrows the path and the finding key from the finding (`'a`), so
/// building it copies no strings.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RankKey<'a> {
    priority: u8,
    exploitation: u8,
    severity: u8,
    /// Highest EPSS first; findings without EPSS after those with one.
    /// `Reverse` flips the order, and `Reverse(None)` sorts after every
    /// `Reverse(Some(_))`.
    epss: Reverse<Option<u32>>,
    confidence: u8,
    scope: u8,
    category: u8,
    path: (bool, Option<&'a ProjectPath>),
    line: (bool, Option<u32>),
    key: &'a FindingKey,
}

/// Builds the sort key of a finding.
pub fn rank_key(f: &Finding) -> RankKey<'_> {
    let exploitation = if epss_at_or_above_threshold(&f.exploitation)
        && !matches!(f.exploitation, Exploitation::KnownExploited { .. })
    {
        1
    } else {
        exploitation_rank(&f.exploitation)
    };
    RankKey {
        priority: priority(f).index(),
        exploitation,
        severity: severity_rank(f.severity),
        epss: Reverse(f.exploitation.epss().map(|s| s.probability())),
        confidence: confidence_rank(f.confidence),
        scope: scope_rank(ranking_scope(f)),
        category: category_rank(f.category),
        path: present_first(f.location.path()),
        line: present_first(f.location.first_line()),
        key: &f.key,
    }
}

/// Compares two findings by the ranking contract. `Less` means `a` comes first.
fn compare(a: &Finding, b: &Finding) -> Ordering {
    rank_key(a).cmp(&rank_key(b))
}

/// Sorts findings, most urgent first.
///
/// `sort_by` rather than `sort_by_key`: the key borrows from each finding,
/// and `sort_by_key` cannot return a key that borrows from its argument.
pub fn rank(findings: &mut [Finding]) {
    findings.sort_by(compare);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::UnavailableReason;
    use crate::testutil::{FindingSpec, epss, kev};
    use crate::{
        Category as C, Confidence as Conf, Exploitation as E, Scope as S, Severity as Sev,
    };
    use proptest::prelude::*;

    /// The worked examples of design §5.2, row by row.
    #[test]
    fn worked_examples() {
        let rows: [(&str, FindingSpec, Priority); 10] = [
            (
                "log4j KEV",
                FindingSpec::new(
                    C::VulnerableDependency,
                    Sev::Critical,
                    kev(None),
                    Conf::High,
                    S::Production,
                ),
                Priority::P1,
            ),
            (
                "High CVE, EPSS 35%",
                FindingSpec::new(
                    C::VulnerableDependency,
                    Sev::High,
                    E::NotListed {
                        epss: Some(epss(35_000)),
                    },
                    Conf::High,
                    S::Production,
                ),
                Priority::P1,
            ),
            (
                "same CVE, test scope",
                FindingSpec::new(
                    C::VulnerableDependency,
                    Sev::High,
                    E::NotListed {
                        epss: Some(epss(35_000)),
                    },
                    Conf::High,
                    S::TestOnly,
                ),
                Priority::P2,
            ),
            (
                "known malicious, test scope",
                FindingSpec::new(
                    C::MaliciousPackage,
                    Sev::Critical,
                    E::NotApplicable,
                    Conf::High,
                    S::TestOnly,
                ),
                Priority::P1,
            ),
            (
                "typosquatting",
                FindingSpec::new(
                    C::MaliciousPackage,
                    Sev::High,
                    E::NotApplicable,
                    Conf::Low,
                    S::Production,
                ),
                Priority::P3,
            ),
            (
                "AWS key",
                FindingSpec::new(
                    C::Secret,
                    Sev::Critical,
                    E::NotApplicable,
                    Conf::High,
                    S::Production,
                ),
                Priority::P1,
            ),
            (
                "SQLi verified flow",
                FindingSpec::new(
                    C::Code,
                    Sev::High,
                    E::NotApplicable,
                    Conf::High,
                    S::Production,
                ),
                Priority::P2,
            ),
            (
                "SAST pattern in tests",
                FindingSpec::new(
                    C::Code,
                    Sev::Medium,
                    E::NotApplicable,
                    Conf::Medium,
                    S::TestOnly,
                ),
                Priority::P4,
            ),
            (
                "GHSA-only, no CVSS",
                FindingSpec::new(
                    C::VulnerableDependency,
                    Sev::Unknown,
                    E::NoCveToLookUp,
                    Conf::High,
                    S::Production,
                ),
                Priority::P3,
            ),
            (
                "DB missing",
                FindingSpec::new(
                    C::VulnerableDependency,
                    Sev::Medium,
                    E::Unavailable {
                        reason: UnavailableReason::DatabaseMissing,
                    },
                    Conf::High,
                    S::Production,
                ),
                Priority::P3,
            ),
        ];
        for (name, spec, expected) in rows {
            assert_eq!(priority(&spec.build("k")), expected, "{name}");
        }
    }

    #[test]
    fn base_class_from_severity() {
        let class = |s| {
            priority(
                &FindingSpec::new(C::Code, s, E::NotApplicable, Conf::High, S::Production)
                    .build("k"),
            )
        };
        assert_eq!(class(Sev::Critical), Priority::P1);
        assert_eq!(class(Sev::High), Priority::P2);
        assert_eq!(class(Sev::Medium), Priority::P3);
        assert_eq!(class(Sev::Unknown), Priority::P3);
        assert_eq!(class(Sev::Low), Priority::P4);
    }

    #[test]
    fn epss_threshold_edge() {
        let class = |p| {
            priority(
                &FindingSpec::new(
                    C::VulnerableDependency,
                    Sev::Low,
                    E::NotListed {
                        epss: Some(epss(p)),
                    },
                    Conf::High,
                    S::Production,
                )
                .build("k"),
            )
        };
        assert_eq!(class(9_999), Priority::P4);
        assert_eq!(class(10_000), Priority::P3);
    }

    #[test]
    fn kev_outranks_everything_but_is_reduced_by_test_scope() {
        let low_kev = FindingSpec::new(
            C::VulnerableDependency,
            Sev::Low,
            kev(None),
            Conf::High,
            S::Production,
        );
        assert_eq!(priority(&low_kev.clone().build("k")), Priority::P1);
        let test_kev = FindingSpec {
            scope: S::TestOnly,
            ..low_kev
        };
        assert_eq!(priority(&test_kev.build("k")), Priority::P2);
    }

    /// Starts at P2, so that each reduction shows and both together reach P4.
    #[test]
    fn reductions_stack_but_stop_at_p4() {
        let class = |severity, confidence, scope| {
            let spec = FindingSpec::new(C::Code, severity, E::NotApplicable, confidence, scope);
            priority(&spec.build("k"))
        };
        assert_eq!(class(Sev::High, Conf::High, S::Production), Priority::P2);
        assert_eq!(class(Sev::High, Conf::Low, S::Production), Priority::P3);
        assert_eq!(class(Sev::High, Conf::High, S::TestOnly), Priority::P3);
        assert_eq!(class(Sev::High, Conf::Low, S::TestOnly), Priority::P4);
        assert_eq!(class(Sev::Medium, Conf::Low, S::TestOnly), Priority::P4);
    }

    #[test]
    fn secrets_ignore_test_scope_and_unknown_scope_counts_as_production() {
        let secret = FindingSpec::new(
            C::Secret,
            Sev::High,
            E::NotApplicable,
            Conf::High,
            S::TestOnly,
        );
        assert_eq!(priority(&secret.build("k")), Priority::P2);
        let unknown =
            FindingSpec::new(C::Code, Sev::High, E::NotApplicable, Conf::High, S::Unknown);
        assert_eq!(priority(&unknown.build("k")), Priority::P2);
    }

    #[test]
    fn missing_data_changes_nothing() {
        for e in [
            E::NoCveToLookUp,
            E::NotApplicable,
            E::Unavailable {
                reason: UnavailableReason::SourceMissing,
            },
            E::NotListed { epss: None },
        ] {
            let spec = FindingSpec::new(
                C::VulnerableDependency,
                Sev::High,
                e,
                Conf::High,
                S::Production,
            );
            assert_eq!(priority(&spec.build("k")), Priority::P2, "{e:?}");
        }
    }

    #[test]
    fn tie_breakers_inside_a_class() {
        // All P1; the order is decided by the keys of design §5.3.
        let kev_low = FindingSpec::new(
            C::VulnerableDependency,
            Sev::Low,
            kev(None),
            Conf::High,
            S::Production,
        )
        .build("a");
        let epss_high = FindingSpec::new(
            C::VulnerableDependency,
            Sev::High,
            E::NotListed {
                epss: Some(epss(50_000)),
            },
            Conf::High,
            S::Production,
        )
        .build("b");
        let epss_higher = FindingSpec::new(
            C::VulnerableDependency,
            Sev::High,
            E::NotListed {
                epss: Some(epss(90_000)),
            },
            Conf::High,
            S::Production,
        )
        .build("c");
        let malicious = FindingSpec::new(
            C::MaliciousPackage,
            Sev::Critical,
            E::NotApplicable,
            Conf::High,
            S::Production,
        )
        .build("d");
        let secret = FindingSpec::new(
            C::Secret,
            Sev::Critical,
            E::NotApplicable,
            Conf::High,
            S::Production,
        )
        .build("e");
        let secret_at = |path: &str| {
            FindingSpec::new(
                C::Secret,
                Sev::Critical,
                E::NotApplicable,
                Conf::High,
                S::Production,
            )
            .with_file(path, 1)
            .build(path)
        };

        let mut findings = vec![
            secret_at("z.yml"),
            secret.clone(),
            epss_high.clone(),
            malicious.clone(),
            secret_at("a.yml"),
            kev_low.clone(),
            epss_higher.clone(),
        ];
        rank(&mut findings);
        let order: Vec<_> = findings.iter().map(|f| f.key.clone()).collect();
        let expected = vec![
            kev_low.key,     // 1. KEV first
            epss_higher.key, // 1. EPSS ≥ threshold, then 3. higher EPSS
            epss_high.key,
            malicious.key,          // 2. Critical; 6. malicious before secret
            secret_at("a.yml").key, // 7. with a path before without; a before z
            secret_at("z.yml").key,
            secret.key,
        ];
        assert_eq!(order, expected);
    }

    #[test]
    fn equal_findings_are_ordered_by_key() {
        let spec = FindingSpec::new(
            C::Code,
            Sev::High,
            E::NotApplicable,
            Conf::High,
            S::Production,
        );
        let (a, b) = (spec.clone().build("a"), spec.build("b"));
        assert_eq!(compare(&a, &b), Ordering::Less);
        assert_eq!(compare(&b, &a), Ordering::Greater);
    }

    proptest! {
        /// Sorting gives the same result whatever the input order.
        #[test]
        fn rank_ignores_input_order(specs in proptest::collection::vec(crate::testutil::any_spec(), 0..40), seed in any::<u64>()) {
            let findings: Vec<Finding> = specs.into_iter().enumerate().map(|(i, s)| s.build(&i.to_string())).collect();
            let mut sorted = findings.clone();
            rank(&mut sorted);
            let mut shuffled = findings;
            crate::testutil::shuffle(&mut shuffled, seed);
            rank(&mut shuffled);
            prop_assert_eq!(sorted, shuffled);
        }

        /// The order is total and consistent: antisymmetric and transitive,
        /// and two different findings are never equal.
        #[test]
        fn order_is_total(a in crate::testutil::any_spec(), b in crate::testutil::any_spec(), c in crate::testutil::any_spec()) {
            let (a, b, c) = (a.build("a"), b.build("b"), c.build("c"));
            prop_assert_eq!(compare(&a, &b), compare(&b, &a).reverse());
            prop_assert_ne!(compare(&a, &b), Ordering::Equal);
            if compare(&a, &b).is_le() && compare(&b, &c).is_le() {
                prop_assert!(compare(&a, &c).is_le());
            }
        }

        /// Invariants of the classes.
        #[test]
        fn class_invariants(spec in crate::testutil::any_spec()) {
            let f = spec.build("k");
            let class = priority(&f);
            if matches!(f.exploitation, E::KnownExploited { .. }) && f.confidence != Conf::Low {
                prop_assert!(class.index() <= Priority::P2.index());
            }
            if is_known_malicious(&f) {
                prop_assert_eq!(class, Priority::P1);
            }
            // A finding is never ranked below its severity's base class minus the two reductions.
            prop_assert!(class.index() <= base_priority(f.severity).index() + 2);
        }
    }
}
