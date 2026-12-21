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
