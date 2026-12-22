//! Category (c): secrets in the files of a project (FR-SEC-*).
//!
//! Design: `docs/design/tameng-secrets.md`. So far one rule reports findings.
//! The detector never asks which language a project uses (FR-SEC-006).

#![forbid(unsafe_code)]

use tameng_core::{
    Category, Confidence, Detector, DetectorError, DetectorId, Evidence, Exploitation, Finding,
    FindingKey, FindingSink, Incompleteness, LineSpan, Location, MessageId, Mitigation, Needs,
    ProjectPath, Reference, RuleId, RunStatus, ScanContext, Scope, SecretMatch, SecretRules,
    SecretValue, Severity, Text,
};

/// The rule for AWS access key IDs.
const AWS_ACCESS_KEY: RuleId = RuleId::new("secrets.aws-access-key");

/// The kind of secret in the shared rules that this rule reports.
const AWS_ACCESS_KEY_KIND: &str = "aws-access-key";

/// Finds secrets in project files. The findings hold their position and kind,
/// never their value.
#[derive(Debug)]
pub struct SecretsDetector {
    rules: SecretRules,
}

impl SecretsDetector {
    /// Uses the same rules as the sanitiser, so that whatever is found is also
    /// redacted.
    pub fn new(rules: SecretRules) -> Self {
        Self { rules }
    }
}

impl Detector for SecretsDetector {
    fn id(&self) -> DetectorId {
        DetectorId::new("secrets")
    }

    fn needs(&self) -> Needs {
        Needs::NOTHING
    }

    fn run(
        &self,
        ctx: &ScanContext<'_>,
        sink: &mut FindingSink,
    ) -> Result<RunStatus, DetectorError> {
        for path in &ctx.inventory().files {
            // The reader records a file that it could not read.
            let Ok(content) = ctx.env().read(path) else {
                continue;
            };
            let bytes = content.as_bytes();
            let matches = self.rules.find(bytes);
            // First all of them: the loop below may stop early.
            for found in &matches {
                if let Some(value) = bytes.get(found.range.clone()) {
                    sink.register_secret(SecretValue::new(found.kind, value));
                }
            }
            if report(path, bytes, &matches, sink).is_break() {
                break;
            }
        }
        // Most kinds of secrets have no rule that reports them yet (CL-3).
        Ok(RunStatus::Partial {
            reasons: vec![Incompleteness::LimitedRules],
        })
    }
}

/// Reports the matches of one file, which are sorted by position.
fn report(
    path: &ProjectPath,
    bytes: &[u8],
    matches: &[SecretMatch],
    sink: &mut FindingSink,
) -> std::ops::ControlFlow<()> {
    let mut line: u32 = 1;
    let mut counted = 0;
    for found in matches {
        if found.kind.as_str() != AWS_ACCESS_KEY_KIND {
            continue;
        }
        let start = found.range.start;
        // Counting on from the last match keeps this linear.
        let newlines = bytes
            .get(counted..start)
            .unwrap_or_default()
            .iter()
            .filter(|b| **b == b'\n')
            .count();
        line = line.saturating_add(u32::try_from(newlines).unwrap_or(u32::MAX));
        counted = start;
        sink.push(aws_access_key(path, line, stands_alone(bytes, found)))?;
    }
    std::ops::ControlFlow::Continue(())
}

/// Whether no letter or digit touches the match. Inside a longer code it is
/// probably a coincidence.
fn stands_alone(bytes: &[u8], found: &SecretMatch) -> bool {
    let touches = |at: Option<usize>| {
        at.and_then(|i| bytes.get(i))
            .is_some_and(u8::is_ascii_alphanumeric)
    };
    !touches(found.range.start.checked_sub(1)) && !touches(Some(found.range.end))
}

fn aws_access_key(path: &ProjectPath, line: u32, alone: bool) -> Finding {
    let message = |id| Text::message(MessageId::new(id));
    Finding {
        rule: AWS_ACCESS_KEY,
        key: FindingKey::new(
            AWS_ACCESS_KEY,
            &[path.as_bytes(), line.to_string().as_bytes()],
        ),
        category: Category::Secret,
        severity: Severity::High,
        exploitation: Exploitation::NotApplicable,
        confidence: if alone {
            Confidence::High
        } else {
            Confidence::Low
        },
        scope: Scope::Production,
        location: Location::File {
            path: path.clone(),
            span: LineSpan::line(line).ok(),
        },
        title: message("secrets-aws-access-key-title"),
        description: message("secrets-aws-access-key-description"),
        evidence: Evidence::None,
        mitigation: Mitigation {
            short_term: message("secrets-aws-access-key-fix-now"),
            long_term: Some(message("secrets-aws-access-key-fix-lasting")),
        },
        references: vec![Reference::Cwe(798)],
    }
}
