//! The output sanitiser (ADR-008 D4, design §16.5): the only way to turn text
//! from the project or from downloaded data into something that can be shown.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fmt;
use std::fmt::Write as _;
use std::ops::{Bound, Range};
use std::os::unix::ffi::OsStrExt;

use crate::{
    PackageRef, ProjectPath, SecretKind, SecretRules, SecretValue, UntrustedText, UntrustedUrl,
};

/// Text that may be shown: secrets are redacted, and nothing in it can control
/// a terminal. Only the [`Sanitiser`] creates it.
///
/// Reports still escape it for their format, such as HTML (ADR-007).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SafeText(String);

impl SafeText {
    /// The text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SafeText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Secrets shorter than this are not searched for in other text: replacing
/// every `test` or `admin` would destroy the output.
const MIN_KNOWN_BYTES: usize = 8;

/// This many bytes from the start of a known secret are redacted even if the
/// rest is missing.
const PARTIAL_BYTES: usize = 16;

/// The longest text that is shown, in characters.
const MAX_SHOWN_CHARS: usize = 300;

/// Shown instead of a text in which a secret was hidden with invisible
/// characters.
const DISGUISED: &str = "[REDACTED:disguised-secret]";

/// Makes untrusted text safe to show.
#[derive(Clone)]
pub struct Sanitiser {
    rules: SecretRules,
    /// Known secrets, sorted, so that a search stays fast however many there
    /// are and however similar they look: a project can hold millions.
    known: BTreeMap<Vec<u8>, SecretKind>,
}

impl fmt::Debug for Sanitiser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Sanitiser(..)")
    }
}

impl Sanitiser {
    /// `known` are all secrets the scan found, so create it after the scan.
    pub fn new<'s>(rules: SecretRules, known: impl IntoIterator<Item = &'s SecretValue>) -> Self {
        let mut sanitiser = Self {
            rules,
            known: BTreeMap::new(),
        };
        for secret in known {
            // Line by line: a key block may be shown with other line breaks.
            // Its first and last line are not secret.
            for line in secret.as_bytes().split(|b| matches!(b, b'\n' | b'\r')) {
                if !line.starts_with(b"-----") {
                    sanitiser.learn(line.to_vec(), secret.kind());
                    sanitiser.learn(percent_encode(line, false), secret.kind());
                    sanitiser.learn(percent_encode(line, true), secret.kind());
                }
            }
        }
        sanitiser
    }

    fn learn(&mut self, value: Vec<u8>, kind: SecretKind) {
        if value.len() >= MIN_KNOWN_BYTES {
            self.known.entry(value).or_insert(kind);
        }
    }

    /// How much of the start of `text` is a known secret, or a long part of one.
    fn known_at_start(&self, text: &[u8]) -> Option<(usize, SecretKind)> {
        // A secret that was cut off sorts directly before the whole secret.
        let after = (Bound::Excluded(text), Bound::Unbounded);
        if let Some((value, kind)) = self.known.range::<[u8], _>(after).next() {
            let common = common_length(value, text);
            if common >= PARTIAL_BYTES {
                return Some((common, *kind));
            }
        }
        let mut probe = text;
        while probe.len() >= MIN_KNOWN_BYTES {
            // Every beginning of `probe` sorts before `probe`. If the nearest
            // entry is not one, a shorter one can only lie within the part that
            // both have in common.
            let upto = (Bound::Unbounded, Bound::Included(probe));
            let (value, kind) = self.known.range::<[u8], _>(upto).next_back()?;
            let common = common_length(value, probe);
            // A long beginning of a secret counts as the secret. This also ends
            // the loop after a few rounds, whatever the project contains.
            if common == value.len() || common >= PARTIAL_BYTES {
                return Some((common, *kind));
            }
            probe = probe.get(..common)?;
        }
        None
    }

    /// A path in the project.
    pub fn path(&self, path: &ProjectPath) -> SafeText {
        self.clean(path.as_bytes())
    }

    /// A command-line argument. The user started the program, but a shell fills
    /// in `*` with file names from the project (tameng-cli design §7).
    pub fn argument(&self, argument: &OsStr) -> SafeText {
        self.clean(argument.as_bytes())
    }

    /// A package as `name:version`.
    pub fn package(&self, package: &PackageRef) -> SafeText {
        let (name, version) = (package.name.as_str(), package.version.as_str());
        self.clean(format!("{name}:{version}").as_bytes())
    }

    /// Published text, such as an advisory summary. Values from configuration
    /// files, commit messages and source lines are never shown, so do not pass
    /// them here (O-14).
    pub fn text(&self, text: &UntrustedText) -> SafeText {
        self.clean(text.as_str().as_bytes())
    }

    /// A URL, as text.
    pub fn url(&self, url: &UntrustedUrl) -> SafeText {
        self.text(url.as_text())
    }

    fn clean(&self, raw: &[u8]) -> SafeText {
        let redacted = self.redact(raw);
        // A secret with invisible characters inside does not match the rules,
        // but is still readable or can be copied.
        let visible = without_invisible(&redacted);
        if visible != redacted && !self.secrets_in(&visible).is_empty() {
            return SafeText(DISGUISED.to_owned());
        }
        SafeText(shorten(neutralise(&redacted)))
    }

    /// Replaces every secret with its kind.
    fn redact(&self, raw: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(raw.len());
        let mut end = 0;
        for (range, kind) in self.secrets_in(raw) {
            out.extend_from_slice(raw.get(end..range.start).unwrap_or_default());
            out.extend_from_slice(format!("[REDACTED:{}]", kind.as_str()).as_bytes());
            end = range.end;
        }
        out.extend_from_slice(raw.get(end..).unwrap_or_default());
        out
    }

    /// The parts to redact, in order. Overlapping matches become one part.
    fn secrets_in(&self, text: &[u8]) -> Vec<(Range<usize>, SecretKind)> {
        let by_rule = self.rules.find(text).into_iter().map(|m| (m.range, m.kind));
        let mut found: Vec<(Range<usize>, SecretKind)> = by_rule.collect();
        if !self.known.is_empty() {
            for start in 0..text.len() {
                let rest = text.get(start..).unwrap_or_default();
                if let Some((length, kind)) = self.known_at_start(rest) {
                    found.push((start..start + length, kind));
                }
            }
        }
        found.sort_by_key(|(range, kind)| (range.start, range.end, *kind));
        let mut merged: Vec<(Range<usize>, SecretKind)> = Vec::new();
        for (range, kind) in found {
            match merged.last_mut() {
                Some((last, _)) if range.start < last.end => last.end = last.end.max(range.end),
                _ => merged.push((range, kind)),
            }
        }
        merged
    }
}

/// How many bytes two texts have in common at the start.
fn common_length(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b).take_while(|(a, b)| a == b).count()
}

/// Encodes everything but the characters a URL never needs to encode.
fn percent_encode(value: &[u8], lower_case: bool) -> Vec<u8> {
    let mut out = String::new();
    for byte in value {
        // Writing to a `String` cannot fail.
        let _ = match byte {
            b if b.is_ascii_alphanumeric() || b"-._~".contains(b) => {
                write!(out, "{}", char::from(*b))
            }
            b if lower_case => write!(out, "%{b:02x}"),
            b => write!(out, "%{b:02X}"),
        };
    }
    out.into_bytes()
}

/// Whether a character is not visible as itself: control characters, text
/// direction marks, and characters without a width.
fn is_invisible(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
            | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}'
            | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}' | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e0fff}')
}

fn without_invisible(text: &[u8]) -> Vec<u8> {
    let mut out = String::new();
    for chunk in text.utf8_chunks() {
        out.extend(chunk.valid().chars().filter(|c| !is_invisible(*c)));
    }
    out.into_bytes()
}

/// Writes everything invisible in a visible way. Different inputs give
/// different outputs, which is why the backslash itself is doubled.
pub(crate) fn neutralise(text: &[u8]) -> String {
    let mut out = String::new();
    for chunk in text.utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '\\' => out.push_str("\\\\"),
                c if is_invisible(c) => out.extend(c.escape_unicode()),
                c => out.push(c),
            }
        }
        for byte in chunk.invalid() {
            let _ = write!(out, "\\x{byte:02X}");
        }
    }
    out
}

/// Cuts a long text. Comes last: cutting earlier could leave a part of a secret
/// that no rule recognises.
fn shorten(mut text: String) -> String {
    if let Some((end, _)) = text.char_indices().nth(MAX_SHOWN_CHARS) {
        text.truncate(end);
        text.push('…');
    }
    text
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    use proptest::prelude::*;

    use super::*;
    use crate::EcosystemId;
    use tameng_fixtures::{Canary, CanaryKind, assert_no_canary};

    fn with_known(known: &[SecretValue]) -> Sanitiser {
        Sanitiser::new(SecretRules::new().unwrap(), known)
    }

    fn clean(text: &str) -> String {
        with_known(&[])
            .text(&UntrustedText::new(text))
            .as_str()
            .to_owned()
    }

    fn path(bytes: &[u8]) -> ProjectPath {
        ProjectPath::from_relative(Path::new(OsStr::from_bytes(bytes))).unwrap()
    }

    #[test]
    fn known_shapes_are_replaced_completely() {
        let canary = Canary::new(CanaryKind::AwsAccessKey, 1);
        let shown = with_known(&[]).path(&path(format!("keys/{}.txt", canary.value()).as_bytes()));
        assert_eq!(shown.as_str(), "keys/[REDACTED:aws-access-key].txt");
        for kind in [CanaryKind::GithubToken, CanaryKind::PrivateKey] {
            let canary = Canary::new(kind, 1);
            let shown = clean(&format!("a {} b", canary.value()));
            assert_eq!(shown, format!("a [REDACTED:{}] b", kind.name()));
        }
    }

    #[test]
    fn a_secret_that_was_found_is_redacted_everywhere() {
        // No rule knows the shape of a password.
        let canary = Canary::new(CanaryKind::Password, 1);
        let known = [SecretValue::new(
            SecretKind::new("password"),
            canary.value().as_bytes(),
        )];
        let sanitiser = with_known(&known);
        let encoded = String::from_utf8(percent_encode(canary.value().as_bytes(), true)).unwrap();
        assert_ne!(encoded, canary.value());
        for text in [canary.value(), encoded] {
            let shown = sanitiser.text(&UntrustedText::new(format!("x={text};")));
            assert_eq!(shown.as_str(), "x=[REDACTED:password];");
        }
    }

    #[test]
    fn a_found_key_block_is_recognised_line_by_line() {
        let canary = Canary::new(CanaryKind::PrivateKey, 1);
        let value = canary.value();
        let known = [SecretValue::new(
            SecretKind::new("private-key"),
            value.as_bytes(),
        )];
        let line = value.lines().nth(2).unwrap();
        let shown = with_known(&known).text(&UntrustedText::new(line));
        assert_eq!(shown.as_str(), "[REDACTED:private-key]");
    }

    /// A search that compared every secret with every other took 6 seconds for
    /// 40,000 of them, and would take hours here.
    #[test]
    fn many_similar_secrets_do_not_stall_the_output() {
        let known: Vec<SecretValue> = (0..300_000)
            .map(|i| SecretValue::new(SecretKind::new("x"), format!("aaaaaaaa{i:07}").as_bytes()))
            .collect();
        let shown =
            with_known(&known).path(&path(format!("{}0000042b", "a".repeat(200)).as_bytes()));
        assert_eq!(shown.as_str(), format!("{}[REDACTED:x]b", "a".repeat(192)));
    }

    #[test]
    fn the_longest_of_several_known_secrets_is_redacted() {
        let known = ["12345678", "1234567890", "1234567890zz", "123456789x"]
            .map(|v| SecretValue::new(SecretKind::new("x"), v.as_bytes()));
        let sanitiser = with_known(&known);
        for (text, shown) in [
            ("a1234567890zy", "a[REDACTED:x]zy"),
            ("1234567890zz.", "[REDACTED:x]."),
            ("123456789w", "[REDACTED:x]9w"),
            ("1234567", "1234567"),
        ] {
            assert_eq!(sanitiser.text(&UntrustedText::new(text)).as_str(), shown);
        }
    }

    #[test]
    fn a_long_part_of_a_known_secret_is_redacted() {
        let known = [SecretValue::new(
            SecretKind::new("x"),
            b"correct-horse-battery-staple",
        )];
        let shown = with_known(&known).text(&UntrustedText::new("a/correct-horse-batt.txt"));
        assert_eq!(shown.as_str(), "a/[REDACTED:x].txt");
    }

    /// Secrets that are beginnings of each other, in a path full of them.
    #[test]
    fn nested_secrets_do_not_stall_the_output() {
        let known: Vec<SecretValue> = (8..3000)
            .map(|n| {
                SecretValue::new(
                    SecretKind::new("x"),
                    format!("{}0", "a".repeat(n)).as_bytes(),
                )
            })
            .collect();
        let sanitiser = with_known(&known);
        let start = std::time::Instant::now();
        for _ in 0..5 {
            sanitiser.path(&path("a".repeat(4000).as_bytes()));
        }
        assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
    }

    #[test]
    fn arguments_are_cleaned_like_names() {
        let value = Canary::new(CanaryKind::GithubToken, 1).value();
        let shown = |a: &[u8]| with_known(&[]).argument(OsStr::from_bytes(a)).to_string();
        assert_eq!(shown(value.as_bytes()), "[REDACTED:github-token]");
        assert_eq!(shown(b"a\x1b[31m\xff"), "a\\u{1b}[31m\\xFF");
    }

    #[test]
    fn short_secrets_do_not_destroy_the_output() {
        let known = [SecretValue::new(SecretKind::new("password"), b"test")];
        let shown = with_known(&known).path(&path(b"src/test/App.java"));
        assert_eq!(shown.as_str(), "src/test/App.java");
    }

    #[test]
    fn disguised_secrets_hide_the_whole_text() {
        let value = Canary::new(CanaryKind::AwsAccessKey, 1).value();
        let (a, b) = value.split_at(10);
        for hidden in ["\u{200b}", "\u{1b}", "\n", "\u{202e}"] {
            assert_eq!(clean(&format!("x {a}{hidden}{b}")), DISGUISED);
        }
        let shown = with_known(&[]).path(&path(format!("{a}\u{ad}{b}").as_bytes()));
        assert_eq!(shown.as_str(), DISGUISED);
    }

    #[test]
    fn nothing_controls_the_terminal() {
        assert_eq!(clean("\u{1b}[31mred"), "\\u{1b}[31mred");
        assert_eq!(clean("a\nb\u{202e}c\u{9b}"), "a\\u{a}b\\u{202e}c\\u{9b}");
        assert_eq!(clean("données – 日本"), "données – 日本");
    }

    #[test]
    fn different_names_never_look_the_same() {
        let s = with_known(&[]);
        let names: [&[u8]; 5] = [b"x\xfe", b"x\xff", b"x\\xFF", b"x\x1b", b"x\\u{1b}"];
        let mut shown: Vec<SafeText> = names.iter().map(|n| s.path(&path(n))).collect();
        assert_eq!(shown[1].as_str(), "x\\xFF");
        shown.sort();
        shown.dedup();
        assert_eq!(shown.len(), names.len());
    }

    #[test]
    fn long_text_is_cut_after_redaction() {
        // The secret crosses the point where the text is cut.
        let canary = Canary::new(CanaryKind::GithubToken, 1);
        let text = format!("{}{}", "é".repeat(MAX_SHOWN_CHARS - 15), canary.value());
        let shown = clean(&text);
        assert_eq!(shown.chars().count(), MAX_SHOWN_CHARS + 1);
        assert!(shown.ends_with('…'));
        assert_no_canary(shown.as_bytes(), &[canary]);
    }

    #[test]
    fn packages_are_shown_with_their_version() {
        let package = PackageRef {
            ecosystem: EcosystemId::Maven,
            name: UntrustedText::new("org.example:lib"),
            version: UntrustedText::new("1.0\u{1b}"),
        };
        let shown = with_known(&[]).package(&package);
        assert_eq!(shown.as_str(), "org.example:lib:1.0\\u{1b}");
    }

    proptest! {
        /// Whatever surrounds a secret, it is not shown.
        #[test]
        fn a_secret_never_survives(
            before in proptest::collection::vec(any::<u8>(), 0..40),
            after in proptest::collection::vec(any::<u8>(), 0..40),
            number in 0u32..50,
        ) {
            let canary = Canary::new(CanaryKind::AwsAccessKey, number);
            let raw = [&before, canary.value().as_bytes(), &after].concat();
            let shown = with_known(&[]).clean(&raw);
            assert_no_canary(shown.as_str().as_bytes(), &[canary]);
            prop_assert!(!shown.as_str().chars().any(is_invisible));
        }
    }
}
