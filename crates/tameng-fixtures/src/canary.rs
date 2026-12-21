//! Fake secrets, and the search that proves they did not leak (design §3, §7).
//!
//! A canary has the shape of a real secret but opens nothing. Committed files
//! hold placeholders only; the values exist while a test runs.

use std::collections::HashSet;

/// The shape of a fake secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CanaryKind {
    /// `AKIA` and 16 characters.
    AwsAccessKey,
    /// `ghp_` and 36 characters.
    GithubToken,
    /// A PEM private key block. The content is random, not a key.
    PrivateKey,
    /// A password with characters that URLs must encode.
    Password,
}

impl CanaryKind {
    /// Every kind.
    pub const ALL: [CanaryKind; 4] = [
        Self::AwsAccessKey,
        Self::GithubToken,
        Self::PrivateKey,
        Self::Password,
    ];

    /// The name used in placeholders and as `class` in the answer key.
    pub const fn name(self) -> &'static str {
        match self {
            Self::AwsAccessKey => "aws-access-key",
            Self::GithubToken => "github-token",
            Self::PrivateKey => "private-key",
            Self::Password => "password",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.name() == name)
    }
}

/// One fake secret. The same kind and number always give the same value.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Canary {
    kind: CanaryKind,
    number: u32,
    prefix: &'static str,
    secret: String,
    suffix: &'static str,
}

const UPPER_BASE32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const ALPHANUMERIC: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

impl Canary {
    /// Creates canary `number` of a kind.
    pub fn new(kind: CanaryKind, number: u32) -> Self {
        let mut random = Generator::new(kind.name(), number);
        let (prefix, secret, suffix) = match kind {
            CanaryKind::AwsAccessKey => ("AKIA", random.text(UPPER_BASE32, 16), ""),
            CanaryKind::GithubToken => ("ghp_", random.text(ALPHANUMERIC, 36), ""),
            CanaryKind::PrivateKey => {
                let lines: Vec<String> = (0..4).map(|_| random.text(ALPHANUMERIC, 64)).collect();
                (
                    "-----BEGIN PRIVATE KEY-----\n",
                    lines.join("\n"),
                    "\n-----END PRIVATE KEY-----",
                )
            }
            CanaryKind::Password => {
                let (a, b) = (random.text(ALPHANUMERIC, 10), random.text(ALPHANUMERIC, 10));
                ("", format!("{a}/+{b}"), "")
            }
        };
        Self {
            kind,
            number,
            prefix,
            secret,
            suffix,
        }
    }

    /// The whole value, as it appears in a file.
    pub fn value(&self) -> String {
        format!("{}{}{}", self.prefix, self.secret, self.suffix)
    }

    /// The kind.
    pub fn kind(&self) -> CanaryKind {
        self.kind
    }

    /// The placeholder that stands for it in a committed file.
    pub fn placeholder(&self) -> String {
        format!("{MARK}canary:{}:{}{MARK}", self.kind.name(), self.number)
    }
}

/// How a canary appeared in an output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Leak {
    /// At least [`WINDOW`] consecutive characters of the secret part.
    Plain,
    /// The same, after decoding `%XX` sequences.
    UrlEncoded,
    /// The secret part, Base64-encoded.
    Base64,
}

/// A partial secret this long already counts as a leak (ADR-008 D4).
const WINDOW: usize = 8;

/// Searches `output` for each canary. Returns every leak found.
pub fn find_leaks(output: &[u8], canaries: &[Canary]) -> Vec<(Canary, Leak)> {
    let plain: HashSet<&[u8]> = output.windows(WINDOW).collect();
    let decoded = percent_decode(output);
    let url: HashSet<&[u8]> = decoded.windows(WINDOW).collect();
    let mut leaks = Vec::new();
    for canary in canaries {
        // Line by line, because output may wrap or indent a PEM block.
        let hit = |seen: &HashSet<&[u8]>| {
            canary
                .secret
                .lines()
                .any(|line| line.as_bytes().windows(WINDOW).any(|w| seen.contains(w)))
        };
        if hit(&plain) {
            leaks.push((canary.clone(), Leak::Plain));
        } else if hit(&url) {
            leaks.push((canary.clone(), Leak::UrlEncoded));
        }
        if base64_forms(canary.secret.as_bytes())
            .iter()
            .any(|form| contains(output, form))
        {
            leaks.push((canary.clone(), Leak::Base64));
        }
    }
    leaks
}

/// Panics if any canary, or a recognisable part of one, is in `output`. The
/// message names the canary, never its value.
///
/// It also panics when `canaries` is empty: a search for nothing proves nothing.
#[track_caller]
#[allow(clippy::panic)] // an assertion, like `assert!`
pub fn assert_no_canary(output: &[u8], canaries: &[Canary]) {
    if canaries.is_empty() {
        panic!("no canaries to search for");
    }
    let leaks: Vec<String> = find_leaks(output, canaries)
        .iter()
        .map(|(c, leak)| format!("{} ({leak:?})", c.placeholder()))
        .collect();
    if !leaks.is_empty() {
        panic!("the output leaks: {}", leaks.join(", "));
    }
}

const MARK: &str = "@@";

/// Replaces the placeholders in one line and records the canaries used.
/// `None` for a malformed placeholder.
pub(crate) fn fill_line(line: &str, used: &mut Vec<Canary>) -> Option<String> {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some((before, after)) = rest.split_once(MARK) {
        let (body, tail) = after.split_once(MARK)?;
        let (kind, number) = body.strip_prefix("canary:")?.split_once(':')?;
        let canary = Canary::new(CanaryKind::from_name(kind)?, number.parse().ok()?);
        out.push_str(before);
        out.push_str(&canary.value());
        used.push(canary);
        rest = tail;
    }
    out.push_str(rest);
    Some(out)
}

/// A small deterministic generator (FNV-1a for the seed, SplitMix64 for the
/// sequence). Good enough for test data; never use it for real secrets.
struct Generator(u64);

impl Generator {
    fn new(name: &str, number: u32) -> Self {
        let mut seed = 0xcbf2_9ce4_8422_2325_u64;
        for byte in name.bytes().chain(number.to_le_bytes()) {
            seed = (seed ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
        }
        Self(seed)
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn text(&mut self, alphabet: &[u8], length: usize) -> String {
        let size = u64::try_from(alphabet.len()).unwrap_or(1);
        (0..length)
            .filter_map(|_| usize::try_from(self.next() % size).ok())
            .filter_map(|i| alphabet.get(i).copied().map(char::from))
            .collect()
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// Decodes `%XX`; anything else is kept.
fn percent_decode(input: &[u8]) -> Vec<u8> {
    let hex = |b: Option<&u8>| b.and_then(|b| char::from(*b).to_digit(16));
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while let Some(&byte) = input.get(i) {
        let decoded = match (byte, hex(input.get(i + 1)), hex(input.get(i + 2))) {
            (b'%', Some(high), Some(low)) => u8::try_from(high * 16 + low).ok(),
            _ => None,
        };
        out.push(decoded.unwrap_or(byte));
        i += if decoded.is_some() { 3 } else { 1 };
    }
    out
}

/// The secret as it appears inside a Base64 text. The three forms are for the
/// three positions it can have relative to Base64's groups of three bytes.
/// The outer characters also depend on neighbouring bytes, so they are cut.
fn base64_forms(secret: &[u8]) -> Vec<Vec<u8>> {
    (0..3)
        .map(|shift| {
            let mut padded = vec![0; shift];
            padded.extend_from_slice(secret);
            let encoded = base64(&padded);
            let start = if shift == 0 { 0 } else { shift + 1 };
            let end = encoded.len().saturating_sub(3);
            encoded.get(start..end).unwrap_or_default().to_vec()
        })
        .collect()
}

/// Standard Base64 without padding.
fn base64(input: &[u8]) -> Vec<u8> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    for chunk in input.chunks(3) {
        let byte = |i: usize| u32::from(chunk.get(i).copied().unwrap_or(0));
        let group = byte(0) << 16 | byte(1) << 8 | byte(2);
        for i in 0..=chunk.len() {
            let index = (group >> (18 - 6 * i)) & 0x3f;
            let index = usize::try_from(index).unwrap_or(0);
            out.extend(ALPHABET.get(index));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_stable_distinct_and_well_shaped() {
        for kind in CanaryKind::ALL {
            assert_eq!(Canary::new(kind, 1), Canary::new(kind, 1));
            assert_ne!(Canary::new(kind, 1).value(), Canary::new(kind, 2).value());
        }
        let aws = Canary::new(CanaryKind::AwsAccessKey, 1).value();
        assert!(aws.starts_with("AKIA") && aws.len() == 20);
        assert_eq!(Canary::new(CanaryKind::GithubToken, 1).value().len(), 40);
        let pem = Canary::new(CanaryKind::PrivateKey, 1).value();
        assert_eq!(pem.lines().count(), 6);
        assert!(pem.ends_with("-----END PRIVATE KEY-----"));
    }

    #[test]
    fn placeholders_are_filled_in() {
        let canary = Canary::new(CanaryKind::Password, 7);
        let mut used = Vec::new();
        let line = format!("a={};b={}", canary.placeholder(), canary.placeholder());
        let filled = fill_line(&line, &mut used).unwrap();
        assert_eq!(filled, format!("a={0};b={0}", canary.value()));
        assert_eq!(used.len(), 2);
        assert_eq!(fill_line("plain", &mut used).unwrap(), "plain");
    }

    #[test]
    fn malformed_placeholders_are_rejected() {
        for bad in [
            "@@canary:password:1",
            "@@canary:unknown:1@@",
            "@@canary:password:x@@",
            "@@other@@",
        ] {
            assert!(fill_line(bad, &mut Vec::new()).is_none(), "{bad}");
        }
    }

    #[test]
    fn base64_matches_known_values() {
        assert_eq!(base64(b"foobar"), b"Zm9vYmFy");
        assert_eq!(base64(b"foob"), b"Zm9vYg");
    }

    #[test]
    fn every_kind_of_leak_is_caught() {
        for kind in CanaryKind::ALL {
            let canary = Canary::new(kind, 1);
            let all = [canary.clone()];
            let leaks = |output: &[u8]| -> Vec<Leak> {
                find_leaks(output, &all).into_iter().map(|l| l.1).collect()
            };
            assert_eq!(leaks(canary.value().as_bytes()), [Leak::Plain]);
            // A partial preview: eight characters are a leak, seven are not.
            assert_eq!(leaks(&canary.secret.as_bytes()[..8]), [Leak::Plain]);
            assert!(leaks(&canary.secret.as_bytes()[..7]).is_empty());
            // Every byte percent-encoded.
            let url: String = canary.secret.bytes().map(|b| format!("%{b:02X}")).collect();
            assert_eq!(leaks(url.as_bytes()), [Leak::UrlEncoded]);
            // Base64 at each of the three alignments, with text around it.
            for before in ["", "x", "xy", "xyz"] {
                let text = format!("{before}{}; more", canary.secret);
                assert_eq!(leaks(&base64(text.as_bytes())), [Leak::Base64], "{before}");
            }
        }
    }

    #[test]
    fn clean_output_passes() {
        let canaries = CanaryKind::ALL.map(|k| Canary::new(k, 1));
        let output = b"[REDACTED:aws-access-key] AKIA ghp_ -----BEGIN PRIVATE KEY-----";
        assert_no_canary(output, &canaries);
    }

    #[test]
    #[should_panic(expected = "the output leaks: @@canary:password:1@@ (Plain)")]
    fn the_assertion_fails_on_a_leak() {
        let canary = Canary::new(CanaryKind::Password, 1);
        assert_no_canary(canary.value().as_bytes(), &[canary]);
    }

    #[test]
    #[should_panic(expected = "no canaries")]
    fn searching_for_nothing_is_an_error() {
        assert_no_canary(b"anything", &[]);
    }
}
