//! Text inside findings. Who wrote a string decides how it may be output
//! (design §3.2, ADR-008 D1 and D4).

use std::fmt;

/// Identifier of a message written by Tameng, stored in the Fluent files of
/// both report languages (ADR-007 D6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MessageId(&'static str);

impl MessageId {
    /// Creates a message identifier. Message identifiers are compiled into Tameng.
    pub const fn new(id: &'static str) -> Self {
        Self(id)
    }

    /// The identifier, e.g. `deps-vulnerable-dependency-title`.
    pub const fn as_str(&self) -> &'static str {
        self.0
    }
}

/// A value placed into a Tameng message, such as `{ $count }` in Fluent.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArgValue {
    /// A number.
    Number(i64),
    /// Another Tameng message, e.g. a localised severity name.
    Message(MessageId),
    /// A value taken from the project or downloaded data, e.g. a package version.
    Untrusted(UntrustedText),
}

/// A piece of text in a finding.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Text {
    /// Written by Tameng; rendered in the report language through Fluent.
    Message {
        /// The message.
        id: MessageId,
        /// Named arguments of the message, in a fixed order.
        args: Vec<(&'static str, ArgValue)>,
    },
    /// Came from the project or from downloaded data. Shown as source text,
    /// never translated (ADR-007 D6), and always passed through the sanitiser.
    Untrusted(UntrustedText),
}

impl Text {
    /// A Tameng message without arguments.
    pub const fn message(id: MessageId) -> Self {
        Self::Message {
            id,
            args: Vec::new(),
        }
    }
}

/// A string from an untrusted zone: the scanned project, a local cache or
/// downloaded data (ADR-008 D1).
///
/// It deliberately has **no `Display` implementation**, so it cannot be printed
/// with `{}` by accident. The only way to output it is the sanitiser (ADR-008
/// D4). Its `Debug` output shows only the length, because the
/// content may contain a secret.
///
/// Debug output is allowed, and shows only the length:
///
/// ```
/// let text = tameng_core::UntrustedText::new("project data");
/// assert_eq!(format!("{text:?}"), "UntrustedText(<12 bytes>)");
/// ```
///
/// Printing it with `{}` does not compile (this example is checked to fail):
///
/// ```compile_fail
/// let text = tameng_core::UntrustedText::new("project data");
/// println!("{text}");
/// ```
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UntrustedText(String);

impl UntrustedText {
    /// Wraps a string that came from an untrusted zone.
    pub fn new(text: impl Into<String>) -> Self {
        Self(text.into())
    }

    /// The content. Crate-private: outside, only the sanitiser gives it out.
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    /// Length in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the text is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for UntrustedText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UntrustedText(<{} bytes>)", self.0.len())
    }
}

/// A URL from downloaded data, e.g. an advisory reference. Rendered as inert
/// text, never as a clickable link (ADR-007 amendment A1).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UntrustedUrl(UntrustedText);

impl UntrustedUrl {
    /// Wraps a URL that came from an untrusted zone.
    pub fn new(url: impl Into<String>) -> Self {
        Self(UntrustedText::new(url))
    }

    pub(crate) fn as_text(&self) -> &UntrustedText {
        &self.0
    }
}

/// Lines of source code that belong to a finding. No output shows them in this
/// version (O-14): rules cannot recognise every secret in free text. So there
/// is no way to read the content, not even through the sanitiser.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SourceSnippet(String);

impl SourceSnippet {
    /// Wraps lines from a project file.
    pub fn new(text: impl Into<String>) -> Self {
        Self(text.into())
    }

    /// Length in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether it is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SourceSnippet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SourceSnippet(<{} bytes>)", self.0.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_never_shows_content() {
        let canary = UntrustedText::new("AKIA_CANARY_DO_NOT_LEAK");
        let shown = format!(
            "{canary:?} {:?} {:?}",
            UntrustedUrl::new("https://canary.invalid/AKIA_CANARY"),
            SourceSnippet::new("key = AKIA_CANARY")
        );
        assert!(!shown.contains("CANARY"), "{shown}");
        assert!(shown.contains("23 bytes"));
    }

    #[test]
    fn debug_of_containing_types_never_shows_content() {
        let text = Text::Untrusted(UntrustedText::new("AKIA_CANARY_DO_NOT_LEAK"));
        assert!(!format!("{text:?}").contains("CANARY"));
    }
}
