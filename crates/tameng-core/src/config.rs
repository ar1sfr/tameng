//! User configuration (ADR-008 D1, design §6).
//!
//! Configuration comes only from the user zone: built-in defaults, the user's
//! configuration file and CLI flags (applied by the CLI). Nothing inside a
//! scanned project is ever read as configuration.
//!
//! The file is parsed into a generic TOML table and checked key by key by
//! this module, not by `serde`. Every error message is therefore written
//! here, and none of them can quote the file's content: if a user pasted a
//! secret into the file by mistake, an error message will not repeat it.

use std::ffi::OsString;
use std::fs::{File, Metadata, OpenOptions};
use std::io::{ErrorKind, Read};
use std::ops::Range;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use toml::de::{DeTable, DeValue};

use crate::{BudgetLimits, Sanitiser, ScanRoot, SecretRules};

/// The largest configuration file Tameng reads.
pub const MAX_CONFIG_BYTES: u64 = 64 * 1024;

/// Report language (ADR-007 D6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Language {
    /// English (the default).
    #[default]
    En,
    /// Indonesian.
    Id,
}

/// An output format (FR-REP-001, FR-REP-006).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OutputFormat {
    /// Single-file HTML.
    Html,
    /// Markdown.
    Markdown,
    /// PDF.
    Pdf,
    /// JSON.
    Json,
    /// SARIF.
    Sarif,
}

impl OutputFormat {
    fn from_name(name: &str) -> Option<Self> {
        match name {
            "html" => Some(Self::Html),
            "md" => Some(Self::Markdown),
            "pdf" => Some(Self::Pdf),
            "json" => Some(Self::Json),
            "sarif" => Some(Self::Sarif),
            _ => None,
        }
    }
}

/// The `[report]` section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportConfig {
    /// Report language.
    pub language: Language,
    /// Formats to generate; never empty, no duplicates.
    pub formats: Vec<OutputFormat>,
}

impl Default for ReportConfig {
    fn default() -> Self {
        Self {
            language: Language::En,
            formats: vec![OutputFormat::Html],
        }
    }
}

/// The `[database]` section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DatabaseConfig {
    /// Days after which the vulnerability data counts as stale (ADR-004 D7).
    pub stale_after_days: u16,
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            stale_after_days: 7,
        }
    }
}

/// The whole user configuration. `Default` gives the built-in defaults.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Config {
    /// Report settings.
    pub report: ReportConfig,
    /// Vulnerability-database settings.
    pub database: DatabaseConfig,
    /// Scan-budget limits.
    pub budget: BudgetLimits,
}

/// Where the configuration came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigSource {
    /// No file: built-in defaults.
    Default,
    /// The user's configuration file at its standard location.
    File(PathBuf),
    /// A file given with `--config`.
    Explicit(PathBuf),
}

/// Why the configuration could not be loaded. No variant contains content
/// from the file (design §8, ADR-008 D4.5). Paths are shown as the user gave
/// them, never as resolved: a link may lead to a name chosen by a project.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The file given with `--config` does not exist.
    #[error("configuration file not found: {}", shown(path))]
    NotFound {
        /// The file.
        path: PathBuf,
    },
    /// It is a symbolic link, or in one, that leads nowhere.
    #[error(
        "configuration file {} is a symbolic link to a file that does not exist",
        shown(path)
    )]
    DanglingLink {
        /// The file.
        path: PathBuf,
    },
    /// The file was replaced while it was being opened.
    #[error(
        "configuration file {} changed while it was being opened; try again",
        shown(path)
    )]
    Changed {
        /// The file.
        path: PathBuf,
    },
    /// The file could not be read.
    #[error("cannot read configuration file {}: {kind}", shown(path))]
    Io {
        /// The file.
        path: PathBuf,
        /// The kind of the operating-system error.
        kind: ErrorKind,
    },
    /// The path is not a regular file.
    #[error("configuration path is not a regular file: {}", shown(path))]
    NotAFile {
        /// The path.
        path: PathBuf,
    },
    /// The file is larger than [`MAX_CONFIG_BYTES`].
    #[error("configuration file {} is larger than {limit} bytes", shown(path))]
    TooLarge {
        /// The file.
        path: PathBuf,
        /// The limit.
        limit: u64,
    },
    /// The file is not UTF-8.
    #[error("configuration file {} is not valid UTF-8", shown(path))]
    NotUtf8 {
        /// The file.
        path: PathBuf,
    },
    /// The file is not valid TOML.
    #[error(
        "configuration file {} has invalid TOML syntax at line {line}, column {column}",
        shown(path)
    )]
    Parse {
        /// The file.
        path: PathBuf,
        /// Line, from 1.
        line: usize,
        /// Column in characters, from 1.
        column: usize,
    },
    /// A setting Tameng does not know, e.g. a typo. The name is not repeated,
    /// because a pasted secret can also form a valid TOML key (G-5).
    #[error("unknown setting on line {line} of configuration file {}. Valid settings {place}: {}", shown(path), valid.join(", "))]
    UnknownKey {
        /// The file.
        path: PathBuf,
        /// Line, from 1.
        line: usize,
        /// The section, e.g. `in [report]`.
        place: &'static str,
        /// The settings that exist there.
        valid: &'static [&'static str],
    },
    /// The file contains an API key or another secret.
    #[error(
        "configuration file {} contains an API key or other secret setting; secrets do not belong there. \
         The OpenRouter API key is read only from the OPENROUTER_API_KEY environment variable",
        shown(path)
    )]
    SecretInConfig {
        /// The file.
        path: PathBuf,
    },
    /// The file can be changed by other users.
    #[error(
        "configuration file {} is writable by other users, so it is not used. Fix it with: chmod go-w <file>",
        shown(path)
    )]
    InsecurePermissions {
        /// The file.
        path: PathBuf,
    },
    /// The file is inside the scanned project, possibly through a link.
    #[error(
        "configuration file {} is inside the scanned directory, and a project cannot configure Tameng. \
         Scan the project's own directory, or keep the configuration elsewhere",
        shown(path)
    )]
    InsideScanRoot {
        /// The file.
        path: PathBuf,
    },
    /// A known setting has a value of the wrong type or outside its range.
    #[error(
        "invalid value for `{key}` in configuration file {}: expected {expected}",
        shown(path)
    )]
    InvalidValue {
        /// The file.
        path: PathBuf,
        /// The setting.
        key: String,
        /// What is allowed.
        expected: &'static str,
    },
}

/// A path in a message. It comes from the user, but a shell may have filled in
/// a file name from a project (tameng-cli design §7).
fn shown(path: &Path) -> String {
    match SecretRules::new() {
        Ok(rules) => Sanitiser::new(rules, [])
            .argument(path.as_os_str())
            .to_string(),
        Err(_) => "<not shown>".to_owned(),
    }
}

/// Loads the user configuration (design §6.3, §16.4).
///
/// - `explicit`: the path given with `--config`, if any. It must exist.
/// - Otherwise the standard location is used; a missing file means defaults.
///
/// Links are followed, because many users keep such files in another directory.
/// The file must not be inside the scan root, wherever a link leads.
pub fn load_config(
    explicit: Option<&Path>,
    scan_root: &ScanRoot,
) -> Result<(Config, ConfigSource), ConfigError> {
    if let Some(path) = explicit {
        let config = read_config_file(path, scan_root)?;
        return Ok((config, ConfigSource::Explicit(path.to_path_buf())));
    }
    load_default(default_config_path(), scan_root)
}

fn load_default(
    path: Option<PathBuf>,
    scan_root: &ScanRoot,
) -> Result<(Config, ConfigSource), ConfigError> {
    let Some(path) = path else {
        return Ok((Config::default(), ConfigSource::Default));
    };
    match read_config_file(&path, scan_root) {
        Ok(config) => Ok((config, ConfigSource::File(path))),
        Err(ConfigError::NotFound { .. }) => Ok((Config::default(), ConfigSource::Default)),
        Err(error) => Err(error),
    }
}

/// The standard location of the configuration file (ADR-008 D1).
fn default_config_path() -> Option<PathBuf> {
    config_path_from(
        std::env::var_os("XDG_CONFIG_HOME"),
        std::env::var_os("HOME"),
        cfg!(target_os = "macos"),
    )
}

/// Pure version of [`default_config_path`], so it can be tested without
/// changing the process environment. Relative or empty values are ignored,
/// as the XDG specification requires.
fn config_path_from(
    xdg_config_home: Option<OsString>,
    home: Option<OsString>,
    macos: bool,
) -> Option<PathBuf> {
    let absolute = |value: Option<OsString>| value.map(PathBuf::from).filter(|p| p.is_absolute());
    let base = if macos {
        absolute(home)?.join("Library").join("Application Support")
    } else {
        match absolute(xdg_config_home) {
            Some(xdg) => xdg,
            None => absolute(home)?.join(".config"),
        }
    };
    Some(base.join("tameng").join("config.toml"))
}

fn read_config_file(path: &Path, scan_root: &ScanRoot) -> Result<Config, ConfigError> {
    let owned = || path.to_path_buf();
    let io_error = |e: std::io::Error| ConfigError::Io {
        path: owned(),
        kind: e.kind(),
    };
    let file = open_config_file(path)?;

    // Everything is checked on the open file, not on the path: the path could
    // be replaced between a check and its use.
    let metadata = file.metadata().map_err(io_error)?;
    if !metadata.is_file() {
        return Err(ConfigError::NotAFile { path: owned() });
    }
    // Where the file really is, and that this is still the open file.
    let real = path.canonicalize().map_err(io_error)?;
    if !same_file(&metadata, &real.metadata().map_err(io_error)?) {
        return Err(ConfigError::Changed { path: owned() });
    }
    if real.starts_with(scan_root.as_path()) {
        return Err(ConfigError::InsideScanRoot { path: owned() });
    }
    // 0o022: the "write" bits for group and others.
    if metadata.permissions().mode() & 0o022 != 0 {
        return Err(ConfigError::InsecurePermissions { path: owned() });
    }

    // Read at most one byte more than the limit, in case the file grew after
    // the size check.
    let too_large = || ConfigError::TooLarge {
        path: owned(),
        limit: MAX_CONFIG_BYTES,
    };
    if metadata.len() > MAX_CONFIG_BYTES {
        return Err(too_large());
    }
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(io_error)?;
    if u64::try_from(bytes.len()).map_or(true, |n| n > MAX_CONFIG_BYTES) {
        return Err(too_large());
    }
    let text = String::from_utf8(bytes).map_err(|_| ConfigError::NotUtf8 { path: owned() })?;
    parse_config(&text, path)
}

/// Opens the file without waiting: opening a FIFO normally blocks until some
/// program writes to it.
fn open_config_file(path: &Path) -> Result<File, ConfigError> {
    let nonblocking = rustix::fs::OFlags::NONBLOCK | rustix::fs::OFlags::NOCTTY;
    OpenOptions::new()
        .read(true)
        .custom_flags(nonblocking.bits().cast_signed())
        .open(path)
        .map_err(|error| {
            let path = path.to_path_buf();
            match error.kind() {
                ErrorKind::NotFound if has_dangling_link(&path) => {
                    ConfigError::DanglingLink { path }
                }
                ErrorKind::NotFound => ConfigError::NotFound { path },
                kind => ConfigError::Io { path, kind },
            }
        })
}

/// Whether the path, or a directory on the way to it, is a link that leads
/// nowhere. "The file does not exist" would then be misleading.
fn has_dangling_link(path: &Path) -> bool {
    path.ancestors()
        .any(|p| p.symlink_metadata().is_ok_and(|m| m.is_symlink()) && p.metadata().is_err())
}

fn same_file(a: &Metadata, b: &Metadata) -> bool {
    (a.dev(), a.ino()) == (b.dev(), b.ino())
}

const SECTIONS: &[&str] = &["[report]", "[database]", "[budget]"];
const REPORT_KEYS: &[&str] = &["language", "formats"];
const DATABASE_KEYS: &[&str] = &["stale_after_days"];

/// The file being parsed, for error messages.
struct Source<'a> {
    path: &'a Path,
    text: &'a str,
}

/// Parses the text of a configuration file.
fn parse_config(text: &str, path: &Path) -> Result<Config, ConfigError> {
    let document = DeTable::parse(text).map_err(|error| {
        let offset = error.span().map_or(0, |span| span.start);
        let (line, column) = line_and_column(text, offset);
        ConfigError::Parse {
            path: path.to_path_buf(),
            line,
            column,
        }
    })?;
    let document = document.get_ref();

    // Secrets first: even a misspelled `api_key` must be reported as a secret.
    if contains_secret_key(document) {
        return Err(ConfigError::SecretInConfig {
            path: path.to_path_buf(),
        });
    }

    let source = &Source { path, text };
    let mut config = Config::default();
    for (name, value) in document.iter() {
        let key_span = name.span();
        let key = name.get_ref().as_ref();
        let value = value.get_ref();
        match key {
            "report" => parse_report(section(value, "report", path)?, &mut config.report, source)?,
            "database" => parse_database(
                section(value, "database", path)?,
                &mut config.database,
                source,
            )?,
            "budget" => parse_budget(section(value, "budget", path)?, &mut config.budget, source)?,
            _ => return Err(unknown_key(source, key_span, "at the top level", SECTIONS)),
        }
    }
    Ok(config)
}

fn section<'a, 'i>(
    value: &'a DeValue<'i>,
    name: &'static str,
    path: &Path,
) -> Result<&'a DeTable<'i>, ConfigError> {
    value
        .as_table()
        .ok_or_else(|| invalid(path, name, "a [section]"))
}

fn parse_report(
    table: &DeTable<'_>,
    report: &mut ReportConfig,
    source: &Source<'_>,
) -> Result<(), ConfigError> {
    let path = source.path;
    for (key, value) in table.iter() {
        let value = value.get_ref();
        match key.get_ref().as_ref() {
            "language" => {
                report.language = match value.as_str() {
                    Some("en") => Language::En,
                    Some("id") => Language::Id,
                    _ => return Err(invalid(path, "report.language", "\"en\" or \"id\"")),
                };
            }
            "formats" => {
                const EXPECTED: &str = "a non-empty list of distinct formats from \"html\", \"md\", \"pdf\", \"json\", \"sarif\"";
                let items = value
                    .as_array()
                    .ok_or_else(|| invalid(path, "report.formats", EXPECTED))?;
                let mut formats = Vec::new();
                for item in items.iter() {
                    let format = item
                        .get_ref()
                        .as_str()
                        .and_then(OutputFormat::from_name)
                        .ok_or_else(|| invalid(path, "report.formats", EXPECTED))?;
                    if formats.contains(&format) {
                        return Err(invalid(path, "report.formats", EXPECTED));
                    }
                    formats.push(format);
                }
                if formats.is_empty() {
                    return Err(invalid(path, "report.formats", EXPECTED));
                }
                report.formats = formats;
            }
            _ => return Err(unknown_key(source, key.span(), "in [report]", REPORT_KEYS)),
        }
    }
    Ok(())
}

fn parse_database(
    table: &DeTable<'_>,
    database: &mut DatabaseConfig,
    source: &Source<'_>,
) -> Result<(), ConfigError> {
    let path = source.path;
    for (key, value) in table.iter() {
        match key.get_ref().as_ref() {
            "stale_after_days" => {
                const EXPECTED: &str = "a whole number of days from 1 to 365";
                database.stale_after_days = integer(value.get_ref())
                    .filter(|days| (1..=365).contains(days))
                    .and_then(|days| u16::try_from(days).ok())
                    .ok_or_else(|| invalid(path, "database.stale_after_days", EXPECTED))?;
            }
            _ => {
                return Err(unknown_key(
                    source,
                    key.span(),
                    "in [database]",
                    DATABASE_KEYS,
                ));
            }
        }
    }
    Ok(())
}

fn parse_budget(
    table: &DeTable<'_>,
    budget: &mut BudgetLimits,
    source: &Source<'_>,
) -> Result<(), ConfigError> {
    let path = source.path;
    for (key, value) in table.iter() {
        let name = key.get_ref().as_ref();
        // Look the key up in the fixed list, so the error message can name it
        // with a string from Tameng rather than one from the file.
        let Some(known) = BudgetLimits::KEYS.into_iter().find(|k| *k == name) else {
            return Err(unknown_key(
                source,
                key.span(),
                "in [budget]",
                &BudgetLimits::KEYS,
            ));
        };
        let number = integer(value.get_ref())
            .filter(|n| *n >= 1)
            .ok_or_else(|| {
                invalid(
                    path,
                    &format!("budget.{known}"),
                    "a whole number of at least 1",
                )
            })?;
        if let Some(field) = budget.field_mut(known) {
            *field = number;
        }
    }
    Ok(())
}

/// A non-negative TOML integer, or `None` for anything else.
fn integer(value: &DeValue<'_>) -> Option<u64> {
    let number = value.as_integer()?;
    u64::from_str_radix(number.as_str(), number.radix()).ok()
}

fn invalid(path: &Path, key: &str, expected: &'static str) -> ConfigError {
    ConfigError::InvalidValue {
        path: path.to_path_buf(),
        key: key.to_owned(),
        expected,
    }
}

fn unknown_key(
    source: &Source<'_>,
    span: Range<usize>,
    place: &'static str,
    valid: &'static [&'static str],
) -> ConfigError {
    ConfigError::UnknownKey {
        path: source.path.to_path_buf(),
        line: line_and_column(source.text, span.start).0,
        place,
        valid,
    }
}

/// Whether any key, at any depth, looks like it holds a secret.
fn contains_secret_key(table: &DeTable<'_>) -> bool {
    table.iter().any(|(key, value)| {
        is_secret_key_name(key.get_ref()) || value_contains_secret_key(value.get_ref())
    })
}

fn value_contains_secret_key(value: &DeValue<'_>) -> bool {
    match value {
        DeValue::Table(table) => contains_secret_key(table),
        DeValue::Array(items) => items
            .iter()
            .any(|item| value_contains_secret_key(item.get_ref())),
        _ => false,
    }
}

fn is_secret_key_name(key: &str) -> bool {
    let normalised = key.to_ascii_lowercase().replace('-', "_");
    ["api_key", "apikey", "secret", "token", "password"]
        .iter()
        .any(|word| normalised.contains(word))
}

/// Line and column (both from 1) of a byte offset. The column counts
/// characters, not bytes.
fn line_and_column(text: &str, offset: usize) -> (usize, usize) {
    let before = text.get(..offset).unwrap_or(text);
    let line = before.matches('\n').count() + 1;
    let line_start = before.rfind('\n').map_or(0, |i| i + 1);
    let column = before.get(line_start..).map_or(0, |s| s.chars().count()) + 1;
    (line, column)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;
    use tameng_fixtures::hostile;

    const CANARY: &str = "sk-or-v1-CANARYCANARYCANARY";

    fn parse(text: &str) -> Result<Config, ConfigError> {
        parse_config(text, Path::new("/home/u/.config/tameng/config.toml"))
    }

    #[test]
    fn empty_file_gives_defaults() {
        assert_eq!(parse("").unwrap(), Config::default());
        assert_eq!(parse("# only a comment\n").unwrap(), Config::default());
    }

    #[test]
    fn reads_every_section() {
        let config = parse(
            "[report]\nlanguage = \"id\"\nformats = [\"html\", \"pdf\", \"sarif\"]\n\
             [database]\nstale_after_days = 14\n\
             [budget]\nmax_file_bytes = 16_777_216\nmax_sast_call_depth = 0x10\n",
        )
        .unwrap();
        assert_eq!(config.report.language, Language::Id);
        assert_eq!(
            config.report.formats,
            vec![OutputFormat::Html, OutputFormat::Pdf, OutputFormat::Sarif]
        );
        assert_eq!(config.database.stale_after_days, 14);
        assert_eq!(config.budget.max_file_bytes, 16_777_216);
        assert_eq!(config.budget.max_sast_call_depth, 16);
        assert_eq!(
            config.budget.max_entries,
            BudgetLimits::default().max_entries
        );
    }

    #[test]
    fn unknown_keys_give_the_line_and_the_valid_settings() {
        let message = |text: &str| parse(text).unwrap_err().to_string();
        assert_eq!(
            message("[report]\n\nlangauge = \"id\"\n"),
            "unknown setting on line 3 of configuration file /home/u/.config/tameng/config.toml. \
             Valid settings in [report]: language, formats"
        );
        assert!(
            message("[reports]\n").ends_with("at the top level: [report], [database], [budget]")
        );
        assert!(message("[database]\nx = 1\n").ends_with("in [database]: stale_after_days"));
        assert!(message("[budget]\nmax_nothing = 1\n").contains("max_evidence_bytes"));
    }

    /// G-5.
    #[test]
    fn unknown_keys_are_never_repeated() {
        for key in [concat!("AKIA", "IOSCANARYCANARY1"), CANARY] {
            for text in [format!("{key} = 1\n"), format!("[report]\n{key} = 1\n")] {
                let error = parse(&text).unwrap_err();
                assert!(matches!(error, ConfigError::UnknownKey { .. }));
                assert!(!format!("{error} {error:?}").contains("CANARY"), "{error}");
            }
        }
    }

    /// `--config *` can be a file name from a project.
    #[test]
    fn a_secret_in_the_path_is_redacted() {
        let canary = tameng_fixtures::Canary::new(tameng_fixtures::CanaryKind::GithubToken, 1);
        let error = ConfigError::NotFound {
            path: PathBuf::from(canary.value()),
        };
        assert!(error.to_string().ends_with("[REDACTED:github-token]"));
    }

    #[test]
    fn secrets_are_rejected_anywhere() {
        for text in [
            "api_key = \"x\"",
            "[report]\nopenrouter-API-KEY = \"x\"",
            "[ai]\ntoken = \"x\"",
            "[[x]]\npassword = \"x\"",
        ] {
            assert!(
                matches!(parse(text).unwrap_err(), ConfigError::SecretInConfig { .. }),
                "{text}"
            );
        }
    }

    #[test]
    fn invalid_values_name_the_key_but_not_the_value() {
        let cases = [
            ("[report]\nlanguage = \"fr\"", "report.language"),
            ("[report]\nformats = []", "report.formats"),
            ("[report]\nformats = [\"html\", \"html\"]", "report.formats"),
            ("[report]\nformats = [\"exe\"]", "report.formats"),
            (
                "[database]\nstale_after_days = 0",
                "database.stale_after_days",
            ),
            (
                "[database]\nstale_after_days = 9999",
                "database.stale_after_days",
            ),
            ("[budget]\nmax_entries = -5", "budget.max_entries"),
            ("[budget]\nmax_entries = 1.5", "budget.max_entries"),
            ("report = 1", "report"),
        ];
        for (text, key) in cases {
            let error = parse(text).unwrap_err();
            assert!(
                matches!(&error, ConfigError::InvalidValue { key: k, .. } if k == key),
                "{text}: {error}"
            );
        }
        let message = parse(&format!("[report]\nlanguage = \"{CANARY}\""))
            .unwrap_err()
            .to_string();
        assert!(!message.contains("CANARY"), "{message}");
    }

    #[test]
    fn syntax_errors_give_position_without_content() {
        let error = parse(&format!(
            "[report]\nlanguage = \"en\"\n{CANARY} \"unterminated\n"
        ))
        .unwrap_err();
        let ConfigError::Parse { line, .. } = error else {
            panic!("{error:?}")
        };
        assert_eq!(line, 3);
        let message = parse(&format!("x = \"{CANARY}")).unwrap_err().to_string();
        assert!(!message.contains("CANARY"), "{message}");
        assert!(message.contains("line 1"), "{message}");
    }

    #[test]
    fn duplicate_keys_are_rejected() {
        assert!(matches!(
            parse("[report]\nlanguage = \"en\"\nlanguage = \"id\"\n").unwrap_err(),
            ConfigError::Parse { .. }
        ));
    }

    #[test]
    fn line_and_column_count_characters() {
        assert_eq!(line_and_column("ab\ncdé\nx", 0), (1, 1));
        assert_eq!(line_and_column("ab\ncdé\nx", 3), (2, 1));
        assert_eq!(line_and_column("ab\ncdé\nx", 8), (3, 1));
        assert_eq!(line_and_column("ab\ncdé\nx", 7), (2, 4)); // after the two-byte é
    }

    #[test]
    fn standard_locations() {
        let os = |s: &str| Some(OsString::from(s));
        assert_eq!(
            config_path_from(os("/x/cfg"), os("/home/u"), false),
            Some(PathBuf::from("/x/cfg/tameng/config.toml"))
        );
        assert_eq!(
            config_path_from(None, os("/home/u"), false),
            Some(PathBuf::from("/home/u/.config/tameng/config.toml"))
        );
        // A relative XDG_CONFIG_HOME is ignored, as the XDG specification requires.
        assert_eq!(
            config_path_from(os("rel"), os("/home/u"), false),
            Some(PathBuf::from("/home/u/.config/tameng/config.toml"))
        );
        assert_eq!(
            config_path_from(os("/x/cfg"), os("/Users/u"), true),
            Some(PathBuf::from(
                "/Users/u/Library/Application Support/tameng/config.toml"
            ))
        );
        assert_eq!(config_path_from(None, None, false), None);
        assert_eq!(config_path_from(None, os(""), false), None);
    }

    /// A directory with `config.toml`, and a scan root that is not above it.
    fn setup(name: &str, content: &[u8], mode: u32) -> (TempDir, PathBuf, ScanRoot) {
        let dir = TempDir::new(name);
        let root = ScanRoot::open(&dir.mkdir("project")).unwrap();
        let file = dir.write("config.toml", content, mode);
        (dir, file, root)
    }

    #[test]
    fn explicit_file_is_loaded() {
        let (_dir, file, root) = setup("explicit", b"[report]\nlanguage = \"id\"\n", 0o600);
        let (config, source) = load_config(Some(&file), &root).unwrap();
        assert_eq!(config.report.language, Language::Id);
        assert_eq!(source, ConfigSource::Explicit(file));
    }

    #[test]
    fn a_file_inside_the_project_is_refused() {
        let dir = TempDir::new("inside");
        let file = dir.write("config.toml", b"", 0o600);
        let root = ScanRoot::open(&dir.0).unwrap(); // plays the scanned project
        let detour = dir.mkdir("sub").join("..").join("config.toml");
        for path in [file, detour] {
            for result in [
                load_config(Some(&path), &root),
                load_default(Some(path.clone()), &root),
            ] {
                let error = result.unwrap_err();
                assert!(matches!(error, ConfigError::InsideScanRoot { .. }));
            }
        }
    }

    /// G-3: a link to a valid file in the project, as default and explicit file.
    #[test]
    fn a_link_into_the_project_is_refused() {
        let made = hostile::config_linked_into_project().unwrap();
        let root = ScanRoot::open(&made.scene.project()).unwrap();
        for result in [
            load_config(Some(&made.config), &root),
            load_default(Some(made.config.clone()), &root),
        ] {
            let error = result.unwrap_err();
            assert!(matches!(error, ConfigError::InsideScanRoot { .. }));
            // The name the link leads to is not shown.
            assert!(!error.to_string().contains("tameng.toml"), "{error}");
        }
    }

    /// G-3: opening the FIFO must not wait for a writer.
    #[test]
    fn a_fifo_is_refused_without_waiting() {
        let made = hostile::config_is_fifo().unwrap();
        let root = ScanRoot::open(&made.scene.project()).unwrap();
        let (sender, receiver) = std::sync::mpsc::channel();
        let config = made.config.clone();
        std::thread::spawn(move || {
            let _ = sender.send(load_default(Some(config), &root));
        });
        let result = receiver
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("loading the configuration waits for the FIFO");
        assert!(matches!(result, Err(ConfigError::NotAFile { .. })));
    }

    #[test]
    fn links_outside_the_project_are_followed() {
        use std::os::unix::fs::symlink;
        let (dir, file, root) = setup("dotfiles", b"[report]\nlanguage = \"id\"\n", 0o600);
        let link = dir.0.join("link.toml");
        symlink(&file, &link).unwrap();
        let (config, _) = load_default(Some(link), &root).unwrap();
        assert_eq!(config.report.language, Language::Id);
    }

    /// G-3: only a file that is really absent means defaults.
    #[test]
    fn a_missing_default_file_means_defaults_but_a_dangling_link_does_not() {
        use std::os::unix::fs::symlink;
        let (dir, _, root) = setup("missing", b"", 0o600);
        let missing = dir.0.join("no/such/config.toml");
        let (config, source) = load_default(Some(missing.clone()), &root).unwrap();
        assert_eq!((config, source), (Config::default(), ConfigSource::Default));
        let error = load_config(Some(&missing), &root).unwrap_err();
        assert!(matches!(error, ConfigError::NotFound { .. }), "{error:?}");

        symlink(dir.0.join("gone"), dir.0.join("dangling")).unwrap();
        for path in ["dangling", "dangling/config.toml"] {
            let error = load_default(Some(dir.0.join(path)), &root).unwrap_err();
            assert!(matches!(error, ConfigError::DanglingLink { .. }), "{path}");
        }
    }

    #[test]
    fn writable_by_others_is_refused() {
        for mode in [0o620, 0o602, 0o666] {
            let (_dir, file, root) = setup("perms", b"", mode);
            let error = read_config_file(&file, &root).unwrap_err();
            assert!(
                matches!(error, ConfigError::InsecurePermissions { .. }),
                "{mode:o}"
            );
        }
        let (_dir, file, root) = setup("perms", b"", 0o644);
        assert!(read_config_file(&file, &root).is_ok());
    }

    #[test]
    fn oversized_and_non_utf8_files_are_refused() {
        let big = vec![b'#'; usize::try_from(MAX_CONFIG_BYTES).unwrap() + 1];
        let (_dir, file, root) = setup("size", &big, 0o600);
        let error = read_config_file(&file, &root).unwrap_err();
        assert!(matches!(error, ConfigError::TooLarge { .. }));
        let (_dir, file, root) = setup("latin1", b"# caf\xe9\n", 0o600);
        let error = read_config_file(&file, &root).unwrap_err();
        assert!(matches!(error, ConfigError::NotUtf8 { .. }));
    }

    #[test]
    fn directories_are_refused() {
        let (dir, _, root) = setup("dir", b"", 0o600);
        let error = read_config_file(&dir.0, &root).unwrap_err();
        assert!(matches!(error, ConfigError::NotAFile { .. }));
    }

    #[test]
    fn paths_in_messages_cannot_control_the_terminal() {
        let (dir, _, root) = setup("escape", b"", 0o600);
        let error = load_config(Some(&dir.0.join("\u{1b}[31m")), &root).unwrap_err();
        assert!(!error.to_string().contains('\u{1b}'), "{error}");
    }
}
