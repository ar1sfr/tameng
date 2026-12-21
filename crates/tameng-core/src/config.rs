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
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use toml::de::{DeTable, DeValue};

use crate::BudgetLimits;

/// The largest configuration file Tameng reads.
pub const MAX_CONFIG_BYTES: u64 = 64 * 1024;

/// Key names longer than this are not repeated in error messages: a pasted
/// secret can also form a valid TOML key.
const MAX_SHOWN_KEY_CHARS: usize = 40;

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
/// from the file (design §8, ADR-008 D4.5).
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The file given with `--config` does not exist.
    #[error("configuration file not found: {}", path.display())]
    NotFound {
        /// The file.
        path: PathBuf,
    },
    /// The file could not be read.
    #[error("cannot read configuration file {}", path.display())]
    Io {
        /// The file.
        path: PathBuf,
        /// The operating-system error.
        #[source]
        source: std::io::Error,
    },
    /// The path is not a regular file.
    #[error("configuration path is not a regular file: {}", path.display())]
    NotAFile {
        /// The path.
        path: PathBuf,
    },
    /// The file is larger than [`MAX_CONFIG_BYTES`].
    #[error("configuration file {} is larger than {limit} bytes", path.display())]
    TooLarge {
        /// The file.
        path: PathBuf,
        /// The limit.
        limit: u64,
    },
    /// The file is not UTF-8.
    #[error("configuration file {} is not valid UTF-8", path.display())]
    NotUtf8 {
        /// The file.
        path: PathBuf,
    },
    /// The file is not valid TOML.
    #[error("configuration file {} has invalid TOML syntax at line {line}, column {column}", path.display())]
    Parse {
        /// The file.
        path: PathBuf,
        /// Line, from 1.
        line: usize,
        /// Column in characters, from 1.
        column: usize,
    },
    /// A setting Tameng does not know, e.g. a typo.
    #[error("unknown setting {} in configuration file {}", key.as_deref().map_or_else(|| format!("(name not shown) in [{section}]"), |k| format!("`{k}`")), path.display())]
    UnknownKey {
        /// The file.
        path: PathBuf,
        /// The section, or `top level`.
        section: &'static str,
        /// The full key name, unless it was too long to show safely.
        key: Option<String>,
    },
    /// The file contains an API key or another secret.
    #[error(
        "configuration file {} contains an API key or other secret setting; secrets do not belong there. \
         The OpenRouter API key is read only from the OPENROUTER_API_KEY environment variable",
        path.display()
    )]
    SecretInConfig {
        /// The file.
        path: PathBuf,
    },
    /// The file can be changed by other users.
    #[error(
        "configuration file {} is writable by other users, so it is not used. Fix it with: chmod go-w {}",
        path.display(),
        path.display()
    )]
    InsecurePermissions {
        /// The file.
        path: PathBuf,
    },
    /// `--config` points into the scanned project.
    #[error("configuration file {} is inside the scanned project; a project cannot configure Tameng", path.display())]
    InsideScanRoot {
        /// The file.
        path: PathBuf,
    },
    /// A known setting has a value of the wrong type or outside its range.
    #[error("invalid value for `{key}` in configuration file {}: expected {expected}", path.display())]
    InvalidValue {
        /// The file.
        path: PathBuf,
        /// The setting.
        key: String,
        /// What is allowed.
        expected: &'static str,
    },
}

/// Loads the user configuration (design §6.3).
///
/// - `explicit`: the path given with `--config`, if any. It must exist and must
///   not lie inside `scan_root`.
/// - Otherwise the standard location is used; a missing file means defaults.
pub fn load_config(
    explicit: Option<&Path>,
    scan_root: &Path,
) -> Result<(Config, ConfigSource), ConfigError> {
    if let Some(path) = explicit {
        let resolved = canonical(path)?;
        let root = canonical(scan_root)?;
        if resolved.starts_with(&root) {
            return Err(ConfigError::InsideScanRoot { path: resolved });
        }
        let config = read_config_file(&resolved)?;
        return Ok((config, ConfigSource::Explicit(resolved)));
    }

    let Some(path) = default_config_path() else {
        return Ok((Config::default(), ConfigSource::Default));
    };
    if !path.exists() {
        return Ok((Config::default(), ConfigSource::Default));
    }
    let config = read_config_file(&path)?;
    Ok((config, ConfigSource::File(path)))
}

fn canonical(path: &Path) -> Result<PathBuf, ConfigError> {
    path.canonicalize().map_err(|source| match source.kind() {
        std::io::ErrorKind::NotFound => ConfigError::NotFound {
            path: path.to_path_buf(),
        },
        _ => ConfigError::Io {
            path: path.to_path_buf(),
            source,
        },
    })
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

fn read_config_file(path: &Path) -> Result<Config, ConfigError> {
    let io_error = |source| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    };
    let file = File::open(path).map_err(|source| match source.kind() {
        std::io::ErrorKind::NotFound => ConfigError::NotFound {
            path: path.to_path_buf(),
        },
        _ => io_error(source),
    })?;

    // Check the file we actually opened, not the path: the path could be
    // replaced between a check and the open.
    let metadata = file.metadata().map_err(io_error)?;
    if !metadata.is_file() {
        return Err(ConfigError::NotAFile {
            path: path.to_path_buf(),
        });
    }
    check_permissions(&metadata, path)?;
    if metadata.len() > MAX_CONFIG_BYTES {
        return Err(ConfigError::TooLarge {
            path: path.to_path_buf(),
            limit: MAX_CONFIG_BYTES,
        });
    }

    // Read at most one byte more than the limit, in case the file grew after
    // the size check.
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(io_error)?;
    if u64::try_from(bytes.len()).map_or(true, |n| n > MAX_CONFIG_BYTES) {
        return Err(ConfigError::TooLarge {
            path: path.to_path_buf(),
            limit: MAX_CONFIG_BYTES,
        });
    }
    let text = String::from_utf8(bytes).map_err(|_| ConfigError::NotUtf8 {
        path: path.to_path_buf(),
    })?;
    parse_config(&text, path)
}

#[cfg(unix)]
fn check_permissions(metadata: &std::fs::Metadata, path: &Path) -> Result<(), ConfigError> {
    use std::os::unix::fs::PermissionsExt;
    // 0o022: the "write" bits for group and others.
    if metadata.permissions().mode() & 0o022 != 0 {
        return Err(ConfigError::InsecurePermissions {
            path: path.to_path_buf(),
        });
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_permissions(_metadata: &std::fs::Metadata, _path: &Path) -> Result<(), ConfigError> {
    Ok(())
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

    let mut config = Config::default();
    for (key, value) in document.iter() {
        let key = key.get_ref().as_ref();
        let value = value.get_ref();
        match key {
            "report" => parse_report(section(value, "report", path)?, &mut config.report, path)?,
            "database" => parse_database(
                section(value, "database", path)?,
                &mut config.database,
                path,
            )?,
            "budget" => parse_budget(section(value, "budget", path)?, &mut config.budget, path)?,
            other => return Err(unknown_key(path, "top level", None, other)),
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
    path: &Path,
) -> Result<(), ConfigError> {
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
            other => return Err(unknown_key(path, "report", Some("report"), other)),
        }
    }
    Ok(())
}

fn parse_database(
    table: &DeTable<'_>,
    database: &mut DatabaseConfig,
    path: &Path,
) -> Result<(), ConfigError> {
    for (key, value) in table.iter() {
        match key.get_ref().as_ref() {
            "stale_after_days" => {
                const EXPECTED: &str = "a whole number of days from 1 to 365";
                database.stale_after_days = integer(value.get_ref())
                    .filter(|days| (1..=365).contains(days))
                    .and_then(|days| u16::try_from(days).ok())
                    .ok_or_else(|| invalid(path, "database.stale_after_days", EXPECTED))?;
            }
            other => return Err(unknown_key(path, "database", Some("database"), other)),
        }
    }
    Ok(())
}

fn parse_budget(
    table: &DeTable<'_>,
    budget: &mut BudgetLimits,
    path: &Path,
) -> Result<(), ConfigError> {
    for (key, value) in table.iter() {
        let name = key.get_ref().as_ref();
        // Look the key up in the fixed list, so the error message can name it
        // with a string from Tameng rather than one from the file.
        let Some(known) = BudgetLimits::KEYS.into_iter().find(|k| *k == name) else {
            return Err(unknown_key(path, "budget", Some("budget"), name));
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

fn unknown_key(path: &Path, section: &'static str, prefix: Option<&str>, key: &str) -> ConfigError {
    let shown = (key.chars().count() <= MAX_SHOWN_KEY_CHARS
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'))
    .then(|| match prefix {
        Some(prefix) => format!("{prefix}.{key}"),
        None => key.to_owned(),
    });
    ConfigError::UnknownKey {
        path: path.to_path_buf(),
        section,
        key: shown,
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
        assert_eq!(config.budget.max_files, BudgetLimits::default().max_files);
    }

    #[test]
    fn unknown_keys_are_errors() {
        let error = parse("[report]\nlangauge = \"id\"\n").unwrap_err();
        assert!(error.to_string().contains("`report.langauge`"), "{error}");
        assert!(matches!(
            parse("[reports]\n").unwrap_err(),
            ConfigError::UnknownKey { .. }
        ));
        assert!(matches!(
            parse("[budget]\nmax_nothing = 1\n").unwrap_err(),
            ConfigError::UnknownKey { .. }
        ));
    }

    #[test]
    fn long_unknown_keys_are_not_shown() {
        // Shaped like a real OpenRouter key: well over 40 characters.
        let key = format!("{CANARY}{}", "0123456789".repeat(5));
        let error = parse(&format!("[report]\n{key} = 1\n")).unwrap_err();
        let message = error.to_string();
        assert!(!message.contains("CANARY"), "{message}");
        assert!(
            message.contains("(name not shown) in [report]"),
            "{message}"
        );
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
            ("[budget]\nmax_files = -5", "budget.max_files"),
            ("[budget]\nmax_files = 1.5", "budget.max_files"),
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

    /// A fresh directory for one test, removed when dropped.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("tameng-core-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn write(&self, name: &str, content: &[u8], mode: u32) -> PathBuf {
            let path = self.0.join(name);
            std::fs::write(&path, content).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            }
            path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn explicit_file_is_loaded() {
        let dir = TempDir::new("explicit");
        let project = dir.0.join("project");
        std::fs::create_dir(&project).unwrap();
        let file = dir.write("config.toml", b"[report]\nlanguage = \"id\"\n", 0o600);
        let (config, source) = load_config(Some(&file), &project).unwrap();
        assert_eq!(config.report.language, Language::Id);
        assert!(matches!(source, ConfigSource::Explicit(_)));
    }

    #[test]
    fn explicit_file_inside_the_project_is_refused() {
        let dir = TempDir::new("inside");
        let file = dir.write("config.toml", b"", 0o600);
        // The temporary directory itself plays the scanned project.
        assert!(matches!(
            load_config(Some(&file), &dir.0).unwrap_err(),
            ConfigError::InsideScanRoot { .. }
        ));
        // Also through a `..` detour.
        let sub = dir.0.join("sub");
        std::fs::create_dir(&sub).unwrap();
        let detour = sub.join("..").join("config.toml");
        assert!(matches!(
            load_config(Some(&detour), &dir.0).unwrap_err(),
            ConfigError::InsideScanRoot { .. }
        ));
    }

    #[test]
    fn missing_explicit_file_is_an_error() {
        let dir = TempDir::new("missing");
        let error = load_config(Some(&dir.0.join("nope.toml")), &dir.0).unwrap_err();
        assert!(matches!(error, ConfigError::NotFound { .. }), "{error:?}");
    }

    #[cfg(unix)]
    #[test]
    fn writable_by_others_is_refused() {
        let dir = TempDir::new("perms");
        for mode in [0o620, 0o602, 0o666] {
            let file = dir.write("config.toml", b"", mode);
            assert!(
                matches!(
                    read_config_file(&file).unwrap_err(),
                    ConfigError::InsecurePermissions { .. }
                ),
                "{mode:o}"
            );
        }
        let file = dir.write("config.toml", b"", 0o644);
        assert!(read_config_file(&file).is_ok());
    }

    #[test]
    fn oversized_and_non_utf8_files_are_refused() {
        let dir = TempDir::new("size");
        let big = vec![b'#'; usize::try_from(MAX_CONFIG_BYTES).unwrap() + 1];
        let file = dir.write("big.toml", &big, 0o600);
        assert!(matches!(
            read_config_file(&file).unwrap_err(),
            ConfigError::TooLarge { .. }
        ));
        let file = dir.write("latin1.toml", b"# caf\xe9\n", 0o600);
        assert!(matches!(
            read_config_file(&file).unwrap_err(),
            ConfigError::NotUtf8 { .. }
        ));
    }

    #[test]
    fn directories_are_refused() {
        let dir = TempDir::new("dir");
        assert!(matches!(
            read_config_file(&dir.0).unwrap_err(),
            ConfigError::NotAFile { .. } | ConfigError::Io { .. }
        ));
    }
}
