//! Settings from the command line, the environment and the configuration file, merged by
//! the `config` crate under REQUIREMENTS §8's precedence: the flag, then the environment
//! variable, then the file, then the built-in default. Only the command reads the
//! environment and the file; core takes each setting through `Context` (REQUIREMENTS
//! §11).

use std::collections::BTreeMap;
use std::path::PathBuf;

use clap::ValueEnum;
use config::{
    Config, ConfigError, Environment, File, FileFormat, Map, Source as _, Value, ValueKind,
};
use serde::Deserialize;
use vcrd_core::Limits;

use crate::args::{
    DEFAULT_VERBOSITY, KeySetChecks, MAX_UNSAFE, MAX_VERBOSITY, Options, OutputFormat,
};

/// The keys the file may hold at its top level: each field of `Settings` but `limits`, by
/// its name there. Any other is an error, as an unknown flag is, so that a misspelled
/// `algorithms` does not leave the algorithms unrestricted. tests/settings.rs sets each of
/// these from a file, so one missing here fails there.
const KEYS: [&str; 8] = [
    "algorithms",
    "allow_embedded_key",
    "allow_key_override",
    "clock_skew",
    "format",
    "key_set_checks",
    "unsafe",
    "verbosity",
];

/// The table that holds the limits, in the file and in a variable's name.
const LIMITS: &str = "limits";

/// The keys the file's `[limits]` table may hold: each field of `LimitSettings`. As for
/// `KEYS`, tests/settings.rs sets each from a file.
const LIMIT_KEYS: [&str; 7] = [
    "max_depth",
    "max_examples",
    "max_input_bytes",
    "max_key_set_bytes",
    "max_path_bytes",
    "max_rsa_modulus_bits",
    "max_values",
];

/// The settings, each from the first source that gives it, else its default. A `VCRD_`
/// variable that does not correspond to one is ignored; `load` rejects such a key in the
/// file.
#[derive(Debug, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub format: OutputFormat,
    pub verbosity: u8,
    pub clock_skew: u64,
    #[serde(rename = "unsafe")]
    pub unsafe_level: u8,
    pub allow_embedded_key: bool,
    pub allow_key_override: bool,
    pub key_set_checks: KeySetChecks,
    /// The names as given; none, or `all` alone, for every algorithm vcrd supports.
    pub algorithms: Option<Vec<String>>,
    pub limits: LimitSettings,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            format: OutputFormat::default(),
            verbosity: DEFAULT_VERBOSITY,
            clock_skew: 0,
            unsafe_level: 0,
            allow_embedded_key: false,
            allow_key_override: false,
            key_set_checks: KeySetChecks::default(),
            algorithms: None,
            limits: LimitSettings::default(),
        }
    }
}

/// The limits the file's `[limits]` table, or a `VCRD_LIMITS__` variable, may set, by
/// core's names, with no flag (DEVELOPMENT-PLAN.md, milestone 3, decided 2026-12-26).
/// `max_containment_depth` and `max_contained` are not among them: no code reads them
/// until milestone 4, and accepting them would mislead.
#[derive(Debug, Deserialize)]
#[serde(default)]
pub struct LimitSettings {
    pub max_input_bytes: usize,
    pub max_depth: usize,
    pub max_values: usize,
    pub max_path_bytes: usize,
    pub max_examples: usize,
    pub max_key_set_bytes: usize,
    pub max_rsa_modulus_bits: usize,
}

/// The settings that count, besides the limits, which all do: each takes a whole number.
const COUNTS: [&str; 3] = ["clock_skew", "unsafe", "verbosity"];

impl Default for LimitSettings {
    fn default() -> Self {
        let limits = Limits::default();
        LimitSettings {
            max_input_bytes: limits.max_input_bytes,
            max_depth: limits.max_depth,
            max_values: limits.max_values,
            max_path_bytes: limits.max_path_bytes,
            max_examples: limits.max_examples,
            max_key_set_bytes: limits.max_key_set_bytes,
            max_rsa_modulus_bits: limits.max_rsa_modulus_bits,
        }
    }
}

impl LimitSettings {
    /// Core's limits: these, and core's defaults for the others.
    pub fn limits(&self) -> Limits {
        Limits {
            max_input_bytes: self.max_input_bytes,
            max_depth: self.max_depth,
            max_values: self.max_values,
            max_path_bytes: self.max_path_bytes,
            max_examples: self.max_examples,
            max_key_set_bytes: self.max_key_set_bytes,
            max_rsa_modulus_bits: self.max_rsa_modulus_bits,
            ..Limits::default()
        }
    }
}

/// The settings, and what the sources gave.
#[derive(Debug)]
pub struct Loaded {
    pub settings: Settings,
    /// The configuration file looked for, if any: `--config`'s or `VCRD_CONFIG`'s as
    /// given, or the default location.
    pub file: Option<PathBuf>,
    /// Each value a source gave, by key, a limit's by its dotted key, such as
    /// `limits.max_depth`, with its origin as the `config` crate records it: `the
    /// environment`, or the file's path relative to the current directory. A flag's value
    /// has none. Not those of the variables in `ignored`.
    pub given: BTreeMap<String, Value>,
    /// Each `VCRD_` variable that does not correspond to a setting, by its name as set, with its
    /// value, which the result shows only at `--unsafe=2`: it may be another program's secret
    /// (DEVELOPMENT-PLAN.md, milestone 3, decided 2026-12-30).
    pub ignored: Vec<(String, String)>,
}

/// The origin the `config` crate gives every value from the environment (its env.rs).
const ENVIRONMENT_ORIGIN: &str = "the environment";

/// Where a value came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Flag,
    Environment,
    File,
}

impl Loaded {
    /// Where a key's value came from, when the environment or the file gave it.
    pub fn origin(&self, key: &str) -> Option<&str> {
        self.given.get(key).and_then(Value::origin)
    }

    /// The configuration file read, if one was.
    pub fn file_read(&self) -> Option<&std::path::Path> {
        self.file.as_deref().filter(|path| path.exists())
    }

    /// Each value a source gave, by key, with its source: a flag's has no origin, and
    /// the environment's is `ENVIRONMENT_ORIGIN`.
    pub fn sources(&self) -> impl Iterator<Item = (&str, &Value, Source)> {
        self.given.iter().map(|(key, value)| {
            let source = match value.origin() {
                None => Source::Flag,
                Some(ENVIRONMENT_ORIGIN) => Source::Environment,
                Some(_) => Source::File,
            };
            (key.as_str(), value, source)
        })
    }

    /// What `--verbosity` 2 adds on standard error: the file read, or where none was
    /// found.
    pub fn diagnostics(&self) -> Vec<String> {
        if self.settings.verbosity < 2 {
            return Vec::new();
        }
        vec![match &self.file {
            Some(path) if path.exists() => format!("configuration file: {}", path.display()),
            Some(path) => format!("configuration file: none at {}", path.display()),
            None => "configuration file: none".to_owned(),
        }]
    }
}

/// Merges the settings: the default location's file, or the one `--config` or
/// `VCRD_CONFIG` names, then the environment's `VCRD_` variables, then the flags.
pub fn load(options: &Options) -> Result<Loaded, ConfigError> {
    let file = file(options);
    let mut builder = Config::builder();
    if let Some((path, named)) = &file {
        // An existing file at the default location that cannot be read is an error, as
        // a named file is; `config` would pass over any file not required.
        let required = *named || path.exists();
        let source = File::from(path.as_path())
            .format(FileFormat::Toml)
            .required(required);
        // Before the merge, in which a variable or a flag would replace a key's value
        // and hide that the file gave it.
        check_keys(&source.collect()?, path)?;
        builder = builder.add_source(source);
    }
    let config = builder
        .add_source(
            // `VCRD_LIMITS__MAX_DEPTH` is `limits.max_depth`. The prefix's separator is
            // given, as one underscore: the crate takes the tables' otherwise, and the other
            // variables would need two.
            Environment::with_prefix("VCRD")
                .prefix_separator("_")
                .separator("__")
                .ignore_empty(true)
                .try_parsing(true)
                .list_separator(",")
                .with_list_parse_key("algorithms"),
        )
        .set_override_option("format", options.format.map(name))?
        .set_override_option("verbosity", options.verbosity)?
        .set_override_option("clock_skew", options.clock_skew)?
        .set_override_option("unsafe", options.unsafe_level)?
        .set_override_option(
            "allow_embedded_key",
            paired(options.allow_embedded_key, options.no_allow_embedded_key),
        )?
        .set_override_option(
            "allow_key_override",
            paired(options.allow_key_override, options.no_allow_key_override),
        )?
        .set_override_option("key_set_checks", options.key_set_checks.map(name))?
        .set_override_option("algorithms", options.algorithms.clone())?
        .build()?;
    let mut given = BTreeMap::new();
    flatten("", config.collect()?, &mut given);
    given.retain(|key, _| known(key));
    check_counts(&given)?;
    let settings: Settings = config.try_deserialize()?;
    if settings.verbosity > MAX_VERBOSITY || settings.unsafe_level > MAX_UNSAFE {
        return Err(ConfigError::Message(format!(
            "verbosity must be 0 to {MAX_VERBOSITY}, and unsafe 0 to {MAX_UNSAFE}"
        )));
    }
    if settings.limits.max_depth > Limits::DEEPEST_PARSED {
        return Err(ConfigError::Message(format!(
            "{LIMITS}.max_depth must be at most {}, the deepest JSON vcrd's parser reads",
            Limits::DEEPEST_PARSED
        )));
    }
    Ok(Loaded {
        settings,
        file: file.map(|(path, _)| path),
        given,
        ignored: ignored_variables(),
    })
}

/// Whether a key names a setting, or `config`, which `VCRD_CONFIG` gives: the file's keys,
/// a limit's by its dotted key.
fn known(key: &str) -> bool {
    let limit = key.strip_prefix(&format!("{LIMITS}.")).unwrap_or_default();
    key == "config" || KEYS.contains(&key) || LIMIT_KEYS.contains(&limit)
}

/// The `VCRD_` variables that do not correspond to a setting, with their values, sorted, as
/// the `config` crate reads the environment: the prefix in any case, an empty variable
/// unset, and two underscores for a dot.
fn ignored_variables() -> Vec<(String, String)> {
    let variables = std::env::vars_os()
        .filter_map(|(name, value)| Some((name.into_string().ok()?, value.into_string().ok()?)));
    let mut ignored: Vec<(String, String)> = variables
        .filter(|(name, value)| {
            let key = name.to_lowercase();
            let key = key.strip_prefix("vcrd_").map(|key| key.replace("__", "."));
            !value.is_empty() && key.is_some_and(|key| !known(&key))
        })
        .collect();
    ignored.sort();
    ignored
}

/// Every key the file may hold, a limit's by its dotted key, which TOML also reads.
fn all_keys() -> Vec<String> {
    let limits = LIMIT_KEYS.iter().map(|key| format!("{LIMITS}.{key}"));
    let mut keys: Vec<String> = KEYS
        .iter()
        .map(|&key| key.to_owned())
        .chain(limits)
        .collect();
    keys.sort();
    keys
}

/// Refuses a key the file holds that is no setting, and a `limits` that is not a table.
fn check_keys(given: &Map<String, Value>, path: &std::path::Path) -> Result<(), ConfigError> {
    let mut unknown = Vec::new();
    for (key, value) in given {
        match &value.kind {
            ValueKind::Table(limits) if key == LIMITS => unknown.extend(
                limits
                    .keys()
                    .filter(|key| !LIMIT_KEYS.contains(&key.as_str()))
                    .map(|key| format!("`{LIMITS}.{key}`")),
            ),
            _ if key == LIMITS => {
                return Err(ConfigError::Message(format!(
                    "`{LIMITS}` in {} is not a table: write the limits under [{LIMITS}]",
                    path.display()
                )));
            }
            _ if !KEYS.contains(&key.as_str()) => unknown.push(format!("`{key}`")),
            _ => {}
        }
    }
    if unknown.is_empty() {
        return Ok(());
    }
    unknown.sort();
    Err(ConfigError::Message(format!(
        "unknown key {} in {}; the keys are {}",
        unknown.join(", "),
        path.display(),
        all_keys().join(", ")
    )))
}

/// Refuses a setting that counts given anything but a whole number. The `config` crate would
/// turn one into a number: it rounds a float, so that −3.14 becomes 0, makes a boolean, or
/// `yes` or `on`, 1, and parses a string. A variable's digits are an integer already, since
/// the crate parses them first. One out of the setting's range the crate refuses itself.
fn check_counts(given: &BTreeMap<String, Value>) -> Result<(), ConfigError> {
    for (key, value) in given {
        let limit = key.strip_prefix(&format!("{LIMITS}.")).unwrap_or_default();
        let counts = COUNTS.contains(&key.as_str()) || LIMIT_KEYS.contains(&limit);
        let whole = match value.kind {
            ValueKind::I64(n) => n >= 0,
            ValueKind::I128(n) => n >= 0,
            ValueKind::U64(_) | ValueKind::U128(_) => true,
            _ => false,
        };
        if counts && !whole {
            let origin = value.origin().unwrap_or("the command line");
            return Err(ConfigError::Message(format!(
                "`{key}` in {origin} must be a whole number, not {value}"
            )));
        }
    }
    Ok(())
}

/// Each value of `values` under `prefix`, a table's by dotted key, so that a limit is one
/// value with its own source.
fn flatten(prefix: &str, values: Map<String, Value>, flat: &mut BTreeMap<String, Value>) {
    for (key, value) in values {
        let key = if prefix.is_empty() {
            key
        } else {
            format!("{prefix}.{key}")
        };
        match value.kind {
            ValueKind::Table(table) => flatten(&key, table, flat),
            _ => {
                flat.insert(key, value);
            }
        }
    }
}

/// An opt-in and its `--no-` flag, as the command line gives them. clap keeps only the
/// later of the two (`overrides_with`).
fn paired(on: bool, off: bool) -> Option<bool> {
    (on || off).then_some(on)
}

/// A `ValueEnum`'s name, as its flag takes it.
fn name(value: impl ValueEnum) -> String {
    value
        .to_possible_value()
        .map(|value| value.get_name().to_owned())
        .unwrap_or_default()
}

/// The file to read, and whether it was named, so that it must exist: `--config`'s, else
/// `VCRD_CONFIG`'s, else the default location's. None for `--no-config`.
fn file(options: &Options) -> Option<(PathBuf, bool)> {
    if options.no_config {
        return None;
    }
    let named = options.config.clone().or_else(|| {
        std::env::var_os("VCRD_CONFIG")
            .filter(|path| !path.is_empty())
            .map(PathBuf::from)
    });
    match named {
        Some(path) => Some((path, true)),
        None => default_location().map(|path| (path, false)),
    }
}

/// `$XDG_CONFIG_HOME/vcrd/config.toml`, or `$HOME/.config/vcrd/config.toml` when
/// `XDG_CONFIG_HOME` is unset, empty or relative, which the XDG Base Directory
/// Specification says to ignore. The same on Linux and macOS, and none on another OS.
fn default_location() -> Option<PathBuf> {
    if !cfg!(any(target_os = "linux", target_os = "macos")) {
        return None;
    }
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|dir| dir.is_absolute())
        .or_else(|| std::env::home_dir().map(|home| home.join(".config")))?;
    Some(base.join("vcrd").join("config.toml"))
}
