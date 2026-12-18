//! Settings from the command line, the environment and the configuration file, resolved
//! under REQUIREMENTS §8's precedence: the flag, then the environment variable, then the
//! file, then the built-in default (DEVELOPMENT-PLAN.md, milestone 3, decided
//! 2026-12-17). Only the command reads the environment and the file; core takes each
//! setting through `Context` (REQUIREMENTS §11).

use std::ffi::OsString;
use std::io::Read;
use std::marker::PhantomData;
use std::path::{Path, PathBuf};

use clap::parser::ValueSource;
use clap::{ArgMatches, ValueEnum};
use serde::de::Error as _;
use serde::{Deserialize, Deserializer};
use vcrd_core::AlgorithmAllowlist;

use crate::args::{
    ALL_ALGORITHMS, ConfigFlag, DEFAULT_VERBOSITY, KeySetChecks, MAX_UNSAFE, MAX_VERBOSITY,
    Options, OutputFlags, OutputFormat,
};

/// The most bytes a configuration file may hold, far more than its settings fill. Not a
/// `Limits` field: the file cannot set the limit on its own size.
pub const MAX_CONFIG_BYTES: usize = 64 * 1024;

/// Where a setting's value came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Flag,
    Environment,
    File,
    Default,
}

/// A setting's value, and where it came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Setting<T> {
    pub value: T,
    pub source: Source,
}

/// Every setting the environment and the file may give. `--now` and `--key-set` are
/// flags only (DEVELOPMENT-PLAN.md, milestone 3, decided 2026-12-17).
#[derive(Debug)]
pub struct Settings {
    pub file: ConfigFile,
    pub format: Setting<OutputFormat>,
    pub verbosity: Setting<u8>,
    pub clock_skew: Setting<u64>,
    pub unsafe_level: Setting<u8>,
    pub allow_embedded_key: Setting<bool>,
    pub allow_key_override: Setting<bool>,
    pub key_set_checks: Setting<KeySetChecks>,
    /// The names as given, `all` among them. Verify alone checks them, as it alone
    /// checks the flag's (`allowlist`).
    pub algorithms: Setting<Vec<String>>,
}

/// The configuration file, as far as vcrd looked for it.
#[derive(Debug, PartialEq, Eq)]
pub enum ConfigFile {
    /// Read: as `--config` or `VCRD_CONFIG` names it, never made absolute, or at the
    /// default location.
    Read(PathBuf),
    /// No file at the default location.
    NoneAt(PathBuf),
    /// `--no-config`.
    NoConfig,
    /// None named, and no default location on this OS.
    NoDefault,
}

impl Settings {
    /// The configuration file read, if one was.
    pub fn file_read(&self) -> Option<&Path> {
        match &self.file {
            ConfigFile::Read(path) => Some(path),
            _ => None,
        }
    }

    /// A setting's source as an error message names it: the flag, the variable, or the
    /// file and the key. A default is named as its flag.
    pub fn label(&self, key: &str, source: Source) -> String {
        match (source, self.file_read()) {
            (Source::Environment, _) => variable(key),
            (Source::File, Some(file)) => format!("{}: {key}", file.display()),
            _ => format!("--{key}"),
        }
    }

    /// The source of a setting the environment or the file gives, as a warning names it;
    /// none for the flag or the default.
    pub fn origin(&self, key: &str, source: Source) -> Option<String> {
        match (source, self.file_read()) {
            (Source::Environment, _) => Some(format!("the environment variable {}", variable(key))),
            (Source::File, Some(file)) => {
                Some(format!("the configuration file {}", file.display()))
            }
            _ => None,
        }
    }

    /// What `--verbosity` 2 adds on standard error: the configuration file read, or where
    /// none was found; and what 3 adds: each setting as its flag would give it, and its
    /// source.
    pub fn diagnostics(&self) -> Vec<String> {
        let level = self.verbosity.value;
        let mut lines = Vec::new();
        if level < 2 {
            return lines;
        }
        lines.push(match &self.file {
            ConfigFile::Read(path) => format!("configuration file: {}", path.display()),
            ConfigFile::NoneAt(path) => format!("configuration file: none at {}", path.display()),
            ConfigFile::NoConfig => "configuration file: none, for --no-config".to_owned(),
            ConfigFile::NoDefault => {
                "configuration file: none, with no default location on this system".to_owned()
            }
        });
        if level < 3 {
            return lines;
        }
        let switch = |key: &str, on: bool| {
            if on {
                format!("--{key}")
            } else {
                format!("--no-{key}")
            }
        };
        let each = [
            (
                "format",
                format!("--format {}", name(&self.format.value)),
                self.format.source,
            ),
            (
                "verbosity",
                format!("--verbosity {}", self.verbosity.value),
                self.verbosity.source,
            ),
            (
                "clock-skew",
                format!("--clock-skew {}", self.clock_skew.value),
                self.clock_skew.source,
            ),
            (
                "unsafe",
                format!("--unsafe={}", self.unsafe_level.value),
                self.unsafe_level.source,
            ),
            (
                "allow-embedded-key",
                switch("allow-embedded-key", self.allow_embedded_key.value),
                self.allow_embedded_key.source,
            ),
            (
                "allow-key-override",
                switch("allow-key-override", self.allow_key_override.value),
                self.allow_key_override.source,
            ),
            (
                "key-set-checks",
                format!("--key-set-checks {}", name(&self.key_set_checks.value)),
                self.key_set_checks.source,
            ),
            (
                "algorithms",
                format!("--algorithms {}", self.algorithms.value.join(",")),
                self.algorithms.source,
            ),
        ];
        for (key, flag, source) in each {
            let from = match (source, self.file_read()) {
                (Source::Flag, _) => "from the command line".to_owned(),
                (Source::Environment, _) => format!("from {}", variable(key)),
                (Source::File, Some(file)) => format!("from {}", file.display()),
                (Source::File, None) => "from the configuration file".to_owned(),
                (Source::Default, _) => "the default".to_owned(),
            };
            lines.push(format!("{flag}, {from}"));
        }
        lines
    }
}

/// A `ValueEnum`'s name, as its flag takes it.
pub fn name<T: ValueEnum>(value: &T) -> String {
    value
        .to_possible_value()
        .map(|value| value.get_name().to_owned())
        .unwrap_or_default()
}

/// A caller error: an environment variable or a configuration file vcrd cannot use.
#[derive(Debug, PartialEq, Eq)]
pub struct SettingsError {
    pub code: &'static str,
    pub message: String,
}

/// A setting's environment variable: `VCRD_` and its key in upper snake case.
pub fn variable(key: &str) -> String {
    format!("VCRD_{}", key.replace('-', "_").to_ascii_uppercase())
}

/// The environment: a variable's value by name.
pub type Environment<'a> = &'a dyn Fn(&str) -> Option<OsString>;

/// Resolves every setting. `matches` tells a flag given on the command line from a
/// default clap filled in. `home` is the user's home directory, for the default location
/// of the file.
pub fn resolve(
    options: &Options,
    matches: &ArgMatches,
    env: Environment<'_>,
    home: Option<PathBuf>,
) -> Result<Settings, SettingsError> {
    let given = |id: &str| matches.value_source(id) == Some(ValueSource::CommandLine);
    let flags = command_line_flags(options, matches);
    let from_env = Variables { env };
    let format = from_env.read("format", Named::<OutputFormat>::KIND)?;
    let verbosity = from_env.read("verbosity", Level(MAX_VERBOSITY))?;
    let clock_skew = from_env.read("clock-skew", Seconds)?;
    let unsafe_level = from_env.read("unsafe", Level(MAX_UNSAFE))?;
    let allow_embedded_key = from_env.read("allow-embedded-key", Switch)?;
    let allow_key_override = from_env.read("allow-key-override", Switch)?;
    let key_set_checks = from_env.read("key-set-checks", Named::<KeySetChecks>::KIND)?;
    let algorithms = from_env.read("algorithms", Names)?;

    let (file, in_file) = match location(flags.config.as_ref(), env, home) {
        Lookup::Nowhere(file) => (file, FileSettings::default()),
        Lookup::At { path, named } => match read(&path, named)? {
            None => (ConfigFile::NoneAt(path), FileSettings::default()),
            Some(bytes) => {
                let in_file =
                    toml::from_slice(&bytes).map_err(|error| invalid(&path, &bytes, &error))?;
                (ConfigFile::Read(path), in_file)
            }
        },
    };

    Ok(Settings {
        file,
        format: pick(flags.format, format, in_file.format, options.format),
        verbosity: pick(
            flags.verbosity,
            verbosity,
            in_file.verbosity,
            options.verbosity,
        ),
        clock_skew: pick(
            given("clock_skew").then_some(options.clock_skew),
            clock_skew,
            in_file.clock_skew,
            options.clock_skew,
        ),
        unsafe_level: pick(
            given("unsafe_level").then_some(options.unsafe_level),
            unsafe_level,
            in_file.unsafe_level,
            options.unsafe_level,
        ),
        // Off unless asked for, as the flag is.
        allow_embedded_key: pick(
            paired(&given, "allow_embedded_key", "no_allow_embedded_key"),
            allow_embedded_key,
            in_file.allow_embedded_key,
            false,
        ),
        allow_key_override: pick(
            paired(&given, "allow_key_override", "no_allow_key_override"),
            allow_key_override,
            in_file.allow_key_override,
            false,
        ),
        key_set_checks: pick(
            given("key_set_checks").then_some(options.key_set_checks),
            key_set_checks,
            in_file.key_set_checks,
            options.key_set_checks,
        ),
        // clap gives `algorithms` no default, so it is there only when given.
        algorithms: pick(
            options.algorithms.clone(),
            algorithms,
            in_file.algorithms,
            vec![ALL_ALGORITHMS.to_owned()],
        ),
    })
}

/// The output flags the command line gives: each only when it was given, not where clap
/// filled in its default.
pub fn command_line_flags(options: &Options, matches: &ArgMatches) -> OutputFlags {
    let given = |id: &str| matches.value_source(id) == Some(ValueSource::CommandLine);
    OutputFlags {
        format: given("format").then_some(options.format),
        verbosity: given("verbosity").then_some(options.verbosity),
        config: if options.no_config {
            Some(ConfigFlag::None)
        } else {
            options.config.clone().map(ConfigFlag::File)
        },
    }
}

/// The format and verbosity of a caller error found before every setting is known: from
/// each source that can still be read, in the order of precedence. A variable or a file
/// vcrd cannot use is passed over, but a file whose TOML parses still gives its `format`
/// and `verbosity` when another of its keys is bad. So an agent whose file asks for JSON
/// gets its errors in JSON too.
pub fn error_output(
    flags: &OutputFlags,
    env: Environment<'_>,
    home: Option<PathBuf>,
) -> (OutputFormat, u8) {
    let variables = Variables { env };
    let format = flags.format.or_else(|| {
        variables
            .read("format", Named::<OutputFormat>::KIND)
            .ok()
            .flatten()
    });
    let verbosity = flags.verbosity.or_else(|| {
        variables
            .read("verbosity", Level(MAX_VERBOSITY))
            .ok()
            .flatten()
    });
    let in_file = match (format, verbosity) {
        (Some(_), Some(_)) => OutputInFile::default(),
        _ => match location(flags.config.as_ref(), env, home) {
            Lookup::At { path, named } => read(&path, named)
                .ok()
                .flatten()
                .and_then(|bytes| toml::from_slice(&bytes).ok())
                .unwrap_or_default(),
            Lookup::Nowhere(_) => OutputInFile::default(),
        },
    };
    (
        format.or(in_file.format).unwrap_or_default(),
        verbosity.or(in_file.verbosity).unwrap_or(DEFAULT_VERBOSITY),
    )
}

/// The first source that gives the setting, else the default.
fn pick<T>(flag: Option<T>, env: Option<T>, file: Option<T>, default: T) -> Setting<T> {
    let (value, source) = match (flag, env, file) {
        (Some(value), _, _) => (value, Source::Flag),
        (None, Some(value), _) => (value, Source::Environment),
        (None, None, Some(value)) => (value, Source::File),
        (None, None, None) => (default, Source::Default),
    };
    Setting { value, source }
}

/// An opt-in and its `--no-` flag, as the command line gives them. clap keeps only the
/// later of the two (`overrides_with`), so at most one was given.
fn paired(given: &dyn Fn(&str) -> bool, on: &str, off: &str) -> Option<bool> {
    if given(off) {
        Some(false)
    } else if given(on) {
        Some(true)
    } else {
        None
    }
}

/// The allowlist the names make: none for `all` alone, which is every algorithm vcrd
/// supports, and otherwise core's, for the names. Read by verify alone.
pub fn allowlist(names: &[String]) -> Result<Option<AlgorithmAllowlist>, String> {
    if names.iter().any(|name| name == ALL_ALGORITHMS) {
        return if names.len() == 1 {
            Ok(None)
        } else {
            Err(format!(
                "`{ALL_ALGORITHMS}` stands for every algorithm vcrd supports, and cannot be \
                 listed with other names"
            ))
        };
    }
    AlgorithmAllowlist::new(names)
        .map(Some)
        .map_err(|error| error.to_string())
}

/// A kind of setting value: what it expects, and how to read it from a variable's text
/// and from the file's value.
trait Kind {
    type Value;
    /// What is expected, after "expected" in a message.
    fn expected(&self) -> String;
    fn parse_text(&self, text: &str) -> Option<Self::Value>;
    fn parse_toml(&self, value: &toml::Value) -> Option<Self::Value>;
}

/// One of a `ValueEnum`'s names, as its flag takes them.
struct Named<T>(PhantomData<T>);

impl<T> Named<T> {
    const KIND: Named<T> = Named(PhantomData);
}

impl<T: ValueEnum> Kind for Named<T> {
    type Value = T;
    fn expected(&self) -> String {
        let names: Vec<String> = T::value_variants()
            .iter()
            .filter_map(ValueEnum::to_possible_value)
            .map(|value| value.get_name().to_owned())
            .collect();
        format!("one of {}", names.join(", "))
    }
    fn parse_text(&self, text: &str) -> Option<T> {
        T::from_str(text, false).ok()
    }
    fn parse_toml(&self, value: &toml::Value) -> Option<T> {
        value.as_str().and_then(|text| self.parse_text(text))
    }
}

/// An integer from 0 to a maximum: `--verbosity`'s, or `--unsafe`'s level.
struct Level(u8);

impl Kind for Level {
    type Value = u8;
    fn expected(&self) -> String {
        format!("an integer from 0 to {}", self.0)
    }
    fn parse_text(&self, text: &str) -> Option<u8> {
        text.parse().ok().filter(|level| *level <= self.0)
    }
    fn parse_toml(&self, value: &toml::Value) -> Option<u8> {
        value
            .as_integer()
            .and_then(|level| u8::try_from(level).ok())
            .filter(|level| *level <= self.0)
    }
}

/// A whole number of seconds: `--clock-skew`'s.
struct Seconds;

impl Kind for Seconds {
    type Value = u64;
    fn expected(&self) -> String {
        "a whole number of seconds".to_owned()
    }
    fn parse_text(&self, text: &str) -> Option<u64> {
        text.parse().ok()
    }
    fn parse_toml(&self, value: &toml::Value) -> Option<u64> {
        value
            .as_integer()
            .and_then(|seconds| u64::try_from(seconds).ok())
    }
}

/// `true` or `false`, exactly: an opt-in's. Anything else is an error, so that a
/// misspelling cannot turn an opt-in on.
struct Switch;

impl Kind for Switch {
    type Value = bool;
    fn expected(&self) -> String {
        "true or false".to_owned()
    }
    fn parse_text(&self, text: &str) -> Option<bool> {
        match text {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        }
    }
    fn parse_toml(&self, value: &toml::Value) -> Option<bool> {
        value.as_bool()
    }
}

/// `--algorithms`' names: comma-separated in a variable, as on the command line; in the
/// file, an array of names, or the string `all`.
struct Names;

impl Kind for Names {
    type Value = Vec<String>;
    fn expected(&self) -> String {
        format!("an array of algorithm names, or \"{ALL_ALGORITHMS}\"")
    }
    fn parse_text(&self, text: &str) -> Option<Vec<String>> {
        Some(text.split(',').map(str::to_owned).collect())
    }
    fn parse_toml(&self, value: &toml::Value) -> Option<Vec<String>> {
        match value {
            toml::Value::String(text) if text == ALL_ALGORITHMS => Some(vec![text.clone()]),
            toml::Value::Array(names) => names
                .iter()
                .map(|name| name.as_str().map(str::to_owned))
                .collect(),
            _ => None,
        }
    }
}

/// The environment's settings.
struct Variables<'a> {
    env: Environment<'a>,
}

impl Variables<'_> {
    /// The setting's variable, read as its kind; none when it is unset or empty.
    fn read<K: Kind>(&self, key: &str, kind: K) -> Result<Option<K::Value>, SettingsError> {
        let name = variable(key);
        let Some(value) = (self.env)(&name).filter(|value| !value.is_empty()) else {
            return Ok(None);
        };
        let shown = value.to_string_lossy().into_owned();
        value
            .to_str()
            .and_then(|text| kind.parse_text(text))
            .map(Some)
            .ok_or_else(|| SettingsError {
                code: "environment_invalid",
                message: format!("{name}: expected {}; found `{shown}`", kind.expected()),
            })
    }
}

/// The configuration file's settings. An unknown key is an error: a misspelled
/// `algorithms`, ignored, would leave a caller believing the algorithms restricted.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct FileSettings {
    #[serde(default, deserialize_with = "file_format")]
    format: Option<OutputFormat>,
    #[serde(default, deserialize_with = "file_verbosity")]
    verbosity: Option<u8>,
    #[serde(default, deserialize_with = "file_clock_skew")]
    clock_skew: Option<u64>,
    #[serde(default, rename = "unsafe", deserialize_with = "file_unsafe")]
    unsafe_level: Option<u8>,
    #[serde(default, deserialize_with = "file_allow_embedded_key")]
    allow_embedded_key: Option<bool>,
    #[serde(default, deserialize_with = "file_allow_key_override")]
    allow_key_override: Option<bool>,
    #[serde(default, deserialize_with = "file_key_set_checks")]
    key_set_checks: Option<KeySetChecks>,
    #[serde(default, deserialize_with = "file_algorithms")]
    algorithms: Option<Vec<String>>,
}

/// A key's value, read as its kind. toml gives the error the value's position.
fn in_file<'de, D: Deserializer<'de>, K: Kind>(
    deserializer: D,
    key: &str,
    kind: K,
) -> Result<Option<K::Value>, D::Error> {
    let value = toml::Value::deserialize(deserializer)?;
    kind.parse_toml(&value).map(Some).ok_or_else(|| {
        D::Error::custom(format!(
            "{key}: expected {}; found {}",
            kind.expected(),
            shown(&value)
        ))
    })
}

/// A value from the file, as a message shows it.
fn shown(value: &toml::Value) -> String {
    match value {
        toml::Value::String(text) => format!("`{text}`"),
        toml::Value::Integer(number) => format!("`{number}`"),
        toml::Value::Float(number) => format!("`{number}`"),
        toml::Value::Boolean(boolean) => format!("`{boolean}`"),
        toml::Value::Datetime(_) => "a date-time".to_owned(),
        toml::Value::Array(_) => "an array".to_owned(),
        toml::Value::Table(_) => "a table".to_owned(),
    }
}

fn file_format<'de, D: Deserializer<'de>>(d: D) -> Result<Option<OutputFormat>, D::Error> {
    in_file(d, "format", Named::<OutputFormat>::KIND)
}

fn file_verbosity<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u8>, D::Error> {
    in_file(d, "verbosity", Level(MAX_VERBOSITY))
}

fn file_clock_skew<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    in_file(d, "clock-skew", Seconds)
}

fn file_unsafe<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u8>, D::Error> {
    in_file(d, "unsafe", Level(MAX_UNSAFE))
}

fn file_allow_embedded_key<'de, D: Deserializer<'de>>(d: D) -> Result<Option<bool>, D::Error> {
    in_file(d, "allow-embedded-key", Switch)
}

fn file_allow_key_override<'de, D: Deserializer<'de>>(d: D) -> Result<Option<bool>, D::Error> {
    in_file(d, "allow-key-override", Switch)
}

fn file_key_set_checks<'de, D: Deserializer<'de>>(d: D) -> Result<Option<KeySetChecks>, D::Error> {
    in_file(d, "key-set-checks", Named::<KeySetChecks>::KIND)
}

fn file_algorithms<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<String>>, D::Error> {
    in_file(d, "algorithms", Names)
}

/// The file's `format` and `verbosity` alone, for a caller error's output: other keys are
/// ignored, and a bad value is none.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct OutputInFile {
    #[serde(deserialize_with = "lenient_format")]
    format: Option<OutputFormat>,
    #[serde(deserialize_with = "lenient_verbosity")]
    verbosity: Option<u8>,
}

fn lenient_format<'de, D: Deserializer<'de>>(d: D) -> Result<Option<OutputFormat>, D::Error> {
    toml::Value::deserialize(d).map(|value| Named::<OutputFormat>::KIND.parse_toml(&value))
}

fn lenient_verbosity<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u8>, D::Error> {
    toml::Value::deserialize(d).map(|value| Level(MAX_VERBOSITY).parse_toml(&value))
}

/// Where to look for the configuration file.
enum Lookup {
    /// At this path: named by `--config` or `VCRD_CONFIG`, so that it must exist, or the
    /// default location.
    At { path: PathBuf, named: bool },
    /// Nowhere: `--no-config`, or no default location.
    Nowhere(ConfigFile),
}

/// `--config`'s file or `--no-config`, whichever came later; else `VCRD_CONFIG`'s file;
/// else the default location.
fn location(config: Option<&ConfigFlag>, env: Environment<'_>, home: Option<PathBuf>) -> Lookup {
    match config {
        Some(ConfigFlag::None) => return Lookup::Nowhere(ConfigFile::NoConfig),
        Some(ConfigFlag::File(path)) => {
            return Lookup::At {
                path: path.clone(),
                named: true,
            };
        }
        None => {}
    }
    if let Some(path) = env("VCRD_CONFIG").filter(|path| !path.is_empty()) {
        return Lookup::At {
            path: PathBuf::from(path),
            named: true,
        };
    }
    match default_location(env("XDG_CONFIG_HOME"), home) {
        Some(path) => Lookup::At { path, named: false },
        None => Lookup::Nowhere(ConfigFile::NoDefault),
    }
}

/// `$XDG_CONFIG_HOME/vcrd/config.toml`, or `$HOME/.config/vcrd/config.toml` when
/// `XDG_CONFIG_HOME` is unset, empty or relative, which the XDG Base Directory
/// Specification says to ignore. The same on Linux and macOS, and none on another OS
/// (DEVELOPMENT-PLAN.md, milestone 3, decided 2026-12-17).
fn default_location(xdg_config_home: Option<OsString>, home: Option<PathBuf>) -> Option<PathBuf> {
    if !cfg!(any(target_os = "linux", target_os = "macos")) {
        return None;
    }
    let base = match xdg_config_home
        .map(PathBuf::from)
        .filter(|dir| dir.is_absolute())
    {
        Some(dir) => dir,
        None => home?.join(".config"),
    };
    Some(base.join("vcrd").join("config.toml"))
}

/// Reads the file, stopping one byte past its size limit, as for the credential. A file
/// missing from the default location is none; one that was named must exist.
fn read(path: &Path, named: bool) -> Result<Option<Vec<u8>>, SettingsError> {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if !named && error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(unreadable(path, &error)),
    };
    let cap = u64::try_from(MAX_CONFIG_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut bytes = Vec::new();
    file.take(cap)
        .read_to_end(&mut bytes)
        .map_err(|error| unreadable(path, &error))?;
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err(SettingsError {
            code: "config_too_large",
            message: format!(
                "{}: over the configuration file size limit of {MAX_CONFIG_BYTES} bytes",
                path.display()
            ),
        });
    }
    Ok(Some(bytes))
}

fn unreadable(path: &Path, error: &std::io::Error) -> SettingsError {
    SettingsError {
        code: "config_unreadable",
        message: format!("{}: {error}", path.display()),
    }
}

/// toml's message, after the line and column of the span it gives.
fn invalid(path: &Path, bytes: &[u8], error: &toml::de::Error) -> SettingsError {
    let message = match error.span() {
        Some(span) => {
            let (line, column) = position(bytes, span.start);
            format!(
                "{}: line {line}, column {column}: {}",
                path.display(),
                error.message()
            )
        }
        None => format!("{}: {}", path.display(), error.message()),
    };
    SettingsError {
        code: "config_invalid",
        message,
    }
}

/// The line and column, each counted from 1, of a byte offset; the column in characters.
fn position(bytes: &[u8], offset: usize) -> (usize, usize) {
    let before = String::from_utf8_lossy(bytes.get(..offset).unwrap_or(bytes));
    let line = before.matches('\n').count() + 1;
    let column = before
        .rsplit('\n')
        .next()
        .map_or(0, |last| last.chars().count())
        + 1;
    (line, column)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_variable_is_vcrd_and_the_key_in_upper_snake_case() {
        assert_eq!(variable("allow-embedded-key"), "VCRD_ALLOW_EMBEDDED_KEY");
        assert_eq!(variable("unsafe"), "VCRD_UNSAFE");
    }

    #[test]
    fn the_default_location_ignores_an_empty_or_relative_xdg_config_home() {
        let home = Some(PathBuf::from("/home/u"));
        let in_home = Some(PathBuf::from("/home/u/.config/vcrd/config.toml"));
        let xdg = |dir: &str| Some(OsString::from(dir));
        assert_eq!(
            default_location(xdg("/x"), home.clone()),
            Some(PathBuf::from("/x/vcrd/config.toml"))
        );
        assert_eq!(default_location(None, home.clone()), in_home);
        assert_eq!(default_location(xdg(""), home.clone()), in_home);
        assert_eq!(default_location(xdg("x"), home), in_home);
        assert_eq!(default_location(None, None), None);
        assert_eq!(default_location(xdg("x"), None), None);
    }

    #[test]
    fn a_position_counts_lines_and_characters_from_1() {
        let text = "a = 1\n\nb = \"é\" x\n".as_bytes();
        assert_eq!(position(text, 0), (1, 1));
        assert_eq!(position(text, 4), (1, 5));
        assert_eq!(position(text, 7), (3, 1));
        // `é` is two bytes and one character.
        let x = text.iter().position(|byte| *byte == b'x').unwrap();
        assert_eq!(position(text, x), (3, 9));
        assert_eq!(position(text, text.len() + 1), (4, 1));
    }

    #[test]
    fn all_alone_is_no_allowlist() {
        let names =
            |list: &[&str]| -> Vec<String> { list.iter().map(|n| (*n).to_owned()).collect() };
        assert!(matches!(allowlist(&names(&["all"])), Ok(None)));
        assert!(allowlist(&names(&["EdDSA"])).unwrap().is_some());
        let error = allowlist(&names(&["EdDSA", "all"])).unwrap_err();
        assert!(error.contains("`all`"), "{error}");
        // A name is case-sensitive: `ALL` is no keyword.
        assert!(allowlist(&names(&["ALL"])).is_err());
    }

    #[test]
    fn each_kind_reads_only_its_own_values() {
        let level = Level(MAX_VERBOSITY);
        assert_eq!(level.parse_text("3"), Some(3));
        assert_eq!(level.parse_text("4"), None);
        assert_eq!(level.parse_toml(&toml::Value::Integer(-1)), None);
        assert_eq!(level.parse_toml(&toml::Value::Integer(256)), None);
        assert_eq!(level.parse_toml(&toml::Value::String("1".to_owned())), None);
        assert_eq!(Seconds.parse_text("-1"), None);
        assert_eq!(Seconds.parse_toml(&toml::Value::Integer(-1)), None);
        assert_eq!(Seconds.parse_toml(&toml::Value::Integer(60)), Some(60));
        for text in ["yes", "1", "True", "on"] {
            assert_eq!(Switch.parse_text(text), None, "{text}");
        }
        assert_eq!(Switch.parse_toml(&toml::Value::Integer(1)), None);
        let format = Named::<OutputFormat>::KIND;
        assert_eq!(format.expected(), "one of text, plain, json");
        assert_eq!(format.parse_text("JSON"), None);
        assert_eq!(
            Names.parse_toml(&toml::Value::String("ES256".to_owned())),
            None
        );
        assert_eq!(
            Names.parse_toml(&toml::Value::Array(vec![
                toml::Value::String("EdDSA".to_owned()),
                toml::Value::Integer(1),
            ])),
            None
        );
    }

    // A value that is not UTF-8 is written as Unix writes one.
    #[cfg(unix)]
    #[test]
    fn an_empty_variable_is_unset_and_one_not_utf_8_is_an_error() {
        use std::os::unix::ffi::OsStringExt as _;
        let empty = |_: &str| Some(OsString::new());
        let variables = Variables { env: &empty };
        assert_eq!(
            variables.read("format", Named::<OutputFormat>::KIND),
            Ok(None)
        );
        let not_utf_8 = |_: &str| Some(OsString::from_vec(vec![0xff]));
        let variables = Variables { env: &not_utf_8 };
        let error = variables
            .read("format", Named::<OutputFormat>::KIND)
            .unwrap_err();
        assert_eq!(error.code, "environment_invalid");
        assert!(
            error.message.starts_with("VCRD_FORMAT: "),
            "{}",
            error.message
        );
    }
}
