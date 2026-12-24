//! Settings from the command line, the environment and the configuration file, merged by
//! the `config` crate under REQUIREMENTS §8's precedence: the flag, then the environment
//! variable, then the file, then the built-in default. Only the command reads the
//! environment and the file; core takes each setting through `Context` (REQUIREMENTS
//! §11).

use std::collections::BTreeMap;
use std::path::PathBuf;

use clap::ValueEnum;
use config::{Config, ConfigError, Environment, File, FileFormat, Map, Source as _, Value};
use serde::Deserialize;

use crate::args::{
    DEFAULT_VERBOSITY, KeySetChecks, MAX_UNSAFE, MAX_VERBOSITY, Options, OutputFormat,
};

/// The keys the file may hold: each field of `Settings`, by its name there. Any other is
/// an error, as an unknown flag is, so that a misspelled `algorithms` does not leave the
/// algorithms unrestricted. tests/settings.rs sets each of these from a file, so one
/// missing here fails there.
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

/// The settings, each from the first source that gives it, else its default. A `VCRD_`
/// variable that names none is ignored; `load` rejects such a key in the file.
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
    /// Each value a source gave, by key, with its origin as the `config` crate records it:
    /// `the environment`, or the file's path relative to the current directory. A flag's
    /// value has none.
    pub given: BTreeMap<String, Value>,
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
        let given = source.collect()?;
        let mut unknown: Vec<String> = given
            .keys()
            .filter(|key| !KEYS.contains(&key.as_str()))
            .map(|key| format!("`{key}`"))
            .collect();
        if !unknown.is_empty() {
            unknown.sort();
            return Err(ConfigError::Message(format!(
                "unknown key {} in {}; the keys are {}",
                unknown.join(", "),
                path.display(),
                KEYS.join(", ")
            )));
        }
        builder = builder.add_source(source);
    }
    let config = builder
        .add_source(
            Environment::with_prefix("VCRD")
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
    let given: Map<String, Value> = config.collect()?;
    let settings: Settings = config.try_deserialize()?;
    if settings.verbosity > MAX_VERBOSITY || settings.unsafe_level > MAX_UNSAFE {
        return Err(ConfigError::Message(format!(
            "verbosity must be 0 to {MAX_VERBOSITY}, and unsafe 0 to {MAX_UNSAFE}"
        )));
    }
    Ok(Loaded {
        settings,
        file: file.map(|(path, _)| path),
        given: given.into_iter().collect(),
    })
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
