//! Command-line arguments (REQUIREMENTS §8).

use std::ffi::OsString;
use std::path::PathBuf;

use clap::error::ErrorKind;
use clap::{ArgMatches, Args, CommandFactory, Parser, Subcommand, ValueEnum};
use serde::Deserialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// The highest `--verbosity`.
pub const MAX_VERBOSITY: u8 = 3;

/// `--verbosity` when no source gives it.
pub const DEFAULT_VERBOSITY: u8 = 1;

/// The highest `--unsafe` level.
pub const MAX_UNSAFE: u8 = 2;

/// The `--algorithms` value that stands, alone, for every algorithm vcrd supports, as no
/// allowlist does.
pub const ALL_ALGORITHMS: &str = "all";

/// Parse, inspect and verify verifiable credentials.
///
/// With no subcommand, runs `inspect`. With no file, reads standard input. The options
/// may come before the subcommand or after it; the file comes after it.
///
/// A setting comes from its flag, else from its environment variable, `VCRD_` and the
/// flag's name in upper snake case, else from the configuration file, under the flag's
/// name in snake case, else from its default. The file is `--config`'s, else
/// `VCRD_CONFIG`'s, else `$XDG_CONFIG_HOME/vcrd/config.toml` or
/// `$HOME/.config/vcrd/config.toml`. `--now` and `--key-set` are flags only.
///
/// Limits on the input, such as `max_input_bytes`, have no flag: set them in the
/// configuration file's `[limits]` table (docs/configuration.md). A variable can set one,
/// `VCRD_LIMITS__` and the key in upper case, with two underscores after `LIMITS`; with one,
/// it does not correspond to a setting, and is ignored without a word.
//
// The options are global (REQUIREMENTS §8), so clap takes them before the subcommand as
// after it. Its own usage line would put the file before the subcommand, an order
// `misplaced_file` refuses.
#[derive(Debug, Parser)]
#[command(
    name = "vcrd",
    version,
    override_usage = "vcrd [COMMAND] [OPTIONS] [FILE]"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,
    /// The credential to inspect; standard input when absent.
    pub file: Option<PathBuf>,
    #[command(flatten)]
    pub options: Options,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Parse the input and inspect it against its data model and validity period.
    Inspect {
        /// The credential; standard input when absent.
        file: Option<PathBuf>,
    },
    /// Parse, inspect, and verify the proof offline.
    Verify {
        /// The credential; standard input when absent.
        file: Option<PathBuf>,
    },
}

// The options. Each one the environment or the configuration file may also give is an
// `Option`, `None` when the command line does not give it, so that the environment and
// the file decide (`settings`); its default is in the help text. (A doc comment here
// would become help text.)
#[derive(Debug, Args)]
pub struct Options {
    /// Output format; `text` by default.
    ///
    /// Also `VCRD_FORMAT`, or `format` in the configuration file.
    #[arg(long, global = true, value_enum)]
    pub format: Option<OutputFormat>,
    /// Evaluate validity periods at this RFC 3339 date-time instead of the system clock.
    ///
    /// A flag only: never from the environment or the configuration file.
    #[arg(long, global = true, value_name = "DATE-TIME", value_parser = rfc3339)]
    pub now: Option<OffsetDateTime>,
    /// Tolerance applied to validity periods; 0 by default.
    ///
    /// Also `VCRD_CLOCK_SKEW`, or `clock_skew` in the configuration file.
    #[arg(long, global = true, value_name = "SECONDS")]
    pub clock_skew: Option<u64>,
    /// Level of detail in `text` and `plain` output, 0 to 3; 1 by default.
    ///
    /// JSON is always complete. At 0 nothing is printed in any format and the
    /// exit code is the only result.
    ///
    /// Also `VCRD_VERBOSITY`, or `verbosity` in the configuration file.
    #[arg(
        long,
        global = true,
        value_parser = clap::value_parser!(u8).range(0..=i64::from(MAX_VERBOSITY))
    )]
    pub verbosity: Option<u8>,
    /// Show masked values in cleartext; safe (0) by default.
    ///
    /// 1, or the flag alone, shows every claim; 2 also shows cryptographic secrets,
    /// such as a private key the credential carries, and the values of `VCRD_` variables
    /// vcrd does not know. The level is written `--unsafe=2` or `--unsafe 2`. In unsafe
    /// mode, vcrd emits a warning on standard error and in the result.
    ///
    /// Also `VCRD_UNSAFE`, or `unsafe` in the configuration file.
    #[arg(
        long = "unsafe",
        global = true,
        value_name = "LEVEL",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "1",
        value_parser = clap::value_parser!(u8).range(0..=i64::from(MAX_UNSAFE))
    )]
    pub unsafe_level: Option<u8>,
    /// Fall back to a key embedded in the credential; false by default.
    ///
    /// Let a key the credential carries about its own proof decide the outcome when
    /// there is neither an issuer key nor a key provided in a key set. Such a key is
    /// bound to nothing: a correct proof shows only that the signer holds its private
    /// key.
    ///
    /// Also `VCRD_ALLOW_EMBEDDED_KEY=true`, or `allow_embedded_key = true` in the
    /// configuration file.
    #[arg(long, global = true, overrides_with = "no_allow_embedded_key")]
    pub allow_embedded_key: bool,
    /// Do not use a key embedded in the credential; true by default.
    ///
    /// Do not let an embedded key decide the outcome. If both this flag and
    /// `--allow-embedded-key` are given, the last one on the command line decides.
    ///
    /// Overrides `VCRD_ALLOW_EMBEDDED_KEY` and the configuration file.
    #[arg(long, global = true, overrides_with = "allow_embedded_key")]
    pub no_allow_embedded_key: bool,
    /// A JWK Set (RFC 7517 §5) of keys provided in the specified file, read by verify.
    ///
    /// The set is unordered. The key used to decide correctness is the key of the
    /// eligible member whose proof is correct, and it must be the issuer key when vcrd
    /// can obtain the issuer key. A member is eligible when the algorithm takes its key
    /// type and its own `alg`, `use` and `key_ops` allow the algorithm.
    #[arg(long, global = true, value_name = "FILE")]
    pub key_set: Option<PathBuf>,
    /// How to treat key set problems; `strict` by default.
    ///
    /// `strict`, the default, rejects a key set with a member RFC 7517 §5 says to ignore,
    /// a member with private parameters, or one `kid` on two different keys of one key type,
    /// and makes a member not eligible when its `kid` is not the header's or its `alg` names
    /// the algorithm by its other name. `lenient` reports each as a warning and uses the rest
    /// of the set.
    ///
    /// Also `VCRD_KEY_SET_CHECKS`, or `key_set_checks` in the configuration file.
    #[arg(long, global = true, value_name = "CHECKS", value_enum)]
    pub key_set_checks: Option<KeySetChecks>,
    /// Key set can override issuer key; false by default.
    ///
    /// Let a key from the key set decide in place of the issuer key when the two differ.
    /// A warning provides information about the issuer key and its proof's result.
    ///
    /// Also `VCRD_ALLOW_KEY_OVERRIDE=true`, or `allow_key_override = true` in the
    /// configuration file.
    #[arg(long, global = true, overrides_with = "no_allow_key_override")]
    pub allow_key_override: bool,
    /// Key set cannot override issuer key; true by default.
    ///
    /// Do not let a key from the key set decide in place of the issuer key. If both this
    /// flag and `--allow-key-override` are given, the last one on the command line decides.
    ///
    /// Overrides `VCRD_ALLOW_KEY_OVERRIDE` and the configuration file.
    #[arg(long, global = true, overrides_with = "allow_key_override")]
    pub no_allow_key_override: bool,
    /// List of acceptable algorithms; `all` by default.
    ///
    /// The algorithms verify may accept, comma-separated or repeated: IANA's names for
    /// JWS algorithms, which are case-sensitive. A credential whose algorithm is not
    /// among them is rejected by policy, and no proof is made with it. `all`, alone,
    /// accepts every algorithm vcrd supports. `none` is never accepted.
    ///
    /// Also `VCRD_ALGORITHMS`, comma-separated, or `algorithms` in the configuration
    /// file, an array of names.
    #[arg(long, global = true, value_name = "NAMES", value_delimiter = ',')]
    pub algorithms: Option<Vec<String>>,
    /// The configuration file to read; standard path by default.
    ///
    /// In place of `VCRD_CONFIG`'s or the one at the default location,
    /// `$XDG_CONFIG_HOME/vcrd/config.toml` or `$HOME/.config/vcrd/config.toml`.
    #[arg(long, global = true, value_name = "FILE", overrides_with = "no_config")]
    pub config: Option<PathBuf>,
    /// Read no configuration file; false by default.
    ///
    /// If both this flag and `--config` are given, the last one on the command line
    /// decides.
    #[arg(long, global = true, overrides_with = "config")]
    pub no_config: bool,
}

/// The values of `--key-set-checks`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum KeySetChecks {
    /// Reject a key set with problems; members whose `kid` or `alg` conflicts with the
    /// credential are not eligible.
    #[default]
    Strict,
    /// Report each problem as a warning and use the rest of the key set.
    Lenient,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum OutputFormat {
    /// Tables, for a reader at a terminal.
    #[default]
    Text,
    /// One `name: value` line per item, for line-oriented tools.
    Plain,
    /// The complete result as one JSON document (docs/output.md).
    Json,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Inspect,
    Verify,
}

impl Cli {
    /// `vcrd <file>` and `vcrd` with piped input run `inspect` (REQUIREMENTS §8).
    pub fn operation(&self) -> (Operation, Option<&PathBuf>) {
        match &self.command {
            None => (Operation::Inspect, self.file.as_ref()),
            Some(Command::Inspect { file }) => (Operation::Inspect, file.as_ref()),
            Some(Command::Verify { file }) => (Operation::Verify, file.as_ref()),
        }
    }

    /// A file listed before the subcommand, as in `vcrd FILE verify`, is a usage error.
    /// This confusing order causes clap to disassociate the file with the command, so that
    /// the subcommand would read standard input.
    pub fn misplaced_file(&self, matches: &ArgMatches) -> Option<clap::Error> {
        let (subcommand, file) = (matches.subcommand_name()?, self.file.as_ref()?);
        let file = file.display();
        Some(Cli::command().error(
            ErrorKind::ArgumentConflict,
            format!(
                "the file '{file}' comes before the subcommand '{subcommand}'; list it after \
                 the subcommand, as in 'vcrd {subcommand} {file}'"
            ),
        ))
    }
}

fn rfc3339(s: &str) -> Result<OffsetDateTime, time::error::Parse> {
    OffsetDateTime::parse(s, &Rfc3339)
}

/// Joins `--unsafe 2` into `--unsafe=2`, so that both spellings work. clap reads the
/// optional level only after `=`, and would take a separate `2` for the file. Only `0`,
/// `1` or `2` is joined, so `vcrd --unsafe file.jwt` still means level 1; a file that
/// has one of those names is written `./2`. Nothing after `--` is changed.
pub fn normalize(args: Vec<OsString>) -> Vec<OsString> {
    let mut out = Vec::with_capacity(args.len());
    let mut args = args.into_iter().peekable();
    while let Some(arg) = args.next() {
        if arg == "--" {
            out.push(arg);
            out.extend(args);
            break;
        }
        if arg == "--unsafe"
            && let Some(level) = args.next_if(|next| matches!(next.to_str(), Some("0" | "1" | "2")))
        {
            let mut joined = OsString::from("--unsafe=");
            joined.push(level);
            out.push(joined);
            continue;
        }
        out.push(arg);
    }
    out
}

/// The output format and verbosity a command line asks for, read without clap. Used
/// only when clap has rejected the command line, so that the error is still reported
/// in the format asked for. Unreadable values fall back to the defaults.
pub fn prescan(args: &[OsString]) -> (OutputFormat, u8) {
    let format = last_value(args, "format")
        .and_then(|v| OutputFormat::from_str(&v, false).ok())
        .unwrap_or_default();
    let verbosity = last_value(args, "verbosity")
        .and_then(|v| v.parse().ok())
        .filter(|v| *v <= MAX_VERBOSITY)
        .unwrap_or(DEFAULT_VERBOSITY);
    (format, verbosity)
}

/// The last value given as `--name value` or `--name=value`, before any `--`.
fn last_value(args: &[OsString], name: &str) -> Option<String> {
    let flag = format!("--{name}");
    let prefix = format!("--{name}=");
    let mut found = None;
    let mut args = args.iter().skip(1).filter_map(|a| a.to_str());
    while let Some(arg) = args.next() {
        if arg == "--" {
            break;
        } else if arg == flag {
            found = args.next().map(str::to_owned);
        } else if let Some(value) = arg.strip_prefix(&prefix) {
            found = Some(value.to_owned());
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(line: &str) -> Vec<OsString> {
        line.split(' ').map(OsString::from).collect()
    }

    #[test]
    fn joins_a_level_given_after_a_space() {
        assert_eq!(
            normalize(args("vcrd verify f.jwt --unsafe 2")),
            args("vcrd verify f.jwt --unsafe=2")
        );
        // A file name is not a level.
        assert_eq!(
            normalize(args("vcrd --unsafe f.jwt")),
            args("vcrd --unsafe f.jwt")
        );
        assert_eq!(
            normalize(args("vcrd --unsafe=1 2")),
            args("vcrd --unsafe=1 2")
        );
        assert_eq!(
            normalize(args("vcrd -- --unsafe 2")),
            args("vcrd -- --unsafe 2")
        );
    }

    #[test]
    fn prescan_reads_both_spellings_and_stops_at_double_dash() {
        assert_eq!(
            prescan(&args("vcrd --bogus --format json --verbosity 0")),
            (OutputFormat::Json, 0)
        );
        assert_eq!(
            prescan(&args("vcrd --verbosity=2")),
            (OutputFormat::Text, 2)
        );
        assert_eq!(
            prescan(&args("vcrd -- --verbosity 0")),
            (OutputFormat::Text, 1)
        );
        assert_eq!(
            prescan(&args("vcrd --verbosity 9 --format plain")),
            (OutputFormat::Plain, 1)
        );
    }
}
