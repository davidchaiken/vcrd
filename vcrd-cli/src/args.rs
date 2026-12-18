//! Command-line arguments (REQUIREMENTS §8).

use std::ffi::OsString;
use std::path::PathBuf;

use clap::error::ErrorKind;
use clap::{ArgMatches, Args, CommandFactory, Parser, Subcommand, ValueEnum};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// The highest `--verbosity`.
pub const MAX_VERBOSITY: u8 = 3;

/// `--verbosity` when no source gives it.
pub const DEFAULT_VERBOSITY: u8 = 1;

/// The highest `--unsafe` level.
pub const MAX_UNSAFE: u8 = 2;

/// The `--algorithms` value that stands, alone, for every algorithm vcrd supports, as no
/// allowlist does (DEVELOPMENT-PLAN.md, milestone 3, decided 2026-12-17).
pub const ALL_ALGORITHMS: &str = "all";

/// Parse, inspect and verify verifiable credentials.
///
/// With no subcommand, runs `inspect`. With no file, reads standard input. The options
/// may come before the subcommand or after it; the file comes after it.
///
/// A setting comes from its flag, else from its environment variable, `VCRD_` and the
/// flag's name in upper snake case, else from the configuration file, under the flag's
/// name without `--`, else from its default. The file is `--config`'s, else
/// `VCRD_CONFIG`'s, else `$XDG_CONFIG_HOME/vcrd/config.toml` or
/// `$HOME/.config/vcrd/config.toml`. `--now` and `--key-set` are flags only.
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

// The options. Each one the environment or the configuration file may also give is
// resolved in `settings`, which tells a flag given from a default clap filled in by
// `ArgMatches::value_source`, so the ids it names are these fields' names. (A doc
// comment here would become help text.)
#[derive(Debug, Args)]
pub struct Options {
    /// Output format. Also `VCRD_FORMAT`, or `format` in the configuration file.
    #[arg(long, global = true, value_enum, default_value_t = OutputFormat::Text)]
    pub format: OutputFormat,
    /// Evaluate validity periods at this RFC 3339 date-time instead of the system clock.
    /// A flag only: never from the environment or the configuration file.
    #[arg(long, global = true, value_name = "DATE-TIME", value_parser = rfc3339)]
    pub now: Option<OffsetDateTime>,
    /// Tolerance applied to validity periods. Also `VCRD_CLOCK_SKEW`, or `clock-skew` in
    /// the configuration file.
    #[arg(long, global = true, value_name = "SECONDS", default_value_t = 0)]
    pub clock_skew: u64,
    /// Detail in `text` and `plain` output, 0 to 3; JSON is always complete. At 0
    /// nothing is printed in any format and the exit code is the whole answer. Also
    /// `VCRD_VERBOSITY`, or `verbosity` in the configuration file.
    #[arg(
        long,
        global = true,
        default_value_t = DEFAULT_VERBOSITY,
        value_parser = clap::value_parser!(u8).range(0..=i64::from(MAX_VERBOSITY))
    )]
    pub verbosity: u8,
    /// Show masked values in cleartext: 1, or the flag alone, shows every claim; 2
    /// also shows cryptographic secrets, such as a private key the credential carries.
    /// The level is written `--unsafe=2` or `--unsafe 2`. A warning says so, on standard
    /// error and in the result. Also `VCRD_UNSAFE`, or `unsafe` in the configuration
    /// file.
    #[arg(
        long = "unsafe",
        global = true,
        value_name = "LEVEL",
        num_args = 0..=1,
        require_equals = true,
        default_value_t = 0,
        default_missing_value = "1",
        value_parser = clap::value_parser!(u8).range(0..=i64::from(MAX_UNSAFE))
    )]
    pub unsafe_level: u8,
    /// Let a key the credential carries about its own proof decide the outcome when
    /// there is neither an issuer key nor a key provided in a key set. Such a key is
    /// bound to nothing: a correct proof shows only that the signer holds its private
    /// key. Also `VCRD_ALLOW_EMBEDDED_KEY=true`, or `allow-embedded-key = true` in the
    /// configuration file.
    #[arg(long, global = true, overrides_with = "no_allow_embedded_key")]
    pub allow_embedded_key: bool,
    /// Do not let an embedded key decide, whatever the environment or the configuration
    /// file says. Of this flag and `--allow-embedded-key`, the later decides.
    #[arg(long, global = true, overrides_with = "allow_embedded_key")]
    pub no_allow_embedded_key: bool,
    /// A JWK Set (RFC 7517 §5) of keys provided in the specified file, read by verify.
    /// The set is unordered. The key used to decide correctness is the key of the
    /// eligible member whose proof is correct, and it must be the issuer key when vcrd
    /// can obtain the issuer key. A member is eligible when the algorithm takes its key
    /// type and its own `alg`, `use` and `key_ops` allow the algorithm.
    #[arg(long, global = true, value_name = "FILE")]
    pub key_set: Option<PathBuf>,
    /// How problems in the key set are treated. `strict`, the default, rejects a key set
    /// with a member RFC 7517 §5 says to ignore, a member with private parameters, or one
    /// `kid` on two different keys of one key type, and makes a member not eligible when
    /// its `kid` is not the header's or its `alg` names the algorithm by its other name.
    /// `lenient` reports each as a warning and uses the rest of the set. Also
    /// `VCRD_KEY_SET_CHECKS`, or `key-set-checks` in the configuration file.
    #[arg(
        long,
        global = true,
        value_name = "CHECKS",
        value_enum,
        default_value_t = KeySetChecks::Strict
    )]
    pub key_set_checks: KeySetChecks,
    /// Let a key from the key set decide in place of the issuer key when the two differ.
    /// A warning names the issuer key and its proof's result. Also
    /// `VCRD_ALLOW_KEY_OVERRIDE=true`, or `allow-key-override = true` in the
    /// configuration file.
    #[arg(long, global = true, overrides_with = "no_allow_key_override")]
    pub allow_key_override: bool,
    /// Do not let a key from the key set decide in place of the issuer key, whatever the
    /// environment or the configuration file says. Of this flag and
    /// `--allow-key-override`, the later decides.
    #[arg(long, global = true, overrides_with = "allow_key_override")]
    pub no_allow_key_override: bool,
    /// The algorithms verify may accept, comma-separated or repeated: IANA's names for
    /// JWS algorithms, which are case-sensitive. A credential whose algorithm is not
    /// among them is rejected by policy, and no proof is made with it. `all`, alone, or
    /// no list from any source, accepts every algorithm vcrd supports. `none` is never
    /// accepted. Also `VCRD_ALGORITHMS`, comma-separated, or `algorithms` in the
    /// configuration file, an array of names or `"all"`.
    #[arg(long, global = true, value_name = "NAMES", value_delimiter = ',')]
    pub algorithms: Option<Vec<String>>,
    /// The configuration file to read, in place of `VCRD_CONFIG`'s or the one at the
    /// default location, `$XDG_CONFIG_HOME/vcrd/config.toml` or
    /// `$HOME/.config/vcrd/config.toml`.
    #[arg(long, global = true, value_name = "FILE", overrides_with = "no_config")]
    pub config: Option<PathBuf>,
    /// Read no configuration file. Of this flag and `--config`, the later decides.
    #[arg(long, global = true, overrides_with = "config")]
    pub no_config: bool,
}

/// The values of `--key-set-checks`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum KeySetChecks {
    /// Reject a key set with problems; members whose `kid` or `alg` conflicts with the
    /// credential are not eligible.
    #[default]
    Strict,
    /// Report each problem as a warning and use the rest of the key set.
    Lenient,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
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

/// What the command line says of the configuration file: `--config FILE` or
/// `--no-config`, whichever came later.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigFlag {
    File(PathBuf),
    None,
}

/// What the command line gives of the settings that decide how a caller error is
/// printed, and of the file that may give the rest. Each is `None` when the command line
/// does not give it, or gives a value its flag would not take.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OutputFlags {
    pub format: Option<OutputFormat>,
    pub verbosity: Option<u8>,
    pub config: Option<ConfigFlag>,
}

/// The output flags a command line gives, read without clap. Used only when clap has
/// rejected the command line, so that the error is still reported as asked for.
pub fn prescan(args: &[OsString]) -> OutputFlags {
    let mut flags = OutputFlags {
        format: last_value(args, "format").and_then(|v| OutputFormat::from_str(&v, false).ok()),
        verbosity: last_value(args, "verbosity")
            .and_then(|v| v.parse().ok())
            .filter(|v| *v <= MAX_VERBOSITY),
        config: None,
    };
    let mut args = args.iter().skip(1).filter_map(|a| a.to_str());
    while let Some(arg) = args.next() {
        if arg == "--" {
            break;
        } else if arg == "--no-config" {
            flags.config = Some(ConfigFlag::None);
        } else if arg == "--config" {
            flags.config = args
                .next()
                .map(|file| ConfigFlag::File(PathBuf::from(file)));
        } else if let Some(file) = arg.strip_prefix("--config=") {
            flags.config = Some(ConfigFlag::File(PathBuf::from(file)));
        }
    }
    flags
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
        let flags = |format, verbosity, config| OutputFlags {
            format,
            verbosity,
            config,
        };
        assert_eq!(
            prescan(&args("vcrd --bogus --format json --verbosity 0")),
            flags(Some(OutputFormat::Json), Some(0), None)
        );
        assert_eq!(
            prescan(&args("vcrd --verbosity=2")),
            flags(None, Some(2), None)
        );
        assert_eq!(
            prescan(&args("vcrd -- --verbosity 0")),
            flags(None, None, None)
        );
        // A value the flag would not take is no value.
        assert_eq!(
            prescan(&args("vcrd --verbosity 9 --format plain")),
            flags(Some(OutputFormat::Plain), None, None)
        );
    }

    #[test]
    fn prescan_takes_the_later_of_config_and_no_config() {
        let config = |flags: OutputFlags| flags.config;
        let file = |name: &str| Some(ConfigFlag::File(PathBuf::from(name)));
        assert_eq!(
            config(prescan(&args("vcrd --config a.toml"))),
            file("a.toml")
        );
        assert_eq!(
            config(prescan(&args("vcrd --config=a.toml"))),
            file("a.toml")
        );
        assert_eq!(
            config(prescan(&args("vcrd --config a.toml --no-config"))),
            Some(ConfigFlag::None)
        );
        assert_eq!(
            config(prescan(&args("vcrd --no-config --config b.toml"))),
            file("b.toml")
        );
        assert_eq!(config(prescan(&args("vcrd -- --no-config"))), None);
    }
}
