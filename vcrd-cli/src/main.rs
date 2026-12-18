//! The `vcrd` command.

#![forbid(unsafe_code)]

// A vcrd binary that can read no credential cannot do its job (ARCHITECTURE §2).
// Add each new format feature to this list.
#[cfg(not(any(feature = "vc-jose")))]
compile_error!("vcrd-cli needs at least one credential format feature, such as `vc-jose`");

// Nor can one that verifies no proof. Add each new proof-suite feature to this list.
#[cfg(not(any(feature = "jws")))]
compile_error!("vcrd-cli needs at least one proof suite feature, such as `jws`");

mod args;
mod exit;
mod settings;
mod text;
mod view;

use std::ffi::OsString;
use std::io::{IsTerminal, Read, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use clap::error::ErrorKind;
use clap::{CommandFactory, FromArgMatches};
use vcrd_core::{
    Context, Designations, FixedClock, KeyPolicy, KeySet, KeySetChecks, KeySetError, Limits,
    Origin, Registry, SystemClock,
};

use args::{Cli, Operation, OutputFormat};
use settings::Settings;
use view::{Envelope, WarningView};

fn main() -> ExitCode {
    let raw = args::normalize(std::env::args_os().collect());
    // The fallible entry point: clap's own exit would use status 2, which vcrd
    // assigns to a parse failure (ARCHITECTURE §6). The matches are kept, so that
    // `settings` can tell a flag given from a default.
    let matches = match Cli::command().try_get_matches_from(&raw) {
        Ok(matches) => matches,
        Err(error) => return usage_error(&error, &raw),
    };
    let cli = match Cli::from_arg_matches(&matches) {
        Ok(cli) => cli,
        Err(error) => return usage_error(&error, &raw),
    };
    if let Some(error) = cli.misplaced_file(&matches) {
        return usage_error(&error, &raw);
    }
    let (operation, file) = cli.operation();
    // The input as the command line names it, reported in every result from here on,
    // caller errors included (DEVELOPMENT-PLAN.md, milestone 3, decided 2026-12-13).
    let input_origin = match file {
        Some(path) => file_origin(path),
        None => Origin {
            source: "stdin".to_owned(),
            path: None,
        },
    };
    let settings =
        match settings::resolve(&cli.options, &matches, &environment, std::env::home_dir()) {
            Ok(settings) => settings,
            Err(error) => {
                let (format, verbosity) = settings::error_output(
                    &settings::command_line_flags(&cli.options, &matches),
                    &environment,
                    std::env::home_dir(),
                );
                eprintln_unless_quiet(verbosity, &error.message);
                let envelope = view::caller_error(error.code, error.message, Some(&input_origin));
                return emit(&envelope, format, verbosity);
            }
        };
    let format = settings.format.value;
    let verbosity = settings.verbosity.value;
    let unsafe_level = settings.unsafe_level.value;
    for line in settings.diagnostics() {
        eprintln!("vcrd: {line}");
    }

    let designations = match unsafe_level {
        0 => Designations::mask_claims(),
        1 => Designations::show_claims(),
        _ => Designations::show_claims_and_secrets(),
    };
    let warnings = opt_in_warnings(&settings, operation);
    for warning in &warnings {
        eprintln!("vcrd: WARNING: {}", warning.message);
    }

    let skew = Duration::from_secs(settings.clock_skew.value);
    let key_policy = KeyPolicy {
        allow_embedded_key_alone: settings.allow_embedded_key.value,
        allow_caller_key_override: settings.allow_key_override.value,
    };
    // Read by verify alone, as the key options are (DEVELOPMENT-PLAN.md, milestone 2,
    // decided 2026-11-28).
    let algorithms = if operation == Operation::Verify {
        match settings::allowlist(&settings.algorithms.value) {
            Ok(algorithms) => algorithms,
            Err(error) => {
                let label = settings.label("algorithms", settings.algorithms.source);
                let message = format!("{label}: {error}");
                eprintln_unless_quiet(verbosity, &message);
                let envelope =
                    view::caller_error("algorithms_invalid", message, Some(&input_origin))
                        .with_warnings(warnings)
                        .with_settings(&settings);
                return emit(&envelope, format, verbosity);
            }
        }
    } else {
        None
    };
    // No flag changes a limit until milestone 3's configuration file
    // (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-11-18).
    let limits = Limits::default();
    // Read by verify alone, as inspect ignores the other key options (DEVELOPMENT-PLAN.md,
    // milestone 2, decided 2026-11-24).
    let key_set_path = cli
        .options
        .key_set
        .as_deref()
        .filter(|_| operation == Operation::Verify);
    let checks = key_set_checks(settings.key_set_checks.value);
    let key_set = match key_set_path {
        None => None,
        Some(path) => match read_key_set(path, &limits, checks) {
            Ok(key_set) => Some(key_set.with_origin(file_origin(path))),
            Err((code, message)) => {
                eprintln_unless_quiet(verbosity, &message);
                let envelope = view::caller_error(code, message, Some(&input_origin))
                    .with_warnings(warnings)
                    .with_settings(&settings);
                return emit(&envelope, format, verbosity);
            }
        },
    };
    let mut builder = match cli.options.now {
        Some(now) => Context::builder(FixedClock(now)),
        None => Context::builder(SystemClock),
    }
    .clock_skew(skew)
    .limits(limits)
    .designations(designations)
    .key_policy(key_policy)
    .input_origin(input_origin.clone());
    if let Some(key_set) = key_set {
        builder = builder.key_set(key_set);
    }
    if let Some(algorithms) = algorithms {
        builder = builder.algorithms(algorithms);
    }
    let ctx = builder.build();

    let input = match read_input(file, ctx.limits().max_bytes) {
        Ok(input) => input,
        Err((code, message)) => {
            eprintln_unless_quiet(verbosity, &message);
            let envelope = view::caller_error(code, message, Some(&input_origin))
                .with_warnings(warnings)
                .with_settings(&settings);
            return emit(&envelope, format, verbosity);
        }
    };
    let bytes = input.bytes;
    let registry = Registry::builtin();
    let report = match operation {
        Operation::Inspect => vcrd_core::inspect(&bytes, &ctx, &registry),
        Operation::Verify => vcrd_core::verify(&bytes, &ctx, &registry),
    };
    emit(
        &view::envelope(&report, &ctx, input.size)
            .with_warnings(warnings)
            .with_settings(&settings),
        format,
        verbosity,
    )
}

/// The process's environment, as `settings` reads it.
fn environment(name: &str) -> Option<OsString> {
    std::env::var_os(name)
}

/// The opt-ins' warnings: for each one the environment or the configuration file sets,
/// one naming its source (DEVELOPMENT-PLAN.md, milestone 3, decided 2026-12-12), and
/// `--unsafe`'s own. At `--verbosity 0` nothing is printed, so nothing is unmasked and
/// there is nothing to warn of; the level changes no exit code.
fn opt_in_warnings(settings: &Settings, operation: Operation) -> Vec<WarningView> {
    let mut warnings = Vec::new();
    if settings.verbosity.value == 0 {
        return warnings;
    }
    let standing = |key: &str, source, flag: &str| {
        settings
            .origin(key, source)
            .map(|origin| view::standing_opt_in(flag, &origin))
    };
    let level = settings.unsafe_level.value;
    if level > 0 {
        let flag = format!("--unsafe={level}");
        warnings.extend(standing("unsafe", settings.unsafe_level.source, &flag));
        warnings.push(view::unsafe_warning(level));
    }
    // Read by verify alone, as the key options are.
    if operation == Operation::Verify {
        if settings.allow_embedded_key.value {
            warnings.extend(standing(
                "allow-embedded-key",
                settings.allow_embedded_key.source,
                "--allow-embedded-key",
            ));
        }
        if settings.allow_key_override.value {
            warnings.extend(standing(
                "allow-key-override",
                settings.allow_key_override.source,
                "--allow-key-override",
            ));
        }
    }
    warnings
}

/// `--help` and `--version` are answered as clap renders them, and exit 0. Any other
/// rejected command line is a caller error: exit 1, the message on stderr, and with
/// JSON output the envelope on stdout (ARCHITECTURE §6).
fn usage_error(error: &clap::Error, raw: &[OsString]) -> ExitCode {
    if matches!(
        error.kind(),
        ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
    ) {
        return match error.print() {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::from(exit::CALLER_ERROR),
        };
    }
    let (format, verbosity) =
        settings::error_output(&args::prescan(raw), &environment, std::env::home_dir());
    let message = error.render().to_string();
    eprintln_unless_quiet(verbosity, message.trim_end());
    // A command line not understood names no input.
    emit(
        &view::caller_error("usage", message.trim_end().to_owned(), None),
        format,
        verbosity,
    )
}

/// A file named on the command line: its path as given, never made absolute, written as
/// `Path::display` writes it, as caller errors' messages are.
fn file_origin(path: &Path) -> Origin {
    Origin {
        source: "file".to_owned(),
        path: Some(path.display().to_string()),
    }
}

struct Input {
    /// At most one byte more than the size limit.
    bytes: Vec<u8>,
    /// The file's size, when the input is a regular file.
    size: Option<u64>,
}

/// Reads the file, or standard input when there is none, stopping one byte past
/// `limit`: that byte is enough for core to report the input too large, and a huge
/// file or an endless pipe is never read whole (ARCHITECTURE §4). Never waits on a
/// terminal for input that is not coming (REQUIREMENTS §6).
fn read_input(
    file: Option<&std::path::PathBuf>,
    limit: usize,
) -> Result<Input, (&'static str, String)> {
    let cap = u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1);
    let mut bytes = Vec::new();
    let size = match file {
        Some(path) => {
            let file = std::fs::File::open(path).map_err(|e| unreadable(path, &e))?;
            let size = file
                .metadata()
                .ok()
                .filter(|m| m.is_file())
                .map(|m| m.len());
            file.take(cap)
                .read_to_end(&mut bytes)
                .map_err(|e| unreadable(path, &e))?;
            size
        }
        None => {
            let stdin = std::io::stdin();
            if stdin.is_terminal() {
                return Err((
                    "no_input",
                    "no input: name a file, or pipe the credential to standard input".to_owned(),
                ));
            }
            stdin
                .lock()
                .take(cap)
                .read_to_end(&mut bytes)
                .map_err(|e| unreadable(Path::new("-"), &e))?;
            None
        }
    };
    Ok(Input { bytes, size })
}

fn unreadable(path: &Path, error: &std::io::Error) -> (&'static str, String) {
    ("input_unreadable", format!("{}: {error}", path.display()))
}

/// Reads the caller's key set, stopping one byte past its size limit, as for the
/// credential (ARCHITECTURE §4). A file vcrd cannot use as a JWK Set is a caller error
/// (ARCHITECTURE §6).
fn read_key_set(
    path: &Path,
    limits: &Limits,
    checks: KeySetChecks,
) -> Result<KeySet, (&'static str, String)> {
    let cap = u64::try_from(limits.max_key_set_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(cap).read_to_end(&mut bytes))
        .map_err(|e| ("key_set_unreadable", format!("{}: {e}", path.display())))?;
    KeySet::parse(&bytes, limits, checks).map_err(|error| {
        let code = match error {
            KeySetError::TooLarge { .. } => "key_set_too_large",
            KeySetError::TooDeep { .. } => "key_set_too_deep",
            KeySetError::NotJson { .. } | KeySetError::NotJwkSet(_) => "key_set_invalid",
            KeySetError::Rejected { .. } => "key_set_rejected",
        };
        (code, format!("{}: {error}", path.display()))
    })
}

/// The library's value for `--key-set-checks`.
fn key_set_checks(checks: args::KeySetChecks) -> KeySetChecks {
    match checks {
        args::KeySetChecks::Strict => KeySetChecks::Strict,
        args::KeySetChecks::Lenient => KeySetChecks::Lenient,
    }
}

fn eprintln_unless_quiet(verbosity: u8, message: &str) {
    if verbosity > 0 {
        eprintln!("vcrd: {message}");
    }
}

/// Prints the envelope unless `--verbosity 0` asks for silence, and returns its exit
/// code. JSON is complete and pretty-printed at every other level; `text` and `plain`
/// show more as the level rises.
fn emit(envelope: &Envelope, format: OutputFormat, verbosity: u8) -> ExitCode {
    if verbosity > 0 {
        let mut stdout = std::io::stdout().lock();
        let written = match format {
            OutputFormat::Json => serde_json::to_writer_pretty(&mut stdout, envelope)
                .map_err(std::io::Error::from)
                .and_then(|()| writeln!(stdout)),
            OutputFormat::Text => stdout.write_all(text::text(envelope, verbosity).as_bytes()),
            OutputFormat::Plain => stdout.write_all(text::plain(envelope, verbosity).as_bytes()),
        };
        if let Err(error) = written {
            eprintln!("vcrd: cannot write the result: {error}");
            return ExitCode::from(exit::CALLER_ERROR);
        }
    }
    ExitCode::from(envelope.exit_code)
}
