//! Where the parts of a command line go. The options are global (REQUIREMENTS §8), so
//! each one may come before the subcommand or after it; the file comes after the
//! subcommand, or alone, for inspect.

#[cfg(test)]
mod support;

use std::collections::BTreeSet;

use helpers::{help_options, usage};
use support::{EXAMPLE, NOW, config_file, fixture, json, vcrd};

/// Each option `--help` lists, with a value it takes, before the subcommand and after it:
/// the results are the same.
#[test]
fn an_option_may_come_before_the_subcommand() {
    let config = config_file("command-line.toml", "verbosity = 2\n");
    let rows: Vec<Vec<String>> = [
        &["--format", "json"][..],
        &["--now", "2026-10-02T00:00:00Z"],
        &["--clock-skew", "60"],
        &["--verbosity", "2"],
        &["--unsafe"],
        &["--unsafe=2"],
        &["--allow-embedded-key"],
        &["--no-allow-embedded-key"],
        &["--key-set", &fixture("key-set-kid.jwks.json")],
        &["--key-set-checks", "lenient"],
        &["--allow-key-override"],
        &["--no-allow-key-override"],
        &["--algorithms", "EdDSA"],
        &["--config", config.to_str().unwrap()],
        &["--no-config"],
    ]
    .iter()
    .map(|row| row.iter().map(|arg| (*arg).to_owned()).collect())
    .collect();
    let listed: BTreeSet<String> = rows
        .iter()
        .map(|row| row[0].split('=').next().unwrap().to_owned())
        .collect();
    assert_eq!(listed, help_options(), "a row for each option --help lists");
    for row in &rows {
        let now: &[&str] = if row[0] == "--now" {
            &[]
        } else {
            &["--now", NOW]
        };
        let after = vcrd()
            .args(["verify", EXAMPLE])
            .args(now)
            .args(row)
            .output()
            .unwrap();
        assert_ne!(
            after.status.code(),
            Some(1),
            "{row:?} after: a caller error"
        );
        let before = vcrd()
            .args(row)
            .args(["verify", EXAMPLE])
            .args(now)
            .output()
            .unwrap();
        assert_eq!(
            (
                before.status.code(),
                String::from_utf8_lossy(&before.stdout)
            ),
            (after.status.code(), String::from_utf8_lossy(&after.stdout)),
            "{row:?} before the subcommand, then after it\nstderr before: {}",
            String::from_utf8_lossy(&before.stderr)
        );
    }
}

/// A file before the subcommand is a usage error, not a file for one operation and
/// standard input for the other.
#[test]
fn a_file_before_the_subcommand_is_a_usage_error() {
    for subcommand in ["inspect", "verify"] {
        let out = json(vcrd().args([EXAMPLE, subcommand, "--now", NOW]), 1);
        assert_eq!(out["error"]["code"], "usage", "{subcommand}: {out}");
        let message = out["error"]["message"].as_str().unwrap();
        assert!(message.contains(subcommand), "{message}");
    }
}

/// One usage line, naming the optional subcommand, the options and the optional file;
/// each subcommand's is clap's own.
#[test]
fn the_usage_line_names_the_subcommand_the_options_and_the_file() {
    assert_eq!(usage(&[]), ["Usage: vcrd [COMMAND] [OPTIONS] [FILE]"]);
    for subcommand in ["inspect", "verify"] {
        assert_eq!(
            usage(&[subcommand]),
            [format!("Usage: vcrd {subcommand} [OPTIONS] [FILE]")]
        );
    }
}

/// In a `#[cfg(test)]` module so that the workspace's panic lints exempt it, as they do
/// test functions (docs/reviews/milestone-0.md, gap 1).
#[cfg(test)]
mod helpers {
    use std::collections::BTreeSet;

    use crate::support::vcrd;

    fn help(subcommand: &[&str]) -> String {
        let output = vcrd().args(subcommand).arg("--help").output().unwrap();
        assert_eq!(output.status.code(), Some(0));
        String::from_utf8(output.stdout).unwrap()
    }

    /// The long options `--help` lists, less `--help` and `--version`, which clap
    /// answers itself.
    pub fn help_options() -> BTreeSet<String> {
        help(&[])
            .lines()
            .map(str::trim_start)
            .filter(|line| line.starts_with("--"))
            .map(|line| line.split([' ', '[', '=']).next().unwrap().to_owned())
            .collect()
    }

    /// The usage lines of `--help`, from `Usage:` to the blank line after it.
    pub fn usage(subcommand: &[&str]) -> Vec<String> {
        help(subcommand)
            .lines()
            .skip_while(|line| !line.starts_with("Usage:"))
            .take_while(|line| !line.is_empty())
            .map(str::to_owned)
            .collect()
    }
}
