//! Where the input and the key set came from, and what the result says of the set
//! (DEVELOPMENT-PLAN.md, milestone 3, decided 2026-12-13): `input.source` and
//! `input.path`, the path as given on the command line, and `key_set`, in JSON and, just
//! after the status, in `text` and `plain`.

#[cfg(test)]
mod support;

use helpers::{ROOT, key_set_bytes, key_set_members, run, stdout_lines};
use serde_json::json;
use support::{EXAMPLE, NOW, json, vcrd};

/// In a `#[cfg(test)]` module so that the workspace's panic lints exempt it, as they do
/// test functions (docs/reviews/milestone-0.md, gap 1).
#[cfg(test)]
mod helpers {
    use serde_json::Value;

    use super::support::{NOW, json, vcrd};

    /// The repository's root, from which the tests name files by relative paths.
    pub const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/..");

    /// The JSON result of `vcrd` run from [`ROOT`] at [`NOW`], with its exit code
    /// asserted.
    pub fn run(args: &[&str], code: i32) -> Value {
        json(
            vcrd().current_dir(ROOT).args(args).args(["--now", NOW]),
            code,
        )
    }

    /// Standard output's lines, `vcrd` run from [`ROOT`] at [`NOW`], each with its runs
    /// of whitespace made one space and trimmed.
    pub fn stdout_lines(args: &[&str]) -> Vec<String> {
        let output = vcrd()
            .current_dir(ROOT)
            .args(args)
            .args(["--now", NOW])
            .output()
            .unwrap();
        String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
            .collect()
    }

    /// [`super::KEY_SET`]'s length in bytes.
    pub fn key_set_bytes() -> u64 {
        std::fs::metadata(format!("{ROOT}/{}", super::KEY_SET))
            .unwrap()
            .len()
    }

    /// The JWKs in [`super::KEY_SET`]'s `keys`.
    pub fn key_set_members() -> usize {
        let text = std::fs::read(format!("{ROOT}/{}", super::KEY_SET)).unwrap();
        let set: Value = serde_json::from_slice(&text).unwrap();
        set["keys"].as_array().unwrap().len()
    }
}

const CREDENTIAL: &str = "fixtures/alg-hs256.jwt";
const KEY_SET: &str = "fixtures/alg-hs256.jwks.json";

/// The path is reported as the caller wrote it, under inspect and verify: neither made
/// absolute nor normalized.
#[test]
fn the_input_path_is_reported_as_given() {
    for path in [
        "examples/ed25519.jwt",
        "./examples/../examples/ed25519.jwt",
        EXAMPLE,
    ] {
        for operation in ["inspect", "verify"] {
            let out = run(&[operation, path], 0);
            assert_eq!(out["input"]["source"], "file", "{operation} {path}");
            assert_eq!(out["input"]["path"], path, "{operation} {path}");
        }
    }
}

/// Standard input has a source and no path.
#[test]
fn standard_input_has_a_source_and_no_path() {
    let mut command = vcrd();
    command
        .current_dir(ROOT)
        .args(["verify", "--now", NOW])
        .write_stdin(std::fs::read(EXAMPLE).unwrap());
    let out = json(&mut command, 0);
    assert_eq!(out["input"]["source"], "stdin");
    assert!(
        !out["input"].as_object().unwrap().contains_key("path"),
        "{}",
        out["input"]
    );
}

/// A caller error after the command line is read names the input it was given, and no
/// key set. One the command line itself causes names no input: none was identified, so
/// `source` is absent (DEVELOPMENT-PLAN.md, milestone 3, decided 2026-12-13, [Q2]).
#[test]
fn a_caller_error_names_the_input_the_command_line_gave() {
    let missing = run(&["verify", "no-such-credential.jwt"], 1);
    assert_eq!(missing["error"]["code"], "input_unreadable");
    assert_eq!(
        missing["input"],
        json!({"source": "file", "path": "no-such-credential.jwt", "bytes": 0})
    );
    let bad_set = run(&["verify", CREDENTIAL, "--key-set", "no-such.jwks.json"], 1);
    assert_eq!(bad_set["error"]["code"], "key_set_unreadable");
    assert_eq!(bad_set["input"]["path"], CREDENTIAL);
    assert!(bad_set.get("key_set").is_none(), "{bad_set}");
    let usage = run(&["verify", CREDENTIAL, "--no-such-flag"], 1);
    assert_eq!(usage["error"]["code"], "usage");
    assert_eq!(usage["input"], json!({"bytes": 0}));
}

/// Verify reports the key set: its path as given, its length in bytes, its members and
/// how it was checked, `strict` unless `--key-set-checks` says otherwise.
#[test]
fn verify_reports_the_key_set() {
    let (bytes, members) = (key_set_bytes(), key_set_members());
    for (extra, checks) in [
        (&[][..], "strict"),
        (&["--key-set-checks", "lenient"][..], "lenient"),
    ] {
        let out = run(
            &[&["verify", CREDENTIAL, "--key-set", KEY_SET][..], extra].concat(),
            0,
        );
        assert_eq!(
            out["key_set"],
            json!({"path": KEY_SET, "bytes": bytes, "members": members, "checks": checks})
        );
    }
}

/// Only verify reads the key set (DEVELOPMENT-PLAN.md, milestone 2, decided
/// 2026-11-24), so only verify with one reports it.
#[test]
fn only_verify_with_a_key_set_reports_one() {
    let inspected = run(&["inspect", CREDENTIAL, "--key-set", KEY_SET], 0);
    assert!(inspected.get("key_set").is_none(), "{inspected}");
    let without = run(&["verify", "examples/ed25519.jwt"], 0);
    assert!(without.get("key_set").is_none(), "{without}");
}

/// `text` gives the input and the key set as phrases just after the status, the set's
/// size from level 2; at level 0 nothing is printed.
#[test]
fn text_shows_the_input_and_key_set_after_the_status() {
    let members = key_set_members();
    let members = format!("{members} member{}", if members == 1 { "" } else { "s" });
    let args = ["verify", CREDENTIAL, "--key-set", KEY_SET];
    let level_1 = stdout_lines(&args);
    assert_eq!(
        level_1[..3],
        [
            "Status passed".to_owned(),
            format!("Input {CREDENTIAL}"),
            format!("Key set {KEY_SET}: {members}, strict checks"),
        ]
    );
    for level in ["2", "3"] {
        let lines = stdout_lines(&[&args[..], &["--verbosity", level]].concat());
        assert_eq!(
            lines[1..3],
            [
                format!("Input {CREDENTIAL}"),
                format!(
                    "Key set {KEY_SET}: {} bytes, {members}, strict checks",
                    key_set_bytes()
                ),
            ],
            "level {level}"
        );
    }
    assert!(stdout_lines(&[&args[..], &["--verbosity", "0"]].concat()).is_empty());

    let mut command = vcrd();
    command
        .current_dir(ROOT)
        .args(["verify", "--now", NOW])
        .write_stdin(std::fs::read(EXAMPLE).unwrap());
    let stdout = String::from_utf8(command.output().unwrap().stdout).unwrap();
    let words: Vec<String> = stdout
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect();
    assert_eq!(words[1], "Input standard input");
}

/// `plain` gives the values the phrases are made of, as JSON names them, in JSON's
/// order: the set's size from level 2.
#[test]
fn plain_shows_the_input_and_key_set_after_the_status() {
    let members = format!("key_set.members: {}", key_set_members());
    let args = [
        "verify",
        CREDENTIAL,
        "--key-set",
        KEY_SET,
        "--format",
        "plain",
    ];
    assert_eq!(
        stdout_lines(&args)[..6],
        [
            "status: passed".to_owned(),
            "input.source: file".to_owned(),
            format!("input.path: {CREDENTIAL}"),
            format!("key_set.path: {KEY_SET}"),
            members.clone(),
            "key_set.checks: strict".to_owned(),
        ]
    );
    for level in ["2", "3"] {
        let lines = stdout_lines(&[&args[..], &["--verbosity", level]].concat());
        assert_eq!(
            lines[1..7],
            [
                "input.source: file".to_owned(),
                format!("input.path: {CREDENTIAL}"),
                format!("key_set.path: {KEY_SET}"),
                format!("key_set.bytes: {}", key_set_bytes()),
                members.clone(),
                "key_set.checks: strict".to_owned(),
            ],
            "level {level}"
        );
    }
}
