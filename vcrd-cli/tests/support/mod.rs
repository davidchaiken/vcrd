//! Helpers shared by the black-box tests. Each test file declares this module under
//! `#[cfg(test)]`, so that the workspace's panic lints exempt it as they do test
//! functions (docs/reviews/milestone-0.md, gap 1).

// Each test file uses a subset of these helpers.
#![allow(dead_code)]

pub mod generate;

use std::fs;
use std::path::PathBuf;

use assert_cmd::Command;
use serde_json::Value;

/// The curated example (REQUIREMENTS §11).
pub const EXAMPLE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../examples/ed25519.jwt");

/// A negative fixture, by file name (vcrd-core/tests/fixtures.rs generates them).
pub fn fixture(name: &str) -> String {
    format!("{}/../fixtures/{name}", env!("CARGO_MANIFEST_DIR"))
}

/// Every committed credential, the example's and the fixtures', with the key set
/// beside it when there is one (`X.jwks.json` beside `X.jwt`): every file under
/// examples/ and fixtures/ but the READMEs and the key sets.
pub fn committed_credentials() -> Vec<(String, Option<String>)> {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
    let mut credentials = Vec::new();
    for dir in ["examples", "fixtures"] {
        let mut paths: Vec<PathBuf> = fs::read_dir(format!("{root}/{dir}"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                let name = path.file_name().unwrap().to_str().unwrap();
                name != "README.md" && !name.ends_with(".jwks.json")
            })
            .collect();
        paths.sort();
        for path in paths {
            let key_set = path.with_extension("jwks.json");
            let key_set = key_set
                .exists()
                .then(|| key_set.to_str().unwrap().to_owned());
            credentials.push((path.to_str().unwrap().to_owned(), key_set));
        }
    }
    assert!(!credentials.is_empty(), "no committed credentials");
    credentials
}

/// Inside the example's validity period.
pub const NOW: &str = "2026-10-01T00:00:00Z";

/// `vcrd`, out of reach of the settings of whoever runs the tests: every inherited
/// variable named `VCRD_…` is removed, and `XDG_CONFIG_HOME` is a directory no test
/// creates, so there is never a configuration file at the default location
/// (DEVELOPMENT-PLAN.md, milestone 3, decided 2026-12-17). The rest of the environment
/// is kept: cargo-llvm-cov passes `LLVM_PROFILE_FILE` through it, so that these runs
/// count toward coverage.
pub fn vcrd() -> Command {
    let mut command = Command::cargo_bin("vcrd").unwrap();
    for (name, _) in std::env::vars_os() {
        if name.to_str().is_some_and(|name| name.starts_with("VCRD_")) {
            command.env_remove(name);
        }
    }
    command.env("XDG_CONFIG_HOME", no_config_home());
    command
}

/// The `XDG_CONFIG_HOME` that `vcrd()` gives: a directory no test creates.
pub fn no_config_home() -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("no-config-home")
}

/// Writes a configuration file under `CARGO_TARGET_TMPDIR`, in `settings/`, and returns
/// its path. Each test names its own files, since the tests run in parallel.
pub fn config_file(name: &str, contents: impl AsRef<[u8]>) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("settings");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    fs::write(&path, contents).unwrap();
    path
}

/// The JSON result without `settings`, for comparing runs whose settings differ by
/// design and whose results should not: `settings` reports each run's own
/// (DEVELOPMENT-PLAN.md, milestone 3, decided 2026-12-17).
pub fn without_settings(stdout: &[u8]) -> Value {
    let mut out: Value = serde_json::from_slice(stdout).unwrap();
    if let Some(members) = out.as_object_mut() {
        members.remove("settings");
    }
    out
}

/// What stdout holds: nothing, JSON, `plain`'s lines, or `text`'s tables.
pub fn shape(output: &std::process::Output) -> &'static str {
    let stdout = String::from_utf8_lossy(&output.stdout);
    if stdout.is_empty() {
        "nothing"
    } else if stdout.starts_with('{') {
        "json"
    } else if stdout.starts_with("status: ") {
        "plain"
    } else {
        "text"
    }
}

/// Base64url without padding (RFC 7515 §2), decoded.
pub fn b64_decode(text: &str) -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text)
        .unwrap()
}

/// Runs vcrd with `--format json` added, asserts the exit code, and parses stdout as
/// the one JSON document.
pub fn json(command: &mut Command, code: i32) -> Value {
    let output = command.args(["--format", "json"]).output().unwrap();
    assert_eq!(
        output.status.code(),
        Some(code),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}
