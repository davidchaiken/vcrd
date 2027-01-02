//! How vcrd reports where its settings came from: a warning for an opt-in that the
//! environment or the configuration file sets, and stderr diagnostics at `--verbosity` 2
//! and 3. A source is named as the `config` crate records it: `the environment`, or the
//! file's path relative to the current directory.

#[cfg(test)]
mod support;

use helpers::configured;
use serde_json::Value;
use support::{EXAMPLE, NOW, config_file, no_config_home, vcrd};

/// An opt-in set by the environment or the file is named, with its source, in a warning
/// on stderr and in the result, before `--unsafe`'s own warning.
#[test]
fn an_opt_in_from_the_environment_or_the_file_is_named_in_a_warning() {
    for (key, flag, value) in [
        ("unsafe", "--unsafe=1", "1"),
        ("allow_embedded_key", "--allow-embedded-key", "true"),
        ("allow_key_override", "--allow-key-override", "true"),
    ] {
        let file = config_file(&format!("opt-in-{key}.toml"), format!("{key} = {value}\n"));
        let file_name = file.file_name().unwrap().to_str().unwrap().to_owned();
        for environment in [true, false] {
            let mut command = vcrd();
            command.args(["verify", EXAMPLE, "--now", NOW, "--format", "json"]);
            if environment {
                command.env(format!("VCRD_{}", key.to_uppercase()), value);
            } else {
                command.arg("--config").arg(&file);
            }
            let output = command.output().unwrap();
            let out: Value = serde_json::from_slice(&output.stdout).unwrap();
            let codes: Vec<&str> = out["warnings"]
                .as_array()
                .unwrap()
                .iter()
                .map(|warning| warning["code"].as_str().unwrap())
                .collect();
            let expected_codes: &[&str] = if key == "unsafe" {
                &["standing_opt_in", "unsafe"]
            } else {
                &["standing_opt_in"]
            };
            assert_eq!(codes, expected_codes, "{key}, environment: {environment}");
            let message = out["warnings"][0]["message"].as_str().unwrap();
            let origin = message
                .strip_prefix(&format!("{flag} is set by "))
                .and_then(|rest| rest.strip_suffix(", not on the command line."))
                .unwrap_or_else(|| panic!("{message}"));
            if environment {
                assert_eq!(origin, "the environment", "{message}");
            } else {
                assert!(origin.ends_with(&file_name), "{message}");
            }
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert!(
                stderr.contains(&format!("vcrd: WARNING: {message}\n")),
                "{stderr}"
            );
        }
    }
}

/// No warning names a source where no opt-in stands: the flag gives it, the source
/// gives the default, or inspect, which ignores the key options, runs.
#[test]
fn no_source_is_named_where_no_opt_in_stands() {
    let standing = |command: &mut assert_cmd::Command| {
        let output = command.args(["--format", "json"]).output().unwrap();
        let out: Value = serde_json::from_slice(&output.stdout).unwrap();
        out["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|warning| warning["code"] == "standing_opt_in")
    };
    let verify = || {
        let mut command = vcrd();
        command.args(["verify", EXAMPLE, "--now", NOW]);
        command
    };
    let inspect = || {
        let mut command = vcrd();
        command.args(["inspect", EXAMPLE, "--now", NOW]);
        command
    };
    assert!(!standing(verify().args([
        "--unsafe=1",
        "--allow-embedded-key",
        "--allow-key-override"
    ])));
    assert!(!standing(
        verify()
            .env("VCRD_UNSAFE", "0")
            .env("VCRD_ALLOW_EMBEDDED_KEY", "false")
            .env("VCRD_ALLOW_KEY_OVERRIDE", "false")
    ));
    assert!(!standing(
        inspect()
            .env("VCRD_ALLOW_EMBEDDED_KEY", "true")
            .env("VCRD_ALLOW_KEY_OVERRIDE", "true")
    ));
    // A flag over a standing opt-in.
    assert!(!standing(
        verify()
            .env("VCRD_ALLOW_EMBEDDED_KEY", "true")
            .arg("--no-allow-embedded-key")
    ));
    // At --verbosity 0 nothing is printed, anywhere.
    let output = verify()
        .env("VCRD_UNSAFE", "2")
        .args(["--verbosity", "0"])
        .output()
        .unwrap();
    assert!(output.stdout.is_empty() && output.stderr.is_empty());
}

/// `--verbosity 2` names the configuration file read, or where none was found.
#[test]
fn verbosity_2_names_the_configuration_file() {
    let file = config_file("diagnostics-2.toml", "clock_skew = 60\n");
    let default = no_config_home().join("vcrd").join("config.toml");
    let inspect = |args: &[&str]| {
        let output = vcrd()
            .args(["inspect", EXAMPLE, "--now", NOW])
            .args(args)
            .output()
            .unwrap();
        String::from_utf8(output.stderr).unwrap()
    };
    let path = file.to_str().unwrap();
    assert!(!inspect(&["--config", path]).contains("configuration file"));
    for (args, line) in [
        (
            vec!["--verbosity", "2", "--config", path],
            format!("vcrd: configuration file: {path}\n"),
        ),
        (
            vec!["--verbosity", "2"],
            format!("vcrd: configuration file: none at {}\n", default.display()),
        ),
        (
            vec!["--verbosity", "2", "--no-config"],
            "vcrd: configuration file: none\n".to_owned(),
        ),
    ] {
        let stderr = inspect(&args);
        assert!(stderr.contains(&line), "{args:?}: {stderr}");
    }
}

/// In a `#[cfg(test)]` module so that the workspace's panic lints exempt it, as they do
/// test functions (docs/reviews/milestone-0.md, gap 1).
#[cfg(test)]
mod helpers {
    use crate::support::{EXAMPLE, NOW, config_file, vcrd};

    /// The configuration from each source: a file setting `clock_skew` and
    /// `key_set_checks`, `VCRD_ALGORITHMS`, and the flags `args` add. Each test passes a
    /// file of its own, `file`: the tests run in parallel, and one rewriting a shared file
    /// could empty it as another test's run read it.
    pub fn configured(file: &str, args: &[&str]) -> (std::path::PathBuf, std::process::Output) {
        let file = config_file(file, "clock_skew = 60\nkey_set_checks = \"lenient\"\n");
        let output = vcrd()
            .args(["verify", EXAMPLE, "--now", NOW])
            .args(args)
            .arg("--config")
            .arg(&file)
            .env("VCRD_ALGORITHMS", "EdDSA")
            .output()
            .unwrap();
        (file, output)
    }
}

/// Every JSON result, at every verbosity, has `configuration`: the file read, and each
/// value a source gave, by key, with its source. A setting at its default is not listed.
#[test]
fn the_configuration_is_in_every_json_result() {
    for verbosity in ["1", "2", "3"] {
        let (file, output) = configured(
            "configuration-json.toml",
            &["--format", "json", "--verbosity", verbosity],
        );
        let out: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            out["configuration"],
            serde_json::json!({
                "file": file.display().to_string(),
                "values": {
                    "algorithms": {"value": ["EdDSA"], "source": "environment"},
                    "clock_skew": {"value": 60, "source": "file"},
                    "format": {"value": "json", "source": "flag"},
                    "key_set_checks": {"value": "lenient", "source": "file"},
                    "verbosity": {"value": verbosity.parse::<u8>().unwrap(), "source": "flag"},
                },
            }),
            "--verbosity {verbosity}"
        );
    }
    // No file read: no `file`.
    let output = vcrd()
        .args(["verify", EXAMPLE, "--now", NOW, "--format", "json"])
        .output()
        .unwrap();
    let out: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        out["configuration"],
        serde_json::json!({"values": {"format": {"value": "json", "source": "flag"}}})
    );
}

/// A result before the settings are known has no `configuration`: the command line, or
/// the file, could not be used.
#[test]
fn no_configuration_before_the_settings_are_known() {
    let bad = config_file("configuration-bad.toml", "format =\n");
    for args in [
        vec!["inspect", EXAMPLE, "--no-such-flag", "--format", "json"],
        vec![
            "inspect",
            EXAMPLE,
            "--format",
            "json",
            "--config",
            bad.to_str().unwrap(),
        ],
    ] {
        let output = vcrd().args(&args).output().unwrap();
        let out: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(out["exit_code"], 1, "{args:?}");
        assert!(out.get("configuration").is_none(), "{args:?}: {out}");
    }
}

/// At `--verbosity 3`, `text` shows the configuration as a table and `plain` as lines
/// under `configuration`; level 2 shows neither, and stderr lists no values.
#[test]
fn the_configuration_is_a_table_in_text_and_lines_in_plain_at_level_3() {
    const FILE: &str = "configuration-text-plain.toml";
    let (file, text) = configured(FILE, &["--verbosity", "3"]);
    let stdout = String::from_utf8(text.stdout).unwrap();
    let section = stdout
        .split("\n\n")
        .skip_while(|part| !part.starts_with("Configuration"))
        .take(2)
        .collect::<Vec<_>>()
        .join("\n\n");
    for expected in [
        format!("Configuration\n File   {}", file.display()),
        " Setting        | Value   | Source".to_owned(),
        " algorithms     | EdDSA   | environment".to_owned(),
        " clock_skew     | 60      | file".to_owned(),
        " key_set_checks | lenient | file".to_owned(),
        " verbosity      | 3       | flag".to_owned(),
    ] {
        assert!(section.contains(&expected), "{expected:?}\n{stdout}");
    }
    let stderr = String::from_utf8(text.stderr).unwrap();
    assert!(!stderr.contains("clock_skew"), "{stderr}");

    let (file, plain) = configured(FILE, &["--format", "plain", "--verbosity", "3"]);
    let stdout = String::from_utf8(plain.stdout).unwrap();
    for expected in [
        format!("configuration.file: {}", file.display()),
        "configuration.values.algorithms: value=EdDSA source=environment".to_owned(),
        "configuration.values.clock_skew: value=60 source=file".to_owned(),
        "configuration.values.format: value=plain source=flag".to_owned(),
        "configuration.values.key_set_checks: value=lenient source=file".to_owned(),
        "configuration.values.verbosity: value=3 source=flag".to_owned(),
    ] {
        assert!(
            stdout.lines().any(|line| line == expected),
            "{expected}\n{stdout}"
        );
    }

    for format in ["text", "plain"] {
        let (_, output) = configured(FILE, &["--format", format, "--verbosity", "2"]);
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(
            !stdout.contains("Configuration") && !stdout.contains("configuration."),
            "{format}: {stdout}"
        );
    }
}
