//! How vcrd reports its settings: the result's `settings`, each setting's value and
//! source; a warning for an opt-in that the environment or the configuration file sets;
//! a caller error printed as those sources ask; and stderr diagnostics at `--verbosity`
//! 2 and 3 (DEVELOPMENT-PLAN.md, milestone 3, decided 2026-12-17).

#[cfg(test)]
mod support;

use helpers::{defaults, run_json, upper_snake};
use serde_json::{Value, json};
use support::{EXAMPLE, NOW, config_file, json, no_config_home, shape, vcrd};

/// Each setting from each source, alone: `settings` gives its value and source, the
/// default for every other setting, and the file when one was read.
#[test]
fn settings_gives_each_value_and_its_source() {
    let cases: [(&str, &[&str], &str, &str, Value); 7] = [
        ("verbosity", &["--verbosity", "2"], "2", "2", json!(2)),
        ("clock-skew", &["--clock-skew", "60"], "60", "60", json!(60)),
        ("unsafe", &["--unsafe=1"], "1", "1", json!(1)),
        (
            "allow-embedded-key",
            &["--allow-embedded-key"],
            "true",
            "true",
            json!(true),
        ),
        (
            "allow-key-override",
            &["--allow-key-override"],
            "true",
            "true",
            json!(true),
        ),
        (
            "key-set-checks",
            &["--key-set-checks", "lenient"],
            "lenient",
            r#""lenient""#,
            json!("lenient"),
        ),
        (
            "algorithms",
            &["--algorithms", "EdDSA,ES256"],
            "EdDSA,ES256",
            r#"["EdDSA", "ES256"]"#,
            json!(["EdDSA", "ES256"]),
        ),
    ];
    let verify = || {
        let mut command = vcrd();
        command.args(["verify", EXAMPLE, "--now", NOW]);
        command
    };
    // No source but the format's flag.
    let out = json(&mut verify(), 0);
    let mut expected = defaults();
    expected["format"] = json!({"value": "json", "source": "flag"});
    assert_eq!(out["settings"], expected);

    for (key, flag, env, toml, value) in cases {
        let file = config_file(&format!("report-{key}.toml"), format!("{key} = {toml}\n"));
        for source in ["flag", "environment", "file"] {
            let mut command = verify();
            match source {
                "flag" => command.args(flag),
                "environment" => command.env(format!("VCRD_{}", upper_snake(key)), env),
                _ => command.arg("--config").arg(&file),
            };
            let out = json(&mut command, 0);
            let mut expected = defaults();
            expected["format"] = json!({"value": "json", "source": "flag"});
            expected[key.replace('-', "_")] = json!({"value": value, "source": source});
            if source == "file" {
                expected["file"] = json!(file.display().to_string());
            }
            assert_eq!(out["settings"], expected, "{key} from {source}");
        }
    }

    // The format, from the environment and from the file.
    let file = config_file("report-format.toml", "format = \"json\"\n");
    let out = run_json(verify().env("VCRD_FORMAT", "json"));
    assert_eq!(
        out["settings"]["format"],
        json!({"value": "json", "source": "environment"})
    );
    let out = run_json(verify().arg("--config").arg(&file));
    assert_eq!(
        out["settings"]["format"],
        json!({"value": "json", "source": "file"})
    );
    assert_eq!(out["settings"]["file"], json!(file.display().to_string()));
}

/// `settings` is in every result once the settings are known, a later caller error's
/// included, and absent from an error that came before: the command line's, the
/// environment's or the file's.
#[test]
fn settings_is_reported_once_the_settings_are_known() {
    let invalid = config_file("report-invalid.toml", "verbosity = 9\n");
    let inspect = || {
        let mut command = vcrd();
        command.args(["inspect", EXAMPLE, "--now", NOW]);
        command
    };
    for (case, mut command, present) in [
        (
            "input unreadable",
            {
                let mut command = vcrd();
                command.args(["inspect", "no-such-credential.jwt"]);
                command
            },
            true,
        ),
        (
            "algorithms invalid",
            {
                let mut command = vcrd();
                command.args(["verify", EXAMPLE, "--now", NOW, "--algorithms", "none"]);
                command
            },
            true,
        ),
        (
            "usage",
            {
                let mut command = inspect();
                command.arg("--no-such-flag");
                command
            },
            false,
        ),
        (
            "environment invalid",
            {
                let mut command = inspect();
                command.env("VCRD_UNSAFE", "9");
                command
            },
            false,
        ),
        (
            "file invalid",
            {
                let mut command = inspect();
                command.arg("--config").arg(&invalid);
                command
            },
            false,
        ),
    ] {
        let out = json(&mut command, 1);
        assert_eq!(out.get("settings").is_some(), present, "{case}: {out}");
    }
}

/// An opt-in set by the environment or the file is named, with its source, in a warning
/// on stderr and in the result, before `--unsafe`'s own warning.
#[test]
fn an_opt_in_from_the_environment_or_the_file_is_named_in_a_warning() {
    for (key, flag, value) in [
        ("unsafe", "--unsafe=1", "1"),
        ("allow-embedded-key", "--allow-embedded-key", "true"),
        ("allow-key-override", "--allow-key-override", "true"),
    ] {
        let variable = format!("VCRD_{}", upper_snake(key));
        let file = config_file(&format!("opt-in-{key}.toml"), format!("{key} = {value}\n"));
        for environment in [true, false] {
            let mut command = vcrd();
            command.args(["verify", EXAMPLE, "--now", NOW, "--format", "json"]);
            let origin = if environment {
                command.env(&variable, value);
                format!("the environment variable {variable}")
            } else {
                command.arg("--config").arg(&file);
                format!("the configuration file {}", file.display())
            };
            let output = command.output().unwrap();
            let out: Value = serde_json::from_slice(&output.stdout).unwrap();
            let message = format!("{flag} is set by {origin}, not on the command line.");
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
            assert_eq!(codes, expected_codes, "{key}, {origin}");
            assert_eq!(out["warnings"][0]["message"], message, "{key}");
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
        let out = run_json(command.args(["--format", "json"]));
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

/// A caller error found before the settings are all known is printed in the format, and
/// at the verbosity, that each source still readable gives, in the same order: the
/// command line, then the environment, then the file.
#[test]
fn a_caller_error_is_printed_as_the_readable_sources_ask() {
    let json_file = config_file("error-format-json.toml", "format = \"json\"\n");
    let json_file_bad_key = config_file(
        "error-format-bad-key.toml",
        "format = \"json\"\nverbosity = 9\n",
    );
    let quiet_file = config_file("error-format-quiet.toml", "verbosity = 0\n");
    let json_path = json_file.to_str().unwrap();
    let usage = ["inspect", EXAMPLE, "--no-such-flag"];
    let inspect = ["inspect", EXAMPLE, "--now", NOW];
    // Each case: what it is, the command line, the environment, and what stdout holds.
    type Case<'a> = (&'a str, Vec<&'a str>, Vec<(&'a str, &'a str)>, &'a str);
    let cases: Vec<Case> = vec![
        (
            "usage, VCRD_FORMAT",
            usage.to_vec(),
            vec![("VCRD_FORMAT", "json")],
            "json",
        ),
        (
            "usage, VCRD_CONFIG",
            usage.to_vec(),
            vec![("VCRD_CONFIG", json_path)],
            "json",
        ),
        (
            "usage, --config",
            [&usage[..], &["--config", json_path]].concat(),
            vec![],
            "json",
        ),
        (
            "usage, --config then --no-config",
            [&usage[..], &["--config", json_path, "--no-config"]].concat(),
            vec![],
            "text",
        ),
        (
            "usage, --format over VCRD_FORMAT",
            [&usage[..], &["--format", "plain"]].concat(),
            vec![("VCRD_FORMAT", "json")],
            "plain",
        ),
        (
            "usage, VCRD_VERBOSITY",
            usage.to_vec(),
            vec![("VCRD_VERBOSITY", "0")],
            "nothing",
        ),
        (
            "usage, the file's verbosity",
            usage.to_vec(),
            vec![("VCRD_CONFIG", quiet_file.to_str().unwrap())],
            "nothing",
        ),
        (
            "environment invalid, the format from it",
            inspect.to_vec(),
            vec![("VCRD_FORMAT", "json"), ("VCRD_VERBOSITY", "9")],
            "json",
        ),
        (
            "environment invalid, the format from the file",
            inspect.to_vec(),
            vec![("VCRD_UNSAFE", "9"), ("VCRD_CONFIG", json_path)],
            "json",
        ),
        (
            "file invalid, its own format",
            [
                &inspect[..],
                &["--config", json_file_bad_key.to_str().unwrap()],
            ]
            .concat(),
            vec![],
            "json",
        ),
    ];
    for (case, args, env, expected) in cases {
        let mut command = vcrd();
        command.args(&args);
        for (name, value) in env {
            command.env(name, value);
        }
        let output = command.output().unwrap();
        assert_eq!(output.status.code(), Some(1), "{case}");
        assert_eq!(shape(&output), expected, "{case}");
        if expected == "nothing" {
            assert!(output.stderr.is_empty(), "{case}");
        }
    }
}

/// `--verbosity 2` names the configuration file read, or where none was found.
#[test]
fn verbosity_2_names_the_configuration_file() {
    let file = config_file("diagnostics-2.toml", "clock-skew = 60\n");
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
            "vcrd: configuration file: none, for --no-config\n".to_owned(),
        ),
    ] {
        let stderr = inspect(&args);
        assert!(stderr.contains(&line), "{args:?}: {stderr}");
    }
}

/// `--verbosity 3` also gives each setting, as its flag would set it, and its source.
#[test]
fn verbosity_3_gives_each_settings_source() {
    let file = config_file(
        "diagnostics-3.toml",
        "clock-skew = 60\nkey-set-checks = \"lenient\"\n",
    );
    let stderr_at = |verbosity: &str| {
        let output = vcrd()
            .args(["verify", EXAMPLE, "--now", NOW, "--verbosity", verbosity])
            .arg("--config")
            .arg(&file)
            .env("VCRD_ALGORITHMS", "EdDSA")
            .output()
            .unwrap();
        String::from_utf8(output.stderr).unwrap()
    };
    let path = file.display();
    let lines = [
        "vcrd: --format text, the default".to_owned(),
        "vcrd: --verbosity 3, from the command line".to_owned(),
        format!("vcrd: --clock-skew 60, from {path}"),
        "vcrd: --unsafe=0, the default".to_owned(),
        "vcrd: --no-allow-embedded-key, the default".to_owned(),
        "vcrd: --no-allow-key-override, the default".to_owned(),
        format!("vcrd: --key-set-checks lenient, from {path}"),
        "vcrd: --algorithms EdDSA, from VCRD_ALGORITHMS".to_owned(),
    ];
    let at_3 = stderr_at("3");
    let at_2 = stderr_at("2");
    for line in &lines {
        assert!(at_3.lines().any(|found| found == line), "{line}\n{at_3}");
        let flag = line.split([' ', ',', '=']).nth(1).unwrap();
        assert!(
            !at_2
                .lines()
                .any(|found| found.starts_with(&format!("vcrd: {flag}"))),
            "{flag} at level 2\n{at_2}"
        );
    }
}

/// In a `#[cfg(test)]` module so that the workspace's panic lints exempt it, as they do
/// test functions (docs/reviews/milestone-0.md, gap 1).
#[cfg(test)]
mod helpers {
    use serde_json::{Value, json};

    /// The key in upper snake case, as its variable names it after `VCRD_`.
    pub fn upper_snake(key: &str) -> String {
        key.replace('-', "_").to_uppercase()
    }

    /// `settings` when no source gives any setting: each setting's default.
    pub fn defaults() -> Value {
        let default = |value: Value| json!({"value": value, "source": "default"});
        json!({
            "format": default(json!("text")),
            "verbosity": default(json!(1)),
            "clock_skew": default(json!(0)),
            "unsafe": default(json!(0)),
            "allow_embedded_key": default(json!(false)),
            "allow_key_override": default(json!(false)),
            "key_set_checks": default(json!("strict")),
            "algorithms": default(json!(["all"])),
        })
    }

    /// Runs the command as it is and parses stdout as JSON.
    pub fn run_json(command: &mut assert_cmd::Command) -> Value {
        let output = command.output().unwrap();
        serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
            panic!(
                "{error}: {}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
        })
    }
}
