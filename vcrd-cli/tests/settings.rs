//! Settings from the command line, the environment and the configuration file, under
//! REQUIREMENTS §8's precedence: the flag, then the environment variable, then the file,
//! then the built-in default. The environment and the file are read by the `config`
//! crate, whose behaviour these tests take as it is, such as its spellings of booleans
//! and its error messages; vcrd itself rejects a key in the file that is no setting.

#[cfg(test)]
mod support;

use std::path::{Path, PathBuf};

use helpers::{
    LIMITS_TABLE, SETTINGS_TABLE, Setting, Value, accepted_keys, after_valid_until, check,
    config_home, guide, limit, passed, rows, strings, with_key_set, written,
};
use serde_json::Value as Json;
use support::{EXAMPLE, NOW, config_file, fixture, json, shape, vcrd, without_configuration};
use vcrd_core::AlgorithmAllowlist;

#[test]
fn format() {
    check(&Setting {
        key: "format",
        values: [
            Value {
                flag: &["--format", "text"],
                env: "text",
                toml: r#""text""#,
            },
            Value {
                flag: &["--format", "json"],
                env: "json",
                toml: r#""json""#,
            },
        ],
        default: 0,
        args: || strings(&["inspect", EXAMPLE, "--now", NOW]),
        effect: |output| usize::from(shape(output) == "json"),
    });
}

#[test]
fn verbosity() {
    check(&Setting {
        key: "verbosity",
        values: [
            Value {
                flag: &["--verbosity", "0"],
                env: "0",
                toml: "0",
            },
            Value {
                flag: &["--verbosity", "2"],
                env: "2",
                toml: "2",
            },
        ],
        default: 1,
        args: || strings(&["inspect", EXAMPLE, "--now", NOW]),
        effect: |output| usize::from(shape(output) != "nothing"),
    });
}

#[test]
fn clock_skew() {
    check(&Setting {
        key: "clock-skew",
        values: [
            Value {
                flag: &["--clock-skew", "0"],
                env: "0",
                toml: "0",
            },
            Value {
                flag: &["--clock-skew", "60"],
                env: "60",
                toml: "60",
            },
        ],
        default: 0,
        args: || strings(&["inspect", EXAMPLE, "--now", after_valid_until()]),
        effect: passed,
    });
}

#[test]
fn unsafe_level() {
    check(&Setting {
        key: "unsafe",
        values: [
            Value {
                flag: &["--unsafe=0"],
                env: "0",
                toml: "0",
            },
            Value {
                flag: &["--unsafe=1"],
                env: "1",
                toml: "1",
            },
        ],
        default: 0,
        args: || strings(&["inspect", EXAMPLE, "--now", NOW, "--format", "json"]),
        effect: |output| {
            let out: Json = serde_json::from_slice(&output.stdout).unwrap();
            usize::from(!out["reveals"].as_array().unwrap().is_empty())
        },
    });
}

#[test]
fn allow_embedded_key() {
    check(&Setting {
        key: "allow-embedded-key",
        values: [
            Value {
                flag: &["--no-allow-embedded-key"],
                env: "false",
                toml: "false",
            },
            Value {
                flag: &["--allow-embedded-key"],
                env: "true",
                toml: "true",
            },
        ],
        default: 0,
        args: || {
            vec![
                "verify".to_owned(),
                fixture("embedded-jwk-https-issuer.jwt"),
                "--now".to_owned(),
                NOW.to_owned(),
            ]
        },
        effect: passed,
    });
}

#[test]
fn allow_key_override() {
    check(&Setting {
        key: "allow-key-override",
        values: [
            Value {
                flag: &["--no-allow-key-override"],
                env: "false",
                toml: "false",
            },
            Value {
                flag: &["--allow-key-override"],
                env: "true",
                toml: "true",
            },
        ],
        default: 0,
        args: || with_key_set("caller-key-unlike-issuer"),
        effect: passed,
    });
}

#[test]
fn key_set_checks() {
    check(&Setting {
        key: "key-set-checks",
        values: [
            Value {
                flag: &["--key-set-checks", "strict"],
                env: "strict",
                toml: r#""strict""#,
            },
            Value {
                flag: &["--key-set-checks", "lenient"],
                env: "lenient",
                toml: r#""lenient""#,
            },
        ],
        default: 0,
        args: || with_key_set("key-set-kid-not-header-kid"),
        effect: passed,
    });
}

#[test]
fn algorithms() {
    check(&Setting {
        key: "algorithms",
        values: [
            Value {
                flag: &["--algorithms", "ES256"],
                env: "ES256",
                toml: r#"["ES256"]"#,
            },
            Value {
                flag: &["--algorithms", "all"],
                env: "all",
                toml: r#"["all"]"#,
            },
        ],
        default: 1,
        args: || strings(&["verify", EXAMPLE, "--now", NOW]),
        effect: passed,
    });
}

/// The limits have no flag: each comes from `VCRD_LIMITS__` and its key in upper case, else
/// from the file's `[limits]` table, else from its default. The low value stops the run, and
/// the high one, like the default, does not.
fn inspect_example() -> Vec<String> {
    strings(&["inspect", EXAMPLE, "--now", NOW])
}

#[test]
fn max_input_bytes() {
    check(&limit(
        "limits.max_input_bytes",
        "100",
        "1000000",
        inspect_example,
    ));
}

#[test]
fn max_depth() {
    // The example's payload nests three deep.
    check(&limit("limits.max_depth", "2", "100", inspect_example));
}

#[test]
fn max_values() {
    check(&limit("limits.max_values", "3", "100000", inspect_example));
}

#[test]
fn max_path_bytes() {
    check(&limit(
        "limits.max_path_bytes",
        "5",
        "100000",
        inspect_example,
    ));
}

#[test]
fn max_key_set_bytes() {
    check(&limit("limits.max_key_set_bytes", "10", "1000000", || {
        with_key_set("alg-rs256")
    }));
}

#[test]
fn max_rsa_modulus_bits() {
    // Its key set's one member holds a 2048-bit key, which strict checks reject the set for
    // ignoring under the low limit.
    check(&limit(
        "limits.max_rsa_modulus_bits",
        "1024",
        "16384",
        || with_key_set("alg-rs256"),
    ));
}

/// Here the low value lists one of the three members a lenient key set ignores, and the high
/// one, like the default, all three.
#[test]
fn max_examples() {
    let mut setting = limit("limits.max_examples", "1", "100", || {
        let member = r#"{"kty": "XYZ"}"#;
        let set = format!(r#"{{"keys": [{member}, {member}, {member}]}}"#);
        let path = config_file("three-ignored.jwks.json", set);
        let mut args = strings(&["verify", EXAMPLE, "--now", NOW, "--format", "json"]);
        args.extend(strings(&["--key-set-checks", "lenient", "--key-set"]));
        args.push(path.to_str().unwrap().to_owned());
        args
    });
    setting.effect = |output| {
        let out: Json = serde_json::from_slice(&output.stdout).unwrap();
        let ignored = out["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["code"] == "verify.key_set_member_ignored")
            .unwrap();
        usize::from(ignored["detail"]["examples"].as_array().unwrap().len() == 3)
    };
    check(&setting);
}

/// A limit's variable has two underscores between `LIMITS` and the key. With one, it does not
/// correspond to a setting, and is ignored as any unknown `VCRD_` variable is;
/// `configuration` lists it among those it ignored, so that a reader can tell.
#[test]
fn a_limits_variable_needs_two_underscores() {
    let run = |variable: &str| {
        let mut command = vcrd();
        command
            .args(with_key_set("alg-rs256"))
            .args(["--format", "json", "--no-config"])
            .env(variable, "10");
        command.output().unwrap()
    };
    let two = run("VCRD_LIMITS__MAX_KEY_SET_BYTES");
    let out: Json = serde_json::from_slice(&two.stdout).unwrap();
    assert_eq!(out["error"]["code"], "key_set_too_large", "{out}");
    assert_eq!(
        out["configuration"]["values"]["limits.max_key_set_bytes"],
        serde_json::json!({"value": 10, "source": "environment"}),
        "{out}"
    );
    let one = run("VCRD_LIMITS_MAX_KEY_SET_BYTES");
    assert_eq!(one.status.code(), Some(0));
    let out: Json = serde_json::from_slice(&one.stdout).unwrap();
    let values = out["configuration"]["values"].as_object().unwrap();
    let keys: Vec<&String> = values.keys().collect();
    assert_eq!(keys, ["format"], "{out}");
    assert_eq!(
        out["configuration"]["ignored"],
        serde_json::json!([{"variable": "VCRD_LIMITS_MAX_KEY_SET_BYTES", "visibility": "masked"}]),
        "{out}"
    );
}

/// A `VCRD_` variable that does not correspond to a setting may hold anything, another
/// program's secret included. The result lists it in every format, and shows its value
/// only at `--unsafe=2`, the level that shows cryptographic secrets, which also adds it to
/// `reveals` (DEVELOPMENT-PLAN.md, milestone 3, decided 2026-12-30).
#[test]
fn an_unknown_variables_value_is_shown_only_at_unsafe_2() {
    const VARIABLE: &str = "VCRD_OTHER_TOKEN";
    const SECRET: &str = "secret-of-another-program-7f3a";
    for level in ["0", "1", "2"] {
        for format in ["json", "text", "plain"] {
            let output = vcrd()
                .args(inspect_example())
                .args(["--format", format, "--verbosity", "3"])
                .arg(format!("--unsafe={level}"))
                .env(VARIABLE, SECRET)
                .output()
                .unwrap();
            let printed = [output.stdout, output.stderr].concat();
            let printed = String::from_utf8_lossy(&printed);
            let case = format!("{format}, --unsafe={level}:\n{printed}");
            assert_eq!(printed.contains(SECRET), level == "2", "{case}");
            assert!(printed.contains(VARIABLE), "{case}");
        }
    }
    let out = json(
        vcrd()
            .args(inspect_example())
            .arg("--unsafe=2")
            .env(VARIABLE, SECRET),
        0,
    );
    assert_eq!(
        out["configuration"]["ignored"],
        serde_json::json!([{"variable": VARIABLE, "visibility": "revealed", "value": SECRET}])
    );
    let reveal = serde_json::json!({
        "path": VARIABLE,
        "location": "configuration.ignored",
        "visibility": "revealed",
    });
    let reveals = out["reveals"].as_array().unwrap();
    assert!(reveals.contains(&reveal), "{out}");
}

/// In the file, a limit is under `[limits]`, or written with its dotted key, which TOML
/// takes for the same thing; `configuration` names it by its dotted key either way.
#[test]
fn a_limit_in_the_file_is_under_limits() {
    for (name, contents) in [
        ("table", "[limits]\nmax_key_set_bytes = 10\n"),
        ("dotted", "limits.max_key_set_bytes = 10\n"),
    ] {
        let path = config_file(&format!("limit-{name}.toml"), contents);
        let out = json(
            vcrd()
                .args(with_key_set("alg-rs256"))
                .arg("--config")
                .arg(&path),
            1,
        );
        assert_eq!(out["error"]["code"], "key_set_too_large", "{name}: {out}");
        let limit = &out["configuration"]["values"]["limits.max_key_set_bytes"];
        assert_eq!(limit["source"], "file", "{name}: {out}");
    }
}

/// `max_depth` above `Limits::DEEPEST_PARSED` is a caller error, from either source, since
/// the parser would refuse deeper JSON itself; at it, vcrd runs.
#[test]
fn max_depth_is_at_most_the_parsers_own_limit() {
    let deepest = vcrd_core::Limits::DEEPEST_PARSED;
    for (depth, expected) in [(deepest, 0), (deepest + 1, 1)] {
        let file = config_file(
            &format!("max-depth-{depth}.toml"),
            format!("[limits]\nmax_depth = {depth}\n"),
        );
        let mut from_file = vcrd();
        from_file.args(inspect_example()).arg("--config").arg(&file);
        let mut from_variable = vcrd();
        from_variable
            .args(inspect_example())
            .env("VCRD_LIMITS__MAX_DEPTH", depth.to_string());
        for mut command in [from_file, from_variable] {
            let output = command.output().unwrap();
            assert_eq!(output.status.code(), Some(expected), "{depth}");
            if expected == 1 {
                let message = format!("limits.max_depth must be at most {deepest}");
                caller_error(&output, &message);
            }
        }
    }
}

/// Of an opt-in and its `--no-` flag, the later on the command line decides.
#[test]
fn the_later_of_a_paired_flag_decides() {
    for (opt_in, args) in [
        (
            "allow-embedded-key",
            vec![
                "verify".to_owned(),
                fixture("embedded-jwk-https-issuer.jwt"),
                "--now".to_owned(),
                NOW.to_owned(),
            ],
        ),
        (
            "allow-key-override",
            with_key_set("caller-key-unlike-issuer"),
        ),
    ] {
        let on = format!("--{opt_in}");
        let off = format!("--no-{opt_in}");
        for (pair, expected) in [([&off, &on], 1), ([&on, &off], 0)] {
            let output = vcrd().args(&args).args(pair).output().unwrap();
            assert_eq!(passed(&output), expected, "{pair:?}");
        }
    }
}

/// In the file, `algorithms` is an array of names, and `["all"]` is every algorithm vcrd
/// supports, as `--algorithms all` is.
#[test]
fn algorithms_in_the_file() {
    for (i, (toml, expected)) in [
        (r#"["all"]"#, 0),
        (r#"["EdDSA", "ES256"]"#, 0),
        (r#"["ES256", "ES384"]"#, 5),
    ]
    .into_iter()
    .enumerate()
    {
        let path = config_file(
            &format!("algorithms-in-the-file-{i}.toml"),
            format!("algorithms = {toml}\n"),
        );
        let output = vcrd()
            .args(["verify", EXAMPLE, "--now", NOW, "--config"])
            .arg(&path)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(expected), "{toml}");
    }
}

/// Names that cannot be an allowlist get core's message after their source, from any
/// source; `all` listed with another name is one of them.
#[test]
fn algorithms_that_cannot_be_allowed_get_cores_message() {
    for names in [&["none"][..], &["all", "EdDSA"]] {
        let expected = AlgorithmAllowlist::new(names).unwrap_err().to_string();
        let list = names.join(",");
        let file = config_file(
            &format!("algorithms-refused-{list}.toml"),
            format!("algorithms = {names:?}\n"),
        );
        let verify = || {
            let mut command = vcrd();
            command.args(["verify", EXAMPLE, "--now", NOW]);
            command
        };
        let mut from_flag = verify();
        from_flag.args(["--algorithms", &list]);
        let mut from_variable = verify();
        from_variable.env("VCRD_ALGORITHMS", &list);
        let mut from_file = verify();
        from_file.arg("--config").arg(&file);
        let file_name = file.file_name().unwrap().to_str().unwrap();
        for (source, mut command) in [
            ("--algorithms: ", from_flag),
            ("algorithms in the environment: ", from_variable),
            ("algorithms in ", from_file),
        ] {
            let out = json(&mut command, 1);
            assert_eq!(out["error"]["code"], "algorithms_invalid", "{source}");
            let message = out["error"]["message"].as_str().unwrap();
            assert!(
                message.starts_with(source) && message.ends_with(&expected),
                "{message}"
            );
            if source == "algorithms in " {
                assert!(message.contains(file_name), "{message}");
            }
        }
    }
    // inspect reads no algorithms, as it ignores the flag (tests/algorithms.rs).
    vcrd()
        .args(["inspect", EXAMPLE, "--now", NOW])
        .env("VCRD_ALGORITHMS", "none")
        .assert()
        .code(0);
}

/// The default file is `$XDG_CONFIG_HOME/vcrd/config.toml`, or
/// `$HOME/.config/vcrd/config.toml` when `XDG_CONFIG_HOME` is unset, empty or relative.
/// No file there is no settings from a file.
#[test]
fn the_default_file_is_under_xdg_config_home_or_home() {
    let json_file = Some("format = \"json\"\n");
    let xdg = config_home("xdg", "", json_file);
    let home = config_home("home", ".config", json_file);
    let empty = config_home("empty", "", None);
    for (xdg_config_home, home, expected) in [
        (Some(xdg.as_path()), empty.as_path(), "json"),
        (None, home.as_path(), "json"),
        (Some(Path::new("")), home.as_path(), "json"),
        (Some(Path::new("relative/dir")), home.as_path(), "json"),
        // XDG_CONFIG_HOME names a directory with no file: HOME is not consulted.
        (Some(empty.as_path()), home.as_path(), "text"),
        (None, empty.as_path(), "text"),
    ] {
        let mut command = vcrd();
        command
            .args(["inspect", EXAMPLE, "--now", NOW])
            .env("HOME", home);
        match xdg_config_home {
            Some(dir) => command.env("XDG_CONFIG_HOME", dir),
            None => command.env_remove("XDG_CONFIG_HOME"),
        };
        let output = command.output().unwrap();
        assert_eq!(
            shape(&output),
            expected,
            "XDG_CONFIG_HOME={xdg_config_home:?} HOME={}\n{}",
            home.display(),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

/// `--config` names the file, then `VCRD_CONFIG`, then the default location; `--no-config`
/// reads none. Of `--config` and `--no-config`, the later decides.
#[test]
fn config_names_the_file_and_no_config_reads_none() {
    let default = config_home("named", "", Some("format = \"plain\"\n"));
    let variable = config_file("named-variable.toml", "format = \"json\"\n");
    let flag = config_file("named-flag.toml", "verbosity = 0\n");
    let flag = flag.to_str().unwrap();
    for (args, env, expected) in [
        (&[][..], false, "plain"),
        (&[][..], true, "json"),
        (&["--config", flag][..], false, "nothing"),
        (&["--config", flag][..], true, "nothing"),
        (&["--no-config"][..], false, "text"),
        (&["--no-config"][..], true, "text"),
        (&["--config", flag, "--no-config"][..], true, "text"),
        (&["--no-config", "--config", flag][..], true, "nothing"),
    ] {
        let mut command = vcrd();
        command
            .args(["inspect", EXAMPLE, "--now", NOW])
            .args(args)
            .env("XDG_CONFIG_HOME", &default);
        if env {
            command.env("VCRD_CONFIG", &variable);
        }
        assert_eq!(
            shape(&command.output().unwrap()),
            expected,
            "{args:?}, VCRD_CONFIG set: {env}"
        );
    }
}

/// A variable with a value its setting cannot take is a caller error naming the setting.
/// The error is in `text`, since a `--format` flag would replace the variable's value
/// before it is read: see `a_bad_value_a_flag_replaces_is_no_error`.
#[test]
fn a_variable_with_a_bad_value_is_a_caller_error() {
    for (variable, value) in [
        ("VCRD_FORMAT", "yaml"),
        ("VCRD_VERBOSITY", "4"),
        ("VCRD_CLOCK_SKEW", "-1"),
        ("VCRD_UNSAFE", "3"),
        ("VCRD_ALLOW_EMBEDDED_KEY", "maybe"),
        ("VCRD_ALLOW_KEY_OVERRIDE", "maybe"),
        ("VCRD_KEY_SET_CHECKS", "loose"),
        ("VCRD_LIMITS__MAX_INPUT_BYTES", "-1"),
        ("VCRD_LIMITS__MAX_EXAMPLES", "ten"),
    ] {
        let output = vcrd()
            .args(["inspect", EXAMPLE, "--now", NOW])
            .env(variable, value)
            .output()
            .unwrap();
        let key = variable.trim_start_matches("VCRD_").replace("__", ".");
        caller_error(&output, &key.to_lowercase());
    }
}

/// A setting that counts takes a whole number in range and nothing else: not a float, which
/// the `config` crate would round, nor a boolean, which it would make 1 or 0, nor a string.
/// Each is a caller error naming the key, from a variable and from the file.
#[test]
fn a_count_takes_a_whole_number_and_nothing_else() {
    let variable = |key: &str| format!("VCRD_{}", key.replace('.', "__").to_uppercase());
    let file = |key: &str, value: &str| match key.split_once('.') {
        Some((table, key)) => format!("[{table}]\n{key} = {value}\n"),
        None => format!("{key} = {value}\n"),
    };
    let refused = |command: &mut assert_cmd::Command, key: &str| {
        let output = command.args(inspect_example()).output().unwrap();
        caller_error(&output, key);
    };
    for (key, value) in [
        ("limits.max_input_bytes", "-3.14"),
        ("limits.max_depth", "2.6"),
        ("limits.max_values", "true"),
        ("verbosity", "2.6"),
        ("unsafe", "true"),
        ("clock_skew", "1.5"),
    ] {
        refused(vcrd().env(variable(key), value), key);
        let path = config_file(&format!("not-whole-{key}.toml"), file(key, value));
        refused(vcrd().arg("--config").arg(&path), key);
    }
    // Spellings of a boolean that only a variable gives, and a string in the file.
    refused(vcrd().env("VCRD_UNSAFE", "yes"), "unsafe");
    let examples = "limits.max_examples";
    refused(vcrd().env(variable(examples), "on"), examples);
    let quoted = config_file("not-whole-quoted.toml", file("limits.max_depth", "\"64\""));
    refused(vcrd().arg("--config").arg(&quoted), "limits.max_depth");
}

/// The `config` crate merges the sources before it reads any value, so a bad value that a
/// flag replaces is never read, and is no error.
#[test]
fn a_bad_value_a_flag_replaces_is_no_error() {
    let file = config_file("replaced-bad-value.toml", "verbosity = \"two\"\n");
    vcrd()
        .args(["inspect", EXAMPLE, "--now", NOW, "--format", "json"])
        .args(["--verbosity", "1", "--config"])
        .arg(&file)
        .env("VCRD_FORMAT", "yaml")
        .assert()
        .code(0);
}

/// A caller error in `text`: exit 1, its code on stdout and a message containing
/// `contains` on stderr.
fn caller_error(output: &std::process::Output, contains: &str) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stdout}\n{stderr}");
    assert!(stdout.contains("config_invalid"), "{stdout}");
    assert!(stderr.contains(contains), "{contains}: {stderr}");
}

/// The `config` crate's spellings of a boolean: `1`, `yes` and `on` are true, as `true`
/// is, in any case.
#[test]
fn a_boolean_takes_the_config_crates_spellings() {
    for value in ["1", "yes", "On", "TRUE"] {
        let output = vcrd()
            .args([
                "verify",
                &fixture("embedded-jwk-https-issuer.jwt"),
                "--now",
                NOW,
            ])
            .env("VCRD_ALLOW_EMBEDDED_KEY", value)
            .output()
            .unwrap();
        assert_eq!(passed(&output), 1, "{value}");
    }
}

/// An empty variable is an unset one.
#[test]
fn an_empty_variable_is_unset() {
    let output = vcrd()
        .args(["inspect", EXAMPLE, "--now", NOW])
        .env("VCRD_FORMAT", "")
        .env("VCRD_VERBOSITY", "")
        .env("VCRD_CONFIG", "")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(shape(&output), "text");
}

/// A key in the file that is no setting is a caller error naming it, as an unknown flag
/// is: a misspelling, a `--no-` flag's name, which only the command line takes, a key
/// that a variable of the same name would replace, a limit outside `[limits]`, or one of
/// core's limits that no code reads yet.
#[test]
fn an_unknown_key_in_the_file_is_a_caller_error() {
    for (key, contents) in [
        ("algoritms", "algoritms = [\"ES256\"]\n"),
        ("limits.max_bites", "[limits]\nmax_bites = 10\n"),
        ("max_depth", "max_depth = 10\n"),
        ("limits.max_contained", "[limits]\nmax_contained = 10\n"),
        (
            "no_allow_embedded_key",
            "allow_embedded_key = true\nno_allow_embedded_key = true\n",
        ),
        (
            "no_allow_key_override",
            "allow_key_override = true\nno_allow_key_override = true\n",
        ),
        ("config", "config = \"other.toml\"\n"),
    ] {
        let path = config_file(&format!("unknown-{key}.toml"), contents);
        let output = vcrd()
            .args(["verify", EXAMPLE, "--now", NOW])
            .env("VCRD_CONFIG", &path)
            .output()
            .unwrap();
        caller_error(&output, &format!("`{key}`"));
        caller_error(&output, path.to_str().unwrap());
    }
    // `limits` itself must be a table.
    let path = config_file("limits-not-a-table.toml", "limits = 10\n");
    let output = vcrd()
        .args(["verify", EXAMPLE, "--now", NOW, "--config"])
        .arg(&path)
        .output()
        .unwrap();
    caller_error(&output, "`limits`");
    caller_error(&output, "not a table");
}

/// docs/configuration.md's tables against vcrd. The keys of the settings and of the limits
/// are the ones the unknown-key error lists, and each row's variable is its key's. `--help`
/// names each setting's flag and variable, and says where the limits go and what their
/// variables start with. Each limit's default is core's. vcrd accepts each example file,
/// and reports each of its keys as set by the file.
#[test]
fn the_configuration_guide_agrees_with_vcrd() {
    let guide = guide();
    let settings = rows(&guide, SETTINGS_TABLE);
    let limits = rows(&guide, LIMITS_TABLE);

    let limit_keys = limits.iter().map(|row| format!("limits.{}", row[0]));
    let mut documented: Vec<String> = settings.iter().map(|row| row[2].to_owned()).collect();
    documented.extend(limit_keys);
    documented.sort_unstable();
    assert_eq!(documented, accepted_keys());

    let help = vcrd().arg("--help").output().unwrap();
    let help = String::from_utf8(help.stdout).unwrap();
    for row in &settings {
        assert_eq!(row[1], format!("VCRD_{}", row[2].to_uppercase()));
        assert!(help.contains(row[0]) && help.contains(row[1]), "{row:?}");
    }
    let limits_help = help.contains("[limits]") && help.contains("VCRD_LIMITS__");
    assert!(limits_help, "{help}");

    let defaults = vcrd_core::Limits::default();
    for row in &limits {
        assert_eq!(row[1], format!("VCRD_LIMITS__{}", row[0].to_uppercase()));
        let default = match row[0] {
            "max_input_bytes" => defaults.max_input_bytes,
            "max_depth" => defaults.max_depth,
            "max_values" => defaults.max_values,
            "max_path_bytes" => defaults.max_path_bytes,
            "max_examples" => defaults.max_examples,
            "max_key_set_bytes" => defaults.max_key_set_bytes,
            "max_rsa_modulus_bits" => defaults.max_rsa_modulus_bits,
            other => panic!("no limit {other}"),
        };
        let documented = row[3].split(' ').next().unwrap();
        assert_eq!(documented, default.to_string(), "{row:?}");
    }

    // The example files. One that asks for no output format gets JSON from the flag, which
    // would otherwise replace the file's.
    for (i, example) in guide.split("```toml\n").skip(1).enumerate() {
        let example = example.split("```").next().unwrap();
        let mut command = vcrd();
        command.args(["verify", EXAMPLE, "--now", NOW]);
        if !example.lines().any(|line| line.starts_with("format = ")) {
            command.args(["--format", "json"]);
        }
        let output = command
            .arg("--config")
            .arg(config_file(&format!("guide-example-{i}.toml"), example))
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(0), "{example}");
        let out: Json = serde_json::from_slice(&output.stdout).unwrap();
        let reported: Vec<String> = out["configuration"]["values"]
            .as_object()
            .unwrap()
            .iter()
            .filter(|(_, value)| value["source"] == "file")
            .map(|(key, _)| key.clone())
            .collect();
        let mut keys: Vec<String> = written(example).into_iter().map(|(key, _)| key).collect();
        keys.sort_unstable();
        assert_eq!(reported, keys, "{example}");
    }
}

/// docs/configuration.md's file of every setting: each key vcrd reads, at the default the
/// guide's tables give, and commented out, so that it sets nothing. Uncommented, it changes
/// no result.
#[test]
fn the_sample_file_has_every_key_at_its_default() {
    const HEADING: &str = "### Every setting, at its default";
    let guide = guide();
    let (_, sample) = guide.split_once(HEADING).unwrap();
    let sample = sample.split("```toml\n").nth(1).unwrap();
    let sample = sample.split("```").next().unwrap();
    assert_eq!(written(sample), [], "{sample}");
    // Each line that sets a key, uncommented.
    let uncommented: String = sample
        .lines()
        .map(|line| match line.strip_prefix("# ") {
            Some(setting) if setting.contains(" = ") => format!("{setting}\n"),
            _ => format!("{line}\n"),
        })
        .collect();

    let given = written(&uncommented);
    let mut keys: Vec<&str> = given.iter().map(|(key, _)| key.as_str()).collect();
    keys.sort_unstable();
    assert_eq!(keys, accepted_keys());

    let settings = rows(&guide, SETTINGS_TABLE);
    let limits = rows(&guide, LIMITS_TABLE);
    let setting_defaults = settings.iter().map(|row| (row[2].to_owned(), row[4]));
    let limit_defaults = limits.iter().map(|row| {
        let default = row[3].split(' ').next().unwrap();
        (format!("limits.{}", row[0]), default)
    });
    let defaults: std::collections::BTreeMap<String, &str> =
        setting_defaults.chain(limit_defaults).collect();
    for (key, value) in &given {
        let value = value.trim_matches(['"', '[', ']']);
        assert_eq!(Some(&value), defaults.get(key), "{key}");
    }

    let file = config_file("sample-uncommented.toml", &uncommented);
    for args in [inspect_example(), with_key_set("alg-rs256")] {
        let run = |config: &[&std::ffi::OsStr]| {
            let mut command = vcrd();
            command.args(&args).args(["--format", "json"]).args(config);
            command.output().unwrap()
        };
        let with = run(&["--config".as_ref(), file.as_os_str()]);
        let without = run(&["--no-config".as_ref()]);
        assert_eq!(with.status.code(), without.status.code(), "{args:?}");
        assert_eq!(
            without_configuration(&with.stdout),
            without_configuration(&without.stdout),
            "{args:?}"
        );
    }
}

/// A `VCRD_` variable that does not correspond to a setting is ignored: the environment is
/// shared.
#[test]
fn an_unknown_variable_is_ignored() {
    vcrd()
        .args(["verify", EXAMPLE, "--now", NOW])
        .env("VCRD_NO_SUCH_SETTING", "1")
        .assert()
        .code(0);
}

/// A file vcrd cannot use is a caller error. Not TOML, it is one even when flags give
/// every setting it holds.
#[test]
fn a_file_vcrd_cannot_use_is_a_caller_error() {
    for (name, contents, contains) in [
        ("not-toml", &b"format =\n"[..], "line 1, column"),
        ("wrong-type", b"verbosity = \"two\"\n", "verbosity"),
        ("out-of-range", b"# comment\n\nverbosity = 4\n", "verbosity"),
        ("bad-name", b"format = \"yaml\"\n", "yaml"),
        (
            "algorithms-string",
            b"algorithms = \"ES256\"\n",
            "algorithms",
        ),
        // Not UTF-8: the `config` crate replaces the byte, and the format is unknown.
        ("not-utf-8", b"format = \"\xff\"\n", "\u{fffd}"),
    ] {
        let path = config_file(&format!("unusable-{name}.toml"), contents);
        let output = vcrd()
            .args(["inspect", EXAMPLE, "--now", NOW, "--config"])
            .arg(&path)
            .output()
            .unwrap();
        caller_error(&output, contains);
    }
    let not_toml = config_file("unusable-not-toml-under-flags.toml", "format =\n");
    let out = json(
        vcrd()
            .args([
                "inspect",
                EXAMPLE,
                "--now",
                NOW,
                "--verbosity",
                "1",
                "--config",
            ])
            .arg(&not_toml),
        1,
    );
    assert_eq!(out["error"]["code"], "config_invalid", "{out}");
}

/// A named file that is missing, or is not a file, cannot be read; nor can a directory at
/// the default location.
#[test]
fn a_file_vcrd_cannot_read_is_a_caller_error() {
    let missing = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("no-such-config.toml");
    let directory = config_home("directory", "", None);
    let at_default = config_home("directory-at-default", "", None);
    std::fs::create_dir_all(at_default.join("vcrd").join("config.toml")).unwrap();
    let inspect = || {
        let mut command = vcrd();
        command.args(["inspect", EXAMPLE, "--now", NOW]);
        command
    };
    let unreadable = |command: &mut assert_cmd::Command, path: &Path| {
        let out = json(command, 1);
        assert_eq!(out["error"]["code"], "config_invalid", "{out}");
        let message = out["error"]["message"].as_str().unwrap();
        assert!(message.contains(&path.display().to_string()), "{message}");
    };
    unreadable(inspect().arg("--config").arg(&missing), &missing);
    unreadable(inspect().env("VCRD_CONFIG", &missing), &missing);
    unreadable(inspect().arg("--config").arg(&directory), &directory);
    unreadable(
        inspect().env("XDG_CONFIG_HOME", &at_default),
        &at_default.join("vcrd").join("config.toml"),
    );
}

/// In a `#[cfg(test)]` module so that the workspace's panic lints exempt it, as they do
/// test functions (docs/reviews/milestone-0.md, gap 1).
#[cfg(test)]
mod helpers {
    use std::path::PathBuf;
    use std::process::Output;
    use std::sync::OnceLock;

    use time::format_description::well_known::Rfc3339;
    use time::{Duration, OffsetDateTime};

    use crate::support::{EXAMPLE, NOW, config_file, fixture, json, vcrd};

    /// One value of a setting, as each source spells it.
    #[derive(Debug)]
    pub struct Value {
        pub flag: &'static [&'static str],
        pub env: &'static str,
        pub toml: &'static str,
    }

    /// A setting, two of its values whose effects differ, and how a run shows which of
    /// the two took effect.
    pub struct Setting {
        /// The flag's name without `--`, or for a limit `limits.` and its key. The variable
        /// is `VCRD_` and the name in upper snake case, with `__` for the dot, and the file's
        /// key is the name in snake case, under `[limits]` for a limit.
        pub key: &'static str,
        pub values: [Value; 2],
        /// The value whose effect the built-in default has.
        pub default: usize,
        /// The command line, without the setting.
        pub args: fn() -> Vec<String>,
        /// The value whose effect the run shows.
        pub effect: fn(&Output) -> usize,
    }

    impl Setting {
        fn variable(&self) -> String {
            let name = self.key.replace('.', "__").replace('-', "_");
            format!("VCRD_{}", name.to_uppercase())
        }

        /// The file that gives the setting this value.
        fn file(&self, toml: &str) -> String {
            let key = self.key.replace('-', "_");
            match key.split_once('.') {
                Some((table, key)) => format!("[{table}]\n{key} = {toml}\n"),
                None => format!("{key} = {toml}\n"),
            }
        }

        /// The sources that can give it: a limit has no flag.
        fn sources(&self) -> Vec<Source> {
            let flagless = self.values.iter().all(|value| value.flag.is_empty());
            let sources = SOURCES.into_iter();
            sources
                .filter(|source| !(flagless && matches!(source, Source::Flag)))
                .collect()
        }
    }

    /// A limit, `limits.` and its key, from the environment or the file alone: `low` stops
    /// the run, and `high`, like the default, does not.
    pub fn limit(
        key: &'static str,
        low: &'static str,
        high: &'static str,
        args: fn() -> Vec<String>,
    ) -> Setting {
        let value = |given| Value {
            flag: &[],
            env: given,
            toml: given,
        };
        Setting {
            key,
            values: [value(low), value(high)],
            default: 1,
            args,
            effect: passed,
        }
    }

    /// The sources, highest precedence first.
    #[derive(Clone, Copy, Debug)]
    enum Source {
        Flag,
        Environment,
        File,
    }

    const SOURCES: [Source; 3] = [Source::Flag, Source::Environment, Source::File];

    /// Runs the setting from every combination of sources. With none, the default
    /// decides. Otherwise each combination runs twice: once with the winning source, the
    /// first in `SOURCES`, holding one value and every other source the other, and once
    /// with the values swapped, so that an effect of two outcomes still shows which
    /// source decided.
    pub fn check(setting: &Setting) {
        let mut disagreements = Vec::new();
        let sources = setting.sources();
        for mask in 0..1u32 << sources.len() {
            let present: Vec<Source> = sources
                .iter()
                .enumerate()
                .filter(|(i, _)| mask & (1 << i) != 0)
                .map(|(_, source)| *source)
                .collect();
            let runs: Vec<(Vec<(Source, usize)>, usize)> = if present.is_empty() {
                vec![(Vec::new(), setting.default)]
            } else {
                [0, 1]
                    .into_iter()
                    .map(|won| {
                        let given = present
                            .iter()
                            .enumerate()
                            .map(|(i, source)| (*source, if i == 0 { won } else { 1 - won }))
                            .collect();
                        (given, won)
                    })
                    .collect()
            };
            for (given, expected) in runs {
                let found = run(setting, &given);
                if found != expected {
                    disagreements.push(format!(
                        "{given:?}: expected the effect of {:?}, found that of {:?}",
                        setting.values[expected], setting.values[found]
                    ));
                }
            }
        }
        assert!(
            disagreements.is_empty(),
            "{}:\n{}",
            setting.key,
            disagreements.join("\n")
        );
    }

    fn run(setting: &Setting, given: &[(Source, usize)]) -> usize {
        let mut command = vcrd();
        command.args((setting.args)());
        for &(source, value) in given {
            let spelled = &setting.values[value];
            match source {
                Source::Flag => {
                    command.args(spelled.flag);
                }
                Source::Environment => {
                    command.env(setting.variable(), spelled.env);
                }
                Source::File => {
                    let path = config_file(
                        &format!("precedence-{}-{value}.toml", setting.key),
                        setting.file(spelled.toml),
                    );
                    command.arg("--config").arg(path);
                }
            }
        }
        (setting.effect)(&command.output().unwrap())
    }

    pub fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|arg| (*arg).to_owned()).collect()
    }

    /// docs/configuration.md.
    pub fn guide() -> String {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../docs/configuration.md");
        std::fs::read_to_string(path).unwrap()
    }

    /// The start of the header row of the guide's table of settings.
    pub const SETTINGS_TABLE: &str = "| Flag |";

    /// The start of the header row of the guide's table of limits.
    pub const LIMITS_TABLE: &str = "| Key in `[limits]` |";

    /// Each row of the guide's table whose header row starts with `header`, every row up to
    /// the end of the table, each cell as the text in its first backticks or, with none, the
    /// cell.
    pub fn rows<'a>(guide: &'a str, header: &str) -> Vec<Vec<&'a str>> {
        let mut lines = guide.lines().skip_while(|line| !line.starts_with(header));
        assert!(lines.next().is_some(), "no table headed {header}");
        assert!(lines.next().is_some_and(|line| line.starts_with("|---")));
        let rows = lines.take_while(|line| line.starts_with('|'));
        rows.map(|line| {
            let cells = line.trim_matches('|').split('|');
            cells
                .map(|cell| cell.split('`').nth(1).unwrap_or(cell.trim()))
                .collect()
        })
        .collect()
    }

    /// The keys the file may hold, as vcrd's error for a key it does not know lists them.
    pub fn accepted_keys() -> Vec<String> {
        let unknown = config_file("unknown-key.toml", "no_such_key = 1\n");
        let out = json(
            vcrd().args(["inspect", EXAMPLE, "--config"]).arg(&unknown),
            1,
        );
        let message = out["error"]["message"].as_str().unwrap();
        let (_, keys) = message.split_once("the keys are ").unwrap();
        keys.split(", ").map(str::to_owned).collect()
    }

    /// Each key a TOML file sets, a table's by its dotted key, with its value as written. A
    /// comment or a blank line sets none.
    pub fn written(toml: &str) -> Vec<(String, String)> {
        let mut table = String::new();
        let mut written = Vec::new();
        let lines = toml.lines();
        for line in lines.filter(|line| !line.is_empty() && !line.starts_with('#')) {
            match line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                Some(name) => table = format!("{name}."),
                None => {
                    let (key, value) = line.split_once(" = ").unwrap();
                    written.push((format!("{table}{key}"), value.to_owned()));
                }
            }
        }
        written
    }

    /// verify, with the fixture `{name}.jwt` and its key set, `{name}.jwks.json`.
    pub fn with_key_set(name: &str) -> Vec<String> {
        vec![
            "verify".to_owned(),
            fixture(&format!("{name}.jwt")),
            "--key-set".to_owned(),
            fixture(&format!("{name}.jwks.json")),
            "--now".to_owned(),
            NOW.to_owned(),
        ]
    }

    /// 1 when vcrd exited 0.
    pub fn passed(output: &Output) -> usize {
        usize::from(output.status.code() == Some(0))
    }

    /// A time thirty seconds after the example's `validUntil`, read from vcrd's own
    /// output: with no clock skew the example has expired, and with a skew of a minute it
    /// has not.
    pub fn after_valid_until() -> &'static str {
        static AFTER: OnceLock<String> = OnceLock::new();
        AFTER.get_or_init(|| {
            let out = json(vcrd().args(["inspect", EXAMPLE, "--now", NOW]), 0);
            let valid_until = out["credential"]["metadata"]
                .as_array()
                .unwrap()
                .iter()
                .find(|value| value["path"] == "validUntil")
                .unwrap()["value"]
                .as_str()
                .unwrap()
                .to_owned();
            let after =
                OffsetDateTime::parse(&valid_until, &Rfc3339).unwrap() + Duration::seconds(30);
            after.format(&Rfc3339).unwrap()
        })
    }

    /// A directory under `CARGO_TARGET_TMPDIR`, emptied, holding `vcrd/config.toml` under
    /// `relative` when `contents` is given.
    pub fn config_home(name: &str, relative: &str, contents: Option<&str>) -> PathBuf {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join("settings-homes")
            .join(name);
        if dir.exists() {
            std::fs::remove_dir_all(&dir).unwrap();
        }
        std::fs::create_dir_all(&dir).unwrap();
        if let Some(contents) = contents {
            let path = dir.join(relative).join("vcrd").join("config.toml");
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, contents).unwrap();
        }
        dir
    }
}
