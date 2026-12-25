//! Settings from the command line, the environment and the configuration file, under
//! REQUIREMENTS §8's precedence: the flag, then the environment variable, then the file,
//! then the built-in default. The environment and the file are read by the `config`
//! crate, whose behaviour these tests take as it is, such as its spellings of booleans
//! and its error messages; vcrd itself rejects a key in the file that is no setting.

#[cfg(test)]
mod support;

use std::path::{Path, PathBuf};

use helpers::{
    Setting, Value, after_valid_until, check, config_home, passed, strings, with_key_set,
};
use serde_json::Value as Json;
use support::{EXAMPLE, NOW, config_file, fixture, json, shape, vcrd};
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
    ] {
        let output = vcrd()
            .args(["inspect", EXAMPLE, "--now", NOW])
            .env(variable, value)
            .output()
            .unwrap();
        caller_error(
            &output,
            &variable.trim_start_matches("VCRD_").to_lowercase(),
        );
    }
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
/// is: a misspelling, a `--no-` flag's name, which only the command line takes, or a key
/// that a variable of the same name would replace.
#[test]
fn an_unknown_key_in_the_file_is_a_caller_error() {
    for (key, contents) in [
        ("algoritms", "algoritms = [\"ES256\"]\n"),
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
}

/// docs/configuration.md's table of settings against vcrd: its keys are the ones the
/// unknown-key error lists, each row's variable is its key's, and `--help` names each
/// row's flag and variable. vcrd accepts its example file and uses each of its keys.
#[test]
fn the_configuration_guide_agrees_with_vcrd() {
    let guide = concat!(env!("CARGO_MANIFEST_DIR"), "/../docs/configuration.md");
    let guide = std::fs::read_to_string(guide).unwrap();
    // The text in backticks that starts each of a row's first three cells.
    let rows: Vec<Vec<&str>> = guide
        .lines()
        .filter(|line| line.starts_with("| `--"))
        .map(|line| {
            line.split('|')
                .skip(1)
                .take(3)
                .map(|cell| cell.split('`').nth(1).unwrap())
                .collect()
        })
        .collect();

    let unknown = config_file("guide-unknown.toml", "no_such_key = 1\n");
    let out = json(
        vcrd().args(["inspect", EXAMPLE, "--config"]).arg(&unknown),
        1,
    );
    let message = out["error"]["message"].as_str().unwrap();
    let accepted: Vec<&str> = message
        .split_once("the keys are ")
        .unwrap()
        .1
        .split(", ")
        .collect();
    let mut documented: Vec<&str> = rows.iter().map(|row| row[2]).collect();
    documented.sort_unstable();
    assert_eq!(documented, accepted);

    let help = vcrd().arg("--help").output().unwrap();
    let help = String::from_utf8(help.stdout).unwrap();
    for row in &rows {
        assert_eq!(row[1], format!("VCRD_{}", row[2].to_uppercase()));
        assert!(help.contains(row[0]) && help.contains(row[1]), "{row:?}");
    }

    // The example file: vcrd accepts it, and reports each of its keys as set by the file.
    // It asks for JSON itself, so no flag does.
    let example = guide.split("```toml\n").nth(1).unwrap();
    let example = example.split("```").next().unwrap();
    let output = vcrd()
        .args(["verify", EXAMPLE, "--now", NOW, "--config"])
        .arg(config_file("guide-example.toml", example))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    let out: Json = serde_json::from_slice(&output.stdout).unwrap();
    let reported: Vec<&String> = out["configuration"]["values"]
        .as_object()
        .unwrap()
        .iter()
        .filter(|(_, value)| value["source"] == "file")
        .map(|(key, _)| key)
        .collect();
    let mut written: Vec<&str> = example
        .lines()
        .map(|line| line.split(" = ").next().unwrap())
        .collect();
    written.sort_unstable();
    assert_eq!(reported, written);
}

/// A `VCRD_` variable that names no setting is ignored: the environment is shared.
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
        /// The flag's name without `--`. The variable is `VCRD_` and the name in upper
        /// snake case, and the file's key is the name in snake case.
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
            format!("VCRD_{}", self.key.replace('-', "_").to_uppercase())
        }

        fn file_key(&self) -> String {
            self.key.replace('-', "_")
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
        for mask in 0..1u32 << SOURCES.len() {
            let present: Vec<Source> = SOURCES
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
                        format!("{} = {}\n", setting.file_key(), spelled.toml),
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
