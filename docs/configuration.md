# Configuring vcrd

A setting can be given on the command line, in an environment variable, or in a
configuration file, so that a CI job or an agent can run `vcrd` with no flags. The
precedence order is:

1. a command-line argument
2. an environment variable
3. the configuration file
4. the built-in default

## The settings

**Note:** `the_configuration_guide_agrees_with_vcrd`, in vcrd-cli/tests/settings.rs, reads
this table and the example file below.

| Flag | Variable | Key in the file | Value | Default |
|---|---|---|---|---|
| `--format` | `VCRD_FORMAT` | `format` | `text`, `plain` or `json` | `text` |
| `--verbosity` | `VCRD_VERBOSITY` | `verbosity` | 0 to 3 | 1 |
| `--clock-skew` | `VCRD_CLOCK_SKEW` | `clock_skew` | seconds | 0 |
| `--unsafe` | `VCRD_UNSAFE` | `unsafe` | 0 to 2 | 0 |
| `--allow-embedded-key`<br>`--no-allow-embedded-key` | `VCRD_ALLOW_EMBEDDED_KEY` | `allow_embedded_key` | `true` or `false` | `false` |
| `--allow-key-override`<br>`--no-allow-key-override` | `VCRD_ALLOW_KEY_OVERRIDE` | `allow_key_override` | `true` or `false` | `false` |
| `--key-set-checks` | `VCRD_KEY_SET_CHECKS` | `key_set_checks` | `strict` or `lenient` | `strict` |
| `--algorithms` | `VCRD_ALGORITHMS` | `algorithms` | JWS algorithms or `all` | `all` |

`vcrd --help` says what each setting does.

- *Lists.* `VCRD_ALGORITHMS` is comma-separated, as the flag is. In the file, `algorithms`
  is an array, even for one name: `["all"]`.
- *Booleans* are best written `true` or `false`. Other values may work, depending on the
  implementation of the config crate.
- *The `--no-` flags* turn off an opt-in that a variable or the file turns on. They are
  flags only: in the file, write `allow_embedded_key = false`.
- *An empty variable* is an unset one.
- *Flags only:* `--now`, since a clock fixed as a standing default would judge every
  validity period at that time; and, for now, `--key-set`. The configuration file is
  planned to support key sets by path (DEVELOPMENT-PLAN.md, milestone 3, slice 5).

## The configuration file

The file is TOML. vcrd reads one:

1. the one `--config` designates, or none with `--no-config`; if both are given, the later
   decides;
2. the one the variable `VCRD_CONFIG` designates;
3. on Linux and macOS, `$XDG_CONFIG_HOME/vcrd/config.toml`, or
   `$HOME/.config/vcrd/config.toml` when `XDG_CONFIG_HOME` is unset, empty or relative.

A file that `--config` or `VCRD_CONFIG` designates must exist. When the file name given is not a
file, vcrd also tries it with `.toml` added. The default file need not exist.

An example, for a job that reads JSON and accepts two algorithms:

```toml
format = "json"
clock_skew = 60
algorithms = ["Ed25519", "EdDSA"]
```

## Errors

A setting vcrd cannot use is a caller error: exit code 1, with `config_invalid` as the
error's code ([output.md](output.md), "Examples"). This covers a file that cannot be read
or is not TOML, and a value the setting does not take.

An unknown key in the file is such an error too, as an unknown flag is. Ignoring a
misspelled `algorithms`, say, would leave every algorithm accepted.

An unknown variable whose name starts with `VCRD_` is ignored, since a script may have
variables of its own. Check the spelling of the ones you mean for vcrd: a misspelled one
has no effect.

Two cases to know about:

- A value that a flag or a variable replaces is not checked, so a bad value in the file
  can go unnoticed until the flag is dropped.
- An error in the command line or the settings is itself printed as the command line's
  `--format` and `--verbosity` ask, not as a variable or the file does: in `text` unless
  `--format` is given.

## Seeing what was used

Every JSON result has the configuration it ran under, in
[`configuration`](output.md#configuration): the file read, and each value that was given,
with its source. `text` and `plain` show the same at `--verbosity 3`. From `--verbosity 2`,
vcrd also prints the file on standard error, or says where it found none.

**Every variable whose name starts with `VCRD_` is shown there with its value**, the ones
vcrd does not know included. Do not keep a secret in one.

`unsafe`, `allow_embedded_key` and `allow_key_override` relax what vcrd otherwise
protects. When a variable or the file turns one on, a warning says so, on standard error
and in the result, so that a setting made elsewhere does not go unseen.
