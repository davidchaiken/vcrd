# Configuring vcrd

A setting can be given on the command line, in an environment variable, or in a
configuration file, so that a CI job or an agent can run `vcrd` with no flags. The
precedence order is:

1. a command-line argument
2. an environment variable
3. the configuration file
4. the built-in default

The limits on the input have no flag, and are best set in the file: see "Limits".

## The settings

A setting that corresponds to a command-line option is a key at the top of the file,
with the options's name in lower_snake_case. The corresponding environment variable is `VCRD_`
and then the option in UPPER_SNAKE_CASE. A group of settings with no corresponding flag, such
as the limits, is a table in the file. Each of these environment variables has two
underscores between the table's name and the key. For examples, see below.

**Note:** `the_configuration_guide_agrees_with_vcrd`, in vcrd-cli/tests/settings.rs, reads
this table and the example files below; `the_sample_file_has_every_key_at_its_default`
reads its Default column.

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

## Limits

vcrd refuses an input over one of its limits before it does the work the limit bounds, and
the finding names the limit ([findings.md](findings.md), `parse.input_too_large` and the
entries after it). The defaults suit ordinary credentials and key sets. They are
provisional, until they are measured on real credentials (DEVELOPMENT-PLAN.md, milestone 3).

**Set limits in the configuration file**, in its `[limits]` table, where a misspelled key
is an error:

```toml
[limits]
max_input_bytes = 1048576
max_key_set_bytes = 1048576
```

**Note:** `the_configuration_guide_agrees_with_vcrd`, in vcrd-cli/tests/settings.rs, reads
this table and the example above; `the_sample_file_has_every_key_at_its_default` reads its
Default column.

| Key in `[limits]` | Variable | What it limits | Default |
|---|---|---|---|
| `max_input_bytes` | `VCRD_LIMITS__MAX_INPUT_BYTES` | the credential's size, in bytes | 262144 (256 KiB) |
| `max_depth` | `VCRD_LIMITS__MAX_DEPTH` | how deep arrays and objects nest, in each JSON document; at most 127, the deepest vcrd's parser reads | 32 |
| `max_values` | `VCRD_LIMITS__MAX_VALUES` | the values of the header, and of the payload, each: scalars, and empty arrays and objects | 512 |
| `max_path_bytes` | `VCRD_LIMITS__MAX_PATH_BYTES` | the path to a value, as the result writes it, in bytes | 512 |
| `max_examples` | `VCRD_LIMITS__MAX_EXAMPLES` | the examples a finding lists of a problem that occurs many times, beside how many there were | 10 |
| `max_key_set_bytes` | `VCRD_LIMITS__MAX_KEY_SET_BYTES` | the key set's size, in bytes | 65536 (64 KiB) |
| `max_rsa_modulus_bits` | `VCRD_LIMITS__MAX_RSA_MODULUS_BITS` | an RSA key's modulus, in bits | 4096 |

Any whole number is taken, higher or lower than the default, with no warning: the result's
`configuration` shows each limit that was set, and where ("Seeing what was used").

**Avoid setting a limit with a shell environment variable**, unless it must change for
one run only (or you are an AI agent). Its name is `VCRD_LIMITS__` and the key in upper case,
with *two* underscores after `LIMITS`. With one, as in `VCRD_LIMITS_MAX_DEPTH`, vcrd ignores
the variable without a warning, as it ignores any `VCRD_` variable it does not know.
If you do use one, check `configuration` in the result at `verbosity=3`: a limit vcrd read
is listed as `limits.max_depth`, and the misspelled variable under `ignored`, as
`VCRD_LIMITS_MAX_DEPTH`.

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

### Every setting, at its default

A file to start from: every key vcrd reads, each at its default, and commented out, so
that the file as it stands changes nothing. Uncomment only the lines you change. A line
uncommented at its default keeps that value when a later version of vcrd changes the
default, and the limits' defaults are provisional ("Limits").

**Note:** `the_sample_file_has_every_key_at_its_default`, in vcrd-cli/tests/settings.rs,
reads this file and the tables above.

```toml
# format = "text"
# verbosity = 1
# clock_skew = 0
# unsafe = 0
# allow_embedded_key = false
# allow_key_override = false
# key_set_checks = "strict"
# algorithms = ["all"]

[limits]
# max_input_bytes = 262144
# max_depth = 32
# max_values = 512
# max_path_bytes = 512
# max_examples = 10
# max_key_set_bytes = 65536
# max_rsa_modulus_bits = 4096
```

## Errors

A setting vcrd cannot use is a caller error: exit code 1, with `config_invalid` as the
error's code ([output.md](output.md), "Examples"). This covers a file that cannot be read
or is not TOML, and a value the setting does not take. A setting that counts, `verbosity`,
`clock_skew`, `unsafe` and each limit, takes a whole number and nothing else: `2.6`,
`-3.14`, `true`, `yes` and, in the file, `"64"` are errors, not rounded or read as 1.

An unknown key in the file is such an error too, as an unknown flag is. Ignoring a
misspelled `algorithms`, say, would leave every algorithm accepted.

An unknown variable whose name starts with `VCRD_` is ignored, since a script may have
variables of its own. Check the spelling of the ones you mean for vcrd: a misspelled one
has no effect. A limit's variable is the easiest to misspell ("Limits").

Two cases to know about:

- A value that a flag or a variable replaces is not checked, so a bad value in the file
  can go unnoticed until the flag is dropped.
- An error in the command line or the settings is itself printed as the command line's
  `--format` and `--verbosity` ask, not as a variable or the file does: in `text` unless
  `--format` is given.

## Seeing what was used

Every JSON result has the configuration it ran under, in
[`configuration`](output.md#configuration): the file read, and each value that was given,
with its source, a limit by its dotted key, such as `limits.max_depth`. `text` and `plain`
show the same at `--verbosity 3`. From `--verbosity 2`, vcrd also prints the
configuration file path on standard error, or the path where it didn't find a file.

A `VCRD_` variable vcrd does not know is listed there under `ignored` and its value is
masked: it may be another program's secret. Only `--unsafe=2`, which unmasks cryptographic
secrets, shows the value. The value of a variable vcrd does know is always shown, since none
of vcrd's settings is secret.

`unsafe`, `allow_embedded_key` and `allow_key_override` relax what vcrd otherwise
protects. When a variable or the file turns one on, a warning says so, on standard error
and in the result, so that a setting made elsewhere does not go unseen.
