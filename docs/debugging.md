# Debugging vcrd

How to step through vcrd in a debugger, with a configuration known to work, and how to
check its work without one. REQUIREMENTS §6 asks for such a configuration, and counts a
procedure as documented only once it has been run end to end. This guide covers macOS,
with Visual Studio Code (VS Code) and the CodeLLDB extension. For readers who know lldb,
it also shows how to run CodeLLDB's lldb from the command line, on macOS and on Linux in
an Ubuntu container ([From the command line](#from-the-command-line)).

**Note: This guide is read by `vcrd-cli/tests/debugging.rs`: the functions in the tables
of where to break, every path it names, its quotations of the scripts in
`scripts/debugging/`, and each version of CodeLLDB it gives, which must be the one in its
table of what is known to work, as the one in `docker/debugging/Dockerfile` must. The same
test reads `.vscode/launch.json`, which must offer every example and fixture, in its input
picker or in a configuration of its own, and checks it against the configuration named
before each table of where to break, whose rows give each input as VS Code offers it for
selection. Changes to this documentation will likely cause code tests to fail, which will
need to be fixed with test scode updates.**

## Known to work

### VS Code on macOS

| Component | Version | Shown by |
|---|---|---|
| macOS | 27.3, arm64 | `sw_vers` and `uname -m` |
| VS Code | 1.151.1 | `code --version` |
| CodeLLDB | 1.12.3 | the Extensions view |
| CodeLLDB's lldb | 22.1.8 | `version` in the Debug Console: `lldb version 22.1.8-codelldb` |
| Rust | 1.101.0, the toolchain `rust-toolchain.toml` pins | `rustc --version` in the repository |

Last run end-to-end on 2027-01-01.

### The command line

| Component | macOS | Linux | Shown by |
|---|---|---|---|
| System | macOS 27.3, arm64 | Ubuntu 26.04.1 LTS, aarch64, in a container | `sw_vers`, or `grep PRETTY_NAME /etc/os-release`; `uname -m` |
| Containers | | Docker Desktop 4.103.0 (249122), with Docker Engine 29.10.2 | Docker Desktop's About window; `docker version --format '{{.Server.Version}}'` |
| lldb | CodeLLDB 1.12.3's, `22.1.8-codelldb` | the same, from CodeLLDB 1.12.3's Linux package | `version` at lldb's prompt |
| lldb's Python | 3.12.7, CodeLLDB's own | 3.12.7, CodeLLDB's own | `script import sys; print(sys.version)` at lldb's prompt |
| Rust | 1.101.0 | 1.101.0 | `rustc --version` in the repository |

The first session from the command line was last run on 2027-01-01, on macOS and on Linux,
in the image `docker/debugging/Dockerfile` builds.

## Setup

1. Install the CodeLLDB extension (`vadimcn.vscode-lldb`). Rust ships data formatters
   for lldb, which display its types, but no lldb to run them:

   ```bash
   ls "$(rustc --print sysroot)/lib/rustlib/etc"
   ```

   lists `lldb_lookup.py` and `lldb_providers.py`. CodeLLDB brings its own lldb, which
   loads them. Its lldb matters: with these formatters, Xcode's lldb shows some enums
   that carry data as a variant they do not hold, where CodeLLDB's shows them correctly
   ([From the command line](#from-the-command-line)).
2. Open the repository's root folder. VS Code reads `.vscode/launch.json` from the
   folder it opened.
3. Build nothing by hand, and debug no `--release` build. The `dev` profile's defaults,
   which `Cargo.toml` leaves unchanged, keep full debugging information.

## The launch configurations

`.vscode/launch.json` holds nine, in the Run and Debug view:

- **vcrd: pick an input** asks for a subcommand, `verify` or `inspect`, and an input
  from `examples/` or `fixtures/`; type to filter the list. It passes
  `--now 2026-10-01T00:00:00Z`, the clock the tests use (`NOW` in
  `vcrd-cli/tests/support/mod.rs`), so that an input gives the result its tests expect.
  The list leaves out the credentials with key sets beside them, since it cannot pass
  `--key-set`; the configurations below that pass `--key-set` run them. The set of inputs should be correct, because the
  test `vcrd-cli/tests/debugging.rs` fails when a file in either directory is in no
  configuration.
- **vcrd: allow-embedded-key**, **vcrd: allow-key-override** and **vcrd: key-set** each
  run one of the committed inputs that show the key and proof rules at work, with the
  options it is meant to be run with and the tests' clock:
  - `verify fixtures/embedded-jwk-https-issuer.jwt --allow-embedded-key`: the embedded
    key decides. Without the option, the same input under **vcrd: pick an input** shows
    the embedded key refused.
  - `verify fixtures/caller-key-unlike-issuer.jwt --key-set
    fixtures/caller-key-unlike-issuer.jwks.json --allow-key-override`: the
    caller-supplied key, unlike the issuer key, decides. Without the option, the caller's
    policy refuses it.
  - `verify fixtures/key-set-kid.jwt --key-set fixtures/key-set-kid.jwks.json`: of three
    members, the one whose key signed gives the caller-supplied key.
- **vcrd: key-set-checks** asks for `--key-set-checks`, `strict` or `lenient`, and runs
  `verify fixtures/key-set-kid-not-header-kid.jwt --key-set
  fixtures/key-set-kid-not-header-kid.jwks.json` with it. The one member names its key
  by another `kid` than the header's: strict checks make it ineligible, and lenient ones
  let it decide.
- **vcrd: different-keys-correct** runs `verify fixtures/different-keys-correct.jwt
  --key-set fixtures/different-keys-correct.jwks.json`. Two members hold different keys
  that both verify the one ES256 signature, and success is impossible whatever the
  opt-ins.
- **vcrd: alg-rs256** runs `verify fixtures/alg-rs256.jwt --key-set
  fixtures/alg-rs256.jwks.json`. The one member holds an RSA key, which decides, and
  the RS256 signature's proof is correct.
- **vcrd: hmac** asks for an HMAC example, `alg-hs256`, `alg-hs384`, `alg-hs512` or
  `weak-key-hs256`, and runs `verify fixtures/NAME.jwt --key-set fixtures/NAME.jwks.json`
  with it. The one member holds an `oct` key. In the first three it decides, and the MAC's
  proof is correct; `weak-key-hs256`'s key, 128 bits, is too short for HS256, and no proof
  is made.
- **vcrd: file in editor (current time)** runs the subcommand on the file in the active
  editor tab, with the system clock. Use it for a credential from outside the
  repository.

All of them pass `--no-config`, so that a configuration file of your own
(`docs/configuration.md`) does not change what a session shows; a `VCRD_` variable
still would. All of them build `vcrd` before each session, through their `cargo` member,
so that a session never debugs a stale binary. All of them set `"sourceLanguages": ["rust"]`, which
has CodeLLDB load Rust's formatters. If you write your own configuration, it's best to
keep both of these settings.

## A first session

1. Open `vcrd-cli/src/exit.rs`, and set a breakpoint on the first line of `exit_code`:
   `let mut vcrd = false;`.
2. Start **vcrd: pick an input**, and choose `verify` and `examples/ed25519.jwt`.
3. In the Debug Console, find the line that begins `Loading Rust formatters from`. Its
   path should begin with what `rustc --print sysroot` prints in the repository: the
   pinned toolchain. Without that line the formatters did not load, and Rust values do
   not display as their types. The console also prints:

   ```
   warning: This version of LLDB has no plugin for the language "rust". Inspection of frame variables will be limited.
   ```

   That is expected. lldb has no language plugin for Rust, which is also why it cannot
   evaluate Rust expressions ([What the debugger shows](#what-the-debugger-shows)); the
   formatters are what display Rust values.
4. When the session breaks, print the report one phase at a time. The Debug Console reads
   lldb commands; its first line is `Console is in 'commands' mode, prefix expressions
   with '?'.`

   ```
   print report->parse
   print report->inspect
   print report->verify
   print report->contained
   ```

   `parse`, `inspect` and `verify` each print `Passed`, with their `output` and
   `findings` below, and `contained` prints `size=0`. `verify` has one finding:

   ```
   (vcrd_core::report::PhaseOutcome<vcrd_core::report::VerifyOutput>) Passed{output:{proofs:size=1}, findings:size=1} {
     output = {proofs:size=1}
     findings = size=1 {
       [0] = {code:"verify.algorithm_deprecated", phase:Verify, attribution:Input, severity:Info, detail:AlgorithmDeprecated{declared:"EdDSA", replacement:Some("Ed25519")}, occurrences:None}
     }
   }
   ```

   The same input's phases, from the command line, agree:

   ```bash
   cargo run -q -p vcrd-cli -- verify examples/ed25519.jwt --now 2026-10-01T00:00:00Z --format json | jq -c .phases
   ```

   ```
   {"parse":{"outcome":"passed","findings":[]},"inspect":{"outcome":"passed","findings":[]},"verify":{"outcome":"passed","findings":["verify.algorithm_deprecated"]}}
   ```

5. Continue. The session ends with exit code 0.

## Where to break

The tables below follow the phases in the order vcrd runs them. The result says which to
start from: its `status` (`parse_failed`, `inspect_failed` or `verify_failed`), its exit
code (2, 3 or 4), or the prefix of a finding's code (`parse.`, `inspect.` or `verify.`).

The line before each table names the launch configuration to start. Each row names an
input that reaches the function, and what to look at there, in the Variables view or
with `print`:

- **At the breakpoint**, the function's parameters are in view.
- **Step Over** (F10) runs the function a line at a time, and its locals appear as each
  is assigned.
- **Step Out** (Shift+F11) finishes the function and breaks in its caller, whose locals
  are then in view.

`vcrd-cli/tests/debugging.rs` fails when a function in these tables is not in its file,
or when a table's configuration does not offer a row's input.

### The run as a whole

Run each row with **vcrd: pick an input**, choosing `verify` and the row's input.

| To see | Input | Break in | Look at | File |
|---|---|---|---|---|
| The clock skew, limits and masking in use | `examples/ed25519.jwt` | `verify` | At the breakpoint: `*ctx` | `vcrd-core/src/lib.rs` |
| The phases, in order, and that a failed inspect does not stop verify (REQUIREMENTS §4) | `fixtures/validity-reversed.jwt` | `run` | Step Over: `parse`, then `inspect` and `verify` | `vcrd-core/src/runner.rs` |
| Why verify was not reached: with no key material, verify is impossible | `fixtures/issuer-missing.jwt` | `blocked_by_inspect` | Step Out, then Step Over: `blocked`, in `run` | `vcrd-core/src/runner.rs` |
| The exit code and `status` | `examples/ed25519.jwt` | `exit_code` | At the breakpoint: `*report`, as in [A first session](#a-first-session). Step Out, then Step Over: `exit_code` and `status` | `vcrd-cli/src/exit.rs` |

### Parse and inspect

Run each row with **vcrd: pick an input**, choosing `verify` and the row's input.

| To see | Input | Break in | Look at | File |
|---|---|---|---|---|
| The header and payload, parsed | `examples/ed25519.jwt` | `parse_compact` | Step Out, then Step Over: `output` and `findings`, in `parse` | `vcrd-core/src/formats/vc_jose.rs` |
| A segment's depth, checked against the limit before its JSON is parsed (REQUIREMENTS §6) | `fixtures/deep-nesting.jwt` | `decode_object` | Continue until it breaks a second time, with `which` set to `Payload`. Step Over: `depth` and `too_deep`, and look at the values | `vcrd-core/src/formats/vc_jose.rs` |
| Whether each value is a claim or metadata, and the value itself, which every output masks | `fixtures/canary.jwt` | `flatten` | Step Over to see `leaves` and each `Leaf`, with its `path`, `class` and `value`, for each value flattened | `vcrd-core/src/formats/vc_jose.rs` |
| Inspect's findings | `fixtures/validity-reversed.jwt` | `inspect_payload` | Step Out: `findings` and `output`, in `inspect` | `vcrd-core/src/formats/vc_jose.rs` |

### Keys

Run each row with **vcrd: pick an input**, choosing `verify` and the row's input.

| To see | Input | Break in | Look at | File |
|---|---|---|---|---|
| The `did:key` decoded | `examples/ed25519.jwt` | `decode_did_key` | At the breakpoint: `identifier`. Step Out, then Step Over: in `from_issuer`, the arm `Ok(DidKey::Usable(key))`, with `key`, the issuer's Ed25519 key. Step Over: `jwk`, the key as a JWK | `vcrd-core/src/keys.rs` |
| The keys, and where each came from | `fixtures/embedded-jwk.jwt` | `resolve` | At the breakpoint: `*hints`. Step Out into `verify_proofs`: `resolution`, whose `keys` holds each distinct key with its kinds | `vcrd-core/src/keys.rs` |
| The embedded key compared with the issuer key | `fixtures/embedded-jwk.jwt` | `compare_embedded` | Step Out, into `resolve`: `resolution.keys`, where the embedded key has an entry of its own, its thumbprint unlike the issuer key's | `vcrd-core/src/keys.rs` |
| Which key decides, and which conditions for success are unmet (ARCHITECTURE §8, "Keys and proofs") | `fixtures/embedded-jwk-only.jwt` | `decide` | Step Over to its last line: `deciding` and `unmet` | `vcrd-core/src/keys.rs` |

### Key sets

Run with **vcrd: key-set**:

| To see | Input | Break in | Look at | File |
|---|---|---|---|---|
| Each key set member's key, listed before any proof is made | `fixtures/key-set-kid.jwt` | `add_members` | At the breakpoint: `caller->set->members`. Step Over to its last line: `public`, each public key's thumbprint with where it is listed, which joins members holding one key; and `resolution->keys`, where each member's key has `caller` set to `Listed` | `vcrd-core/src/keys.rs` |

Run with **vcrd: key-set-checks**, once with `strict` and once with `lenient`:

| To see | Input | Break in | Look at | File |
|---|---|---|---|---|
| Whether each member is eligible, and which key the rules consult | `fixtures/key-set-kid-not-header-kid.jwt` | `choose_caller_key` | Step Over past `standings`: each member's `correct`, `kid_differs` and `eligible`, which is false with `strict` and true with `lenient`. Step Over past `holders`: for each listed key, what its members say of it, from which a key no eligible member holds gets its refusal. Step Over to its last line: `resolution->keys`, whose first key, with `caller` set to `Consulted`, is the member's key with `lenient`, and the refused key that stands in for it with `strict` | `vcrd-core/src/keys.rs` |

Run with **vcrd: different-keys-correct**:

| To see | Input | Break in | Look at | File |
|---|---|---|---|---|
| Two different keys whose proofs are both correct, which prevents success whatever the opt-ins (ARCHITECTURE §8, "Keys and proofs") | `fixtures/different-keys-correct.jwt` | `decide` | At the breakpoint: `keys`, two with `correct` set. Step Over to its last line: `unmet`, which holds `OneKeyCorrect` | `vcrd-core/src/keys.rs` |

### The opt-ins

`decide` is the only function that reads `--allow-embedded-key` and
`--allow-key-override`. The `decide` row of [Keys](#keys) shows the embedded key refused
without its opt-in; these show each opt-in at work.

Run with **vcrd: allow-embedded-key**:

| To see | Input | Break in | Look at | File |
|---|---|---|---|---|
| The embedded key deciding alone, with the caller's opt-in | `fixtures/embedded-jwk-https-issuer.jwt` | `decide` | At the breakpoint: `policy`, with `allow_embedded_key_alone` set. Step Over to its last line: `deciding`, the embedded key, and `unmet`, empty | `vcrd-core/src/keys.rs` |

Run with **vcrd: allow-key-override**:

| To see | Input | Break in | Look at | File |
|---|---|---|---|---|
| A caller-supplied key deciding in place of an issuer key unlike it | `fixtures/caller-key-unlike-issuer.jwt` | `decide` | At the breakpoint: `policy`, with `allow_caller_key_override` set. Step Over to its last line: `deciding`, the caller-supplied key, and `unmet`, empty | `vcrd-core/src/keys.rs` |

### Proofs

Run each row with **vcrd: pick an input**, choosing `verify` and the row's input.

| To see | Input | Break in | Look at | File |
|---|---|---|---|---|
| The signature check, where `verify_strict` rejects the signature | `fixtures/tampered-claim.jwt` | `eddsa` | Step Out, then Step Over: `outcome` is `Incorrect`, and `signature_findings`, which holds `verify.signature_invalid` | `vcrd-core/src/suites/jws.rs` |
| The small-order check, before `verify_strict`, which would reject the signature without naming why | `fixtures/small-order-r.jwt` | `eddsa` | Step Over: `small_order` | `vcrd-core/src/suites/jws.rs` |
| Each key's proof, the embedded key's correct where the issuer key's is incorrect, and the finding that says so (ARCHITECTURE §8, "Keys and proofs") | `fixtures/embedded-jwk.jwt` | `key_reports` | Step Over to its last line: `provenance` and `findings` | `vcrd-core/src/runner.rs` |

Run with **vcrd: alg-rs256**:

| To see | Input | Break in | Look at | File |
|---|---|---|---|---|
| An RSA signature's length and range, checked before `rsa` verifies it (RFC 8017 §8.2.2) | `fixtures/alg-rs256.jwt` | `rsassa` | At the breakpoint: `algorithm`, `RS256`, and `signature`, 256 octets. Step Over: `expected`, the modulus's length in octets, and `n`, the modulus. Step Out, then Step Over: `outcome` is `Correct`, in `verify` | `vcrd-core/src/suites/jws.rs` |

Run with **vcrd: hmac**, choosing the row's example:

| To see | Example | Break in | Look at | File |
|---|---|---|---|---|
| An HMAC key's length, then the MAC's, checked before `hmac` compares the MAC (RFC 7518 §3.2) | `alg-hs256` | `hmac_sha2` | At the breakpoint: `algorithm`, `HS256`, `output`, 32, and `signature`, 32 octets. Step Over: `minimum`, 256 bits. Step Out, then Step Over: `outcome` is `Correct`, in `verify` | `vcrd-core/src/suites/jws.rs` |
| A key shorter than the hash's output, refused before any MAC is computed ([S2]) | `weak-key-hs256` | `hmac_sha2` | Step Over: `minimum`, 256, and the return from the first `if`. Step Out, then Step Over: `outcome` is `NotAttempted`, and `signature_findings`, which holds `verify.key_too_short` and `bits:128` in `detail` | `vcrd-core/src/suites/jws.rs` |
| The finding that says what a correct MAC establishes (RFC 7515 §10.5) | `alg-hs256` | `key_reports` | Step Over past `symmetric`: `true`, the deciding key being an `oct` key. Step Over to its last line: `findings`, which holds `verify.symmetric_proof` | `vcrd-core/src/runner.rs` |

The debugger shows a symmetric key's octets, in `key`, though `SymmetricKey`'s `Debug`
leaves them out. The examples' keys are invented; a real key is a secret.

### Setting breakpoints

A breakpoint set by function name, in the Breakpoints view, needs the crate's name:
`vcrd_core::runner::run` in the library, and `vcrd::exit::exit_code` in the command,
whose crate is named `vcrd` after its binary (`vcrd-cli/Cargo.toml`), not `vcrd_cli`.

A breakpoint on a line without code can move to the same line of another file with the
same name. One on a blank line of `vcrd-core/src/lib.rs` moved to line 60 of
`utf8parse`'s `src/lib.rs`, a dependency of `clap`, and the Debug Console said so as
the session started:

```
Breakpoint at …/vcrd/vcrd-core/src/lib.rs:60 could not be resolved, but a valid location was found at …/utf8parse-0.2.2/src/lib.rs:60
```

Read the console's first lines when a session starts, and remove a breakpoint that has
moved.

## What the debugger shows

- **Every claim value, in cleartext.** Masking (REQUIREMENTS §8; ARCHITECTURE §7)
  applies when vcrd renders a value: a `ClaimValue`'s `Debug` prints only its type,
  such as `<string>`. A debugger reads memory, so the Variables view and
  `frame variable` show the values themselves. Check debugger output before you paste
  it into an issue, a log or a transcript.
- **JSON as its members.** vcrd holds JSON as `Json`, which keeps every member of an
  object, in order, as typed data (`vcrd-core/src/json.rs`), so objects display. It
  holds no `serde_json::Value`, whose objects a debugger cannot display (ARCHITECTURE
  §3, "Typed data, not raw JSON values").
- **Fields, not methods.** lldb has no parser for Rust expressions, so an expression
  that calls a method fails. Read the fields instead; `->` follows a reference, as in
  `print report->verify`.
- **One field at a time.** A value's summary includes the summaries of everything it
  holds, so printing a whole `Report`, even with `frame variable -D 1 *report`, gives
  one very long line. Print one field, as in step 4 of
  [A first session](#a-first-session).
- **Times as written, beside their values.** A `Timestamp` keeps the text it was read
  from, `lexical`, beside the parsed `time::OffsetDateTime`, whose fields are that
  crate's internal representation, such as `date:{value:2074625}`. Read `lexical`.

## Debugging tests

- **vcrd-core's tests**, its unit tests and those in `vcrd-core/tests/`: use
  rust-analyzer's Debug link above each test in the source code view. It does not read
  `.vscode/launch.json`; it builds the test and starts CodeLLDB itself. Check its
  Debug Console as in step 3 of [A first session](#a-first-session): the Debug link can
  load the formatters of rustup's default toolchain rather than the pinned one's.
- **vcrd-cli's tests**, in `vcrd-cli/tests/`, run `vcrd` as a child process
  (`support::vcrd()`, through `assert_cmd`), so a breakpoint in `vcrd` is never reached
  from a test. Run the test's command line with **vcrd: pick an input**, which uses the
  tests' clock.

## From the command line

For readers who know lldb, this section gives an lldb that works with vcrd, and one
session with it. The rest of the guide applies, with lldb's own commands. `rust-lldb`
comes with the toolchain, beside `rustc`. It starts the first `lldb` on `PATH` and has it
load the toolchain's formatters, as CodeLLDB does for a configuration with
`"sourceLanguages": ["rust"]`.

That `lldb` should be CodeLLDB's own. Other lldbs show some enums that carry data as a
variant they do not hold, reading one variant's fields from the bytes of another. At the
breakpoint of [A first session](#a-first-session), with Rust 1.101.0's formatters, Apple's
`lldb-2103.0.37.1` showed the finding's `detail` as `KeySetKidRepeated{kid:"EdDSA", …}`,
beside its `code`, `verify.algorithm_deprecated`, and the report's `key_set` as `Some(…)`,
where it has none. Ubuntu's lldb 22.1.2 and LLVM's own 22.1.8 showed the same `detail`
with Rust 1.99.1's. CodeLLDB's, `22.1.8-codelldb`, shows `AlgorithmDeprecated` with
1.101.0's formatters, on Linux as on macOS.

### macOS

The CodeLLDB extension keeps its lldb in its `lldb/bin`, under a directory named for the
extension's version, which VS Code updates. Put it first on `PATH`, and build `vcrd` as
the launch configurations do:

```bash
export PATH="$HOME/.vscode/extensions/vadimcn.vscode-lldb-1.12.3/lldb/bin:$PATH"
cargo build --bin=vcrd --package=vcrd-cli
```

### Linux, in a container

The commands below use Docker.
`docker/debugging/Dockerfile` builds an image of Ubuntu 26.04 with CodeLLDB's lldb and
the toolchain `rust-toolchain.toml` pins, and says why it holds each. It holds no source:
`docker/debugging/Dockerfile.dockerignore` lets only `rust-toolchain.toml` into the
build. From the repository's root:

```bash
docker build -f docker/debugging/Dockerfile -t vcrd-debug .
```

Download the crates `Cargo.lock` names into a volume. This is the only step that uses
the network:

```bash
docker run --rm --cap-drop ALL --security-opt no-new-privileges \
  --mount type=bind,src="$PWD",dst=/src,readonly \
  --mount type=volume,src=vcrd-debug-cargo,dst=/home/ubuntu/.cargo \
  vcrd-debug cargo fetch --locked
```

Then start a shell in a container:

```bash
docker run --rm -it --cap-drop ALL --security-opt no-new-privileges \
  --network none --env CARGO_NET_OFFLINE=true --memory 4g \
  --mount type=bind,src="$PWD",dst=/src,readonly \
  --mount type=volume,src=vcrd-debug-cargo,dst=/home/ubuntu/.cargo \
  --mount type=volume,src=vcrd-debug-target,dst=/home/ubuntu/target \
  vcrd-debug
```

- **The repository** is at `/src`, the shell's working directory, and read-only.
- **The volumes** hold cargo's downloads and the build, which outlast the container. The
  build stays out of the repository's `target/`, which holds the host's.
- **No network:** cargo uses what `cargo fetch` downloaded.
- **No capabilities:** the shell runs as the image's user, `ubuntu`. lldb needs no
  capability to trace the program it starts, but it must leave address-space
  randomization on: Docker's default seccomp profile refuses the call that turns it
  off, and `run` fails with `personality set failed: Operation not permitted`. The
  image's `~/.lldbinit` sets `target.disable-aslr` to `false`.
- **4 GiB of memory:** a debugger whose memory grows without bound is stopped there,
  inside the container.

In the shell, build `vcrd` as the launch configurations do, with `--locked`, since
`Cargo.lock` is read-only too:

```bash
cargo build --locked --bin=vcrd --package=vcrd-cli
```

It builds into `$CARGO_TARGET_DIR`, `/home/ubuntu/target`. The repository's
`target/debug/vcrd` is the host's build: lldb loads a macOS build as `(arm64)` rather
than `(aarch64)`, and `run` fails with `error: the platform is not currently connected`.
The container sees a change to the source as soon as it is saved; build again before the
next session. The image takes 1.49 GB of disk, and the volumes as much as the downloads
and the build take. To remove the image and the volumes:

```bash
docker image rm vcrd-debug
docker volume rm vcrd-debug-cargo vcrd-debug-target
```

### A first session, from the command line

The steps of [A first session](#a-first-session), with lldb's commands.

1. Start `rust-lldb` with the arguments of **vcrd: pick an input**, choosing `verify` and
   `examples/ed25519.jwt`. On macOS:

   ```bash
   rust-lldb target/debug/vcrd -- verify examples/ed25519.jwt --no-config --now 2026-10-01T00:00:00Z
   ```

   In the container:

   ```bash
   rust-lldb "$CARGO_TARGET_DIR/debug/vcrd" -- verify examples/ed25519.jwt --no-config --now 2026-10-01T00:00:00Z
   ```

   It prints the commands it runs before its prompt. The first imports the formatters,
   from a path that begins with what `rustc --print sysroot` prints: the pinned
   toolchain. In the container, on arm64:

   ```
   (lldb) command script import "/home/ubuntu/.rustup/toolchains/1.101.0-aarch64-unknown-linux-gnu/lib/rustlib/etc/lldb_lookup.py"
   (lldb) target create "/home/ubuntu/target/debug/vcrd"
   Current executable set to '/home/ubuntu/target/debug/vcrd' (aarch64).
   ```

   On macOS, the toolchain is `1.101.0-aarch64-apple-darwin`, the executable is the
   repository's `target/debug/vcrd`, and lldb names its architecture `(arm64)`. On x86_64
   Linux, the toolchain's name ends in `x86_64-unknown-linux-gnu`.

2. Set a breakpoint on `exit_code` by name, with its crate's name
   ([Setting breakpoints](#setting-breakpoints)), and run:

   ```
   breakpoint set --name vcrd::exit::exit_code
   run
   ```

   lldb resolves the breakpoint to the function's first line:

   ```
   Breakpoint 1: where = vcrd`vcrd::exit::exit_code + 28 at exit.rs:15:20, address = …
   ```

   When the session stops there, lldb prints the frame with its arguments, `report`
   among them, on one very long line; then the source around line 15,
   `let mut vcrd = false;`; then the warning that step 3 of
   [A first session](#a-first-session) quotes, that lldb has no plugin for Rust.

3. Check that the lldb is CodeLLDB's, and that the formatters loaded:

   ```
   version
   type category list
   ```

   `version` prints `lldb version 22.1.8-codelldb`. Among the categories is
   `Category: Rust (enabled)`, which the import in step 1 registered.

4. Print the report one phase at a time, as in step 4 of
   [A first session](#a-first-session):

   ```
   print report->parse
   print report->inspect
   print report->verify
   print report->contained
   ```

   Each prints as step 4 describes, and `print report->verify` exactly as it quotes.

5. Continue, with `continue`. vcrd prints its result, and lldb then prints
   `Process … exited with status = 0 (0x00000000)`. `quit` ends lldb.

## Without a debugger

`--format json` reports everything vcrd established about an input, and
[docs/output.md](output.md) explains how to read it. The scripts in
`scripts/debugging/` check some of it with other tools: `base64`, `jq`, `bc`, `xxd` and
`openssl`, whichever are first on your `PATH`. They were run with macOS's `base64`,
`jq` 1.7.1, `bc` 7.0.3 and `xxd` 2025-08-24, and with both OpenSSL 3.6.3 and LibreSSL
3.3.6. In the Linux container of [From the command line](#from-the-command-line), they
were run with the `base64` of uutils coreutils 0.10.0, `jq` 1.8.1, `bc` 1.07.1, `xxd`
2025-11-26 and OpenSSL 3.5.5, and gave the same results.

### The JWS, decoded

**This bypasses vcrd's masking: every claim value prints in cleartext.**

```bash
scripts/debugging/jws-decode.sh examples/ed25519.jwt
```

prints the header, then the payload, each as JSON. The header:

```json
{
  "alg": "EdDSA",
  "cty": "vc",
  "kid": "did:key:z6MkpsLTxWPDwHepjwD5uTTUjkg9edkaFWqSMjejg6SPTv3N#z6MkpsLTxWPDwHepjwD5uTTUjkg9edkaFWqSMjejg6SPTv3N",
  "typ": "vc+jwt"
}
```

### A key's JWK and thumbprint

The issuer's `did:key`, as a JWK, and its thumbprint:

```bash
scripts/debugging/did-key-jwk.sh did:key:z6MkpsLTxWPDwHepjwD5uTTUjkg9edkaFWqSMjejg6SPTv3N
scripts/debugging/did-key-jwk.sh did:key:z6MkpsLTxWPDwHepjwD5uTTUjkg9edkaFWqSMjejg6SPTv3N | scripts/debugging/jwk-thumbprint.sh
```

```
{"crv":"Ed25519","kty":"OKP","x":"mr_OeAx1DyiX4A43ybyqSq5M1eqR4HqXxtw69t3R2c0"}
0kK-Zjs_vVav2Mgu9S8siRJe5kiAirSKcKbBklPk90c
```

These are the `jwk` and `thumbprint` that `--format json` reports for the issuer key in
`proofs[0].key_provenance.keys`. `jwk-thumbprint.sh` reads any OKP JWK, such as an
embedded key from vcrd's own output:

```bash
cargo run -q -p vcrd-cli -- verify fixtures/embedded-jwk.jwt --now 2026-10-01T00:00:00Z --format json | jq '.proofs[0].key_provenance.keys[] | select(.kinds | index("credential_embedded")) | .jwk' | scripts/debugging/jwk-thumbprint.sh
```

```
_i3gzFWABuHlZnuT9FBtp8CVlJ57CcWpTPwviZ2m1ms
```

### The scripts

Quoted in full; `vcrd-cli/tests/debugging.rs` fails when a quotation differs from its
script.

`scripts/debugging/b64url-decode.sh`:

```bash
#!/usr/bin/env bash
# Decodes base64url (RFC 4648 §5) from standard input, restoring the padding it
# omits. Needs bash (3.2 or later) and base64.
set -euo pipefail
s=$(tr -d '\n' | tr '_-' '/+')
while (( ${#s} % 4 )); do s+="="; done
printf '%s' "$s" | base64 -d
```

`scripts/debugging/b64url-encode.sh`:

```bash
#!/usr/bin/env bash
# Encodes standard input as base64url (RFC 4648 §5), without padding or a final
# newline. Needs bash (3.2 or later) and base64.
set -euo pipefail
base64 | tr '+/' '-_' | tr -d '=\n'
```

`scripts/debugging/jws-decode.sh`:

```bash
#!/usr/bin/env bash
# Prints the header and then the payload of a compact JWS (RFC 7515 §7.1), each as
# JSON. This bypasses vcrd's masking: every claim value prints in cleartext.
# Needs bash (3.2 or later), base64 and jq.
set -euo pipefail
here=$(dirname "$0")
jws=${1:?usage: jws-decode.sh FILE}
echo "jws-decode.sh: claim values are not masked" >&2
for n in 1 2; do
  cut -d. -f"$n" "$jws" | "$here/b64url-decode.sh" | jq .
done
```

`scripts/debugging/did-key-jwk.sh`:

```bash
#!/usr/bin/env bash
# Prints the JWK (RFC 8037 §2) of an Ed25519 did:key (did:key v0.9), in the form
# RFC 7638 hashes for a thumbprint. Needs bash (3.2 or later), bc, xxd and base64.
set -euo pipefail
here=$(dirname "$0")
did=${1:?usage: did-key-jwk.sh DID}
alphabet=123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz
# z: the multibase prefix for base58btc.
b58=${did#did:key:z}
if [[ $b58 == "$did" || -z $b58 || $b58 == *[!$alphabet]* ]]; then
  echo "did-key-jwk.sh: not a base58btc did:key: $did" >&2
  exit 1
fi
# Each character's position in the alphabet is one base-58 digit. bc prints the
# number in hexadecimal, and wraps long lines with a backslash.
hex=$( { echo 'obase=16; n=0'
         for (( i = 0; i < ${#b58}; i++ )); do
           p=${alphabet%%"${b58:i:1}"*}
           echo "n=n*58+${#p}"
         done
         echo n; } | bc | tr -d '\\\n' )
# The multicodec prefix 0xed, ed25519-pub, as an unsigned varint; then the 32-byte
# key. The prefix leaves no leading zero for bc to drop.
if [[ $hex != ED01* || ${#hex} -ne 68 ]]; then
  echo "did-key-jwk.sh: not an Ed25519 did:key: $did" >&2
  exit 1
fi
x=$(printf '%s' "${hex#ED01}" | xxd -r -p | "$here/b64url-encode.sh")
printf '{"crv":"Ed25519","kty":"OKP","x":"%s"}\n' "$x"
```

`scripts/debugging/jwk-thumbprint.sh`:

```bash
#!/usr/bin/env bash
# Prints the RFC 7638 thumbprint of a JWK read from standard input: SHA-256 over
# its required members (RFC 8037 §2 for an OKP key), in lexicographic order and
# with no whitespace, encoded as base64url. OKP keys only, so far. Needs bash (3.2
# or later), jq, openssl and base64.
set -euo pipefail
here=$(dirname "$0")
jwk=$(jq -cjS 'if .kty == "OKP" then {crv, kty, x} else error("OKP keys only") end')
printf '%s' "$jwk" | openssl dgst -sha256 -binary | "$here/b64url-encode.sh"
echo
```

## A caution, especially for LLM-based agents

A debugger is a complicated tool with very specific configuration requirements.
Speaking from an AI agent's experience with an improperly configured debugger...
Before you trust what the debugger shows, check values against an independent environment,
such as `vcrd <command> --format json` for the same input.
