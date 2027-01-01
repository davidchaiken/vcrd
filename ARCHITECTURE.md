# vcrd Architecture

## 1. Purpose and boundaries

This document describes how vcrd is built: its crate structure and dependencies, its data
types, its control and data flow, and the reasons for its design decisions.

**[REQUIREMENTS.md](REQUIREMENTS.md) is a prerequisite and is not restated here.** Where a
section implements a requirement, it cites the requirement (e.g. "REQUIREMENTS §4") and
describes only the mechanism.

Four documents divide the work:

- **REQUIREMENTS.md** — what vcrd does and must do. It changes only when vcrd's
  functionality changes, not when its implementation does.
- **This document** — structure, data, flow, and design decisions, together with the open
  and deferred implementation items in §10.
- **DEVELOPMENT-PLAN.md** — the order of the work: milestones, what each delivers, its
  exit criteria, and which §10 items it closes. It says when something is built, not what
  it is, and it is retired once its milestones are done; §10 is the durable list.
- **rustdoc** — code-level detail, kept beside the code so it cannot drift, and published
  on docs.rs (REQUIREMENTS §13).

**Status.** The implementation does not yet exist. Sections therefore state decisions and
the constraints the implementation must satisfy, with evidence from a throwaway prototype.
As code lands, descriptions will cite it. Rust shown here is marked *design sketch* where
it states intended structure rather than quoting code.

**Evidence.** Design decisions were settled or tested by that prototype, whose code and
findings are kept on branch `spike/vc-jwt` under `prototype/`. "Finding *N*" refers to
section *N* of `prototype/PROTOTYPE-FINDINGS.md` on that branch. The prototype used
earlier names for several things decided since: `Stage<T>` for the per-phase outcome,
`Tier` for the phase, `blame` for attribution, and `validate` for the inspect phase.

## 2. Crates, dependencies, and feature gates

The crate split — `vcrd-core` and `vcrd-cli`, with formats and proof suites as
feature-gated modules inside core — is specified in REQUIREMENTS §7, and the dependency
policy in REQUIREMENTS §6. This section records the concrete choices that follow from them.

### Dependency stack

```mermaid
flowchart TB
    cli["vcrd-cli"] --> core["vcrd-core"]
    cli --> clidep["clap · config · tabled · serde<br/>(REQUIREMENTS §8)"]
    core --> sig["signature primitives<br/>ed25519-dalek · p256 · p384 · p521 · rsa · hmac"]
    core --> hash["sha2"]
    core --> enc["encoding<br/>base64 · bs58 · unsigned-varint · serde_json"]
    core --> vals["values<br/>url · regex · time"]
```

REQUIREMENTS specifies the frontend and tooling dependencies; this document specifies the
ones it does not. `vcrd-core` depends on:

| Role | Crate | Used for |
|---|---|---|
| EdDSA | `ed25519-dalek`, `curve25519-dalek` | Ed25519 verification, and whether a signature's R has small order (§8) |
| ECDSA | `p256`, `p384`, `p521`, on `ecdsa` 0.17 and `elliptic-curve` 0.14 | ES256, ES384 and ES512, and P-256, P-384 and P-521 keys from a JWK or a `did:key` |
| RSA | `rsa` | RS256, RS384 and RS512 (RSASSA-PKCS1-v1_5) and PS256, PS384 and PS512 (RSASSA-PSS), and RSA keys from a JWK |
| MAC | `hmac` | HS256, HS384 and HS512 |
| Digest | `sha2` | SHA-256, SHA-384 and SHA-512 for every algorithm above, and each hash's block size, to which HMAC pads a key (RFC 2104 §2) |
| JWS encoding | `base64` | base64url segments of the compact serialization |
| `did:key` | `bs58`, `unsigned-varint` | base58btc, the multibase encoding `did:key` identifiers use (prefix `z`), and the multicodec key-type prefix |
| JSON | `serde_json` | parsing untrusted input |
| URLs | `url`, with `vc-jose` | URLs as VCDM 2.0 §2 defines them, by the WHATWG URL Standard (§4) |
| Lexical grammars | `regex`, with `vc-jose` | XML Schema's `dateTimeStamp` grammar, transcribed from the standard (§4) |
| Time | `time` | the instants of the validity period, and the clock |

That set verified all five algorithms end to end in the prototype (finding 5), and its
crates perform all of the hashing and arithmetic; vcrd's own code ends at the call into
each crate's verifier.

Milestone 1 changed two things from the prototype's set. It took the newer RustCrypto
generation, `ed25519-dalek` 3 with `sha2` 0.11, and it replaced `multibase` with `bs58`:
`did:key` needs base58btc alone, and `multibase` 0.9.3 brought eight more crates, for
encodings vcrd does not read. `base64` is built without its default `simd-unsafe` feature.

Milestone 1 also added `url` and `regex`, rather than writing either check by hand
(decided 2026-10-01): VCDM 2.0 defines a URL by the WHATWG URL Standard, which `url`
implements, and the network milestones need a URL parser regardless. `url` brings 28
crates, most of them the Unicode tables `idna` uses for internationalized domain names;
their licenses are MIT, Apache-2.0 or Unicode-3.0. `regex` was already in the lockfile, as
a test dependency, and is built without its Unicode tables, since the patterns are ASCII.
Both are optional, and the `vc-jose` feature turns them on, since only its code uses them:
from Rust 1.101, Cargo warns of a dependency that a build does not use (milestone 3,
2026-12-31).

For `vcrd-cli`'s `text` output, milestone 1 added `tabled` 0.22, built with `std` alone:
the tables are built row by row, since their columns change with the verbosity level, so
the derive macro is not used, and there is no color. It brings five crates, `tabled`,
`papergrid`, `bytecount`, `fnv` and `unicode-width`, under MIT or Apache-2.0; a sixth,
`testing_table`, is in the lockfile but never built.

For `vcrd-cli`'s settings, milestone 3 added `config` 0.15, built with `toml` alone
(DEVELOPMENT-PLAN.md, milestone 3, decided 2026-12-21). It brings seven crates to the
build, `config`, `pathdiff`, `toml`, `toml_parser`, `toml_datetime`, `serde_spanned` and
`winnow`, under MIT or Apache-2.0; four more, `equivalent`, `hashbrown`, `indexmap` and
`toml_writer`, are in the lockfile but not built.

Milestone 2 added `p256`, `p384` and `p521` 0.14 (DEVELOPMENT-PLAN.md, milestone 2, decided
2026-11-13 and 2026-11-29): RustCrypto's generation that shares `sha2` 0.11 and `digest`
0.11 with `ed25519-dalek` 3, so that `cargo tree --workspace -d` finds no crate in two
versions. They are built without default features, with `ecdsa` alone: no `std`, which
brings `getrandom`, no `pem` and no `precomputed-tables`. `ecdsa` 0.17 gives a verifying
key only with its `algorithm` feature, which brings signing too, so `rfc6979`, and with it
`hmac` 0.13, are linked: vcrd never calls `rfc6979`, and calls `hmac` itself since slice 8
(below). They added 19 crates to the
lockfile, the three included, under MIT or Apache-2.0; `fiat-crypto`, which `p384` uses,
was already there.
`ctutils` and `cmov` come through `crypto-bigint`, `sec1`, and `digest`'s `mac` feature,
which `hmac` turns on for the whole build. vcrd-cli's tests sign with `p256` too, as a
dev-dependency, for the one key set example made by ECDSA public-key recovery
(`fixtures/different-keys-correct.jwks.json`).

Milestone 2's slice 7 added `rsa` 0.10.0 (DEVELOPMENT-PLAN.md, milestone 2, decided
2026-12-01), a stable release of 2026-11-08 on `crypto-bigint` 0.7, `sha2` 0.11 and
`digest` 0.11, which the curve crates had already brought. It is built without default
features, with `pkcs1v15` alone, which RS256 needs: no `std`, `getrandom` or `encoding`
(`pkcs1`, `pkcs8`, `spki` and PEM). As with `ecdsa`, vcrd links signing code it never
calls: `rsa` 0.10 compiles private keys, PSS signing and key generation whatever the
features. It added three entries to the lockfile: `rsa`, `crypto-primes`, which key
generation uses, and `serdect`, which no build uses (`cargo tree --workspace --target all
--all-features -i serdect` prints nothing), as `testing_table` is not built. It turns on
`sha2`'s `zeroize` feature, which reaches `digest` and `block-buffer` for the whole build.
vcrd-core's tests take `rand_core`, already in the lockfile, for a fixed salt source that
signs the PSS fixtures, and vcrd-cli's tests take `rsa`, for `fixtures/alg-rs256.jwt`.

Milestone 2's slice 8 made `hmac` 0.13.0 a dependency of vcrd-core's own (DEVELOPMENT-PLAN.md,
milestone 2, decided 2026-12-04): a stable release of 2026-03-29, under MIT or Apache-2.0,
whose one dependency is `digest` 0.11. `ecdsa` had already brought it, so the lockfile
gained no package, only `hmac` in vcrd-core's and vcrd-cli's lists of dependencies. vcrd
uses its `Hmac` type, for hashes with a block-level interface, as `sha2`'s are, and not
`SimpleHmac`, for any hash. Its one feature, `zeroize`, stays off: it only turns on
`digest`'s, which `rsa` has already turned on. vcrd-cli's tests take `hmac` too, for the
HMAC key set examples (`fixtures/alg-hs256.jwks.json` and the others).

**No JOSE library.** REQUIREMENTS §10 has vcrd implement the JWS layer itself, so the
graph contains no JOSE crate: vcrd's own code does algorithm policy, by-name rejection, and
the binding of each algorithm to a key type, then calls the primitives directly
(finding 5).

**Constant-time handling**, which REQUIREMENTS §12 asks to be recorded when a crate is
selected. Signature verification operates on public data — the message, the signature,
and the public key — so variable-time arithmetic there leaks nothing. HMAC is the
exception: its key is a secret, and so is the MAC it computes for a message, which, learned
octet by octet through a comparison's timing, would let anyone pass that message off as
genuine. RFC 7518 §3.2 requires that comparison to be constant-time. vcrd neither
implements nor audits constant-time code; it uses its crates as their documentation says
to (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-12-04). It verifies with
`Mac::verify_slice`, as `hmac` 0.13.0's README shows, and never handles the computed MAC
itself, whose use, that README warns, "may permit timing attacks". In `digest` 0.11.3,
`verify_slice` (`src/mac.rs`) refuses a MAC of the wrong length, then compares with
`ctutils`'s `CtEq::ct_eq`. vcrd's own code compares symmetric keys with each other alone,
in variable time, when it reads a key set and lists its members (`KeySet::hmac_keys_repeated`
in `vcrd-core/src/key_set.rs`, and `add_members` and `SymmetricKey::precedes` in
`vcrd-core/src/keys.rs`): the keys are all the caller's, and nothing from the credential
reaches those comparisons but the declared algorithm. `rsa` 0.10.0 also compares in
constant time: an RSASSA-PKCS1-v1_5 encoded message with `ct_eq` (`pkcs1v15_sign_unpad`,
in `src/algorithms/pkcs1v15.rs`), and a PSS signature's salt and hash likewise
(`src/algorithms/pss.rs`), though what verification compares is public.

**Audit status** (§10 [C1]), as each crate's README states it at the version in the
lockfile, read on docs.rs on 2026-11-29, 2026-11-30, 2026-12-03 and 2026-12-11. The
signature crates' timing can leak no secret in vcrd, which only verifies, so their audit
status bears on correctness. An HMAC key is a secret, so for `hmac`, `digest`, and
`ctutils`, whose `ct_eq` `Mac::verify_slice` calls, it bears on timing too. `rfc6979` is
linked and unused.

| Crate | Version | Audit | Constant time |
|---|---|---|---|
| `ed25519-dalek` | 3.0.0 | none stated | stated for signing, which vcrd does not do |
| `curve25519-dalek` | 5.1.0 | none stated; part of 4.1.3 formally verified, with Verus | constant-time unless marked variable-time, believed to hold in the compiled code on x86_64 |
| `p256`, `p384` | 0.14.0 | "never been independently audited" | designed for it, with `subtle` and constant-time formulas; the generated assembly not assessed |
| `p521` | 0.14.1 | "never been independently audited" | as `p256`. 0.14.0, yanked, is affected by RUSTSEC-2026-0662 (2026-12-09) through `ecdsa` 0.17.0: deterministic signing of a prehash of 66 octets or more can reuse a nonce and reveal the private key. vcrd only verifies, which the advisory leaves unaffected |
| `ecdsa` | 0.17.1 | "never been independently audited" | left to the curve crates; 0.17.0, yanked, is the cause of RUSTSEC-2026-0662 (the `p521` row) |
| `elliptic-curve` | 0.14.3 | none stated | none stated |
| `primeorder` | 0.14.0 | "never been independently audited" | as `p256` |
| `primefield` | 0.14.0 | none stated | none stated |
| `crypto-bigint` | 0.7.11 | by NCC Group, with no significant findings; the version not named, and the code "has diverged significantly" since | constant-time by default, checked in CI on x86_64 and aarch64 among others |
| `fiat-crypto` | 0.3.0 | none stated; code extracted from the Coq fiat-crypto libraries | none stated |
| `sha2` | 0.11.3 | none stated | none stated |
| `ctutils`, `cmov` | 0.4.8, 0.5.4 | "never been independently audited"; each lists past advisories, and `cargo audit` reports none against these versions | guaranteed on x86_64 and aarch64, best effort elsewhere |
| `rsa` | 0.10.0 | audited before, but the implementation "has diverged significantly since then"; the issues found since are resolved in 0.10, and RustSec lists RUSTSEC-2023-0071, the Marvin attack, as patched in it, though its `pkcs1v15` module still calls the crate vulnerable to that attack (RustCrypto/RSA issue #626) | hardening in progress (RustCrypto/RSA issue #711); the attacks it names recover a private key, which vcrd never uses |
| `crypto-primes` | 0.7.2 | none stated | none stated; it generates primes, for key generation alone |
| `hmac` | 0.13.0 | none stated | its README's example verifies with `verify_slice`, and warns that using the computed MAC itself "may permit timing attacks" |
| `digest` | 0.11.3 | none stated | `CtOutput`, the computed MAC, compares in constant time, its documentation says; `verify_slice` compares with `ctutils`'s `ct_eq` (`src/mac.rs`) |

### Feature gates

- **One Cargo feature per format and per proof suite in `vcrd-core`** (REQUIREMENTS §7).
- **`std-clock`** provides a system-clock implementation. `vcrd-core` does not enable it by
  default and `vcrd-cli` does, so "core never reads the system clock" (REQUIREMENTS §6)
  holds for core's default build rather than by convention.
- **`vcrd-cli` refuses to build with no format or no proof suite enabled**, through a
  `compile_error!` for each. A `vcrd` binary that can read no credential, or verify no
  proof, cannot do its job, and a build error is a better answer than a runtime finding.
  The first suite is `jws`: one suite whose algorithm table grows by rows, not one
  feature per algorithm.
- **`vcrd-core` may build with no format enabled.** REQUIREMENTS §7 anticipates format
  implementations shipping from outside this repository, and a consumer that registers its
  own format needs a core built without the in-tree ones.
- **Attribution depends on the registry at runtime, not on Cargo features.** When no format
  matches an input, an empty registry attributes the failure to vcrd or to the environment,
  and a non-empty registry attributes it to the input. The rule holds wherever the formats
  came from (`vcrd-core/tests/example.rs`, `an_empty_registry_is_vcrds_limit`).

**Supported feature builds.** REQUIREMENTS §13 has CI build and test each supported
combination of features. Four rules keep that set linear in the number of features
rather than exponential:

- **Features are additive and independent.** A feature adds modules and registry entries
  and changes nothing else. No code depends on two features at once: no `cfg` names two
  features inside `all(...)`. `any(...)` is allowed, since the code under it compiles the
  same whichever feature is on. `scripts/feature-matrix.sh` rejects a `cfg` that combines
  features with `all(...)` on one line.
- **Formats and suites meet only at runtime, through the `Registry`.** A format whose
  suite is not built gets `verify.suite_unavailable`, attributed to vcrd. Tests cover a
  subset of formats and suites by building a registry with only that subset, in the full
  build, rather than by building the feature combination.
- **`vcrd-core` supports** no features (for formats and suites from outside the
  repository), each feature alone, the default set, and all features. CI builds these on
  every change, as cargo-hack's `--each-feature` computes them from `Cargo.toml`. Other
  combinations should work under the first rule but are not promised.
- **`vcrd-cli` supports its default features.** The builds with no format and with no
  proof suite must fail, and CI checks that they do.

Every combination of `vcrd-core`'s features (`make test-powerset`) runs in CI on every
change, as the check that these rules hold, and a merge waits for it (decided
2026-10-07). `make ci-ok` leaves it out, so a local run tests the supported builds only.
The combinations double with each feature; if the job grows slow, it returns to a weekly
run that does not block a merge.

## 3. Data structures

### Result types

```rust
// Design sketch.
pub fn inspect(bytes: &[u8], ctx: &Context, registry: &Registry) -> Report;
pub fn verify(bytes: &[u8], ctx: &Context, registry: &Registry) -> Report;

pub struct Report {
    pub input: InputSummary,          // with the input's origin, as the access mode says
    /// The caller's key set, with its origin, under verify; once per run, so `None` in
    /// a contained result.
    pub key_set: Option<KeySetSummary>,
    pub parse: PhaseOutcome<ParseOutput>,
    pub inspect: PhaseOutcome<InspectOutput>,
    pub verify: PhaseOutcome<VerifyOutput>,
    pub not_evaluated: Vec<NotEvaluated>,
    /// One complete result per credential found inside this one. Empty for a bare
    /// credential; a presentation fills it.
    pub contained: Vec<Report>,
}

pub enum Phase { Parse, Inspect, Verify }

pub enum PhaseOutcome<T> {
    NotRequested,
    NotReached(Blocked),
    Failed { output: T, findings: Vec<Finding> },
    Passed { output: T, findings: Vec<Finding> },
}

/// REQUIREMENTS §16 item 20: the structure that reports a block and its reason.
pub struct Blocked {
    pub by: Phase,                    // its findings say what was wrong
    pub reason: BlockReason,
}

pub enum BlockReason {                // REQUIREMENTS §4
    Impossible { missing: Missing },
    Dangerous,
}

pub enum Missing {
    Document,                                         // nothing was parsed
    KeyMaterial { consulted: Vec<KeySourceKind> },    // no key source remains
}

pub struct Finding {
    pub code: &'static str,       // stable machine identifier
    pub phase: Phase,
    pub attribution: Attribution,
    pub severity: Severity,
    pub detail: FindingDetail,    // one typed variant per condition; no prose
    pub occurrences: Option<Box<Occurrences>>, // total and examples, if it can repeat
}

pub enum Attribution { Input, Policy, Vcrd, Environment }
pub enum Severity { Info, Warning, Error }
```

- **Core's entry points return a `Report`, never a `Result`.** A malformed, expired, or
  forged credential is the answer, not an error in vcrd's operation. The only faults that
  are errors — an unreadable file, an invalid flag — arise before core is called, so core
  has no error type for them; the CLI carries them in its output (§6; findings 1, 2).
- **A failed phase carries its output** (REQUIREMENTS §6). Every output type therefore
  represents explicitly anything a phase may not have established before failing — the
  validity period when inspection stops at an unimplemented profile, for example — rather
  than the whole output being discarded. The prototype discarded it (finding 1).
- **Only error-severity findings fail a phase.** Warnings and informational findings ride
  along on a passed phase, and do not affect the exit code (§6).
- **`FindingDetail` and `FormatDetail` are ordinary enums, not `#[non_exhaustive]`.**
  Adding a variant then fails to compile everywhere it is matched, including in
  `vcrd-cli`, and that break is the point: the JSON mapping (§6) is where a new variant
  becomes part of the agent-facing schema, so someone has to decide how it appears.
  `#[non_exhaustive]` has no effect inside the defining crate, so it would silence exactly
  the frontend whose mapping matters, leaving the new variant to fall through a wildcard
  arm and the typed detail REQUIREMENTS §6 requires to vanish at the crate boundary. The
  cost is that adding a variant breaks consumers outside the repository, which before 1.0
  is a `0.(x+1).0` change under REQUIREMENTS §13; the prototype measured the break at two
  irrefutable `let` bindings (finding 1). Whether to revisit this once breaking changes
  become expensive is §10 [Q5]. The attribute still belongs on enumerations whose
  consumers are told to expect unknown values, such as the key-provenance `source` (§8).
- **A contained credential gets its own complete result.** A presentation carries one or
  more credentials, each secured independently by its issuer, so each needs its own three
  phase outcomes, findings, key provenance, and not-evaluated list. A flat list of proof
  results cannot say "holder proof verified, credential 2 of 3 expired, credential 3 in a
  format vcrd does not implement", which is the answer REQUIREMENTS §6 requires. Hence
  `Report.contained`, holding whole `Report`s rather than a reduced summary.
- **Containment is one level deep in practice, and the type is uniform anyway.** VCDM 2.0
  §4.13 puts credentials and enveloped credentials in a presentation's
  `verifiableCredential`, not presentations, and an enveloped presentation is a transport
  wrapper rather than a second level of results; an mdoc device response is one level as
  well. A recursive `Vec<Report>` is still the better type: one shape for every level, so
  the schema mapping (§6) and the renderers have one path rather than two, and a
  consumer parses the same object wherever it appears. The depth the type permits and the
  formats do not need is bounded by a cap in `Limits` (§4), which is needed regardless
  because breadth — a presentation enveloping thousands of credentials — is the real
  exposure.
- **`NotEvaluated { what, why }`** lists the checks REQUIREMENTS §12 requires a result to
  disclose as not performed — revocation status, context resolution, audience (RFC 7519
  §4.1.3), holder binding (VC-JOSE-COSE §4.1.3's `cnf`), replay binding, issuer
  accreditation, schema conformance — each
  with a reason: requires network, no parameters supplied, not implemented, out of scope,
  or phase not reached.

### Per-phase outputs

- **`ParseOutput`** — the format's identifier, the format-neutral `Document`, a
  `FormatDetail` variant holding what only that format has (JOSE header fields, profile),
  and `contained: Vec<ContainedInput>`: for each credential found inside, its bytes, the
  media type from the `data:` URL as a detection hint, and its location, such as
  `verifiableCredential[1]`. The format hands these back; it does not process them (§4).
- **`InspectOutput`** — the profile; the validity-period status: current, expired, not
  yet valid, unbounded, or unknown; the checks the format did not perform, which the
  runner adds to `not_evaluated`; and whether a finding showed that the input names no
  usable issuer identifier, which the runner's blocking rule reads (§4).
- **`VerifyOutput`** — one `ProofResult` per proof: suite, declared algorithm, outcome,
  key provenance (§8), and where the clock falls relative to the proof's own times, such
  as a JWT's `nbf` and `exp`, which is separate from the credential's validity period.
  `ProofOutcome` is `Verified { disclosed }`, `Failed`, or `NotAttempted`; `disclosed`
  exists so that selective disclosure is not designed out, without any claim that it is
  sufficient.

### The `Document` projection

A format-neutral view that every frontend renders: a `kind` — credential or presentation
— an identifier, types, contexts, the claims, and the proof descriptors, plus the fields
that belong to one kind: issuer and validity bounds for a credential, `holder` for a
presentation. Claims are flattened to dotted leaf paths
(`credentialSubject.degree.name`), so claim names stay visible while every value is
wrapped for redaction (§7). Which fields count as claims and which as metadata is each
format's decision (REQUIREMENTS §8).

Its known limit: it cannot represent a claim that exists but was withheld under selective
disclosure, which is neither present nor absent (§10 [Q3]).

### Catalog

| Type | Purpose | Produced by | Invariant |
|---|---|---|---|
| `Report` | the complete result | core entry points | one per invocation; never a `Result` |
| `PhaseOutcome<T>` | one phase's outcome | phase runner (§4) | `NotReached` only after a parse failure or under the blocking rule |
| `Finding` | one condition found; for one that can occur many times, how often it did and the first examples | any phase, grouped by the phase runner | typed detail, no prose |
| `Document` | format-neutral view | format's parse | every credential-derived value is a `ClaimValue` |
| `ClaimValue` | one claim leaf | format's parse | no plaintext accessor outside core's rendering (§7) |
| `ProofDescriptor` | where a proof is, what it covers, and its own times | format's parse | carries key hints, never a resolved key |
| `KeyHints` | where key material may be | format's parse | typed; an embedded key is parsed, not kept as raw JSON |
| `KeyProvenance` | where the deciding proof key came from, and the embedded key | key resolution | reported whether verification succeeds or fails (§8) |
| `ProofInput` | what a suite verifies | phase runner | carries no provenance (§5) |
| `ContainedInput` | a credential found inside another | format's parse | bytes, media-type hint, and location; dispatched by the runner, not the format |
| `Context` | everything injected | frontend | no default clock |
| `Limits` | size, depth, value-count, path-length, containment-depth and contained-count caps, how many examples a finding holds, the key set's size, and an RSA modulus's length | frontend, via `Context` | applied before the work they bound (§4) |
| `Registry` | available formats and suites | frontend | trait objects (§5) |

### The injected `Context`

One structure carries everything REQUIREMENTS §6 requires to be injected rather than read
from ambient state: the clock, the clock-skew tolerance, the algorithm policy, the key
store, the embedded-key opt-in, the limits, the expected challenge and domain, and the
redaction designations. It also carries the input's origin, which no phase consults: the
access mode supplies it, and core passes it to the result, as it does the key set's
(DEVELOPMENT-PLAN.md, milestone 3, decided 2026-12-13). It is built with a builder that
takes the clock positionally, because the clock has no default. Nine items were
comfortable in the prototype, and one structure is still the right shape as designations
and future resolvers are added ("Answered as a side effect" in the findings).

### Typed data, not raw JSON values

REQUIREMENTS §6 requires long-lived structures to hold data a debugger can display. A
`serde_json::Value` object cannot be displayed: the Rust debugger formatters show only its
map's internals, with either backing store ("Answered as a side effect"). So nothing
long-lived holds a JSON object. The prototype's one violation, the embedded key held as a
raw value, becomes a parsed JWK structure. Claim values are scalar leaves by construction,
which display correctly.

## 4. Control and data flow

### `vcrd verify`, end to end

```mermaid
sequenceDiagram
    participant CLI as vcrd-cli
    participant Core as vcrd-core verify
    participant F as CredentialFormat
    participant K as key resolution
    participant S as ProofSuite
    participant P as primitive crate
    CLI->>Core: bytes, Context, Registry
    Core->>F: detect, then parse
    F-->>Core: ParseOutput with proof descriptors
    Core->>F: inspect
    F-->>Core: InspectOutput and findings
    Note over Core: blocking rule decides whether verify runs
    Core->>K: key hints, Context
    K-->>Core: key, provenance, findings
    Core->>S: ProofInput
    S->>P: signed bytes, signature, key
    P-->>S: valid or invalid
    S-->>Core: ProofOutcome and findings
    Core-->>CLI: Report
```

In the prototype the corresponding path was traced to the arithmetic: for ES256 it ends in
`ecdsa::hazmat::verify_prehashed` (`ecdsa-0.16.9/src/hazmat.rs:270`), for Ed25519 in
`curve25519-dalek`'s double-scalar multiplication, called from
`ed25519-dalek-2.2.0/src/verifying.rs:552`.

### The phase runner

- The operation fixes the last phase to run: `inspect` runs parse and inspect, `verify` all
  three. Phases after the last are `NotRequested`.
- A parse failure makes every later requested phase `NotReached { blocked_by: Parse }`.
- When verify is requested, the runner applies REQUIREMENTS §4's blocking rule to
  inspect's error findings. If one shows verification to be impossible or dangerous,
  verify is `NotReached { blocked_by: Inspect, … }`; otherwise verify runs whatever
  inspect concluded.
- Whether a finding blocks is decided in the runner, with the `Context` in hand, not
  fixed per finding code: a credential without a usable issuer identifier is unverifiable
  only if the caller also supplied no key material. The format reports whether its
  findings leave no usable issuer identifier (`InspectOutput`); the runner blocks verify
  as `Impossible { missing: KeyMaterial { consulted } }` when no other key source remains
  (`vcrd-core/src/runner.rs`, `blocked_by_inspect`). The caller's key set is such a
  source whatever it holds, so with one those findings never block; nor does a key the
  credential carries about itself. The findings are a missing `issuer`, one that is neither a URL nor an object
  whose `id` is a URL, VCDM 1.1's JWT encoding (§10 [F2]), and a presentation, which
  names a holder rather than an issuer and which vcrd reads from milestone 4
  (`inspect.presentation_unsupported`). A well-formed issuer vcrd
  cannot resolve, such as an `https:` URL, does not block: verify runs and fails,
  attributed to vcrd. A credential that carries a key about itself is not blocked
  either: that key is a source the runner consults, though it refuses it without the
  caller's opt-in, so verify runs and reports the refusal rather than "no key material"
  (REQUIREMENTS §10; §8). `docs/output.md` documents the block's keys and values for
  readers of the output.
- **The runner dispatches contained credentials, and recurses.** For each
  `ContainedInput` a parse produced, the runner applies the containment caps, runs format
  detection over its bytes with the media-type hint from the `data:` URL, and runs the
  same phases on it, appending the result to `Report.contained`. The recursion belongs
  here rather than to any format, because a contained credential's format is chosen by
  its issuer, not by the securing mechanism of the thing that carries it: a JOSE-secured
  presentation may envelope an SD-JWT credential. REQUIREMENTS §10's "presentation
  support rides along with each credential format" holds for the presentation's own
  holder proof, not for what it contains.

### Format detection

Each registered format reports `No`, `Maybe`, or `Yes` for the input, and the most
confident wins. If none matches, parse fails. A JSON object with `@context` and `type`,
read within the depth limit, is a credential or presentation that no format reads: with
an embedded `proof`, `parse.data_integrity_unsupported`, attributed to vcrd, until
milestone 5's format reads it; with none, `parse.not_secured`, attributed to the input,
since VCDM 2.0 §1.3 requires a securing mechanism. Anything else is
`parse.no_format_matched`, attributed according to whether the registry is empty (§2).

### Limits in the parse path

REQUIREMENTS §6 requires a limit to run before the work it bounds. For a compact JWS:

1. The size cap is checked against the encoded input before anything else, format
   detection included. A frontend reading a file or a pipe stops one byte past the cap,
   which is enough for core to report it, so that an input is never read whole to be
   rejected; `vcrd-cli` reports a file's real size from its metadata.
2. The segments are base64url-decoded. Decoding is linear and its output is bounded by the
   size cap, so it may precede the depth check.
3. The depth cap and the value-count cap are checked on each decoded JSON segment by one
   string-aware byte scan, before any JSON is parsed (`json::extent`). Depth counts nested
   arrays and objects: `{}` is 1. The input's reported depth is the greater of the header's
   and the payload's. The values are the scalars, and the empty arrays and objects, which
   take room in the input too; in JSON they are one more than the commas outside strings.
   Parsed, a segment of small values takes over 30 times its size in memory, so the count
   comes first, and nothing of a segment over it is listed. The cap also bounds the checks
   inspect makes that are quadratic in the members of an object or the names in `crit`
   (DEVELOPMENT-PLAN.md, milestone 3, decided 2026-12-26 and 2026-12-28).
4. The segments are parsed. `serde_json`'s own fixed nesting limit of 128 remains as a
   second guard.
5. The path to each value of the header and of the payload is measured, in a walk linear in
   the segment's size, before any value is listed: a result writes a path beside every
   value, so a long name over many values would make it many times the input's size. With a
   path over its cap, the result leaves out the values at paths that long and lists the
   others.
6. Before the runner recurses into contained credentials, the contained-count cap is
   checked against the number the parse returned, and the containment-depth cap against
   the current depth. Each contained input then goes through steps 1 to 5 in its own
   right, so its size and depth are bounded by the same caps.

A condition that can occur many times, once for each name, item or key set member that has
it, is one finding: the phase runner groups the occurrences each phase reports, by code,
attribution and severity, into a total and the first examples, up to a cap
(`REPEATABLE` in `finding.rs` lists the codes). A key set's problems are counted as they are
found, so that a set of thousands of them is not held whole to report ten (`Counted` in
`key_set.rs`; decided 2026-12-28). With these caps, the most vcrd prints for a
credential at the default limits is under a megabyte, plus the length of the credential's
own values; `vcrd-cli/tests/output_size.rs` holds it to that for each output format. `text`
pads a table's columns to their widest cells, all but the last, so a value's column is
always the last.

An RSA key in a JWK, the header's `jwk` or a key set member, has the length of its modulus
checked against its cap, from the octets of `n`, before `rsa` builds the key: building it
computes the modulus's Montgomery parameters, and the arithmetic of every proof with it
grows with the modulus (§8, "A JWK's key"; §10 [Q4]).

An input over a cap is attributed to the caller's policy, exit 5 (§6): the input is not
malformed, since the standards set no such limits, and vcrd could process it; a setting
the caller controls rejected it, and the finding names the limit, its value and what was
found (decided 2026-09-29).

Parsing reports what it can around a failure rather than stopping at the first
(REQUIREMENTS §6). Each segment is decoded and parsed on its own, so a bad payload does
not hide the header. Trailing ASCII whitespace after a compact JWS, which RFC 7515 §7.1
does not provide for but a file usually ends with, is ignored and reported as an
informational finding; leading whitespace is not. An input in JWS JSON serialization
(RFC 7515 §7.2) is recognized and named, attributed to vcrd, until [F1].

The prototype parsed both JSON segments before checking depth, so its configurable depth
cap bounded nothing; it also reported the depth of the *encoded* token, which is always 0
("Answered as a side effect").

### Values the standards constrain

- **URLs.** VCDM 2.0 §2 defines a URL by the WHATWG URL Standard, and `url` implements
  it. A value that does not parse is an error (`inspect.url_invalid`, or
  `inspect.issuer_invalid` for the issuer). A value that parses only after the parser
  corrected it, which the URL Standard calls a validation error and asks conformance
  checkers to report, is a warning naming each correction (`inspect.url_nonconforming`).
  Comparisons, such as `iss` against `issuer`, use the strings as written, never the
  parsed form: the parser normalizes case and path segments, and RFC 7519 §2 compares
  StringOrURI values without canonicalization.
- **Date-times.** VCDM 2.0 §4.9 requires XML Schema 1.1 `dateTimeStamp` values. vcrd
  matches the lexical form against the standard's own grammar (XML Schema 1.1 Part 2
  §3.4.28, fragment rules [56]–[63]), transcribed as a regular expression, then builds the
  instant with `time` (`vcrd-core/src/vcdm.rs`, `date_time_stamp`). Where the two
  standards differ, XML Schema is followed (decided 2026-10-01), each difference with a
  test:

  | Lexical form | RFC 3339 | XML Schema | vcrd |
  |---|---|---|---|
  | lowercase `t` or `z` | allowed (§5.6) | rejected | `inspect.date_time_invalid`, `valid_rfc3339: true` |
  | a space in place of `T` | allowed by a note in §5.6, not the grammar | rejected | the same |
  | second 60 (a leap second) | allowed | rejected | the same |
  | offset beyond ±14:00 | allowed | rejected | the same |
  | `24:00:00`, the end of a day | rejected | allowed | read as 00:00:00 of the next day |
  | negative years | rejected | allowed | read, down to -9999 |
  | years beyond 9999 | rejected | allowed | `inspect.date_time_unrepresentable`, attributed to vcrd |
  | more than nine fractional digits | allowed | allowed | truncated to nanoseconds; the value as written is kept |

  `valid_rfc3339` in the finding marks a value `time`'s RFC 3339 parser accepts, which
  follows §5.6's notes as well as its grammar. If such values turn up in credentials in
  use, the rule is to be revisited in favor of RFC 3339.

### Where injected items are consulted

| `Context` item | Consulted by |
|---|---|
| limits | parse |
| clock, clock skew | inspect, for the credential's validity period; the runner in verify, for each proof's own times |
| algorithm policy | the proof suite |
| key store, embedded-key opt-in | key resolution |
| expected challenge and domain | verification of presentations (not yet designed) |
| redaction designations | claim rendering (§7) |
| the input's origin, and the key set's | no phase: passed to the `Report` as given |

Key resolution belongs to neither trait. The format supplies hints and the suite receives
a resolved key; a format that resolved keys would be deciding what to trust (finding 4).

### `vcrd-cli`

1. Parse arguments.
2. Resolve settings under REQUIREMENTS §8's precedence — flag, environment variable,
   configuration file, built-in default — resolving redaction designations per path. The
   `config` crate merges the sources (`vcrd-cli/src/settings.rs`); vcrd finds the file,
   rejects a key in it that is no setting, and passes each flag given as an override.
3. Read the input from the file or standard input.
4. Build the `Context`: a system clock unless `--now` is given, the key store from the
   caller's key file, and so on.
5. Call core's `inspect` or `verify`.
6. Map the `Report` to the output schema (§6).
7. Render it as `json`, `text`, or `plain`, at the verbosity level asked for. The stderr
   warning for `--unsafe`, and the one for an opt-in the environment or the file turns on,
   are printed once the settings are known, before any output, and repeated in the
   result's `warnings`. No output setting changes the exit code.
8. Compute the exit code (§6) and exit.

An error in steps 1–3 skips to step 6 with the error slot filled, so the output is still
one JSON document.

### The boundary between the crates

Into core: bytes, a `Context`, and a `Registry`. Out of core: a `Report`, and rendered claim
values together with the record of what was revealed (§7). Nothing that crosses is
serializable, and nothing reveals a claim value without being recorded.

## 5. Extension points

### The two traits

```rust
// Design sketch.
pub trait CredentialFormat {
    fn id(&self) -> FormatId;
    fn detect(&self, bytes: &[u8]) -> Detection;
    fn parse(&self, bytes: &[u8], ctx: &Context) -> PhaseOutcome<ParseOutput>;
    fn inspect(&self, parsed: &ParseOutput, ctx: &Context) -> PhaseOutcome<InspectOutput>;
}

pub trait ProofSuite {
    fn id(&self) -> SuiteId;
    fn verify(&self, input: &ProofInput<'_>, ctx: &Context) -> (ProofOutcome, Vec<Finding>);
}
```

Responsibilities:

- **A format** detects its input, parses it into a `Document` and its `FormatDetail`,
  locates each proof and the key hints for it, hands back any credentials it finds inside
  as `ContainedInput`s, performs inspection, defines which of its fields are claims, and
  supplies the path notation for redaction designations (REQUIREMENTS §16 item 18). It
  never resolves keys, dispatches contained credentials, or decides trust.
- **A suite** applies the algorithm policy, binds the algorithm to the key type, refuses
  a critical extension it does not implement, computes the bytes the signature covers,
  and calls the primitives. It never sees key provenance.
- **The phase runner** — neither trait — resolves keys, records provenance, applies the
  blocking rule, compares each proof's own times with the clock, and lists what was not
  evaluated.

### Who computes the signed bytes

The suite. For JOSE the computation is the identity over `header.payload`, which is why
the prototype could have the format do it. For Data Integrity it depends on the
cryptosuite: the W3C *Data Integrity EdDSA Cryptosuites v1.0* Recommendation has
`eddsa-rdfc-2022` canonicalize with RDF Dataset Canonicalization (§3.2.3) and
`eddsa-jcs-2022` with the JSON Canonicalization Scheme (§3.3.3). A format that computed
the bytes would have to dispatch on cryptosuite name (finding 4).

So `ProofInput` must carry what each kind of suite needs — detached bytes for JOSE, the
unsecured document and proof options for Data Integrity — and becomes an enum, on the
same terms as the enums in §3: no `#[non_exhaustive]`, so that adding a kind breaks every
suite that matches on it. The Data Integrity side is open until that path is designed
(§10 [Q1]). `ProofInput` does not carry key provenance, which the prototype passed and no suite
read (finding 4).

### Injected traits

- **`Clock`** — the current time. A system implementation exists behind `std-clock` (§2).
- **`KeySet`** — caller-supplied key material, from which the caller-supplied key is
  chosen by its proof (§8): a value in the `Context` rather than a trait, a JWK Set parsed
  by `KeySet::parse` with its `KeySetChecks` (milestone 2, DEVELOPMENT-PLAN.md, decided
  2026-11-16 and 2026-11-24). A trait comes back if keys
  must come from somewhere a value cannot hold, such as a key-management service.
- **Still to come** (REQUIREMENTS §6, §12): a DID resolver, a JSON-LD context loader, an
  HTTPS trust anchor, and a random source for proof generation.

### Dyn compatibility

The registry behind `vcrd formats` and `vcrd suites` holds `Box<dyn CredentialFormat>` and
`Box<dyn ProofSuite>`, so both traits must be dyn-compatible: no generic methods, no
associated constants, no methods returning `Self`. Associated types are permitted, but a
trait object must fix them, which a registry of formats with different output types
cannot do. Hence per-format output is a closed enum (§3). Methods taking
borrowed inputs such as `ProofInput<'a>` are fine. The prototype confirmed all of this by
construction (finding 4).

### Adding a format

1. Add a Cargo feature in `vcrd-core` and a `FormatDetail` variant.
2. Implement `CredentialFormat` and register it.
3. Define which fields are claims, and the path notation for them. A format whose payload
   is a VCDM 2.0 credential calls the shared checks in `vcrd-core/src/vcdm.rs` from its
   `inspect`, and joins the `cfg` that compiles that module.
4. Add the canonical example and the required negative fixtures (REQUIREMENTS §11).
5. Review against the format's normative text, with each gap a test seen to fail and then
   to pass (REQUIREMENTS §11).
6. Check the format's terminology against the glossary (REQUIREMENTS §15).
7. Nothing to add to CI: the new feature joins the supported builds, which cargo-hack
   reads from `Cargo.toml` (§2). Keep it within §2's rules.

### Adding a proof suite

1. Add a Cargo feature and implement `ProofSuite`.
2. Add its algorithms to the algorithm-to-key-type table, with weak-key criteria (§8).
3. Add fixtures for algorithm confusion, an unsupported algorithm, and a policy
   rejection (REQUIREMENTS §11).
4. Steps 5–7 above.

## 6. vcrd command (vcrd-cli) Output

### The envelope

Every invocation emits one JSON document (REQUIREMENTS §9). Its keys, with the
prototype's name where it differs:

**Always present:**

| Key | Content |
|---|---|
| `schema_version` | `0` during initial development (REQUIREMENTS §9) |
| `status` | a one-word summary naming the earliest failed phase — lossy: it cannot express "expired but correctly signed", and consumers should read `phases` |
| `exit_code` | the process exit code, so that stdout alone carries it |
| `reveals` | every path shown in cleartext or hashed (§7), with the key it is relative to (`credential.claims` or `format.header`); the prototype had a boolean, `unsafe_cleartext` |
| `warnings` | each warning vcrd also writes to stderr, such as `--unsafe`'s, as a code and message; `[]` when there are none |
| `input` | its origin, as the access mode gives it (`source`, and `path` for a file), byte length, nesting depth of the decoded payload, detected format |
| `phases` | per phase: outcome, what blocked it if not reached, and each kind of finding once, by code |
| `proofs` | per proof: suite, declared algorithm, outcome, key provenance, and the proof's validity against its own times — present for failed verification too |
| `findings` | code, phase, attribution, severity, and typed detail |
| `not_evaluated` | what was not checked, and why |
| `contained` | one nested result per credential found inside this one, in the same shape as the enclosing document, each with its own `phases`, `proofs`, `findings` and `not_evaluated`; `[]` for a bare credential |

**Present when applicable:**

| Key | Content |
|---|---|
| `error` | a caller error: code and message |
| `configuration` | once the settings are known, the configuration file read and each value the file, the environment or a flag gave, with its source; once for the run |
| `key_set` | the caller's key set, when verify read one: its path, byte length, member count, and the checks it was read under; once for the run, so never in a contained result |
| `format` | format identifier, profile, and the securing mechanism's header, one entry per value as for the claims |
| `credential` | the `Document` fields for this object — a credential or a presentation, per its `kind` — with claims rendered per §7 |

A key with no value is omitted, whether it does not apply or applies and has none, in the
envelope and in a finding's `detail` alike; the one `null` is a credential's own JSON
`null`, shown as a value (§10 [Q2]). [docs/output.md](docs/output.md) explains the keys
and values for readers of the output, starting with `status` and `phases`.

### Mapping

`vcrd-cli` owns one serializable type per schema object, filled from core's types by an
explicit function; `FindingDetail` maps to JSON by one match arm per variant, tagged by a
`type` field, and one pass then drops the members that have no value. Renaming a field in
core therefore breaks the mapping's compilation instead of silently changing the schema.
In the prototype this was 390 lines in one file, and mechanical (finding 2).

All three renderers — `json`, `text` (tables), and `plain` — consume this same view, so no
format can bypass redaction or show data another lacks. JSON prints all of it; `text` and
`plain` print the sections `--verbosity` chooses, from one list (`vcrd-cli/src/text.rs`),
so the two always show the same information, and they escape every control and
bidirectional-reordering character taken from the input. `text` is the default format.
[docs/output.md](docs/output.md) documents the formats and levels. Accessibility
conventions are in REQUIREMENTS §8; there is no color.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | every requested phase passed |
| 1 | caller error: unreadable input, invalid flag |
| 2 | parse failed |
| 3 | inspect failed |
| 4 | verify failed |
| 5 | rejected by caller policy |
| 6 | not supported by vcrd |

The rule runs over the error-severity findings of the whole result, the enclosing document
and everything in `contained` together: any attributed to vcrd gives 6; otherwise any
attributed to caller policy gives 5; otherwise the earliest failed phase anywhere in the
result gives 2, 3, or 4 (REQUIREMENTS §8). `status` names that phase. So a presentation
whose holder proof verifies but whose second credential is expired exits 3, and the
per-credential detail is in `contained`. Errors attributed to the environment, such as missing key material,
take the phase's code. `--verbosity 0` prints nothing, leaving the code as the entire
answer, which cannot express partial success.

## 7. Redaction mechanism

REQUIREMENTS §8 specifies the behavior. The mechanism:

```rust
// Design sketch.
pub struct ClaimValue(/* one scalar leaf */);   // no Serialize; Debug prints only the type
```

- **`Debug` is written by hand** to print only the value's type (`<string>`). A derived
  `Debug` would print the value, and so would a derived `Debug` on any structure containing
  one. The prototype's is at `vcrd-core/src/redact.rs:56` on the spike branch.
- **Core exposes no public accessor for a claim's plaintext.** Its one rendering operation
  takes the designations — each path mapped to show, hash, or mask, defaulting to mask —
  and returns the rendered claims and header together with a record of every path shown
  or hashed. That record is the output's `reveals` key (§6), so a reveal cannot happen
  without being reported. `--unsafe` (level 1) designates every claim as shown, and
  `--unsafe=2` every cryptographic secret as well.
- **Three classes of value.** The format classes each value as metadata, always shown; a
  claim, masked by default; or a cryptographic secret, masked unless the caller asks for
  secrets as well as claims. Every value in the output carries its visibility:
  `non_sensitive` for metadata, and `masked` or `revealed` for a claim or a secret. The secrets vcrd recognizes are the private-key members of a
  `jwk` in a JOSE header, and a key set member's symmetric key, its `k`, which a key's
  `masked` lists when it is left out (`docs/output.md`); a secret among the claims is
  indistinguishable from any other claim, and is masked as one. `SymmetricKey`'s `Debug`,
  written by hand, shows the key's length alone. The header is rendered whole, each scalar classed, rather
  than flattened to leaves.
- This tightens the prototype, where a frontend obtained plaintext by constructing a
  public capability token and set the reveal marker separately, in a different function,
  with nothing requiring the two to agree (finding 3).
- **Everything derived from credential content is a `ClaimValue`.** The `Document` holds
  every scalar as a leaf, and the format classes each leaf as a claim, masked by
  default, or as metadata, always shown. The `Document`'s named plain fields — issuer,
  types, validity bounds — hold metadata only; a claim never becomes one. The prototype
  held the subject identifier as a plain string and printed it in cleartext while
  masking the identical claim (finding 3).
- A masked value renders as its type; a hashed value as a truncated digest whose
  construction is open (REQUIREMENTS §16 item 18).

**Designations** travel from the flag, environment variable, or configuration file,
resolved per path by `vcrd-cli` (REQUIREMENTS §8), into the `Context`, and from there to
the rendering operation.

**Testing.** A fixture, `fixtures/canary.jwt`, carries a unique canary string in every
claim leaf and one in a private member of its header's `jwk`. For each of the three output
formats, each verbosity level and each `--unsafe` level, a test
(`vcrd-cli/tests/redaction.rs`) asserts that exactly the canaries that should be printed
are, and that none reaches stderr. The expected sets are computed from the levels, so the
test stays correct as they change; milestone 3 extends it to per-path designations. The
prototype's only such test covered JSON alone and checked two literal values (finding 3).

**What the mechanism cannot cover.** Its guarantee is about output channels — `Display`,
`Debug`, and serialization. A debugger reads memory directly: in the prototype, the
subject identifier appeared in cleartext in a CodeLLDB frame view, and a symmetric key's
octets appear in one today (`docs/debugging.md`). Core dumps are likewise outside it.

## 8. Key resolution, provenance, and algorithms

### Resolution

The rules are REQUIREMENTS §10's, stated in full under "Keys and proofs" below.
Resolution runs in the phase runner (§4) and records every source it consults, so that a
"no key material" finding can say where it looked. Two public keys are the same key when
their RFC 7638 JWK thumbprints are equal, and two symmetric keys when HMAC under the
declared algorithm makes them one key ("A JWK's key", below). The embedded key is parsed
into a typed JWK at the parse boundary (§3).

### Keys and proofs

The terms, used in this sense in the output and its documentation:

- **Embedded key** — a key a credential carries about its own proof, such as a JWS
  header's `jwk`. It is self-asserted. A holder's key, in `cnf`, is not one: it describes
  the holder.
- **Issuer key** — the key the issuer identifier gives. A `did:key` encodes it; other DID
  methods and URL issuers need resolution, which REQUIREMENTS §8's network opt-in governs.
- **Key set member** — one JWK of a JWK Set (RFC 7517 §5) the caller passes in: one key,
  with parameters, RFC 7517 §4's name for a JWK's JSON members, such as `kid`, `alg`,
  `use` and `key_ops`. The set is unordered.
- **Eligible member** — a key set member whose key type the declared algorithm takes
  (`ProofSuite::takes_key`) and whose own `alg`, `use` and `key_ops` allow the algorithm,
  `EdDSA` and `Ed25519` being one algorithm for an Ed25519 key: a member's parameters are
  the caller's policy (RFC 8725 §3.1). With `--key-set-checks strict`, the default, it
  must also have no `kid` or the header's, resolved as inspect resolves it, and an `alg`
  that does not name the algorithm by its other name.
- **Caller-supplied key** — the key, from the caller's key set (`ContextBuilder::key_set`,
  or `--key-set`), of the eligible member whose proof is correct: a proof is made with the
  key of every member whose key type the algorithm takes, eligible or not, and the set is
  unordered. With none, verify fails whatever is chosen, and the choice decides only which
  finding explains it: the member holding the issuer key, when eligible; otherwise the one
  key every eligible member holds; otherwise a refused caller-supplied key, which stands
  in the list so that the rules never fall back to the issuer key alone. A member whose
  key's proof is correct and which is not eligible is listed, refused, and named by a
  finding. DEVELOPMENT-PLAN.md, milestone 2, records the decisions of 2026-11-24.
- **Proof key** — a key the runner passes to a suite in `ProofInput` (§3), which carries no
  provenance: the suite does not know which kind of key it has.
- **Deciding proof key** — the proof key whose proof decides the outcome and the exit code.
- **Correct**, **incorrect**, **not attempted** — a proof's result with one proof key.
  Correct when the suite's cryptographic check holds for that key (for a JWS, the
  signature over the signing input, RFC 7515 §5.2), incorrect when it does not, and not
  attempted when the check was not made, with findings that say why. vcrd says *valid*
  only of time periods.
- **Refused** — a key that key resolution will not let decide the outcome: because of a
  property of the key (weak, an RSA modulus longer than the caller's limit, not a signing
  key, or a type vcrd does not support); because
  it is an embedded key alone and the caller has not opted in, or one of two embedded
  keys that differ; or, for a caller-supplied key, because it stands in when none is
  chosen, or because it is the key of a member that is not eligible.

The rules, which together make the table below:

1. When a caller-supplied key and an issuer key are both present, they must be the same
   key, whatever the issuer key's source; otherwise vcrd does not succeed, unless the
   caller opts in to letting its key override the issuer key (`KeyPolicy`,
   `--allow-key-override`), when a warning names the issuer key and its proof's
   result. When the credential names an issuer key, a caller-supplied key is thus a
   constraint on it, and adds no other way to succeed; when there is no issuer key, the
   caller-supplied key decides. RFC 8725 §3.8 has an application reject a JWT whose keys
   do not belong to its issuer.
2. The deciding proof key is the issuer key when it is present, and the caller-supplied
   key when the issuer key is not present or the caller has opted in to the override. The
   embedded key decides only when neither is present, and then only with the caller's
   opt-in.
3. vcrd may succeed only when the deciding proof is correct.

A refused caller-supplied key or a refused issuer key prevents success; the findings say
why. A refused embedded key is reported and otherwise treated as not present. A finding
that refuses a key that does not decide, such as an issuer key the override sets aside,
is a warning, so that the outcome is the rules' (`ProofKey::refusals` in
`vcrd-core/src/keys.rs`). A proof not
attempted for a reason specific to its key counts, for success, as incorrect. One not
attempted for a reason independent of the key, such as an `alg` vcrd does not implement
or a signature of the wrong length, means no proof is attempted with any key, and vcrd
does not succeed. Two different keys that both give correct proofs prevent success,
whatever the caller's opt-ins. That is not a hypothetical case: from any ECDSA signature,
public-key recovery computes a second public key under which the signature also verifies
(SEC 1 v2.0 §4.1.6). That key depends on the signature, so it cannot be inside the
credential the signature covers; it can come with the caller's keys
(`fixtures/different-keys-correct.jwt` and its key set). EdDSA has no counterpart, since
its challenge hashes the public key (RFC 8032 §5.1.7). The
rules are necessary, not sufficient: an inspect error, an expired `exp` or an
unimplemented `crit` still prevents success. An issuer key vcrd cannot obtain, such as one
for a DID method it does not resolve, is not present, so a caller-supplied key decides,
and the result says that the two were not compared (milestone 2, DEVELOPMENT-PLAN.md).

The table gives every combination of at most one key of each kind in which no two
different keys both give correct proofs. A key set supplies at most one caller-supplied
key: the key of the eligible member whose proof is correct, or, when there is none, the
one chosen to explain why (milestone 2). E, I and C say whether an embedded,
issuer and caller-supplied key is present (1) or not (0). E=I, E=C and I=C say whether
two present keys are the same key. E?, I? and C? say whether the proof with that key is
correct. S? says whether vcrd may succeed (Y), must not (N), or may only with the caller's
opt-in that lets that key decide: the embedded key alone (E), or the caller-supplied key in
place of an issuer key unlike it (C). Equality is transitive, so no row has exactly two of
the three equal. `keys::decide` in `vcrd-core/src/keys.rs` states the rules as one
function. Its unit test checks that the rows are every combination this paragraph
describes, once each, and checks each row's S? with each setting of the two opt-ins.

**Note: This table is read by `vcrd-core/src/keys.rs` and by
`vcrd-cli/tests/key_and_proof_table.rs`. Changes to this documentation will likely cause
code tests to fail, which will need to be fixed with code updates.**

| EIC | E=I | E=C | I=C | E? | I? | C? | S? | Situation |
|---|---|---|---|---|---|---|---|---|
| 000 | — | — | — | — | — | — | N | no keys available |
| 001 | — | — | — | — | — | Y | Y | caller-supplied proof key correct |
| 001 | — | — | — | — | — | N | N | caller-supplied proof key incorrect |
| 010 | — | — | — | — | Y | — | Y | issuer proof key correct |
| 010 | — | — | — | — | N | — | N | issuer proof key incorrect |
| 011 | — | — | Y | — | Y | Y | Y | issuer same as caller-supplied key, proof correct |
| 011 | — | — | Y | — | N | N | N | issuer same as caller-supplied key, proof incorrect |
| 011 | — | — | N | — | Y | N | N | caller-supplied key differs from issuer key |
| 011 | — | — | N | — | N | Y | C | issuer proof key incorrect even though caller-supplied key is correct |
| 011 | — | — | N | — | N | N | N | both the caller-supplied proof key and the issuer proof key incorrect |
| 100 | — | — | — | Y | — | — | E | embedded proof key correct, but embedded key alone requires opt-in for success |
| 100 | — | — | — | N | — | — | N | embedded proof key incorrect |
| 101 | — | Y | — | Y | — | Y | Y | embedded same as caller-supplied proof key, proof correct |
| 101 | — | Y | — | N | — | N | N | embedded same as caller-supplied proof key, proof incorrect |
| 101 | — | N | — | Y | — | N | N | caller-supplied proof key incorrect has precedence over embedded key correct |
| 101 | — | N | — | N | — | Y | Y | caller-supplied proof key correct has precedence over embedded key incorrect |
| 101 | — | N | — | N | — | N | N | both the caller-supplied proof key and the embedded proof key incorrect |
| 110 | Y | — | — | Y | Y | — | Y | embedded same as issuer proof key, proof correct |
| 110 | Y | — | — | N | N | — | N | embedded same as issuer proof key, proof incorrect |
| 110 | N | — | — | Y | N | — | N | issuer proof key incorrect has precedence over embedded key correct |
| 110 | N | — | — | N | Y | — | Y | issuer proof key correct has precedence over embedded key incorrect |
| 110 | N | — | — | N | N | — | N | both the issuer proof key and the embedded proof key incorrect |
| 111 | Y | Y | Y | Y | Y | Y | Y | all keys match and proof key correct |
| 111 | Y | Y | Y | N | N | N | N | all keys match and the proof key incorrect |
| 111 | Y | N | N | Y | Y | N | N | caller-supplied key differs from issuer key |
| 111 | Y | N | N | N | N | Y | C | issuer/embedded key incorrect even though caller-supplied key is correct |
| 111 | Y | N | N | N | N | N | N | both the caller-supplied proof key and the issuer/embedded proof key incorrect |
| 111 | N | Y | N | Y | N | Y | C | issuer proof key incorrect even though caller-supplied/embedded proof key correct |
| 111 | N | Y | N | N | Y | N | N | caller-supplied key differs from issuer key |
| 111 | N | Y | N | N | N | N | N | both the caller-supplied/embedded proof key and the issuer proof key incorrect |
| 111 | N | N | Y | Y | N | N | N | issuer/caller-supplied proof key incorrect has precedence over embedded key correct |
| 111 | N | N | Y | N | Y | Y | Y | issuer/caller-supplied proof key correct has precedence over embedded key incorrect |
| 111 | N | N | Y | N | N | N | N | both the issuer/caller-supplied proof key and the embedded proof key incorrect |
| 111 | N | N | N | Y | N | N | N | issuer and caller-supplied proof keys incorrect, though the embedded proof key is correct |
| 111 | N | N | N | N | Y | N | N | caller-supplied key differs from issuer key |
| 111 | N | N | N | N | N | Y | C | issuer proof key incorrect even though caller-supplied proof key correct |
| 111 | N | N | N | N | N | N | N | three different proof keys, all incorrect |

`vcrd-cli/tests/key_and_proof_table.rs` reads this table and checks vcrd against every
row, with each setting of the two opt-ins, from inputs it builds at run time
(DEVELOPMENT-PLAN.md, milestone 2). `fixtures/README.md` lists committed inputs that
show some of the rows at work.

### `did:key`

The identifier is decoded with multibase (base58btc, prefix `z`), then an unsigned-varint
multicodec prefix names the key type:

| Multicodec | Name | Decoded | Usable | Source |
|---|---|---|---|---|
| `0xed` | ed25519-pub | yes, 32 bytes | yes | did:key v0.9 |
| `0x1200` | p256-pub | yes, compressed SEC1, 33 bytes | yes | did:key v0.9 |
| `0x1201` | p384-pub | yes, compressed SEC1, 49 bytes | yes | did:key v0.9 |
| `0x1202` | p521-pub | yes, compressed SEC1, 67 bytes | yes | the multicodec registry (draft); not in did:key v0.9's table |
| `0xe7` | secp256k1-pub | named only | no — ES256K is a named follow-on (§10 [C4]) | did:key v0.9 |
| `0x1205` | rsa-pub | named only | no | the multicodec registry |
| `0x1203` | ed448-pub | named only | no — Ed448 is not planned (§10 [C3]) | the multicodec registry |
| `0xec` | x25519-pub | named only | never — a key-agreement key | did:key v0.9 |
| `0x1204` | x448-pub | named only | never — a key-agreement key | the multicodec registry |

A codec vcrd can name but not use fails by name and is attributed to vcrd — REQUIREMENTS
§10's by-name principle applied to key types. A key-agreement codec is attributed to the
input instead, as `verify.did_key_not_for_signing`: RFC 8037 §3.2 forbids signing with
X25519 and X448 keys. An Ed25519 key must be the canonical encoding of its point (RFC 8032
§5.1.3), which `curve25519-dalek` does not check, so vcrd encodes the point again and
compares; another encoding of the same point would give another `did:key` and thumbprint.
A P-256, P-384 or P-521 key is a compressed SEC1 point (SEC 1 v2.0 §2.3.3), the form
did:key v0.9's table gives and the multicodec registry names: an uncompressed point is
refused for its length, and an x not less than the field's modulus, or not on the curve,
as not a point. So is a first octet other than `0x02` or `0x03` (SEC 1 v2.0 §2.3.4 step
2.3), such as `0x05`, a "compact" point of x alone that `sec1` 0.8.1 reads at the same
length (found in milestone 2's review). A compressed point has one encoding, so the key has one `did:key` and,
through its JWK, one thumbprint. The Source column says where each code comes from: the
codes did:key v0.9's table lists, or the multicodec registry's table, which vcrd follows
for P-521 as an extension of the method.
A component before the multibase value, which did:key v0.9's Create algorithm reads as a
version and its syntax does not have, is reported as `version_present`.

### A JWK's key

A header's `jwk` and a key set member are read as RFC 7517 and RFC 7518 §6 define them,
each in one encoding only, so that one key has one thumbprint (RFC 7638), by which vcrd
compares public keys (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-11-29, 2026-12-01
and 2026-12-04):

- An Ed25519 key's `x` is 32 octets of strict base64url, the canonical encoding of its
  point (RFC 8037 §2), as in a `did:key`.
- An EC key's `x` and `y` are strict base64url of exactly the curve's coordinate length
  (RFC 7518 §6.2.1.2–6.2.1.3), and together a point on the curve: coordinates split one
  octet early, `x` one octet short and `y` one long, would otherwise give the same point
  under another thumbprint. A curve vcrd does not verify, such as `secp256k1`, is read,
  and refused by type.
- An RSA key's `n` and `e` are Base64urlUInt, strict base64url in the fewest octets, with
  no leading zero octet (RFC 7518 §2, §6.3.1.1), for the same reason. RFC 8017 §3.1 sets
  the rest: an odd `n`, and an odd `e` of at least 3 and less than `n`. `rsa` refuses an
  `e` above 2^33 − 1, which RFC 8017 allows, so vcrd reads such a key and refuses it by
  type. A modulus longer than `Limits::max_rsa_modulus_bits`, 4096 bits by default, is
  not built (§4): the header's `jwk` is refused (`too_large`), with
  `verify.key_too_large`, attributed to caller policy, and a key set member is one
  RFC 7517 §5 says to ignore. `rsa`'s own bounds, 1024 to 8192 bits, do not apply: vcrd
  passes its own range to `PublicKey::new_with_size_limits` (`src/public_key.rs` in
  `rsa` 0.10.0), so that a shorter modulus is read and reported weak ("Weak keys",
  below), and the limit is the caller's.
- A symmetric key's `k`, in a key set member only, is strict base64url (RFC 7518
  §6.4.1), with no padding and no stray trailing bits, so that one key has one spelling;
  an empty `k` is a key of 0 bits. It has no thumbprint, which would be an unsalted hash
  of the secret. HMAC pads a key shorter than its hash's block with zero octets and hashes
  a longer one (RFC 2104 §2), so two different `k` can be one HMAC key, such as a key and
  that key with a zero octet appended. Members whose keys HMAC makes one under the
  declared algorithm are one key, listed with the shortest `k`, ties broken by the least,
  so that the members' order does not show; `verify.key_set_key_repeated` names them when
  the set is read, with the algorithms under which they are one key. A header's `jwk`
  with `kty` `oct` is `inspect.jwk_invalid`: RFC 7515 §4.1.3 makes `jwk` a public key.
- Of any key type, a member the thumbprint covers is not a key when it holds a quotation
  mark, a reverse solidus or a control character, which JSON must escape: RFC 7638 §3.3
  defines no thumbprint for it, and no key type's values hold one (`key_invalid`; found
  in milestone 2's review). RFC 7638 §3.3 explains, "This is not expected to limit the
  applicability of this specification, in practice, as the members of JWK representations
  are not expected to use any of these characters."

### The provenance record

Shown for the fixture `fixtures/embedded-jwk.jwt`, where the credential carries another
key, which signed it, but names a `did:key` issuer for a different key:

```bash
vcrd verify fixtures/embedded-jwk.jwt --now 2026-10-01T00:00:00Z --format json | jq '.proofs[0].key_provenance'
```

```json
{
  "deciding": 0,
  "keys": [
    {
      "kinds": ["issuer_identifier"],
      "method": "did:key",
      "thumbprint": "0kK-Zjs_vVav2Mgu9S8siRJe5kiAirSKcKbBklPk90c",
      "jwk": { "crv": "Ed25519", "kty": "OKP", "x": "mr_OeAx1DyiX4A43ybyqSq5M1eqR4HqXxtw69t3R2c0" },
      "proof": "incorrect"
    },
    {
      "kinds": ["credential_embedded"],
      "location": "header.jwk",
      "thumbprint": "_i3gzFWABuHlZnuT9FBtp8CVlJ57CcWpTPwviZ2m1ms",
      "jwk": { "crv": "Ed25519", "kty": "OKP", "x": "dmVW__tsfsOxTi_nA17JMexgwC2vIwXdN2ouKk5wJDs" },
      "proof": "correct"
    }
  ]
}
```

`keys` lists each distinct key once, compared by thumbprint, or a symmetric key as "A
JWK's key" says, with every kind of key it is: a credential whose embedded key is its issuer key has one entry, of both kinds, with
the issuer key's `method` and the embedded key's `location`. `deciding` is the index of
the deciding proof key, absent when no key decides; the proof's `outcome`, beside
`key_provenance`, is its proof's result, here `incorrect`. A refused issuer key still
decides, so that no other key can. A `did:key` of a type vcrd names, or does not know, but
cannot use is the issuer key, refused (`type_unsupported`, or `not_for_signing` for a
key-agreement key), with no thumbprint or JWK, since vcrd does not decode it; a malformed
`did:key`, or an issuer whose method vcrd does not resolve, gives no issuer key. An issuer
key vcrd cannot obtain is `verify.issuer_key_not_obtained`, a warning attributed to vcrd,
when another key decides, and `verify.issuer_method_unsupported`, an error, when none
does.

The embedded keys are the header's `jwk` and, when there is no issuer key, the `did:key`
the header's `kid` names, at `header.kid`; when the issuer key is present, `kid` is
inspect's to check (VC-JOSE-COSE §4.1.1). A `jwk` and a `did:key` `kid` of the same key
are one entry, at `header.jwk`. Two embedded keys not known to be the same key are both
refused (`embedded_keys_differ`), since neither may decide even with the caller's
opt-in; where that is why no key decides, `verify.embedded_keys_differ` is an error
attributed to the input. A credential with no issuer identifier that carries an embedded
key is not blocked for want of key material, unless it is a document vcrd does not read,
such as VCDM 1.1's encoding. When no key may decide and no other finding says why,
`verify.no_key_material` does, so that verify never passes without a deciding proof key.

`kinds` takes its values from an open enumeration, so consumers must accept values they
do not recognize. Its values and their guarantees:

| Kind | Meaning | What it does *not* establish |
|---|---|---|
| `caller_supplied` | key material the caller passed in | anything beyond the caller's own assertion that it belongs to the issuer |
| `issuer_identifier` | derived from the issuer identifier the credential names; the credential cannot use a different key while naming this issuer | who controls that identifier |
| `credential_embedded` | a key the credential carries about itself, which decides only because the caller opted in | anything — it is bound to nothing |

A key of several kinds has the guarantees of each. Each key's `proof` is its proof's
result with it as the proof key. The proofs with keys other than the deciding proof key
are additional information: they apply the same algorithm policy and key-type binding,
decide the outcome only as the rules above say, and are `not_attempted` when they cannot
be made, as for a key type vcrd does not implement. The same key gives the same result,
so a key is proved once whatever its kinds. `refused` says why a key may not decide:
`weak_key`, `not_for_signing`, `type_unsupported`, `embedded_key_alone` for an embedded
key alone without the caller's opt-in, or `embedded_keys_differ`; a key's own property
comes first.

An embedded key unlike the issuer key is a warning, `verify.embedded_key_mismatch`,
attributed to the input: RFC 7515 §4.1.3 makes `jwk` the key that signed. An embedded
proof that is correct while the deciding proof is not, the two keys known to differ, is
key substitution, a second warning, `verify.embedded_key_proof_correct`: the deciding
proof's findings already fail verify, and this one says what the embedded key shows. Any
other correct proof with a key that does not decide is
`verify.non_deciding_key_proof_correct`, a warning attributed to the input, with the key
and why its proof does not count: its refusal, or `another_key_decides`. A correct
deciding proof whose key is symmetric is `verify.symmetric_proof`, a warning attributed to
the input, which chose a MAC: any holder of the key could have made the MAC, the caller
included (RFC 7515 §10.5), and who holds it is what a trust layer would need to know, which
vcrd cannot (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-12-06). When there is no
issuer key, the embedded key is refused without the caller's opt-in,
`--allow-embedded-key`: `verify.embedded_key_refused`, attributed to the caller's policy
(exit 5), since the opt-in that would allow it is the caller's. Findings
name each key as `keys` does, by its `kinds`, `method` or `location`, and `thumbprint`.

Inspect reports a `jwk` that is not a public key vcrd can read (`inspect.jwk_invalid`), one
whose key type it does not know (`inspect.jwk_kty_unsupported`, a warning attributed to
vcrd, since a later standard may define the type), and one carrying private-key members
(`inspect.jwk_private_key`). None of these blocks verify. A symmetric key (`kty: oct`) in a
header is reported and is not listed in `keys`: it is secret, and the output is often
shared more widely than the input. One from the caller's key set is listed, with no
thumbprint: its `jwk` holds its `kty` alone, and its `k` only at `--unsafe=2` (§7).

| Situation | `keys` | `deciding` |
|---|---|---|
| `did:key` issuer only | `issuer_identifier` | the issuer key |
| caller-supplied key set | `caller_supplied` | the caller-supplied key |
| caller-supplied `oct` key, MAC correct | `caller_supplied`, no thumbprint, `jwk` its `kty`, `masked: ["k"]`; `verify.symmetric_proof` | the caller-supplied key |
| embedded key equals the `did:key` | one key, `issuer_identifier` and `credential_embedded` | that key |
| embedded key differs, and signed | `issuer_identifier`, `proof: incorrect`; `credential_embedded`, `proof: correct`; the mismatch and key-substitution warnings | the issuer key |
| `did:key` of a type vcrd cannot use, beside an embedded key that signed | `issuer_identifier`, `refused: type_unsupported`, no thumbprint; `credential_embedded`, `proof: correct`; `verify.non_deciding_key_proof_correct`, `another_key_decides` | the issuer key |
| embedded only, caller opted in | `credential_embedded`; with an issuer key vcrd cannot obtain, `verify.issuer_key_not_obtained` | the embedded key |
| embedded only, no opt-in | `credential_embedded`, `refused: embedded_key_alone`; the refusal is its own finding, `verify.embedded_key_refused`, and a correct proof `verify.non_deciding_key_proof_correct` | absent |
| two embedded keys that differ, caller opted in | two `credential_embedded` keys, `header.jwk` and `header.kid`, each `refused: embedded_keys_differ`; `verify.embedded_keys_differ` | absent |

### Algorithms

| Algorithm | Key type | Crate |
|---|---|---|
| Ed25519 (RFC 9864 §2.2) | OKP, Ed25519 | `ed25519-dalek`, using `verify_strict` |
| EdDSA, deprecated (RFC 9864 §4.1.2) | OKP, Ed25519 | as Ed25519, with `verify.algorithm_deprecated`, `info` |
| ES256 (RFC 7518 §3.4) | EC, P-256 | `p256`, with SHA-256 |
| ES384 | EC, P-384 | `p384`, with SHA-384 |
| ES512 | EC, P-521 | `p521`, with SHA-512 |
| RS256, RS384, RS512 (RFC 7518 §3.3) | RSA | `rsa`, RSASSA-PKCS1-v1_5 with SHA-256, SHA-384 or SHA-512 |
| PS256, PS384, PS512 (RFC 7518 §3.5) | RSA | `rsa`, RSASSA-PSS with SHA-256, SHA-384 or SHA-512, MGF1 on the same hash, and a salt as long as the hash's output |
| HS256, HS384, HS512 (RFC 7518 §3.2) | oct | `hmac`'s `Hmac` with SHA-256, SHA-384 or SHA-512, compared by `Mac::verify_slice` |

- **The algorithm is checked, never obeyed.** The header's `alg` resolves only to an
  algorithm the caller's policy permits and the resolved key supports.
- **`none` is always rejected**, and never treated as a policy question.
- **Unsupported and policy-rejected are evaluated independently**, and both are reported
  when both apply (finding 5).
- **The caller's policy is an allowlist** of IANA's JWS algorithm names
  (`vcrd-core/src/algorithms.rs`, with the date they were read): `Context::algorithms`,
  and `--algorithms` in the CLI. Without one, every supported algorithm is allowed and
  nothing is rejected by policy. An algorithm the list does not allow is
  `verify.algorithm_not_allowed`, attributed to the caller's policy, and no proof is made
  with it, with any key. `EdDSA` and `Ed25519` are one algorithm for an Ed25519 key, so
  either name allows either. A name outside the registry, and `none`, are caller errors.
  When the algorithm itself is refused, no member of a key set is tested, so
  `verify.caller_key_not_found` is not reported (DEVELOPMENT-PLAN.md, milestone 2,
  decided 2026-11-28).
- **A critical extension the suite does not implement fails verify**, attributed to vcrd
  (RFC 7515 §4.1.11). The signature is still checked over the usual signing input and its
  outcome reported, for the information. An extension that changes what was signed, as
  RFC 7797's `b64: false` does, also leaves the payload unencoded, which parse rejects
  before verify runs; a failed check is reported as for any other JWS. The suite
  implements no extension yet. Whether `crit` itself is well-formed is inspect's
  question.
- **The resolved key's type must match the algorithm's**, its `kty` and its curve.
  Otherwise the result is `verify.key_type_mismatch`, attributed to the input, and no
  proof is made with that key. This is the defense against algorithm confusion: a token
  HMAC-signed with the issuer's public key is rejected here
  (`fixtures/algorithm-confusion.jwt`), not as an unsupported algorithm, because HS256
  *is* supported (finding 5); an ES384 token whose key is on
  P-256 is rejected here too (`fixtures/key-curve-mismatch.jwt`). The suite verifies
  each pair of algorithm and key type it implements in an arm of its own, and any other
  key is one the algorithm does not take; the key types each algorithm's definition names
  (`ProofSuite::takes_key`) go in the finding, and a test holds the two to agree.
- **An ECDSA signature is R and S side by side**, each the length of the curve's order
  (RFC 7518 §3.4), not a DER encoding; any other length is `verify.signature_length`. An r
  or s of 0, or not less than the order n, is `verify.signature_scalar_out_of_range`
  (FIPS 186-5 §6.4.2). An s above n/2 is accepted, as FIPS 186-5 accepts it: anyone can
  turn (r, s) into (r, n − s), and either verifies, so an ECDSA JWS's bytes do not
  identify a credential, and no consumer should treat them as if they did
  (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-11-29).
- **An RSA signature is k octets, and as an integer less than the modulus n** (RFC 8017
  §8.1.2 and §8.2.2, steps 1 and 2), k being the modulus's length in octets. Any other
  length is `verify.signature_length`, and a signature not less than n is
  `verify.signature_scalar_out_of_range`, RFC 8017 §5.2.2's "signature representative out
  of range". `rsa` checks both too, but with the one error it gives every failure, so vcrd
  checks them first, to name them. A PSS signature's salt is as long as the hash's output
  (RFC 7518 §3.5), and one with another salt length is `verify.signature_invalid`; a
  finding of its own is a potential future feature (DEVELOPMENT-PLAN.md, "Deferred past
  the first release").
- **An HMAC key is at least as long as its hash's output, and a MAC exactly as long**:
  256, 384 or 512 bits for HS256, HS384 and HS512 (RFC 7518 §3.2). The suite checks the
  key's length after its type and before the MAC's: a shorter key is
  `verify.key_too_short`, attributed to the input, and no proof is made with it; a MAC of
  another length is `verify.signature_length`. RFC 7518 §3.2 measures size, so a short
  key with zero octets appended meets the minimum. `hmac` compares the MAC (§2,
  "Constant-time handling"), and one that does not match is `verify.signature_invalid`.
- **One RSA key serves every RS and PS algorithm, and one symmetric key every HS
  algorithm.** RFC 8725 §3.1 has each key used with exactly one algorithm, but neither key
  says which, and only a key set member's own `alg` binds it to one (an eligible
  member's, above). An embedded key's `alg` binds nothing: the credential asserts it.

### Weak keys

REQUIREMENTS §10 requires rejecting key material that cannot bind a signature, reported as
its own finding. The criteria are checked at resolution, by one check,
`PublicKey::weakness`, wherever a key comes from: an issuer `did:key`, a `did:key` `kid`
and a header `jwk` give the key refused (`weak_key`), with no proof and `verify.weak_key`;
a key set member's is checked when the set is read, and is `verify.key_set_weak_key` or
rejects the set (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-11-29). HMAC's minimum is
the exception, checked by the suite (decided 2026-12-04; the HMAC row). The criteria:

| Algorithm | Criterion | Enforced by the crate? |
|---|---|---|
| EdDSA | a small-order public key is weak (`VerifyingKey::is_weak`); `verify_strict` also rejects a small-order signature point R, which vcrd checks first so that the finding names it (`verify.signature_small_order`). An S not less than the group order is invalid (RFC 8032 §5.1.7), and vcrd checks that too (`verify.signature_scalar_out_of_range`): `ed25519-dalek` accepts such an S when its `legacy_compatibility` feature is on, which Cargo turns on for the whole build if any crate in it asks | no — vcrd must check |
| ES256, ES384, ES512 | the identity point; P-256, P-384 and P-521 have cofactor 1, so no other point has small order | yes, and no encoding vcrd decodes can hold it: a `did:key`'s SEC1 encoding of it, `0x00`, has the wrong length, a JWK has no coordinates for it, and (0, 0) is not on these curves. `elliptic-curve` 0.14.3 also refuses it, in `PublicKey::from_sec1_point` |
| RS256 to RS512, PS256 to PS512 | modulus of at least 2048 bits (RFC 7518 §3.3 and §3.5, MUSTs); an odd exponent of at least 3, less than the modulus (RFC 8017 §3.1) | the exponent, yes: `rsa` 0.10.0's `PublicKey::new_with_size_limits` (`src/public_key.rs`) refuses an even, too small or too large one, and an even modulus, and vcrd reports the key invalid; the minimum modulus, no — vcrd passes its own range, and `PublicKey::weakness` checks it, with the criterion `modulus_too_short` (§10 [S1]) |
| HS256, HS384, HS512 | a key shorter than the hash's output, 256, 384 or 512 bits (RFC 7518 §3.2, a MUST) | no — and the suite checks it, not resolution: the minimum depends on the declared algorithm, which a key set does not know when it is read, and a 128-bit `oct` key may serve another algorithm, such as A128KW. A shorter key is `verify.key_too_short`, with no proof made with it, and is not refused (§10 [S2]) |

The prototype enforced none of the rows that need vcrd's own check (§10 [S1], [S2]).

## 9. Security traceability

Each threat in REQUIREMENTS §12, plus the output leak REQUIREMENTS §8 addresses, with the
mechanism and its status:

| Threat | Mechanism | Section | Status |
|---|---|---|---|
| false success through algorithm confusion | caller allowlist; `none` always rejected; algorithm bound to key type | §8 | allowlist and `none` implemented; tested by `vcrd-cli/tests/algorithms.rs` and the key and proof table with `--algorithms`. The binding to key type and curve implemented, and tested for every algorithm the suite names against every key type vcrd decodes (`vcrd-core/src/suites/jws.rs`) and by `fixtures/key-curve-mismatch.jwt`; RSA keys since milestone 2's slice 7, which only the RS and PS algorithms take, and `oct` keys since slice 8, which only the HS algorithms take, with HS256 keyed with an issuer's public key by `fixtures/algorithm-confusion.jwt` |
| false success through key substitution | the rules of §8's key and proof table; provenance, including the proof with the embedded key and `verify.embedded_key_proof_correct` | §8 | implemented for `did:key`, an embedded JWK and a caller's key set; tested by `vcrd-cli/tests/key_and_proof_table.rs` on inputs for every row of the table, built at run time, and two different keys with correct proofs by `fixtures/different-keys-correct.jwt` |
| false success through a weak key | per-algorithm criteria at resolution, HMAC's minimum in the suite; strict verification | §8 | implemented for EdDSA, ECDSA and RSA, for every key source; tested by `fixtures/weak-key.jwt`, `small-order-r.jwt` and `weak-key-rsa.jwt`, and in `vcrd-core/src/keys.rs` and `key_set.rs` for each source. HMAC's minimum since milestone 2's slice 8, for the key set, the one source of symmetric keys; tested by `fixtures/weak-key-hs256.jwt` and in `vcrd-core/src/suites/jws.rs` for each HS algorithm |
| false assurance from checks not performed | `not_evaluated` in every result | §3, §6 | implemented since milestone 1; every check and reason documented, tested by `vcrd-cli/tests/not_evaluated_reference.rs`, and each check's listing by `vcrd-core/tests/inspect.rs` |
| verification steered to fetch key material from an attacker-chosen location | the blocking rule stops verify on a dangerous inspect failure | §4 | designed; no case implemented |
| crash or exploit through malformed input | limits before JSON parsing; no panics; no `unsafe` (REQUIREMENTS §6) | §4 | implemented since milestone 1: the size and depth limits checked before the credential is parsed, and before the key set is, tested by `vcrd-core/tests/parse.rs` and `fixtures/deep-nesting.jwt`; `unsafe_code` forbidden, and `panic`, `unwrap_used`, `expect_used` and `indexing_slicing` denied outside tests, by the workspace's lints |
| resource exhaustion, including RDF canonicalization | structural limits; a bound on the result's size; a canonicalization budget | §4 | partial: the result's size bounded since milestone 3, tested by `vcrd-cli/tests/output_size.rs`; canonicalization deferred with Data Integrity |
| JSON-LD context substitution | pinned context cache; an unpinned context reported loudly | — | deferred with Data Integrity |
| leakage of claim values through output | masked by default; every reveal recorded; canary test | §7 | implemented since milestone 1, tested by `vcrd-cli/tests/redaction.rs` and `output.rs`; a symmetric key's `k` masked too, since milestone 2's slice 8 |
| network attacks: interception, SSRF, redirects | HTTPS only, resolved-address checks, size and redirect caps (REQUIREMENTS §12) | — | deferred; no network code yet |

## 10. Open and deferred items

The single list of open questions and to-do items about implementation, testing, and
project setup. REQUIREMENTS §16 keeps only open questions about vcrd's functionality; the
items it once held on these subjects are here, and each keeps its old number there,
struck through, pointing at its tag here.

Each item has a permanent tag: a letter for its group and a number within the group. A new
item takes the next number in its group. A closed item is struck through with its
resolution, as in REQUIREMENTS §16, rather than deleted, so that references to it stay
valid.

### [D] When development is far enough along

- **[D1] Replace references to the prototype** with references to the main implementation,
  including every "finding *N*" citation and every file and line on the spike branch.
- **[D2] Check the documented dependencies against the implementation**, in REQUIREMENTS
  and in §2. Where the implementation changed a dependency without changing vcrd's
  functionality, remove it from REQUIREMENTS, and either record it here if the change is
  significant or leave a comment in the code.
- **[D3] Documentation clean-up before release.** Applies to permanent markdown documents
  and comments in code, but not to documents that record the development process in
  `docs/reviews`. In addition to removing references to the prototype [D1], remove
  references to milestones. Work to be done in the future should refer to subsequent
  releases, not milestones. Remove writing quirks common to LLM generation such as
  overusing "name" as a verb (the human user will suggest alternatives for different
  contexts) and the emphasis on justification of actions taken instead of introspection
  into improvements (or just letting reasoning speak for itself).

### [S] Standards-review gaps carried from the prototype

Each becomes a test observed to fail and then to pass (REQUIREMENTS §11):

- ~~**[S1]** RSA keys shorter than 2048 bits are accepted (RFC 7518 §3.3; §8).~~
  Resolved in milestone 2, slice 7: `verify.weak_key`, with the criterion
  `modulus_too_short`, for every key source, on `fixtures/weak-key-rsa.jwt`, and
  `verify.key_set_weak_key` for a key set member.
- ~~**[S2]** HS256 keys shorter than 256 bits are accepted (RFC 7518 §3.2; §8).~~
  Resolved in milestone 2, slice 8: `verify.key_too_short`, an error attributed to the
  input, for an HS256, HS384 or HS512 key shorter than its hash's output, checked by the
  suite, on `fixtures/weak-key-hs256.jwt` and its key set.
- ~~**[S3]** `validUntil` earlier than `validFrom` is not rejected (VCDM 2.0 §4.9).~~
  Resolved in milestone 1, slice 3: `inspect.valid_until_before_valid_from`, on
  `fixtures/validity-reversed.jwt`.
- ~~**[S4]** The form of `issuer` — a URL, or an object whose `id` is a URL — is not
  checked (VCDM 2.0 §4.7).~~ Resolved in milestone 1, slice 3: `inspect.issuer_invalid`,
  which blocks verify for want of a key.
- ~~**[S5]** An empty `credentialSubject` object is reported as missing (VCDM 2.0
  §4.8).~~ Resolved in milestone 1, slice 3: `inspect.credential_subject_empty`, apart
  from `inspect.credential_subject_missing`.
- ~~**[S6]** JWT `iat` and `exp`, the signature's own times, are ignored (VC-JOSE-COSE
  §3.1.3).~~ Resolved in milestone 1, slice 4: `verify.proof_expired` and
  `verify.proof_not_yet_valid`, errors, and `verify.proof_issued_in_future`, a warning,
  with each proof's own `validity`, on `fixtures/exp-past.jwt`.
- ~~**[S7]** Conflicts between `iss` and `issuer`, `jti` and `id`, and `sub` and
  `credentialSubject.id` are not reported (VC-JOSE-COSE §3.1.3).~~ Resolved in milestone
  1, slice 3: `inspect.iss_mismatch`, an error (VC-JOSE-COSE §4.1.2's MUST), on
  `fixtures/iss-mismatch.jwt`, and `inspect.jwt_claim_conflict`, a warning.

`docs/reviews/milestone-1.md` records which of their tests were seen to fail before the
change.

### [T] Testing and CI

- **[T1] VC-API test-vector spike** (formerly REQUIREMENTS §16 item 1). When implementing
  JSON-LD with Data Integrity, build two throwaway branches: one that extracts W3C
  VC-API-shaped test vectors and adapts them into direct calls against `vcrd-core`, and one
  with a minimal local VC-API HTTP shim so the official test harness runs unmodified.
  Compare the working code and each branch's delta from `main`, merge the better, and
  discard the other (REQUIREMENTS §11).
- **[T2] Set up `cargo-fuzz` targets** for `vcrd-core`'s untrusted-input parsers, seeded
  from the vendored conformance fixtures (REQUIREMENTS §11; formerly §16 item 2).
- **[T3] Find non-flaky test patterns for `vcrd --version --verbose`-style output**, once
  that feature exists. Naive tests are coupled to the build environment, commit, and
  timestamp (formerly REQUIREMENTS §16 item 4).
- **[T4] Wire up `cargo-semver-checks` in CI** before the 1.0 release (REQUIREMENTS §13;
  formerly §16 item 6).
- ~~**[T5] Set up `cargo-llvm-cov` coverage tracking** with the ratchet policy, not a hard
  gate (REQUIREMENTS §11), and document the policy in `CONTRIBUTING.md` ([P2]; formerly
  REQUIREMENTS §16 item 12).~~ Resolved in milestone 3, slice 2: `make coverage` and CI's
  `coverage` job report each file's coverage, with no gate, and the policy is in
  `docs/coverage.md`, which `CONTRIBUTING.md` will link ([P2]). The ratchet was dropped:
  each pull request commits the table as `docs/coverage-summary.txt`, and its diff shows
  how coverage changed; no tool compares two tables (DEVELOPMENT-PLAN.md, milestone 3,
  decided 2026-12-15, revised 2026-12-17).
- **[T6] Derive structural-limit defaults from a real corpus** (REQUIREMENTS §6). The
  measuring tool exists in the prototype (`vcrd measure`); what is missing is a corpus of
  credentials nobody on this project wrote. Hand-authored fixtures understate realistic
  sizes, and SD-JWT disclosure arrays and JSON-LD contexts will change both size and
  depth (formerly REQUIREMENTS §16 item 19). Until then, `Limits::max_rsa_modulus_bits`
  stays at 4096 bits (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-12-03); 8192, `rsa`
  0.10's own maximum, was considered and not taken.
- **[T7] Decide the differential-testing harness mechanics** — a dedicated workspace
  crate, ad hoc scripts, or a separate CI job (REQUIREMENTS §11, which referred to this as
  an open item without a §16 entry).

### [Q] Design questions

- **[Q1] The format and suite boundary for Data Integrity** — what `ProofInput` carries for
  a suite that computes its own signed bytes (§5; finding 4).
- ~~**[Q2] Absent keys in the JSON envelope** — omitted, or emitted as `null` (§6;
  finding 2).~~ Resolved in milestone 3, slice 1: omitted, whether the key does not apply
  or applies and has no value, in the envelope and in a finding's `detail` alike. The one
  `null` is a credential's own JSON `null`, shown as a value; a masked value has no
  `value` key, so that the two cannot be confused. A consumer that wants one shape per
  object selects keys by name, as jq's `{a, b}` does. `vcrd-cli/tests/nulls.rs` checks
  the rule over every committed credential and the caller errors (DEVELOPMENT-PLAN.md,
  milestone 3, decided 2026-12-13, revised 2026-12-14).
- **[Q3] Withheld claims** — how the `Document` represents a claim that exists but was not
  disclosed (§3).
- ~~**[Q4] RSA maximum key size** — the crate rejects moduli over 4096 bits by default;
  decide whether to raise that (§8).~~ Resolved in milestone 2, slice 7:
  `Limits::max_rsa_modulus_bits`, 4096 bits by default, which the caller can raise. A
  longer modulus is attributed to caller policy: `verify.key_too_large` for the header's
  `jwk`, and a key set member ignored. `rsa` 0.10's own maximum is 8192 bits, and vcrd
  passes its own range to it (§4; §8, "A JWK's key").
- **[Q5] Revisit `#[non_exhaustive]` before 1.0.** §3 leaves the result enums exhaustive so
  that a new variant breaks the JSON mapping and forces a decision. After 1.0, each new
  variant becomes a major-version change for consumers outside the repository, and this
  project expects to add formats, suites, and checks continuously. Two ways out, if the
  cost bites: mark the enums `#[non_exhaustive]` and carry the guarantee in a test that
  asserts every variant maps to a non-wildcard `type`; or have core present each detail as
  a name plus typed fields, with the exhaustive match inside core where the attribute has
  no effect, so no frontend matches per variant at all. The second also removes the
  per-variant arms the mapping costs today (finding 2). Note: this topic interacts with
  the goal to support proprietary formats and/or cryptosuites that can not conform to
  an Apache or MIT license. An important question is how external crates with more
  restrictive licenses might be able to build on top of vcrd-core.
- **[Q6] Typed detail for implementations outside this repository.** A proof suite shipped
  as its own crate — which REQUIREMENTS §5's IP policy contemplates for proprietary code —
  cannot add a variant to core's `FindingDetail`, and the same holds for a format's
  `FormatDetail` if one is ever split out under REQUIREMENTS §7. `Finding.code` already
  lets such an implementation name a condition core does not know, so what is missing is
  only the typed parameters. Building an escape-hatch variant now would add a
  weakly-typed path into the agent-facing schema that nothing in the repository exercises,
  against §7's own reason for keeping formats in-tree. Decide when the first such
  implementation appears, or when a format is actually split into its own crate — together
  with [Q5], since it is the combination that makes an out-of-tree implementation awkward:
  exhaustive result enums break its build whenever core gains a variant, and without an
  escape hatch its findings carry a `code` but no typed fields. Note also that the
  licensing constraint runs one way. vcrd's own dependency policy (REQUIREMENTS §6) keeps
  restrictive crates out of the shipped graph, while MIT/Apache licensing already lets a
  proprietary crate depend on `vcrd-core`; so the arrangement §5 contemplates is a third
  party building their own binary from `vcrd-core` plus their suite, statically linked at
  their build time, which vcrd never distributes. Rust has no stable ABI, so there is no
  plugin for vcrd to load, and the extension points are the whole mechanism.
- **[Q7] A result that conforms to VCDM 2.0 §7.1.** VCDM 2.0 §7.1's verification algorithm
  returns `status`, `document`, `mediaType`, `controller`, `controlledIdentifierDocument`,
  `warnings` and `errors`, the last two lists of VCDM 2.0 §7.2's ProblemDetails, each with
  a `type` URL such as `PARSING_ERROR`, `MALFORMED_VALUE_ERROR` or
  `CRYPTOGRAPHIC_SECURITY_ERROR`. vcrd's result has none of that structure (milestone 1's
  review, gap 18). Decide how vcrd produces it exactly: `--format json` itself; a
  `--format vcdm2`; or a part of the JSON envelope that conforms. To settle with it:
  §7.1's `document` is the whole verified credential, claims included, which REQUIREMENTS
  §8 masks by default, so a conformant output needs a rule for redaction, such as giving
  the document only under `--unsafe`, or a masked form; which findings map to which
  problem type, and how those §7.2 does not name, such as findings attributed to vcrd,
  appear; and `controller` and `controlledIdentifierDocument`, which depend on key
  resolution. Milestone 3, with presentations' `mediaType: vp` in milestone 4.
- **[Q8] Key sets bound to an issuer identifier.** A key set matched by `kid` binds no
  key to an issuer: with keys of issuers A and B in one set, a credential that names A
  and whose `kid` names B's key gives a correct proof with B's key (RFC 8725 §3.8). For a
  DID issuer, inspect requires a `kid` under the issuer (`inspect.kid_foreign`); for a URL
  issuer, nothing does. Milestone 2's key set is the caller's assertion that its keys are
  the issuer's (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-11-13). A configuration
  file holding the keys of several issuers needs each set bound to an issuer identifier:
  decide with milestone 3's configuration file.

### [C] Crates and algorithm coverage

- ~~**[C1] Record the audit status of each cryptographic dependency.** REQUIREMENTS §6
  requires well-audited crates, and §12 asks for a note at selection wherever constant-time
  handling is undocumented. `p521` is the least mature of the set: the prototype found an
  accessor gated on a feature the crate does not declare, no `Debug` on its verifying key,
  and no RFC 6979 support (finding 5).~~ Resolved in milestone 2, slice 6: §2, "Audit
  status", from each crate's README at the version in the lockfile. `p521` 0.14's keys are
  `ecdsa`'s generic types, which have `Debug`, and no accessor is gated; its signing gives
  RFC 6979 A.2.7's answers, though a note in its own test says otherwise
  (`rfc6979_known_answers` in `vcrd-core/src/suites/jws.rs`). `rsa` and `crypto-primes`
  joined the table in slice 7, and `hmac` and `digest` in slice 8.
- ~~**[C2] Choose the elliptic-curve crate generation.** The prototype used the 0.13 line so
  that `p256` and `p521` share one generation of their common traits; a 0.14 line exists
  and may fix the `p521` issues in [C1]. Milestone 1 took `ed25519-dalek` 3 with `sha2`
  0.11 (§2). `p256` and `p521` 0.14 are published; check that they use the same `sha2`
  when adding them, and whether `p521` 0.14 fixes [C1].~~ Resolved in milestone 2, slice
  6: the 0.14 line, `p256`, `p384` and `p521` 0.14.0 on `ecdsa` 0.17.0 and
  `elliptic-curve` 0.14.3, which share `sha2` 0.11 with `ed25519-dalek` 3, with no crate
  in two versions (§2). It fixes [C1]'s `p521` issues.
- ~~**[C3] Extend algorithm coverage.** REQUIREMENTS §10 asks for coverage as broad as
  practical. The prototype verified EdDSA, ES256, ES512, RS256, and HS256.~~ Resolved in
  milestone 2. Decided 2026-11-13 (DEVELOPMENT-PLAN.md, milestone 2): every signature
  algorithm of RFC 7518 §3.1 but `none`; ES256K a named follow-on, [C4]; Ed448 not
  planned, chosen as a convenient example of an unsupported algorithm because it is
  rarely used, and to be supported if it becomes widely adopted or a user asks for it.
  ES256, ES384 and ES512 are verified since milestone 2's slice 6, the RS and PS
  families since slice 7, and the HS family since slice 8; ML-DSA is [C5]. The fixture
  for an unsupported algorithm, `fixtures/alg-ed448.jwt`, needs one that stays
  unsupported: when Ed448 is supported, the fixture moves to another algorithm.
- **[C4] ES256K** (RFC 8812), left out of milestone 2's coverage (DEVELOPMENT-PLAN.md,
  milestone 2, decided 2026-11-13). It would add `k256` (0.14.0, the generation of
  `p256`), another crate for [C1]; and whether RFC 8812 allows a signature whose S is in
  the upper half of the group order, and whether `k256` accepts one, needs reading first.
  Milestone 2's exit criteria use `fixtures/alg-es256k.jwt` as the unsupported
  algorithm, and `fixtures/did-key-secp256k1.jwt` for the codec vcrd names but cannot
  use; implementing ES256K moves both to others.
- **[C5] ML-DSA** (RFC 9964): `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`, registered in
  IANA's JWS algorithms after [C3]'s decision of 2026-11-13, with RFC 9964's key type
  `AKP`. An allowlist may name them (DEVELOPMENT-PLAN.md, milestone 2, decided
  2026-11-28); vcrd does not verify them. Implementing them needs a crate, its audit
  status for [C1]'s table, and `AKP` keys in key resolution and the thumbprints.

### [G] Guides

- ~~**[G1] Write a debugging guide.** REQUIREMENTS §6 requires a documented debugger
  configuration known to work.~~ Resolved in milestone 1, slice 6: `docs/debugging.md`,
  run end to end on macOS on 2026-11-11 (docs/reviews/milestone-1.md, "The debugging
  guide").
- ~~**[G2] Run the debugging guide on Linux**, before a Linux-only failure needs it. [G1]
  ran it on macOS only. Includes choosing the Linux environment, a virtual machine or
  a container on the maintainer's machine; when the work happens is the maintainer's
  decision (DEVELOPMENT-PLAN.md, milestone 2).~~ Resolved in milestone 2, slice 4:
  `docs/debugging.md`, "From the command line", run on 2026-11-26 in an Ubuntu 26.04
  container built from `docker/debugging/Dockerfile`. Only CodeLLDB's lldb showed vcrd's
  enums correctly, so the guide uses it on both platforms (DEVELOPMENT-PLAN.md, milestone
  2, decided 2026-11-25, before slice 4).

### [F] Format coverage

- **[F1] Read JWS JSON serialization** (RFC 7515 §7.2), general and flattened: parse,
  inspect and verify it as the compact form is, with a warning that VC-JOSE-COSE §3.1.1
  does not recommend it. One proof result per signature; a finding for each header member
  outside the signature's protection (the unprotected `header`), since the signature does
  not cover it; and a conformance finding when protected and unprotected names are not
  disjoint (§7.2.1). Until then it is rejected by name, attributed to vcrd
  (DEVELOPMENT-PLAN.md, milestone 4).
- **[F2] Read VCDM 1.1's JWT encoding**: a credential inside a `vc` claim, or a
  presentation inside `vp`, with JWT claims standing in for credential properties
  (`iss`, `jti`, `sub`, `nbf`, `exp`). Probably a second profile of the JWS format, which
  shares parsing and the signature check: inspect applies VCDM 1.1's rules, and key
  resolution reads `iss`. Check the mapping against VCDM 1.1's text first. Until then the
  encoding is named (`inspect.vcdm_1_1_jwt_encoding`), attributed to vcrd, and blocks
  verify (DEVELOPMENT-PLAN.md, milestone 5).
- **[F3] Name nested JWTs and JWEs.** RFC 7519 §7.2 has a recipient tell a JWS from a
  JWE (JSON Web Encryption, RFC 7516), step 6, and treat the payload of a JWT whose
  `cty` is `JWT` as a nested JWT, step 8. vcrd reads neither, and attributes both to the
  input: a five-segment JWE is `parse.not_compact_jws`, and a nested JWT's payload fails
  as `parse.json_invalid`, both exit 2. Naming them, attributed to vcrd as JWS JSON
  serialization is, would give exit 6 (docs/reviews/milestone-1.md, gap 3). No
  milestone yet.

### [P] Project and repository setup

- **[P1] Switch to Conventional Commits and add `CHANGELOG.md`**, before the project is
  discussed with other people (REQUIREMENTS §14; formerly §16 item 5).
- **[P2] Add `CONTRIBUTING.md`, issue and pull-request templates, and
  `CODE_OF_CONDUCT.md`**, at the same milestone as [P1] (REQUIREMENTS §14; formerly §16
  item 7). `CONTRIBUTING.md` links the coverage policy in `docs/coverage.md` ([T5]).
- ~~**[P3] Enable GitHub's "require approval for first-time contributor workflows"
  setting.** Early setup, not gated on going public, since it costs nothing while the
  project is solo-maintained (REQUIREMENTS §12; formerly §16 item 8).~~
  Resolved 2026-09-22: set to "Require approval for all external contributors", stricter
  than asked (Settings → Actions → General). A repository setting leaves no file to cite;
  the setting is recorded in `docs/reviews/milestone-0.md`.
- ~~**[P4] Add a `CODEOWNERS` entry for `.github/workflows/*`**, at the same time as [P3]
  (REQUIREMENTS §12; formerly §16 item 9).~~
  Resolved in milestone 0: `.github/CODEOWNERS` covers all of `.github/` and the files
  that set lint, toolchain, dependency and supply-chain policy, and the `main` branch
  ruleset requires code-owner review. Whether that review is enforced is [P7].
- **[P5] Identify a secondary Code of Conduct contact** — someone other than the primary
  maintainer — before actively inviting outside contributors (REQUIREMENTS §14; formerly
  §16 item 11).
- **[P6] Move the repository to a GitHub organization, and switch `.github/CODEOWNERS`
  from `@davidchaiken` to `@vcrd-dev/maintainers`**, before inviting more contributors.
  CODEOWNERS names users, teams or email addresses, never roles, and teams exist only in
  organizations; with a team, a change of maintainers is a membership change rather than
  an edit to the file. The team must be visible and have write access to the repository.
  The move changes the repository's URL: update `repository` in `Cargo.toml`, the links
  in `SECURITY.md`, and the git remotes (REQUIREMENTS §12, §14).
- ~~**[P7] Establish whether the `main` ruleset enforces code-owner review.** It requires
  code-owner review with zero required approvals, yet pull request #7, which changed
  code-owned files and was authored by the only code owner, merged with no review and no
  bypass. Either zero required approvals leaves nothing to enforce, or GitHub exempts a
  pull request's author from the code owners it waits for; the documentation says
  neither. The first Dependabot pull request that updates an action in
  `.github/workflows/` decides it: if merging it needs a code owner's approval or the
  bypass, the author is exempt and the rule protects against every other author; if it
  merges freely, the rule enforces nothing at zero approvals, and the choice is between
  requiring one approval (with the bypass for the maintainer's own pull requests) and
  accepting CODEOWNERS as review requests only. Either way, a pull request the maintainer
  authors, including one carrying an agent's changes, is not held by this rule
  (REQUIREMENTS §12; `docs/reviews/milestone-0.md`).~~
  Resolved 2026-10-21: the rule is enforced, and GitHub exempts a pull request's author.
  Pull request #14, Dependabot's update to `Cargo.lock` (a code-owned file), could be
  merged only after the code owner's review or with the bypass; the maintainer reviewed
  it. The API's `mergeable_state` read `clean` while the review was pending, so the merge
  box, not that field, is the test. The rule holds every other author's pull requests,
  and does not hold the maintainer's own, including one carrying an agent's changes.
