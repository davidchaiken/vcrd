# vcrd's output

`vcrd` prints its result on standard output in one of three formats, and writes caller
errors and warnings to standard error (REQUIREMENTS §8). This page explains how to read a
result. It grows as the output does; [ARCHITECTURE.md §6](../ARCHITECTURE.md) lists every
key of the JSON envelope.

The JSON schema is unstable until `schema_version` is no longer `0`: keys and values may
change between releases.

## Formats

| `--format` | What it prints |
|---|---|
| `text` (the default) | the result as labeled sections of tables, for a reader at a terminal |
| `plain` | one line per item, for line-oriented tools: `name: value` for a single value, and `name: column=value …` for a row of a table, such as `phases.verify: outcome=failed findings=verify.proof_expired` |
| `json` | the complete result as one JSON document (REQUIREMENTS §9), whatever the verbosity level |

The names in `plain` are the JSON keys and paths the values come from. A value in a
`column=value` pair is quoted as a JSON string when it is empty or contains a space, an
`=` or a quote. In `text` and `plain`, every control character and every character that
reorders bidirectional text is printed as an escape such as `\u{001b}`, so that a
credential's content cannot act on the terminal or disguise what surrounds it.

In JSON, a key with no value is absent, whether it does not apply, as `key_set` does not
without `--key-set`, or applies and has none, as a proof's `algorithm` when the input
declares none. The same holds in a finding's `detail`. The one `null` is a credential's
own JSON `null`, shown as a value (below). Each table here says in its Present column
when a key appears, and [findings.md](findings.md) says when each member of a finding's
`detail` is absent. jq's `{a, b}` selects keys by name and gives `null` for one that is
absent, so a script that wants the same keys in every object gets them that way; `has`
tells the two apart:

```bash
vcrd verify --format json < examples/ed25519.jwt | jq -c '{input, key_set}, has("key_set")'
```

```json
{"input":{"source":"stdin","bytes":921,"depth":3,"format":"vc-jose"},"key_set":null}
false
```

## Verbosity

`--verbosity` (0 to 3, default 1) chooses how much `text` and `plain` show. JSON is
complete at levels 1 to 3.

| Level | `text` and `plain` show |
|---|---|
| 0 | nothing, in any format, on either stream: the exit code is the whole answer. `--unsafe` has no effect, since nothing is shown. |
| 1 | the status; the input; when verify read a key set, its path, members and checks; the credential's kind, issuer, types, and validity with its bounds; inspect's outcome, kinds of finding and what blocked it; when verify was requested, the same for verify, and each proof's suite, algorithm, outcome and own validity, and each of its keys (`key_provenance`): the kinds of key it is and where each came from, its proof's result, and why it is refused; the claims, masked; every error and warning, and how many `info` findings were left out; and the checks not evaluated |
| 2 | everything except the credential's metadata and the configuration. Level 1, plus: the exit code; the input's size and depth; the key set's size; the format and profile; the parse phase; each key's thumbprint and JWK; the header; and the `info` findings |
| 3 | everything: level 2, plus the credential's metadata and the [configuration](#configuration) |

An `info` finding never fails a phase, and one appears on most credentials in use today:
`verify.algorithm_deprecated`, for the `EdDSA` that RFC 9864 deprecates. So level 1
leaves the `info` findings out of the findings and of each phase's kinds of finding, and
says how many it left out: in `text`, a Not shown line under Findings, and in `plain`,
`findings: 1 info finding (see --verbosity 2)`. A finding in `plain` keeps its index in
the JSON `findings`, so the first one shown may be `findings[1]`.

At every level, `text` gives a few values as a phrase, where `plain` gives the values the
phrase is made of, one per line, as JSON names them:

| `text` | Example | `plain` |
|---|---|---|
| Input | `fixtures/alg-hs256.jwt`, or `standard input` | `input.source`, `input.path` |
| Key set | `fixtures/alg-hs256.jwks.json: 1 member, strict checks`; from level 2, `159 bytes, ` before the members | `key_set.path`, `key_set.members`, `key_set.checks`, and from level 2 `key_set.bytes` |
| Credential validity | `current, 2026-01-01T00:00:00Z to 2031-01-01T00:00:00Z` | `credential.validity`, `valid_from`, `valid_until` |
| Deciding proof key | `issuer key, from did:key`, or `none` when verify ran and no key decides | `key_provenance.deciding`, and that key's `kinds`, `method`, `location`, `proof` and `refused` |
| Other key | `embedded key, at header.jwk; proof correct` | `key_provenance.keys[n].kinds`, `method`, `location`, `proof` and `refused` |

The summary's validity is labeled Credential validity because a proof has its own,
labeled Validity in the Proof section: the JWT's `nbf` and `exp`, which can expire while
the credential is current.

At levels 1 to 3, a caller error's message is written to standard error as well as
reported in the result. A parse failure is shown at level 1 by the later phases'
`blocked_by`, which names parse. From level 2, in every format, standard error also prints
the configuration file read, or says where none was found.

## Masked values and `--unsafe`

Claim values are masked by default (REQUIREMENTS §8). `--unsafe` shows them:

| Flag | Shown in cleartext |
|---|---|
| none, or `--unsafe=0` | metadata only |
| `--unsafe`, `--unsafe=1` or `--unsafe 1` | metadata and claims |
| `--unsafe=2` or `--unsafe 2` | metadata, claims, and cryptographic secrets, such as the private-key members of a `jwk` the credential carries; also the values of `VCRD_` variables vcrd does not know, which may be another program's secrets ([`configuration`](#configuration)) |

A level is read after `--unsafe` only when it is `0`, `1` or `2`, so `vcrd --unsafe f.jwt`
means level 1; a file with one of those names is written `./2`.

With `--unsafe=1` or `=2`, a warning says what is shown, on standard error and in the
result, so that a reader of standard output alone sees it too. In JSON it is an entry in
`warnings`, `{code, message}` with code `unsafe`. `text` prints it in a Warnings table,
and `plain` as `warnings[0]: code=unsafe message="…"`, both after the findings: in
`text` and `plain` the first line is always the status.

When an environment variable or the configuration file, rather than a flag, turns on
`--unsafe`, or in verify `--allow-embedded-key` or `--allow-key-override`, a warning with
code `standing_opt_in` shows the opt-in and where it was set. It comes before the opt-in's
own warning:

```bash
VCRD_UNSAFE=1 vcrd inspect examples/ed25519.jwt --format json 2>/dev/null | jq -c '.warnings[]'
```

```json
{"code":"standing_opt_in","message":"--unsafe=1 is set by the environment, not on the command line."}
{"code":"unsafe","message":"--unsafe=1: claim values are printed in cleartext. Treat this output as sensitive."}
```

## Values and their visibility

The credential's claims (`credential.claims`), its metadata (`credential.metadata`) and
the header (`format.header`) are each a list of values, one per JSON scalar, in input
order. A header or payload with more values than its limit, 512 by default, fails parse,
and none of its values are listed
([`parse.too_many_values`](findings.md#parse.too_many_values)). One with a path over its
limit, 512 bytes by default, fails parse too, and only the values at paths that long are
left out ([`parse.path_too_long`](findings.md#parse.path_too_long)):

| Key | Present | Value |
|---|---|---|
| `path` | always | where the value is, such as `credentialSubject.degree.name` or `jwk.d` |
| `type` | always | its JSON type: `string`, `number`, `bool` or `null` |
| `visibility` | always | whether it is sensitive and, if so, whether it is shown; see below |
| `value` | unless masked | the value |

| `visibility` | Meaning |
|---|---|
| `non_sensitive` | metadata, such as an issuer, a type or a date: always shown |
| `masked` | a claim, or a cryptographic secret, not shown |
| `revealed` | a claim or a secret shown because `--unsafe` asked for it |

`text` shows the same in a Visibility column, with `(masked)` in place of a masked value,
and `plain` adds `visibility=…` to each value's line. A secret stays `masked` at
`--unsafe=1`, while the claims beside it are `revealed`.

Every revealed value is also listed in `reveals`, as `{path, location, visibility}`, so
that a script can tell whether anything was revealed without reading every value.
`location` is the key the path is relative to: `credential.claims`, `format.header`,
`proofs`, for a caller-supplied symmetric key's `k`, as in
`[0].key_provenance.keys[0].jwk.k`, or `configuration.ignored`, for a variable vcrd does
not know, whose name is the path; `visibility` is `revealed`, as on the value itself.

## `format.header`

The securing mechanism's header: for VC-JOSE-COSE, the JOSE header, every member
included, listed as values as the claims are. A member whose name is repeated is listed
once for each occurrence. The list is empty when the input has no header or it did not
decode. `text` and `plain` show the header from level 2. In `text`, a `kid` that is a DID
URL is broken onto two lines before its fragment (`#`), since the DID part alone is as
wide as most terminals allow; `plain` keeps it on one line.

## `status` and `exit_code`

| `status` | `exit_code` | Meaning |
|---|---|---|
| `passed` | 0 | every requested phase passed |
| `caller_error` | 1 | vcrd could not run as asked: an invalid flag, an unreadable file. `error` holds a code and a message, and no phase ran. |
| `parse_failed` | 2, 5 or 6 | the earliest failed phase is parse |
| `inspect_failed` | 3, 5 or 6 | the earliest failed phase is inspect |
| `verify_failed` | 4, 5 or 6 | the earliest failed phase is verify |

No output setting changes the exit code: whatever the format, the verbosity level or
the `--unsafe` level, it is the result's.

`status` names the earliest failed phase. `exit_code` is 6 when any error finding is
attributed to vcrd (something vcrd does not support), otherwise 5 when any is attributed
to the caller's policy (such as a size limit), and otherwise the code of the earliest
failed phase. `status` alone cannot say "expired but correctly signed"; `phases` can.

## `input`

The credential vcrd was given:

| Key | Present | Value |
|---|---|---|
| `source` | unless the command line was not understood | `file`, or `stdin` for standard input |
| `path` | when `source` is `file` | the file's path as given on the command line, never made absolute |
| `bytes` | always | how many bytes vcrd read: `0` after a caller error, and one more than the size limit for an input over it |
| `depth` | when parse measured it | the nesting depth of the decoded payload |
| `format` | when parse detected it | the format, such as `vc-jose` |

A caller error still names the input the command line gave, so that a script running
vcrd over many files can tell which one failed; a command line vcrd did not understand
names none, and `input` is then `{"bytes": 0}`:

```bash
vcrd verify no-such-credential.jwt --format json 2>/dev/null | jq -c '{status, input}'
```

```json
{"status":"caller_error","input":{"source":"file","path":"no-such-credential.jwt","bytes":0}}
```

## `key_set`

The caller's key set, `--key-set`, once for the run, beside `input`. It is present when
verify read one; it is absent for `vcrd inspect`, which ignores the key set, and after a
caller error, such as a key set that cannot be read or that `--key-set-checks strict`
rejects.

| Key | Present | Value |
|---|---|---|
| `path` | always | the file's path as given on the command line, never made absolute |
| `bytes` | always | the file's size in bytes |
| `members` | always | how many JWKs its `keys` holds, those the set ignores or sets aside as weak included; a member's `index` elsewhere in the result is its position among them |
| `checks` | always | `strict` or `lenient`, as `--key-set-checks` chose |

```bash
vcrd verify fixtures/alg-hs256.jwt --key-set fixtures/alg-hs256.jwks.json --format json | jq -c '.key_set'
```

```json
{"path":"fixtures/alg-hs256.jwks.json","bytes":159,"members":1,"checks":"strict"}
```

## `configuration`

The settings the run was given ([configuration.md](configuration.md)), once for the run.
It is absent when the command line or the settings themselves are in error. `text` shows
it as a table, and `plain` as lines under `configuration`, at level 3.

| Key | Present | Value |
|---|---|---|
| `file` | when a configuration file was read | its path, as `--config` or `VCRD_CONFIG` gives it, or the default file's |
| `values` | always | one member for each value given, named by its key in the file, a limit by its dotted key, such as `limits.max_key_set_bytes`; a setting left at its default has none |
| `ignored` | when a `VCRD_` variable does not correspond to a setting | each such variable, which vcrd ignored, sorted by name |

Each member of `values` has a `value` and a `source`: `flag`, `environment` or `file`,
whichever decided it.

Each item of `ignored` has the variable and a `visibility`, as the credential's values do.
The value may be another program's secret, so `visibility` is `masked` by default. The value
is shown with `visibility` as `revealed` only at `--unsafe=2`. For example,
`VCRD_LIMITS_MAX_DEPTH` (with one underscore where a limit's variable has two) does not
correspond to a limit setting and is listed here: `text` shows a table of the variables, and
`plain` a line for each, such as
`configuration.ignored.VCRD_LIMITS_MAX_DEPTH: visibility=masked value=(masked)`.

```bash
VCRD_CLOCK_SKEW=60 vcrd verify examples/ed25519.jwt --no-config --format json | jq -c '.configuration'
```

```json
{"values":{"clock_skew":{"value":60,"source":"environment"},"format":{"value":"json","source":"flag"}}}
```

## `phases`

One object for each of `parse`, `inspect` and `verify`, always in that order:

| Key | Present | Value |
|---|---|---|
| `outcome` | always | what happened to the phase; see below |
| `findings` | always | the kinds of condition this phase found: each finding code once, in the order first found. The top-level `findings` list has each one's attribution, severity and detail, such as which segment or which member it concerns. |
| `blocked_by` | when `outcome` is `not_reached` because of an earlier phase | why the phase did not run; see below |

### `outcome`

| Value | Meaning |
|---|---|
| `passed` | The phase ran and found no error. It may have found warnings or information. |
| `failed` | The phase ran and found at least one error. |
| `not_requested` | The operation does not include this phase: `vcrd inspect` does not verify. |
| `not_reached` | The phase was requested and did not run. `blocked_by` says why, except after a caller error, when no phase ran and `blocked_by` is absent. |

A failed phase does not stop the next one unless running it is impossible or dangerous
(REQUIREMENTS §4). A credential can fail inspection and still have a sound signature, and
`verify` then reports it.

### `blocked_by`

| Key | Present | Value |
|---|---|---|
| `phase` | always | the phase whose findings prevented this one: `parse` or `inspect`. That phase's own `findings` say what was wrong. A block by `parse` means parse failed: whatever the cause, nothing that fails to parse can be inspected or verified. |
| `reason` | always | `impossible`: what the phase needs is not available. `dangerous`: running it could expose vcrd to an exploit, or would fetch material such as a key from an untrustworthy source. No input produces `dangerous` yet. |
| `missing` | when `reason` is `impossible` and the blocking phase is not `parse` | what the phase lacks: `key_material` |
| `consulted` | when `missing` is `key_material` | the key sources vcrd considered, none of them usable; values below |

| `missing` | Meaning |
|---|---|
| `key_material` | No key can be found to check the signature with. The credential names no usable issuer identifier (no `issuer`, or one that is not a URL, or an encoding vcrd does not read), and no other source of keys is available. A credential that carries a key about itself, a header `jwk` or a `did:key` `kid`, is not blocked: verify runs and reports that it refused that key (`verify.embedded_key_refused`), or, with `--allow-embedded-key`, uses it. A document vcrd does not read, such as VCDM 1.1's encoding, is blocked whatever keys it carries. |

| `consulted` value | The source |
|---|---|
| `issuer_identifier` | a key derived from the issuer identifier the credential names, such as a `did:key` |
| `caller_supplied` | the caller's key set, passed with `--key-set`. A key set is a source of keys whatever it holds, so verify is not blocked while there is one, and today this value is never listed |
| `credential_embedded` | a key the credential carries about itself, which vcrd uses only if the caller opts in |

The list may gain values; a consumer should accept values it does not recognize.

`text` and `plain` say the same in the Blocked by column, in the reader's terms: "parse
failed", or "inspect: no key for verify; looked in: issuer identifier".

## Keys and proofs

A result can involve more than one key. These terms say which, here and in
[findings.md](findings.md); [ARCHITECTURE.md §8](../ARCHITECTURE.md), "Keys and proofs",
defines them in full:

| Term | Meaning |
|---|---|
| embedded key | a key the credential carries about its own proof, such as a JWS header's `jwk`, or the `did:key` its `kid` names when there is no issuer key; self-asserted |
| issuer key | the key the issuer identifier gives: for a `did:key`, the key it encodes |
| key set member | one JWK of the caller's key set (`--key-set`): one key, with parameters such as `kid`, `alg`, `use` and `key_ops`. The set is unordered; a member's `index` is only its position in the file |
| eligible member | a key set member whose key type the algorithm takes and whose own `alg`, `use` and `key_ops` allow the algorithm; with `--key-set-checks strict`, the default, also one whose `kid` is the header's, resolved as inspect resolves it, or absent, and whose `alg` does not name the algorithm by its other name |
| caller-supplied key | the key of the eligible member whose proof is correct; with none, verify fails, and the key consulted is the one that best explains why: the member holding the issuer key, when eligible, or the one key every eligible member holds |
| proof key | a key vcrd makes a proof with |
| deciding proof key | the proof key whose proof decides the outcome and the exit code |
| correct, incorrect, not attempted | a proof's result with one proof key: the signature holds for that key, it does not, or the check was not made |
| refused | a key vcrd will not let decide the outcome: a weak key, one that is not a signing key or of a type vcrd does not support, an embedded key alone without the caller's opt-in, one of two embedded keys that differ, the caller-supplied key that stands in when none is chosen, or the key of a key set member that is not eligible |

The rules, which ARCHITECTURE.md §8 sets out as a table of every combination:

1. A caller-supplied key and an issuer key, when both are present, must be the same key,
   unless the caller opts in to letting its key override the issuer key,
   `--allow-key-override`.
2. The deciding proof key is the issuer key when it is present, and the caller-supplied
   key when the issuer key is not present or the caller has opted in to the override. The
   embedded key decides only when neither is present, and then only with the caller's
   opt-in, `--allow-embedded-key`.
3. vcrd may succeed only when the deciding proof is correct.

A refused caller-supplied or issuer key prevents success, and still decides, so that no
other key can; a refused embedded key is treated as not present. The key set is
unordered: a proof is made with the key of every member whose key type the algorithm
takes, eligible or not, and a member's key is listed when its proof is correct. When no
key is chosen, a refused caller-supplied key stands in the list, so that vcrd never falls
back to the issuer key alone. An issuer key vcrd cannot
obtain, as for an `https:` issuer, is not present, so another key may decide. A
credential carrying two embedded keys that differ, a `jwk` and a `did:key` `kid`, gives
neither the right to decide, even with the opt-in. Two different keys that
both give correct proofs prevent success, whatever the opt-ins. A finding that refuses a
key that does not decide is a warning, so that the outcome is the rules': an issuer key
vcrd cannot use, which the override sets aside, does not fail verify. The rules are
necessary, not sufficient: an inspect error or an expired signature still fails.

Where a result answers each question about its keys:

| Question | JSON and `plain` | `text` |
|---|---|---|
| Which keys are there? | `key_provenance.keys`: each distinct key once, with its `kinds` (`caller_supplied`, `issuer_identifier`, `credential_embedded`) and where each came from, `method` for the issuer key and `location` for the embedded key | Deciding proof key, Other key |
| Which key decides? | `key_provenance.deciding`, its index in `keys`; absent when no key decides | Deciding proof key, or `none` |
| Is the embedded key the issuer key? | whether one key in `keys` has both kinds | `issuer key, from did:key, and embedded key, at header.jwk` |
| Is the deciding proof correct? | `outcome`, and that key's `proof` | Outcome |
| Is the proof with another key correct? | that key's `proof` | `proof correct`, `proof incorrect` or `proof not attempted` |
| Which members of the key set hold a key? | its `members`, each by `index` and `kid` | `caller-supplied key, from key set member 0 (kid k1)`, or `members 0 (kid k1) and 3` |
| Why may a key not decide? | it's `refused`: `weak_key`, `too_large`, `not_for_signing`, `type_unsupported`, `embedded_key_alone`, `embedded_keys_differ`, `not_found`, `excluded_by_member`, `kid_not_header_kid` or `alg_alias` | `refused:` and a phrase |

The findings that say what the keys and proofs show:

| Situation | Finding |
|---|---|
| The embedded key is not the issuer key. | [`verify.embedded_key_mismatch`](findings.md#verify.embedded_key_mismatch), a warning |
| The proof with the embedded key is correct, the deciding proof is not, and the two keys are known to differ: key substitution. | [`verify.embedded_key_proof_correct`](findings.md#verify.embedded_key_proof_correct), a warning |
| Any other proof with a key that does not decide is correct. | [`verify.non_deciding_key_proof_correct`](findings.md#verify.non_deciding_key_proof_correct), a warning |
| The deciding proof is correct and its key is symmetric: a MAC, which any holder of the key, the caller included, could have made. | [`verify.symmetric_proof`](findings.md#verify.symmetric_proof), a warning |
| An embedded key alone, without the caller's opt-in. | [`verify.embedded_key_refused`](findings.md#verify.embedded_key_refused), an error |
| Two embedded keys that differ, with the opt-in and no other key. | [`verify.embedded_keys_differ`](findings.md#verify.embedded_keys_differ), an error |
| An issuer key vcrd cannot obtain, while another key decides. | [`verify.issuer_key_not_obtained`](findings.md#verify.issuer_key_not_obtained), a warning; with no other key, [`verify.issuer_method_unsupported`](findings.md#verify.issuer_method_unsupported), an error |
| No key may decide, and nothing above says why. | [`verify.no_key_material`](findings.md#verify.no_key_material), an error |
| A refused issuer key. | [`verify.weak_key`](findings.md#verify.weak_key), [`verify.did_key_not_for_signing`](findings.md#verify.did_key_not_for_signing) or [`verify.did_key_codec_unsupported`](findings.md#verify.did_key_codec_unsupported), errors; warnings when the override sets the issuer key aside |
| A weak embedded key, or an RSA embedded key longer than the caller's limit. | [`verify.weak_key`](findings.md#verify.weak_key) or [`verify.key_too_large`](findings.md#verify.key_too_large), warnings, since a refused embedded key never decides |
| No eligible member's key gives a correct proof, and none is chosen to explain why; not when the algorithm itself is refused, whose finding then says why no proof was made. | [`verify.caller_key_not_found`](findings.md#verify.caller_key_not_found), an error |
| A member whose key's proof is correct has its own `alg`, `use` or `key_ops` excluding the algorithm. | [`verify.caller_key_excluded`](findings.md#verify.caller_key_excluded), an error when no eligible member's key gives a correct proof, a warning otherwise |
| A member whose key's proof is correct has a `kid` that is not the header's. | [`verify.key_set_kid_not_header_kid`](findings.md#verify.key_set_kid_not_header_kid): with `--key-set-checks strict`, as the row above; with `lenient`, a warning |
| A member whose key's proof is correct has an `alg` naming the algorithm by its other name, `EdDSA` or `Ed25519`. | [`verify.caller_key_alg_alias`](findings.md#verify.caller_key_alg_alias): as the row above |
| The caller-supplied key is of a type vcrd cannot use. | [`verify.caller_key_type_unsupported`](findings.md#verify.caller_key_type_unsupported), an error |
| With `--key-set-checks lenient`, a member the set ignores, private parameters, one `kid` on two keys of one type, or a weak key; with `strict`, the set is rejected (`key_set_rejected`). | [`verify.key_set_member_ignored`](findings.md#verify.key_set_member_ignored), [`verify.key_set_private_key`](findings.md#verify.key_set_private_key), [`verify.key_set_kid_repeated`](findings.md#verify.key_set_kid_repeated), [`verify.key_set_weak_key`](findings.md#verify.key_set_weak_key), warnings |
| One key in two members. | [`verify.key_set_key_repeated`](findings.md#verify.key_set_key_repeated), a warning |
| The caller-supplied key is not the issuer key. | [`verify.caller_key_not_issuer_key`](findings.md#verify.caller_key_not_issuer_key), an error; with `--allow-key-override`, the caller-supplied key decides, and [`verify.issuer_key_overridden`](findings.md#verify.issuer_key_overridden), a warning, names the issuer key and its proof's result |
| Two different keys both give correct proofs. | [`verify.different_keys_correct`](findings.md#verify.different_keys_correct), an error |

## `proofs`

One object for each proof the input carries, whether or not verify ran:

| Key | Present | Value |
|---|---|---|
| `suite` | always | the proof suite, such as `jws` |
| `algorithm` | when the input declares one | the algorithm the input declares, which vcrd checks and never obeys |
| `outcome` | always | the proof's result with the deciding proof key: `correct`, `incorrect`, or `not_attempted` (no key could decide, or the algorithm or the signature ruled out every proof; the findings say which) |
| `key_provenance` | always | each key and which decides (above); `keys` is empty when verify did not run |
| `validity` | when verify ran | where the clock falls relative to the proof's own times: `current`, `expired`, `not_yet_valid`, `unbounded` (no times) or `unknown` (a time that is not a number). For a JWT these are `nbf` and `exp`, the times of the signature, separate from the credential's own validity period in `credential.validity` |

A proof can be correct and still have expired: `outcome` and `validity` are independent.

`key_provenance` has `deciding`, the index in `keys` of the deciding proof key, absent
when no key decides, and `keys`, each distinct key once:

| Key | Present | Value |
|---|---|---|
| `kinds` | always | the kinds of key it is, in the order caller-supplied, issuer, embedded: the values of an open set, so consumers must accept values they do not recognize |
| `method` | for the issuer key | how it was derived from the issuer identifier, such as `did:key` |
| `location` | for an embedded key | where the credential carries it: `header.jwk`, or `header.kid` for the `did:key` a `kid` names |
| `members` | for a caller-supplied key from the key set | each key set member holding it, as `{index, kid}`: its position in `keys`, and its own `kid` when it has one |
| `thumbprint` | when vcrd can decode the key, and it is not symmetric | its JWK Thumbprint; a symmetric key has none, since it would be a hash of the secret |
| `jwk` | with `thumbprint`, or for a symmetric key | the key as a JWK; for a symmetric key, its `kty`, and its `k` at `--unsafe=2` |
| `masked` | for a symmetric key below `--unsafe=2` | the secret parameters left out of `jwk`: `["k"]` |
| `proof` | always | the proof's result with it as the proof key, which vcrd makes for information whether or not the key can decide |
| `refused` | when the key may not decide | why: `weak_key`, `too_large` (an RSA modulus longer than the caller's limit), `not_for_signing`, `type_unsupported`, `embedded_key_alone`, `embedded_keys_differ`, `not_found` (the caller-supplied key that stands in when none is chosen), or, for the key of a member that is not eligible, `excluded_by_member`, `kid_not_header_kid` or `alg_alias` |

`outcome: not_attempted` with another key's `proof: correct` means that the signature
holds for a key vcrd did not let decide (REQUIREMENTS §10).

Each key is named by its JWK Thumbprint (RFC 7638; REQUIREMENTS §15): the SHA-256, in
base64url, of its public members as a canonical JSON object. Beside the thumbprint is the
key itself as a JWK, those same members, so that a reader can see which key a thumbprint
names and compare two keys by eye. For a `did:key` issuer, the key is the one the
identifier encodes; a `did:key` of a type vcrd names but cannot use has no thumbprint.

An embedded key's private members, if any, are never part of its JWK here. Findings about
keys name them the same way, without the JWK: `key`, and for the embedded key
`embedded_key`, each with its `kinds`, `method` or `location`, and `thumbprint`.
`verify.weak_key` adds `criterion`, the weak-key test the key fails: for Ed25519,
`small_order`; for RSA, `{"modulus_too_short": {"bits": b, "minimum": 2048}}`.
`verify.key_too_large` adds `bits` and `limit`. `verify.symmetric_proof` adds `algorithm`,
and its `key`, being symmetric, has no thumbprint.

### Making a key set from a credential

A credential with a `did:key` issuer gives a key set for `--key-set`: the issuer key's
`jwk`, from `key_provenance.keys`, with the header's `kid`. A member's `kid` is compared as
written and the header's as resolved, so a relative header `kid`, such as `#key-1`, needs
the issuer written before it. A command that writes a key set, and one that merges key
sets, are planned.

**Note:** `a_key_set_made_from_a_credential_verifies_it`, in vcrd-cli/tests/key_set.rs,
follows these steps and verifies with the set they make; change the two together.

```bash
vcrd verify credential.jwt --format json | jq '([.format.header[] | select(.path == "kid") | .value][0]) as $kid | {keys: [.proofs[0].key_provenance.keys[] | select(.kinds | index("issuer_identifier")) | .jwk + (if $kid then {kid: $kid} else {} end)]}' > issuer.jwks.json
```

```bash
vcrd verify credential.jwt --key-set issuer.jwks.json
```

## `findings`

One entry for each condition found, in phase order. A phase's `findings` list names each
kind of condition once; this list has the facts.

| Key | Present | Value |
|---|---|---|
| `code` | always | the kind of condition, `<phase>.<condition>`, such as `parse.base64url_invalid` |
| `phase` | always | the phase that found it |
| `attribution` | always | its most probable origin: `input`; `policy`, a limit the caller can change; `vcrd`, something vcrd does not support; or `environment`, such as missing key material |
| `severity` | always | `error` fails the phase; `warning` and `info` do not |
| `detail` | always | the facts of this condition, tagged by `type`, such as which segment or which JSON path it concerns |

Some conditions can occur many times: once for each repeated member name, say, or for each
key set member with private parameters. Such a condition has one entry, however many there
are. Its `detail` has `total`, how many, and `examples`, the first of them, at most 10. The
shape is the same when there is only one:

```json
{
  "code": "inspect.duplicate_name",
  "phase": "inspect",
  "attribution": "input",
  "severity": "error",
  "detail": {
    "examples": [
      {
        "count": 2,
        "path": "credentialSubject.achievement.criteria.narrative",
        "segment": "payload"
      }
    ],
    "total": 1,
    "type": "duplicate_name"
  }
}
```

[findings.md](findings.md) says which conditions these are: their entries have "Detail of
each example". `text` and `plain` name each example by its place, such as
`examples[0].path`.

## `not_evaluated`

One entry for each check vcrd did not make, so that a result never reads as more than it
checked:

| Key | Present | Value |
|---|---|---|
| `what` | always | the check, such as `issuer_accreditation` |
| `why` | always | the reason, such as `not_implemented` |

[findings.md](findings.md#checks-not-evaluated) describes each check and each reason,
and what a result does not establish without the check. Below its table of checks,
`text` names that document and section: `Described in   docs/findings.md, section
"Checks not evaluated"`. `plain` prints `not_evaluated.<what>: reason=<why>` alone.

## Examples

The curated example in `text`, at the default level. Every phase passes, and the claims'
names are shown with their values masked. The example declares `EdDSA`, so it has one
`info` finding, which this level counts and level 2 lists.

```bash
vcrd verify examples/ed25519.jwt --now 2026-10-01T00:00:00Z
```

```text
 Status                passed
 Input                 examples/ed25519.jwt
 Kind                  credential
 Issuer                did:key:z6MkpsLTxWPDwHepjwD5uTTUjkg9edkaFWqSMjejg6SPTv3N
 Types                 VerifiableCredential, ExampleDegreeCredential
 Credential validity   current, 2026-01-01T00:00:00Z to 2031-01-01T00:00:00Z

Phases
 Phase   | Outcome | Findings | Blocked by
---------+---------+----------+------------
 inspect | passed  |          |
 verify  | passed  |          |

Proof
 Suite                jws
 Algorithm            EdDSA
 Outcome              correct
 Validity             unbounded
 Deciding proof key   issuer key, from did:key

Claims
 Path                          | Type   | Visibility | Value
-------------------------------+--------+------------+----------
 credentialSubject.degree.name | string | masked     | (masked)
 credentialSubject.degree.type | string | masked     | (masked)
 credentialSubject.id          | string | masked     | (masked)
 id                            | string | masked     | (masked)

Findings
 Not shown   1 info finding (see --verbosity 2)

Not evaluated
 Check                | Reason
----------------------+-----------------
 issuer_accreditation | not_implemented
 context_resolution   | not_implemented

 Described in   docs/findings.md, section "Checks not evaluated"
```

A signature that has expired, in `plain`. Each line names the JSON key or path its
values come from, and the finding's detail follows its code. The error is `findings[1]`
because `findings[0]` is the `info` finding this level leaves out.

```bash
vcrd verify fixtures/exp-past.jwt --now 2026-10-01T00:00:00Z --format plain
```

```text
status: verify_failed
input.source: file
input.path: fixtures/exp-past.jwt
credential.kind: credential
credential.issuer: did:key:z6MkpsLTxWPDwHepjwD5uTTUjkg9edkaFWqSMjejg6SPTv3N
credential.types: VerifiableCredential, ExampleDegreeCredential
credential.validity: current
credential.valid_from: 2026-01-01T00:00:00Z
credential.valid_until: 2031-01-01T00:00:00Z
phases.inspect: outcome=passed
phases.verify: outcome=failed findings=verify.proof_expired
proofs[0].suite: jws
proofs[0].algorithm: EdDSA
proofs[0].outcome: correct
proofs[0].validity: expired
proofs[0].key_provenance.deciding: 0
proofs[0].key_provenance.keys[0].kinds: issuer_identifier
proofs[0].key_provenance.keys[0].method: did:key
proofs[0].key_provenance.keys[0].proof: correct
credential.claims.credentialSubject.degree.name: type=string visibility=masked value=(masked)
credential.claims.credentialSubject.degree.type: type=string visibility=masked value=(masked)
credential.claims.credentialSubject.id: type=string visibility=masked value=(masked)
credential.claims.id: type=string visibility=masked value=(masked)
findings[1]: code=verify.proof_expired attribution=input severity=error claim=exp now=2026-10-01T00:00:00Z skew_seconds=0 value=1780272000 value_date_time=2026-06-01T00:00:00Z
findings: 1 info finding (see --verbosity 2)
not_evaluated.issuer_accreditation: reason=not_implemented
not_evaluated.context_resolution: reason=not_implemented
```

The JSON examples below select keys with `jq`.

The curated example, inside its validity period: every phase passes. Verify's one kind of
finding is the `info` finding for `EdDSA`.

```bash
vcrd verify examples/ed25519.jwt --now 2026-10-01T00:00:00Z --format json | jq '{status, exit_code, phases}'
```

```json
{
  "status": "passed",
  "exit_code": 0,
  "phases": {
    "parse": { "outcome": "passed", "findings": [] },
    "inspect": { "outcome": "passed", "findings": [] },
    "verify": { "outcome": "passed", "findings": ["verify.algorithm_deprecated"] }
  }
}
```

A failed phase that does not block the next: `validUntil` is earlier than `validFrom`,
which also puts the clock before `validFrom`. Inspect lists both kinds of finding, and
verify still runs and finds the signature sound. `status` reports only the inspect
failure; `phases` shows both results.

```bash
vcrd verify fixtures/validity-reversed.jwt --now 2026-10-01T00:00:00Z --format json | jq '{status, exit_code, phases}'
```

```json
{
  "status": "inspect_failed",
  "exit_code": 3,
  "phases": {
    "parse": { "outcome": "passed", "findings": [] },
    "inspect": {
      "outcome": "failed",
      "findings": ["inspect.valid_until_before_valid_from", "inspect.not_yet_valid"]
    },
    "verify": { "outcome": "passed", "findings": ["verify.algorithm_deprecated"] }
  }
}
```

A credential with no `issuer`: inspect fails, and verify is blocked because there is no
key for verify to use. `blocked_by.phase` points at inspect, whose findings, here one,
say what was wrong; the top-level `findings` list has each one in full.

```bash
vcrd verify fixtures/issuer-missing.jwt --now 2026-10-01T00:00:00Z --format json | jq '{status, exit_code, phases, findings}'
```

```json
{
  "status": "inspect_failed",
  "exit_code": 3,
  "phases": {
    "parse": { "outcome": "passed", "findings": [] },
    "inspect": { "outcome": "failed", "findings": ["inspect.issuer_missing"] },
    "verify": {
      "outcome": "not_reached",
      "blocked_by": {
        "phase": "inspect",
        "reason": "impossible",
        "missing": "key_material",
        "consulted": ["issuer_identifier"]
      },
      "findings": []
    }
  },
  "findings": [
    {
      "code": "inspect.issuer_missing",
      "phase": "inspect",
      "attribution": "input",
      "severity": "error",
      "detail": { "type": "issuer_missing" }
    }
  ]
}
```

A signature that has expired while the credential has not: the JWT's `exp` is earlier than
the clock, and `validUntil` is later. Inspect passes and the signature verifies; the
proof's `validity` is `expired`, and verify fails.

```bash
vcrd verify fixtures/exp-past.jwt --now 2026-10-01T00:00:00Z --format json | jq '{status, exit_code, credential: .credential.validity, proofs: [.proofs[] | {outcome, validity}], findings: [.findings[] | {code, detail}]}'
```

```json
{
  "status": "verify_failed",
  "exit_code": 4,
  "credential": "current",
  "proofs": [{ "outcome": "correct", "validity": "expired" }],
  "findings": [
    {
      "code": "verify.algorithm_deprecated",
      "detail": { "declared": "EdDSA", "replacement": "Ed25519", "type": "algorithm_deprecated" }
    },
    {
      "code": "verify.proof_expired",
      "detail": {
        "claim": "exp",
        "now": "2026-10-01T00:00:00Z",
        "skew_seconds": 0,
        "type": "proof_expired",
        "value": 1780272000,
        "value_date_time": "2026-06-01T00:00:00Z"
      }
    }
  ]
}
```

`value` is `exp` as written, in seconds since 1970-01-01T00:00:00Z; `value_date_time` is
the same instant, absent if it is outside the years -9999 to 9999.

A credential with no `issuer` that carries its signer's key in the header's `jwk`. With no
issuer key, vcrd refuses the embedded key, `refused: embedded_key_alone`, so no key
decides: there is no `deciding`, `outcome` is `not_attempted`, and verify fails,
attributed to the caller's policy. `proof: correct` says the signature holds for the
refused key: the credential was signed by whoever holds that key, which is all a key the
credential asserts about itself can show. `verify.non_deciding_key_proof_correct` says the
same as a finding. With no deciding proof key, the `info` finding for `EdDSA` has no
`replacement`.

```bash
vcrd verify fixtures/embedded-jwk-only.jwt --now 2026-10-01T00:00:00Z --format json | jq '{status, exit_code, proofs: [.proofs[] | {outcome, key_provenance}], findings: [.findings[] | {code, attribution}]}'
```

```json
{
  "status": "inspect_failed",
  "exit_code": 5,
  "proofs": [
    {
      "outcome": "not_attempted",
      "key_provenance": {
        "keys": [
          {
            "kinds": ["credential_embedded"],
            "location": "header.jwk",
            "thumbprint": "0kK-Zjs_vVav2Mgu9S8siRJe5kiAirSKcKbBklPk90c",
            "jwk": { "crv": "Ed25519", "kty": "OKP", "x": "mr_OeAx1DyiX4A43ybyqSq5M1eqR4HqXxtw69t3R2c0" },
            "proof": "correct",
            "refused": "embedded_key_alone"
          }
        ]
      }
    }
  ],
  "findings": [
    { "code": "inspect.issuer_missing", "attribution": "input" },
    { "code": "verify.embedded_key_refused", "attribution": "policy" },
    { "code": "verify.algorithm_deprecated", "attribution": "input" },
    { "code": "verify.non_deciding_key_proof_correct", "attribution": "input" }
  ]
}
```

An input that does not parse: both later phases are blocked by parse.
The header, `not`, and the payload, `a`, each fail to decode; the signature, `jws`,
decodes. Parse lists that kind of finding once, and the top-level `findings` list has one
entry for each segment, with its problem. In `not`, the `t` leaves non-zero bits after
the last whole byte; `a` is too short to encode a byte.

```bash
printf 'not.a.jws' | vcrd verify --format json | jq '{phases, findings: [.findings[] | {code, segment: .detail.segment, problem: .detail.problem}]}'
```

```json
{
  "phases": {
    "parse": { "outcome": "failed", "findings": ["parse.base64url_invalid"] },
    "inspect": {
      "outcome": "not_reached",
      "blocked_by": { "phase": "parse", "reason": "impossible" },
      "findings": []
    },
    "verify": {
      "outcome": "not_reached",
      "blocked_by": { "phase": "parse", "reason": "impossible" },
      "findings": []
    }
  },
  "findings": [
    {
      "code": "parse.base64url_invalid",
      "segment": "header",
      "problem": "nonzero_trailing_bits"
    },
    {
      "code": "parse.base64url_invalid",
      "segment": "payload",
      "problem": "invalid_length"
    }
  ]
}
```

A caller error: no phase ran, so no phase has `blocked_by`. `error.code` names the kind
of error; `error.message` has the text, which vcrd also writes to standard error.

| `error.code` | The error |
|---|---|
| `usage` | The command line is invalid: an unknown flag, or a value a flag does not take. |
| `config_invalid` | A setting from the environment or the configuration file cannot be used: the file cannot be read or is not TOML, it has an unknown key, or a value is not one the setting takes ([configuration.md](configuration.md)). |
| `no_input` | No file was named and standard input is a terminal. |
| `input_unreadable` | The credential's file, or standard input, cannot be read. |
| `key_set_unreadable` | The file `--key-set` names cannot be read. |
| `key_set_too_large` | The key set is over its size limit, 64 KiB by default, checked before it is parsed. `max_key_set_bytes`, in the configuration file's `[limits]` table, raises it ([configuration.md](configuration.md#limits)). |
| `key_set_too_deep` | The key set is nested deeper than the depth limit, checked before it is parsed. |
| `key_set_invalid` | The key set is not JSON, or not a JWK Set (RFC 7517 §5): the message says what was found, such as a single JWK, which belongs in `{"keys": [...]}`. |
| `key_set_rejected` | With `--key-set-checks strict`, the default, the key set has problems: a member RFC 7517 §5 says to ignore, a member with private parameters, one `kid` on two different keys of one key type, or a member holding a weak key. The message names each problem by its members' positions; with more than 10, it says how many there are and lists the first 10. `--key-set-checks lenient` reports them as warnings instead. |
| `algorithms_invalid` | `--algorithms` names something it cannot allow: a name that is not one of IANA's JWS algorithms (names are case-sensitive, and for one in another case the message gives the registered name), `none`, which is never allowed, or an empty name, such as one between two commas. The message names each, and lists the names that may be allowed, with the date vcrd read IANA's registry. When the names came from the environment or the configuration file, the message says which. |

The key set and `--algorithms` are read by verify alone; inspect ignores them, as it
ignores the other key options.

```bash
vcrd --format json --no-such-flag 2>/dev/null | jq '{status, exit_code, error: .error.code, verify: .phases.verify}'
```

```json
{
  "status": "caller_error",
  "exit_code": 1,
  "error": "usage",
  "verify": { "outcome": "not_reached", "findings": [] }
}
```

The commands run the built binary; from a checkout, `cargo run -q -p vcrd-cli --` in place
of `vcrd` does the same.
