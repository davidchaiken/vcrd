# Milestone 2 review

**Scope.** [DEVELOPMENT-PLAN.md], milestone 2: the implementation reviewed against the
normative text of each standard it implements, as its milestone review lists them, with
the two sections added before slice 9 (decided 2026-12-11), [RFC 7515] §10.5 and
[RFC 2104] §2. Round 1 added one more, [RFC 7515] §10.6, a MUST on the RS algorithms that
milestone 2 brought and milestone 1's review did not read. The review runs in rounds,
and this record grows with each:

| Round | Texts | State |
|---|---|---|
| 1 | [RFC 7518] §3.1–3.6 (JSON Web Algorithms: the signature and MAC algorithms); [RFC 9864] §2.1; the JWS algorithm names of IANA's [JOSE registry]; [RFC 7515] §10.5 and §10.6; the known answers of [RFC 7515] A.1–A.4 and [RFC 7520] §4.1–4.4 | below; gaps 1 and 2, two checks missing, added |
| 2 | keys: [RFC 7517]; [RFC 7518] §2 and §6.1–6.4; [RFC 7638]; [RFC 8037]; [RFC 2104] §2; [did:key] v0.9's create and read algorithms, with each codec's source | planned |
| 3 | under the suite: [RFC 8017] §8.1.2, §8.2.2 and §9.1.2, with `rsa`'s code; FIPS 186-5 §6.4.2 and SEC 1 v2.0 §2.3.3–2.3.4, with `ecdsa`'s and the curve crates' | planned |
| 4 | key policy: [RFC 8725] §3.1–3.5 and §3.8; [VC-JOSE-COSE] §4.1–4.2 and §5 | planned |
| 5 | the records: the terminology check ([REQUIREMENTS] §15); [ARCHITECTURE] §9's rows; the exit criteria; the Closes list; slice 4's Linux run; a CI job for the debugging image | planned |

Each round also completes the entries of [docs/findings.md](../findings.md) whose
standard it reads.

**Where checked.** Branch `milestone-2`: round 1 from `83b3b65`. Toolchain 1.99.1
(rustc 1.99.1, 58cf8f9c3). Locally on macOS 27.2.1, arm64. Line numbers are those after
each round's changes, except in [Gaps found](#gaps-found), which describes the commit
the round started from.

**Texts.** Downloaded on 2026-12-11 from rfc-editor.org as plain text, and read there in
full, not through a fetch tool: for round 1, [RFC 7515], [RFC 7518], [RFC 7520] and
[RFC 9864]. Read on 2026-12-11 through a fetch tool's extraction: IANA's [JOSE registry],
"JSON Web Signature and Encryption Algorithms", whose page shows "Last Updated
2026-11-16". Each row abridges one sentence, or one procedural step, and keeps its
keyword.

**Reproduce.** `make ci-ok` and `make test-powerset` run every check named below. A test
is named by its file and function, and runs alone with
`cargo test -p <crate> --test <file> <function>`, or, for a test inside a source file,
`cargo test -p vcrd-core --all-features --lib -- <module path>::<function>`.

**Status key.** *Met*: implemented, with the check that shows it; "gap N, fixed" when
this review found it missing and it was fixed here; "gap N, check added" when vcrd
already did what the sentence asks and this review added the check that shows it.
*Deviates*: vcrd departs from the sentence on purpose, as the cited decision records.
*Later*: deferred, to the milestone or [ARCHITECTURE] §10 item named. *Round N*: a later
round reviews it, under its own standard. *Not applicable*: the sentence binds only
producers, or concerns something vcrd never does; the row says which.

## [RFC 7518] §3, the signature and MAC algorithms

In this section `jws.rs` is `vcrd-core/src/suites/jws.rs`.

| Section | Keyword | Sentence (abridged) | Mechanism | Check | Status |
|---|---|---|---|---|---|
| §3.1 | — | The JWS algorithms: HS256 Required; RS256 Recommended; ES256 Recommended+; HS384, HS512, RS384, RS512, ES384, ES512, PS256, PS384, PS512 and `none` Optional. | `Jws::algorithms` lists every one but `none`, with `Ed25519` and `EdDSA` (`jws.rs:80`); `none` is always rejected (decided 2026-11-13). | `jws.rs` `every_algorithm_the_suite_names_is_registered`, `names_an_unsupported_algorithm_and_what_is_supported` | Met |
| §3.2 | MUST | An HMAC key is at least as long as the hash's output: 256 bits for HS256, 384 for HS384 and 512 for HS512. | `hmac_sha2` refuses a shorter key as `verify.key_too_short`, with no proof attempted (`jws.rs:436`). | `jws.rs` `an_hmac_key_shorter_than_the_hash_is_refused`; `vcrd-cli/tests/key_set_examples.rs` `an_hmac_key_shorter_than_the_hash_is_refused`, on `fixtures/weak-key-hs256.jwt` | Met ([S2], slice 8) |
| §3.2 | — | The MAC is RFC 2104's HMAC with the algorithm's hash, over the JWS Signing Input, keyed with the shared key; the JWS Signature is its output. | `Hmac::<Sha256>`, `<Sha384>` or `<Sha512>` over the signing input (`jws.rs:258-284`); a MAC of another length is `verify.signature_length` (`jws.rs:447`). | `jws.rs` `hmac_known_answers` ([RFC 7515] A.1, [RFC 7520] §4.4, RFC 4231 §4.7–4.8), `checks_an_hmacs_length`, `rejects_an_hmac_with_any_octet_changed` | Met |
| §3.2 | MUST | The computed MAC is compared with the JWS Signature in constant time. | `Mac::verify_slice`, which checks the length and then compares with `ctutils`'s `CtEq::ct_eq` (`digest` 0.11.3, `src/mac.rs`); vcrd never handles the computed MAC (`jws.rs:257-284`). vcrd neither implements nor audits constant-time code (decided 2026-12-04; [ARCHITECTURE] §2). | By inspection | Met, as `hmac`'s documentation directs |
| §3.3, §3.5 | MUST | An RSA key for RS256 to RS512 and PS256 to PS512 is at least 2048 bits. | `PublicKey::weakness` gives `ModulusTooShort` (`vcrd-core/src/keys.rs:89`), and a weak key is refused at resolution, `verify.weak_key`, from every source. | `vcrd-cli/tests/verify.rs` `an_rsa_key_under_2048_bits_is_weak`, on `fixtures/weak-key-rsa.jwt`; `keys.rs`'s tests for each source | Met ([S1], slice 7) |
| §3.3 | — | RS256 is validated by RSASSA-PKCS1-v1_5-VERIFY with SHA-256; RS384 and RS512 likewise, with SHA-384 and SHA-512. | `rsassa` checks the length and range, then `pkcs1v15_verify` with the hash `alg` names (`jws.rs:227-241`, `:389`). | `jws.rs` `rfc7515_known_answers` (A.2), `rfc7520_known_answers` (§4.1), `checks_an_rsa_signatures_length_and_range`, `rejects_an_rsa_signature_with_any_octet_changed`; `vcrd-cli/tests/verify.rs` `each_rsa_algorithm_verifies_with_the_embedded_key_and_the_opt_in` | Met; round 3 reads `rsa`'s code |
| §3.4 | MUST NOT | In signing, R and S are each written in full, keeping leading zero octets, and concatenated. | — | — | Not applicable: binds the signer. The length check below rejects a shortened R or S |
| §3.4 | MUST | Validation, step 1: the JWS Signature is 64 octets for ES256, 96 for ES384 and 132 for ES512, each 521-bit integer in 66 octets; otherwise validation fails. | `ecdsa` refuses any other length, a DER encoding included, as `verify.signature_length` (`jws.rs:44-46`, `:357`). | `jws.rs` `checks_an_ecdsa_signatures_length_and_scalars` | Met |
| §3.4 | — | Steps 2 and 3: the halves are R and S, big-endian (SEC 1 §2.3.7), submitted with the key to the curve's validator with the curve's hash. | `Signature::from_slice` takes R ‖ S, and an R or S of 0, or not less than n, is `verify.signature_scalar_out_of_range`; `VerifyingKey::verify` hashes with the curve's SHA-2 hash (`jws.rs:200-226`). | `jws.rs` `rfc7515_known_answers` (A.3, A.4), `rfc7520_es512_known_answer` (§4.3, new), `rfc6979_known_answers`, `checks_an_ecdsa_signatures_length_and_scalars`, `rejects_an_ecdsa_signature_with_any_octet_changed`; `vcrd-cli/tests/verify.rs` `each_ecdsa_algorithm_verifies_with_a_key_on_its_curve` | Met; round 3 reads the crates' code |
| §3.5 | — | PSS uses MGF1 with the signature's own hash, a salt as long as the hash's output, and RFC 3447's other defaults. | `pss_verify` with the hash `alg` names (`jws.rs:242-256`); a salt of another length is `verify.signature_invalid` (decided 2026-12-01). | `jws.rs` `rfc7520_known_answers` (§4.2, PS384), `a_pss_salt_is_as_long_as_the_hash` | Met; round 3 reads how `rsa` fixes the salt's length |
| §3.6 | MUST | An unsecured JWS's signature is empty, and a recipient verifies that it is. | vcrd rejects every `alg` `none` as `verify.algorithm_none`, whatever its signature (`jws.rs:137`). | `vcrd-cli/tests/verify.rs` `alg_none_is_rejected`, on `fixtures/alg-none.jwt` | Met: rejected, empty signature or not |
| §3.6 | MUST NOT | An unsecured JWS is not accepted by default, nor unless the application says that one object may be unprotected; acceptance is not signalled globally (MUST NOT), and is signalled per object (SHOULD). | No option accepts one: `--algorithms none` is a caller error (`vcrd-core/src/algorithms.rs:106`), and the suite rejects `none` before it reads the allowlist (`jws.rs:137`). | `algorithms.rs` `refuses_none_an_empty_name_and_a_name_not_registered`; `vcrd-cli/tests/algorithms.rs` `a_list_that_cannot_be_allowed_is_a_caller_error_with_cores_message`; `vcrd-cli/tests/verify.rs` `alg_none_is_rejected` | Met: never accepted |

## [RFC 9864] §2.1, fully specified ECDSA

| Section | Keyword | Sentence (abridged) | Mechanism | Check | Status |
|---|---|---|---|---|---|
| §2.1 | — | COSE's ECDSA identifiers name no curve, so ESP256, ESP384, ESP512 and four Brainpool identifiers are defined for COSE; the JOSE ones of [RFC 7518] already name their curve. | ES256, ES384 and ES512 each take one curve (`KEY_TYPES`, `jws.rs:65-67`), and a key on another is `verify.key_type_mismatch`. The ESP names are COSE's alone and not in the JOSE registry, so `alg` `ESP256` is `verify.algorithm_unsupported`, and `--algorithms ESP256` a caller error. | `jws.rs` `binds_each_algorithm_to_the_key_types_it_takes`, `takes_the_key_type_each_algorithms_definition_names`; `vcrd-cli/tests/verify.rs` `an_algorithm_for_another_curve_is_a_key_type_mismatch` | Met |

## IANA's JWS algorithm names

| Entry | Keyword | Registry (abridged) | Mechanism | Check | Status |
|---|---|---|---|---|---|
| The `alg` entries | — | The entries whose usage location is `alg` and whose description is a signature or MAC algorithm: twenty, the page last updated 2026-11-16. | `JWS_ALGORITHMS` holds the same twenty, in the registry's order (`vcrd-core/src/algorithms.rs:23`), unchanged since the read of 2026-11-28; `JWS_ALGORITHMS_READ`, which a caller error quotes, is now 2026-12-11. | `jws.rs` `every_algorithm_the_suite_names_is_registered`; `algorithms.rs` `suggests_the_registered_name_for_one_in_another_case` | Met |
| `none` | — | Deprecated, citing draft-ietf-jose-deprecate-none-rsa15-08. | Always rejected, as under [RFC 7518] §3.6 above. | As §3.6 | Met |
| `EdDSA` | — | Deprecated ([RFC 9864] §4.1.2). | `verify.algorithm_deprecated`, an `info` finding (milestone 1, round 2). | `vcrd-cli/tests/verify.rs` `the_deprecated_name_eddsa_is_reported_for_information` | Met |

## [RFC 7515] §10.5 and §10.6, MACs and algorithm validation

| Section | Keyword | Sentence (abridged) | Mechanism | Check | Status |
|---|---|---|---|---|---|
| §10.5 | — | A MAC shows only that one of the parties holding its key made the message, and cannot prove to a third party who made it. | When the deciding proof is correct and its key symmetric, the runner adds `verify.symmetric_proof`, a warning (`vcrd-core/src/runner.rs` `key_reports`, `:590`; decided 2026-12-06). | `vcrd-core/tests/verify.rs` `a_correct_mac_that_decides_is_named_symmetric`, `no_other_proof_is_named_symmetric`; `vcrd-cli/tests/key_set_examples.rs` `an_hmac_key_from_the_key_set_decides` | Met |
| §10.6 | MUST | Where a signature encodes its algorithm, as an RSASSA-PKCS1-v1_5 signature encodes its hash, a verifier makes sure that it is the one `alg` names. | Each RS arm verifies with the hash `alg` names (`jws.rs:227-241`), never one the signature names. | `jws.rs` `an_rsa_signature_is_incorrect_under_another_rsa_algorithm` (new; R1) | Met: gap 2, check added |

## Known answers

| Text | Algorithm | Check, in `jws.rs` | Status |
|---|---|---|---|
| [RFC 7515] A.1 | HS256 | `hmac_known_answers` | Met |
| [RFC 7515] A.2 | RS256 | `rfc7515_known_answers` | Met |
| [RFC 7515] A.3 | ES256 | `rfc7515_known_answers` | Met |
| [RFC 7515] A.4 | ES512 | `rfc7515_known_answers` | Met |
| [RFC 7520] §4.1 | RS256; `rsa`'s signing reproduces Figure 12 | `rfc7520_known_answers` | Met |
| [RFC 7520] §4.2 | PS384 | `rfc7520_known_answers` | Met |
| [RFC 7520] §4.3 | ES512, with §3.1's P-521 key | `rfc7520_es512_known_answer` (new; R2) | Met: gap 1, check added |
| [RFC 7520] §4.4 | HS256 | `hmac_known_answers` | Met |

## The checks shown to fail

[REQUIREMENTS] §11 holds that a check which has never failed has not shown that it detects
anything. Each check below failed, with a fault planted or before the change it checks,
and then passed.

| # | Check | Fault, or state before | Result |
|---|---|---|---|
| R1 | `jws.rs` `an_rsa_signature_is_incorrect_under_another_rsa_algorithm`, new, which passed at its first run | The RS256 arm trying SHA-384 and SHA-512 after SHA-256, as a library that takes the hash from the signature would | `signed RS384, declared RS256` |
| R2 | `jws.rs` `rfc7520_es512_known_answer`, new, which passed at its first run | `ES512_SCALAR` 65, 521 bits rounded down to whole octets rather than up | `SignatureLength { algorithm: "ES512", expected: 130, found: 132 }` |

## Gaps found

### Round 1, at `83b3b65`

Both gaps are checks missing, found by reading the suite's tests against the texts: vcrd
already did what each sentence asks.

1. **[RFC 7520] §4.3 had no known-answer test**, though the plan lists §4.1–4.4. The
   suite's tests had §4.1, §4.2 and §4.4. ES512 was checked against [RFC 7515] A.4 and
   against `p521`'s own signing.
   - *Test:* `jws.rs` `rfc7520_es512_known_answer`, with §3.1's public key, Figure 1, and
     §4.3's Figures 24 and 26.
   - *Before:* passed at its first run; R2 shows it failing on a planted fault. *After:*
     passed.
2. **No check showed that vcrd verifies with the hash `alg` names** ([RFC 7515] §10.6).
   A change that took the hash from the signature, as some libraries do, would have passed
   every test: each known answer and each octet change keeps to one algorithm.
   - *Test:* `jws.rs` `an_rsa_signature_is_incorrect_under_another_rsa_algorithm`: a
     signature under each of the six RS and PS algorithms, with [RFC 7520] §3.4's key,
     under each of the others.
   - *Before:* passed at its first run; R1 shows it failing on a planted fault. *After:*
     passed.

[ARCHITECTURE]: ../../ARCHITECTURE.md
[DEVELOPMENT-PLAN.md]: ../../DEVELOPMENT-PLAN.md
[did:key]: https://w3c-ccg.github.io/did-key-spec/
[JOSE registry]: https://www.iana.org/assignments/jose/jose.xhtml
[REQUIREMENTS]: ../../REQUIREMENTS.md
[RFC 2104]: https://www.rfc-editor.org/rfc/rfc2104
[RFC 7515]: https://www.rfc-editor.org/rfc/rfc7515
[RFC 7517]: https://www.rfc-editor.org/rfc/rfc7517
[RFC 7518]: https://www.rfc-editor.org/rfc/rfc7518
[RFC 7520]: https://www.rfc-editor.org/rfc/rfc7520
[RFC 7638]: https://www.rfc-editor.org/rfc/rfc7638
[RFC 8017]: https://www.rfc-editor.org/rfc/rfc8017
[RFC 8037]: https://www.rfc-editor.org/rfc/rfc8037
[RFC 8725]: https://www.rfc-editor.org/rfc/rfc8725
[RFC 9864]: https://www.rfc-editor.org/rfc/rfc9864
[VC-JOSE-COSE]: https://www.w3.org/TR/2026/REC-vc-jose-cose-20261013/
