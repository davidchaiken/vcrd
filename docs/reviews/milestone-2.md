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
| 2 | the four rounds planned after round 1, as one (decided 2026-12-12): keys, [RFC 7517], [RFC 7518] §2 and §6.1–6.4, [RFC 7638], [RFC 8037], [RFC 2104] §2, and [did:key] v0.9's create and read algorithms with each codec's source; under the suite, [RFC 8017] §8.1.2, §8.2.2 and §9.1.2 with `rsa`'s code, and FIPS 186-5 §6.4.2 and SEC 1 v2.0 §2.3.3–2.3.4 with `ecdsa`'s and the curve crates'; key policy, [RFC 8725] §3.1–3.5 and §3.8, and [VC-JOSE-COSE] §4.1–4.2 and §5; and the records, the terminology check ([REQUIREMENTS] §15), [ARCHITECTURE] §9's rows, the exit criteria, the Closes list, slice 4's Linux run and a CI job for the debugging image | below; gaps 3 and 4 fixed; a build-only CI job for the debugging image |

Each round also completes the entries of [docs/findings.md](../findings.md) whose
standard it reads.

**Where checked.** Branch `milestone-2`: round 1 from `83b3b65`, round 2 from `ddc3053`.
Toolchain 1.99.1
(rustc 1.99.1, 58cf8f9c3). Locally on macOS 27.2.1, arm64. Line numbers are those after
each round's changes, except in [Gaps found](#gaps-found), which describes the commit
the round started from.

**Texts.** Downloaded on 2026-12-11 from rfc-editor.org as plain text, and read there in
full, not through a fetch tool: for round 1, [RFC 7515], [RFC 7518], [RFC 7520] and
[RFC 9864]; for round 2, [RFC 2104], [RFC 7517], [RFC 7518], [RFC 7638], [RFC 8017],
[RFC 8037] and [RFC 8725]. FIPS 186-5 (nvlpubs.nist.gov) and SEC 1 v2.0 (secg.org),
downloaded the same day as PDF, were read as text that `pdftotext` made of them on
2026-12-12. Read through a fetch tool's extraction: on 2026-12-11, IANA's
[JOSE registry], "JSON Web Signature and Encryption Algorithms", whose page shows "Last
Updated 2026-11-16"; on 2026-12-12, [did:key] v0.9, whose page shows no date or status,
the [multicodec table] on its `master` branch, and [VC-JOSE-COSE], whose status line
reads "W3C Recommendation 13 October 2026". Each row abridges one sentence, or one
procedural step, and keeps its keyword.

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

**Paths.** `jws.rs` is `vcrd-core/src/suites/jws.rs`, `keys.rs` is
`vcrd-core/src/keys.rs`, `key_set.rs` is `vcrd-core/src/key_set.rs`, `algorithms.rs` is
`vcrd-core/src/algorithms.rs`, and `verify.rs` alone is `vcrd-core/tests/verify.rs`.

## [RFC 7518] §3, the signature and MAC algorithms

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

## Keys: [RFC 7517], [RFC 7518] §2 and §6, [RFC 7638], [RFC 8037], [RFC 2104] §2

| Section | Keyword | Sentence (abridged) | Mechanism | Check | Status |
|---|---|---|---|---|---|
| [RFC 7517] §4 | MUST | A JWK's member names are unique: a parser rejects a repeated name, or keeps the last. | A key set member with a repeated parameter is ignored, `parameter_repeated` (`key_set.rs:555`); a header `jwk` is read by `Json::parse`, which keeps the last (milestone 1). | `key_set.rs` `an_ignored_member_says_why_and_the_rest_are_kept` | Met |
| [RFC 7517] §4 | MUST | A member not understood is ignored. | Only the members a key type requires, and a member's `kid`, `alg`, `use` and `key_ops`, are read (`keys.rs:326`; `key_set.rs:572-592`). | By inspection | Met |
| [RFC 7517] §4.1 | MUST | `kty` is present. | `kty_missing`. | `keys.rs` `names_what_is_wrong_with_a_jwk` | Met |
| [RFC 7517] §4.2–4.4 | — | `use`, `key_ops` and `alg` say what a key is for. | A key set member's `use` other than `sig`, `key_ops` without `verify`, or `alg` naming another algorithm excludes it (`check_member`, `keys.rs:1228`). A header `jwk`'s are not read: the credential asserts them. | `verify.rs` `a_members_own_parameters_can_exclude_the_algorithm` | Met |
| [RFC 7517] §4.3 | MUST NOT | `key_ops` holds no value twice; `use` and `key_ops`, if both are present, agree (MUST). | — | — | Not applicable: binds the producer. Each excludes on its own, so a member they disagree on is excluded |
| [RFC 7517] §4.5 | SHOULD | Different keys in a set have different `kid`s; keys of different types may share one, as alternatives. | One `kid` on different keys of one type is `kid_repeated`, rejected by strict checks and a warning under lenient ones; keys of different types are alternatives (`key_set.rs:283`). | `verify.rs` `one_kid_on_two_keys_of_one_type_is_rejected_unless_lenient`, `members_that_share_a_kid_and_differ_in_key_type_are_alternatives` | Met |
| [RFC 7517] §4.6–4.9 | MUST | `x5u`, `x5c`, `x5t` and `x5t#S256`: the certificate's key is the JWK's, and the JWK's other members agree with the certificate. | vcrd reads no certificate. | — | Not applicable |
| [RFC 7517] §5 | MUST | A JWK Set has `keys`, an array of JWKs, and unique member names. | No `keys`, a single JWK, or `keys` not an array or repeated, is a caller error (`key_set.rs:187-202`). | `key_set.rs` `a_jwk_set_is_read_and_anything_else_is_named` | Met |
| [RFC 7517] §5 | SHOULD | A JWK with a `kty` not understood, a required member missing, or a value out of range is ignored. | With `--key-set-checks lenient`, ignored with `verify.key_set_member_ignored`; with `strict`, the default, the set is rejected (`key_set.rs:220`). | `verify.rs` `strict_checks_reject_a_set_with_problems_and_name_each`; `key_set.rs` `an_ignored_member_says_why_and_the_rest_are_kept` | Deviates by default, as decided 2026-11-24; lenient checks do as §5 says |
| [RFC 7517] §5.1 | — | The order of `keys` implies no preference. | Members are matched by `kid` and key type, and of correct proofs the least thumbprint is consulted. | `verify.rs` `the_set_is_unordered_and_a_key_that_did_not_sign_changes_nothing`; `keys.rs` `of_two_correct_keys_the_one_consulted_does_not_depend_on_order`; `vcrd-core/tests/key_set_properties.rs` | Met |
| [RFC 7517] §9.2 | MUST | Private and symmetric keys are protected from disclosure. | A member's private parameters are a problem of their own, which strict checks reject; a symmetric key's `k` is masked, and its `Debug` shows its length alone. | `verify.rs` `strict_checks_reject_a_set_with_problems_and_name_each`, `an_oct_members_key_is_listed_and_its_secret_masked`; `keys.rs` `a_symmetric_keys_debug_shows_its_length_alone` | Met |
| [RFC 7518] §2 | MUST | A Base64urlUInt uses the fewest octets. | `n` or `e` with a leading zero octet is `key_invalid` (`rsa_jwk_key`, `keys.rs:404`). | `keys.rs` `reads_an_rsa_key_in_its_one_encoding_only` | Met |
| [RFC 7518] §6.1 | — | `kty`: `EC` Recommended+, `RSA` and `oct` Required. | All three, `oct` from a key set only; and `OKP` ([RFC 8037]). | — | Met |
| [RFC 7518] §6.2.1 | MUST | An EC public key has `crv`, `x` and `y`; `crv` is `P-256`, `P-384` or `P-521`, compared case-sensitively. | `REQUIRED_MEMBERS` (`keys.rs:326`) and `EC_CURVES` (`keys.rs:234`); another `crv` is read, and refused by type. | `keys.rs` `names_what_is_wrong_with_a_jwk`, `refuses_an_ec_key_in_any_other_encoding` | Met |
| [RFC 7518] §6.2.1.2–6.2.1.3 | MUST | `x` and `y` are each a coordinate's full length. | `ec_jwk_key` (`keys.rs:276`). | `keys.rs` `refuses_an_ec_key_in_any_other_encoding`, `an_ec_key_is_one_key_as_a_did_key_and_as_a_jwk` | Met |
| [RFC 7518] §6.3.1 | MUST | An RSA public key has `n` and `e`, each a Base64urlUInt. | `rsa_jwk_key` (`keys.rs:404`). | `keys.rs` `reads_an_rsa_key_in_its_one_encoding_only` | Met |
| [RFC 7518] §6.2.2, §6.3.2 | MUST | The private-key members' forms. | vcrd uses public keys alone, and reports a private member. | — | Not applicable |
| [RFC 7518] §6.4 | SHOULD | An `oct` key has an `alg`. | Read when present, and then binding; not required. | `verify.rs` `a_members_own_parameters_can_exclude_the_algorithm` | Not applicable: binds the producer |
| [RFC 7518] §6.4.1 | — | `k` is the base64url of the key's octets. | Strict base64url, so that one key has one spelling (`key_set.rs:613`). | `key_set.rs` `an_oct_members_k_is_strict_base64url` | Met |
| [RFC 7638] §3, §3.2 | — | A thumbprint hashes a key's required members, in lexicographic order, with no whitespace. | `PublicJwk::thumbprint` (`keys.rs:296`), over `REQUIRED_MEMBERS`. | `keys.rs` `jwk_thumbprint_matches_rfc7638_3_1`, `thumbprint_matches_rfc8037_a3` | Met |
| [RFC 7638] §3.3 | MUST | Names and values are not escaped, so a JWK that needs an escape has no thumbprint. | A required member holding a character JSON must escape is `key_invalid` (`keys.rs:363`). | `keys.rs` `a_jwk_without_an_rfc7638_thumbprint_is_invalid` (new; R3) | Met: gap 3, fixed |
| [RFC 7638] §3.5 | — | A key not in JWK form has the thumbprint of its JWK. | A `did:key`'s key, through `PublicKey::jwk` (`keys.rs:40`). | `keys.rs` `an_ec_key_is_one_key_as_a_did_key_and_as_a_jwk`, `ed25519_jwk_matches_rfc8037_a3` | Met |
| [RFC 8037] §2 | MUST | An OKP key has `kty` `OKP`, `crv` and `x`; a public key has no `d`. | `REQUIRED_MEMBERS`; `d` is a private member. | `keys.rs` `names_what_is_wrong_with_a_jwk` | Met |
| [RFC 8037] §3.1 | — | EdDSA's variant is the key's `crv`, Ed25519 or Ed448. | `KEY_TYPES` binds `EdDSA` to both (`jws.rs:69-70`); vcrd verifies Ed25519. | `jws.rs` `takes_the_key_type_each_algorithms_definition_names` | Met |
| [RFC 8037] §3.2 | MUST NOT | X25519 and X448 keys are not for signing. | `verify.did_key_not_for_signing`; under `EdDSA`, `verify.key_type_mismatch`. | `keys.rs` `a_key_agreement_key_is_not_for_signing`; `jws.rs` `takes_the_key_type_each_algorithms_definition_names` | Met |
| [RFC 2104] §2 | — | A key longer than the hash's block is hashed; a key is padded with zero octets to the block. | `SymmetricKey::hmac_block_key` (`keys.rs:149`), by which `oct` members are compared. | `keys.rs` `hmac_equivalent_keys_give_the_same_mac`, `hmac_equivalent_members_are_listed_as_one_key`; `key_set.rs` `hmac_equivalent_members_are_named_with_their_algorithms` | Met |

## [did:key] v0.9 and the [multicodec table]

| Step | Keyword | Sentence (abridged) | Mechanism | Check | Status |
|---|---|---|---|---|---|
| Syntax | — | The method-specific identifier is a multibase value, `z` (base58btc) or `u` (base64url). | `z` only, as the Create algorithm's step 3 requires; another prefix is `not_base58btc`. | `keys.rs` `names_what_is_wrong_with_a_did_key` | Met |
| Create, step 3 | MUST | The version is a positive integer; the value starts with `z` (`invalidDid`). | A version is `version_present` (milestone 1, gap 10). | `keys.rs` `names_a_version_before_the_multibase_value` | Met |
| Signature Method, step 3 | MUST | The key's length is its type's (`invalidPublicKeyLength`). | `key_length`. | `keys.rs` `refuses_an_ec_key_in_any_other_encoding` | Met |
| Signature Method, step 4 | MUST | The key is a proper encoding of its type, a point on the curve (`invalidPublicKey`). | `point_invalid` and `point_not_canonical`; an EC key's first octet is `0x02` or `0x03` (`keys.rs:1546`). | `keys.rs` `refuses_an_ec_key_in_any_other_encoding`, `rejects_a_key_not_encoded_as_rfc8032_requires`, `refuses_a_compact_ec_point_in_a_did_key` (new; R4) | Met: gap 4, fixed |
| The table | — | `0xe7` secp256k1-pub, 33 octets; `0xec` x25519-pub, 32; `0xed` ed25519-pub, 32; `0x1200` p256-pub, 33; `0x1201` p384-pub, 49; the curves' keys compressed. | `ED25519_PUB`, `EC_CURVES`, `NAMED_CODECS` and `KEY_AGREEMENT_CODECS` (`keys.rs:234`, `:1503-1512`), as [ARCHITECTURE] §8's table gives them, with its Source column. | `keys.rs` `names_a_key_type_it_cannot_use`, `a_key_agreement_key_is_not_for_signing` | Met |
| [multicodec table] | — | `0x1202` p521-pub (compressed), `0x1203` ed448-pub, `0x1204` x448-pub, `0x1205` rsa-pub (DER RSAPublicKey); each `draft`. | The same codes; P-521 decoded, as an extension of the method, and the others named only. | As above | Met |

The method's text disagrees with itself in two places, neither of which changes what vcrd
does: its syntax admits a `u` value that the Create algorithm then refuses, and the
Signature Method's step 5 forms the verification method's id from "multicodecValue",
where its example, and the Encryption Method's step 5, use the multibase value.

## Under the suite: [RFC 8017], FIPS 186-5 and SEC 1, with the crates' code

The crates' code was read as `cargo` downloaded it, in `~/.cargo/registry/src`: `rsa`
0.10.0, `ecdsa` 0.17.1, `p256` and `p384` 0.14.0, `p521` 0.14.1, `primeorder` 0.14.0 and
`sec1` 0.8.1. Paths below are within each crate.

| Section | Keyword | Sentence (abridged) | Mechanism | Check | Status |
|---|---|---|---|---|---|
| [RFC 8017] §5.2.2 | — | RSAVP1 takes s between 0 and n − 1, else "signature representative out of range". | vcrd's `rsassa` names it `verify.signature_scalar_out_of_range` (`jws.rs:412`); `rsa` checks it too (`src/pkcs1v15.rs:435`, `src/pss.rs:293`). | `jws.rs` `checks_an_rsa_signatures_length_and_range` | Met |
| [RFC 8017] §8.2.2, §9.2 | — | RSASSA-PKCS1-v1_5-VERIFY: S is k octets; RSAVP1; EM by I2OSP; EM′ = 0x00 ‖ 0x01 ‖ PS ‖ 0x00 ‖ DigestInfo; the two compared. | `rsa`'s `verify` (`src/pkcs1v15.rs:429-442`) and `pkcs1v15_sign_unpad` (`src/algorithms/pkcs1v15.rs:87-111`) check every octet: PS all `0xff`, and the DigestInfo of the hash `alg` names (`pkcs1v15_generate_prefix::<D>`, `src/pkcs1v15.rs:111`). The encoded message is compared whole, not parsed. | `jws.rs` `rfc7515_known_answers`, `rfc7520_known_answers`, `rejects_an_rsa_signature_with_any_octet_changed`, `an_rsa_signature_is_incorrect_under_another_rsa_algorithm` | Met |
| [RFC 8017] §8.1.2 | — | RSASSA-PSS-VERIFY: S is k octets; RSAVP1; EM by I2OSP in emLen = ⌈(modBits − 1)/8⌉ octets, k − 1 when modBits − 1 is a multiple of 8; EMSA-PSS-VERIFY. | `decode_signature` (`src/pss.rs:285-308`), which refuses an m too wide for emLen. | `jws.rs` `rfc7520_known_answers` (§4.2) | Met |
| [RFC 8017] §9.1.2 | — | EMSA-PSS-VERIFY's steps 3–14, with sLen the intended salt length. | `pss_verify::<D>` passes the hash's length as sLen (`src/pss.rs:63`), and `emsa_pss_verify_digest` (`src/algorithms/pss.rs:330-382`) follows the steps, with MGF1 on D; the salt length is never detected. | `jws.rs` `a_pss_salt_is_as_long_as_the_hash` | Met |
| FIPS 186-5 §6.4.2 | should | The public key's validity is checked (SP 800-186 Appendix D.1). | A point on the curve, never the identity: `from_sec1_bytes` for a `did:key`, the coordinates' lengths and then the same for a JWK (`keys.rs:259`, `:276`). | `keys.rs` `refuses_an_ec_key_in_any_other_encoding` | Met |
| FIPS 186-5 §6.4.2, step 1 | — | r and s are in [1, n − 1], else reject. | `Signature::from_scalars` (`ecdsa` `src/lib.rs:237-246`); vcrd names it `verify.signature_scalar_out_of_range` (`jws.rs:203-224`). | `jws.rs` `checks_an_ecdsa_signatures_length_and_scalars` | Met |
| FIPS 186-5 §6.4.2, steps 2–3 | — | e is the hash's leftmost bits, as many as n has, when the hash is longer. | `bits2scalar` (`ecdsa` `src/hazmat.rs:166-183`); the curve's hash is SHA-256, SHA-384 or SHA-512 (`src/ecdsa.rs:73` in `p256`, `:70` in `p384` and `p521`). | `jws.rs` `rfc6979_known_answers`, `rfc7515_known_answers`, `rfc7520_es512_known_answer` | Met |
| FIPS 186-5 §6.4.2, steps 4–9 | — | u = e·s⁻¹ and v = r·s⁻¹ mod n; R1 = [u]G + [v]Q, rejected if the identity; accepted if r = x mod n. | `verify_prehashed` (`ecdsa` `src/hazmat.rs:138-161`). The identity is refused implicitly: its x is 0, and r is not. | `jws.rs` `rejects_an_ecdsa_signature_with_any_octet_changed` | Met |
| FIPS 186-5 §6.4 | shall | A signature is verified with the domain parameters and hash it was made with. | Each ES algorithm takes one curve, with its hash (`KEY_TYPES`). | `jws.rs` `binds_each_algorithm_to_the_key_types_it_takes` | Met |
| FIPS 186-5 §6.4.2 | — | Any s in [1, n − 1] is accepted. | `NORMALIZE_S` is false for the three curves (`src/ecdsa.rs:60` in `p256`, `:57` in `p384` and `p521`): an s above n/2 is accepted (decided 2026-11-29). | `jws.rs` `checks_an_ecdsa_signatures_length_and_scalars` | Met |
| SEC 1 §2.3.3 | — | A point is `0x00` for the identity, `0x02` or `0x03` ‖ X compressed, `0x04` ‖ X ‖ Y uncompressed. | A JWK is made from the uncompressed form (`ec_jwk`, `keys.rs:243`). | `keys.rs` `an_ec_key_is_one_key_as_a_did_key_and_as_a_jwk` | Met |
| SEC 1 §2.3.4 | — | Octets to a point: a compressed point's first octet is `0x02` or `0x03`, else invalid; x a field element; y a square root, else invalid; an uncompressed point's first octet `0x04`, and the point on the curve. | `decode_did_key` takes `0x02` or `0x03` only (`keys.rs:1546`); `primeorder`'s `decompress` (`src/affine.rs:183-198`) recovers y. `sec1` 0.8.1 also reads `0x05`, a compact point, at the same length (`src/point.rs:533`). | `keys.rs` `refuses_an_ec_key_in_any_other_encoding`, `refuses_a_compact_ec_point_in_a_did_key` (new; R4) | Met: gap 4, fixed |

## Key policy: [RFC 8725] §3.1–3.5 and §3.8, [VC-JOSE-COSE] §4.1–4.2 and §5

| Section | Keyword | Sentence (abridged) | Mechanism | Check | Status |
|---|---|---|---|---|---|
| [RFC 8725] §3.1 | MUST | A library lets the caller specify the algorithms, and uses no other. | `--algorithms`, `Context::algorithms` (milestone 2, slice 5). | `vcrd-cli/tests/algorithms.rs` `the_exit_criteria_cases`; `jws.rs` `checks_support_and_the_allowlist_independently` | Met |
| [RFC 8725] §3.1 | MUST | `alg` names the algorithm the operation uses. | The suite verifies with the algorithm `alg` names (round 1). | `jws.rs` `an_rsa_signature_is_incorrect_under_another_rsa_algorithm` | Met |
| [RFC 8725] §3.1 | MUST | Each key is used with exactly one algorithm, checked when it is used. | An EC key is bound to one algorithm by its curve. A key set member's own `alg` binds it; otherwise one RSA key serves the six RS and PS algorithms, one `oct` key the three HS ones, and `EdDSA` and `Ed25519` are one algorithm for an Ed25519 key. | `verify.rs` `a_members_own_parameters_can_exclude_the_algorithm` | Deviates, as [ARCHITECTURE] §8 records: neither key says which algorithm, and the caller binds one with a member's `alg` or with `--algorithms` |
| [RFC 8725] §3.2 | MUST | Only cryptographically current algorithms are allowed; `none` is not consumed unless the caller asks (SHOULD NOT). | The supported set; `none` never. | `vcrd-cli/tests/verify.rs` `alg_none_is_rejected` | Met |
| [RFC 8725] §3.3 | MUST | Every cryptographic operation is validated, and the JWT rejected if one fails. | One proof per credential; a Nested JWT is not read ([ARCHITECTURE] §10 [F3]). | — | Met |
| [RFC 8725] §3.4 | must | Cryptographic inputs, such as points, are validated. | As FIPS 186-5's preamble above; no ECDH. | As above | Met |
| [RFC 8725] §3.5 | MUST | Keys have enough entropy; a password is not an HMAC key (MUST NOT). | vcrd cannot tell a password from a key, and refuses an HMAC key shorter than its hash (round 1). | — | Not applicable beyond the length |
| [RFC 8725] §3.8 | MUST | When `iss` is present, the keys are checked to belong to the issuer. | The issuer key decides when it is present, and a caller-supplied key unlike it is a policy error without the override ([ARCHITECTURE] §8, rule 1). A key set matched by `kid` binds no key to an issuer: when vcrd cannot obtain the issuer key, `verify.issuer_key_not_obtained` says that the two were not compared. | `verify.rs` `a_caller_key_unlike_the_issuer_key_is_a_policy_error`, `a_key_set_lets_verify_run_without_an_issuer` | Later: key sets bound to an issuer, [ARCHITECTURE] §10 [Q8], milestone 3 |
| [VC-JOSE-COSE] §4.1–4.2 | MUST | `kid` with a DID URL; `iss` matching `issuer`; `kid` an absolute URL to a verification method when `iss` is absent. | Reviewed in milestone 1's round 3. Milestone 2 adds nothing they govern; its key set examples' `kid`s are absolute URLs under their issuers. | — | Met |
| [VC-JOSE-COSE] §5 | SHOULD | Verifiers minimize their processing of untrusted data, during key discovery too. | A key set member is chosen by the header's `kid` alone; an embedded key decides only with the opt-in; limits are checked before parsing; there is no network access. | `verify.rs` `the_set_is_unordered_and_a_key_that_did_not_sign_changes_nothing` | Met |

## The records

**Terminology ([REQUIREMENTS] §15).** Milestone 2's terms, against its standards: *key set*
(RFC 7517's JWK Set), *algorithm allowlist*, *weak key*, *symmetric key* and *MAC* were
not in the glossary, and are now; *caller-supplied key* and *refused* gain milestone 2's
cases. None conflicts with a standard in scope: RFC 7517 calls a JWK's members
parameters, as the key set's findings say, and RFC 7518 §3.2's "validated" is RFC 7515
§5.2's sense, which the glossary's *Validation* entry already covers.

**[ARCHITECTURE] §9.** Three rows read "designed" or "in the prototype" for mechanisms
milestone 1 built and tested: checks not performed, malformed input, and leakage through
output. Each now names its tests.

**The exit criteria** ([DEVELOPMENT-PLAN.md], milestone 2), each with its check:

| Criterion | Check | Status |
|---|---|---|
| Algorithm confusion: key-type mismatch, not unsupported | `vcrd-cli/tests/verify.rs` `hs256_with_the_issuers_public_key_is_a_key_type_mismatch`, on `fixtures/algorithm-confusion.jwt`, whose MAC `vcrd-core/tests/fixtures.rs` checks | Met |
| `none` | `vcrd-cli/tests/verify.rs` `alg_none_is_rejected` | Met |
| Unsupported (ES256K) | `vcrd-cli/tests/verify.rs` `an_algorithm_vcrd_does_not_implement_is_rejected_by_name` | Met |
| Policy-rejected, exit 5; unsupported and policy-rejected at once, exit 6 with two findings | `vcrd-cli/tests/algorithms.rs` `the_exit_criteria_cases` | Met |
| Key substitution, exit 4 | `vcrd-cli/tests/verify.rs` `key_substitution_is_reported` | Met |
| A caller-supplied key unlike a `did:key` issuer key, correct, decides only with the override | `vcrd-cli/tests/key_set_examples.rs` `a_caller_key_unlike_the_issuer_key_decides_only_with_the_override` | Met |
| Embedded-only refused, and accepted with the opt-in (exit 0, `credential_embedded`) | `vcrd-cli/tests/verify.rs` `a_key_the_credential_asserts_alone_is_refused`, `an_embedded_key_alone_decides_with_the_opt_in` | Met |
| RSA 1024: weak-key finding | `vcrd-cli/tests/verify.rs` `an_rsa_key_under_2048_bits_is_weak`: a warning, exit 6, since a refused embedded key never decides (decided 2026-12-02) | Met, as corrected |
| HS256 128-bit: weak-key finding | `vcrd-cli/tests/key_set_examples.rs` `an_hmac_key_shorter_than_the_hash_is_refused`: `verify.key_too_short`, exit 4 | Met: no proof is made with the key, and verification fails by name, as [RFC 7518] §3.2 requires (round 1). The finding is `verify.key_too_short` rather than `verify.weak_key`, since the minimum depends on the declared algorithm, which a key set does not know when it is read ([DEVELOPMENT-PLAN.md], milestone 2, "Decided 2026-12-04, before slice 8", *The minimum ([S2])*) |
| A `secp256k1-pub` `did:key`, named, exit 6 | `vcrd-cli/tests/verify.rs` `a_secp256k1_did_key_and_es256k_are_each_named` | Met |
| ES512 happy path, REQUIREMENTS §10's EUDI evidence point | `vcrd-cli/tests/verify.rs` `each_ecdsa_algorithm_verifies_with_a_key_on_its_curve` | Met |

**The Closes list.** [S1], [S2], [C1], [C2], [Q4] and [G2] were struck through in
[ARCHITECTURE] §10 by their slices. [C3] was not, though its decision was recorded and
implemented; it is now.

**Slice 4's run of the debugging guide on Linux** (2026-11-26 and 2026-11-27, [ARCHITECTURE]
§10 [G2]). With Rust 1.99.1's formatters, Ubuntu's lldb 22.1.2, LLVM's 22.1.8 and Apple's
`lldb-2103.0.34.407` showed some enums that carry data as a variant they do not hold: at
`vcrd::exit::exit_code`, for `examples/ed25519.jwt`, a finding's `detail` as
`KeySetKidRepeated` rather than `AlgorithmDeprecated`, and the header's `jwk` as
`Some(Ok(…))` rather than `None`. CodeLLDB 1.12.3's lldb, `22.1.8-codelldb`, showed them
correctly on both platforms, so the image, `docker/debugging/Dockerfile`, takes that lldb
from CodeLLDB's Linux package, pinned by its SHA-256. The command line got what an expert
needs: an lldb that works and the first session, on both platforms; the check of lldb's
output was dropped on 2026-11-28, for milestone 6's maintenance document. The Rust 1.101
task, slice 10 until it moved to milestone 3 on 2026-12-12, looks at the enums again.

**A CI job for the debugging image** (decided 2026-12-12). A build-only job, in a
workflow of its own, `.github/workflows/debugging-image.yml`, which runs
`make debug-image` on x86_64 when `docker/`, `rust-toolchain.toml` or the workflow
changes, and weekly. ci-ok does not wait for it. A build shows that each pin the image
fetches still resolves (the base image's digest, the apt snapshot, CodeLLDB's package
and the toolchain), that the x86_64 stage builds, which a Mac does not, and that
CodeLLDB's lldb and its Python run; it does not show that lldb displays vcrd's values
correctly, which milestone 6's maintenance document checks. The maintainer built the
image on arm64 on 2026-12-12 with `--no-cache`, in 55.9 s: the apt snapshot and the
toolchain were fetched again, and lldb's Python ran; the base image and CodeLLDB's
package came from local storage, and the workflow's first run fetches them.

## The checks shown to fail

[REQUIREMENTS] §11 holds that a check which has never failed has not shown that it detects
anything. Each check below failed, with a fault planted or before the change it checks,
and then passed.

| # | Check | Fault, or state before | Result |
|---|---|---|---|
| R1 | `jws.rs` `an_rsa_signature_is_incorrect_under_another_rsa_algorithm`, new, which passed at its first run | The RS256 arm trying SHA-384 and SHA-512 after SHA-256, as a library that takes the hash from the signature would | `signed RS384, declared RS256` |
| R2 | `jws.rs` `rfc7520_es512_known_answer`, new, which passed at its first run | `ES512_SCALAR` 65, 521 bits rounded down to whole octets rather than up | `SignatureLength { algorithm: "ES512", expected: 130, found: 132 }` |
| R3 | `keys.rs` `a_jwk_without_an_rfc7638_thumbprint_is_invalid`, new | Before gap 3's fix | `left: Ok(Jwk { public: PublicJwk { members: [("crv", "P-256\""), …] }, thumbprint: "jj-A3OcmINbo-mIs1Km_Gr2URrZaHjKM9SLKIASxID0", key: Err(Unsupported) })`, `right: Err(KeyInvalid)` |
| R4 | `keys.rs` `refuses_a_compact_ec_point_in_a_did_key`, new | Before gap 4's fix | `did:key:zDnafRessjec67ytiAqvtW2o1G3hWYAVywjeeQ7iTbwiw2au3: []`: a P-256 key of first octet `0x05` resolved, with no finding |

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

### Round 2, at `ddc3053`

Both gaps were found by reading the texts against vcrd's decoding of keys, and each
changed what vcrd does.

3. **A JWK whose members need escaping was given a thumbprint** ([RFC 7638] §3.3).
   `PublicJwk::thumbprint` quotes each value with `serde_json`, which escapes a quotation
   mark, a reverse solidus and a control character, where §3.3 says no thumbprint is
   defined. Only a key type vcrd does not verify, such as an unknown `crv`, could reach
   it, since the others' values are checked strictly; vcrd showed that thumbprint for a
   header `jwk`, and compared keys by it.
   - *Decided* 2026-12-12: such a JWK is not a key, `key_invalid`: a header `jwk` is
     `inspect.jwk_invalid`, and a key set member is ignored. RFC 7638 §3.3 expects no
     JWK to need an escape, so one that does is worth flagging.
   - *Test:* `keys.rs` `a_jwk_without_an_rfc7638_thumbprint_is_invalid`, with a quotation
     mark, a reverse solidus and a control character.
   - *Before:* R3. *After:* passed.
4. **A `did:key` P-256, P-384 or P-521 key whose first octet is `0x05` was accepted**
   (SEC 1 v2.0 §2.3.4 step 2.3; did:key v0.9's table). `sec1` 0.8.1 reads `0x05` as a
   compact point, x alone, at a compressed point's length, so it passed the length check
   and decoded to a point: a key could have a second `did:key`.
   - *Decided* 2026-12-12: `point_invalid`, as for any first octet other than `0x02` or
     `0x03`.
   - *Test:* `keys.rs` `refuses_a_compact_ec_point_in_a_did_key`, on each curve.
   - *Before:* R4. *After:* passed.

[ARCHITECTURE]: ../../ARCHITECTURE.md
[DEVELOPMENT-PLAN.md]: ../../DEVELOPMENT-PLAN.md
[did:key]: https://w3c-ccg.github.io/did-key-spec/
[JOSE registry]: https://www.iana.org/assignments/jose/jose.xhtml
[multicodec table]: https://github.com/multiformats/multicodec/blob/master/table.csv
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
