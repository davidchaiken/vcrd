# Test inputs

vcrd's tests use four kinds of input (REQUIREMENTS §11):

| Kind | Where | What it is |
|---|---|---|
| Curated examples | [`examples/`](../examples) | One canonical, self-signed, known-good credential per supported proof format. The README points at them, and they are the tests' positive inputs. |
| Negative fixtures | this directory | Inputs that each exercise one condition. A test asserts the finding code, attribution and exit code vcrd gives for each. |
| Generated inputs | inside the tests | Inputs too large, too trivial or too numerous to be worth a file, such as the one over the size limit, or those for every row of ARCHITECTURE §8's key and proof table. |
| Vendored conformance fixtures | not yet present | Copies of third-party test suites (W3C VC Test Suite, DID Test Suite, RDFC-1.0 vectors). They will be kept apart from these, with each source's repository, commit and license recorded. |

An input is committed here when it is small and useful beyond its test, for example to
run by hand or to step through in a debugger. Otherwise its test generates it.

## How they are made

Every file here and in `examples/` is generated deterministically, from fixed seeds, by
the test-only helper in
[`vcrd-core/tests/fixtures.rs`](../vcrd-core/tests/fixtures.rs); the helper never ships.
A test fails when a committed file differs from what the helper produces, and another
test fails when a fixture is missing from the table below. To regenerate after changing
the helper:

```bash
cargo test -p vcrd-core --test fixtures -- --ignored regenerate
```

The examples of key sets are the exception: each a credential and the key set to verify
it with, `NAME.jwt` and `NAME.jwks.json`, they come from vcrd-cli's test-only generator,
[`vcrd-cli/tests/support/generate.rs`](../vcrd-cli/tests/support/generate.rs), which also
builds the key and proof table's inputs at run time, and their tests are in
[`vcrd-cli/tests/key_set_examples.rs`](../vcrd-cli/tests/key_set_examples.rs). To
regenerate them:

```bash
cargo test -p vcrd-cli --test key_set_examples -- --ignored regenerate
```

Every value in them is invented; none is anyone's personal data.

## Fixtures

Exit codes are ARCHITECTURE §6's. Each fixture is derived from the curated example unless
it says otherwise.

**Note: This table is read by `vcrd-core/tests/fixtures.rs` and
`vcrd-cli/tests/key_set_examples.rs`, each of which fails when a file it generates has no
row; an example of a key set has one row, for both of its files. Changes to this
documentation will likely cause code tests to fail, which will need to be fixed with code
updates.**

| File | Condition | Finding | Attribution | Exit |
|---|---|---|---|---|
| `deep-nesting.jwt` | The payload nests 42 levels deep, over the default depth limit of 32 and under `serde_json`'s own 128. | `parse.nesting_too_deep` | policy | 5 |
| `jws-json-flattened.json` | The example in flattened JWS JSON serialization (RFC 7515 §7.2.2), which vcrd recognizes but does not read yet (ARCHITECTURE §10 [F1]). | `parse.jws_json_serialization` | vcrd | 6 |
| `validity-reversed.jwt` | `validUntil` (2026-01-01) is earlier than `validFrom` (2031-01-01), which VCDM 2.0 §4.9 forbids. Correctly signed, so verify passes. Against a clock, a second finding says the credential is not yet valid or has expired. | `inspect.valid_until_before_valid_from` | input | 3 |
| `issuer-missing.jwt` | No `issuer` (VCDM 2.0 §4.7), and no `kid`, which as a `did:key` would be a key the credential carries about itself. With no issuer identifier and no carried key there is no key, so verify is blocked: `blocked_by` names `key_material` as missing. | `inspect.issuer_missing` | input | 3 |
| `iss-mismatch.jwt` | `iss` is `did:example:someone-else`, not the issuer, which VC-JOSE-COSE §4.1.2 forbids. Signed by the issuer's key, so verify passes. | `inspect.iss_mismatch` | input | 3 |
| `kid-missing.jwt` | No `kid`, which VC-JOSE-COSE §4.1.1 requires when the issuer is a DID. Verify still passes: `kid` never chooses the key. | `inspect.kid_missing` | input | 3 |
| `vcdm-1.1-encoding.jwt` | The example's credential in VCDM 1.1's JWT encoding, inside a `vc` claim, which vcrd does not read yet (ARCHITECTURE §10 [F2]). Verify is blocked, since the issuer is in `iss`. | `inspect.vcdm_1_1_jwt_encoding` | vcrd | 6 |
| `tampered-claim.jwt` | The degree's name changed after signing; the signature is the example's. | `verify.signature_invalid` | input | 4 |
| `alg-none.jwt` | `alg` is `none`, with the empty signature of an Unsecured JWS (RFC 7518 §3.6). Always rejected (ARCHITECTURE §8). | `verify.algorithm_none` | input | 4 |
| `alg-ed25519.jwt` | `alg` is `Ed25519`, the fully specified name RFC 9864 registers for what `EdDSA` with an Ed25519 key names, and which it prefers now that `EdDSA` is deprecated. Correctly signed. | none | — | 0 |
| `alg-ed448.jwt` | `alg` is `Ed448` (RFC 9864), which no milestone plans to implement, with 114 zero bytes as the signature. Rejected by name; the signature is never read. | `verify.algorithm_unsupported` | vcrd | 6 |
| `alg-es256k.jwt` | `alg` is `ES256K` (RFC 8812), which vcrd names and does not verify (ARCHITECTURE §10 [C4]), with 64 zero bytes as the signature. Rejected by name; the signature is never read. | `verify.algorithm_unsupported` | vcrd | 6 |
| `alg-es256.jwt` | Not derived from the example's key: the issuer's `did:key` holds a P-256 key (`p256-pub`, compressed), and `alg` is `ES256` (RFC 7518 §3.4). Correctly signed. | none | — | 0 |
| `alg-es384.jwt` | As `alg-es256.jwt`, with a P-384 key (`p384-pub`) and `ES384`. Correctly signed. | none | — | 0 |
| `alg-es512.jwt` | As `alg-es256.jwt`, with a P-521 key and `ES512`: REQUIREMENTS §10's EUDI evidence point. `p521-pub` is the multicodec registry's; did:key v0.9's table does not list it (ARCHITECTURE §8). Correctly signed. | none | — | 0 |
| `key-curve-mismatch.jwt` | `alg` is `ES384`, but the issuer's `did:key` is `alg-es256.jwt`'s P-256 key, and the signature is a correct ES256 one by it, which a verifier that takes the algorithm from the key accepts. vcrd binds each algorithm to its curve (ARCHITECTURE §8), so no proof is made. | `verify.key_type_mismatch` | input | 4 |
| `algorithm-confusion.jwt` | `alg` is `HS256` (RFC 7518 §3.2), and the MAC is keyed with the issuer's Ed25519 public key, the 32 octets its `did:key` encodes: algorithm confusion, which a verifier that took the public key as the HMAC secret would accept. vcrd binds HS256 to an `oct` key (ARCHITECTURE §8), so no proof is made, and the algorithm is not reported as unsupported. | `verify.key_type_mismatch` | input | 4 |
| `alg-rs384.jwt` | Not derived from the example's key: an `https:` issuer, whose key vcrd cannot obtain, RFC 7520 §3.4's RSA key in the header's `jwk`, which `kid` names by its JWK Thumbprint URI (RFC 9278), as in `embedded-jwk-https-issuer.jwt`, and `alg` `RS384` (RFC 7518 §3.3). Correctly signed. Without `--allow-embedded-key` the embedded key is refused, with its proof correct; with it, the key decides and verify passes (exit 0), with `verify.issuer_key_not_obtained` as a warning. | `verify.issuer_method_unsupported`, `verify.embedded_key_refused` | vcrd, policy | 6 |
| `alg-rs512.jwt` | As `alg-rs384.jwt`, with `RS512`. | `verify.issuer_method_unsupported`, `verify.embedded_key_refused` | vcrd, policy | 6 |
| `alg-ps256.jwt` | As `alg-rs384.jwt`, with `PS256` (RFC 7518 §3.5), whose salt is as long as the hash's output. | `verify.issuer_method_unsupported`, `verify.embedded_key_refused` | vcrd, policy | 6 |
| `alg-ps384.jwt` | As `alg-ps256.jwt`, with `PS384`. | `verify.issuer_method_unsupported`, `verify.embedded_key_refused` | vcrd, policy | 6 |
| `alg-ps512.jwt` | As `alg-ps256.jwt`, with `PS512`. | `verify.issuer_method_unsupported`, `verify.embedded_key_refused` | vcrd, policy | 6 |
| `weak-key-rsa.jwt` | As `alg-rs384.jwt`, with RFC 9500's 1024-bit "testRSA1024" key and `RS256`: a modulus shorter than RFC 7518 §3.3's 2048 bits (ARCHITECTURE §10 [S1]). The signature is correct, and a verifier without the minimum accepts it. The key is refused at resolution, with no proof; a refused embedded key never decides, even with `--allow-embedded-key`, so `verify.weak_key` is a warning, and vcrd's limit with the issuer is the error; without the option, `verify.embedded_key_refused` is one too. | `verify.issuer_method_unsupported`, `verify.embedded_key_refused`; `verify.weak_key`, a warning | vcrd, policy; input | 6 |
| `did-key-secp256k1.jwt` | Not derived from the example's key: the issuer's `did:key` holds a secp256k1 key (`secp256k1-pub`; SEC 2's generator point), and `alg` is `ES256K`, as such a credential's would be. vcrd names both and can use neither; the signature, 64 zero bytes, is never read. | `verify.did_key_codec_unsupported`, `verify.algorithm_unsupported` | vcrd | 6 |
| `weak-key.jwt` | Not derived from the example's key: the issuer's `did:key` encodes the identity point, which has small order. The signature is one a verifier without weak-key checks accepts for any message (ARCHITECTURE §8). | `verify.weak_key` | input | 4 |
| `small-order-r.jwt` | The example's key, and a signature whose R is the identity point, which has small order, built so that a verifier without that check accepts it (ARCHITECTURE §8). | `verify.signature_small_order` | input | 4 |
| `embedded-jwk.jwt` | Key substitution (ARCHITECTURE §8): the issuer is the example's `did:key`, but the header carries another key in `jwk`, and that key signed. The issuer proof is incorrect and the embedded proof correct: `key_provenance.keys` has the two keys, the embedded key with `proof: correct`, and the warnings `verify.embedded_key_mismatch` and `verify.embedded_key_proof_correct`. | `verify.signature_invalid` | input | 4 |
| `embedded-jwk-tampered.jwt` | As `embedded-jwk.jwt`, with the degree's name changed after signing: two different keys, and neither proof is correct. | `verify.signature_invalid` | input | 4 |
| `embedded-jwk-issuer-signed.jwt` | The issuer key signed, and the header's `jwk` carries another key: the issuer proof is correct and the embedded proof incorrect. | `verify.embedded_key_mismatch` | input | 0 |
| `embedded-jwk-same.jwt` | The issuer key in the header's `jwk`, so the embedded key is the issuer key: one entry in `key_provenance.keys`, of both kinds. Correctly signed. | none | — | 0 |
| `embedded-jwk-same-tampered.jwt` | As `embedded-jwk-same.jwt`, with the degree's name changed after signing: one key, and its proof is incorrect. | `verify.signature_invalid` | input | 4 |
| `embedded-jwk-only.jwt` | No `issuer`, and the signer's key in the header's `jwk`. vcrd refuses a key the credential asserts about itself unless the caller opts in (REQUIREMENTS §10), so verify runs and says so rather than being blocked; inspect also reports `inspect.issuer_missing`. The embedded proof is still made, for information, and is correct. | `verify.embedded_key_refused` | policy | 5 |
| `embedded-jwk-only-tampered.jwt` | As `embedded-jwk-only.jwt`, with the degree's name changed after signing: the embedded key alone, and its proof is incorrect. | `verify.embedded_key_refused` | policy | 5 |
| `embedded-jwk-https-issuer.jwt` | An `https:` issuer, whose key vcrd cannot obtain, and the signer's key in the header's `jwk`, which `kid` names by its JWK Thumbprint URI (RFC 9278). Without `--allow-embedded-key` the embedded key is refused, and vcrd's limit with the issuer is an error. With it, the embedded key decides and verify passes (exit 0), with the issuer key not obtained as a warning, `verify.issuer_key_not_obtained`. One of the three inputs that show the key and proof rules at work (DEVELOPMENT-PLAN.md, milestone 2). | `verify.issuer_method_unsupported`, `verify.embedded_key_refused` | vcrd, policy | 6 |
| `caller-key-unlike-issuer.jwt`, `caller-key-unlike-issuer.jwks.json` | The curated example's header and payload, signed by another key: the one `embedded-jwk.jwt` embeds, which the key set holds, in a member without `kid`. The caller-supplied key is not the `did:key` issuer key, and its proof is correct; the issuer proof is incorrect. Without `--allow-key-override`, the caller's policy refuses a caller-supplied key unlike the issuer key, and the issuer key decides. With it, the caller-supplied key decides and verify passes (exit 0), with `verify.issuer_key_overridden` naming the issuer key's incorrect proof. One of the three inputs that show the key and proof rules at work (DEVELOPMENT-PLAN.md, milestone 2). | `verify.caller_key_not_issuer_key`, `verify.signature_invalid` | policy, input | 5 |
| `key-set-kid.jwt`, `key-set-kid.jwks.json` | An `https:` issuer, whose key vcrd cannot obtain, and a key set of three members, each with its key's JWK Thumbprint URI (RFC 9278) as `kid`, as VC-JOSE-COSE §4.2 recommends. The second member's key signed, and the header's `kid` names it. That key is the caller-supplied key and decides: `key_provenance.keys` lists it alone, with `members` naming member 1 and its `kid`, since the other members' keys did not sign. One of the three inputs that show the key and proof rules at work. | `verify.issuer_key_not_obtained` | vcrd | 0 |
| `key-set-kid-not-header-kid.jwt`, `key-set-kid-not-header-kid.jwks.json` | An `https:` issuer, and a key set of one member, holding the signer's key, whose `kid` is the key's bare JWK Thumbprint (RFC 7638) while the header's is its Thumbprint URI (RFC 9278): one key, named two ways. vcrd compares a member's `kid` as written, so with `--key-set-checks strict`, the default, the member is not eligible and no key decides. With `lenient`, the member's key decides and verify passes (exit 0), with `verify.key_set_kid_not_header_kid` as a warning. | `verify.key_set_kid_not_header_kid`, `verify.caller_key_not_found` | policy | 5 |
| `different-keys-correct.jwt`, `different-keys-correct.jwks.json` | An `https:` issuer, an ES256 signature, and a key set of two members without `kid`, holding two different P-256 keys that both verify it: the signer's, and the one ECDSA public-key recovery gives from the signature for the point −R, whose x is R's (SEC 1 v2.0 §4.1.6). That key depends on the signature, so only a key set, outside the credential, can hold it. Both members are eligible, and two different keys with correct proofs prevent success whatever the opt-ins; `key_provenance.keys` lists both, and the one not consulted has `verify.non_deciding_key_proof_correct`. | `verify.different_keys_correct` | input | 4 |
| `alg-rs256.jwt`, `alg-rs256.jwks.json` | Not derived from the example's key: an `https:` issuer, an RS256 signature (RFC 7518 §3.3) by RFC 7520 §3.4's RSA key, and a key set of one member holding that key, with its JWK Thumbprint URI (RFC 9278) as `kid`, which the header's `kid` names: an issuer that signs with RSA and publishes its keys as a JWK Set. The member's key is the caller-supplied key and decides. | `verify.issuer_key_not_obtained` | vcrd | 0 |
| `alg-hs256.jwt`, `alg-hs256.jwks.json` | Not derived from the example's key: an `https:` issuer, an HS256 MAC (RFC 7518 §3.2), and a key set of one `oct` member holding the 256-bit key, the least HS256 allows, with the `kid` the header names: an issuer that shares a secret with its verifiers. The member's key decides. A MAC establishes only that some holder of the key made it, the caller included (RFC 7515 §10.5), which `verify.symmetric_proof` says; the `kid` has no thumbprint, which an `oct` key cannot have, so `inspect.kid_without_thumbprint` is a warning too. | `verify.symmetric_proof`, `verify.issuer_key_not_obtained` | input, vcrd | 0 |
| `alg-hs384.jwt`, `alg-hs384.jwks.json` | As `alg-hs256.jwt`, with `HS384` and a 384-bit key. | `verify.symmetric_proof`, `verify.issuer_key_not_obtained` | input, vcrd | 0 |
| `alg-hs512.jwt`, `alg-hs512.jwks.json` | As `alg-hs256.jwt`, with `HS512` and a 512-bit key. | `verify.symmetric_proof`, `verify.issuer_key_not_obtained` | input, vcrd | 0 |
| `weak-key-hs256.jwt`, `weak-key-hs256.jwks.json` | As `alg-hs256.jwt`, with a 128-bit key, half the 256 bits RFC 7518 §3.2 requires for HS256 (ARCHITECTURE §10 [S2]). The MAC is correct, and a verifier without the minimum accepts it. No proof is made, whatever `--key-set-checks` says: no key is checked when the set is read, since the minimum depends on the algorithm. | `verify.key_too_short` | input | 4 |
| `exp-past.jwt` | `exp` is 2026-06-01, before the tests' clock, while `validUntil` is 2031-01-01: the signature has expired and the credential has not (RFC 7519 §4.1.4; ARCHITECTURE §10 [S6]). Inspect passes. | `verify.proof_expired` | input | 4 |
| `canary.jwt` | For the redaction tests (ARCHITECTURE §7): every claim leaf holds a distinct canary string, `CANARY-C1` to `CANARY-C6`, and the header's `jwk` carries a private member, `d`, holding `CANARY-S1`. No canary may be printed without `--unsafe`, and `CANARY-S1` only with `--unsafe=2`. | `inspect.jwk_private_key` | input | 3 |
| `crit-unsupported.jwt` | A well-formed `crit` naming `urn:example:unimplemented`, an extension vcrd does not implement (RFC 7515 §4.1.11). The signature is still checked, and verifies; the extension alone fails verify. | `verify.crit_unsupported` | vcrd | 6 |
| `header-member-types.jwt` | Every Header Parameter RFC 7515 §4.1 gives a type, other than `jwk` and `crit`, is the number 1: `alg`, `jku`, `kid`, `x5u`, `x5c`, `x5t`, `x5t#S256`, `typ` and `cty`. Each is reported as the wrong type, not as absent. With no algorithm named, verify also reports `verify.algorithm_invalid` and does not check the signature. | `inspect.header_member_type` | input | 3 |
| `aud.jwt` | An `aud` (Audience) claim, which RFC 7519 §4.1.3 tells a processor not named in it to reject. vcrd is not told whom it verifies for until milestone 4, so `not_evaluated` lists `audience`, with the reason `no_parameters_supplied`. Correctly signed. | none | — | 0 |

## With `--algorithms`

The cases of the caller's algorithm allowlist that milestone 2's exit criteria name use
the inputs above with the flag, rather than files of their own
(DEVELOPMENT-PLAN.md, milestone 2, decided 2026-11-28).
[`vcrd-cli/tests/algorithms.rs`](../vcrd-cli/tests/algorithms.rs) asserts the findings,
attributions and exit code of each.

| Input and flag | Condition | Findings | Attribution | Exit |
|---|---|---|---|---|
| `alg-ed25519.jwt`, `--algorithms ES256` | Correctly signed with an algorithm vcrd supports and the list does not name: refused by the caller's policy, and no proof is made. | `verify.algorithm_not_allowed` | policy | 5 |
| `alg-es256k.jwt`, `--algorithms Ed25519` | An algorithm vcrd does not support and the list does not name: both are reported, unsupported first. | `verify.algorithm_unsupported`, `verify.algorithm_not_allowed` | vcrd, policy | 6 |
| `../examples/ed25519.jwt`, `--algorithms Ed25519` | The curated example declares `EdDSA`, which for its Ed25519 key is `Ed25519`, so the list allows it. | none | — | 0 |
| `alg-ed25519.jwt`, `--algorithms EdDSA` | The other way: `EdDSA` in the list allows `Ed25519`. | none | — | 0 |
