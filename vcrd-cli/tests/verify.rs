//! The verify phase through the binary: each negative fixture's finding code,
//! attribution and exit code, and what the proof's result says about it.

#[cfg(test)]
mod support;

use helpers::{codes, finding, verify_fixture, verify_fixture_with};
use serde_json::{Value, json};

/// In a `#[cfg(test)]` module so that the workspace's panic lints exempt it, as they
/// do test functions (docs/reviews/milestone-0.md, gap 1).
#[cfg(test)]
mod helpers {
    use serde_json::Value;

    use crate::support::{NOW, fixture, json, vcrd};

    /// Runs `vcrd verify` on a fixture and asserts the exit code.
    pub fn verify_fixture(name: &str, exit: i32) -> Value {
        verify_fixture_with(name, &[], exit)
    }

    /// As [`verify_fixture`], with further arguments, such as an opt-in.
    pub fn verify_fixture_with(name: &str, args: &[&str], exit: i32) -> Value {
        json(
            vcrd()
                .args(["verify", &fixture(name), "--now", NOW])
                .args(args),
            exit,
        )
    }

    /// Every finding's code, in order.
    pub fn codes(out: &Value) -> Vec<&str> {
        out["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["code"].as_str().unwrap())
            .collect()
    }

    /// The one finding with this code, asserting its attribution and severity.
    pub fn finding<'a>(out: &'a Value, code: &str, attribution: &str, severity: &str) -> &'a Value {
        let found: Vec<&Value> = out["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["code"] == code)
            .collect();
        let [finding] = found[..] else {
            panic!("expected one {code}: {out}")
        };
        assert_eq!(finding["attribution"], attribution, "{out}");
        assert_eq!(finding["severity"], severity, "{out}");
        finding
    }
}

#[test]
fn a_claim_changed_after_signing_fails_the_signature() {
    let out = verify_fixture("tampered-claim.jwt", 4);
    finding(&out, "verify.signature_invalid", "input", "error");
    assert_eq!(out["phases"]["inspect"]["outcome"], "passed");
    assert_eq!(out["proofs"][0]["outcome"], "incorrect");
}

#[test]
fn alg_none_is_rejected() {
    let out = verify_fixture("alg-none.jwt", 4);
    finding(&out, "verify.algorithm_none", "input", "error");
    assert_eq!(out["proofs"][0]["outcome"], "not_attempted");
}

/// Ed448, which no milestone plans, and ES256K, a named follow-on (ARCHITECTURE §10 [C3],
/// [C4]), are each named with the algorithms vcrd implements.
#[test]
fn an_algorithm_vcrd_does_not_implement_is_rejected_by_name() {
    for (fixture, declared) in [("alg-ed448.jwt", "Ed448"), ("alg-es256k.jwt", "ES256K")] {
        let out = verify_fixture(fixture, 6);
        let f = finding(&out, "verify.algorithm_unsupported", "vcrd", "error");
        assert_eq!(
            f["detail"],
            json!({
                "type": "algorithm_unsupported",
                "declared": declared,
                "supported": [
                    "Ed25519", "EdDSA", "ES256", "ES384", "ES512", "RS256", "RS384", "RS512",
                    "PS256", "PS384", "PS512", "HS256", "HS384", "HS512",
                ],
            })
        );
        assert_eq!(out["proofs"][0]["outcome"], "not_attempted");
    }
}

/// ES256, ES384 and ES512 (RFC 7518 §3.4), each from a `did:key` issuer on its curve:
/// the key is decoded, its proof is correct, and nothing else is said. ES512 is
/// REQUIREMENTS §10's EUDI evidence point.
#[test]
fn each_ecdsa_algorithm_verifies_with_a_key_on_its_curve() {
    for (fixture, algorithm, crv) in [
        ("alg-es256.jwt", "ES256", "P-256"),
        ("alg-es384.jwt", "ES384", "P-384"),
        ("alg-es512.jwt", "ES512", "P-521"),
    ] {
        let out = verify_fixture(fixture, 0);
        let proof = &out["proofs"][0];
        assert_eq!(proof["algorithm"], algorithm, "{fixture}");
        assert_eq!(proof["outcome"], "correct", "{fixture}");
        assert_eq!(out["findings"], json!([]), "{fixture}");
        let key = &proof["key_provenance"]["keys"][0];
        assert_eq!(key["kinds"], json!(["issuer_identifier"]), "{fixture}");
        assert_eq!(key["method"], "did:key", "{fixture}");
        assert_eq!(
            (&key["jwk"]["kty"], &key["jwk"]["crv"]),
            (&json!("EC"), &json!(crv)),
            "{fixture}"
        );
    }
}

/// RS384, RS512, PS256, PS384 and PS512 (RFC 7518 §3.3, §3.5), each with RFC 7520 §3.4's
/// key in the header's `jwk` and an `https:` issuer, as `embedded-jwk-https-issuer.jwt`
/// has it (ARCHITECTURE §8, rule 2): without the caller's opt-in the key is refused, with
/// its proof correct; with it, the key decides, and the issuer key not obtained is the one
/// finding. RS256 is a key set example (`vcrd-cli/tests/key_set_examples.rs`).
#[test]
fn each_rsa_algorithm_verifies_with_the_embedded_key_and_the_opt_in() {
    for (fixture, algorithm) in [
        ("alg-rs384.jwt", "RS384"),
        ("alg-rs512.jwt", "RS512"),
        ("alg-ps256.jwt", "PS256"),
        ("alg-ps384.jwt", "PS384"),
        ("alg-ps512.jwt", "PS512"),
    ] {
        let refused = verify_fixture(fixture, 6);
        finding(&refused, "verify.embedded_key_refused", "policy", "error");
        finding(
            &refused,
            "verify.non_deciding_key_proof_correct",
            "input",
            "warning",
        );
        let accepted = verify_fixture_with(fixture, &["--allow-embedded-key"], 0);
        assert_eq!(
            codes(&accepted),
            ["verify.issuer_key_not_obtained"],
            "{fixture}: {accepted}"
        );
        let proof = &accepted["proofs"][0];
        assert_eq!(proof["algorithm"], algorithm, "{fixture}");
        assert_eq!(proof["outcome"], "correct", "{fixture}");
        let key = &proof["key_provenance"]["keys"][0];
        assert_eq!(key["kinds"], json!(["credential_embedded"]), "{fixture}");
        assert_eq!(key["jwk"]["kty"], "RSA", "{fixture}");
    }
}

/// [S1]: an RSA key whose modulus is shorter than 2048 bits (RFC 7518 §3.3) is refused at
/// resolution, with no proof, though its signature is correct (vcrd-core/tests/fixtures.rs).
/// It is the header's `jwk`, and a refused embedded key never decides, even with the
/// opt-in, so `verify.weak_key` is a warning, and vcrd's limit with the `https:` issuer is
/// the error (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-12-01).
#[test]
fn an_rsa_key_under_2048_bits_is_weak() {
    for opt_in in [&[][..], &["--allow-embedded-key"]] {
        let out = verify_fixture_with("weak-key-rsa.jwt", opt_in, 6);
        let weak = finding(&out, "verify.weak_key", "input", "warning");
        assert_eq!(
            weak["detail"]["criterion"],
            json!({"modulus_too_short": {"bits": 1024, "minimum": 2048}}),
            "{opt_in:?}"
        );
        finding(&out, "verify.issuer_method_unsupported", "vcrd", "error");
        let proof = &out["proofs"][0];
        assert_eq!(proof["outcome"], "not_attempted", "{opt_in:?}");
        let key = &proof["key_provenance"]["keys"][0];
        assert_eq!(key["refused"], "weak_key", "{opt_in:?}");
        assert_eq!(key["proof"], "not_attempted", "{opt_in:?}");
    }
}

/// ES384 with a P-256 key: the algorithm is bound to its curve, so no proof is made,
/// though the signature is a correct ES256 one by that key (vcrd-core/tests/fixtures.rs;
/// ARCHITECTURE §8).
#[test]
fn an_algorithm_for_another_curve_is_a_key_type_mismatch() {
    let out = verify_fixture("key-curve-mismatch.jwt", 4);
    let f = finding(&out, "verify.key_type_mismatch", "input", "error");
    assert_eq!(
        f["detail"],
        json!({
            "type": "key_type_mismatch",
            "algorithm": "ES384",
            "key_type": {"kty": "EC", "crv": "P-256"},
            "expected": [{"kty": "EC", "crv": "P-384"}],
        })
    );
    assert_eq!(codes(&out), ["verify.key_type_mismatch"]);
    let proof = &out["proofs"][0];
    assert_eq!(proof["outcome"], "not_attempted");
    assert_eq!(proof["key_provenance"]["keys"][0]["proof"], "not_attempted");
}

/// Algorithm confusion: HS256 declared, and the MAC keyed with the issuer's Ed25519 public
/// key, which a verifier that took the public key as the HMAC secret would accept
/// (vcrd-core/tests/fixtures.rs). HS256 takes an `oct` key, so the issuer key is a key type
/// mismatch, attributed to the input (exit 4), and no proof is made: not an unsupported
/// algorithm (milestone 2's exit criteria; ARCHITECTURE §8).
#[test]
fn hs256_with_the_issuers_public_key_is_a_key_type_mismatch() {
    let out = verify_fixture("algorithm-confusion.jwt", 4);
    let f = finding(&out, "verify.key_type_mismatch", "input", "error");
    assert_eq!(f["detail"]["algorithm"], "HS256", "{out}");
    assert_eq!(
        f["detail"]["key_type"],
        json!({"kty": "OKP", "crv": "Ed25519"}),
        "{out}"
    );
    assert_eq!(f["detail"]["expected"][0]["kty"], "oct", "{out}");
    assert_eq!(codes(&out), ["verify.key_type_mismatch"], "{out}");
    let proof = &out["proofs"][0];
    assert_eq!(proof["outcome"], "not_attempted", "{out}");
    assert_eq!(
        proof["key_provenance"]["keys"][0]["kinds"],
        json!(["issuer_identifier"]),
        "{out}"
    );
}

/// A `secp256k1-pub` `did:key` declaring ES256K: vcrd names both, and can use neither
/// (milestone 2's exit criteria; ARCHITECTURE §10 [C4]).
#[test]
fn a_secp256k1_did_key_and_es256k_are_each_named() {
    let out = verify_fixture("did-key-secp256k1.jwt", 6);
    let codec = finding(&out, "verify.did_key_codec_unsupported", "vcrd", "error");
    assert_eq!(
        codec["detail"],
        json!({"type": "did_key_codec_unsupported", "codec": "0xe7", "name": "secp256k1-pub"})
    );
    finding(&out, "verify.algorithm_unsupported", "vcrd", "error");
    let key = &out["proofs"][0]["key_provenance"]["keys"][0];
    assert_eq!(key["refused"], "type_unsupported");
    assert_eq!(key.get("thumbprint"), None, "{key}");
}

/// RFC 9864 §2.2: `Ed25519` is EdDSA with the Ed25519 parameter set, which is what
/// `EdDSA` names with an Ed25519 key (RFC 8037 §3.1), so it verifies the same way.
#[test]
fn the_fully_specified_name_ed25519_verifies() {
    let out = verify_fixture("alg-ed25519.jwt", 0);
    let proof = &out["proofs"][0];
    assert_eq!(proof["algorithm"], "Ed25519");
    assert_eq!(proof["outcome"], "correct");
    assert_eq!(out["findings"], json!([]));
}

/// RFC 9864 §4.1.2 marks `EdDSA` Deprecated: §4.4 has new deployments use its
/// replacement, and sets no rule for a verifier. So it is reported for information,
/// with the name that replaces it for the key used, and verify still passes.
#[test]
fn the_deprecated_name_eddsa_is_reported_for_information() {
    let out = support::json(
        support::vcrd().args(["verify", support::EXAMPLE, "--now", support::NOW]),
        0,
    );
    let f = finding(&out, "verify.algorithm_deprecated", "input", "info");
    assert_eq!(
        f["detail"],
        json!({"type": "algorithm_deprecated", "declared": "EdDSA", "replacement": "Ed25519"})
    );
    assert_eq!(out["phases"]["verify"]["outcome"], "passed");
    assert_eq!(out["proofs"][0]["outcome"], "correct");
}

/// The signature would pass a verifier without the weak-key check
/// (vcrd-core/tests/fixtures.rs).
#[test]
fn a_weak_key_is_refused_at_resolution() {
    let out = verify_fixture("weak-key.jwt", 4);
    let weak = finding(&out, "verify.weak_key", "input", "error");
    let proof = &out["proofs"][0];
    assert_eq!(proof["outcome"], "not_attempted");
    // The refused issuer key still decides, so that no other key can (ARCHITECTURE §8).
    assert_eq!(proof["key_provenance"]["deciding"], 0);
    let key = &proof["key_provenance"]["keys"][0];
    assert_eq!(key["kinds"], json!(["issuer_identifier"]));
    assert_eq!(key["refused"], "weak_key");
    assert_eq!(key["proof"], "not_attempted");
    // The identity point, as the issuer's `did:key` encodes it.
    assert_eq!(
        key["jwk"]["x"],
        "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    );
    assert_eq!(
        weak["detail"],
        json!({
            "type": "weak_key",
            "key": {
                "kinds": ["issuer_identifier"],
                "method": "did:key",
                "thumbprint": "eV9frzBXPTP92MWWMpoFOh0WI_kJLvGlhcNs15APU_s",
            },
            "criterion": "small_order",
        })
    );
}

/// The signature would pass a verifier without the small-order check
/// (vcrd-core/tests/fixtures.rs).
#[test]
fn a_small_order_r_is_named() {
    let out = verify_fixture("small-order-r.jwt", 4);
    let f = finding(&out, "verify.signature_small_order", "input", "error");
    assert_eq!(
        f["detail"],
        json!({"type": "signature_small_order", "algorithm": "EdDSA"})
    );
    assert_eq!(out["proofs"][0]["outcome"], "incorrect");
}

/// ARCHITECTURE §8: the issuer proof is incorrect and the proof with a different,
/// embedded key correct. Each is its own finding, beside the values.
#[test]
fn key_substitution_is_reported() {
    let out = verify_fixture("embedded-jwk.jwt", 4);
    finding(&out, "verify.signature_invalid", "input", "error");
    let mismatch = finding(&out, "verify.embedded_key_mismatch", "input", "warning");
    let correct = finding(
        &out,
        "verify.embedded_key_proof_correct",
        "input",
        "warning",
    );
    let proof = &out["proofs"][0];
    assert_eq!(proof["outcome"], "incorrect");
    let provenance = &proof["key_provenance"];
    assert_eq!(provenance["deciding"], 0);
    let [issuer, embedded] = provenance["keys"].as_array().unwrap().as_slice() else {
        panic!("two keys: {out}")
    };
    assert_eq!(issuer["kinds"], json!(["issuer_identifier"]));
    assert_eq!(issuer["method"], "did:key");
    assert_eq!(issuer["proof"], "incorrect");
    assert_eq!(embedded["kinds"], json!(["credential_embedded"]));
    assert_eq!(embedded["location"], "header.jwk");
    assert_eq!(embedded["proof"], "correct");
    assert!(embedded.get("refused").is_none(), "{out}");
    assert_ne!(embedded["thumbprint"], issuer["thumbprint"]);
    // Each thumbprint is shown with the key it names.
    assert_eq!(issuer["jwk"]["kty"], "OKP");
    assert_eq!(embedded["jwk"]["kty"], "OKP");
    assert_ne!(embedded["jwk"]["x"], issuer["jwk"]["x"]);
    // The findings name each key as `key_provenance` does.
    let keys = json!({
        "embedded_key": {
            "kinds": ["credential_embedded"],
            "location": "header.jwk",
            "thumbprint": embedded["thumbprint"],
        },
        "key": {
            "kinds": ["issuer_identifier"],
            "method": "did:key",
            "thumbprint": issuer["thumbprint"],
        },
    });
    for (f, kind) in [
        (mismatch, "embedded_key_mismatch"),
        (correct, "embedded_key_proof_correct"),
    ] {
        let mut detail = keys.clone();
        detail["type"] = json!(kind);
        assert_eq!(f["detail"], detail);
    }
    // Key substitution is its own finding, not also a non-deciding key's.
    assert!(
        !out["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "verify.non_deciding_key_proof_correct"),
        "{out}"
    );
}

/// REQUIREMENTS §10: the refusal is reported, not treated as "no key material", so
/// a credential carrying its own key is not blocked for want of an issuer.
#[test]
fn a_key_the_credential_asserts_alone_is_refused() {
    let out = verify_fixture("embedded-jwk-only.jwt", 5);
    finding(&out, "inspect.issuer_missing", "input", "error");
    let refused = finding(&out, "verify.embedded_key_refused", "policy", "error");
    assert_eq!(
        refused["detail"],
        json!({"type": "embedded_key_refused", "location": "header.jwk"})
    );
    assert_eq!(out["phases"]["verify"]["outcome"], "failed");
    assert!(out["phases"]["verify"].get("blocked_by").is_none(), "{out}");
    let proof = &out["proofs"][0];
    assert_eq!(proof["outcome"], "not_attempted");
    // No key decides. The embedded key's proof is made, for information, and its
    // being correct is a warning of its own.
    let provenance = &proof["key_provenance"];
    assert!(provenance.get("deciding").is_none(), "{out}");
    let [key] = provenance["keys"].as_array().unwrap().as_slice() else {
        panic!("one key: {out}")
    };
    assert_eq!(key["kinds"], json!(["credential_embedded"]));
    assert_eq!(key["location"], "header.jwk");
    assert_eq!(key["proof"], "correct");
    assert_eq!(key["refused"], "embedded_key_alone");
    let uncounted = finding(
        &out,
        "verify.non_deciding_key_proof_correct",
        "input",
        "warning",
    );
    assert_eq!(
        uncounted["detail"],
        json!({
            "type": "non_deciding_key_proof_correct",
            "key": {
                "kinds": ["credential_embedded"],
                "location": "header.jwk",
                "thumbprint": key["thumbprint"],
            },
            "why": "embedded_key_alone",
        })
    );
    // There is no deciding proof for its proof to differ from: not key substitution.
    let codes: Vec<&Value> = out["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| &f["code"])
        .collect();
    assert!(
        !codes.contains(&&json!("verify.embedded_key_proof_correct")),
        "{out}"
    );
    assert_eq!(out["status"], "inspect_failed");
}

/// ARCHITECTURE §8, rule 2, with an issuer whose key vcrd cannot obtain: without the
/// caller's opt-in the embedded key is refused, and vcrd's limit with the issuer is an
/// error; with it, the embedded key decides, and the issuer key not obtained is a
/// warning (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-11-16).
#[test]
fn an_embedded_key_alone_decides_with_the_opt_in() {
    let fixture = "embedded-jwk-https-issuer.jwt";
    let refused = verify_fixture(fixture, 6);
    finding(
        &refused,
        "verify.issuer_method_unsupported",
        "vcrd",
        "error",
    );
    finding(&refused, "verify.embedded_key_refused", "policy", "error");
    finding(
        &refused,
        "verify.non_deciding_key_proof_correct",
        "input",
        "warning",
    );
    let provenance = &refused["proofs"][0]["key_provenance"];
    assert!(provenance.get("deciding").is_none(), "{refused}");
    assert_eq!(provenance["keys"][0]["refused"], "embedded_key_alone");

    let accepted = verify_fixture_with(fixture, &["--allow-embedded-key"], 0);
    let not_obtained = finding(
        &accepted,
        "verify.issuer_key_not_obtained",
        "vcrd",
        "warning",
    );
    assert_eq!(
        not_obtained["detail"],
        json!({
            "type": "issuer_key_not_obtained",
            "issuer": "https://issuer.example",
            "method": "https",
            "reason": "method_unsupported",
        })
    );
    for code in [
        "verify.issuer_method_unsupported",
        "verify.embedded_key_refused",
        "verify.non_deciding_key_proof_correct",
    ] {
        assert!(!codes(&accepted).contains(&code), "{code}: {accepted}");
    }
    let proof = &accepted["proofs"][0];
    assert_eq!(proof["outcome"], "correct");
    assert_eq!(proof["key_provenance"]["deciding"], 0);
    let key = &proof["key_provenance"]["keys"][0];
    assert_eq!(key["kinds"], json!(["credential_embedded"]));
    assert_eq!(key["location"], "header.jwk");
    assert!(key.get("refused").is_none(), "{accepted}");
    assert_eq!(accepted["status"], "passed");
}

/// [S6]: the signature's own expiry, RFC 7519 §4.1.4, distinct from `validUntil`.
#[test]
fn an_expired_signature_fails_verify() {
    let out = verify_fixture("exp-past.jwt", 4);
    let f = finding(&out, "verify.proof_expired", "input", "error");
    assert_eq!(
        f["detail"],
        json!({
            "type": "proof_expired",
            "claim": "exp",
            "value": 1780272000,
            "value_date_time": "2026-06-01T00:00:00Z",
            "now": "2026-10-01T00:00:00Z",
            "skew_seconds": 0,
        })
    );
    assert_eq!(out["phases"]["inspect"]["outcome"], "passed");
    assert_eq!(out["credential"]["validity"], "current");
    let proof = &out["proofs"][0];
    assert_eq!(proof["outcome"], "correct");
    assert_eq!(proof["validity"], "expired");
}

/// RFC 7515 §4.1.11: an extension the recipient does not understand makes the JWS
/// invalid. vcrd names it, and still checks the signature, which verifies.
#[test]
fn a_critical_extension_vcrd_does_not_implement_fails_verify() {
    let out = verify_fixture("crit-unsupported.jwt", 6);
    let f = finding(&out, "verify.crit_unsupported", "vcrd", "error");
    assert_eq!(
        f["detail"],
        json!({
            "type": "crit_unsupported",
            "extensions": ["urn:example:unimplemented"],
            "supported": [],
        })
    );
    assert_eq!(out["phases"]["inspect"]["outcome"], "passed");
    assert_eq!(out["proofs"][0]["outcome"], "correct");
}

/// The example's JWT has no `exp` or `nbf`, so its signature has no validity
/// period of its own.
#[test]
fn a_proof_without_times_is_unbounded() {
    let out = support::json(
        support::vcrd().args(["verify", support::EXAMPLE, "--now", support::NOW]),
        0,
    );
    assert_eq!(out["proofs"][0]["validity"], "unbounded");
}

/// RFC 7515 §4.1: a registered Header Parameter whose value has the wrong JSON type is
/// reported as that, not as absent, and an `alg` that is not a string names no
/// algorithm (§4.1.1).
#[test]
fn a_header_member_of_the_wrong_type_is_reported() {
    let out = verify_fixture("header-member-types.jwt", 3);
    let findings = out["findings"].as_array().unwrap();
    let codes: Vec<&str> = findings
        .iter()
        .map(|f| f["code"].as_str().unwrap())
        .collect();
    for absent in [
        "inspect.kid_missing",
        "inspect.typ_unexpected",
        "inspect.cty_unexpected",
        "verify.algorithm_missing",
    ] {
        assert!(!codes.contains(&absent), "{absent}: {out}");
    }
    let members: Vec<(&str, &str)> = findings
        .iter()
        .filter(|f| f["code"] == "inspect.header_member_type")
        .map(|f| {
            assert_eq!(f["attribution"], "input", "{f}");
            assert_eq!(f["severity"], "error", "{f}");
            assert_eq!(f["detail"]["found"], "number", "{f}");
            (
                f["detail"]["member"].as_str().unwrap(),
                f["detail"]["expected"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        members,
        [
            ("alg", "string"),
            ("jku", "string"),
            ("kid", "string"),
            ("x5u", "string"),
            ("x5c", "array_of_strings"),
            ("x5t", "string"),
            ("x5t#S256", "string"),
            ("typ", "string"),
            ("cty", "string"),
        ]
    );
    let f = finding(&out, "verify.algorithm_invalid", "input", "error");
    assert_eq!(
        f["detail"],
        json!({"type": "algorithm_invalid", "found": "number"})
    );
    assert_eq!(out["proofs"][0]["outcome"], "not_attempted");
    assert_eq!(out["proofs"][0].get("algorithm"), None, "{out}");
}

/// RFC 7519 §4.1.3: a processor not named in `aud` must reject the JWT. vcrd is not told
/// whom it verifies for until milestone 4, so it says the check was not made, without
/// failing. The example, with no `aud`, lists no such check (tests/example.rs).
#[test]
fn an_audience_is_listed_as_not_evaluated() {
    let out = verify_fixture("aud.jwt", 0);
    assert!(
        out["not_evaluated"]
            .as_array()
            .unwrap()
            .contains(&json!({"what": "audience", "why": "no_parameters_supplied"})),
        "{out}"
    );
}
