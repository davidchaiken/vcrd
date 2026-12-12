//! The committed examples of key sets in fixtures/, each a credential and the key set to
//! verify it with, which tests/support/generate.rs produces (DEVELOPMENT-PLAN.md,
//! milestone 2, decided 2026-11-18, 2026-11-24 and 2026-11-25). One test fails when a
//! committed file differs from what the generator produces, and another when an example
//! has no row in fixtures/README.md. The third, ignored by default, rewrites them:
//!
//! ```text
//! cargo test -p vcrd-cli --test key_set_examples -- --ignored regenerate
//! ```

#[cfg(test)]
mod support;

use std::fs;

use helpers::{codes, finding, header_kid, verified};
use serde_json::json;
use support::fixture;
use support::generate::{KEY_SET_EXAMPLES, KEY_SET_KID_SIGNER, key_set_example};

#[test]
fn committed_examples_match_the_generator() {
    for name in KEY_SET_EXAMPLES {
        let (credential, key_set) = key_set_example(name);
        for (file, generated) in [
            (format!("{name}.jwt"), credential),
            (format!("{name}.jwks.json"), key_set),
        ] {
            let committed = fs::read(fixture(&file))
                .unwrap_or_else(|e| panic!("fixtures/{file}: {e}; run the regenerate test"));
            assert!(
                committed == generated,
                "fixtures/{file} differs from the generator; run the regenerate test"
            );
        }
    }
}

/// fixtures/README.md is where a reader learns what each example shows, with one row for
/// the credential and its key set.
#[test]
fn every_example_is_in_the_readme_table() {
    let readme = fs::read_to_string(fixture("README.md")).unwrap();
    for name in KEY_SET_EXAMPLES {
        assert!(
            readme.contains(&format!("| `{name}.jwt`, `{name}.jwks.json` |")),
            "{name} has no row in fixtures/README.md"
        );
    }
}

#[test]
#[ignore = "rewrites the committed examples"]
fn regenerate() {
    for name in KEY_SET_EXAMPLES {
        let (credential, key_set) = key_set_example(name);
        fs::write(fixture(&format!("{name}.jwt")), credential).unwrap();
        fs::write(fixture(&format!("{name}.jwks.json")), key_set).unwrap();
    }
}

/// The generator repeats the curated example's header and payload, which vcrd-core's
/// generator produces: this example carries them, signed by another key.
#[test]
fn caller_key_unlike_issuer_is_the_curated_example_signed_by_another_key() {
    let example = fs::read_to_string(support::EXAMPLE).unwrap();
    let credential = fs::read_to_string(fixture("caller-key-unlike-issuer.jwt")).unwrap();
    let signing_input = |jws: &str| jws.trim().rsplit_once('.').unwrap().0.to_owned();
    assert_eq!(signing_input(&credential), signing_input(&example));
    assert_ne!(credential.trim(), example.trim());
}

/// A caller-supplied key unlike a `did:key` issuer key, with its proof correct: an error
/// attributed to caller policy without `--allow-key-override`, and with it the caller's
/// key decides, and a warning names the issuer key and its incorrect proof (milestone 2's
/// exit criteria).
#[test]
fn a_caller_key_unlike_the_issuer_key_decides_only_with_the_override() {
    let without = verified("caller-key-unlike-issuer", &[], 5);
    assert_eq!(
        codes(&without, "error"),
        [
            "verify.caller_key_not_issuer_key",
            "verify.signature_invalid"
        ],
        "{without}"
    );
    let with = verified("caller-key-unlike-issuer", &["--allow-key-override"], 0);
    let overridden = finding(&with, "verify.issuer_key_overridden");
    assert_eq!(overridden["severity"], "warning", "{with}");
    assert_eq!(overridden["detail"]["proof"], "incorrect", "{with}");
}

/// Of several members, the one whose key signed is the caller-supplied key, named by its
/// position and `kid`; the others' keys, whose proofs are incorrect, are not listed. The
/// generator's JWK Thumbprint URI, the `kid`, names the thumbprint vcrd computes.
#[test]
fn the_signers_member_is_chosen_among_several() {
    let out = verified("key-set-kid", &[], 0);
    let provenance = &out["proofs"][0]["key_provenance"];
    assert_eq!(provenance["deciding"], 0, "{out}");
    let key = &provenance["keys"][0];
    assert_eq!(provenance["keys"], json!([key]), "one key: {out}");
    let kid = header_kid(&out);
    assert_eq!(
        key["members"],
        json!([{"index": KEY_SET_KID_SIGNER, "kid": kid}]),
        "{out}"
    );
    let thumbprint = key["thumbprint"].as_str().unwrap();
    assert!(
        kid.as_str()
            .unwrap()
            .ends_with(&format!(":sha-256:{thumbprint}")),
        "{out}"
    );
    assert_eq!(
        codes(&out, "warning"),
        ["verify.issuer_key_not_obtained"],
        "{out}"
    );
}

/// The signer's member names its key by another `kid` than the header's: strict checks
/// make the member ineligible, and no key decides; lenient ones let it decide, with a
/// warning (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-11-24).
#[test]
fn a_members_kid_unlike_the_headers_decides_only_when_lenient() {
    let name = "key-set-kid-not-header-kid";
    let strict = verified(name, &["--key-set-checks", "strict"], 5);
    assert_eq!(
        codes(&strict, "error"),
        [
            "verify.caller_key_not_found",
            "verify.key_set_kid_not_header_kid"
        ],
        "{strict}"
    );
    let lenient = verified(name, &["--key-set-checks", "lenient"], 0);
    assert_eq!(
        finding(&lenient, "verify.key_set_kid_not_header_kid")["severity"],
        "warning",
        "{lenient}"
    );
}

/// Two different keys whose proofs are both correct prevent success, whatever the
/// opt-ins: `verify.different_keys_correct` names both, attributed to the input (exit 4),
/// and the other key's correct proof is a warning (DEVELOPMENT-PLAN.md, milestone 2,
/// decided 2026-11-24). Each member's key verifies the signature, checked with the
/// crate rather than vcrd, so that the test exercises vcrd's rule, not a signature that
/// fails for some other reason.
#[test]
fn two_different_keys_that_both_verify_prevent_success_whatever_the_opt_ins() {
    use p256::ecdsa::signature::Verifier as _;
    use p256::ecdsa::{Signature, VerifyingKey};

    let name = "different-keys-correct";
    let credential = fs::read_to_string(fixture(&format!("{name}.jwt"))).unwrap();
    let (signing_input, signature) = credential.rsplit_once('.').unwrap();
    let signature = Signature::from_slice(&support::b64_decode(signature)).unwrap();
    let key_set: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(fixture(&format!("{name}.jwks.json"))).unwrap())
            .unwrap();
    let members = key_set["keys"].as_array().unwrap();
    assert_eq!(members.len(), 2);
    for member in members {
        let coordinate = |c: &str| support::b64_decode(member[c].as_str().unwrap());
        let sec1 = [vec![0x04], coordinate("x"), coordinate("y")].concat();
        let key = VerifyingKey::from_sec1_bytes(&sec1).unwrap();
        assert!(
            key.verify(signing_input.as_bytes(), &signature).is_ok(),
            "{member}"
        );
    }
    assert_ne!(members[0], members[1]);

    for opt_ins in [
        &[][..],
        &["--allow-embedded-key"],
        &["--allow-key-override"],
        &["--allow-embedded-key", "--allow-key-override"],
    ] {
        let out = verified(name, opt_ins, 4);
        assert_eq!(
            codes(&out, "error"),
            ["verify.different_keys_correct"],
            "{opt_ins:?} {out}"
        );
        let keys = out["proofs"][0]["key_provenance"]["keys"]
            .as_array()
            .unwrap();
        assert_eq!(keys.len(), 2, "{opt_ins:?} {out}");
        assert!(
            keys.iter().all(|k| k["proof"] == "correct"),
            "{opt_ins:?} {out}"
        );
        let named: Vec<&serde_json::Value> =
            finding(&out, "verify.different_keys_correct")["detail"]["keys"]
                .as_array()
                .unwrap()
                .iter()
                .map(|k| &k["thumbprint"])
                .collect();
        let listed: Vec<&serde_json::Value> = keys.iter().map(|k| &k["thumbprint"]).collect();
        assert_eq!(named, listed, "{opt_ins:?} {out}");
    }
}

/// RS256 (RFC 7518 §3.3), with the key in a key set, as an issuer that signs with RSA
/// publishes it: the member the header's `kid` names decides, and its proof is correct
/// (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-12-01). The issuer key vcrd cannot
/// obtain is the one finding.
#[test]
fn an_rsa_key_from_the_key_set_decides() {
    let out = verified("alg-rs256", &[], 0);
    let proof = &out["proofs"][0];
    assert_eq!(proof["algorithm"], "RS256", "{out}");
    assert_eq!(proof["outcome"], "correct", "{out}");
    let provenance = &proof["key_provenance"];
    assert_eq!(provenance["deciding"], 0, "{out}");
    let key = &provenance["keys"][0];
    assert_eq!(provenance["keys"], json!([key]), "one key: {out}");
    assert_eq!(key["kinds"], json!(["caller_supplied"]), "{out}");
    assert_eq!(key["jwk"]["kty"], "RSA", "{out}");
    assert_eq!(
        key["members"],
        json!([{"index": 0, "kid": header_kid(&out)}]),
        "{out}"
    );
    assert!(codes(&out, "error").is_empty(), "{out}");
    assert_eq!(
        codes(&out, "warning"),
        ["verify.issuer_key_not_obtained"],
        "{out}"
    );
}

/// HS256, HS384 and HS512 (RFC 7518 §3.2), with the key in a key set: the member the
/// header's `kid` names decides, its proof is correct, and `verify.symmetric_proof` says
/// what a MAC establishes, a warning attributed to the input (DEVELOPMENT-PLAN.md,
/// milestone 2, decided 2026-12-04 and 2026-12-06). The other warnings: the `kid` has no
/// thumbprint, which an `oct` key cannot have, and the issuer key vcrd cannot obtain.
#[test]
fn an_hmac_key_from_the_key_set_decides() {
    for (name, algorithm) in [
        ("alg-hs256", "HS256"),
        ("alg-hs384", "HS384"),
        ("alg-hs512", "HS512"),
    ] {
        let out = verified(name, &[], 0);
        let proof = &out["proofs"][0];
        assert_eq!(proof["algorithm"], algorithm, "{out}");
        assert_eq!(proof["outcome"], "correct", "{out}");
        let provenance = &proof["key_provenance"];
        assert_eq!(provenance["deciding"], 0, "{out}");
        let key = &provenance["keys"][0];
        assert_eq!(provenance["keys"], json!([key]), "one key: {out}");
        assert_eq!(key["kinds"], json!(["caller_supplied"]), "{out}");
        assert_eq!(key["jwk"], json!({"kty": "oct"}), "{out}");
        assert_eq!(
            key["members"],
            json!([{"index": 0, "kid": header_kid(&out)}]),
            "{out}"
        );
        assert!(codes(&out, "error").is_empty(), "{out}");
        assert_eq!(
            codes(&out, "warning"),
            [
                "inspect.kid_without_thumbprint",
                "verify.issuer_key_not_obtained",
                "verify.symmetric_proof"
            ],
            "{out}"
        );
        let symmetric = finding(&out, "verify.symmetric_proof");
        assert_eq!(symmetric["attribution"], "input", "{out}");
        assert_eq!(symmetric["detail"]["algorithm"], algorithm, "{out}");
    }
}

/// [S2]: `weak-key-hs256`'s key is 128 bits, half what RFC 7518 §3.2 requires for HS256:
/// `verify.key_too_short`, attributed to the input (exit 4), with no proof attempted,
/// whatever `--key-set-checks` says, since no key is checked when the set is read
/// (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-12-04). Its MAC is correct, checked with
/// `hmac` rather than vcrd, so that the test exercises vcrd's minimum, not a MAC that fails
/// for some other reason.
#[test]
fn an_hmac_key_shorter_than_the_hash_is_refused() {
    use hmac::{Hmac, KeyInit as _, Mac as _};

    let name = "weak-key-hs256";
    let credential = fs::read_to_string(fixture(&format!("{name}.jwt"))).unwrap();
    let (signing_input, mac) = credential.rsplit_once('.').unwrap();
    let key_set: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(fixture(&format!("{name}.jwks.json"))).unwrap())
            .unwrap();
    let key = support::b64_decode(key_set["keys"][0]["k"].as_str().unwrap());
    assert_eq!(key.len() * 8, 128);
    assert!(
        Hmac::<sha2::Sha256>::new_from_slice(&key)
            .unwrap()
            .chain_update(signing_input.as_bytes())
            .verify_slice(&support::b64_decode(mac))
            .is_ok()
    );
    for checks in ["strict", "lenient"] {
        let out = verified(name, &["--key-set-checks", checks], 4);
        assert_eq!(
            codes(&out, "error"),
            ["verify.key_too_short"],
            "{checks}: {out}"
        );
        let short = finding(&out, "verify.key_too_short");
        assert_eq!(short["attribution"], "input", "{checks}: {out}");
        assert_eq!(
            short["detail"],
            json!({"type": "key_too_short", "algorithm": "HS256", "bits": 128, "minimum": 256}),
            "{checks}: {out}"
        );
        assert_eq!(
            out["proofs"][0]["outcome"], "not_attempted",
            "{checks}: {out}"
        );
        assert!(
            codes(&out, "warning")
                .iter()
                .all(|code| code != "verify.symmetric_proof"),
            "{checks}: {out}"
        );
    }
}

/// In a `#[cfg(test)]` module so that the workspace's panic lints exempt it, as they do
/// test functions (docs/reviews/milestone-0.md, gap 1).
#[cfg(test)]
mod helpers {
    use serde_json::Value;

    use super::support::{NOW, fixture, json, vcrd};

    /// `vcrd verify` of an example with its key set, at the tests' clock, with any
    /// further arguments: the JSON result, after asserting the exit code.
    pub fn verified(name: &str, extra: &[&str], code: i32) -> Value {
        json(
            vcrd()
                .arg("verify")
                .arg(fixture(&format!("{name}.jwt")))
                .args(["--now", NOW, "--key-set"])
                .arg(fixture(&format!("{name}.jwks.json")))
                .args(extra),
            code,
        )
    }

    /// The codes of the findings of this severity, sorted.
    pub fn codes(out: &Value, severity: &str) -> Vec<String> {
        let mut codes: Vec<String> = out["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["severity"] == severity)
            .map(|f| f["code"].as_str().unwrap().to_owned())
            .collect();
        codes.sort();
        codes
    }

    /// The one finding with this code.
    pub fn finding<'a>(out: &'a Value, code: &str) -> &'a Value {
        let found: Vec<&Value> = out["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["code"] == code)
            .collect();
        assert_eq!(found.len(), 1, "{code}: {out}");
        found[0]
    }

    /// The header's `kid`, as vcrd reports it.
    pub fn header_kid(out: &Value) -> Value {
        out["format"]["header"]
            .as_array()
            .unwrap()
            .iter()
            .find(|leaf| leaf["path"] == "kid")
            .unwrap()["value"]
            .clone()
    }
}
