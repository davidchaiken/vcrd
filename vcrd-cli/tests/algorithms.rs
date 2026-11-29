//! `--algorithms`: the caller's allowlist, read by verify. A name that cannot be allowed
//! is a caller error, exit 1 (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-11-28).

#[cfg(test)]
mod support;

use serde_json::json;
use support::{EXAMPLE, NOW, fixture, json, vcrd};
use vcrd_core::AlgorithmAllowlist;

/// Each value of `--algorithms` that cannot be an allowlist, with its names split at the
/// commas: the caller error is core's, for those names.
#[test]
fn a_list_that_cannot_be_allowed_is_a_caller_error_with_cores_message() {
    for value in [
        "es256",
        "none",
        "",
        "ES256,,Ed25519",
        "RSA-OAEP",
        "Ed25519,ed448,none",
    ] {
        let names: Vec<&str> = value.split(',').collect();
        let expected = AlgorithmAllowlist::new(&names).unwrap_err().to_string();
        let out = json(
            vcrd().args(["verify", EXAMPLE, "--now", NOW, "--algorithms", value]),
            1,
        );
        assert_eq!(out["status"], "caller_error", "{value:?} {out}");
        assert_eq!(
            out["error"]["code"], "algorithms_invalid",
            "{value:?} {out}"
        );
        assert_eq!(
            out["error"]["message"],
            format!("--algorithms: {expected}"),
            "{value:?}"
        );
        assert_eq!(
            out["phases"]["parse"]["outcome"], "not_reached",
            "{value:?}"
        );
    }
}

/// Comma-separated names and a repeated flag make one list.
#[test]
fn commas_and_a_repeated_flag_make_one_list() {
    let output = |args: &[&str]| {
        let output = vcrd()
            .args(["verify", EXAMPLE, "--now", NOW, "--format", "json"])
            .args(args)
            .output()
            .unwrap();
        (
            output.status.code(),
            String::from_utf8(output.stdout).unwrap(),
        )
    };
    for (commas, repeated) in [
        (
            &["--algorithms", "es256,none"][..],
            &["--algorithms", "es256", "--algorithms", "none"][..],
        ),
        (
            &["--algorithms", "Ed25519,EdDSA"],
            &["--algorithms", "Ed25519", "--algorithms", "EdDSA"],
        ),
    ] {
        assert_eq!(output(commas), output(repeated), "{commas:?}");
    }
}

#[test]
fn registered_names_are_accepted() {
    json(
        vcrd().args([
            "verify",
            EXAMPLE,
            "--now",
            NOW,
            "--algorithms",
            "Ed25519,EdDSA",
        ]),
        0,
    );
}

/// When the declared algorithm itself blocks every proof, no member's proof is made, so
/// `verify.caller_key_not_found`, which says that no member's key gives a correct proof,
/// is not reported. The refused key that stands in is still listed, and the algorithm's
/// finding says why no key has a proof (DEVELOPMENT-PLAN.md, milestone 2, decided
/// 2026-11-28); which key decides is the rules' (ARCHITECTURE §8), and with a `did:key`
/// issuer it is the issuer key. With `--key-set-checks lenient`, all three members of the example key set
/// are eligible to the credential that names one of them, so none is chosen alone; to
/// the other two credentials, none is eligible. The exit code is the algorithm finding's
/// attribution's (ARCHITECTURE §6).
#[test]
fn the_algorithm_not_a_member_explains_why_no_proof_was_made() {
    let key_set = fixture("key-set-kid.jwks.json");
    for (credential, extra, refusal, exit) in [
        (
            "key-set-kid.jwt",
            &["--algorithms", "ES256"][..],
            "verify.algorithm_not_allowed",
            5,
        ),
        ("alg-ed448.jwt", &[][..], "verify.algorithm_unsupported", 6),
        ("alg-none.jwt", &[][..], "verify.algorithm_none", 4),
    ] {
        let out = json(
            vcrd()
                .args(["verify", &fixture(credential), "--now", NOW])
                .args(["--key-set", &key_set, "--key-set-checks", "lenient"])
                .args(extra),
            exit,
        );
        let errors: Vec<&str> = out["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["severity"] == "error")
            .map(|f| f["code"].as_str().unwrap())
            .collect();
        assert_eq!(errors, [refusal], "{credential}");
        let provenance = &out["proofs"][0]["key_provenance"];
        let keys = provenance["keys"].as_array().unwrap();
        let stand_in = keys
            .iter()
            .filter(|k| k["kinds"] == json!(["caller_supplied"]) && k["refused"] == "not_found");
        assert_eq!(stand_in.count(), 1, "{credential} {provenance}");
        assert!(
            keys.iter().all(|k| k["proof"] == "not_attempted"),
            "{credential} {provenance}"
        );
    }
}

/// In `text`, the refused key that stands in is described without a claim about the
/// members' proofs, which may not have been made; the findings say why no member was
/// chosen (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-11-28). For `none`, no member's
/// proof is made.
#[test]
fn text_describes_the_key_that_stands_in_without_a_claim_about_proofs() {
    let output = vcrd()
        .args(["verify", &fixture("alg-none.jwt"), "--now", NOW])
        .args(["--key-set", &fixture("key-set-kid.jwks.json")])
        .output()
        .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        text.contains(
            "caller-supplied key; proof not attempted; refused: no key set member is chosen"
        ),
        "{text}"
    );
}

/// Inspect ignores the flag, as it ignores the key options.
#[test]
fn inspect_ignores_the_flag() {
    json(
        vcrd().args(["inspect", EXAMPLE, "--now", NOW, "--algorithms", "none"]),
        0,
    );
}
