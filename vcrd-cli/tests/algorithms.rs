//! `--algorithms`: the caller's allowlist, read by verify. A name that cannot be allowed
//! is a caller error, exit 1 (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-11-28).

#[cfg(test)]
mod support;

use helpers::{allowed_sorted, codes, committed_credentials, supported};
use serde_json::json;
use support::{EXAMPLE, NOW, fixture, json, vcrd};
use vcrd_core::{AlgorithmAllowlist, JWS_ALGORITHMS};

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

/// Milestone 2's exit criteria for the allowlist, with committed credentials
/// (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-11-28): a policy rejection, exit 5;
/// an algorithm unsupported and rejected by policy at once, exit 6 with both findings,
/// unsupported first; and the alias both ways, `alg-ed25519.jwt` declaring `Ed25519` and
/// the example `EdDSA`. A refusal names the declared algorithm and the caller's list.
#[test]
fn the_exit_criteria_cases() {
    let alg_ed25519 = fixture("alg-ed25519.jwt");
    let alg_es256k = fixture("alg-es256k.jwt");
    let unsupported = json!({
        "code": "verify.algorithm_unsupported", "attribution": "vcrd",
        "detail": {"type": "algorithm_unsupported", "declared": "ES256K", "supported": supported()},
    });
    let not_allowed = |declared: &str, allowed: &[&str]| {
        json!({
            "code": "verify.algorithm_not_allowed", "attribution": "policy",
            "detail": {"type": "algorithm_not_allowed", "declared": declared, "allowed": allowed},
        })
    };
    for (credential, allowed, exit, errors) in [
        (
            &alg_ed25519,
            "ES256",
            5,
            vec![not_allowed("Ed25519", &["ES256"])],
        ),
        (
            &alg_es256k,
            "Ed25519",
            6,
            vec![unsupported, not_allowed("ES256K", &["Ed25519"])],
        ),
        (&EXAMPLE.to_owned(), "Ed25519", 0, vec![]),
        (&alg_ed25519, "EdDSA", 0, vec![]),
    ] {
        let out = json(
            vcrd().args(["verify", credential, "--now", NOW, "--algorithms", allowed]),
            exit,
        );
        let found: Vec<_> = out["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["severity"] == "error")
            .map(|f| json!({"code": f["code"], "attribution": f["attribution"], "detail": f["detail"]}))
            .collect();
        assert_eq!(found, errors, "{credential} --algorithms {allowed}");
        let outcome = if exit == 0 {
            "correct"
        } else {
            "not_attempted"
        };
        assert_eq!(out["proofs"][0]["outcome"], outcome, "{credential}");
    }
}

/// Runs of `vcrd verify` compared with each other rather than with expected values, for
/// every committed credential (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-11-28):
///
/// - The algorithms vcrd supports, as the list, give the output of no list, byte for
///   byte, since without a list every supported algorithm is allowed. Not for a
///   credential whose algorithm vcrd does not support: no list refuses nothing by
///   policy, and a list refuses what it does not name.
/// - The names in another order, and repeated, change only the order of a refusal's
///   `allowed`, which is the caller's.
/// - A name added to a list that already allows the credential's algorithm changes
///   nothing.
#[test]
fn equivalent_lists_give_the_same_output() {
    let supported = supported();
    let mut reordered: Vec<&str> = supported.iter().rev().copied().collect();
    reordered.extend(&supported);
    let added = JWS_ALGORITHMS
        .iter()
        .find(|&&name| name != "none" && !supported.contains(&name))
        .unwrap();
    let with_added = [supported.join(","), (*added).to_owned()].join(",");
    for (credential, key_set) in committed_credentials() {
        let run = |list: Option<&str>| {
            let mut command = vcrd();
            command.args(["verify", &credential, "--now", NOW, "--format", "json"]);
            if let Some(key_set) = &key_set {
                command.args(["--key-set", key_set]);
            }
            if let Some(list) = list {
                command.args(["--algorithms", list]);
            }
            let output = command.output().unwrap();
            let stdout = String::from_utf8(output.stdout).unwrap();
            (output.status.code(), stdout)
        };
        let case = format!("{credential} {key_set:?}");
        let none = run(None);
        let listed = run(Some(&supported.join(",")));
        if !codes(&none.1).contains(&"verify.algorithm_unsupported".to_owned()) {
            assert_eq!(listed, none, "{case}: the supported set against no list");
        }
        let (code, stdout) = run(Some(&reordered.join(",")));
        assert_eq!(code, listed.0, "{case}: reordered and repeated");
        assert_eq!(
            allowed_sorted(&stdout),
            allowed_sorted(&listed.1),
            "{case}: reordered and repeated"
        );
        if !codes(&listed.1).contains(&"verify.algorithm_not_allowed".to_owned()) {
            assert_eq!(run(Some(&with_added)), listed, "{case}: {added} added");
        }
    }
}

/// In a `#[cfg(test)]` module so that the workspace's panic lints exempt it, as they do
/// test functions (docs/reviews/milestone-0.md, gap 1).
#[cfg(test)]
mod helpers {
    use std::fs;
    use std::path::PathBuf;

    use serde_json::Value;
    use vcrd_core::Registry;

    /// The algorithms vcrd supports: those of every suite in the build.
    pub fn supported() -> Vec<&'static str> {
        Registry::builtin()
            .suites()
            .flat_map(|suite| suite.algorithms().iter().copied())
            .collect()
    }

    /// The JSON output with each refusal's `allowed` sorted.
    pub fn allowed_sorted(stdout: &str) -> Value {
        let mut out: Value = serde_json::from_str(stdout).unwrap();
        for finding in out["findings"].as_array_mut().unwrap() {
            if let Some(allowed) = finding["detail"]["allowed"].as_array_mut() {
                allowed.sort_by_key(|name| name.as_str().unwrap().to_owned());
            }
        }
        out
    }

    /// The findings' codes in the JSON output.
    pub fn codes(stdout: &str) -> Vec<String> {
        let out: Value = serde_json::from_str(stdout).unwrap();
        out["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["code"].as_str().unwrap().to_owned())
            .collect()
    }

    /// Every committed credential, the example's and the fixtures', with the key set
    /// beside it when there is one (`X.jwks.json` beside `X.jwt`): every file under
    /// examples/ and fixtures/ but the READMEs and the key sets.
    pub fn committed_credentials() -> Vec<(String, Option<String>)> {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
        let mut credentials = Vec::new();
        for dir in ["examples", "fixtures"] {
            let mut paths: Vec<PathBuf> = fs::read_dir(format!("{root}/{dir}"))
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .filter(|path| {
                    let name = path.file_name().unwrap().to_str().unwrap();
                    name != "README.md" && !name.ends_with(".jwks.json")
                })
                .collect();
            paths.sort();
            for path in paths {
                let key_set = path.with_extension("jwks.json");
                let key_set = key_set
                    .exists()
                    .then(|| key_set.to_str().unwrap().to_owned());
                credentials.push((path.to_str().unwrap().to_owned(), key_set));
            }
        }
        assert!(!credentials.is_empty(), "no committed credentials");
        credentials
    }
}
