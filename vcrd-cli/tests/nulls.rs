//! The JSON output's one `null`: a credential's own JSON `null`, shown as the `value`
//! of a leaf whose `type` is `null`. A key that does not apply, or that has no value,
//! is omitted, in the envelope and in a finding's `detail` alike (ARCHITECTURE §10
//! [Q2]; DEVELOPMENT-PLAN.md, milestone 3, decided 2026-12-13).

#[cfg(test)]
mod support;

use base64::Engine as _;
use serde_json::{Value, json};
use support::{EXAMPLE, NOW, committed_credentials, vcrd};
use vcrd_core::Limits;

/// Every committed credential under inspect and verify, masked and with `--unsafe=2`,
/// each with its key set when it has one; the caller errors; standard input over the
/// size limit, which has no file size; and a credential holding a JSON `null`, shown.
#[test]
fn null_is_only_a_credentials_own() {
    let mut runs: Vec<(Vec<String>, Vec<u8>)> = Vec::new();
    for (credential, key_set) in committed_credentials() {
        for operation in ["inspect", "verify"] {
            for unsafe_level in [None, Some("--unsafe=2")] {
                let mut args = vec![operation, credential.as_str(), "--now", NOW];
                if let Some(key_set) = &key_set {
                    args.extend(["--key-set", key_set.as_str()]);
                }
                args.extend(unsafe_level);
                runs.push((args.iter().map(|&a| a.to_owned()).collect(), Vec::new()));
            }
        }
    }
    let caller_errors = [
        vec!["verify", "no-such-credential.jwt"],
        vec!["verify", EXAMPLE, "--key-set", "no-such-key-set.jwks.json"],
        vec!["verify", "--no-such-option"],
    ];
    for args in caller_errors {
        runs.push((args.iter().map(|&a| a.to_owned()).collect(), Vec::new()));
    }
    let oversized = vec![b'A'; 2 * Limits::default().max_input_bytes];
    runs.push((vec!["verify".to_owned()], oversized));
    runs.push((
        ["verify", "--unsafe=2"].map(str::to_owned).to_vec(),
        with_null_claim(),
    ));

    let mut own = 0;
    let mut failures = Vec::new();
    for (args, stdin) in runs {
        let output = vcrd()
            .args(&args)
            .args(["--format", "json"])
            .write_stdin(stdin)
            .output()
            .unwrap();
        let out: Value = serde_json::from_slice(&output.stdout).unwrap();
        let mut stray = Vec::new();
        nulls(&out, "", &mut stray, &mut own);
        if !stray.is_empty() {
            failures.push(format!("{args:?}: null at {stray:?}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert!(own > 0, "no run showed a credential's own null");
}

/// Collects the path of each `null` in `value` but a leaf's own, and counts those.
fn nulls(value: &Value, path: &str, stray: &mut Vec<String>, own: &mut usize) {
    match value {
        Value::Null => stray.push(path.to_owned()),
        Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                nulls(item, &format!("{path}[{i}]"), stray, own);
            }
        }
        Value::Object(members) => {
            let null_leaf = members.get("type") == Some(&json!("null"));
            for (name, member) in members {
                if null_leaf && name == "value" && member.is_null() {
                    *own += 1;
                } else {
                    nulls(member, &format!("{path}.{name}"), stray, own);
                }
            }
        }
        _ => {}
    }
}

/// An unsecured JWT (RFC 7519 §6) whose subject has a claim of JSON `null`.
fn with_null_claim() -> Vec<u8> {
    let encode =
        |value: Value| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(value.to_string());
    let header = encode(json!({"alg": "none", "typ": "vc+jwt"}));
    let payload = encode(json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiableCredential"],
        "issuer": "https://issuer.example",
        "credentialSubject": {"id": "https://subject.example", "nickname": null},
    }));
    format!("{header}.{payload}.").into_bytes()
}
