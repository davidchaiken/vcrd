//! The output stays small whatever the input (DEVELOPMENT-PLAN.md, milestone 3, decided
//! 2026-12-26): each credential and key set here is within the size limits, and made to
//! have vcrd say as much as it can. Before the bounds, each gave megabytes.

#[cfg(test)]
mod support;

use helpers::{credentials, key_sets, output};

/// The most any result here may print, in bytes. The largest is the JSON for as many values
/// at as long paths as the limits allow, with `--unsafe`, which lists each path twice.
#[cfg(test)]
const MAX_OUTPUT: usize = 1_000_000;

#[test]
fn json_stays_small_for_a_hostile_credential() {
    stays_small_for_a_hostile_credential("json");
}

#[test]
fn plain_stays_small_for_a_hostile_credential() {
    stays_small_for_a_hostile_credential("plain");
}

#[test]
fn text_stays_small_for_a_hostile_credential() {
    stays_small_for_a_hostile_credential("text");
}

/// The largest credential the limits allow parses, so that its size test is of a result
/// that lists every value.
#[test]
fn a_credential_at_the_limits_parses() {
    let out = support::json(
        support::vcrd()
            .args(["inspect", "--now", support::NOW])
            .write_stdin(helpers::at_the_limits()),
        // An `https:` issuer and no `kid`: inspect fails, and parse does not.
        3,
    );
    assert_eq!(out["phases"]["parse"]["outcome"], "passed", "{out}");
}

#[cfg(test)]
fn stays_small_for_a_hostile_credential(format: &str) {
    let mut over = Vec::new();
    for (case, credential) in credentials() {
        // The settings that print the most: every value, and with it the list of reveals.
        let args = [
            "inspect",
            "--format",
            format,
            "--verbosity",
            "3",
            "--unsafe=2",
        ];
        let printed = output(&args, credential);
        println!("{case}, {format}: {printed} bytes");
        if printed > MAX_OUTPUT {
            over.push(format!("{case}: {printed} bytes"));
        }
    }
    assert!(over.is_empty(), "over {MAX_OUTPUT} bytes: {over:#?}");
}

/// The caller's own key set, checked strictly, when each problem is in the error's
/// message, and leniently, when each is a finding.
#[test]
fn every_format_stays_small_for_a_key_set_with_many_problems() {
    let mut over = Vec::new();
    for (case, path) in key_sets() {
        for checks in ["strict", "lenient"] {
            for format in ["json", "plain", "text"] {
                let args = [
                    "verify",
                    "--key-set",
                    &path,
                    "--key-set-checks",
                    checks,
                    "--format",
                    format,
                    "--verbosity",
                    "3",
                ];
                let printed = output(&args, helpers::signed());
                if printed > MAX_OUTPUT {
                    over.push(format!("{case}, {checks}, {format}: {printed} bytes"));
                }
            }
        }
    }
    assert!(over.is_empty(), "over {MAX_OUTPUT} bytes: {over:#?}");
}

/// In a `#[cfg(test)]` module so that the workspace's panic lints exempt it, as they do
/// test functions (docs/reviews/milestone-0.md, gap 1).
#[cfg(test)]
mod helpers {
    use std::fs;
    use std::path::PathBuf;

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use vcrd_core::Limits;

    use crate::support::{NOW, fixture, vcrd};

    /// The length of a parent's name, or of a value, long enough that a few hundred paths or
    /// table rows with it in them are megabytes.
    const LONG: usize = 9_800;

    /// How many names go under it: fewer than `Limits::max_values`, so that the credential is
    /// refused for the length of its paths, not for the number of its values.
    const NAMES: usize = 500;

    /// A compact JWS of this header and payload. Its signature is not one: inspect does
    /// not check it.
    fn jws(header: &str, payload: &str) -> Vec<u8> {
        let [header, payload] = [header, payload].map(|json| URL_SAFE_NO_PAD.encode(json));
        let credential = format!("{header}.{payload}.AAAA").into_bytes();
        let limit = Limits::default().max_input_bytes;
        assert!(credential.len() <= limit, "refused for its size alone");
        credential
    }

    /// `each` for 0 up to `count`, separated by commas.
    fn list(count: usize, each: impl Fn(usize) -> String) -> String {
        (0..count).map(each).collect::<Vec<_>>().join(",")
    }

    const HEADER: &str = r#"{"alg":"EdDSA"}"#;

    /// A credential's payload with these members beside the ones each needs.
    fn payload(members: &str) -> String {
        format!(
            r#"{{"@context":["https://www.w3.org/ns/credentials/v2"],"issuer":"https://issuer.example",{members}}}"#
        )
    }

    /// Each hostile credential, by what it is made to repeat.
    pub fn credentials() -> Vec<(&'static str, Vec<u8>)> {
        let ordinary = payload(r#""type":["VerifiableCredential"],"credentialSubject":{"a":1}"#);
        let long = "n".repeat(LONG);
        let distinct = list(NAMES, |n| format!(r#""{n}":0"#));
        let repeated = list(NAMES / 2, |n| format!(r#""{n}":0,"{n}":0"#));
        let many = |each: &str, count| list(count, |_| each.to_owned());
        vec![
            (
                "header names repeated under a long name",
                jws(
                    &format!(r#"{{"alg":"EdDSA","{long}":{{{repeated}}}}}"#),
                    &ordinary,
                ),
            ),
            (
                "header names under a long name",
                jws(
                    &format!(r#"{{"alg":"EdDSA","{long}":{{{distinct}}}}}"#),
                    &ordinary,
                ),
            ),
            (
                "claims under a long name",
                jws(
                    HEADER,
                    &payload(&format!(
                        r#""credentialSubject":{{"{long}":{{{distinct}}}}}"#
                    )),
                ),
            ),
            (
                "short header names, each repeated",
                jws(
                    &format!(
                        r#"{{"alg":"EdDSA",{}}}"#,
                        list(10_000, |n| format!(r#""{n}":0,"{n}":0"#))
                    ),
                    &ordinary,
                ),
            ),
            (
                "names in crit",
                jws(
                    &format!(
                        r#"{{"alg":"EdDSA","crit":[{}]}}"#,
                        list(20_000, |n| format!(r#""{n}""#))
                    ),
                    &ordinary,
                ),
            ),
            (
                "empty subjects",
                jws(
                    HEADER,
                    &payload(&format!(
                        r#""type":["VerifiableCredential"],"credentialSubject":[{}]"#,
                        many("{}", 60_000)
                    )),
                ),
            ),
            (
                "contexts that are neither URLs nor objects",
                jws(
                    HEADER,
                    &format!(r#"{{"@context":[{}]}}"#, many("[]", 60_000)),
                ),
            ),
            (
                "types",
                jws(
                    HEADER,
                    &payload(&format!(r#""type":[{}]"#, many(r#""T""#, 40_000))),
                ),
            ),
            (
                "as many values at as long paths as allowed",
                at_the_limits(),
            ),
            ("one long value among many", one_long_value()),
        ]
    }

    /// A credential vcrd parses, with one long value among many short ones in the header
    /// and in the claims: a table that pads each row to its widest cell repeats its length
    /// in every row.
    fn one_long_value() -> Vec<u8> {
        let value = "v".repeat(LONG);
        // Beside `alg` in the header, and a context, a type and the issuer in the payload.
        let short = |others: usize| {
            let count = Limits::default().max_values - others - 1;
            list(count, |n| format!(r#""{n}":0"#))
        };
        jws(
            &format!(r#"{{"alg":"EdDSA","long":"{value}",{}}}"#, short(1)),
            &payload(&format!(
                r#""type":["VerifiableCredential"],"credentialSubject":{{"long":"{value}",{}}}"#,
                short(3)
            )),
        )
    }

    /// A credential vcrd parses, with as many values as the limits allow in the header and
    /// in the payload, and all but a few of them at paths as long as the limits allow.
    pub fn at_the_limits() -> Vec<u8> {
        let limits = Limits::default();
        // Three digits, so that every path is as long: `.` and a name under the parent.
        assert!(limits.max_values < 1_000);
        let parent = "n".repeat(limits.max_path_bytes - ".000".len());
        let under = |others: usize| list(limits.max_values - others, |n| format!(r#""{n:03}":0"#));
        // In the payload beside them: a context, a type, the issuer and the subject's `id`.
        jws(
            &format!(r#"{{"alg":"EdDSA","{parent}":{{{}}}}}"#, under(1)),
            &payload(&format!(
                r#""type":["VerifiableCredential"],"credentialSubject":{{"id":"did:example:1"}},"{parent}":{{{}}}"#,
                under(4)
            )),
        )
    }

    /// A signed credential whose algorithm takes the key sets' keys.
    pub fn signed() -> Vec<u8> {
        fs::read(fixture("alg-hs256.jwt")).unwrap()
    }

    /// Each key set, by what it is made to repeat, written under `CARGO_TARGET_TMPDIR`.
    pub fn key_sets() -> Vec<(&'static str, String)> {
        [
            ("empty members", "{}"),
            ("members that hold one key", r#"{"kty":"oct","k":"AAA"}"#),
            (
                "members with private parameters",
                r#"{"kty":"oct","k":"AAA","d":""}"#,
            ),
        ]
        .into_iter()
        .map(|(case, member)| {
            // As many as fit, each with a comma, in the set's braces.
            let room = Limits::default().max_key_set_bytes - r#"{"keys":[]}"#.len();
            let members = list(room / (member.len() + 1), |_| member.to_owned());
            let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("output-size");
            fs::create_dir_all(&dir).unwrap();
            let path = dir.join(format!("{}.jwks.json", case.replace(' ', "-")));
            fs::write(&path, format!(r#"{{"keys":[{members}]}}"#)).unwrap();
            (case, path.to_str().unwrap().to_owned())
        })
        .collect()
    }

    /// How many bytes `vcrd` prints on standard output and standard error together, given
    /// the credential on standard input.
    pub fn output(args: &[&str], credential: Vec<u8>) -> usize {
        let output = vcrd()
            .args(args)
            .args(["--now", NOW])
            .write_stdin(credential)
            .output()
            .unwrap();
        assert!(!output.stdout.is_empty(), "{args:?}: nothing on stdout");
        output.stdout.len() + output.stderr.len()
    }
}
