//! The parse phase: limits before the work they bound, strict segments, and what a
//! failed parse still reports (ARCHITECTURE §3, §4).

use vcrd_core::{
    Attribution, DeclaredAlgorithm, FindingDetail, FormatDetail, JwsJsonSyntax, JwsSegment, Limits,
    PhaseOutcome, Registry, Report, Severity, inspect,
};

use support::{at, b64, example, with_payload};

#[cfg(test)]
mod support {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use time::macros::datetime;
    use vcrd_core::{Context, FixedClock, Limits, Registry, Report, inspect};

    pub fn example() -> Vec<u8> {
        std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../examples/ed25519.jwt"
        ))
        .unwrap()
    }

    pub fn b64(s: &str) -> String {
        URL_SAFE_NO_PAD.encode(s)
    }

    /// The example's header, with this payload and the example's signature.
    pub fn with_payload(payload: &str) -> Vec<u8> {
        let example = String::from_utf8(example()).unwrap();
        let [header, _, signature] = example.split('.').collect::<Vec<_>>()[..] else {
            panic!("three segments")
        };
        format!("{header}.{}.{signature}", b64(payload)).into_bytes()
    }

    pub fn at(limits: Limits, bytes: &[u8]) -> Report {
        let ctx = Context::builder(FixedClock(datetime!(2026-10-01 0:00 UTC)))
            .limits(limits)
            .build();
        inspect(bytes, &ctx, &Registry::builtin())
    }
}

fn parse_findings(report: &Report) -> Vec<(&'static str, Attribution, Severity)> {
    report
        .parse
        .findings()
        .iter()
        .map(|f| (f.code, f.attribution, f.severity))
        .collect()
}

#[test]
fn reports_the_payload_depth() {
    let report = at(Limits::default(), &example());
    // The example's payload: object, credentialSubject, degree.
    assert_eq!(report.input.depth, Some(3));
}

/// A file that ends with a newline parses, and the result says what was ignored.
#[test]
fn accepts_trailing_whitespace_and_reports_it() {
    let mut bytes = example();
    bytes.extend_from_slice(b"\r\n \t");
    let report = at(Limits::default(), &bytes);
    assert!(
        matches!(report.parse, PhaseOutcome::Passed { .. }),
        "{report:?}"
    );
    assert_eq!(
        parse_findings(&report),
        [(
            "parse.trailing_whitespace",
            Attribution::Input,
            Severity::Info
        )]
    );
    assert!(matches!(
        report.parse.findings()[0].detail,
        FindingDetail::TrailingWhitespace { bytes: 4 }
    ));
}

#[test]
fn leading_whitespace_is_not_a_jws() {
    let mut bytes = b"\n".to_vec();
    bytes.extend(example());
    let report = at(Limits::default(), &bytes);
    assert_eq!(
        parse_findings(&report),
        [(
            "parse.no_format_matched",
            Attribution::Input,
            Severity::Error
        )]
    );
}

/// Checked before anything else, and attributed to the caller's policy.
#[test]
fn input_over_the_size_limit() {
    let bytes = example();
    let limits = Limits {
        max_input_bytes: bytes.len() - 1,
        ..Limits::default()
    };
    let report = at(limits, &bytes);
    assert_eq!(
        parse_findings(&report),
        [(
            "parse.input_too_large",
            Attribution::Policy,
            Severity::Error
        )]
    );
    assert!(matches!(
        report.parse.findings()[0].detail,
        FindingDetail::InputTooLarge { found, .. } if found == bytes.len()
    ));
    assert_eq!(report.input.format, None, "not detected");
    // One byte under the limit is accepted.
    let limits = Limits {
        max_input_bytes: bytes.len(),
        ..Limits::default()
    };
    assert!(matches!(
        at(limits, &bytes).parse,
        PhaseOutcome::Passed { .. }
    ));
}

#[test]
fn payload_over_the_depth_limit() {
    let report = at(
        Limits {
            max_depth: 2,
            ..Limits::default()
        },
        &example(),
    );
    assert_eq!(
        parse_findings(&report),
        [(
            "parse.nesting_too_deep",
            Attribution::Policy,
            Severity::Error
        )]
    );
    assert!(matches!(
        report.parse.findings()[0].detail,
        FindingDetail::NestingTooDeep {
            segment: Some(JwsSegment::Payload),
            limit: 2,
            found: 3
        }
    ));
    assert_eq!(report.input.depth, Some(3));
}

/// The limit on values is for the header and the payload each, and counts an empty array
/// or object as a value. At the limit both parse. Over it, the finding says which segment
/// and how many values it has, and the result has nothing of that segment, whose values are
/// counted before its JSON is parsed.
#[test]
fn more_values_than_the_limit() {
    let limits = |max_values| Limits {
        max_values,
        ..Limits::default()
    };
    // Four values each: two scalars, an empty object and an empty array.
    let four = r#"{"a": 1, "b": {}, "c": [[], {"d": 2}]}"#;
    let bytes = format!("{}.{}.AAAA", b64(four), b64(four)).into_bytes();
    assert_eq!(parse_findings(&at(limits(4), &bytes)), []);

    let report = at(limits(3), &bytes);
    let over = (
        "parse.too_many_values",
        Attribution::Policy,
        Severity::Error,
    );
    assert_eq!(parse_findings(&report), [over, over]);
    for (finding, which) in report
        .parse
        .findings()
        .iter()
        .zip([JwsSegment::Header, JwsSegment::Payload])
    {
        assert!(
            matches!(
                finding.detail,
                FindingDetail::TooManyValues { segment, limit: 3, found: 4 } if segment == which
            ),
            "{finding:?}"
        );
    }
    let kept = |report: &Report| {
        let output = report.parse.output().unwrap();
        (output.header.is_some(), output.document.is_some())
    };
    assert_eq!(kept(&report), (false, false));

    // A segment over the limit does not hide the other.
    let bytes = format!("{}.{}.AAAA", b64(four), b64(r#"{"a": 1}"#)).into_bytes();
    let report = at(limits(3), &bytes);
    assert_eq!(parse_findings(&report), [over]);
    assert_eq!(kept(&report), (false, true));

    // Text that is not JSON is refused for its count alone, as no parser sees it.
    let bytes = format!(
        "{}.{}.AAAA",
        b64(r#"{"a": 1}"#),
        b64(r#"{"a": [1, 2, 3, 4"#)
    );
    let report = at(limits(3), bytes.as_bytes());
    assert_eq!(parse_findings(&report), [over]);
}

/// The scan that measures a segment's depth counts its values, so a segment over both limits
/// is reported for both.
#[test]
fn a_segment_over_the_depth_and_the_value_limit() {
    let limits = Limits {
        max_depth: 1,
        max_values: 1,
        ..Limits::default()
    };
    let bytes = format!("{}.{}.AAAA", b64(r#"{"a": 1}"#), b64(r#"{"a": [1, 2]}"#));
    let codes: Vec<_> = parse_findings(&at(limits, bytes.as_bytes()))
        .into_iter()
        .map(|(code, ..)| code)
        .collect();
    assert_eq!(codes, ["parse.nesting_too_deep", "parse.too_many_values"]);
}

/// The limit on a path's length, in bytes as the result writes it, for the header and the
/// payload each. Over it, the finding has the longest path's length, and the result leaves
/// out the values at paths that long and keeps the others.
#[test]
fn a_path_longer_than_the_limit() {
    let limits = |max_path_bytes| Limits {
        max_path_bytes,
        ..Limits::default()
    };
    // The longest path is `["é"].b[0]`: eleven bytes, `é` being two.
    let longest = r#"["é"].b[0]"#.len();
    let json = r#"{"a": 1, "é": {"b": [2]}, "c": 3}"#;
    let bytes = format!("{}.{}.AAAA", b64(json), b64(json)).into_bytes();
    assert_eq!(parse_findings(&at(limits(longest), &bytes)), []);

    let report = at(limits(longest - 1), &bytes);
    let over = ("parse.path_too_long", Attribution::Policy, Severity::Error);
    assert_eq!(parse_findings(&report), [over, over]);
    for (finding, which) in report
        .parse
        .findings()
        .iter()
        .zip([JwsSegment::Header, JwsSegment::Payload])
    {
        assert!(
            matches!(
                finding.detail,
                FindingDetail::PathTooLong { segment, found, .. }
                    if segment == which && found == longest
            ),
            "{finding:?}"
        );
    }
    let output = report.parse.output().unwrap();
    let leaves = &output.document.as_ref().unwrap().leaves;
    let paths: Vec<&str> = leaves.iter().map(|l| l.path.as_str()).collect();
    assert_eq!(paths, ["a", "c"]);
    let ctx = vcrd_core::Context::builder(vcrd_core::FixedClock(time::OffsetDateTime::UNIX_EPOCH))
        .build();
    let header = vcrd_core::render(output, &ctx).header.unwrap();
    let shown = format!("{header:?}");
    assert!(shown.contains(r#"path: "c""#), "{shown}");
    assert!(!shown.contains("b[0]"), "{shown}");
}

#[test]
fn two_segments_is_not_a_compact_jws() {
    let report = at(
        Limits::default(),
        format!("{}.{}", b64("{}"), b64("{}")).as_bytes(),
    );
    assert!(matches!(
        report.parse.findings()[0].detail,
        FindingDetail::NotCompactJws { segments: 2 }
    ));
}

/// A bad payload does not hide the header, and every bad segment is reported.
#[test]
fn reports_every_bad_segment_and_keeps_the_good_ones() {
    let report = at(Limits::default(), &with_payload("not json"));
    assert_eq!(
        parse_findings(&report),
        [("parse.json_invalid", Attribution::Input, Severity::Error)]
    );
    let Some(FormatDetail::VcJose(detail)) = &report.parse.output().unwrap().detail else {
        panic!("{report:?}")
    };
    assert_eq!(
        detail.header.as_ref().unwrap().alg,
        Some(DeclaredAlgorithm::Name("EdDSA".to_owned()))
    );
    assert!(detail.payload.is_none());

    let bytes = format!("{}.{}.{}", b64("[1]"), b64("\"s\""), "a=");
    let codes: Vec<_> = at(Limits::default(), bytes.as_bytes())
        .parse
        .findings()
        .iter()
        .map(|f| f.code)
        .collect();
    assert_eq!(
        codes,
        [
            "parse.json_not_object",
            "parse.json_not_object",
            "parse.base64url_invalid"
        ]
    );
}

/// Recognized and named rather than "no format matched" (VC-JOSE-COSE §3.1.1;
/// ARCHITECTURE §10 [F1]).
#[test]
fn jws_json_serialization_is_named_and_attributed_to_vcrd() {
    for (bytes, syntax) in [
        (
            r#"{"payload": "e30", "protected": "e30", "signature": "AA"}"#,
            JwsJsonSyntax::Flattened,
        ),
        (
            r#" {"payload": "e30", "signatures": [{"protected": "e30", "signature": "AA"}]}"#,
            JwsJsonSyntax::General,
        ),
    ] {
        let report = at(Limits::default(), bytes.as_bytes());
        assert_eq!(
            parse_findings(&report),
            [(
                "parse.jws_json_serialization",
                Attribution::Vcrd,
                Severity::Error
            )]
        );
        assert!(matches!(
            report.parse.findings()[0].detail,
            FindingDetail::JwsJsonSerialization { syntax: s } if s == syntax
        ));
    }
}

#[test]
fn json_that_merely_mentions_payload_and_signature_is_not_a_jws() {
    let report = at(
        Limits::default(),
        br#"{"credentialSubject": {"payload": 1, "signature": 2}}"#,
    );
    assert_eq!(
        parse_findings(&report),
        [("parse.json_not_jws", Attribution::Input, Severity::Error)]
    );
}

/// VCDM 2.0 §1.3 and §4.12: a JSON credential secured by an embedded proof, as Data
/// Integrity secures one, is in a format vcrd reads from milestone 5; one with no proof
/// is secured by nothing. Neither is "no format matched".
#[test]
fn a_json_credential_is_named_by_whether_it_has_a_proof() {
    let mut credential = serde_json::json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiableCredential"],
        "issuer": "did:example:issuer",
        "credentialSubject": {"name": "a name"},
    });
    let report = at(Limits::default(), credential.to_string().as_bytes());
    assert_eq!(
        parse_findings(&report),
        [("parse.not_secured", Attribution::Input, Severity::Error)]
    );
    credential["proof"] =
        serde_json::json!({"type": "DataIntegrityProof", "cryptosuite": "eddsa-rdfc-2022"});
    let report = at(Limits::default(), credential.to_string().as_bytes());
    assert_eq!(
        parse_findings(&report),
        [(
            "parse.data_integrity_unsupported",
            Attribution::Vcrd,
            Severity::Error
        )]
    );
    // A JSON object that is not a credential is still matched by no format.
    let report = at(Limits::default(), br#"{"id": "https://example.com/a.b"}"#);
    assert_eq!(
        parse_findings(&report),
        [(
            "parse.no_format_matched",
            Attribution::Input,
            Severity::Error
        )]
    );
}

/// Minified JSON has no spaces, and its URLs have dots, but a compact JWS never
/// starts with `{`: a JSON credential is not mistaken for one, and is named as one.
#[test]
fn minified_json_is_not_taken_for_a_compact_jws() {
    let report = at(
        Limits::default(),
        br#"{"@context":["https://www.w3.org/ns/credentials/v2"],"type":"VerifiableCredential"}"#,
    );
    assert_eq!(
        parse_findings(&report),
        [("parse.not_secured", Attribution::Input, Severity::Error)]
    );
}

#[test]
fn a_parse_failure_blocks_inspect() {
    let report = inspect(
        b"not a credential",
        &vcrd_core::Context::builder(vcrd_core::FixedClock(time::OffsetDateTime::UNIX_EPOCH))
            .build(),
        &Registry::builtin(),
    );
    let PhaseOutcome::NotReached(blocked) = &report.inspect else {
        panic!("{report:?}")
    };
    assert_eq!(blocked.by, vcrd_core::Phase::Parse);
}
