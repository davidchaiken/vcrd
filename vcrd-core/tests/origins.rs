//! Where the input and the caller's key set came from, and what the result says of the
//! set (DEVELOPMENT-PLAN.md, milestone 3, decided 2026-12-13). The access mode supplies
//! each origin, and core passes it through `Report` unchanged.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::json;
use time::macros::datetime;
use vcrd_core::{
    Context, FixedClock, KeySet, KeySetChecks, KeySetSummary, Limits, Origin, Registry, inspect,
    verify,
};

use support::{issuer_jwk, signed};

#[cfg(test)]
mod support;

fn file(path: &str) -> Origin {
    Origin {
        source: "file".to_owned(),
        path: Some(path.to_owned()),
    }
}

fn context() -> vcrd_core::ContextBuilder {
    Context::builder(FixedClock(datetime!(2026-10-01 0:00 UTC)))
}

/// The input's origin is passed through unchanged, under inspect and verify, whether or
/// not the input parses; without one, the result has none.
#[test]
fn the_inputs_origin_is_passed_through() {
    let registry = Registry::builtin();
    let stdin = Origin {
        source: "stdin".to_owned(),
        path: None,
    };
    let inputs = [signed(|_, _| {}), b"not a credential".to_vec()];
    for origin in [file("../credentials/a.jwt"), stdin] {
        let ctx = context().input_origin(origin.clone()).build();
        for bytes in &inputs {
            assert_eq!(
                inspect(bytes, &ctx, &registry).input.origin.as_ref(),
                Some(&origin)
            );
            assert_eq!(
                verify(bytes, &ctx, &registry).input.origin.as_ref(),
                Some(&origin)
            );
        }
    }
    let ctx = context().build();
    assert_eq!(verify(&inputs[0], &ctx, &registry).input.origin, None);
}

/// Verify reports the caller's key set: its origin, its length in bytes, every JWK in
/// its `keys`, those ignored (RFC 7517 §5) or set aside as weak included, and how it was
/// checked.
#[test]
fn verify_reports_the_key_set() {
    // The Ed25519 identity point (y = 1), which has small order: a weak key.
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let weak = json!({"kty": "OKP", "crv": "Ed25519", "x": URL_SAFE_NO_PAD.encode(identity)});
    let unknown = json!({"kty": "unknown"});
    let text = json!({"keys": [issuer_jwk(), unknown, weak]}).to_string();
    let key_set = KeySet::parse(text.as_bytes(), &Limits::default(), KeySetChecks::Lenient)
        .unwrap()
        .with_origin(file("keys/issuer.jwks.json"));
    let ctx = context().key_set(key_set).build();
    let report = verify(&signed(|_, _| {}), &ctx, &Registry::builtin());
    assert_eq!(
        report.key_set,
        Some(KeySetSummary {
            origin: Some(file("keys/issuer.jwks.json")),
            bytes: text.len(),
            members: 3,
            checks: KeySetChecks::Lenient,
        })
    );
}

/// Inspect does not consult the key set, so its result has none; nor has verify's
/// without one. A set the access mode gives no origin is reported without one.
#[test]
fn the_key_set_is_reported_by_verify_only() {
    let registry = Registry::builtin();
    let bytes = signed(|_, _| {});
    let text = json!({"keys": [issuer_jwk()]}).to_string();
    let read = || KeySet::parse(text.as_bytes(), &Limits::default(), KeySetChecks::Strict);
    let ctx = context().key_set(read().unwrap()).build();
    assert_eq!(inspect(&bytes, &ctx, &registry).key_set, None);
    assert_eq!(
        verify(&bytes, &ctx, &registry).key_set,
        Some(KeySetSummary {
            origin: None,
            bytes: text.len(),
            members: 1,
            checks: KeySetChecks::Strict,
        })
    );
    assert_eq!(verify(&bytes, &context().build(), &registry).key_set, None);
}
