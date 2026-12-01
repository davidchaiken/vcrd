//! The committed fixtures and curated examples, and the dev-only helper that signs
//! them (REQUIREMENTS §11). The helper is test code, so it never ships.
//!
//! Each file is generated deterministically from fixed seeds. One test fails when a
//! committed file differs from what the helper produces, and another when a fixture
//! is missing from fixtures/README.md. The third, ignored by default, rewrites them:
//!
//! ```text
//! cargo test -p vcrd-core --test fixtures -- --ignored regenerate
//! ```

use std::path::PathBuf;

/// fixtures/README.md is where a reader learns what each fixture exercises and what
/// vcrd must say about it.
#[test]
fn every_fixture_is_in_the_readme_table() {
    let readme = std::fs::read_to_string(generate::repo_root().join("fixtures/README.md"))
        .expect("fixtures/README.md");
    for (path, _) in generate::all() {
        if let Some(name) = path.strip_prefix("fixtures/") {
            assert!(
                readme.contains(&format!("| `{name}` |")),
                "{name} has no row in fixtures/README.md"
            );
        }
    }
}

#[test]
fn committed_files_match_the_generator() {
    for (path, generated) in generate::all() {
        let committed = std::fs::read(generate::repo_root().join(path))
            .unwrap_or_else(|e| panic!("{path}: {e}; run the regenerate test"));
        assert!(
            committed == generated,
            "{path} differs from the generator; run the regenerate test"
        );
    }
}

/// The weak-key and small-order fixtures carry signatures that a verifier without
/// those checks accepts, so that their tests exercise vcrd's checks rather than a
/// signature that fails for some other reason (ARCHITECTURE §8). ed25519-dalek's
/// `verify` checks [s]B = R + [k]A and nothing more; `verify_strict`, which vcrd
/// uses, also rejects a small-order R or public key.
#[test]
fn a_lax_verifier_accepts_the_weak_key_and_small_order_signatures() {
    use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};

    for name in ["weak-key.jwt", "small-order-r.jwt"] {
        let (public, signing_input, signature) = generate::issuer_key_and_signature(name);
        let key = VerifyingKey::from_bytes(&public).unwrap();
        let signature = Signature::from_bytes(&signature);
        assert!(key.verify(&signing_input, &signature).is_ok(), "{name}");
        assert!(
            key.verify_strict(&signing_input, &signature).is_err(),
            "{name}"
        );
    }
}

/// `key-curve-mismatch.jwt` declares ES384, and its signature is a correct ES256 one by
/// its P-256 issuer key: a verifier that takes the algorithm from the key accepts it, so
/// that its test exercises vcrd's binding of algorithm to curve, not a signature that
/// fails for some other reason (ARCHITECTURE §8).
#[test]
fn a_verifier_that_follows_the_key_accepts_the_curve_mismatch() {
    use p256::ecdsa::signature::Verifier as _;

    let path = generate::repo_root().join("fixtures/key-curve-mismatch.jwt");
    let token = std::fs::read_to_string(path).unwrap();
    let (signing_input, signature) = token.rsplit_once('.').unwrap();
    let generate::EcdsaKey::P256(key) =
        generate::EcdsaKey::new("ES256", &generate::ecdsa_issuer_label("ES256"))
    else {
        panic!("a P-256 key")
    };
    let signature = generate::b64_decode(signature);
    let signature = p256::ecdsa::Signature::from_slice(&signature).unwrap();
    assert!(
        key.verifying_key()
            .verify(signing_input.as_bytes(), &signature)
            .is_ok()
    );
}

#[test]
#[ignore = "rewrites the committed fixtures"]
fn regenerate() {
    for (path, generated) in generate::all() {
        let path: PathBuf = generate::repo_root().join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, generated).unwrap();
    }
}

/// In a `#[cfg(test)]` module so that the workspace's panic lints exempt it, as
/// they do test functions (docs/reviews/milestone-0.md, gap 1).
#[cfg(test)]
mod generate {
    use std::path::PathBuf;

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use curve25519_dalek::traits::Identity as _;
    use curve25519_dalek::{EdwardsPoint, Scalar};
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256, Sha512};

    pub fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..")
    }

    /// Every generated file, by path from the repository root. The negative
    /// fixtures under fixtures/ are named for the condition each exercises; the tests
    /// that use them assert its finding code, attribution and exit code.
    pub fn all() -> Vec<(&'static str, Vec<u8>)> {
        vec![
            ("examples/ed25519.jwt", ed25519_example()),
            ("fixtures/deep-nesting.jwt", deep_nesting()),
            ("fixtures/jws-json-flattened.json", jws_json_flattened()),
            ("fixtures/validity-reversed.jwt", validity_reversed()),
            ("fixtures/issuer-missing.jwt", issuer_missing()),
            ("fixtures/iss-mismatch.jwt", iss_mismatch()),
            ("fixtures/kid-missing.jwt", kid_missing()),
            ("fixtures/vcdm-1.1-encoding.jwt", vcdm_1_1_encoding()),
            ("fixtures/tampered-claim.jwt", tampered_claim()),
            ("fixtures/alg-none.jwt", alg_none()),
            ("fixtures/alg-ed448.jwt", alg_ed448()),
            ("fixtures/weak-key.jwt", weak_key()),
            ("fixtures/small-order-r.jwt", small_order_r()),
            ("fixtures/embedded-jwk.jwt", embedded_jwk()),
            ("fixtures/embedded-jwk-only.jwt", embedded_jwk_only()),
            (
                "fixtures/embedded-jwk-https-issuer.jwt",
                embedded_jwk_https_issuer(),
            ),
            (
                "fixtures/embedded-jwk-only-tampered.jwt",
                embedded_jwk_only_tampered(),
            ),
            ("fixtures/embedded-jwk-same.jwt", embedded_jwk_same()),
            (
                "fixtures/embedded-jwk-same-tampered.jwt",
                embedded_jwk_same_tampered(),
            ),
            (
                "fixtures/embedded-jwk-issuer-signed.jwt",
                embedded_jwk_issuer_signed(),
            ),
            (
                "fixtures/embedded-jwk-tampered.jwt",
                embedded_jwk_tampered(),
            ),
            ("fixtures/exp-past.jwt", exp_past()),
            ("fixtures/crit-unsupported.jwt", crit_unsupported()),
            ("fixtures/canary.jwt", canary()),
            ("fixtures/header-member-types.jwt", header_member_types()),
            ("fixtures/aud.jwt", aud()),
            ("fixtures/alg-ed25519.jwt", alg_ed25519()),
            ("fixtures/alg-es256.jwt", alg_ecdsa("ES256")),
            ("fixtures/alg-es384.jwt", alg_ecdsa("ES384")),
            ("fixtures/alg-es512.jwt", alg_ecdsa("ES512")),
            ("fixtures/key-curve-mismatch.jwt", key_curve_mismatch()),
            ("fixtures/alg-es256k.jwt", alg_es256k()),
            ("fixtures/did-key-secp256k1.jwt", did_key_secp256k1()),
        ]
    }

    /// A key for one of the ECDSA algorithms (RFC 7518 §3.4).
    pub enum EcdsaKey {
        P256(p256::ecdsa::SigningKey),
        P384(p384::ecdsa::SigningKey),
        P521(p521::ecdsa::SigningKey),
    }

    impl EcdsaKey {
        /// The algorithm's key, from a seed derived from a label: as many octets of its
        /// SHA-512 as the curve's scalars have, P-521's with two zero octets before them,
        /// so that each is less than the group order.
        pub fn new(algorithm: &str, label: &str) -> Self {
            let seed = Sha512::digest(label.as_bytes());
            match algorithm {
                "ES256" => {
                    EcdsaKey::P256(p256::ecdsa::SigningKey::from_slice(&seed[..32]).unwrap())
                }
                "ES384" => {
                    EcdsaKey::P384(p384::ecdsa::SigningKey::from_slice(&seed[..48]).unwrap())
                }
                "ES512" => {
                    let scalar = [&[0, 0][..], &seed[..]].concat();
                    EcdsaKey::P521(p521::ecdsa::SigningKey::from_slice(&scalar).unwrap())
                }
                other => panic!("{other} is not an ECDSA algorithm"),
            }
        }

        /// Its `did:key`: base58btc of the curve's multicodec prefix, as an unsigned
        /// varint, and the compressed SEC1 point (did:key v0.9 for P-256 and P-384, the
        /// multicodec registry for P-521).
        fn did_key(&self) -> String {
            let compressed = |point: &[u8]| point.to_vec();
            let (code, point) = match self {
                EcdsaKey::P256(key) => (
                    0x1200,
                    compressed(key.verifying_key().to_sec1_point(true).as_bytes()),
                ),
                EcdsaKey::P384(key) => (
                    0x1201,
                    compressed(key.verifying_key().to_sec1_point(true).as_bytes()),
                ),
                EcdsaKey::P521(key) => (
                    0x1202,
                    compressed(key.verifying_key().to_sec1_point(true).as_bytes()),
                ),
            };
            did_key_of_codec(code, &point)
        }

        /// R || S over `message` (RFC 7518 §3.4), with the curve's SHA-2 hash; RFC 6979's
        /// deterministic k makes it the same on every run.
        pub fn sign(&self, message: &[u8]) -> Vec<u8> {
            match self {
                EcdsaKey::P256(key) => {
                    let signature: p256::ecdsa::Signature = key.sign(message);
                    signature.to_bytes().to_vec()
                }
                EcdsaKey::P384(key) => {
                    let signature: p384::ecdsa::Signature = key.sign(message);
                    signature.to_bytes().to_vec()
                }
                EcdsaKey::P521(key) => {
                    let signature: p521::ecdsa::Signature = key.sign(message);
                    signature.to_bytes().to_vec()
                }
            }
        }

        /// A compact JWS (RFC 7515 §7.1) of this header and payload, signed by it.
        fn sign_jws(&self, header: &Value, payload: &Value) -> Vec<u8> {
            let signing_input = format!("{}.{}", b64_json(header), b64_json(payload));
            let signature = self.sign(signing_input.as_bytes());
            format!("{signing_input}.{}", b64(&signature)).into_bytes()
        }
    }

    /// `did:key` for a multicodec code and the key's bytes, as its codec encodes them.
    fn did_key_of_codec(code: u64, key: &[u8]) -> String {
        let mut buffer = unsigned_varint::encode::u64_buffer();
        let prefix = unsigned_varint::encode::u64(code, &mut buffer);
        format!(
            "did:key:z{}",
            bs58::encode([prefix, key].concat()).into_string()
        )
    }

    /// The label of the issuer key of `alg-es256.jwt`, `alg-es384.jwt` and `alg-es512.jwt`.
    pub fn ecdsa_issuer_label(algorithm: &str) -> String {
        format!("vcrd fixture: {algorithm} issuer")
    }

    /// The curated example's payload from a `did:key` issuer on the algorithm's curve,
    /// signed with that algorithm (RFC 7518 §3.4). Correctly signed. `alg-es512.jwt` is
    /// REQUIREMENTS §10's EUDI evidence point.
    fn alg_ecdsa(algorithm: &str) -> Vec<u8> {
        let key = EcdsaKey::new(algorithm, &ecdsa_issuer_label(algorithm));
        let (mut header, payload) = credential_parts(&key.did_key());
        header["alg"] = json!(algorithm);
        key.sign_jws(&header, &payload)
    }

    /// `alg` ES384, with `alg-es256.jwt`'s P-256 issuer key, and a correct ES256 signature
    /// by that key: a verifier that takes the algorithm from the key accepts it, where the
    /// algorithm is bound to its curve (ARCHITECTURE §8).
    fn key_curve_mismatch() -> Vec<u8> {
        let key = EcdsaKey::new("ES256", &ecdsa_issuer_label("ES256"));
        let (mut header, payload) = credential_parts(&key.did_key());
        header["alg"] = json!("ES384");
        key.sign_jws(&header, &payload)
    }

    /// The example declaring `alg: ES256K` (RFC 8812), which vcrd names and does not
    /// verify (ARCHITECTURE §10 [C4]), with 64 zero bytes where an ES256K signature
    /// would be. vcrd rejects the algorithm by name and never reads the signature.
    fn alg_es256k() -> Vec<u8> {
        let (_, mut header, payload) = example_parts();
        header["alg"] = json!("ES256K");
        [b64_json(&header), b64_json(&payload), b64(&[0; 64])]
            .join(".")
            .into_bytes()
    }

    /// secp256k1's generator G, compressed (SEC 2 v2.0 §2.4.1): a point on the curve, and
    /// no one's key in particular.
    const SECP256K1_G: [u8; 33] = [
        0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87,
        0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16,
        0xf8, 0x17, 0x98,
    ];

    /// An issuer whose `did:key` holds a secp256k1 key (`secp256k1-pub`, 0xe7), declaring
    /// ES256K as such a credential would: vcrd names both, and can use neither
    /// (ARCHITECTURE §10 [C4]). The signature, 64 zero bytes, is never read.
    fn did_key_secp256k1() -> Vec<u8> {
        let issuer = did_key_of_codec(0xe7, &SECP256K1_G);
        let (mut header, payload) = credential_parts(&issuer);
        header["alg"] = json!("ES256K");
        [b64_json(&header), b64_json(&payload), b64(&[0; 64])]
            .join(".")
            .into_bytes()
    }

    /// A committed fixture's issuer key, decoded from its `did:key`, with its signing
    /// input and signature.
    pub fn issuer_key_and_signature(name: &str) -> ([u8; 32], Vec<u8>, [u8; 64]) {
        let path = repo_root().join("fixtures").join(name);
        let token = String::from_utf8(std::fs::read(path).unwrap()).unwrap();
        let (signing_input, signature) = token.rsplit_once('.').unwrap();
        let payload = signing_input.split('.').nth(1).unwrap();
        let payload: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
        let issuer = payload["issuer"].as_str().unwrap();
        let encoded = issuer.strip_prefix("did:key:z").unwrap();
        let decoded = bs58::decode(encoded).into_vec().unwrap();
        let public = decoded.strip_prefix(&[0xed, 0x01][..]).unwrap();
        (
            public.try_into().unwrap(),
            signing_input.as_bytes().to_vec(),
            URL_SAFE_NO_PAD
                .decode(signature)
                .unwrap()
                .try_into()
                .unwrap(),
        )
    }

    /// A signing key from a seed derived from a label, so that each fixture's key is
    /// fixed and distinct.
    fn signing_key(label: &str) -> SigningKey {
        SigningKey::from_bytes(&Sha256::digest(label.as_bytes()).into())
    }

    /// `did:key` for an Ed25519 key: base58btc of the `ed25519-pub` multicodec
    /// prefix (0xed, as an unsigned varint) and the key.
    fn did_key(key: &SigningKey) -> String {
        did_key_of(key.verifying_key().as_bytes())
    }

    /// As [`did_key`], for any 32 bytes, including a point no signing key has.
    fn did_key_of(public: &[u8; 32]) -> String {
        let bytes = [&[0xed, 0x01][..], public].concat();
        format!("did:key:z{}", bs58::encode(bytes).into_string())
    }

    /// An Ed25519 public key as a JWK (RFC 8037 §2).
    fn jwk(key: &SigningKey) -> Value {
        json!({"kty": "OKP", "crv": "Ed25519", "x": b64(key.verifying_key().as_bytes())})
    }

    fn b64(bytes: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(bytes)
    }

    pub fn b64_decode(text: &str) -> Vec<u8> {
        URL_SAFE_NO_PAD.decode(text).unwrap()
    }

    fn b64_json(value: &Value) -> String {
        b64(&serde_json::to_vec(value).unwrap())
    }

    /// The encoded header and payload, and the signature over them (RFC 7515 §5.1).
    /// serde_json sorts object members, so the bytes are the same on every run.
    fn sign_parts(key: &SigningKey, header: &Value, payload: &Value) -> [String; 3] {
        let header = b64_json(header);
        let payload = b64_json(payload);
        let signature = key.sign(format!("{header}.{payload}").as_bytes());
        [header, payload, b64(&signature.to_bytes())]
    }

    /// A compact JWS (RFC 7515 §7.1).
    fn sign(key: &SigningKey, header: &Value, payload: &Value) -> Vec<u8> {
        sign_parts(key, header, payload).join(".").into_bytes()
    }

    /// As [`sign`], then with a claim changed: the degree's name. The signature is
    /// over the original payload, so the proof is incorrect under every key.
    fn sign_then_tamper(key: &SigningKey, header: &Value, payload: &Value) -> Vec<u8> {
        let [header, _, signature] = sign_parts(key, header, payload);
        let mut payload = payload.clone();
        payload["credentialSubject"]["degree"]["name"] = json!("Doctor of Philosophy");
        [header, b64_json(&payload), signature]
            .join(".")
            .into_bytes()
    }

    /// The curated example: a self-signed VC-JOSE-COSE credential whose issuer is a
    /// `did:key` (DEVELOPMENT-PLAN.md, milestone 1).
    fn ed25519_example() -> Vec<u8> {
        let (key, header, payload) = example_parts();
        sign(&key, &header, &payload)
    }

    /// Over the default depth limit of 32 (ARCHITECTURE §4) and under serde_json's
    /// own 128: the example with 40 objects nested in its subject, 42 levels in all.
    fn deep_nesting() -> Vec<u8> {
        let (key, header, mut payload) = example_parts();
        let mut nested = json!("deep");
        for _ in 0..40 {
            nested = json!({ "n": nested });
        }
        payload["credentialSubject"]["nested"] = nested;
        sign(&key, &header, &payload)
    }

    /// The example as a JWS in flattened JSON serialization (RFC 7515 §7.2.2), which
    /// vcrd recognizes and does not yet read (ARCHITECTURE §10 [F1]).
    fn jws_json_flattened() -> Vec<u8> {
        let (key, header, payload) = example_parts();
        let [protected, payload, signature] = sign_parts(&key, &header, &payload);
        let jws = json!({ "payload": payload, "protected": protected, "signature": signature });
        serde_json::to_vec(&jws).unwrap()
    }

    /// The example's validity bounds swapped: `validUntil` earlier than `validFrom`
    /// (VCDM 2.0 §4.9; ARCHITECTURE §10 [S3]). Correctly signed.
    fn validity_reversed() -> Vec<u8> {
        let (key, header, mut payload) = example_parts();
        payload["validFrom"] = json!("2031-01-01T00:00:00Z");
        payload["validUntil"] = json!("2026-01-01T00:00:00Z");
        sign(&key, &header, &payload)
    }

    /// The example with no `issuer` (VCDM 2.0 §4.7) and no `kid`: there is no identifier
    /// to derive a key from, and no key the credential carries, so verify is blocked.
    /// Correctly signed.
    fn issuer_missing() -> Vec<u8> {
        let (key, mut header, mut payload) = example_parts();
        payload.as_object_mut().unwrap().remove("issuer");
        // A `did:key` `kid` would be a key the credential carries about itself, and
        // verify would run (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-11-16).
        header.as_object_mut().unwrap().remove("kid");
        sign(&key, &header, &payload)
    }

    /// The example with an `iss` naming someone other than the issuer (VC-JOSE-COSE
    /// §4.1.2). Correctly signed by the issuer's key.
    fn iss_mismatch() -> Vec<u8> {
        let (key, header, mut payload) = example_parts();
        payload["iss"] = json!("did:example:someone-else");
        sign(&key, &header, &payload)
    }

    /// The example without `kid`, which VC-JOSE-COSE §4.1.1 requires when the issuer
    /// is a DID. Correctly signed.
    fn kid_missing() -> Vec<u8> {
        let (key, mut header, payload) = example_parts();
        header.as_object_mut().unwrap().remove("kid");
        sign(&key, &header, &payload)
    }

    /// The example's credential in VCDM 1.1's JWT encoding: inside a `vc` claim, with
    /// the issuer, identifier, subject and validity as `iss`, `jti`, `sub`, `nbf` and
    /// `exp`. vcrd does not read it yet (ARCHITECTURE §10 [F2]). The header is the
    /// example's, so that the encoding is the one condition.
    fn vcdm_1_1_encoding() -> Vec<u8> {
        let (key, header, example) = example_parts();
        let payload = json!({
            "iss": example["issuer"],
            "jti": example["id"],
            "sub": example["credentialSubject"]["id"],
            // 2026-01-01T00:00:00Z and 2031-01-01T00:00:00Z.
            "nbf": 1767225600,
            "exp": 1924992000,
            "vc": {
                "@context": [
                    "https://www.w3.org/2018/credentials/v1",
                    "https://www.w3.org/2018/credentials/examples/v1",
                ],
                "type": example["type"],
                "credentialSubject": {"degree": example["credentialSubject"]["degree"]},
            },
        });
        sign(&key, &header, &payload)
    }

    /// The example with a claim changed after signing: the degree's name. The
    /// signature is the example's, over the original payload.
    fn tampered_claim() -> Vec<u8> {
        let (key, header, payload) = example_parts();
        sign_then_tamper(&key, &header, &payload)
    }

    /// The example declaring `alg: none`, as an Unsecured JWS, whose signature is
    /// empty (RFC 7518 §3.6). vcrd always rejects it (ARCHITECTURE §8).
    fn alg_none() -> Vec<u8> {
        let (_, mut header, payload) = example_parts();
        header["alg"] = json!("none");
        format!("{}.{}.", b64_json(&header), b64_json(&payload)).into_bytes()
    }

    /// The example declaring `alg: Ed448` (RFC 9864), which no milestone plans to
    /// implement, with 114 zero bytes where an Ed448 signature would be. vcrd rejects
    /// the algorithm by name and never reads the signature.
    fn alg_ed448() -> Vec<u8> {
        let (_, mut header, payload) = example_parts();
        header["alg"] = json!("Ed448");
        [b64_json(&header), b64_json(&payload), b64(&[0; 114])]
            .join(".")
            .into_bytes()
    }

    /// The example declaring `alg: Ed25519`, the fully specified name RFC 9864
    /// registers for what `EdDSA` with an Ed25519 key names. Correctly signed.
    fn alg_ed25519() -> Vec<u8> {
        let (key, mut header, payload) = example_parts();
        header["alg"] = json!("Ed25519");
        sign(&key, &header, &payload)
    }

    /// An issuer whose `did:key` encodes the identity point, which has small order
    /// (ARCHITECTURE §8). Under that key [s]B = R + [k]A reduces to [s]B = R, so any
    /// R = [s]B verifies for every message in a verifier that does not reject weak
    /// keys; the signature is one such pair.
    fn weak_key() -> Vec<u8> {
        let issuer = did_key_of(&EdwardsPoint::identity().compress().0);
        let (header, payload) = credential_parts(&issuer);
        let s = Scalar::from_bytes_mod_order(Sha256::digest(b"vcrd fixture: weak-key s").into());
        let signature = [EdwardsPoint::mul_base(&s).compress().0, s.to_bytes()].concat();
        [b64_json(&header), b64_json(&payload), b64(&signature)]
            .join(".")
            .into_bytes()
    }

    /// The example's key, and a signature whose R is the identity point, which has
    /// small order. With s = k·a, where k = SHA-512(R ‖ A ‖ M) and a is the key's
    /// secret scalar, [s]B = R + [k]A holds, so a verifier that does not reject a
    /// small-order R accepts it (ARCHITECTURE §8).
    fn small_order_r() -> Vec<u8> {
        let (key, header, payload) = example_parts();
        let signing_input = format!("{}.{}", b64_json(&header), b64_json(&payload));
        let r = EdwardsPoint::identity().compress().0;
        let k = Sha512::new()
            .chain_update(r)
            .chain_update(key.verifying_key().as_bytes())
            .chain_update(&signing_input)
            .finalize();
        let s = Scalar::from_bytes_mod_order_wide(&k.into()) * key.to_scalar();
        let signature = [r, s.to_bytes()].concat();
        format!("{signing_input}.{}", b64(&signature)).into_bytes()
    }

    /// ARCHITECTURE §8's example of key substitution: the issuer is the example's
    /// `did:key`, but the header carries another key in `jwk`, and that key signed.
    fn embedded_jwk() -> Vec<u8> {
        let (substitute, header, payload) = embedded_jwk_parts();
        sign(&substitute, &header, &payload)
    }

    /// As `embedded-jwk.jwt`, with a claim changed after signing: the embedded key is
    /// not the issuer key, and neither gives a correct proof.
    fn embedded_jwk_tampered() -> Vec<u8> {
        let (substitute, header, payload) = embedded_jwk_parts();
        sign_then_tamper(&substitute, &header, &payload)
    }

    /// The issuer key signed, and the header's `jwk` carries another key: the
    /// embedded key is not the issuer key, and its proof is incorrect.
    fn embedded_jwk_issuer_signed() -> Vec<u8> {
        let (key, mut header, payload) = example_parts();
        header["jwk"] = jwk(&substitute_key());
        sign(&key, &header, &payload)
    }

    /// The issuer key in the header's `jwk`: the embedded key is the issuer key.
    /// Correctly signed.
    fn embedded_jwk_same() -> Vec<u8> {
        let (key, header, payload) = embedded_jwk_same_parts();
        sign(&key, &header, &payload)
    }

    /// As `embedded-jwk-same.jwt`, with a claim changed after signing: one key, and
    /// its proof is incorrect.
    fn embedded_jwk_same_tampered() -> Vec<u8> {
        let (key, header, payload) = embedded_jwk_same_parts();
        sign_then_tamper(&key, &header, &payload)
    }

    /// No issuer, and the signer's key in the header's `jwk`: the only key on offer
    /// is one the credential asserts about itself, which vcrd refuses without the
    /// caller's opt-in (REQUIREMENTS §10).
    fn embedded_jwk_only() -> Vec<u8> {
        let (key, header, payload) = embedded_jwk_only_parts();
        sign(&key, &header, &payload)
    }

    /// As `embedded-jwk-only.jwt`, with a claim changed after signing: the embedded
    /// key alone, and its proof is incorrect.
    fn embedded_jwk_only_tampered() -> Vec<u8> {
        let (key, header, payload) = embedded_jwk_only_parts();
        sign_then_tamper(&key, &header, &payload)
    }

    /// An issuer whose key vcrd cannot obtain, an `https:` URL, and the signer's key in
    /// the header's `jwk`, which `kid` names by its JWK Thumbprint URI (RFC 9278), as
    /// VC-JOSE-COSE §4.2 recommends. Without the caller's opt-in the embedded key is
    /// refused; with it, the embedded key decides, and the issuer key vcrd could not
    /// obtain is a warning (ARCHITECTURE §8).
    fn embedded_jwk_https_issuer() -> Vec<u8> {
        let (_, mut header, mut payload) = example_parts();
        let key = substitute_key();
        let thumbprint = b64(&Sha256::digest(serde_json::to_vec(&jwk(&key)).unwrap()));
        header["jwk"] = jwk(&key);
        header["kid"] = json!(format!(
            "urn:ietf:params:oauth:jwk-thumbprint:sha-256:{thumbprint}"
        ));
        payload["issuer"] = json!("https://issuer.example");
        sign(&key, &header, &payload)
    }

    /// A key that is not the issuer's, for the fixtures that embed one.
    fn substitute_key() -> SigningKey {
        signing_key("vcrd fixture: a key substituted for the issuer's")
    }

    /// The example's header and payload with another key in `jwk`, and that key.
    fn embedded_jwk_parts() -> (SigningKey, Value, Value) {
        let (_, mut header, payload) = example_parts();
        let substitute = substitute_key();
        header["jwk"] = jwk(&substitute);
        (substitute, header, payload)
    }

    /// The example's key, header and payload, with that key in `jwk`.
    fn embedded_jwk_same_parts() -> (SigningKey, Value, Value) {
        let (key, mut header, payload) = example_parts();
        header["jwk"] = jwk(&key);
        (key, header, payload)
    }

    /// As [`embedded_jwk_same_parts`], without an issuer.
    fn embedded_jwk_only_parts() -> (SigningKey, Value, Value) {
        let (key, header, mut payload) = embedded_jwk_same_parts();
        payload.as_object_mut().unwrap().remove("issuer");
        (key, header, payload)
    }

    /// The example with `exp` at 2026-06-01, before the tests' clock of 2026-10-01,
    /// while `validUntil` is 2031-01-01: the signature has expired and the credential
    /// has not (VC-JOSE-COSE §3.1.3; RFC 7519 §4.1.4; ARCHITECTURE §10 [S6]).
    fn exp_past() -> Vec<u8> {
        let (key, header, mut payload) = example_parts();
        payload["exp"] = json!(1780272000);
        sign(&key, &header, &payload)
    }

    /// A well-formed `crit` naming an extension vcrd does not implement (RFC 7515
    /// §4.1.11). The `urn:example` namespace is reserved for documentation
    /// (RFC 6963), so the extension has no implementation anywhere. Correctly signed.
    fn crit_unsupported() -> Vec<u8> {
        let (key, mut header, payload) = example_parts();
        header["crit"] = json!(["urn:example:unimplemented"]);
        header["urn:example:unimplemented"] = json!(true);
        sign(&key, &header, &payload)
    }

    /// Every Header Parameter RFC 7515 §4.1 gives a type, other than `jwk` and `crit`,
    /// set to a number. Each is the wrong type rather than absent, and `alg` names no
    /// algorithm, so the signature is never checked.
    fn header_member_types() -> Vec<u8> {
        let (key, mut header, payload) = example_parts();
        for member in [
            "alg", "jku", "kid", "x5u", "x5c", "x5t", "x5t#S256", "typ", "cty",
        ] {
            header[member] = json!(1);
        }
        sign(&key, &header, &payload)
    }

    /// The example with an audience (RFC 7519 §4.1.3), which vcrd cannot check without
    /// being told whom it verifies for. Correctly signed.
    fn aud() -> Vec<u8> {
        let (key, header, mut payload) = example_parts();
        payload["aud"] = json!("https://verifier.example");
        sign(&key, &header, &payload)
    }

    /// For the redaction tests (ARCHITECTURE §7): every claim leaf holds a distinct
    /// canary string, `CANARY-C1` to `CANARY-C6`, and the header's `jwk`, the issuer's
    /// own key, carries a private member holding `CANARY-S1`. Correctly signed.
    fn canary() -> Vec<u8> {
        let (key, mut header, mut payload) = example_parts();
        payload["id"] = json!("urn:example:CANARY-C1");
        payload["credentialSubject"] = json!({
            "id": "did:example:CANARY-C2",
            "degree": {"type": "CANARY-C3", "name": "CANARY-C4"},
            "alsoKnownAs": ["CANARY-C5", "CANARY-C6"],
        });
        header["jwk"] = jwk(&key);
        header["jwk"]["d"] = json!("CANARY-S1");
        sign(&key, &header, &payload)
    }

    /// The curated example's key, header and payload.
    fn example_parts() -> (SigningKey, Value, Value) {
        let key = signing_key("vcrd curated example: Ed25519 issuer");
        let (header, payload) = credential_parts(&did_key(&key));
        (key, header, payload)
    }

    /// The curated example's header and payload, for an issuer that is a `did:key`.
    fn credential_parts(issuer: &str) -> (Value, Value) {
        let fragment = issuer.strip_prefix("did:key:").unwrap();
        let header = json!({
            "alg": "EdDSA",
            "cty": "vc",
            "kid": format!("{issuer}#{fragment}"),
            "typ": "vc+jwt",
        });
        let payload = json!({
            "@context": [
                "https://www.w3.org/ns/credentials/v2",
                "https://www.w3.org/ns/credentials/examples/v2",
            ],
            "id": "urn:uuid:0d4a1f3e-6c2b-4e8a-9b1d-2f7c5a3e8b90",
            "type": ["VerifiableCredential", "ExampleDegreeCredential"],
            "issuer": issuer,
            "validFrom": "2026-01-01T00:00:00Z",
            "validUntil": "2031-01-01T00:00:00Z",
            "credentialSubject": {
                "id": "did:example:alice",
                "degree": {
                    "type": "ExampleBachelorDegree",
                    "name": "Bachelor of Science",
                },
            },
        });
        (header, payload)
    }
}
