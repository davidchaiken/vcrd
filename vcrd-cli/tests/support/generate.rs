//! The inputs vcrd-cli's tests sign: a credential, and a key set when there is a
//! caller-supplied key, for each row of ARCHITECTURE §8's key and proof table, built at
//! run time; and the committed examples of key sets in fixtures/ (DEVELOPMENT-PLAN.md,
//! milestone 2, decided 2026-11-18 and 2026-11-25). Signing is test code only: vcrd
//! itself only verifies.
//!
//! vcrd-core's tests/fixtures.rs generates the other committed inputs. The curated
//! example's header, payload and key derivation are repeated here, and
//! tests/key_set_examples.rs checks that `fixtures/caller-key-unlike-issuer.jwt` carries
//! the curated example's header and payload, so that the two cannot drift apart.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

/// The issuer of a credential whose issuer key vcrd cannot obtain.
pub const HTTPS_ISSUER: &str = "https://issuer.example";

/// The committed examples of key sets in fixtures/, by name: each a credential,
/// `NAME.jwt`, and the key set to verify it with, `NAME.jwks.json`.
pub const KEY_SET_EXAMPLES: [&str; 9] = [
    "caller-key-unlike-issuer",
    "key-set-kid",
    "key-set-kid-not-header-kid",
    "different-keys-correct",
    "alg-rs256",
    "alg-hs256",
    "alg-hs384",
    "alg-hs512",
    "weak-key-hs256",
];

/// The credential and key set of a committed example, by name.
pub fn key_set_example(name: &str) -> (Vec<u8>, Vec<u8>) {
    match name {
        "caller-key-unlike-issuer" => caller_key_unlike_issuer(),
        "key-set-kid" => key_set_kid(),
        "key-set-kid-not-header-kid" => key_set_kid_not_header_kid(),
        "different-keys-correct" => different_keys_correct(),
        "alg-rs256" => alg_rs256(),
        "alg-hs256" => alg_hmac("HS256"),
        "alg-hs384" => alg_hmac("HS384"),
        "alg-hs512" => alg_hmac("HS512"),
        "weak-key-hs256" => weak_key_hs256(),
        other => panic!("no key set example named {other}"),
    }
}

/// One row of the key and proof table, as inputs: each kind of key as the distinct key
/// it is, by index, when the row has it, and the distinct key that signs, or none of
/// them.
pub struct TableRow {
    pub embedded: Option<usize>,
    pub issuer: Option<usize>,
    pub caller: Option<usize>,
    pub signer: Option<usize>,
}

/// A row's credential, and its key set when the row has a caller-supplied key
/// (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-11-18 and 2026-11-25). The issuer is
/// the issuer key's `did:key`, with the DID URL as `kid`, or else an `https:` URL, with
/// `iss` equal to it and no `kid`, so that the header names no key. The embedded key is
/// the header's `jwk`; the caller-supplied key, a key set's one member, without `kid`.
/// When no key of the row signs, a fourth key does.
pub fn table_inputs(row: &TableRow) -> (Vec<u8>, Option<Vec<u8>>) {
    let key = |i: usize| signing_key(&format!("vcrd key and proof table: key {i}"));
    let signer = row.signer.map_or_else(
        || signing_key("vcrd key and proof table: a key that is none of the row's"),
        key,
    );
    let (mut header, payload) = match row.issuer {
        Some(i) => {
            let did = did_key(&key(i));
            (did_key_header(&did), payload(&did))
        }
        None => {
            let mut payload = payload(HTTPS_ISSUER);
            payload["iss"] = json!(HTTPS_ISSUER);
            (header(), payload)
        }
    };
    if let Some(e) = row.embedded {
        header["jwk"] = jwk(&key(e));
    }
    let credential = sign(&signer, &header, &payload);
    (credential, row.caller.map(|c| key_set(&[jwk(&key(c))])))
}

/// The curated example's header and payload, signed by another key, the one
/// fixtures/embedded-jwk.jwt embeds; the key set holds that key, in a member without
/// `kid`. The caller-supplied key is not the issuer key, and its proof is correct.
fn caller_key_unlike_issuer() -> (Vec<u8>, Vec<u8>) {
    let did = did_key(&curated_example_key());
    let signer = substitute_key();
    let credential = sign(&signer, &did_key_header(&did), &payload(&did));
    (credential, key_set(&[jwk(&signer)]))
}

/// How many members the key set of `key-set-kid` has, and which of them signed: not the
/// first or the last, so that neither explains which is chosen.
const KEY_SET_KID_MEMBERS: usize = 3;
pub const KEY_SET_KID_SIGNER: usize = 1;

/// An `https:` issuer, whose key vcrd cannot obtain, and a key set of several members,
/// each with its key's JWK Thumbprint URI (RFC 9278) as `kid`, as VC-JOSE-COSE §4.2
/// recommends. One member's key signed, and the header's `kid` names it.
fn key_set_kid() -> (Vec<u8>, Vec<u8>) {
    let keys: Vec<SigningKey> = (0..KEY_SET_KID_MEMBERS)
        .map(|n| signing_key(&format!("vcrd fixture: key set member {n}")))
        .collect();
    let signer = &keys[KEY_SET_KID_SIGNER];
    let mut header = header();
    header["kid"] = json!(thumbprint_uri(signer));
    let credential = sign(signer, &header, &payload(HTTPS_ISSUER));
    let members: Vec<Value> = keys
        .iter()
        .map(|key| {
            let mut member = jwk(key);
            member["kid"] = json!(thumbprint_uri(key));
            member
        })
        .collect();
    (credential, key_set(&members))
}

/// An `https:` issuer, and a key set of one member, holding the signer's key, whose `kid`
/// is the key's bare JWK Thumbprint (RFC 7638), while the header's is its Thumbprint URI
/// (RFC 9278): one key, named two ways. vcrd compares a member's `kid` as written, so
/// `--key-set-checks strict` makes the member ineligible, and `lenient` lets it decide,
/// with a warning (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-11-24).
fn key_set_kid_not_header_kid() -> (Vec<u8>, Vec<u8>) {
    let signer = signing_key("vcrd fixture: a key whose member kid is not the header's");
    let mut header = header();
    header["kid"] = json!(thumbprint_uri(&signer));
    let credential = sign(&signer, &header, &payload(HTTPS_ISSUER));
    let mut member = jwk(&signer);
    member["kid"] = json!(thumbprint(&signer));
    (credential, key_set(&[member]))
}

/// An `https:` issuer, an ES256 signature, and a key set of two members without `kid`,
/// holding two different P-256 keys that both verify it: the signer's, and the key ECDSA
/// public-key recovery gives from the signature for the point −R, whose x is R's (SEC 1
/// v2.0 §4.1.6). That key depends on the signature, which covers the header and payload,
/// so it can only come from outside the credential. Both members are eligible, and two
/// different keys with correct proofs prevent success, whatever the opt-ins
/// (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-11-24 and 2026-11-30).
fn different_keys_correct() -> (Vec<u8>, Vec<u8>) {
    use p256::ecdsa::{RecoveryId, SigningKey, VerifyingKey};
    let seed = Sha256::digest(b"vcrd fixture: two different keys, one ES256 signature");
    let signer = SigningKey::from_slice(&seed).unwrap();
    let mut header = header();
    header["alg"] = json!("ES256");
    // With `iss`, and no `kid`, as the table's inputs for an `https:` issuer have them
    // (VC-JOSE-COSE §4.2).
    let mut payload = payload(HTTPS_ISSUER);
    payload["iss"] = json!(HTTPS_ISSUER);
    let signing_input = format!(
        "{}.{}",
        b64(&serde_json::to_vec(&header).unwrap()),
        b64(&serde_json::to_vec(&payload).unwrap())
    );
    let (signature, recovery) = signer.sign_recoverable(signing_input.as_bytes());
    let other_r = RecoveryId::new(!recovery.is_y_odd(), recovery.is_x_reduced());
    let twin =
        VerifyingKey::recover_from_msg(signing_input.as_bytes(), &signature, other_r).unwrap();
    assert_ne!(
        &twin,
        signer.verifying_key(),
        "recovery gave the signer's key"
    );
    let credential = format!("{signing_input}.{}", b64(&signature.to_bytes())).into_bytes();
    let ec_jwk = |key: &VerifyingKey| {
        let point = key.to_sec1_point(false);
        let coordinates = &point.as_bytes()[1..];
        let (x, y) = coordinates.split_at(coordinates.len() / 2);
        json!({"kty": "EC", "crv": "P-256", "x": b64(x), "y": b64(y)})
    };
    (
        credential,
        key_set(&[ec_jwk(signer.verifying_key()), ec_jwk(&twin)]),
    )
}

/// RFC 7520 §3.4's RSA key, Figure 4: its modulus, private exponent and primes, as the
/// RFC prints them, a line to a string. Its exponent is 65537. vcrd-core's generator
/// signs the other RS and PS fixtures with it.
const RFC7520_N: &str = concat!(
    "n4EPtAOCc9AlkeQHPzHStgAbgs7bTZLwUBZdR8_KuKPEHLd4rHVTeT",
    "-O-XV2jRojdNhxJWTDvNd7nqQ0VEiZQHz_AJmSCpMaJMRBSFKrKb2wqV",
    "wGU_NsYOYL-QtiWN2lbzcEe6XC0dApr5ydQLrHqkHHig3RBordaZ6Aj-",
    "oBHqFEHYpPe7Tpe-OfVfHd1E6cS6M1FZcD1NNLYD5lFHpPI9bTwJlsde",
    "3uhGqC0ZCuEHg8lhzwOHrtIQbS0FVbb9k3-tVTU4fg_3L_vniUFAKwuC",
    "LqKnS2BYwdq_mzSnbLY7h_qixoR7jig3__kRhuaxwUkRz5iaiQkqgc5g",
    "HdrNP5zw",
);
const RFC7520_D: &str = concat!(
    "bWUC9B-EFRIo8kpGfh0ZuyGPvMNKvYWNtB_ikiH9k20eT-O1q_I78e",
    "iZkpXxXQ0UTEs2LsNRS-8uJbvQ-A1irkwMSMkK1J3XTGgdrhCku9gRld",
    "Y7sNA_AKZGh-Q661_42rINLRCe8W-nZ34ui_qOfkLnK9QWDDqpaIsA-b",
    "MwWWSDFu2MUBYwkHTMEzLYGqOe04noqeq1hExBTHBOBdkMXiuFhUq1BU",
    "6l-DqEiWxqg82sXt2h-LMnT3046AOYJoRioz75tSUQfGCshWTBnP5uDj",
    "d18kKhyv07lhfSJdrPdM5Plyl21hsFf4L_mHCuoFau7gdsPfHPxxjVOc",
    "OpBrQzwQ",
);
const RFC7520_P: &str = concat!(
    "3Slxg_DwTXJcb6095RoXygQCAZ5RnAvZlno1yhHtnUex_fp7AZ_9nR",
    "aO7HX_-SFfGQeutao2TDjDAWU4Vupk8rw9JR0AzZ0N2fvuIAmr_WCsmG",
    "peNqQnev1T7IyEsnh8UMt-n5CafhkikzhEsrmndH6LxOrvRJlsPp6Zv8",
    "bUq0k",
);
const RFC7520_Q: &str = concat!(
    "uKE2dh-cTf6ERF4k4e_jy78GfPYUIaUyoSSJuBzp3Cubk3OCqs6grT",
    "8bR_cu0Dm1MZwWmtdqDyI95HrUeq3MP15vMMON8lHTeZu2lmKvwqW7an",
    "V5UzhM1iZ7z4yMkuUwFWoBvyY898EXvRD-hdqRxHlSqAZ192zB3pVFJ0",
    "s7pFc",
);

/// An `https:` issuer, an RS256 signature by RFC 7520 §3.4's key, and a key set of one
/// member holding that key, with its JWK Thumbprint URI (RFC 9278) as `kid`, which the
/// header's `kid` names: an issuer that signs with RSA, and publishes its keys as a JWK
/// Set. The member is matched by its `kid`, and its key decides (DEVELOPMENT-PLAN.md,
/// milestone 2, decided 2026-12-01). RSASSA-PKCS1-v1_5 is deterministic, so the
/// signature is the same on every run.
fn alg_rs256() -> (Vec<u8>, Vec<u8>) {
    use rsa::signature::{SignatureEncoding as _, Signer as _};
    use rsa::traits::PublicKeyParts as _;
    let decode = |text: &str| rsa::BoxedUint::from_be_slice_vartime(&super::b64_decode(text));
    let key = rsa::PrivateKey::from_components(
        decode(RFC7520_N),
        decode("AQAB"),
        decode(RFC7520_D),
        vec![decode(RFC7520_P), decode(RFC7520_Q)],
    )
    .unwrap();
    let uint = |bytes: Box<[u8]>| {
        let first = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
        b64(&bytes[first..])
    };
    let jwk = json!({"kty": "RSA", "n": uint(key.n_bytes()), "e": uint(key.e_bytes())});
    let kid = format!(
        "urn:ietf:params:oauth:jwk-thumbprint:sha-256:{}",
        thumbprint_of(&jwk)
    );
    let mut header = header();
    header["alg"] = json!("RS256");
    header["kid"] = json!(kid);
    let signing_input = format!(
        "{}.{}",
        b64(&serde_json::to_vec(&header).unwrap()),
        b64(&serde_json::to_vec(&payload(HTTPS_ISSUER)).unwrap())
    );
    let signature = rsa::pkcs1v15::SigningKey::<Sha256>::new(key)
        .sign(signing_input.as_bytes())
        .to_vec();
    let credential = format!("{signing_input}.{}", b64(&signature)).into_bytes();
    let mut member = jwk;
    member["kid"] = json!(kid);
    (credential, key_set(&[member]))
}

/// An `https:` issuer, a MAC under `algorithm`, HS256, HS384 or HS512, and a key set of one
/// `oct` member holding the key, whose `kid` the header's names: an issuer that shares a
/// secret with its verifiers. The key is the hash of a label, as long as the hash's output,
/// the least RFC 7518 §3.2 allows. The member decides, and the proof is a MAC, which
/// `verify.symmetric_proof` names (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-12-04
/// and 2026-12-06). The `kid` is an absolute URL, as VC-JOSE-COSE §4.2 has it for a URL
/// issuer, but an `oct` key has no thumbprint, so it cannot include one, as §4.2
/// recommends. HMAC is deterministic, so the bytes are the same on every run.
fn alg_hmac(algorithm: &str) -> (Vec<u8>, Vec<u8>) {
    use sha2::{Sha384, Sha512};
    let label = format!("vcrd fixture: an {algorithm} key");
    let key = match algorithm {
        "HS256" => Sha256::digest(&label).to_vec(),
        "HS384" => Sha384::digest(&label).to_vec(),
        "HS512" => Sha512::digest(&label).to_vec(),
        other => panic!("{other} is not an HMAC algorithm"),
    };
    hmac_example(
        algorithm,
        &key,
        &format!("{HTTPS_ISSUER}/keys/{}", algorithm.to_lowercase()),
    )
}

/// The octets of `weak-key-hs256`'s key: 128 bits, the size milestone 2's exit criteria
/// name, half the 256 RFC 7518 §3.2 requires for HS256 (ARCHITECTURE §10 [S2]).
const WEAK_HS256_KEY_OCTETS: usize = 16;

/// As [`alg_hmac`] for HS256, with a key of 128 bits. The MAC is correct, so that its test
/// exercises vcrd's minimum, not a MAC that fails for some other reason. No key is checked
/// when the set is read, so `--key-set-checks` changes nothing (DEVELOPMENT-PLAN.md,
/// milestone 2, decided 2026-12-04).
fn weak_key_hs256() -> (Vec<u8>, Vec<u8>) {
    let key = Sha256::digest(b"vcrd fixture: a 128-bit HS256 key");
    hmac_example(
        "HS256",
        &key[..WEAK_HS256_KEY_OCTETS],
        &format!("{HTTPS_ISSUER}/keys/weak-hs256"),
    )
}

/// An `https:` issuer's credential, its header's `kid` given, MACed under `algorithm` with
/// `key`, and a key set of one `oct` member holding the key, with that `kid`.
fn hmac_example(algorithm: &str, key: &[u8], kid: &str) -> (Vec<u8>, Vec<u8>) {
    use hmac::{Hmac, KeyInit as _, Mac as _};
    use sha2::{Sha384, Sha512};
    let mut header = header();
    header["alg"] = json!(algorithm);
    header["kid"] = json!(kid);
    let signing_input = format!(
        "{}.{}",
        b64(&serde_json::to_vec(&header).unwrap()),
        b64(&serde_json::to_vec(&payload(HTTPS_ISSUER)).unwrap())
    );
    let message = signing_input.as_bytes();
    let mac = match algorithm {
        "HS256" => Hmac::<Sha256>::new_from_slice(key)
            .unwrap()
            .chain_update(message)
            .finalize()
            .into_bytes()
            .to_vec(),
        "HS384" => Hmac::<Sha384>::new_from_slice(key)
            .unwrap()
            .chain_update(message)
            .finalize()
            .into_bytes()
            .to_vec(),
        "HS512" => Hmac::<Sha512>::new_from_slice(key)
            .unwrap()
            .chain_update(message)
            .finalize()
            .into_bytes()
            .to_vec(),
        other => panic!("{other} is not an HMAC algorithm"),
    };
    let credential = format!("{signing_input}.{}", b64(&mac)).into_bytes();
    let member = json!({"kty": "oct", "kid": kid, "k": b64(key)});
    (credential, key_set(&[member]))
}

/// A signing key from a seed derived from a label, as vcrd-core's generator derives
/// them, so that a label names the same key in both.
fn signing_key(label: &str) -> SigningKey {
    SigningKey::from_bytes(&Sha256::digest(label.as_bytes()).into())
}

/// The curated example's issuer key.
fn curated_example_key() -> SigningKey {
    signing_key("vcrd curated example: Ed25519 issuer")
}

/// The key vcrd-core's fixtures substitute for the issuer's.
fn substitute_key() -> SigningKey {
    signing_key("vcrd fixture: a key substituted for the issuer's")
}

/// `did:key` for an Ed25519 key: base58btc of the `ed25519-pub` multicodec prefix (0xed,
/// as an unsigned varint) and the key.
fn did_key(key: &SigningKey) -> String {
    let bytes = [&[0xed, 0x01][..], key.verifying_key().as_bytes()].concat();
    format!("did:key:z{}", bs58::encode(bytes).into_string())
}

/// An Ed25519 public key as a JWK (RFC 8037 §2).
fn jwk(key: &SigningKey) -> Value {
    json!({"kty": "OKP", "crv": "Ed25519", "x": b64(key.verifying_key().as_bytes())})
}

/// The key's JWK Thumbprint (RFC 7638).
fn thumbprint(key: &SigningKey) -> String {
    thumbprint_of(&jwk(key))
}

/// A JWK's thumbprint (RFC 7638): SHA-256 over its required members, which serde_json
/// writes in lexicographic order and without whitespace.
fn thumbprint_of(jwk: &Value) -> String {
    b64(&Sha256::digest(serde_json::to_vec(jwk).unwrap()))
}

/// The key's JWK Thumbprint URI (RFC 9278).
fn thumbprint_uri(key: &SigningKey) -> String {
    format!(
        "urn:ietf:params:oauth:jwk-thumbprint:sha-256:{}",
        thumbprint(key)
    )
}

/// The curated example's header, without `kid`.
fn header() -> Value {
    json!({"alg": "EdDSA", "cty": "vc", "typ": "vc+jwt"})
}

/// The curated example's header for a `did:key` issuer, whose `kid` names the DID's one
/// key by its method-specific identifier.
fn did_key_header(did: &str) -> Value {
    let mut header = header();
    let fragment = did.strip_prefix("did:key:").unwrap();
    header["kid"] = json!(format!("{did}#{fragment}"));
    header
}

/// The curated example's payload, for an issuer.
fn payload(issuer: &str) -> Value {
    json!({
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
    })
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// A compact JWS (RFC 7515 §7.1). serde_json writes object members in order, so the
/// bytes are the same on every run.
fn sign(key: &SigningKey, header: &Value, payload: &Value) -> Vec<u8> {
    let header = b64(&serde_json::to_vec(header).unwrap());
    let payload = b64(&serde_json::to_vec(payload).unwrap());
    let signature = key.sign(format!("{header}.{payload}").as_bytes());
    format!("{header}.{payload}.{}", b64(&signature.to_bytes())).into_bytes()
}

/// A JWK Set (RFC 7517 §5) of these members, indented to be read by hand, with a final
/// newline.
fn key_set(members: &[Value]) -> Vec<u8> {
    let mut bytes = serde_json::to_vec_pretty(&json!({ "keys": members })).unwrap();
    bytes.push(b'\n');
    bytes
}
