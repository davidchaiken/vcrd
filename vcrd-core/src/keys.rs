//! Key resolution and provenance (REQUIREMENTS §10; ARCHITECTURE §8).

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::VerifyingKey;
use sha2::digest::block_api::BlockSizeUser;
use sha2::{Digest, Sha256, Sha384, Sha512};

use crate::context::{KeyPolicy, Limits};
use crate::document::{EmbeddedKey, KeyHints};
use crate::finding::{
    Attribution, DidKeyProblem, Finding, FindingDetail, JwkProblem, KeyRef, MemberExclusion,
    MemberRef, Severity, WeakKeyCriterion,
};
use crate::json::Json;
use crate::key_set::{KeySet, KeySetChecks, KeySetMember, MemberKey};
use crate::redact::Revealed;
use crate::registry::KeyType;
use crate::report::{Phase, ProofOutcome};

/// A resolved public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicKey {
    Ed25519(VerifyingKey),
    /// A P-256 key, ES256's (RFC 7518 §3.4).
    P256(p256::ecdsa::VerifyingKey),
    /// A P-384 key, ES384's.
    P384(p384::ecdsa::VerifyingKey),
    /// A P-521 key, ES512's.
    P521(p521::ecdsa::VerifyingKey),
    /// An RSA key, RS256 to RS512's and PS256 to PS512's (RFC 7518 §3.3, §3.5).
    Rsa(rsa::PublicKey),
}

impl PublicKey {
    /// The key as a JWK: the members its thumbprint covers.
    pub fn jwk(&self) -> PublicJwk {
        match self {
            // The required members of an OKP key (RFC 8037 §2).
            PublicKey::Ed25519(key) => PublicJwk {
                members: vec![
                    ("crv", "Ed25519".to_owned()),
                    ("kty", "OKP".to_owned()),
                    ("x", URL_SAFE_NO_PAD.encode(key.as_bytes())),
                ],
            },
            PublicKey::P256(key) => ec_jwk("P-256", key.to_sec1_point(false).as_bytes()),
            PublicKey::P384(key) => ec_jwk("P-384", key.to_sec1_point(false).as_bytes()),
            PublicKey::P521(key) => ec_jwk("P-521", key.to_sec1_point(false).as_bytes()),
            PublicKey::Rsa(key) => rsa_jwk(key),
        }
    }

    /// The RFC 7638 JWK thumbprint, base64url-encoded.
    pub fn thumbprint(&self) -> String {
        self.jwk().thumbprint()
    }

    /// Its type, as a JWK names it: `kty`, and `crv` where it has one.
    pub fn key_type(&self) -> KeyType<'static> {
        let (kty, crv) = match self {
            PublicKey::Ed25519(_) => ("OKP", Some("Ed25519")),
            PublicKey::P256(_) => ("EC", Some("P-256")),
            PublicKey::P384(_) => ("EC", Some("P-384")),
            PublicKey::P521(_) => ("EC", Some("P-521")),
            PublicKey::Rsa(_) => ("RSA", None),
        };
        KeyType { kty, crv }
    }

    /// Which of its type's weak-key criteria it meets, if any (ARCHITECTURE §8, "Weak
    /// keys"): the one check, wherever the key came from (DEVELOPMENT-PLAN.md, milestone 2,
    /// decided 2026-11-29).
    pub(crate) fn weakness(&self) -> Option<WeakKeyCriterion> {
        match self {
            PublicKey::Ed25519(key) => key.is_weak().then_some(WeakKeyCriterion::SmallOrder),
            // These curves' cofactor is 1, so their one weak point is the identity, which no
            // encoding vcrd decodes can hold: a JWK has no coordinates for it, and a
            // `did:key`'s SEC1 encoding of it, `0x00`, has the wrong length.
            PublicKey::P256(_) | PublicKey::P384(_) | PublicKey::P521(_) => None,
            // RFC 7518 §3.3 and §3.5: "A key of size 2048 bits or larger MUST be used".
            // `rsa` refuses an even or out-of-range exponent itself (ARCHITECTURE §8).
            PublicKey::Rsa(key) => {
                use rsa::traits::PublicKeyParts as _;
                let bits = key.n().bit_width_vartime() as usize;
                (bits < RSA_MINIMUM_MODULUS_BITS).then_some(WeakKeyCriterion::ModulusTooShort {
                    bits,
                    minimum: RSA_MINIMUM_MODULUS_BITS,
                })
            }
        }
    }
}

/// The shortest modulus RFC 7518 §3.3 and §3.5 allow an RSA key, in bits.
const RSA_MINIMUM_MODULUS_BITS: usize = 2048;

/// A resolved key: a public key, or a symmetric key (DEVELOPMENT-PLAN.md, milestone 2,
/// decided 2026-12-04), so that only a public key has a thumbprint (decided 2026-11-13).
#[derive(Clone, Debug)]
pub enum Key {
    Public(PublicKey),
    /// An `oct` key (RFC 7518 §6.4), which only the caller's key set supplies: a header
    /// `jwk` may not hold one (RFC 7515 §4.1.3), and `did:key` has no codec for one.
    Symmetric(SymmetricKey),
}

impl Key {
    /// Its type, as a JWK names it: `kty`, and `crv` where it has one.
    pub fn key_type(&self) -> KeyType<'static> {
        match self {
            Key::Public(key) => key.key_type(),
            Key::Symmetric(_) => KeyType {
                kty: "oct",
                crv: None,
            },
        }
    }
}

/// A symmetric key: the octets an `oct` JWK's `k` encodes (RFC 7518 §6.4.1). A secret, so
/// its `Debug` shows its length alone, and it has no thumbprint, which would be a hash of
/// the secret.
#[derive(Clone)]
pub struct SymmetricKey(Vec<u8>);

impl SymmetricKey {
    pub fn new(octets: Vec<u8>) -> Self {
        SymmetricKey(octets)
    }

    /// Its size in bits, which RFC 7518 §3.2's minimum measures.
    pub fn bits(&self) -> usize {
        self.0.len().saturating_mul(u8::BITS as usize)
    }

    /// Its octets, for the primitive.
    pub(crate) fn octets(&self) -> &[u8] {
        &self.0
    }

    /// The key HMAC uses under `algorithm` (RFC 2104 §2): the octets when no longer than
    /// the hash's block, their hash when longer, either padded to the block with zero
    /// octets. Different `k` with one block key are one HMAC key. `None` for an algorithm
    /// that is not HMAC's.
    pub(crate) fn hmac_block_key(&self, algorithm: &str) -> Option<Vec<u8>> {
        fn block_key<D: Digest + BlockSizeUser>(octets: &[u8]) -> Vec<u8> {
            let block = D::block_size();
            let mut key = if octets.len() > block {
                D::digest(octets).to_vec()
            } else {
                octets.to_vec()
            };
            key.resize(block, 0);
            key
        }
        match algorithm {
            "HS256" => Some(block_key::<Sha256>(&self.0)),
            "HS384" => Some(block_key::<Sha384>(&self.0)),
            "HS512" => Some(block_key::<Sha512>(&self.0)),
            _ => None,
        }
    }

    /// What two keys have in common when they are one key for a proof under `algorithm`: the
    /// key HMAC uses under an HMAC algorithm, and the octets under any other.
    fn key_under(&self, algorithm: Option<&str>) -> Vec<u8> {
        algorithm
            .and_then(|a| self.hmac_block_key(a))
            .unwrap_or_else(|| self.octets().to_vec())
    }

    /// Whether this spelling of a key stands for it before `other`: the shorter first, then
    /// the lesser `k`, so that the members' order does not show (DEVELOPMENT-PLAN.md,
    /// milestone 2, decided 2026-12-04).
    fn precedes(&self, other: &SymmetricKey) -> bool {
        let (own, others) = (self.octets(), other.octets());
        match own.len().cmp(&others.len()) {
            Ordering::Equal => URL_SAFE_NO_PAD.encode(own) < URL_SAFE_NO_PAD.encode(others),
            ordering => ordering == Ordering::Less,
        }
    }
}

/// The HMAC algorithms (RFC 7518 §3.2), whose keys [`SymmetricKey::hmac_block_key`] compares.
pub(crate) const HMAC_ALGORITHMS: [&str; 3] = ["HS256", "HS384", "HS512"];

/// Written by hand: a derived `Debug` would print the secret (ARCHITECTURE §7).
impl fmt::Debug for SymmetricKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SymmetricKey({} bits)", self.bits())
    }
}

/// Why vcrd cannot use a key it reads (ARCHITECTURE §8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unusable {
    /// A key type, or a parameter, vcrd does not verify with: a curve such as
    /// `secp256k1`, or an RSA exponent above 2^33 − 1, which RFC 8017 §3.1 allows and
    /// `rsa` refuses.
    Unsupported,
    /// An RSA modulus `bits` long, longer than `Limits::max_rsa_modulus_bits`
    /// (ARCHITECTURE §10 [Q4]).
    TooLarge { bits: usize, limit: usize },
}

/// An RSA key as a JWK: its required members (RFC 7518 §6.3.1), each a Base64urlUInt, a
/// big-endian integer in the fewest octets (RFC 7518 §2).
fn rsa_jwk(key: &rsa::PublicKey) -> PublicJwk {
    use rsa::traits::PublicKeyParts as _;
    let uint = |bytes: Box<[u8]>| {
        let first = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
        URL_SAFE_NO_PAD.encode(bytes.get(first..).unwrap_or_default())
    };
    PublicJwk {
        members: vec![
            ("e", uint(key.e_bytes())),
            ("kty", "RSA".to_owned()),
            ("n", uint(key.n_bytes())),
        ],
    }
}

/// The EC curves vcrd verifies: `crv` (RFC 7518 §6.2.1.1), the multicodec code of a
/// `did:key` holding a key on it, and the length of a coordinate in octets (RFC 7518
/// §6.2.1.2). The codes for P-256 and P-384 are did:key v0.9's; P-521's is the multicodec
/// registry's, beyond did:key's table (ARCHITECTURE §8).
const EC_CURVES: &[(&str, u64, usize)] = &[
    ("P-256", 0x1200, 32),
    ("P-384", 0x1201, 48),
    ("P-521", 0x1202, 66),
];

/// An EC key as a JWK: its required members (RFC 7518 §6.2.1), with the coordinates from
/// its uncompressed SEC1 encoding, `0x04` then x and y at their full length (SEC 1 v2.0
/// §2.3.3).
fn ec_jwk(crv: &str, uncompressed: &[u8]) -> PublicJwk {
    let coordinates = uncompressed.get(1..).unwrap_or_default();
    let (x, y) = coordinates.split_at(coordinates.len() / 2);
    PublicJwk {
        members: vec![
            ("crv", crv.to_owned()),
            ("kty", "EC".to_owned()),
            ("x", URL_SAFE_NO_PAD.encode(x)),
            ("y", URL_SAFE_NO_PAD.encode(y)),
        ],
    }
}

/// A key on one of [`EC_CURVES`], from its SEC1 encoding (SEC 1 v2.0 §2.3.4), whose form
/// and length the caller has checked. The crates refuse a point not on the curve, a
/// coordinate not less than the field's modulus, and the identity.
fn ec_key(crv: &str, sec1: &[u8]) -> Option<PublicKey> {
    match crv {
        "P-256" => p256::ecdsa::VerifyingKey::from_sec1_bytes(sec1)
            .ok()
            .map(PublicKey::P256),
        "P-384" => p384::ecdsa::VerifyingKey::from_sec1_bytes(sec1)
            .ok()
            .map(PublicKey::P384),
        "P-521" => p521::ecdsa::VerifyingKey::from_sec1_bytes(sec1)
            .ok()
            .map(PublicKey::P521),
        _ => None,
    }
}

/// An EC key's `x` and `y`: each strict base64url of exactly the curve's coordinate
/// length (RFC 7518 §6.2.1.2–6.2.1.3), and together a point on the curve.
fn ec_jwk_key(crv: &str, length: usize, json: &Json) -> Option<PublicKey> {
    let coordinate = |name| {
        let bytes = URL_SAFE_NO_PAD.decode(json.get(name)?.as_str()?).ok()?;
        (bytes.len() == length).then_some(bytes)
    };
    let uncompressed = [&[0x04][..], &coordinate("x")?, &coordinate("y")?].concat();
    ec_key(crv, &uncompressed)
}

/// A public key as a JWK (RFC 7517): the members its RFC 7638 thumbprint covers, in
/// that RFC's lexicographic order, each value as written. Shown beside a thumbprint,
/// so that a reader can see which key it names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicJwk {
    pub members: Vec<(&'static str, String)>,
}

impl PublicJwk {
    /// The RFC 7638 thumbprint, base64url-encoded: SHA-256 over the members as a JSON
    /// object with no whitespace (RFC 7638 §3.2–3.3).
    pub fn thumbprint(&self) -> String {
        let quote = |s: &str| serde_json::Value::String(s.to_owned()).to_string();
        let members: Vec<String> = self
            .members
            .iter()
            .map(|(name, value)| format!("{}:{}", quote(name), quote(value)))
            .collect();
        let canonical = format!("{{{}}}", members.join(","));
        URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
    }
}

/// A public key a credential carries about itself as a JWK (RFC 7517), parsed at the
/// parse boundary rather than kept as JSON (ARCHITECTURE §3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Jwk {
    /// Its public members, which the thumbprint covers.
    pub public: PublicJwk,
    /// The RFC 7638 thumbprint, base64url-encoded, by which it is compared with the
    /// key resolution establishes (ARCHITECTURE §8).
    pub thumbprint: String,
    /// The key, when vcrd can use it: an Ed25519 key (RFC 8037 §2), an EC key on P-256,
    /// P-384 or P-521 (RFC 7518 §6.2.1), or an RSA key (RFC 7518 §6.3.1); otherwise why
    /// not.
    pub key: Result<PublicKey, Unusable>,
}

/// For each key type, the members it requires, which are the members its RFC 7638
/// thumbprint covers, in lexicographic order (RFC 7638 §3.2; RFC 8037 §2). `oct` is
/// absent: its one required member is the secret.
const REQUIRED_MEMBERS: &[(&str, &[&str])] = &[
    ("EC", &["crv", "kty", "x", "y"]),
    ("OKP", &["crv", "kty", "x"]),
    ("RSA", &["e", "kty", "n"]),
];

/// The members that hold private or secret key material (RFC 7518 §6.2.2, §6.3.2,
/// §6.4.1; RFC 8037 §2).
pub(crate) const PRIVATE_MEMBERS: &[&str] = &["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

impl Jwk {
    /// Reads a JWK's public members, under `limits`. Whether it also carries private ones
    /// is inspect's question, or the key set's ([`PRIVATE_MEMBERS`]).
    pub(crate) fn parse(json: &Json, limits: &Limits) -> Result<Jwk, JwkProblem> {
        if json.members().is_none() {
            return Err(JwkProblem::NotObject);
        }
        let kty = json
            .get("kty")
            .and_then(Json::as_str)
            .ok_or(JwkProblem::KtyMissing)?;
        if kty == "oct" {
            return Err(JwkProblem::Symmetric);
        }
        let required = REQUIRED_MEMBERS
            .iter()
            .find(|(k, _)| *k == kty)
            .map(|(_, members)| *members)
            .ok_or_else(|| JwkProblem::KtyUnknown {
                kty: kty.to_owned(),
            })?;
        let mut members = Vec::with_capacity(required.len());
        for &member in required {
            let value = json
                .get(member)
                .and_then(Json::as_str)
                .ok_or(JwkProblem::MemberMissing { member })?;
            // RFC 7638 §3.3: a thumbprint's input has no escaped characters, so a value
            // with one JSON must escape (RFC 7159 §7) leaves the key with no thumbprint. No
            // key type's values hold one, as §3.3 expects, so it is not a key.
            if value
                .chars()
                .any(|c| matches!(c, '"' | '\\' | '\u{0}'..='\u{1f}'))
            {
                return Err(JwkProblem::KeyInvalid);
            }
            members.push((member, value.to_owned()));
        }
        let public = PublicJwk { members };
        let key = match (kty, json.get("crv").and_then(Json::as_str)) {
            ("OKP", Some("Ed25519")) => {
                let x = json.get("x").and_then(Json::as_str).unwrap_or_default();
                Ok(ed25519_jwk(x).ok_or(JwkProblem::KeyInvalid)?)
            }
            ("EC", Some(crv)) => match EC_CURVES.iter().find(|(c, _, _)| *c == crv) {
                Some(&(crv, _, length)) => {
                    Ok(ec_jwk_key(crv, length, json).ok_or(JwkProblem::KeyInvalid)?)
                }
                // A curve vcrd does not verify, such as secp256k1: refused by type.
                None => Err(Unusable::Unsupported),
            },
            ("RSA", _) => rsa_jwk_key(json, limits.max_rsa_modulus_bits)?,
            _ => Err(Unusable::Unsupported),
        };
        Ok(Jwk {
            thumbprint: public.thumbprint(),
            public,
            key,
        })
    }
}

/// An RSA key's `n` and `e`: each a Base64urlUInt, strict base64url of a positive integer
/// in the fewest octets (RFC 7518 §2, §6.3.1.1–6.3.1.2), so that one key has one
/// thumbprint, and together a public key RFC 8017 §3.1 allows. A modulus longer than
/// `limit` bits is not built: `rsa`'s arithmetic, from the Montgomery parameters it
/// computes for the key on, grows with it (ARCHITECTURE §10 [Q4]). `rsa` refuses an
/// exponent above 2^33 − 1, which RFC 8017 allows.
fn rsa_jwk_key(json: &Json, limit: usize) -> Result<Result<PublicKey, Unusable>, JwkProblem> {
    let uint = |name| {
        let bytes = URL_SAFE_NO_PAD.decode(json.get(name)?.as_str()?).ok()?;
        let first = *bytes.first()?;
        (first != 0).then_some((bytes, first))
    };
    let (Some((n, first)), Some((e, _))) = (uint("n"), uint("e")) else {
        return Err(JwkProblem::KeyInvalid);
    };
    let bits = n.len() * 8 - first.leading_zeros() as usize;
    if bits > limit {
        return Ok(Err(Unusable::TooLarge { bits, limit }));
    }
    // Neither of `rsa`'s own bounds applies: a short modulus is read, to be reported weak
    // (`PublicKey::weakness`), and the limit is the caller's.
    let key = rsa::PublicKey::new_with_size_limits(
        rsa::BoxedUint::from_be_slice_vartime(&n),
        rsa::BoxedUint::from_be_slice_vartime(&e),
        0..=limit,
    );
    match key {
        Ok(key) => Ok(Ok(PublicKey::Rsa(key))),
        Err(rsa::Error::PublicExponentTooLarge) => Ok(Err(Unusable::Unsupported)),
        Err(_) => Err(JwkProblem::KeyInvalid),
    }
}

/// An Ed25519 key's `x`: 32 bytes of strict base64url that decode to a point.
fn ed25519_jwk(x: &str) -> Option<PublicKey> {
    let bytes = URL_SAFE_NO_PAD.decode(x).ok()?;
    let bytes: &[u8; 32] = bytes.as_slice().try_into().ok()?;
    ed25519_key(bytes).ok().map(PublicKey::Ed25519)
}

/// An Ed25519 public key, decoded as RFC 8032 §5.1.3 decodes one. `curve25519-dalek`
/// also decodes y at or above p, and x = 0 with the sign bit set, so the point is
/// encoded again and compared with the bytes.
fn ed25519_key(bytes: &[u8; 32]) -> Result<VerifyingKey, DidKeyProblem> {
    let key = VerifyingKey::from_bytes(bytes).map_err(|_| DidKeyProblem::PointInvalid)?;
    if key.to_edwards().compress().as_bytes() != bytes {
        return Err(DidKeyProblem::PointNotCanonical);
    }
    Ok(key)
}

/// Each key for one proof, the kinds of key it is, its proof's result, and which key
/// decides (ARCHITECTURE §8). Reported whether verification succeeds or fails.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyProvenance {
    /// The deciding proof key, as an index into `keys`; absent when no key may decide.
    /// A refused issuer key still decides, so that no other key can.
    pub deciding: Option<usize>,
    /// Each distinct key once, by RFC 7638 thumbprint, with every kind of key it is.
    pub keys: Vec<KeyReport>,
}

/// One distinct key: the kinds of key it is, where each came from, and its proof's
/// result (ARCHITECTURE §8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyReport {
    /// In the order of precedence: caller-supplied, issuer, embedded.
    pub kinds: Vec<KeySource>,
    /// How the issuer key was derived from the issuer identifier, e.g. `did:key`;
    /// present when the key is the issuer key.
    pub method: Option<&'static str>,
    /// Where the credential carries it, e.g. `header.jwk`; present when the key is an
    /// embedded key.
    pub location: Option<&'static str>,
    /// The key set members holding it, by position and `kid`, when it is a caller-supplied
    /// key: every member with this key (DEVELOPMENT-PLAN.md, milestone 2, decided
    /// 2026-11-24).
    pub members: Vec<MemberRef>,
    /// The RFC 7638 thumbprint; absent for a key vcrd names but cannot decode, a
    /// symmetric key, and the refused caller-supplied key that stands in when none is
    /// found.
    pub thumbprint: Option<String>,
    /// The key as a JWK: what the thumbprint is of, or a symmetric key's `kty`.
    pub jwk: Option<PublicJwk>,
    /// A symmetric key's secret, shown only as the caller's designations allow.
    pub secret: Option<KeySecret>,
    /// The proof's result with it as the proof key.
    pub proof: ProofOutcome,
    /// Why it may not decide the outcome, when it may not.
    pub refused: Option<Refusal>,
}

/// A symmetric key's secret parameter, such as an `oct` key's `k` (RFC 7518 §6.4.1): its
/// value only when the caller's designations show cryptographic secrets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeySecret {
    pub parameter: &'static str,
    /// `None` where the value is masked.
    pub value: Option<Revealed>,
}

impl KeyReport {
    /// The key as a finding names it, boxed so that a finding naming two keys stays
    /// small.
    pub(crate) fn reference(&self) -> Box<KeyRef> {
        let mut reference = self.reference_without_members();
        reference.members = self.members.clone();
        reference
    }

    /// The same, but for the members holding it, for a finding about one of them: with all of
    /// them, the findings for a key in many members would take space quadratic in the
    /// members.
    fn reference_without_members(&self) -> Box<KeyRef> {
        Box::new(KeyRef {
            kinds: self.kinds.clone(),
            method: self.method,
            location: self.location,
            members: Vec::new(),
            thumbprint: self.thumbprint.clone(),
        })
    }

    pub(crate) fn new(kind: KeySource) -> Self {
        KeyReport {
            kinds: vec![kind],
            method: None,
            location: None,
            members: Vec::new(),
            thumbprint: None,
            jwk: None,
            secret: None,
            proof: ProofOutcome::NotAttempted,
            refused: None,
        }
    }
}

/// Why a key may not decide the outcome (ARCHITECTURE §8, "Refused"). One reason: the
/// key's own property comes before its being an embedded key alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// A weak key (ARCHITECTURE §8, "Weak keys").
    WeakKey,
    /// An RSA key whose modulus is longer than the caller's limit, `Limits::
    /// max_rsa_modulus_bits` (ARCHITECTURE §10 [Q4]).
    TooLarge,
    /// A key-agreement key, which no verifier may use for a signature (RFC 8037 §3.2).
    NotForSigning,
    /// A key of a type vcrd cannot use.
    TypeUnsupported,
    /// An embedded key alone, without the caller's opt-in (ARCHITECTURE §8, rule 2).
    EmbeddedKeyAlone,
    /// One of two embedded keys not known to be the same key, which may not decide even
    /// with the opt-in.
    EmbeddedKeysDiffer,
    /// The caller-supplied key that stands in when no eligible member of the caller's key
    /// set has a key whose proof is correct, and none is chosen to explain why, so that
    /// the rules never fall back to the issuer key alone.
    CallerKeyNotFound,
    /// A member's own `alg`, `use` or `key_ops` excludes the declared algorithm (RFC 8725
    /// §3.1).
    ExcludedByMember,
    /// With `--key-set-checks strict`, the member's `kid` is not the header's.
    KidNotHeaderKid,
    /// With `--key-set-checks strict`, the member's `alg` names the declared algorithm by
    /// its other name.
    AlgAlias,
}

/// An open set: consumers must accept values they do not recognize (ARCHITECTURE §8).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeySource {
    /// Key material the caller passed in.
    CallerSupplied,
    /// Derived from the issuer identifier the credential names.
    IssuerIdentifier,
    /// A key the credential carries about itself, used only on the caller's opt-in.
    CredentialEmbedded,
}

impl KeySource {
    /// The stable name, so that a frontend need not match on this enumeration.
    pub fn as_str(self) -> &'static str {
        match self {
            KeySource::CallerSupplied => "caller_supplied",
            KeySource::IssuerIdentifier => "issuer_identifier",
            KeySource::CredentialEmbedded => "credential_embedded",
        }
    }
}

#[derive(Default)]
pub(crate) struct Resolution {
    pub findings: Vec<Finding>,
    /// Each distinct key, by RFC 7638 thumbprint, once, with every kind of key it is.
    pub keys: Vec<ProofKey>,
    /// An issuer identifier whose key vcrd cannot obtain, such as an `https:` URL: the
    /// table counts that issuer key as not present (ARCHITECTURE §8).
    pub unobtained: Option<UnobtainedIssuer>,
}

/// An issuer identifier whose key vcrd cannot obtain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UnobtainedIssuer {
    pub issuer: String,
    /// The DID method or URL scheme, e.g. `did:web` or `https`.
    pub method: String,
}

impl Resolution {
    fn failed(finding: Finding) -> Self {
        Resolution {
            findings: vec![finding],
            ..Resolution::default()
        }
    }
}

/// A proof with one key, and the suite's findings for it.
pub(crate) type Proof = (ProofOutcome, Vec<Finding>);

/// A distinct key, as the result reports it, and the key itself (ARCHITECTURE §8).
#[derive(Clone, Debug)]
pub(crate) struct ProofKey {
    /// The kinds of key it is and where each came from; the runner adds its proof's
    /// result.
    pub report: KeyReport,
    /// The key, when it may be a proof key; `None` when key resolution refused it for a
    /// property of its own, as `report.refused` says.
    pub key: Option<Key>,
    /// What it is to the rules as a caller-supplied key, when it is one.
    pub caller: Option<CallerPart>,
    /// The findings, as indexes into the resolution's, that refuse it: errors when it
    /// decides, warnings when it does not, so that the outcome follows [`decide`]
    /// (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-11-18).
    pub refusals: Vec<usize>,
    /// Its proof, once the runner has made it; `None` before, and for a key with none.
    pub proved: Option<Proof>,
}

impl ProofKey {
    fn new(report: KeyReport, key: Option<Key>) -> Self {
        ProofKey {
            report,
            key,
            caller: None,
            refusals: Vec::new(),
            proved: None,
        }
    }

    /// Whether its proof is correct.
    pub(crate) fn correct(&self) -> bool {
        matches!(self.proved, Some((ProofOutcome::Correct { .. }, _)))
    }
}

/// What a caller-supplied key is to ARCHITECTURE §8's rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CallerPart {
    /// The key chosen from the caller's key set, or the refused key that stands in when
    /// none is: the caller-supplied key the rules consult.
    Consulted,
    /// A member's key, listed for information: not consulted.
    Listed,
}

/// What ARCHITECTURE §8's rules consult about one distinct key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct KeyAndProof {
    pub kinds: Vec<KeySource>,
    /// Refused by key resolution for a property of its own (ARCHITECTURE §8, "Refused").
    pub refused: bool,
    /// Whether the proof with it as the proof key is correct.
    pub correct: bool,
}

/// A condition ARCHITECTURE §8's rules set for success.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Condition {
    /// Some key may decide: a caller-supplied key, an issuer key, or an embedded key the
    /// caller has opted in to.
    KeyPresent,
    /// The embedded key decides alone only with the caller's opt-in (rule 2).
    EmbeddedKeyOptIn,
    /// The credential carries one embedded key, or embedded keys known to be one key.
    EmbeddedKeysAgree,
    /// A caller-supplied key and an issuer key are the same key, unless the caller has
    /// opted in to the override (rule 1).
    CallerKeyIsIssuerKey,
    /// The deciding proof key is not refused.
    DecidingKeyNotRefused,
    /// The deciding proof is correct (rule 3).
    DecidingProofCorrect,
    /// No two different keys give correct proofs.
    OneKeyCorrect,
}

/// The outcome of ARCHITECTURE §8's rules for one proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Decision {
    /// The deciding proof key, as an index into the keys; `None` when no key may decide.
    pub deciding: Option<usize>,
    /// The conditions for success that are not met; empty when the rules permit success.
    pub unmet: Vec<Condition>,
}

/// ARCHITECTURE §8's rules, which together make its key and proof table: which key is the
/// deciding proof key, and which conditions for success are unmet. `keys` holds each
/// distinct key once, with every kind of key it is.
pub(crate) fn decide(keys: &[KeyAndProof], policy: KeyPolicy) -> Decision {
    let find = |kind| keys.iter().position(|k| k.kinds.contains(&kind));
    let caller = find(KeySource::CallerSupplied);
    let issuer = find(KeySource::IssuerIdentifier);
    let embedded: Vec<usize> = (0..keys.len())
        .filter(|&i| {
            keys.get(i)
                .is_some_and(|k| k.kinds.contains(&KeySource::CredentialEmbedded))
        })
        .collect();
    let mut unmet = Vec::new();
    // Rule 1: a caller-supplied key and an issuer key are the same key, unless the caller
    // has opted in to letting its key override the issuer key.
    let differ = matches!((caller, issuer), (Some(c), Some(i)) if c != i);
    if differ && !policy.allow_caller_key_override {
        unmet.push(Condition::CallerKeyIsIssuerKey);
    }
    // Rule 2: the issuer key decides when it is present, and the caller-supplied key when
    // it is not or the caller has opted in to the override; the embedded key, only when
    // neither is present and the caller has opted in, and only when the credential
    // carries one embedded key. A refused embedded key is treated as not present.
    let deciding = match (caller, issuer) {
        (Some(c), Some(_)) if differ && policy.allow_caller_key_override => Some(c),
        (_, Some(i)) => Some(i),
        (Some(c), None) => Some(c),
        (None, None) => match embedded[..] {
            [] => None,
            [..] if !policy.allow_embedded_key_alone => {
                unmet.push(Condition::EmbeddedKeyOptIn);
                None
            }
            [e] => Some(e).filter(|&e| keys.get(e).is_some_and(|k| !k.refused)),
            [..] => {
                unmet.push(Condition::EmbeddedKeysAgree);
                None
            }
        },
    };
    // Rule 3: the deciding proof is correct.
    let explained = [Condition::EmbeddedKeyOptIn, Condition::EmbeddedKeysAgree];
    match deciding.and_then(|d| keys.get(d)) {
        None if !unmet.iter().any(|c| explained.contains(c)) => {
            unmet.push(Condition::KeyPresent);
        }
        None => {}
        Some(key) if key.refused => unmet.push(Condition::DecidingKeyNotRefused),
        Some(key) if !key.correct => unmet.push(Condition::DecidingProofCorrect),
        Some(_) => {}
    }
    // Two different keys that both give correct proofs (ARCHITECTURE §8).
    if keys.iter().filter(|k| k.correct).count() > 1 {
        unmet.push(Condition::OneKeyCorrect);
    }
    Decision { deciding, unmet }
}

/// Finds the keys for one proof (REQUIREMENTS §10): the issuer key, when the issuer
/// identifier is a `did:key`, and the keys the credential carries, compared with it. A
/// `did:key` `kid` is one of those only when there is no issuer key. Which key decides
/// is [`decide`]'s question.
pub(crate) fn resolve(hints: &KeyHints) -> Resolution {
    let mut resolution = match hints.issuer.as_deref() {
        Some(issuer) => from_issuer(issuer),
        None => Resolution::default(),
    };
    if let Some(embedded) = &hints.embedded {
        compare_embedded(embedded, &mut resolution);
    }
    let issuer_key = resolution
        .keys
        .iter()
        .any(|k| k.report.kinds.contains(&KeySource::IssuerIdentifier));
    if !issuer_key && let Some(identifier) = hints.kid.as_deref().and_then(did_key_kid) {
        add_kid_key(identifier, &mut resolution);
    }
    resolution
}

/// What the caller's key set gives one proof: the declared algorithm, by name, whether
/// it takes a key of a type, whether the suite refuses the algorithm itself, and whether
/// cryptographic secrets may be shown.
pub(crate) struct CallerKeys<'a, F: Fn(KeyType<'_>) -> bool> {
    pub set: &'a KeySet,
    pub algorithm: Option<&'a str>,
    pub takes: F,
    /// The suite refuses the declared algorithm whatever the key, so no member's proof
    /// is made.
    pub algorithm_refused: bool,
    pub show_secrets: bool,
}

/// Adds the key of each member of the caller's key set that vcrd can use and whose key
/// type the declared algorithm takes, eligible or not, so that its proof is made and a
/// member whose key would verify is named (DEVELOPMENT-PLAN.md, milestone 2, decided
/// 2026-11-24). Each key is listed once, with every member holding it: a public key by
/// [`join`], which also joins it to the issuer or embedded key it is the same as, and a
/// symmetric key by [`join_symmetric`]. Maps say where each is listed, as a key set may have
/// thousands of members (DEVELOPMENT-PLAN.md, milestone 3, decided 2026-12-26).
pub(crate) fn add_members<F: Fn(KeyType<'_>) -> bool>(
    caller: &CallerKeys<'_, F>,
    resolution: &mut Resolution,
) {
    // Public keys by thumbprint, the issuer and embedded keys' included.
    let mut public: BTreeMap<String, usize> = BTreeMap::new();
    for (at, listed) in resolution.keys.iter().enumerate() {
        if let Some(thumbprint) = &listed.report.thumbprint {
            public.entry(thumbprint.clone()).or_insert(at);
        }
    }
    // Symmetric keys by what HMAC makes one key under the declared algorithm.
    let mut symmetric: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
    for member in &caller.set.members {
        if !(caller.takes)(member.key_type()) {
            continue;
        }
        let report = member_report(member, caller.show_secrets);
        let next = resolution.keys.len();
        match &member.key {
            MemberKey::Public(jwk) => {
                if let Ok(key) = &jwk.key {
                    let at = *public.entry(jwk.thumbprint.clone()).or_insert(next);
                    join(resolution, at, report, Some(key.clone()));
                }
            }
            MemberKey::Symmetric { key, .. } => {
                let shared = key.key_under(caller.algorithm);
                let at = *symmetric.entry(shared).or_insert(next);
                join_symmetric(resolution, at, report, key.clone());
            }
        }
    }
}

/// Where the key of each member is listed, by the member's position in the set's `keys`,
/// for the members [`add_members`] added.
fn where_listed(keys: &[ProofKey]) -> BTreeMap<usize, usize> {
    let mut listed = BTreeMap::new();
    for (at, key) in keys.iter().enumerate() {
        for member in &key.report.members {
            listed.entry(member.index).or_insert(at);
        }
    }
    listed
}

/// One member of the caller's key set, against the declared algorithm and the header's
/// `kid`.
struct Standing<'a> {
    member: &'a KeySetMember,
    /// Where its key is listed: present for a member [`add_members`] added.
    key: Option<usize>,
    /// Whether its key's proof is correct.
    correct: bool,
    check: MemberCheck,
    /// Its `kid` and the header's are both present, and differ.
    kid_differs: bool,
    eligible: bool,
}

/// Chooses the caller-supplied key once each listed key's proof is made
/// (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-11-24): the key of the eligible member
/// whose proof is correct. With none, verify fails whatever is chosen, and the choice
/// decides only which finding explains it: the member holding the issuer key, when it is
/// eligible; otherwise the sole eligible key; otherwise a refused key that stands in. The
/// chosen key goes first, in the order of precedence. The other members' keys whose
/// proofs are not correct are no longer listed: those keys did not sign.
pub(crate) fn choose_caller_key<F: Fn(KeyType<'_>) -> bool>(
    hints: &KeyHints,
    caller: &CallerKeys<'_, F>,
    resolution: &mut Resolution,
) {
    let header_kid = hints
        .kid
        .as_deref()
        .map(|kid| resolve_kid(kid, hints.issuer.as_deref()));
    let strict = caller.set.checks == KeySetChecks::Strict;
    let listed = where_listed(&resolution.keys);
    let standings: Vec<Standing<'_>> = caller
        .set
        .members
        .iter()
        .map(|member| {
            let key = listed.get(&member.index).copied();
            let check = check_member(member, caller.algorithm);
            let kid_differs =
                matches!((&member.kid, &header_kid), (Some(own), Some(header)) if own != header);
            let refused_by_checks =
                strict && (kid_differs || matches!(check, MemberCheck::Alias { .. }));
            Standing {
                member,
                key,
                correct: key
                    .and_then(|i| resolution.keys.get(i))
                    .is_some_and(ProofKey::correct),
                eligible: (caller.takes)(member.key_type())
                    && !matches!(check, MemberCheck::Excluded(_))
                    && !refused_by_checks,
                check,
                kid_differs,
            }
        })
        .collect();
    let mut correct: Vec<usize> = standings
        .iter()
        .filter(|s| s.eligible && s.correct)
        .filter_map(|s| s.key)
        .collect();
    correct.sort_unstable();
    correct.dedup();
    member_findings(
        &standings,
        !correct.is_empty(),
        strict,
        caller,
        header_kid.as_deref(),
        resolution,
    );
    let issuer = resolution
        .keys
        .iter()
        .position(|k| k.report.kinds.contains(&KeySource::IssuerIdentifier));
    let chosen = match correct.as_slice() {
        [one] => Some(*one),
        // Two different keys with correct proofs, which only a crafted key gives: verify
        // fails, and the key consulted does not depend on the members' order.
        [_, _, ..] => issuer
            .filter(|i| correct.contains(i))
            .or_else(|| least_thumbprint(&correct, resolution)),
        [] => issuer
            .filter(|&i| standings.iter().any(|s| s.eligible && s.key == Some(i)))
            .or_else(|| sole_eligible_key(&standings, caller, resolution)),
    };
    let consulted =
        chosen.unwrap_or_else(|| stand_in(header_kid, caller.algorithm_refused, resolution));
    let holders = Holders::of_each(&standings, resolution.keys.len());
    let keys = std::mem::take(&mut resolution.keys);
    let mut first = None;
    let mut rest = Vec::with_capacity(keys.len());
    for (index, mut key) in keys.into_iter().enumerate() {
        if index == consulted {
            key.caller = Some(CallerPart::Consulted);
            first = Some(key);
            continue;
        }
        if key.caller == Some(CallerPart::Listed) {
            let alone = key.report.kinds == [KeySource::CallerSupplied];
            match (key.correct(), alone) {
                (false, true) => continue,
                // The issuer key or an embedded key, which no member's key verifies.
                (false, false) => {
                    key.report.kinds.retain(|&k| k != KeySource::CallerSupplied);
                    key.report.members.clear();
                    key.caller = None;
                }
                (true, true) => {
                    key.report.refused = holders.get(index).copied().and_then(Holders::refusal);
                }
                // Refusing the issuer key or an embedded key for a member's parameters
                // would be wrong: the member's finding says why it is not eligible.
                (true, false) => {}
            }
        }
        rest.push(key);
    }
    resolution.keys = first.into_iter().chain(rest).collect();
}

/// The findings for each member whose key's proof is correct: its own parameters that
/// exclude the algorithm, its `alg` alias, and its `kid` that is not the header's. One
/// that makes the member not eligible is an error when no eligible member's key gives a
/// correct proof, and a warning otherwise; with lenient checks, the alias and the `kid`
/// leave the member eligible, and are warnings (DEVELOPMENT-PLAN.md, milestone 2, decided
/// 2026-11-24). The others' keys did not sign, so they are not named.
fn member_findings<F: Fn(KeyType<'_>) -> bool>(
    standings: &[Standing<'_>],
    eligible_correct: bool,
    strict: bool,
    caller: &CallerKeys<'_, F>,
    header_kid: Option<&str>,
    resolution: &mut Resolution,
) {
    let ineligible = if eligible_correct {
        Severity::Warning
    } else {
        Severity::Error
    };
    let checked = if strict {
        ineligible
    } else {
        Severity::Warning
    };
    let declared = caller.algorithm.unwrap_or_default();
    let mut findings = Vec::new();
    for standing in standings.iter().filter(|s| s.correct) {
        let Some(key) = standing.key.and_then(|i| resolution.keys.get(i)) else {
            continue;
        };
        let member = Box::new(standing.member.reference());
        // `member` names the one the finding is about, and `verify.key_set_key_repeated`
        // names every member holding the key.
        let reference = || key.report.reference_without_members();
        match &standing.check {
            MemberCheck::Excluded(exclusion) => findings.push((
                ineligible,
                FindingDetail::CallerKeyExcluded {
                    key: reference(),
                    member: member.clone(),
                    exclusion: exclusion.clone(),
                    algorithm: declared.to_owned(),
                },
            )),
            MemberCheck::Alias { alg } => findings.push((
                checked,
                FindingDetail::CallerKeyAlgAlias {
                    key: reference(),
                    member: member.clone(),
                    alg: alg.clone(),
                    declared: declared.to_owned(),
                },
            )),
            MemberCheck::Allowed => {}
        }
        if let (true, Some(header_kid)) = (standing.kid_differs, header_kid) {
            findings.push((
                checked,
                FindingDetail::KeySetKidNotHeaderKid {
                    key: reference(),
                    member,
                    header_kid: header_kid.to_owned(),
                },
            ));
        }
    }
    resolution
        .findings
        .extend(findings.into_iter().map(|(severity, detail)| {
            Finding::new(Phase::Verify, Attribution::Policy, severity, detail)
        }));
}

/// What the members holding one listed key say of it: whether any is eligible, and whether
/// any is not for each reason.
#[derive(Clone, Copy, Default)]
struct Holders {
    eligible: bool,
    excluded: bool,
    alias: bool,
    kid_differs: bool,
}

impl Holders {
    /// For each of `keys` listed keys, by position, what its members say of it: one pass over
    /// the members, however many keys there are.
    fn of_each(standings: &[Standing<'_>], keys: usize) -> Vec<Holders> {
        let mut each = vec![Holders::default(); keys];
        for standing in standings {
            if let Some(holders) = standing.key.and_then(|i| each.get_mut(i)) {
                holders.eligible |= standing.eligible;
                holders.excluded |= matches!(standing.check, MemberCheck::Excluded(_));
                holders.alias |= matches!(standing.check, MemberCheck::Alias { .. });
                holders.kid_differs |= standing.kid_differs;
            }
        }
        each
    }

    /// Why a listed key whose proof is correct may not decide, when no member holding it is
    /// eligible: its own parameters, then the alias, then the `kid`, which only strict checks
    /// refuse. `None` when a member holding it is eligible, as when two different keys give
    /// correct proofs.
    fn refusal(self) -> Option<Refusal> {
        if self.eligible {
            None
        } else if self.excluded {
            Some(Refusal::ExcludedByMember)
        } else if self.alias {
            Some(Refusal::AlgAlias)
        } else if self.kid_differs {
            Some(Refusal::KidNotHeaderKid)
        } else {
            None
        }
    }
}

/// Of keys whose proofs are correct, the one with the least thumbprint.
fn least_thumbprint(keys: &[usize], resolution: &Resolution) -> Option<usize> {
    keys.iter().copied().min_by_key(|&i| {
        resolution
            .keys
            .get(i)
            .and_then(|k| k.report.thumbprint.clone())
    })
}

/// The key that every eligible member holds, when there is one: two members holding one
/// key are one. A key vcrd cannot use, such as one on secp256k1, is listed now, refused,
/// with the finding that says why: error when it decides, warning when it does not.
fn sole_eligible_key<F: Fn(KeyType<'_>) -> bool>(
    standings: &[Standing<'_>],
    caller: &CallerKeys<'_, F>,
    resolution: &mut Resolution,
) -> Option<usize> {
    let eligible: Vec<&Standing<'_>> = standings.iter().filter(|s| s.eligible).collect();
    let first = eligible.first()?.member;
    if !eligible.iter().all(|s| s.member.same_key(first)) {
        return None;
    }
    if let Some(index) = eligible.iter().find_map(|s| s.key) {
        return Some(index);
    }
    let mut report = member_report(first, caller.show_secrets);
    report.members = caller
        .set
        .members
        .iter()
        .filter(|m| m.same_key(first))
        .map(KeySetMember::reference)
        .collect();
    report.refused = Some(Refusal::TypeUnsupported);
    let index = resolution
        .keys
        .iter()
        .position(|k| k.report.thumbprint.is_some() && k.report.thumbprint == report.thumbprint)
        .unwrap_or(resolution.keys.len());
    join(resolution, index, report, None);
    let key = resolution.keys.get(index)?.report.reference();
    let key_type = first.key_type();
    resolution.findings.push(Finding::error(
        Phase::Verify,
        Attribution::Vcrd,
        FindingDetail::CallerKeyTypeUnsupported {
            key,
            kty: key_type.kty.to_owned(),
            crv: key_type.crv.map(str::to_owned),
        },
    ));
    let pushed = resolution.findings.len().saturating_sub(1);
    if let Some(joined) = resolution.keys.get_mut(index) {
        joined.refusals.push(pushed);
    }
    Some(index)
}

/// The refused caller-supplied key that stands in when none is chosen, so that the rules
/// never fall back to the issuer key alone, with the finding that says why. When the
/// suite refuses the algorithm itself, no member's proof was made, so the finding's claim,
/// that no member's key gives a correct proof, was not tested: the suite's finding says
/// why the key has no proof instead (DEVELOPMENT-PLAN.md, milestone 2, decided
/// 2026-11-28).
fn stand_in(
    header_kid: Option<String>,
    algorithm_refused: bool,
    resolution: &mut Resolution,
) -> usize {
    if !algorithm_refused {
        resolution.findings.push(Finding::error(
            Phase::Verify,
            Attribution::Policy,
            FindingDetail::CallerKeyNotFound { kid: header_kid },
        ));
    }
    let report = KeyReport {
        refused: Some(Refusal::CallerKeyNotFound),
        ..KeyReport::new(KeySource::CallerSupplied)
    };
    resolution.keys.push(ProofKey::new(report, None));
    resolution.keys.len().saturating_sub(1)
}

/// Joins a member's key to the one listed at `at`, which has the same thumbprint: one key,
/// with every kind it is and every member holding it. With none listed there yet, lists it.
fn join(resolution: &mut Resolution, at: usize, report: KeyReport, key: Option<PublicKey>) {
    match resolution.keys.get_mut(at) {
        None => resolution.keys.push(ProofKey {
            caller: Some(CallerPart::Listed),
            ..ProofKey::new(report, key.map(Key::Public))
        }),
        Some(existing) => {
            if !existing.report.kinds.contains(&KeySource::CallerSupplied) {
                existing.report.kinds.insert(0, KeySource::CallerSupplied);
                existing.caller = Some(CallerPart::Listed);
            }
            existing.report.members.extend(report.members);
        }
    }
}

/// Adds a symmetric member to the key listed at `at`, which HMAC makes the same key under
/// the declared algorithm (RFC 2104 §2; DEVELOPMENT-PLAN.md, milestone 2, decided
/// 2026-12-04). With none listed there yet, lists it. The listed key keeps the shortest `k`
/// of its members, so that their order does not show. Only the caller's key set holds
/// symmetric keys, so none is an issuer or embedded key.
fn join_symmetric(resolution: &mut Resolution, at: usize, report: KeyReport, key: SymmetricKey) {
    match resolution.keys.get_mut(at) {
        None => resolution.keys.push(ProofKey {
            caller: Some(CallerPart::Listed),
            ..ProofKey::new(report, Some(Key::Symmetric(key)))
        }),
        Some(listed) => {
            if matches!(&listed.key, Some(Key::Symmetric(shortest)) if key.precedes(shortest)) {
                listed.key = Some(Key::Symmetric(key));
                listed.report.secret = report.secret;
            }
            listed.report.members.extend(report.members);
        }
    }
}

/// A member as a caller-supplied key: the member, its thumbprint and JWK, or, for a
/// symmetric key, its `kty` and its secret, shown only when `show_secrets`.
fn member_report(member: &KeySetMember, show_secrets: bool) -> KeyReport {
    let report = KeyReport {
        members: vec![member.reference()],
        ..KeyReport::new(KeySource::CallerSupplied)
    };
    match &member.key {
        MemberKey::Public(jwk) => KeyReport {
            thumbprint: Some(jwk.thumbprint.clone()),
            jwk: Some(jwk.public.clone()),
            ..report
        },
        // No thumbprint: it would be a hash of the secret.
        MemberKey::Symmetric { k, .. } => KeyReport {
            jwk: Some(PublicJwk {
                members: vec![("kty", "oct".to_owned())],
            }),
            secret: Some(KeySecret {
                parameter: "k",
                value: show_secrets.then(|| k.reveal()),
            }),
            ..report
        },
    }
}

/// What a member's own parameters say of the declared algorithm.
enum MemberCheck {
    Allowed,
    /// `alg` names the declared algorithm by its other name.
    Alias {
        alg: String,
    },
    Excluded(MemberExclusion),
}

/// A member's own `use`, `key_ops` and `alg` against the declared algorithm (RFC 8725
/// §3.1; RFC 7517 §4.2–4.4). With an Ed25519 key, `EdDSA` and `Ed25519` name one
/// algorithm (RFC 8037 §3.1; RFC 9864 §2.2; DEVELOPMENT-PLAN.md, milestone 2, decided
/// 2026-11-19). With no declared algorithm, `alg` is not compared: the suite already
/// refuses the proof.
fn check_member(member: &KeySetMember, algorithm: Option<&str>) -> MemberCheck {
    if let Some(value) = member.key_use.as_ref().filter(|u| *u != "sig") {
        return MemberCheck::Excluded(MemberExclusion::Use {
            value: value.clone(),
        });
    }
    if let Some(ops) = member
        .key_ops
        .as_ref()
        .filter(|ops| !ops.iter().any(|op| op == "verify"))
    {
        return MemberCheck::Excluded(MemberExclusion::KeyOps { ops: ops.clone() });
    }
    let (Some(alg), Some(declared)) = (member.alg.as_deref(), algorithm) else {
        return MemberCheck::Allowed;
    };
    let ed25519 = member.key_type()
        == KeyType {
            kty: "OKP",
            crv: Some("Ed25519"),
        };
    let names = [alg, declared];
    if alg == declared {
        MemberCheck::Allowed
    } else if ed25519 && names.contains(&"EdDSA") && names.contains(&"Ed25519") {
        MemberCheck::Alias {
            alg: alg.to_owned(),
        }
    } else {
        MemberCheck::Excluded(MemberExclusion::Alg {
            alg: alg.to_owned(),
        })
    }
}

/// A `kid` as inspect resolves it against the issuer: a relative DID URL against a DID
/// issuer (DID Core §3.2.2), anything else as written.
pub(crate) fn resolve_kid(kid: &str, issuer: Option<&str>) -> String {
    match issuer {
        Some(issuer) if issuer.starts_with("did:") && kid.starts_with('#') => {
            format!("{issuer}{kid}")
        }
        _ => kid.to_owned(),
    }
}

/// The method-specific identifier of a `kid` that is a `did:key` DID URL, such as
/// `did:key:z6Mk…#z6Mk…`: the key is the DID's, whatever the fragment.
pub(crate) fn did_key_kid(kid: &str) -> Option<&str> {
    kid.strip_prefix("did:key:")?.split('#').next()
}

/// A `did:key` `kid` as an embedded key, at `header.kid` (DEVELOPMENT-PLAN.md, milestone
/// 2, decided 2026-11-16): one key with the `jwk` when their thumbprints are equal,
/// another embedded key otherwise. A `did:key` that does not decode gives no key.
fn add_kid_key(identifier: &str, resolution: &mut Resolution) {
    let (key, jwk, refused) = match decode_did_key(identifier) {
        Err(_) => return,
        Ok(DidKey::Usable(key)) => {
            let jwk = key.jwk();
            (Some(key), Some(jwk), None)
        }
        Ok(DidKey::Unusable { .. }) => (None, None, Some(Refusal::TypeUnsupported)),
        Ok(DidKey::NotForSigning { .. }) => (None, None, Some(Refusal::NotForSigning)),
    };
    let thumbprint = jwk.as_ref().map(PublicJwk::thumbprint);
    let same_as_jwk = resolution.keys.iter().any(|k| {
        k.report.kinds.contains(&KeySource::CredentialEmbedded)
            && k.report.thumbprint.is_some()
            && k.report.thumbprint == thumbprint
    });
    if same_as_jwk {
        return;
    }
    let report = KeyReport {
        location: Some("header.kid"),
        thumbprint,
        jwk,
        refused,
        ..KeyReport::new(KeySource::CredentialEmbedded)
    };
    let admitted = admit(resolution, report, key);
    resolution.keys.push(admitted);
}

/// A key from the issuer identifier or the credential, as it enters resolution: refused,
/// with no proof and `verify.weak_key`, when it meets one of its type's weak-key criteria
/// (ARCHITECTURE §8, "Weak keys"; DEVELOPMENT-PLAN.md, milestone 2, decided 2026-11-29).
/// The finding is an error, which the runner makes a warning when the key does not
/// decide. A key set member's is checked when the set is read.
fn admit(resolution: &mut Resolution, report: KeyReport, key: Option<PublicKey>) -> ProofKey {
    let Some(criterion) = key.as_ref().and_then(PublicKey::weakness) else {
        return ProofKey::new(report, key.map(Key::Public));
    };
    refuse(
        resolution,
        report,
        Refusal::WeakKey,
        Attribution::Input,
        |key| FindingDetail::WeakKey { key, criterion },
    )
}

/// A key refused for a property of its own, with no proof, and the finding that says why:
/// an error, which the runner makes a warning when the key does not decide.
fn refuse(
    resolution: &mut Resolution,
    report: KeyReport,
    refusal: Refusal,
    attribution: Attribution,
    detail: impl FnOnce(Box<KeyRef>) -> FindingDetail,
) -> ProofKey {
    let mut refused = ProofKey::new(
        KeyReport {
            refused: Some(refusal),
            ..report
        },
        None,
    );
    refused.refusals.push(resolution.findings.len());
    resolution.findings.push(Finding::error(
        Phase::Verify,
        attribution,
        detail(refused.report.reference()),
    ));
    refused
}

/// Records the embedded key (ARCHITECTURE §8): one key with the issuer key when their
/// thumbprints are equal, and a warning when the two differ. An issuer key vcrd cannot
/// decode has no thumbprint to compare. The runner adds its proof's result.
fn compare_embedded(embedded: &EmbeddedKey, resolution: &mut Resolution) {
    let report = KeyReport {
        location: Some(embedded.location),
        thumbprint: Some(embedded.jwk.thumbprint.clone()),
        jwk: Some(embedded.jwk.public.clone()),
        refused: (embedded.jwk.key == Err(Unusable::Unsupported))
            .then_some(Refusal::TypeUnsupported),
        ..KeyReport::new(KeySource::CredentialEmbedded)
    };
    let issuer_key = resolution
        .keys
        .iter_mut()
        .find(|k| k.report.kinds.contains(&KeySource::IssuerIdentifier))
        .filter(|k| k.report.thumbprint.is_some());
    match issuer_key {
        Some(issuer) if issuer.report.thumbprint == report.thumbprint => {
            issuer.report.kinds.push(KeySource::CredentialEmbedded);
            issuer.report.location = report.location;
        }
        issuer => {
            if let Some(issuer) = issuer {
                resolution.findings.push(Finding::new(
                    Phase::Verify,
                    Attribution::Input,
                    Severity::Warning,
                    FindingDetail::EmbeddedKeyMismatch {
                        embedded_key: report.reference(),
                        key: issuer.report.reference(),
                    },
                ));
            }
            let admitted = match &embedded.jwk.key {
                Ok(key) => admit(resolution, report, Some(key.clone())),
                Err(Unusable::Unsupported) => ProofKey::new(report, None),
                // The caller's limit, which the caller can raise (ARCHITECTURE §10 [Q4]).
                &Err(Unusable::TooLarge { bits, limit }) => refuse(
                    resolution,
                    report,
                    Refusal::TooLarge,
                    Attribution::Policy,
                    |key| FindingDetail::KeyTooLarge { key, bits, limit },
                ),
            };
            resolution.keys.push(admitted);
        }
    }
}

/// The key the issuer identifier encodes, when it is a `did:key`. An issuer whose key
/// vcrd cannot obtain is recorded, not reported: whether that is an error depends on
/// whether another key decides, which is the runner's to say.
fn from_issuer(issuer: &str) -> Resolution {
    let Some(identifier) = issuer.strip_prefix("did:key:") else {
        return Resolution {
            unobtained: Some(UnobtainedIssuer {
                issuer: issuer.to_owned(),
                method: method_of(issuer),
            }),
            ..Resolution::default()
        };
    };
    match decode_did_key(identifier) {
        Err(problem) => Resolution::failed(Finding::error(
            Phase::Verify,
            Attribution::Input,
            FindingDetail::DidKeyUndecodable { problem },
        )),
        // A key vcrd names, or does not know, but cannot use is still the issuer key:
        // refused, with no thumbprint, since vcrd does not decode it (ARCHITECTURE §8).
        Ok(DidKey::Unusable { codec, name }) => refused_did_key(
            Refusal::TypeUnsupported,
            Finding::error(
                Phase::Verify,
                Attribution::Vcrd,
                FindingDetail::DidKeyCodecUnsupported { codec, name },
            ),
        ),
        Ok(DidKey::NotForSigning { codec, name }) => refused_did_key(
            Refusal::NotForSigning,
            Finding::error(
                Phase::Verify,
                Attribution::Input,
                FindingDetail::DidKeyNotForSigning { codec, name },
            ),
        ),
        Ok(DidKey::Usable(key)) => {
            let jwk = key.jwk();
            let report = KeyReport {
                method: Some("did:key"),
                thumbprint: Some(jwk.thumbprint()),
                jwk: Some(jwk),
                ..KeyReport::new(KeySource::IssuerIdentifier)
            };
            let mut resolution = Resolution::default();
            let admitted = admit(&mut resolution, report, Some(key));
            resolution.keys.push(admitted);
            resolution
        }
    }
}

/// A `did:key` issuer key refused for its type, with the finding that says why.
fn refused_did_key(refusal: Refusal, finding: Finding) -> Resolution {
    Resolution {
        findings: vec![finding],
        keys: vec![ProofKey {
            report: KeyReport {
                method: Some("did:key"),
                refused: Some(refusal),
                ..KeyReport::new(KeySource::IssuerIdentifier)
            },
            key: None,
            caller: None,
            // The one finding, which refuses it.
            refusals: vec![0],
            proved: None,
        }],
        unobtained: None,
    }
}

/// `did:web` for a DID, the scheme for any other URL.
fn method_of(identifier: &str) -> String {
    let mut parts = identifier.splitn(3, ':');
    match (parts.next(), parts.next()) {
        (Some("did"), Some(method)) => format!("did:{method}"),
        (Some(scheme), Some(_)) => scheme.to_owned(),
        _ => identifier.to_owned(),
    }
}

enum DidKey {
    /// The key, which may still be weak.
    Usable(PublicKey),
    /// A key type vcrd can name, or not, but cannot use.
    Unusable {
        codec: u64,
        name: Option<&'static str>,
    },
    /// A key-agreement key, which no verifier may use for a signature.
    NotForSigning { codec: u64, name: &'static str },
}

/// The multicodec key types ARCHITECTURE §8 lists that vcrd cannot yet use.
const NAMED_CODECS: &[(u64, &str)] = &[
    (0xe7, "secp256k1-pub"),
    (0x1205, "rsa-pub"),
    (0x1203, "ed448-pub"),
];

/// The multicodec key types for key agreement, which RFC 8037 §3.2 forbids for signing.
const KEY_AGREEMENT_CODECS: &[(u64, &str)] = &[(0xec, "x25519-pub"), (0x1204, "x448-pub")];

const ED25519_PUB: u64 = 0xed;

/// Decodes the method-specific identifier of a `did:key`: multibase base58btc
/// (prefix `z`), then an unsigned-varint multicodec prefix naming the key type
/// (ARCHITECTURE §8).
fn decode_did_key(identifier: &str) -> Result<DidKey, DidKeyProblem> {
    // did:key v0.9's Create algorithm reads the component before the multibase value
    // as a version; its syntax has none.
    if identifier.contains(':') {
        return Err(DidKeyProblem::VersionPresent);
    }
    let encoded = identifier
        .strip_prefix('z')
        .ok_or(DidKeyProblem::NotBase58btc)?;
    let bytes = bs58::decode(encoded)
        .into_vec()
        .map_err(|_| DidKeyProblem::Base58Invalid)?;
    let (codec, key) =
        unsigned_varint::decode::u64(&bytes).map_err(|_| DidKeyProblem::CodecInvalid)?;
    if let Some(&(codec, name)) = KEY_AGREEMENT_CODECS.iter().find(|(c, _)| *c == codec) {
        return Ok(DidKey::NotForSigning { codec, name });
    }
    if let Some(&(crv, _, length)) = EC_CURVES.iter().find(|(_, c, _)| *c == codec) {
        // A compressed SEC1 point, the form did:key v0.9 and the multicodec registry give:
        // `0x02` or `0x03`, then x (SEC 1 v2.0 §2.3.3).
        let expected = 1 + length;
        if key.len() != expected {
            return Err(DidKeyProblem::KeyLength {
                expected,
                found: key.len(),
            });
        }
        // `sec1` also reads 0x05, a "compact" point of x alone, at this length, which SEC 1
        // v2.0 §2.3.4 does not define and would give a key a second `did:key`.
        if !matches!(key.first(), Some(0x02 | 0x03)) {
            return Err(DidKeyProblem::PointInvalid);
        }
        return ec_key(crv, key)
            .map(DidKey::Usable)
            .ok_or(DidKeyProblem::PointInvalid);
    }
    if codec != ED25519_PUB {
        let name = NAMED_CODECS
            .iter()
            .find(|(c, _)| *c == codec)
            .map(|(_, n)| *n);
        return Ok(DidKey::Unusable { codec, name });
    }
    let key: &[u8; 32] = key.try_into().map_err(|_| DidKeyProblem::KeyLength {
        expected: 32,
        found: key.len(),
    })?;
    Ok(DidKey::Usable(PublicKey::Ed25519(ed25519_key(key)?)))
}

/// RSA keys for tests, of any length.
#[cfg(test)]
pub(crate) mod test_rsa {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    /// An odd integer exactly `bits` long, as a modulus. It is not a product of two
    /// primes, but a public key's checks see only its length, that it is odd, and that the
    /// exponent is less than it, and no proof is made with it.
    pub(crate) fn modulus(bits: usize) -> Vec<u8> {
        let mut n = vec![0; bits.div_ceil(8)];
        n[0] = 1 << ((bits - 1) % 8);
        *n.last_mut().unwrap() |= 1;
        n
    }

    /// An RSA key as a JWK, with `n` and `e` as given.
    pub(crate) fn jwk_text(n: &str, e: &str) -> String {
        format!(r#"{{"kty": "RSA", "n": "{n}", "e": "{e}"}}"#)
    }

    /// An RSA key as a JWK, with a [`modulus`] `bits` long and the exponent 65537.
    pub(crate) fn jwk_of_length(bits: usize) -> String {
        jwk_text(&URL_SAFE_NO_PAD.encode(modulus(bits)), "AQAB")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key_set::test_sets;

    /// RFC 8037 appendix A.2's public key.
    const RFC8037_X: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";

    fn did_key(codec_prefix: &[u8], key: &[u8]) -> String {
        let bytes = [codec_prefix, key].concat();
        format!("did:key:z{}", bs58::encode(bytes).into_string())
    }

    fn rfc8037_key() -> [u8; 32] {
        URL_SAFE_NO_PAD
            .decode(RFC8037_X)
            .unwrap()
            .try_into()
            .unwrap()
    }

    /// Two different eligible keys with correct proofs, which only a crafted key gives
    /// and no Ed25519 input can: the key consulted is the issuer key when it is one of
    /// them, and otherwise the one with the least thumbprint, whatever the members' order
    /// (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-11-24).
    #[test]
    fn of_two_correct_keys_the_one_consulted_does_not_depend_on_order() {
        use crate::context::Limits;
        let x = |seed: u8| {
            let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
            URL_SAFE_NO_PAD.encode(key.verifying_key().as_bytes())
        };
        let jwk = |x: &str| format!(r#"{{"kty": "OKP", "crv": "Ed25519", "x": "{x}"}}"#);
        let issuer = format!("did:key:z{}", {
            let key = URL_SAFE_NO_PAD.decode(x(3)).unwrap();
            bs58::encode([&[0xed, 0x01][..], &key].concat()).into_string()
        });
        let consulted = |members: &[u8], with_issuer: bool| {
            let members: Vec<String> = members.iter().map(|&seed| jwk(&x(seed))).collect();
            let text = format!(r#"{{"keys": [{}]}}"#, members.join(", "));
            let set =
                KeySet::parse(text.as_bytes(), &Limits::default(), KeySetChecks::Strict).unwrap();
            let caller = CallerKeys {
                set: &set,
                algorithm: Some("Ed25519"),
                takes: |_: KeyType<'_>| true,
                algorithm_refused: false,
                show_secrets: false,
            };
            let hints = KeyHints {
                issuer: with_issuer.then(|| issuer.clone()),
                ..KeyHints::default()
            };
            let mut resolution = resolve(&hints);
            add_members(&caller, &mut resolution);
            for key in &mut resolution.keys {
                key.proved = Some((ProofOutcome::Correct { disclosed: None }, Vec::new()));
            }
            choose_caller_key(&hints, &caller, &mut resolution);
            let [first, ..] = resolution.keys.as_slice() else {
                panic!("keys: {:?}", resolution.keys)
            };
            assert_eq!(first.caller, Some(CallerPart::Consulted));
            first.report.thumbprint.clone().unwrap()
        };
        let thumbprint = |seed: u8| {
            let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
            PublicKey::Ed25519(key.verifying_key()).thumbprint()
        };
        let least = thumbprint(1).min(thumbprint(2));
        assert_eq!(consulted(&[1, 2], false), least);
        assert_eq!(consulted(&[2, 1], false), least);
        assert_eq!(consulted(&[1, 2, 3], true), thumbprint(3));
        assert_eq!(consulted(&[3, 2, 1], true), thumbprint(3));
    }

    /// HMAC treats some different `k` as the same key (RFC 2104 §2): a key and that key
    /// with a zero octet appended, or a key longer than the hash's block and its hash.
    /// Members holding such keys are listed as one key with the shorter `k`, whichever
    /// member comes first (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-12-04).
    #[test]
    fn hmac_equivalent_members_are_listed_as_one_key() {
        let k = |octets: &[u8]| URL_SAFE_NO_PAD.encode(octets);
        let short = [7u8; 20];
        let appended = [&short[..], &[0]].concat();
        let long = [9u8; 100];
        let digest = Sha256::digest(long).to_vec();
        let listed = |algorithm: &'static str, members: &[&[u8]]| {
            let members: Vec<String> = members
                .iter()
                .map(|m| format!(r#"{{"kty": "oct", "k": "{}"}}"#, k(m)))
                .collect();
            let text = format!(r#"{{"keys": [{}]}}"#, members.join(", "));
            let set =
                KeySet::parse(text.as_bytes(), &Limits::default(), KeySetChecks::Lenient).unwrap();
            let caller = CallerKeys {
                set: &set,
                algorithm: Some(algorithm),
                takes: |key_type: KeyType<'_>| key_type.kty == "oct",
                algorithm_refused: false,
                show_secrets: true,
            };
            let mut resolution = Resolution::default();
            add_members(&caller, &mut resolution);
            resolution
                .keys
                .iter()
                .map(|key| {
                    let Some(Key::Symmetric(symmetric)) = &key.key else {
                        panic!("{algorithm}: {key:?}")
                    };
                    let indexes: Vec<usize> = key.report.members.iter().map(|m| m.index).collect();
                    let secret = key.report.secret.as_ref().and_then(|s| s.value.clone());
                    (indexes, symmetric.bits(), secret)
                })
                .collect::<Vec<_>>()
        };
        let spelled = |octets: &[u8]| Some(Revealed::String(k(octets)));
        // A key and that key with a zero octet appended, in either order, and a key twice:
        // one key, the short one, under every HMAC algorithm.
        for algorithm in ["HS256", "HS384", "HS512"] {
            let (short, appended) = (&short[..], &appended[..]);
            for members in [[short, appended], [appended, short], [short, short]] {
                assert_eq!(
                    listed(algorithm, &members),
                    [(vec![0, 1], 160, spelled(short))],
                    "{algorithm}"
                );
            }
        }
        // A 100-octet key and its SHA-256 hash: one key under HS256, whose 64-octet block
        // makes HMAC hash the long key; two under HS384, whose 128-octet block does not.
        let (long, digest) = (&long[..], &digest[..]);
        assert_eq!(
            listed("HS256", &[long, digest]),
            [(vec![0, 1], 256, spelled(digest))]
        );
        assert_eq!(
            listed("HS384", &[long, digest]),
            [
                (vec![0], 800, spelled(long)),
                (vec![1], 256, spelled(digest))
            ]
        );
    }

    /// What the result says of a listed key: its kinds, its members' positions, its
    /// thumbprint, and a symmetric key's octets and its `k`.
    type Listed = (
        Vec<KeySource>,
        Vec<usize>,
        Option<String>,
        Option<Vec<u8>>,
        Option<Revealed>,
    );

    fn listed(key: &ProofKey) -> Listed {
        let octets = match &key.key {
            Some(Key::Symmetric(symmetric)) => Some(symmetric.octets().to_vec()),
            _ => None,
        };
        (
            key.report.kinds.clone(),
            key.report.members.iter().map(|m| m.index).collect(),
            key.report.thumbprint.clone(),
            octets,
            key.report.secret.as_ref().and_then(|s| s.value.clone()),
        )
    }

    /// The keys [`add_members`] should list after `keys`, the simple way: for each member, a
    /// search of the keys listed so far, which the maps replaced (DEVELOPMENT-PLAN.md,
    /// milestone 3, decided 2026-12-26).
    fn simply_added(
        mut keys: Vec<Listed>,
        members: &[KeySetMember],
        algorithm: Option<&str>,
    ) -> Vec<Listed> {
        for member in members {
            match &member.key {
                MemberKey::Public(jwk) if jwk.key.is_err() => {}
                MemberKey::Public(jwk) => {
                    let thumbprint = Some(jwk.thumbprint.clone());
                    match keys.iter_mut().find(|key| key.2 == thumbprint) {
                        Some((kinds, members, ..)) => {
                            if !kinds.contains(&KeySource::CallerSupplied) {
                                kinds.insert(0, KeySource::CallerSupplied);
                            }
                            members.push(member.index);
                        }
                        None => keys.push((
                            vec![KeySource::CallerSupplied],
                            vec![member.index],
                            thumbprint,
                            None,
                            None,
                        )),
                    }
                }
                MemberKey::Symmetric { key, .. } => {
                    let one_key = |octets: &[u8]| {
                        let other = SymmetricKey::new(octets.to_vec());
                        match algorithm.and_then(|a| key.hmac_block_key(a)) {
                            Some(own) => other.hmac_block_key(algorithm.unwrap()) == Some(own),
                            None => key.octets() == octets,
                        }
                    };
                    let k = Some(Revealed::String(URL_SAFE_NO_PAD.encode(key.octets())));
                    let same = |listed: &&mut Listed| listed.3.as_deref().is_some_and(one_key);
                    match keys.iter_mut().find(same) {
                        Some((_, members, _, octets, secret)) => {
                            members.push(member.index);
                            if key.precedes(&SymmetricKey::new(octets.clone().unwrap())) {
                                *octets = Some(key.octets().to_vec());
                                *secret = k;
                            }
                        }
                        None => keys.push((
                            vec![KeySource::CallerSupplied],
                            vec![member.index],
                            None,
                            Some(key.octets().to_vec()),
                            k,
                        )),
                    }
                }
            }
        }
        keys
    }

    proptest::proptest! {
        /// Maps of where each key is listed give what searching the keys listed so far does,
        /// for the members' keys, for an issuer key that is one of them or is not, and for
        /// each member's key once all are listed.
        #[test]
        fn members_are_listed_as_searching_for_each_key_lists_them(
            text in test_sets::random_set(),
            algorithm in proptest::sample::select(vec![
                None, Some("Ed25519"), Some("HS256"), Some("HS384"), Some("HS512"),
            ]),
            issuer in proptest::option::of(1u8..=4),
        ) {
            let set = KeySet::parse(text.as_bytes(), &Limits::default(), KeySetChecks::Lenient)
                .unwrap();
            let caller = CallerKeys {
                set: &set,
                algorithm,
                takes: |_: KeyType<'_>| true,
                algorithm_refused: false,
                show_secrets: true,
            };
            let mut resolution = resolve(&KeyHints {
                issuer: issuer.map(|seed| did_key(&[0xed, 0x01], &test_sets::ed25519(seed))),
                ..KeyHints::default()
            });
            let before: Vec<Listed> = resolution.keys.iter().map(listed).collect();
            add_members(&caller, &mut resolution);
            let after: Vec<Listed> = resolution.keys.iter().map(listed).collect();
            proptest::prop_assert_eq!(after, simply_added(before, &set.members, algorithm));

            let listed = where_listed(&resolution.keys);
            for member in &set.members {
                let holds = |key: &ProofKey| {
                    key.report.members.iter().any(|m| m.index == member.index)
                };
                let searched = resolution.keys.iter().position(holds);
                proptest::prop_assert_eq!(listed.get(&member.index).copied(), searched);
            }
        }
    }

    /// Why the key at `index` may not decide, the simple way: a scan of every member for each
    /// key, which one pass over the members replaced.
    fn simply_refused(index: usize, standings: &[Standing<'_>]) -> Option<Refusal> {
        let holding: Vec<&Standing<'_>> =
            standings.iter().filter(|s| s.key == Some(index)).collect();
        if holding.iter().any(|s| s.eligible) {
            None
        } else if holding
            .iter()
            .any(|s| matches!(s.check, MemberCheck::Excluded(_)))
        {
            Some(Refusal::ExcludedByMember)
        } else if holding
            .iter()
            .any(|s| matches!(s.check, MemberCheck::Alias { .. }))
        {
            Some(Refusal::AlgAlias)
        } else if holding.iter().any(|s| s.kid_differs) {
            Some(Refusal::KidNotHeaderKid)
        } else {
            None
        }
    }

    proptest::proptest! {
        /// One pass over the members gives each key the refusal that scanning them for it
        /// does, whatever its members say of it, and none to a key no member holds, as one
        /// listed after the members were looked at.
        #[test]
        fn one_pass_over_the_members_refuses_as_scanning_them_for_each_key_does(
            members in proptest::collection::vec(
                (
                    proptest::option::of(0usize..4),
                    proptest::prelude::any::<bool>(),
                    0u8..3,
                    proptest::prelude::any::<bool>(),
                ),
                0..12,
            ),
        ) {
            let text = br#"{"keys": [{"kty": "oct", "k": "AAAA"}]}"#;
            let set = KeySet::parse(text, &Limits::default(), KeySetChecks::Lenient).unwrap();
            let standings: Vec<Standing<'_>> = members
                .into_iter()
                .map(|(key, eligible, check, kid_differs)| Standing {
                    member: &set.members[0],
                    key,
                    correct: true,
                    check: match check {
                        0 => MemberCheck::Allowed,
                        1 => MemberCheck::Alias { alg: "EdDSA".to_owned() },
                        _ => MemberCheck::Excluded(MemberExclusion::Use { value: "enc".to_owned() }),
                    },
                    kid_differs,
                    eligible,
                })
                .collect();
            let holders = Holders::of_each(&standings, 4);
            for index in 0..5 {
                proptest::prop_assert_eq!(
                    holders.get(index).copied().and_then(Holders::refusal),
                    simply_refused(index, &standings),
                    "key {}",
                    index
                );
            }
        }
    }

    /// [`SymmetricKey::key_under`] against `hmac` itself: two keys give the same MAC under an
    /// algorithm exactly when vcrd counts them one key. A key and that key with a zero
    /// octet appended are one while the longer fits the hash's block, 64 octets for SHA-256
    /// and 128 for SHA-384 and SHA-512; a key longer than the block is one with its hash
    /// (RFC 2104 §2).
    #[test]
    fn hmac_equivalent_keys_give_the_same_mac() {
        use hmac::{Hmac, KeyInit as _, Mac as _};
        let mac = |algorithm: &str, key: &[u8]| -> Vec<u8> {
            let message = b"vcrd: one HMAC key, two spellings";
            match algorithm {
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
                other => panic!("{other}"),
            }
        };
        let appended = |key: &[u8]| [key, &[0]].concat();
        let (a, b, c) = ([1u8; 63], [2u8; 64], [3u8; 129]);
        // Each pair, and the algorithms under which RFC 2104 makes it one key.
        let pairs: [(Vec<u8>, Vec<u8>, &[&str]); 5] = [
            (a.to_vec(), appended(&a), &["HS256", "HS384", "HS512"]),
            (b.to_vec(), appended(&b), &["HS384", "HS512"]),
            (c.to_vec(), Sha256::digest(c).to_vec(), &["HS256"]),
            (c.to_vec(), Sha384::digest(c).to_vec(), &["HS384"]),
            (c.to_vec(), Sha512::digest(c).to_vec(), &["HS512"]),
        ];
        for (first, second, one) in &pairs {
            let keys = (
                SymmetricKey::new(first.clone()),
                SymmetricKey::new(second.clone()),
            );
            for algorithm in HMAC_ALGORITHMS {
                let case = format!("{} and {} octets, {algorithm}", first.len(), second.len());
                let same_mac = mac(algorithm, first) == mac(algorithm, second);
                assert_eq!(same_mac, one.contains(&algorithm), "{case}: the MACs");
                let one_key =
                    keys.0.key_under(Some(algorithm)) == keys.1.key_under(Some(algorithm));
                assert_eq!(one_key, same_mac, "{case}: one key");
            }
        }
    }

    /// A symmetric key is a secret: its `Debug` shows its length alone (ARCHITECTURE §7).
    #[test]
    fn a_symmetric_keys_debug_shows_its_length_alone() {
        let key = Key::Symmetric(SymmetricKey::new(b"secret key material".to_vec()));
        assert_eq!(format!("{key:?}"), "Symmetric(SymmetricKey(152 bits))");
    }

    #[test]
    fn thumbprint_matches_rfc8037_a3() {
        let key = PublicKey::Ed25519(VerifyingKey::from_bytes(&rfc8037_key()).unwrap());
        assert_eq!(
            key.thumbprint(),
            "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
        );
    }

    #[test]
    fn resolves_an_ed25519_did_key() {
        let hints = KeyHints {
            issuer: Some(did_key(&[0xed, 0x01], &rfc8037_key())),
            kid: None,
            embedded: None,
        };
        let resolution = resolve(&hints);
        assert!(resolution.findings.is_empty(), "{:?}", resolution.findings);
        assert_eq!(
            kinds(&resolution),
            [(vec![KeySource::IssuerIdentifier], true)]
        );
        let report = &resolution.keys[0].report;
        assert_eq!(report.method, Some("did:key"));
        assert_eq!(
            report.thumbprint.as_deref(),
            Some("kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k")
        );
        assert_eq!(report.refused, None);
    }

    /// ARCHITECTURE §8, "Refused": a `did:key` of a key type vcrd names but cannot use,
    /// or of a key-agreement key, is a refused issuer key. vcrd does not decode it, so
    /// it has no thumbprint.
    #[test]
    fn a_did_key_vcrd_cannot_use_is_a_refused_issuer_key() {
        for (prefix, length, refusal) in [
            (&[0x83, 0x24][..], 57, Refusal::TypeUnsupported),
            (&[0xec, 0x01][..], 32, Refusal::NotForSigning),
        ] {
            let resolution = resolve_issuer(&did_key(prefix, &vec![9; length]));
            assert_eq!(resolution.findings.len(), 1, "{:?}", resolution.findings);
            let [key] = resolution.keys.as_slice() else {
                panic!("one key: {:?}", resolution.keys)
            };
            assert!(key.key.is_none());
            assert_eq!(
                key.report,
                KeyReport {
                    method: Some("did:key"),
                    refused: Some(refusal),
                    ..KeyReport::new(KeySource::IssuerIdentifier)
                }
            );
        }
    }

    /// Each distinct key resolution found: its kinds, and whether it may be a proof key.
    fn kinds(resolution: &Resolution) -> Vec<(Vec<KeySource>, bool)> {
        resolution
            .keys
            .iter()
            .map(|k| (k.report.kinds.clone(), k.key.is_some()))
            .collect()
    }

    /// The table's key columns, in its order: E, I and C.
    const KINDS: [KeySource; 3] = [
        KeySource::CredentialEmbedded,
        KeySource::IssuerIdentifier,
        KeySource::CallerSupplied,
    ];

    /// The table's columns E=I, E=C and I=C, as pairs of indexes into [`KINDS`].
    const PAIRS: [(usize, usize); 3] = [(0, 1), (0, 2), (1, 2)];

    /// A cell for a key, or a pair of keys, that is not present.
    const ABSENT: &str = "—";

    /// ARCHITECTURE §8's key and proof table: its header's cells, and each row's.
    fn key_and_proof_table(architecture: &str) -> (Vec<&str>, Vec<Vec<&str>>) {
        fn cells(line: &str) -> Vec<&str> {
            line.trim_matches('|').split('|').map(str::trim).collect()
        }
        let mut lines = architecture
            .lines()
            .skip_while(|l| !l.starts_with("| EIC |"));
        let header = cells(lines.next().unwrap());
        let rows = lines
            .take_while(|l| l.starts_with('|'))
            .filter(|l| !l.starts_with("|---"))
            .map(cells)
            .collect();
        (header, rows)
    }

    /// ARCHITECTURE §8's key and proof table against `decide`: its rows are every
    /// combination its preamble describes, once each, and each row's S? is what
    /// `decide` gives with each setting of the two opt-ins. The test reads the table, so
    /// that the table and the rules cannot disagree unnoticed.
    #[test]
    fn decide_agrees_with_every_row_of_the_key_and_proof_table() {
        let architecture =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../ARCHITECTURE.md"))
                .unwrap();
        let (header, rows) = key_and_proof_table(&architecture);
        // The cells before S? say which keys are present, which are the same key, and
        // which proofs are correct.
        let combination = header.iter().position(|&c| c == "S?").unwrap();
        let mut described: Vec<Vec<String>> = rows
            .iter()
            .map(|row| row[..combination].iter().map(|&c| c.to_owned()).collect())
            .collect();
        let mut expected = every_combination();
        described.sort();
        expected.sort();
        let missing: Vec<_> = expected.iter().filter(|c| !described.contains(c)).collect();
        let repeated: Vec<_> = described.windows(2).filter(|w| w[0] == w[1]).collect();
        let unexpected: Vec<_> = described.iter().filter(|c| !expected.contains(c)).collect();
        // `every_combination` gives each combination once, so these three lists are
        // empty exactly when the rows and the combinations are equal.
        assert!(
            missing.is_empty() && repeated.is_empty() && unexpected.is_empty(),
            "missing: {missing:?}; repeated: {repeated:?}; not described: {unexpected:?}"
        );
        for row in &rows {
            let [
                eic,
                e_i,
                e_c,
                i_c,
                e_proof,
                i_proof,
                c_proof,
                success,
                situation,
            ] = row[..]
            else {
                panic!("a row of nine cells: {row:?}")
            };
            let keys = row_keys(eic, [e_i, e_c, i_c], [e_proof, i_proof, c_proof]);
            for (allow_embedded_key_alone, allow_caller_key_override) in
                [(false, false), (true, false), (false, true), (true, true)]
            {
                let policy = KeyPolicy {
                    allow_embedded_key_alone,
                    allow_caller_key_override,
                };
                let permitted = match success {
                    "Y" => true,
                    "N" => false,
                    "E" => allow_embedded_key_alone,
                    "C" => allow_caller_key_override,
                    other => panic!("S? is {other}: {row:?}"),
                };
                let decision = decide(&keys, policy);
                let cells = row[..combination].join(" ");
                let context =
                    format!("row {cells} {success} ({situation}), {policy:?}: {decision:?}");
                assert_eq!(decision.unmet.is_empty(), permitted, "{context}");
                if permitted {
                    assert!(decision.deciding.is_some(), "{context}");
                }
            }
        }
    }

    /// Every combination the table's preamble describes, as the cells before S?: at most
    /// one key of each kind; which present keys are the same key, equality being
    /// transitive; and each distinct key's proof, no two different keys both correct.
    fn every_combination() -> Vec<Vec<String>> {
        let yes_no = |b: bool| if b { "Y" } else { "N" };
        let mut combinations = Vec::new();
        for mask in 0..1usize << KINDS.len() {
            let present: Vec<usize> = (0..KINDS.len()).filter(|k| mask & 1 << k != 0).collect();
            for groups in groupings(present.len()) {
                // Each present kind's distinct key, by index into `groups`.
                let key = |kind: usize| present.iter().position(|&p| p == kind).map(|i| groups[i]);
                let distinct = groups.iter().max().map_or(0, |m| m + 1);
                // No key's proof correct, or one distinct key's.
                for correct in std::iter::once(None).chain((0..distinct).map(Some)) {
                    let eic = (0..KINDS.len())
                        .map(|k| if key(k).is_some() { '1' } else { '0' })
                        .collect::<String>();
                    let same = PAIRS.iter().map(|&(a, b)| match (key(a), key(b)) {
                        (Some(x), Some(y)) => yes_no(x == y),
                        _ => ABSENT,
                    });
                    let proofs = (0..KINDS.len())
                        .map(|k| key(k).map_or(ABSENT, |g| yes_no(Some(g) == correct)));
                    let cells = std::iter::once(eic.as_str()).chain(same).chain(proofs);
                    combinations.push(cells.map(str::to_owned).collect());
                }
            }
        }
        combinations
    }

    /// Every way to group `n` present keys into distinct keys, each once, as the distinct
    /// key of each present key: the restricted growth strings of length `n`.
    fn groupings(n: usize) -> Vec<Vec<usize>> {
        let mut all = vec![Vec::new()];
        for _ in 0..n {
            all = all
                .into_iter()
                .flat_map(|groups: Vec<usize>| {
                    let new = groups.iter().max().map_or(0, |m| m + 1);
                    (0..=new).map(move |g| [groups.clone(), vec![g]].concat())
                })
                .collect();
        }
        all
    }

    /// The distinct keys a row of the table describes: E, I and C, each present key once,
    /// joined with an earlier one where the row says the two are the same key.
    fn row_keys(eic: &str, same: [&str; 3], proofs: [&str; 3]) -> Vec<KeyAndProof> {
        let present: Vec<bool> = eic.chars().map(|c| c == '1').collect();
        let mut keys: Vec<(Vec<usize>, bool)> = Vec::new();
        for kind in (0..KINDS.len()).filter(|&k| present[k]) {
            let correct = proofs[kind] == "Y";
            let earlier = PAIRS
                .iter()
                .zip(same)
                .find(|((a, b), cell)| *b == kind && *cell == "Y" && present[*a])
                .map(|((a, _), _)| *a);
            match earlier.and_then(|a| keys.iter_mut().find(|(kinds, _)| kinds.contains(&a))) {
                Some((kinds, earlier_correct)) => {
                    assert_eq!(*earlier_correct, correct, "the same key's proofs: {eic}");
                    kinds.push(kind);
                }
                None => keys.push((vec![kind], correct)),
            }
        }
        keys.into_iter()
            .map(|(kinds, correct)| KeyAndProof {
                // In the order of precedence: caller-supplied, issuer, embedded.
                kinds: kinds.iter().rev().map(|&k| KINDS[k]).collect(),
                refused: false,
                correct,
            })
            .collect()
    }

    /// What the table leaves out, or cannot show: no key, a refused key, and two
    /// different keys whose proofs are both correct (ARCHITECTURE §8).
    #[test]
    fn decide_beyond_the_table() {
        use Condition::*;
        use KeySource::*;
        let key = |kinds: &[KeySource], refused, correct| KeyAndProof {
            kinds: kinds.to_vec(),
            refused,
            correct,
        };
        let decision = |deciding, unmet: &[Condition]| Decision {
            deciding,
            unmet: unmet.to_vec(),
        };
        let neither = KeyPolicy::default();
        let both = KeyPolicy {
            allow_embedded_key_alone: true,
            allow_caller_key_override: true,
        };
        assert_eq!(decide(&[], both), decision(None, &[KeyPresent]));
        // A refused issuer key decides, and prevents success.
        assert_eq!(
            decide(&[key(&[IssuerIdentifier], true, false)], neither),
            decision(Some(0), &[DecidingKeyNotRefused])
        );
        // A refused embedded key is treated as not present, even with the opt-in.
        assert_eq!(
            decide(&[key(&[CredentialEmbedded], true, false)], both),
            decision(None, &[KeyPresent])
        );
        // Without the opt-in, an embedded key alone is refused for that reason.
        assert_eq!(
            decide(&[key(&[CredentialEmbedded], true, false)], neither),
            decision(None, &[EmbeddedKeyOptIn])
        );
        // Two different keys with correct proofs: the issuer key and the embedded key.
        let issuer_and_embedded = [
            key(&[IssuerIdentifier], false, true),
            key(&[CredentialEmbedded], false, true),
        ];
        assert_eq!(
            decide(&issuer_and_embedded, both),
            decision(Some(0), &[OneKeyCorrect])
        );
        // A caller-supplied key and an issuer key, with the override and without it.
        let caller_and_issuer = [
            key(&[CallerSupplied], false, true),
            key(&[IssuerIdentifier], false, true),
        ];
        assert_eq!(
            decide(&caller_and_issuer, both),
            decision(Some(0), &[OneKeyCorrect])
        );
        assert_eq!(
            decide(&caller_and_issuer, neither),
            decision(Some(1), &[CallerKeyIsIssuerKey, OneKeyCorrect])
        );
        // Two embedded keys not known to be one key: neither decides, even with the
        // opt-in; without it, both are refused alone.
        let two_embedded = [
            key(&[CredentialEmbedded], false, true),
            key(&[CredentialEmbedded], false, false),
        ];
        assert_eq!(
            decide(&two_embedded, both),
            decision(None, &[EmbeddedKeysAgree])
        );
        assert_eq!(
            decide(&two_embedded, neither),
            decision(None, &[EmbeddedKeyOptIn])
        );
        // Beside an issuer key, the embedded keys never decide, so it does not matter
        // whether they agree.
        let issuer_and_two_embedded = [
            key(&[IssuerIdentifier], false, true),
            key(&[CredentialEmbedded], false, false),
            key(&[CredentialEmbedded], false, false),
        ];
        assert_eq!(
            decide(&issuer_and_two_embedded, both),
            decision(Some(0), &[])
        );
    }

    #[test]
    fn names_a_key_type_it_cannot_use() {
        let hints = KeyHints {
            issuer: Some(did_key(&codec(0xe7), &[2; 33])),
            kid: None,
            embedded: None,
        };
        let resolution = resolve(&hints);
        let [finding] = resolution.findings.as_slice() else {
            panic!("one finding")
        };
        assert_eq!(finding.attribution, Attribution::Vcrd);
        assert!(matches!(
            finding.detail,
            FindingDetail::DidKeyCodecUnsupported {
                codec: 0xe7,
                name: Some("secp256k1-pub")
            }
        ));
    }

    /// A multicodec code as the unsigned varint a `did:key` starts with.
    fn codec(code: u64) -> Vec<u8> {
        let mut buffer = unsigned_varint::encode::u64_buffer();
        unsigned_varint::encode::u64(code, &mut buffer).to_vec()
    }

    /// A key on one of the curves vcrd verifies, and its SEC1 encodings.
    struct EcKey {
        crv: &'static str,
        /// The multicodec code of a `did:key` holding it.
        code: u64,
        key: PublicKey,
        compressed: Vec<u8>,
        uncompressed: Vec<u8>,
    }

    /// A key on each curve vcrd verifies, from a fixed scalar.
    fn ec_keys() -> Vec<EcKey> {
        let p256 = *p256::ecdsa::SigningKey::from_slice(&[1; 32])
            .unwrap()
            .verifying_key();
        let p384 = *p384::ecdsa::SigningKey::from_slice(&[1; 48])
            .unwrap()
            .verifying_key();
        let mut scalar = [1; 66];
        scalar[0] = 0;
        let p521 = *p521::ecdsa::SigningKey::from_slice(&scalar)
            .unwrap()
            .verifying_key();
        vec![
            EcKey {
                crv: "P-256",
                code: 0x1200,
                key: PublicKey::P256(p256),
                compressed: p256.to_sec1_point(true).as_bytes().to_vec(),
                uncompressed: p256.to_sec1_point(false).as_bytes().to_vec(),
            },
            EcKey {
                crv: "P-384",
                code: 0x1201,
                key: PublicKey::P384(p384),
                compressed: p384.to_sec1_point(true).as_bytes().to_vec(),
                uncompressed: p384.to_sec1_point(false).as_bytes().to_vec(),
            },
            EcKey {
                crv: "P-521",
                code: 0x1202,
                key: PublicKey::P521(p521),
                compressed: p521.to_sec1_point(true).as_bytes().to_vec(),
                uncompressed: p521.to_sec1_point(false).as_bytes().to_vec(),
            },
        ]
    }

    /// An EC key as a JWK, with these coordinates.
    fn ec_jwk_text(crv: &str, x: &[u8], y: &[u8]) -> String {
        let (x, y) = (URL_SAFE_NO_PAD.encode(x), URL_SAFE_NO_PAD.encode(y));
        format!(r#"{{"kty": "EC", "crv": "{crv}", "x": "{x}", "y": "{y}"}}"#)
    }

    /// One key, one thumbprint: a key's compressed `did:key` (did:key v0.9 for P-256 and
    /// P-384, the multicodec registry for P-521) and its JWK (RFC 7518 §6.2.1) decode to
    /// the same key, of the type its `crv` names (DEVELOPMENT-PLAN.md, milestone 2, decided
    /// 2026-11-29).
    #[test]
    fn an_ec_key_is_one_key_as_a_did_key_and_as_a_jwk() {
        for EcKey {
            crv,
            code,
            key,
            compressed,
            uncompressed,
        } in ec_keys()
        {
            let resolution = resolve_issuer(&did_key(&codec(code), &compressed));
            assert!(
                resolution.findings.is_empty(),
                "{crv}: {:?}",
                resolution.findings
            );
            let [issuer] = resolution.keys.as_slice() else {
                panic!("{crv}: {:?}", resolution.keys)
            };
            assert!(
                matches!(&issuer.key, Some(Key::Public(k)) if *k == key),
                "{crv}"
            );
            assert_eq!(issuer.report.refused, None, "{crv}");
            let coordinates = &uncompressed[1..];
            let (x, y) = coordinates.split_at(coordinates.len() / 2);
            let parsed = jwk(&ec_jwk_text(crv, x, y)).unwrap();
            assert_eq!(parsed.key.as_ref(), Ok(&key), "{crv}");
            assert_eq!(Some(&parsed.thumbprint), issuer.report.thumbprint.as_ref());
            assert_eq!(parsed.public, key.jwk(), "{crv}");
            assert_eq!(
                key.key_type(),
                KeyType {
                    kty: "EC",
                    crv: Some(crv)
                }
            );
        }
    }

    /// The encodings an EC key may not have. A `did:key` holds a compressed point only
    /// (did:key v0.9's table): an uncompressed one, and the identity's one-byte encoding
    /// (SEC 1 v2.0 §2.3.3), are the wrong length; a third form at the right length, and an
    /// x of 2^(8·length) − 1, at or above each curve's p, are not points. A JWK's
    /// coordinates are each exactly a coordinate's length (RFC 7518 §6.2.1.2–6.2.1.3), even
    /// when the bytes split elsewhere are a point, and together on the curve; the identity
    /// has none, and (0, 0) is not on these curves.
    #[test]
    fn refuses_an_ec_key_in_any_other_encoding() {
        for EcKey {
            crv,
            code,
            compressed,
            uncompressed,
            ..
        } in ec_keys()
        {
            let prefix = codec(code);
            let expected = compressed.len();
            assert_eq!(
                undecodable(&did_key(&prefix, &uncompressed)),
                DidKeyProblem::KeyLength {
                    expected,
                    found: uncompressed.len()
                },
                "{crv}"
            );
            assert_eq!(
                undecodable(&did_key(&prefix, &[0])),
                DidKeyProblem::KeyLength { expected, found: 1 },
                "{crv}"
            );
            let mut hybrid = compressed.clone();
            hybrid[0] = 0x04;
            assert_eq!(
                undecodable(&did_key(&prefix, &hybrid)),
                DidKeyProblem::PointInvalid,
                "{crv}"
            );
            let mut x_too_large = vec![0xff; expected];
            x_too_large[0] = 0x02;
            assert_eq!(
                undecodable(&did_key(&prefix, &x_too_large)),
                DidKeyProblem::PointInvalid,
                "{crv}"
            );
            let coordinates = &uncompressed[1..];
            let (x, y) = coordinates.split_at(coordinates.len() / 2);
            let mut y_off_curve = y.to_vec();
            *y_off_curve.last_mut().unwrap() ^= 1;
            let zero = vec![0; x.len()];
            // The point's own bytes, split one byte early: x short and y long, which
            // together are the point, and would be a second thumbprint for its key.
            let (x_short, x_last) = x.split_at(x.len() - 1);
            let y_long = [x_last, y].concat();
            for (case, x, y) in [
                ("split one byte early", x_short, &y_long[..]),
                ("not on the curve", x, &y_off_curve[..]),
                ("(0, 0)", &zero[..], &zero[..]),
            ] {
                assert_eq!(
                    jwk(&ec_jwk_text(crv, x, y)),
                    Err(JwkProblem::KeyInvalid),
                    "{crv} {case}"
                );
            }
        }
        // A curve vcrd does not verify is read, and refused by type.
        let secp256k1 = jwk(&ec_jwk_text("secp256k1", &[1; 32], &[2; 32])).unwrap();
        assert_eq!(secp256k1.key, Err(Unusable::Unsupported));
    }

    /// SEC 1 v2.0 §2.3.4 decodes a point whose first octet is 0x00, 0x02, 0x03 or 0x04,
    /// and no other. `sec1` also reads 0x05, a "compact" point of x alone, at a compressed
    /// point's length. A `did:key` holds a compressed point (did:key v0.9's table), so a
    /// compact one is not a point: otherwise a key could have a second `did:key`.
    #[test]
    fn refuses_a_compact_ec_point_in_a_did_key() {
        for EcKey {
            crv,
            code,
            compressed,
            ..
        } in ec_keys()
        {
            let mut compact = compressed.clone();
            compact[0] = 0x05;
            assert_eq!(
                undecodable(&did_key(&codec(code), &compact)),
                DidKeyProblem::PointInvalid,
                "{crv}"
            );
        }
    }

    /// Each way the did:key v0.9 decoding can fail is named: the multibase prefix
    /// (Create, step 3), the base58btc and the multicodec header (Decode Public Key),
    /// the key's length and its encoding (Signature Method Creation, steps 3 and 4).
    #[test]
    fn names_what_is_wrong_with_a_did_key() {
        let key = rfc8037_key();
        // y = 2, which no point on the curve has.
        let mut not_a_point = [0; 32];
        not_a_point[0] = 2;
        assert_eq!(undecodable("did:key:u7QE"), DidKeyProblem::NotBase58btc);
        assert_eq!(undecodable("did:key:z0OIl"), DidKeyProblem::Base58Invalid);
        assert_eq!(
            undecodable(&did_key(&[0x80], &[])),
            DidKeyProblem::CodecInvalid
        );
        assert_eq!(
            undecodable(&did_key(&[0xed, 0x01], &key[..31])),
            DidKeyProblem::KeyLength {
                expected: 32,
                found: 31
            }
        );
        assert_eq!(
            undecodable(&did_key(&[0xed, 0x01], &not_a_point)),
            DidKeyProblem::PointInvalid
        );
    }

    /// RFC 8032 §5.1.3: decoding fails for y at or above p (step 1), and for x = 0 with
    /// the sign bit set (step 4). `curve25519-dalek` decodes both. y = p + 3 is the
    /// point whose y is 3, which is not weak.
    #[test]
    fn rejects_a_key_not_encoded_as_rfc8032_requires() {
        assert_eq!(
            undecodable(&did_key(&[0xed, 0x01], &y_above_p(3))),
            DidKeyProblem::PointNotCanonical
        );
        let mut y_is_3 = [0; 32];
        y_is_3[0] = 3;
        let resolution = resolve_issuer(&did_key(&[0xed, 0x01], &y_is_3));
        assert!(resolution.findings.is_empty(), "{:?}", resolution.findings);
        // The identity point, whose x is 0, with the sign bit set.
        let mut identity = [0; 32];
        identity[0] = 1;
        identity[31] = 0x80;
        assert_eq!(
            undecodable(&did_key(&[0xed, 0x01], &identity)),
            DidKeyProblem::PointNotCanonical
        );
        let x = URL_SAFE_NO_PAD.encode(y_above_p(3));
        assert_eq!(
            jwk(&format!(
                r#"{{"kty": "OKP", "crv": "Ed25519", "x": "{x}"}}"#
            )),
            Err(JwkProblem::KeyInvalid)
        );
    }

    /// RFC 8037 §3.2: X25519 and X448 keys MUST NOT be used for signing, so a `did:key`
    /// holding one is the input's error, not a key type vcrd lacks. An Ed448 key is one
    /// vcrd lacks, and is named.
    #[test]
    fn a_key_agreement_key_is_not_for_signing() {
        for (prefix, length, expected_codec, expected_name) in [
            (&[0xec, 0x01][..], 32, 0xec, "x25519-pub"),
            (&[0x84, 0x24][..], 56, 0x1204, "x448-pub"),
        ] {
            let finding = one_finding(&did_key(prefix, &vec![9; length]));
            assert_eq!(finding.attribution, Attribution::Input, "{finding:?}");
            assert!(
                matches!(
                    finding.detail,
                    FindingDetail::DidKeyNotForSigning { codec, name }
                        if codec == expected_codec && name == expected_name
                ),
                "{finding:?}"
            );
        }
        let finding = one_finding(&did_key(&[0x83, 0x24], &[9; 57]));
        assert_eq!(finding.attribution, Attribution::Vcrd);
        assert!(
            matches!(
                finding.detail,
                FindingDetail::DidKeyCodecUnsupported {
                    codec: 0x1203,
                    name: Some("ed448-pub")
                }
            ),
            "{finding:?}"
        );
    }

    /// did:key v0.9's Create algorithm reads a version before the multibase value; its
    /// syntax has none. The version is named, rather than taken for the value.
    #[test]
    fn names_a_version_before_the_multibase_value() {
        let issuer = did_key(&[0xed, 0x01], &rfc8037_key());
        let versioned = issuer.replacen("did:key:", "did:key:1:", 1);
        assert_eq!(undecodable(&versioned), DidKeyProblem::VersionPresent);
    }

    fn resolve_issuer(issuer: &str) -> Resolution {
        resolve(&KeyHints {
            issuer: Some(issuer.to_owned()),
            kid: None,
            embedded: None,
        })
    }

    /// The one finding resolving this issuer reports.
    fn one_finding(issuer: &str) -> Finding {
        let resolution = resolve_issuer(issuer);
        let [finding] = resolution.findings.as_slice() else {
            panic!("{issuer}: {:?}", resolution.findings)
        };
        finding.clone()
    }

    /// Why this issuer's `did:key` does not decode, a problem of the input's.
    fn undecodable(issuer: &str) -> DidKeyProblem {
        match one_finding(issuer) {
            Finding {
                detail: FindingDetail::DidKeyUndecodable { problem },
                attribution: Attribution::Input,
                ..
            } => problem,
            other => panic!("{issuer}: {other:?}"),
        }
    }

    /// y = p + `excess`, at or above p = 2^255 - 19, with the sign bit clear.
    fn y_above_p(excess: u8) -> [u8; 32] {
        let mut bytes = [0xff; 32];
        bytes[0] = 0xed + excess;
        bytes[31] = 0x7f;
        bytes
    }

    fn jwk(text: &str) -> Result<Jwk, JwkProblem> {
        Jwk::parse(&Json::parse(text.as_bytes()).unwrap(), &Limits::default())
    }

    /// RFC 7638 §3.1's example, whose `alg` and `kid` the thumbprint leaves out. It is an
    /// RSA key, which decodes, and which, as a key, gives the same JWK and thumbprint.
    #[test]
    fn jwk_thumbprint_matches_rfc7638_3_1() {
        let n = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw";
        let key = jwk(&format!(
            r#"{{"kty": "RSA", "n": "{n}", "e": "AQAB", "alg": "RS256", "kid": "2011-04-29"}}"#
        ))
        .unwrap();
        assert_eq!(
            key.thumbprint,
            "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
        );
        let decoded = key.key.clone().unwrap();
        assert_eq!(
            decoded.key_type(),
            KeyType {
                kty: "RSA",
                crv: None
            }
        );
        assert_eq!(decoded.jwk(), key.public);
        assert_eq!(decoded.thumbprint(), key.thumbprint);
        assert_eq!(decoded.weakness(), None);
    }

    /// An RSA key's `n` and `e` are each a Base64urlUInt: strict base64url of a positive
    /// integer in the fewest octets (RFC 7518 §2, §6.3.1.1), so that one key has one
    /// thumbprint. Together they are a public key RFC 8017 §3.1 allows: `n` odd, `e` odd,
    /// at least 3 and less than `n`. An `e` above 2^33 − 1, which RFC 8017 allows and `rsa`
    /// refuses, is read, and refused by type (DEVELOPMENT-PLAN.md, milestone 2, decided
    /// 2026-12-01).
    #[test]
    fn reads_an_rsa_key_in_its_one_encoding_only() {
        let n = URL_SAFE_NO_PAD.encode(test_rsa::modulus(2048));
        let rsa = |n: &str, e: &str| jwk(&test_rsa::jwk_text(n, e));
        let uint = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
        for e in ["AQAB", "Aw", "AQE"] {
            assert!(rsa(&n, e).unwrap().key.is_ok(), "e {e}");
        }
        let leading_zero = uint(&[&[0][..], &test_rsa::modulus(2048)].concat());
        let mut even = test_rsa::modulus(2048);
        *even.last_mut().unwrap() &= 0xfe;
        let invalid = [
            ("n with a leading zero octet", leading_zero.as_str(), "AQAB"),
            ("e with a leading zero octet", &n, "AAEAAQ"),
            ("n empty", "", "AQAB"),
            ("e empty", &n, ""),
            ("n padded", &format!("{n}=="), "AQAB"),
            ("e in the standard alphabet", &n, "AQ+B"),
            ("e's last character with bits beyond the octets", &n, "AQF"),
            ("n even", &uint(&even), "AQAB"),
            ("e even", &n, "AQAA"),
            ("e of 1", &n, "AQ"),
            ("e not less than n", "AQE", "AQAB"),
        ];
        for (case, n, e) in invalid {
            assert_eq!(rsa(n, e), Err(JwkProblem::KeyInvalid), "{case}");
        }
        // 2^33 + 1: odd, and above rsa's maximum.
        let large_e = uint(&[2, 0, 0, 0, 1]);
        assert_eq!(rsa(&n, &large_e).unwrap().key, Err(Unusable::Unsupported));
    }

    /// RFC 7518 §3.3 and §3.5 require a modulus of at least 2048 bits: a shorter one is
    /// weak, and refused with `verify.weak_key` (ARCHITECTURE §10 [S1]). Shown for a header
    /// `jwk`; a key set member's is checked when the set is read (`key_set.rs`), and vcrd
    /// does not decode an `rsa-pub` `did:key`.
    #[test]
    fn an_rsa_modulus_under_2048_bits_is_weak() {
        for bits in [1024, 2047, 2048, 4096] {
            let resolution = embedding(None, &test_rsa::jwk_of_length(bits));
            let [key] = resolution.keys.as_slice() else {
                panic!("{bits}: {:?}", resolution.keys)
            };
            if bits >= 2048 {
                assert!(key.key.is_some(), "{bits}");
                assert_eq!(key.report.refused, None, "{bits}");
                assert!(resolution.findings.is_empty(), "{bits}");
                continue;
            }
            assert_eq!(
                (key.key.is_none(), key.report.refused),
                (true, Some(Refusal::WeakKey)),
                "{bits}"
            );
            let [finding] = resolution.findings.as_slice() else {
                panic!("{bits}: {:?}", resolution.findings)
            };
            assert_eq!(
                (finding.code, finding.attribution, finding.severity),
                ("verify.weak_key", Attribution::Input, Severity::Error),
                "{bits}"
            );
            let FindingDetail::WeakKey {
                key: named,
                criterion,
            } = &finding.detail
            else {
                panic!("{bits}: {finding:?}")
            };
            assert_eq!(*named, key.report.reference(), "{bits}");
            assert_eq!(
                *criterion,
                WeakKeyCriterion::ModulusTooShort {
                    bits,
                    minimum: 2048
                }
            );
            assert_eq!(key.refusals, [0], "{bits}");
        }
    }

    /// The caller's limit on an RSA modulus, `Limits::max_rsa_modulus_bits` (ARCHITECTURE
    /// §10 [Q4]; DEVELOPMENT-PLAN.md, milestone 2, decided 2026-12-01): a modulus at the
    /// limit is read, and one over it is not built. As a header `jwk`, that key is refused,
    /// with its thumbprint, and `verify.key_too_large`, attributed to caller policy.
    /// Raising the limit admits it.
    #[test]
    fn an_rsa_modulus_over_the_callers_limit_is_refused() {
        let limits = Limits::default();
        let limit = limits.max_rsa_modulus_bits;
        assert!(jwk(&test_rsa::jwk_of_length(limit)).unwrap().key.is_ok());
        let over = jwk(&test_rsa::jwk_of_length(limit + 1)).unwrap();
        assert_eq!(
            over.key,
            Err(Unusable::TooLarge {
                bits: limit + 1,
                limit
            })
        );
        let raised = Limits {
            max_rsa_modulus_bits: limit + 1,
            ..limits
        };
        let text = test_rsa::jwk_of_length(limit + 1);
        let admitted = Jwk::parse(&Json::parse(text.as_bytes()).unwrap(), &raised).unwrap();
        assert!(admitted.key.is_ok());

        let resolution = embedding(None, &text);
        let [key] = resolution.keys.as_slice() else {
            panic!("{:?}", resolution.keys)
        };
        assert_eq!(
            (key.key.is_none(), key.report.refused),
            (true, Some(Refusal::TooLarge))
        );
        assert_eq!(key.report.thumbprint.as_ref(), Some(&over.thumbprint));
        let [finding] = resolution.findings.as_slice() else {
            panic!("{:?}", resolution.findings)
        };
        assert_eq!(
            (finding.code, finding.attribution, finding.severity),
            ("verify.key_too_large", Attribution::Policy, Severity::Error)
        );
        let FindingDetail::KeyTooLarge {
            key: named,
            bits,
            limit: named_limit,
        } = &finding.detail
        else {
            panic!("{finding:?}")
        };
        assert_eq!(
            (named, *bits, *named_limit),
            (&key.report.reference(), limit + 1, limit)
        );
        assert_eq!(key.refusals, [0]);
    }

    /// The same thumbprint whether the key arrives as a JWK or a `did:key`.
    #[test]
    fn ed25519_jwk_matches_rfc8037_a3() {
        let key = jwk(&format!(
            r#"{{"kty": "OKP", "crv": "Ed25519", "x": "{RFC8037_X}"}}"#
        ))
        .unwrap();
        assert_eq!(
            key.thumbprint,
            "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
        );
        assert_eq!(key.key.unwrap().thumbprint(), key.thumbprint);
    }

    #[test]
    fn names_what_is_wrong_with_a_jwk() {
        assert_eq!(jwk("[]"), Err(JwkProblem::NotObject));
        assert_eq!(jwk(r#"{"kty": 1}"#), Err(JwkProblem::KtyMissing));
        assert_eq!(
            jwk(r#"{"kty": "oct", "k": "c2VjcmV0"}"#),
            Err(JwkProblem::Symmetric)
        );
        assert_eq!(
            jwk(r#"{"kty": "AKP"}"#),
            Err(JwkProblem::KtyUnknown { kty: "AKP".into() })
        );
        assert_eq!(
            jwk(r#"{"kty": "EC", "crv": "P-256", "x": "AA"}"#),
            Err(JwkProblem::MemberMissing { member: "y" })
        );
        assert_eq!(
            jwk(r#"{"kty": "OKP", "crv": "Ed25519", "x": "AAAA"}"#),
            Err(JwkProblem::KeyInvalid)
        );
    }

    /// RFC 7638 §3.3: a thumbprint's input has no escaped characters, so a JWK whose
    /// required members hold a quotation mark, a reverse solidus or a control character
    /// (RFC 7159 §7) has no thumbprint RFC 7638 defines. Each key type vcrd reads has
    /// printable values, base64url or a curve's name, so such a JWK is not a key.
    #[test]
    fn a_jwk_without_an_rfc7638_thumbprint_is_invalid() {
        for text in [
            r#"{"kty": "EC", "crv": "P-256\"", "x": "AA", "y": "AA"}"#,
            r#"{"kty": "EC", "crv": "secp256k1", "x": "A\\A", "y": "AA"}"#,
            r#"{"kty": "OKP", "crv": "Ed448\u0001", "x": "AA"}"#,
        ] {
            assert_eq!(jwk(text), Err(JwkProblem::KeyInvalid), "{text}");
        }
    }

    fn with_embedded(issuer: Option<String>, x: &str) -> Resolution {
        embedding(
            issuer,
            &format!(r#"{{"kty": "OKP", "crv": "Ed25519", "x": "{x}"}}"#),
        )
    }

    /// Resolution with the JWK `text` as the header's `jwk`, under the default limits.
    fn embedding(issuer: Option<String>, text: &str) -> Resolution {
        let jwk = jwk(text).unwrap();
        resolve(&KeyHints {
            issuer,
            kid: None,
            embedded: Some(EmbeddedKey {
                location: "header.jwk",
                jwk,
            }),
        })
    }

    #[test]
    fn an_embedded_key_equal_to_the_did_key_is_the_same_key() {
        let issuer = did_key(&[0xed, 0x01], &rfc8037_key());
        let resolution = with_embedded(Some(issuer), RFC8037_X);
        assert!(resolution.findings.is_empty(), "{:?}", resolution.findings);
        assert_eq!(
            kinds(&resolution),
            [(
                vec![KeySource::IssuerIdentifier, KeySource::CredentialEmbedded],
                true
            )]
        );
        let report = &resolution.keys[0].report;
        assert_eq!(
            (report.method, report.location),
            (Some("did:key"), Some("header.jwk"))
        );
    }

    #[test]
    fn an_embedded_key_unlike_the_did_key_is_a_warning() {
        let issuer = did_key(&[0xed, 0x01], &rfc8037_key());
        let other = ed25519_dalek::SigningKey::from_bytes(&[7; 32]).verifying_key();
        let other = URL_SAFE_NO_PAD.encode(other.as_bytes());
        let resolution = with_embedded(Some(issuer), &other);
        let [finding] = resolution.findings.as_slice() else {
            panic!("one finding: {:?}", resolution.findings)
        };
        assert_eq!(finding.code, "verify.embedded_key_mismatch");
        assert_eq!(finding.severity, Severity::Warning);
        assert_eq!(
            kinds(&resolution),
            [
                (vec![KeySource::IssuerIdentifier], true),
                (vec![KeySource::CredentialEmbedded], true)
            ]
        );
        assert_eq!(resolution.keys[1].report.location, Some("header.jwk"));
    }

    /// Resolution reports an embedded key alone, and refuses nothing: the rules refuse it
    /// without the caller's opt-in (ARCHITECTURE §8, rule 2), and the runner reports the
    /// refusal, `verify.embedded_key_refused`.
    #[test]
    fn an_embedded_key_alone_decides_only_with_the_opt_in() {
        let resolution = with_embedded(None, RFC8037_X);
        assert!(resolution.findings.is_empty(), "{:?}", resolution.findings);
        assert_eq!(
            kinds(&resolution),
            [(vec![KeySource::CredentialEmbedded], true)]
        );
        let embedded = [KeyAndProof {
            kinds: vec![KeySource::CredentialEmbedded],
            refused: false,
            correct: true,
        }];
        assert_eq!(
            decide(&embedded, KeyPolicy::default()).unmet,
            [Condition::EmbeddedKeyOptIn]
        );
        let opted_in = KeyPolicy {
            allow_embedded_key_alone: true,
            ..KeyPolicy::default()
        };
        assert_eq!(
            decide(&embedded, opted_in),
            Decision {
                deciding: Some(0),
                unmet: Vec::new()
            }
        );
    }

    /// The Ed25519 identity point (y = 1), which has small order, as RFC 8032 §5.1.2
    /// encodes it.
    fn ed25519_identity() -> [u8; 32] {
        let mut bytes = [0; 32];
        bytes[0] = 1;
        bytes
    }

    /// One weak-key check wherever a key enters resolution (DEVELOPMENT-PLAN.md, milestone
    /// 2, decided 2026-11-29): an issuer `did:key`, a `did:key` `kid` and a header `jwk`
    /// each give the key refused, with no proof, and `verify.weak_key` naming it. A key
    /// set member is checked when the set is read (`key_set.rs`).
    #[test]
    fn a_weak_key_is_refused_wherever_it_comes_from() {
        let did = did_key(&[0xed, 0x01], &ed25519_identity());
        let x = URL_SAFE_NO_PAD.encode(ed25519_identity());
        let kid = KeyHints {
            issuer: None,
            kid: Some(format!("{did}#key")),
            embedded: None,
        };
        for (source, resolution) in [
            ("issuer", resolve_issuer(&did)),
            ("kid", resolve(&kid)),
            ("jwk", with_embedded(None, &x)),
        ] {
            let [key] = resolution.keys.as_slice() else {
                panic!("{source}: {:?}", resolution.keys)
            };
            assert_eq!(
                (key.key.is_none(), key.report.refused),
                (true, Some(Refusal::WeakKey)),
                "{source}"
            );
            let [finding] = resolution.findings.as_slice() else {
                panic!("{source}: {:?}", resolution.findings)
            };
            assert_eq!(
                (finding.code, finding.attribution, finding.severity),
                ("verify.weak_key", Attribution::Input, Severity::Error),
                "{source}"
            );
            assert!(
                matches!(
                    &finding.detail,
                    FindingDetail::WeakKey {
                        key: named,
                        criterion: WeakKeyCriterion::SmallOrder,
                    } if *named == key.report.reference()
                ),
                "{source}: {finding:?}"
            );
            assert_eq!(key.refusals, [0], "{source}");
        }
    }

    #[test]
    fn names_the_method_of_an_issuer_it_cannot_resolve() {
        assert_eq!(method_of("did:web:example.com"), "did:web");
        assert_eq!(method_of("https://example.com/issuer"), "https");
    }
}
