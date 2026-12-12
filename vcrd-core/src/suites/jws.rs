//! The JWS proof suite (RFC 7515): checks the declared algorithm, binds it to the key
//! type, and calls the primitive (ARCHITECTURE §5, §8).
//!
//! It verifies EdDSA over Ed25519, under two names: `Ed25519` (RFC 9864 §2.2) and `EdDSA`
//! with an Ed25519 key (RFC 8037 §3.1); ECDSA as ES256, ES384 and ES512, over P-256,
//! P-384 and P-521 (RFC 7518 §3.4); RSA as RS256, RS384 and RS512 (RSASSA-PKCS1-v1_5) and
//! PS256, PS384 and PS512 (RSASSA-PSS) (RFC 7518 §3.3, §3.5); and HMAC as HS256, HS384 and
//! HS512 (RFC 7518 §3.2).

use curve25519_dalek::Scalar;
use curve25519_dalek::edwards::CompressedEdwardsY;
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::{Digest as _, Sha256, Sha384, Sha512};

use crate::algorithms::AlgorithmAllowlist;
use crate::context::Context;
use crate::document::DeclaredAlgorithm;
use crate::finding::{Attribution, Finding, FindingDetail, Severity};
use crate::keys::{Key, PublicKey, SymmetricKey};
use crate::registry::{KeyType, ProofInput, ProofSuite, SuiteId};
use crate::report::{Phase, ProofOutcome};

/// The suite.
#[derive(Clone, Copy, Debug, Default)]
pub struct Jws;

const ED25519: &str = "Ed25519";
const EDDSA: &str = "EdDSA";
const ES256: &str = "ES256";
const ES384: &str = "ES384";
const ES512: &str = "ES512";
const RS256: &str = "RS256";
const RS384: &str = "RS384";
const RS512: &str = "RS512";
const PS256: &str = "PS256";
const PS384: &str = "PS384";
const PS512: &str = "PS512";
const HS256: &str = "HS256";
const HS384: &str = "HS384";
const HS512: &str = "HS512";

/// The octet length of each of R and S in an ECDSA JWS Signature, the length of the
/// curve's order (RFC 7518 §3.4): 32 for ES256, 48 for ES384 and 66 for ES512.
const ES256_SCALAR: usize = 32;
const ES384_SCALAR: usize = 48;
const ES512_SCALAR: usize = 66;

/// The JWS extensions the suite implements, which `crit` may list (RFC 7515
/// §4.1.11). None yet.
const EXTENSIONS: &[&str] = &[];

/// Each signature algorithm and the key types it takes, `kty` and `crv`, as its
/// definition names them, whether or not the suite implements it: RFC 7518 §3.2–3.5
/// with §6.2.1.1, RFC 8037 §3.1, RFC 8812 §3.2 and RFC 9864 §2.2.
const KEY_TYPES: &[(&str, &str, Option<&str>)] = &[
    ("HS256", "oct", None),
    ("HS384", "oct", None),
    ("HS512", "oct", None),
    ("RS256", "RSA", None),
    ("RS384", "RSA", None),
    ("RS512", "RSA", None),
    ("PS256", "RSA", None),
    ("PS384", "RSA", None),
    ("PS512", "RSA", None),
    ("ES256", "EC", Some("P-256")),
    ("ES384", "EC", Some("P-384")),
    ("ES512", "EC", Some("P-521")),
    ("ES256K", "EC", Some("secp256k1")),
    (EDDSA, "OKP", Some("Ed25519")),
    (EDDSA, "OKP", Some("Ed448")),
    (ED25519, "OKP", Some("Ed25519")),
    ("Ed448", "OKP", Some("Ed448")),
];

impl ProofSuite for Jws {
    fn id(&self) -> SuiteId {
        super::JWS
    }

    fn algorithms(&self) -> &'static [&'static str] {
        &[
            ED25519, EDDSA, ES256, ES384, ES512, RS256, RS384, RS512, PS256, PS384, PS512, HS256,
            HS384, HS512,
        ]
    }

    fn takes_key(&self, algorithm: &str, key: KeyType<'_>) -> bool {
        KEY_TYPES
            .iter()
            .any(|&(a, kty, crv)| a == algorithm && kty == key.kty && crv == key.crv)
    }

    fn verify(&self, input: &ProofInput<'_>, ctx: &Context) -> (ProofOutcome, Vec<Finding>) {
        let ProofInput::Jws {
            algorithm,
            signing_input,
            signature,
            critical,
            key,
        } = input;
        let mut findings = Vec::new();
        // The JWS is invalid (RFC 7515 §4.1.11), and the signature is still checked
        // below, for the information. RFC 7797's `b64: false` changes what was signed,
        // but it also leaves the payload unencoded, which parse rejects first.
        let unsupported: Vec<String> = critical
            .iter()
            .filter(|name| !EXTENSIONS.contains(&name.as_str()))
            .cloned()
            .collect();
        if !unsupported.is_empty() {
            findings.push(Finding::error(
                Phase::Verify,
                Attribution::Vcrd,
                FindingDetail::CritUnsupported {
                    extensions: unsupported,
                    supported: EXTENSIONS.to_vec(),
                },
            ));
        }
        // The declared algorithm is checked, never obeyed (ARCHITECTURE §8): whether the
        // suite implements it and whether the caller allows it, independently, each
        // refusal reported (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-11-28).
        let (supported, refusals) = match algorithm {
            None => (
                None,
                vec![(Attribution::Input, FindingDetail::AlgorithmMissing)],
            ),
            Some(DeclaredAlgorithm::NotAName { found }) => (
                None,
                vec![(
                    Attribution::Input,
                    FindingDetail::AlgorithmInvalid { found },
                )],
            ),
            Some(DeclaredAlgorithm::Name(name)) => match name.as_str() {
                // Always rejected, never a policy question (ARCHITECTURE §8).
                "none" => (
                    None,
                    vec![(Attribution::Input, FindingDetail::AlgorithmNone)],
                ),
                declared => {
                    let supported = self.algorithms().iter().copied().find(|&a| a == declared);
                    let mut refusals = Vec::new();
                    if supported.is_none() {
                        refusals.push((
                            Attribution::Vcrd,
                            FindingDetail::AlgorithmUnsupported {
                                declared: declared.to_owned(),
                                supported: self.algorithms().to_vec(),
                            },
                        ));
                    }
                    if let Some(allowlist) = ctx.algorithms()
                        && !allows(allowlist, declared, *key)
                    {
                        refusals.push((
                            Attribution::Policy,
                            FindingDetail::AlgorithmNotAllowed {
                                declared: declared.to_owned(),
                                allowed: allowlist.names().to_vec(),
                            },
                        ));
                    }
                    (supported, refusals)
                }
            },
        };
        let algorithm = match supported {
            Some(algorithm) if refusals.is_empty() => algorithm,
            _ => {
                findings.extend(refusals.into_iter().map(|(attribution, detail)| {
                    Finding::error(Phase::Verify, attribution, detail)
                }));
                return (ProofOutcome::NotAttempted, findings);
            }
        };
        if algorithm == EDDSA {
            // RFC 9864 replaces it with the name of the key's curve, for a key EdDSA takes.
            let replacement = key
                .is_some_and(|key| matches!(key, Key::Public(PublicKey::Ed25519(_))))
                .then_some(ED25519);
            findings.push(Finding::new(
                Phase::Verify,
                Attribution::Input,
                Severity::Info,
                FindingDetail::AlgorithmDeprecated {
                    declared: EDDSA,
                    replacement,
                },
            ));
        }
        // The algorithm is bound to the key type (ARCHITECTURE §8): each pair the suite
        // verifies has its arm, and any other key is one the algorithm does not take.
        let (outcome, signature_findings) = match (algorithm, key) {
            // Key resolution has already reported why there is no key.
            (_, None) => (ProofOutcome::NotAttempted, Vec::new()),
            (ED25519 | EDDSA, Some(Key::Public(PublicKey::Ed25519(key)))) => {
                eddsa(algorithm, signing_input, signature, key)
            }
            (ES256, Some(Key::Public(PublicKey::P256(key)))) => {
                ecdsa(ES256, ES256_SCALAR, signature, || {
                    use p256::ecdsa::signature::Verifier as _;
                    match p256::ecdsa::Signature::from_slice(signature) {
                        Err(_) => Ecdsa::OutOfRange,
                        Ok(signature) => Ecdsa::from(key.verify(signing_input, &signature)),
                    }
                })
            }
            (ES384, Some(Key::Public(PublicKey::P384(key)))) => {
                ecdsa(ES384, ES384_SCALAR, signature, || {
                    use p384::ecdsa::signature::Verifier as _;
                    match p384::ecdsa::Signature::from_slice(signature) {
                        Err(_) => Ecdsa::OutOfRange,
                        Ok(signature) => Ecdsa::from(key.verify(signing_input, &signature)),
                    }
                })
            }
            (ES512, Some(Key::Public(PublicKey::P521(key)))) => {
                ecdsa(ES512, ES512_SCALAR, signature, || {
                    use p521::ecdsa::signature::Verifier as _;
                    match p521::ecdsa::Signature::from_slice(signature) {
                        Err(_) => Ecdsa::OutOfRange,
                        Ok(signature) => Ecdsa::from(key.verify(signing_input, &signature)),
                    }
                })
            }
            (RS256, Some(Key::Public(PublicKey::Rsa(key)))) => {
                rsassa(RS256, key, signature, || {
                    key.pkcs1v15_verify::<Sha256>(signing_input, signature)
                })
            }
            (RS384, Some(Key::Public(PublicKey::Rsa(key)))) => {
                rsassa(RS384, key, signature, || {
                    key.pkcs1v15_verify::<Sha384>(signing_input, signature)
                })
            }
            (RS512, Some(Key::Public(PublicKey::Rsa(key)))) => {
                rsassa(RS512, key, signature, || {
                    key.pkcs1v15_verify::<Sha512>(signing_input, signature)
                })
            }
            (PS256, Some(Key::Public(PublicKey::Rsa(key)))) => {
                rsassa(PS256, key, signature, || {
                    key.pss_verify::<Sha256>(signing_input, signature)
                })
            }
            (PS384, Some(Key::Public(PublicKey::Rsa(key)))) => {
                rsassa(PS384, key, signature, || {
                    key.pss_verify::<Sha384>(signing_input, signature)
                })
            }
            (PS512, Some(Key::Public(PublicKey::Rsa(key)))) => {
                rsassa(PS512, key, signature, || {
                    key.pss_verify::<Sha512>(signing_input, signature)
                })
            }
            // HMAC takes a key of any length, so `new_from_slice` does not fail.
            (HS256, Some(Key::Symmetric(key))) => {
                hmac_sha2(HS256, Sha256::output_size(), key, signature, || {
                    Hmac::<Sha256>::new_from_slice(key.octets()).is_ok_and(|mac| {
                        mac.chain_update(signing_input)
                            .verify_slice(signature)
                            .is_ok()
                    })
                })
            }
            (HS384, Some(Key::Symmetric(key))) => {
                hmac_sha2(HS384, Sha384::output_size(), key, signature, || {
                    Hmac::<Sha384>::new_from_slice(key.octets()).is_ok_and(|mac| {
                        mac.chain_update(signing_input)
                            .verify_slice(signature)
                            .is_ok()
                    })
                })
            }
            (HS512, Some(Key::Symmetric(key))) => {
                hmac_sha2(HS512, Sha512::output_size(), key, signature, || {
                    Hmac::<Sha512>::new_from_slice(key.octets()).is_ok_and(|mac| {
                        mac.chain_update(signing_input)
                            .verify_slice(signature)
                            .is_ok()
                    })
                })
            }
            (algorithm, Some(key)) => not_attempted(
                Attribution::Input,
                FindingDetail::KeyTypeMismatch {
                    algorithm,
                    key_type: key.key_type(),
                    expected: key_types(algorithm),
                },
            ),
        };
        findings.extend(signature_findings);
        (outcome, findings)
    }
}

/// The key types `algorithm`'s definition names, from [`KEY_TYPES`].
fn key_types(algorithm: &str) -> Vec<KeyType<'static>> {
    KEY_TYPES
        .iter()
        .filter(|(a, _, _)| *a == algorithm)
        .map(|&(_, kty, crv)| KeyType { kty, crv })
        .collect()
}

/// Whether the caller's allowlist allows the declared algorithm. `EdDSA` and `Ed25519` are
/// one algorithm for an Ed25519 key (RFC 8037 §3.1; RFC 9864 §2.2), so either name in the
/// list allows either. With no key, the declared name is taken as Ed25519's, the only
/// curve vcrd verifies EdDSA with (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-11-28).
fn allows(allowlist: &AlgorithmAllowlist, declared: &str, key: Option<&Key>) -> bool {
    let eddsa = |name: &str| name == ED25519 || name == EDDSA;
    let ed25519_key = key.is_none_or(|key| matches!(key, Key::Public(PublicKey::Ed25519(_))));
    let names = allowlist.names();
    names.contains(&declared)
        || (ed25519_key && eddsa(declared) && names.iter().any(|&name| eddsa(name)))
}

fn not_attempted(attribution: Attribution, detail: FindingDetail) -> (ProofOutcome, Vec<Finding>) {
    (
        ProofOutcome::NotAttempted,
        vec![Finding::error(Phase::Verify, attribution, detail)],
    )
}

fn failed(detail: FindingDetail) -> (ProofOutcome, Vec<Finding>) {
    (
        ProofOutcome::Incorrect,
        vec![Finding::error(Phase::Verify, Attribution::Input, detail)],
    )
}

/// What the ECDSA primitive found of a signature of the right length.
enum Ecdsa {
    Correct,
    /// r or s is 0, or not less than the group order n, which FIPS 186-5 §6.4.2 step 1
    /// rejects.
    OutOfRange,
    Incorrect,
}

impl<E> From<Result<(), E>> for Ecdsa {
    fn from(verified: Result<(), E>) -> Self {
        match verified {
            Ok(()) => Ecdsa::Correct,
            Err(_) => Ecdsa::Incorrect,
        }
    }
}

/// ES256, ES384 and ES512 (RFC 7518 §3.4): the JWS Signature is R || S, each
/// `scalar_length` octets, which `verify` checks with the curve's own SHA-2 hash. An s
/// above n/2 is accepted, as FIPS 186-5 accepts it: anyone can turn (r, s) into
/// (r, n − s), so the form says nothing the other does not (DEVELOPMENT-PLAN.md,
/// milestone 2, decided 2026-11-29). The findings name the algorithm as declared.
fn ecdsa(
    algorithm: &'static str,
    scalar_length: usize,
    signature: &[u8],
    verify: impl FnOnce() -> Ecdsa,
) -> (ProofOutcome, Vec<Finding>) {
    let expected = 2 * scalar_length;
    if signature.len() != expected {
        return not_attempted(
            Attribution::Input,
            FindingDetail::SignatureLength {
                algorithm,
                expected,
                found: signature.len(),
            },
        );
    }
    match verify() {
        Ecdsa::Correct => (ProofOutcome::Correct { disclosed: None }, Vec::new()),
        Ecdsa::OutOfRange => failed(FindingDetail::SignatureScalarOutOfRange { algorithm }),
        Ecdsa::Incorrect => failed(FindingDetail::SignatureInvalid { algorithm }),
    }
}

/// RS256 to RS512 (RSASSA-PKCS1-v1_5) and PS256 to PS512 (RSASSA-PSS, with MGF1 on the
/// same hash and a salt as long as the hash's output) (RFC 7518 §3.3, §3.5), which `verify`
/// checks. The JWS Signature is the signature S, k octets, k the modulus's length (RFC
/// 8017 §8.1.2 and §8.2.2, step 1), and as an integer less than the modulus (step 2,
/// RFC 8017 §5.2.2). `rsa` checks both too, but with the one error it gives every failure,
/// so they are checked here first, to be named. A PSS signature with a salt of another
/// length is `verify.signature_invalid` (DEVELOPMENT-PLAN.md, milestone 2, decided
/// 2026-12-01).
fn rsassa(
    algorithm: &'static str,
    key: &rsa::PublicKey,
    signature: &[u8],
    verify: impl FnOnce() -> rsa::Result<()>,
) -> (ProofOutcome, Vec<Finding>) {
    use rsa::traits::PublicKeyParts as _;
    let expected = key.size();
    if signature.len() != expected {
        return not_attempted(
            Attribution::Input,
            FindingDetail::SignatureLength {
                algorithm,
                expected,
                found: signature.len(),
            },
        );
    }
    // The modulus in k octets, so that the two compare as the integers do.
    let n = key.n_bytes();
    let n = n
        .get(n.len().saturating_sub(expected)..)
        .unwrap_or_default();
    if signature >= n {
        return failed(FindingDetail::SignatureScalarOutOfRange { algorithm });
    }
    match verify() {
        Ok(()) => (ProofOutcome::Correct { disclosed: None }, Vec::new()),
        Err(_) => failed(FindingDetail::SignatureInvalid { algorithm }),
    }
}

/// HS256, HS384 and HS512 (RFC 7518 §3.2): HMAC with SHA-256, SHA-384 or SHA-512, whose
/// output is `output` octets. The key is at least as long as the output, as RFC 7518 §3.2
/// requires ([S2]): a shorter one is `verify.key_too_short`, with no proof attempted, as a
/// key of another type is (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-12-04). The JWS
/// Signature is the whole output, so a MAC of another length is `verify.signature_length`.
/// `verify` compares the MAC as `hmac`'s documentation shows, with `Mac::verify_slice`, for
/// RFC 7518 §3.2's comparison "in a constant-time manner": vcrd never handles the computed
/// MAC itself (decided 2026-12-04).
fn hmac_sha2(
    algorithm: &'static str,
    output: usize,
    key: &SymmetricKey,
    signature: &[u8],
    verify: impl FnOnce() -> bool,
) -> (ProofOutcome, Vec<Finding>) {
    let minimum = output.saturating_mul(u8::BITS as usize);
    if key.bits() < minimum {
        return not_attempted(
            Attribution::Input,
            FindingDetail::KeyTooShort {
                algorithm,
                bits: key.bits(),
                minimum,
            },
        );
    }
    if signature.len() != output {
        return not_attempted(
            Attribution::Input,
            FindingDetail::SignatureLength {
                algorithm,
                expected: output,
                found: signature.len(),
            },
        );
    }
    if verify() {
        (ProofOutcome::Correct { disclosed: None }, Vec::new())
    } else {
        failed(FindingDetail::SignatureInvalid { algorithm })
    }
}

/// EdDSA over Ed25519, which `algorithm` names: `Ed25519` or `EdDSA`. The findings
/// name it as the credential declared it.
fn eddsa(
    algorithm: &'static str,
    signing_input: &[u8],
    signature: &[u8],
    key: &ed25519_dalek::VerifyingKey,
) -> (ProofOutcome, Vec<Finding>) {
    let Ok(bytes) = <&[u8; 64]>::try_from(signature) else {
        return not_attempted(
            Attribution::Input,
            FindingDetail::SignatureLength {
                algorithm,
                expected: 64,
                found: signature.len(),
            },
        );
    };
    // RFC 8032 §5.1.7 step 1. ed25519-dalek rejects such an S only while its
    // `legacy_compatibility` feature is off, which any crate in the same build can turn
    // on, so it is checked here (ARCHITECTURE §8).
    let s_in_range = bytes
        .last_chunk::<32>()
        .is_some_and(|s| bool::from(Scalar::from_canonical_bytes(*s).is_some()));
    if !s_in_range {
        return failed(FindingDetail::SignatureScalarOutOfRange { algorithm });
    }
    // verify_strict rejects a small-order R with the same error as any other
    // failure, so it is checked here first, to be named (ARCHITECTURE §8).
    let small_order = bytes
        .first_chunk::<32>()
        .and_then(|r| CompressedEdwardsY(*r).decompress())
        .is_some_and(|r| r.is_small_order());
    if small_order {
        return failed(FindingDetail::SignatureSmallOrder { algorithm });
    }
    // verify_strict also rejects a weak key, which resolution has already refused.
    match key.verify_strict(signing_input, &ed25519_dalek::Signature::from_bytes(bytes)) {
        Ok(()) => (ProofOutcome::Correct { disclosed: None }, Vec::new()),
        Err(_) => failed(FindingDetail::SignatureInvalid { algorithm }),
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ed25519_dalek::VerifyingKey;
    use time::OffsetDateTime;

    use super::*;
    use crate::context::FixedClock;

    /// RFC 8037 appendix A.4 and A.5: its public key, signing input and signature.
    const X: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
    const SIGNING_INPUT: &str = "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc";
    const SIGNATURE: &str =
        "hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg";

    fn verify(algorithm: Option<&str>, signing_input: &[u8]) -> (ProofOutcome, Vec<Finding>) {
        verify_critical(algorithm, signing_input, &[])
    }

    fn verify_critical(
        algorithm: Option<&str>,
        signing_input: &[u8],
        critical: &[String],
    ) -> (ProofOutcome, Vec<Finding>) {
        let signature = URL_SAFE_NO_PAD.decode(SIGNATURE).unwrap();
        verify_signature(algorithm, signing_input, &signature, critical)
    }

    fn verify_signature(
        algorithm: Option<&str>,
        signing_input: &[u8],
        signature: &[u8],
        critical: &[String],
    ) -> (ProofOutcome, Vec<Finding>) {
        let ctx = Context::builder(FixedClock(OffsetDateTime::UNIX_EPOCH)).build();
        verify_in(algorithm, signing_input, signature, critical, true, &ctx)
    }

    /// RFC 8037 A.5's signing input and signature under `algorithm`, with A.5's key or
    /// none, the caller's allowlist given or not.
    fn verify_allowed(
        algorithm: &str,
        allowlist: Option<&AlgorithmAllowlist>,
        with_key: bool,
    ) -> (ProofOutcome, Vec<Finding>) {
        let mut builder = Context::builder(FixedClock(OffsetDateTime::UNIX_EPOCH));
        if let Some(allowlist) = allowlist {
            builder = builder.algorithms(allowlist.clone());
        }
        let signature = URL_SAFE_NO_PAD.decode(SIGNATURE).unwrap();
        let input = SIGNING_INPUT.as_bytes();
        verify_in(
            Some(algorithm),
            input,
            &signature,
            &[],
            with_key,
            &builder.build(),
        )
    }

    fn verify_in(
        algorithm: Option<&str>,
        signing_input: &[u8],
        signature: &[u8],
        critical: &[String],
        with_key: bool,
        ctx: &Context,
    ) -> (ProofOutcome, Vec<Finding>) {
        let key: [u8; 32] = URL_SAFE_NO_PAD.decode(X).unwrap().try_into().unwrap();
        let key = Key::Public(PublicKey::Ed25519(VerifyingKey::from_bytes(&key).unwrap()));
        let algorithm = algorithm.map(|name| DeclaredAlgorithm::Name(name.to_owned()));
        let input = ProofInput::Jws {
            algorithm: algorithm.as_ref(),
            signing_input,
            signature,
            critical,
            key: with_key.then_some(&key),
        };
        Jws.verify(&input, ctx)
    }

    /// The declared algorithm reaches the suite apart from the signing input, so A.4's
    /// header, `{"alg":"EdDSA"}`, does not decide it here.
    #[test]
    fn verifies_rfc8037_a5_under_either_name() {
        let (outcome, findings) = verify(Some("Ed25519"), SIGNING_INPUT.as_bytes());
        assert!(
            matches!(outcome, ProofOutcome::Correct { .. }),
            "{outcome:?} {findings:?}"
        );
        assert!(findings.is_empty(), "{findings:?}");

        let (outcome, findings) = verify(Some("EdDSA"), SIGNING_INPUT.as_bytes());
        assert!(
            matches!(outcome, ProofOutcome::Correct { .. }),
            "{outcome:?} {findings:?}"
        );
        let [finding] = findings.as_slice() else {
            panic!("{findings:?}")
        };
        assert_eq!(
            (finding.code, finding.severity),
            ("verify.algorithm_deprecated", Severity::Info)
        );
    }

    #[test]
    fn rejects_rfc8037_a5_with_one_byte_changed() {
        let mut signing_input = SIGNING_INPUT.as_bytes().to_vec();
        *signing_input.last_mut().unwrap() ^= 1;
        let (outcome, findings) = verify(Some("Ed25519"), &signing_input);
        assert!(matches!(outcome, ProofOutcome::Incorrect));
        assert_eq!(findings[0].code, "verify.signature_invalid");
    }

    /// RFC 8032 §5.1.7 step 1 splits an Ed25519 signature into two 32-byte halves, so
    /// one of any other length is not checked. The finding names the algorithm as the
    /// header declared it.
    #[test]
    fn names_a_signature_of_the_wrong_length() {
        let mut signature = URL_SAFE_NO_PAD.decode(SIGNATURE).unwrap();
        signature.pop();
        let (outcome, findings) =
            verify_signature(Some("Ed25519"), SIGNING_INPUT.as_bytes(), &signature, &[]);
        assert!(matches!(outcome, ProofOutcome::NotAttempted), "{outcome:?}");
        let [finding] = findings.as_slice() else {
            panic!("{findings:?}")
        };
        assert!(
            matches!(
                finding.detail,
                FindingDetail::SignatureLength {
                    algorithm: "Ed25519",
                    expected: 64,
                    found: 63
                }
            ),
            "{finding:?}"
        );
    }

    /// L, the order of the Ed25519 base point (RFC 8032 §5.1), little-endian.
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];

    /// RFC 8032 §5.1.7 step 1: S must be less than L. A.5's signature with L added to S
    /// satisfies the group equation, as it did before, so only the range rejects it.
    #[test]
    fn names_an_s_not_less_than_the_group_order() {
        // L is the order: not a reduced scalar, and 0 when reduced.
        assert!(bool::from(Scalar::from_canonical_bytes(L).is_none()));
        assert_eq!(Scalar::from_bytes_mod_order(L), Scalar::ZERO);
        let mut signature = URL_SAFE_NO_PAD.decode(SIGNATURE).unwrap();
        let mut carry = 0;
        for (byte, l) in signature[32..].iter_mut().zip(L) {
            let [low, high] = (u16::from(*byte) + u16::from(l) + carry).to_le_bytes();
            *byte = low;
            carry = u16::from(high);
        }
        assert_eq!(carry, 0);
        let (outcome, findings) =
            verify_signature(Some("Ed25519"), SIGNING_INPUT.as_bytes(), &signature, &[]);
        assert!(matches!(outcome, ProofOutcome::Incorrect), "{outcome:?}");
        let codes: Vec<_> = findings.iter().map(|f| f.code).collect();
        assert_eq!(codes, ["verify.signature_scalar_out_of_range"]);
    }

    #[test]
    fn names_an_unsupported_algorithm_and_what_is_supported() {
        let (outcome, findings) = verify(Some("ES256K"), SIGNING_INPUT.as_bytes());
        assert!(matches!(outcome, ProofOutcome::NotAttempted));
        assert_eq!(findings[0].attribution, Attribution::Vcrd);
        let FindingDetail::AlgorithmUnsupported {
            declared,
            supported,
        } = &findings[0].detail
        else {
            panic!("{findings:?}")
        };
        assert_eq!(
            (declared.as_str(), supported.as_slice()),
            (
                "ES256K",
                &[
                    "Ed25519", "EdDSA", "ES256", "ES384", "ES512", "RS256", "RS384", "RS512",
                    "PS256", "PS384", "PS512", "HS256", "HS384", "HS512"
                ][..]
            )
        );
    }

    /// RFC 8037 A.5's signature is sound, and is reported as verified beside the
    /// unimplemented critical extension, which alone fails the JWS.
    #[test]
    fn checks_the_signature_beside_an_unimplemented_critical_extension() {
        let critical = ["urn:example:unimplemented".to_owned()];
        let (outcome, findings) =
            verify_critical(Some("Ed25519"), SIGNING_INPUT.as_bytes(), &critical);
        assert!(
            matches!(outcome, ProofOutcome::Correct { .. }),
            "{outcome:?}"
        );
        let [finding] = findings.as_slice() else {
            panic!("{findings:?}")
        };
        assert_eq!(finding.code, "verify.crit_unsupported");
        assert_eq!(finding.attribution, Attribution::Vcrd);
    }

    /// The key type each algorithm takes, as its definition names it, whether or not the
    /// suite implements it: RFC 7518 §3.1 and §6, RFC 8037 §3.1, RFC 8812 §3.2 and RFC
    /// 9864 §2.2.
    #[test]
    fn takes_the_key_type_each_algorithms_definition_names() {
        for (algorithm, kty, crv, takes) in [
            ("Ed25519", "OKP", Some("Ed25519"), true),
            ("Ed25519", "OKP", Some("Ed448"), false),
            ("Ed25519", "EC", Some("Ed25519"), false),
            ("Ed448", "OKP", Some("Ed448"), true),
            ("EdDSA", "OKP", Some("Ed25519"), true),
            ("EdDSA", "OKP", Some("Ed448"), true),
            ("EdDSA", "OKP", Some("X25519"), false),
            ("ES256", "EC", Some("P-256"), true),
            ("ES256", "EC", Some("P-384"), false),
            ("ES384", "EC", Some("P-384"), true),
            ("ES512", "EC", Some("P-521"), true),
            ("ES256K", "EC", Some("secp256k1"), true),
            ("RS256", "RSA", None, true),
            ("PS512", "RSA", None, true),
            ("RS256", "oct", None, false),
            ("HS256", "oct", None, true),
            ("HS512", "RSA", None, false),
            ("none", "oct", None, false),
        ] {
            assert_eq!(
                Jws.takes_key(algorithm, KeyType { kty, crv }),
                takes,
                "{algorithm} {kty} {crv:?}"
            );
        }
    }

    /// Every algorithm the suite names, the ones it implements and the ones whose key
    /// types it knows, is one an allowlist may name (DEVELOPMENT-PLAN.md, milestone 2,
    /// decided 2026-11-28).
    #[test]
    fn every_algorithm_the_suite_names_is_registered() {
        let named = Jws
            .algorithms()
            .iter()
            .chain(KEY_TYPES.iter().map(|(algorithm, _, _)| algorithm));
        for algorithm in named {
            assert!(
                crate::JWS_ALGORITHMS.contains(algorithm),
                "{algorithm} is not in JWS_ALGORITHMS"
            );
        }
    }

    /// The allowlist's rule (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-11-28), stated
    /// once here: `none` is the input's error alone, never a policy question; otherwise an
    /// algorithm the suite does not implement is unsupported, and one the caller's list
    /// does not allow is not allowed, after it; either means no proof. `EdDSA` and
    /// `Ed25519` are one algorithm for an Ed25519 key (RFC 8037 §3.1; RFC 9864 §2.2), and
    /// for no key, taken as Ed25519's. The test's key is A.5's Ed25519 key. An algorithm
    /// that vcrd implements and the list allows, but that does not take an Ed25519 key,
    /// such as ES256, is `verify.key_type_mismatch` (decided 2026-11-29). Otherwise A.5's
    /// signature verifies under either name. Checked for every registered name and one
    /// that is not, against no list, each name alone, the supported set and every name
    /// that may be allowed, with A.5's key and with none.
    #[test]
    fn checks_support_and_the_allowlist_independently() {
        let allowable: Vec<&str> = crate::JWS_ALGORITHMS
            .iter()
            .copied()
            .filter(|&name| name != "none")
            .collect();
        let mut lists = vec![None];
        lists.extend(
            allowable
                .iter()
                .map(|&name| Some(AlgorithmAllowlist::new([name]).unwrap())),
        );
        lists.push(Some(AlgorithmAllowlist::new(Jws.algorithms()).unwrap()));
        lists.push(Some(AlgorithmAllowlist::new(&allowable).unwrap()));
        let eddsa = |name: &str| [ED25519, EDDSA].contains(&name);
        let declared_names = crate::JWS_ALGORITHMS
            .iter()
            .copied()
            .chain(["X-unregistered"]);
        for declared in declared_names {
            for list in &lists {
                for with_key in [true, false] {
                    let allowed = list.as_ref().is_none_or(|list| {
                        let names = list.names();
                        names.contains(&declared)
                            || (eddsa(declared) && names.iter().any(|name| eddsa(name)))
                    });
                    let mut expected = Vec::new();
                    if declared == "none" {
                        expected.push(("verify.algorithm_none", Attribution::Input));
                    } else {
                        if !Jws.algorithms().contains(&declared) {
                            expected.push(("verify.algorithm_unsupported", Attribution::Vcrd));
                        }
                        if !allowed {
                            expected.push(("verify.algorithm_not_allowed", Attribution::Policy));
                        }
                        let ed25519 = KeyType {
                            kty: "OKP",
                            crv: Some("Ed25519"),
                        };
                        if expected.is_empty() && with_key && !Jws.takes_key(declared, ed25519) {
                            expected.push(("verify.key_type_mismatch", Attribution::Input));
                        }
                    }
                    let case = format!("{declared} {list:?} key {with_key}");
                    let (outcome, findings) = verify_allowed(declared, list.as_ref(), with_key);
                    let errors: Vec<_> = findings
                        .iter()
                        .filter(|f| f.severity == Severity::Error)
                        .map(|f| (f.code, f.attribution))
                        .collect();
                    assert_eq!(errors, expected, "{case}");
                    let correct = matches!(outcome, ProofOutcome::Correct { .. });
                    assert_eq!(correct, expected.is_empty() && with_key, "{case}");
                    for finding in &findings {
                        if let FindingDetail::AlgorithmNotAllowed {
                            declared: named,
                            allowed,
                        } = &finding.detail
                        {
                            assert_eq!(named, declared, "{case}");
                            let names = list.as_ref().map(AlgorithmAllowlist::names);
                            assert_eq!(Some(allowed.as_slice()), names, "{case}");
                        }
                    }
                }
            }
        }
    }

    /// A key of every type vcrd decodes: RFC 8037 A.5's Ed25519 key, a key on each EC curve
    /// from a fixed scalar, an RSA key with a 2048-bit modulus, and a 256-bit `oct` key.
    fn every_key_type() -> Vec<Key> {
        let ed25519: [u8; 32] = URL_SAFE_NO_PAD.decode(X).unwrap().try_into().unwrap();
        let mut p521 = [1; 66];
        p521[0] = 0;
        vec![
            PublicKey::Ed25519(VerifyingKey::from_bytes(&ed25519).unwrap()),
            PublicKey::P256(
                *p256::ecdsa::SigningKey::from_slice(&[1; 32])
                    .unwrap()
                    .verifying_key(),
            ),
            PublicKey::P384(
                *p384::ecdsa::SigningKey::from_slice(&[1; 48])
                    .unwrap()
                    .verifying_key(),
            ),
            PublicKey::P521(
                *p521::ecdsa::SigningKey::from_slice(&p521)
                    .unwrap()
                    .verifying_key(),
            ),
            PublicKey::Rsa(
                rsa::PublicKey::new(
                    rsa::BoxedUint::from_be_slice_vartime(&crate::keys::test_rsa::modulus(2048)),
                    rsa::BoxedUint::from(65_537u64),
                )
                .unwrap(),
            ),
        ]
        .into_iter()
        .map(Key::Public)
        .chain([Key::Symmetric(crate::keys::SymmetricKey::new(vec![1; 32]))])
        .collect()
    }

    /// RFC 8037 A.5's signing input and signature under `algorithm`, with `key`.
    fn verify_with(algorithm: &str, key: &Key, ctx: &Context) -> (ProofOutcome, Vec<Finding>) {
        let signature = URL_SAFE_NO_PAD.decode(SIGNATURE).unwrap();
        verify_key(algorithm, SIGNING_INPUT.as_bytes(), &signature, key, ctx)
    }

    /// `signature` over `signing_input` under `algorithm`, with `key`.
    fn verify_bytes(
        algorithm: &str,
        signing_input: &[u8],
        signature: &[u8],
        key: &PublicKey,
        ctx: &Context,
    ) -> (ProofOutcome, Vec<Finding>) {
        let key = Key::Public(key.clone());
        verify_key(algorithm, signing_input, signature, &key, ctx)
    }

    /// `signature` over `signing_input` under `algorithm`, with any key.
    fn verify_key(
        algorithm: &str,
        signing_input: &[u8],
        signature: &[u8],
        key: &Key,
        ctx: &Context,
    ) -> (ProofOutcome, Vec<Finding>) {
        let algorithm = DeclaredAlgorithm::Name(algorithm.to_owned());
        let input = ProofInput::Jws {
            algorithm: Some(&algorithm),
            signing_input,
            signature,
            critical: &[],
            key: Some(key),
        };
        Jws.verify(&input, ctx)
    }

    fn no_policy() -> Context {
        Context::builder(FixedClock(OffsetDateTime::UNIX_EPOCH)).build()
    }

    /// The error findings' codes, in order.
    fn error_codes(findings: &[Finding]) -> Vec<&'static str> {
        findings
            .iter()
            .filter(|f| f.severity == Severity::Error)
            .map(|f| f.code)
            .collect()
    }

    /// Big-endian octets of a hexadecimal integer, left-padded with zeros to `length`.
    fn be_octets(hex: &str, length: usize) -> Vec<u8> {
        let mut octets = vec![0; length];
        for (i, digit) in hex.chars().rev().enumerate() {
            let digit = u8::try_from(digit.to_digit(16).unwrap()).unwrap();
            octets[length - 1 - i / 2] |= digit << (4 * (i % 2));
        }
        octets
    }

    /// An ECDSA key from its affine coordinates, `Ux` and `Uy`, as SEC 1 v2.0 §2.3.3's
    /// uncompressed point.
    fn ecdsa_key(algorithm: &str, ux: &[u8], uy: &[u8]) -> PublicKey {
        let sec1 = [&[0x04][..], ux, uy].concat();
        match algorithm {
            ES256 => PublicKey::P256(p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).unwrap()),
            ES384 => PublicKey::P384(p384::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).unwrap()),
            ES512 => PublicKey::P521(p521::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).unwrap()),
            other => panic!("{other}"),
        }
    }

    /// R || S, signed by the private key `d` over `message` with the crates' signing,
    /// which the fixture generator uses (vcrd-core/tests/fixtures.rs), and the public key.
    fn ecdsa_sign(algorithm: &str, d: &[u8], message: &[u8]) -> (Vec<u8>, PublicKey) {
        use p256::ecdsa::signature::Signer as _;
        match algorithm {
            ES256 => {
                let key = p256::ecdsa::SigningKey::from_slice(d).unwrap();
                let signature: p256::ecdsa::Signature = key.sign(message);
                (
                    signature.to_bytes().to_vec(),
                    PublicKey::P256(*key.verifying_key()),
                )
            }
            ES384 => {
                let key = p384::ecdsa::SigningKey::from_slice(d).unwrap();
                let signature: p384::ecdsa::Signature = key.sign(message);
                (
                    signature.to_bytes().to_vec(),
                    PublicKey::P384(*key.verifying_key()),
                )
            }
            ES512 => {
                let key = p521::ecdsa::SigningKey::from_slice(d).unwrap();
                let signature: p521::ecdsa::Signature = key.sign(message);
                (
                    signature.to_bytes().to_vec(),
                    PublicKey::P521(*key.verifying_key()),
                )
            }
            other => panic!("{other}"),
        }
    }

    /// The group order n, big-endian, derived from the curve's scalar field: n − 1 is −1,
    /// and n is odd, so adding 1 to n − 1's last octet does not carry.
    fn order(algorithm: &str) -> Vec<u8> {
        use p256::elliptic_curve::ff::PrimeField as _;
        let mut n = match algorithm {
            ES256 => (-p256::Scalar::ONE).to_repr().to_vec(),
            ES384 => (-p384::Scalar::ONE).to_repr().to_vec(),
            ES512 => (-p521::Scalar::ONE).to_repr().to_vec(),
            other => panic!("{other}"),
        };
        *n.last_mut().unwrap() += 1;
        n
    }

    /// a − b, big-endian, for a ≥ b of one length.
    fn minus(a: &[u8], b: &[u8]) -> Vec<u8> {
        let mut difference = vec![0; a.len()];
        let mut borrow = 0;
        for i in (0..a.len()).rev() {
            let d = i16::from(a[i]) - i16::from(b[i]) - borrow;
            borrow = i16::from(d < 0);
            difference[i] = u8::try_from(d + 256 * borrow).unwrap();
        }
        difference
    }

    /// The ECDSA algorithms, each with the octet length of R and of S.
    const ECDSA_ALGORITHMS: [(&str, usize); 3] = [
        (ES256, ES256_SCALAR),
        (ES384, ES384_SCALAR),
        (ES512, ES512_SCALAR),
    ];

    /// A message, and the r and s of its signature, in hexadecimal.
    type Rfc6979Signature = (&'static str, &'static str, &'static str);

    /// An algorithm, and its curve's private key x and public key (Ux, Uy), in
    /// hexadecimal, with the signatures of two messages.
    type Rfc6979Curve = (
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        [Rfc6979Signature; 2],
    );

    /// RFC 6979 A.2.5–A.2.7: each curve's private key x, public key (Ux, Uy), and the
    /// (r, s) of "sample" and "test", with the SHA-2 hash RFC 7518 §3.4 pairs with it.
    const RFC6979: [Rfc6979Curve; 3] = [
        (
            ES256,
            "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721",
            "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6",
            "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299",
            [
                (
                    "sample",
                    "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716",
                    "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8",
                ),
                (
                    "test",
                    "F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367",
                    "019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083",
                ),
            ],
        ),
        (
            ES384,
            "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5",
            "EC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64DEF8F0EA9055866064A254515480BC13",
            "8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1288B231C3AE0D4FE7344FD2533264720",
            [
                (
                    "sample",
                    "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46",
                    "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8",
                ),
                (
                    "test",
                    "8203B63D3C853E8D77227FB377BCF7B7B772E97892A80F36AB775D509D7A5FEB0542A7F0812998DA8F1DD3CA3CF023DB",
                    "DDD0760448D42D8A43AF45AF836FCE4DE8BE06B485E9B61B827C2F13173923E06A739F040649A667BF3B828246BAA5A5",
                ),
            ],
        ),
        (
            ES512,
            "0FAD06DAA62BA3B25D2FB40133DA757205DE67F5BB0018FEE8C86E1B68C7E75CAA896EB32F1F47C70855836A6D16FCC1466F6D8FBEC67DB89EC0C08B0E996B83538",
            "1894550D0785932E00EAA23B694F213F8C3121F86DC97A04E5A7167DB4E5BCD371123D46E45DB6B5D5370A7F20FB633155D38FFA16D2BD761DCAC474B9A2F5023A4",
            "0493101C962CD4D2FDDF782285E64584139C2F91B47F87FF82354D6630F746A28A0DB25741B5B34A828008B22ACC23F924FAAFBD4D33F81EA66956DFEAA2BFDFCF5",
            [
                (
                    "sample",
                    "0C328FAFCBD79DD77850370C46325D987CB525569FB63C5D3BC53950E6D4C5F174E25A1EE9017B5D450606ADD152B534931D7D4E8455CC91F9B15BF05EC36E377FA",
                    "0617CCE7CF5064806C467F678D3B4080D6F1CC50AF26CA209417308281B68AF282623EAA63E5B5C0723D8B8C37FF0777B1A20F8CCB1DCCC43997F1EE0E44DA4A67A",
                ),
                (
                    "test",
                    "13E99020ABF5CEE7525D16B69B229652AB6BDF2AFFCAEF38773B4B7D08725F10CDB93482FDCC54EDCEE91ECA4166B2A7C6265EF0CE2BD7051B7CEF945BABD47EE6D",
                    "1FBD0013C674AA79CB39849527916CE301C66EA7CE8B80682786AD60F98F7E78A19CA69EFF5C57400E3B3A0AD66CE0978214D13BAF4E9AC60752F7B155E2DE4DCE3",
                ),
            ],
        ),
    ];

    /// RFC 6979 A.2.5–A.2.7: each signature verifies under its curve's key with the hash
    /// RFC 7518 §3.4 pairs with the curve, and not under the other message. P-256's
    /// "sample" s is above n/2, so the high form verifies too. The private key signs each
    /// message to the RFC's (r, s), which RFC 6979's deterministic k gives: the crates'
    /// signing, which the fixture generator uses, is RFC 6979's (ARCHITECTURE §10 [C1]).
    #[test]
    fn rfc6979_known_answers() {
        for (algorithm, x, ux, uy, vectors) in RFC6979 {
            let length = ECDSA_ALGORITHMS
                .iter()
                .find(|(a, _)| *a == algorithm)
                .unwrap()
                .1;
            let key = ecdsa_key(algorithm, &be_octets(ux, length), &be_octets(uy, length));
            for (i, (message, r, s)) in vectors.iter().enumerate() {
                let case = format!("{algorithm} {message}");
                let signature = [be_octets(r, length), be_octets(s, length)].concat();
                let (outcome, findings) = verify_bytes(
                    algorithm,
                    message.as_bytes(),
                    &signature,
                    &key,
                    &no_policy(),
                );
                assert!(
                    matches!(outcome, ProofOutcome::Correct { .. }),
                    "{case}: {findings:?}"
                );
                assert!(findings.is_empty(), "{case}: {findings:?}");
                let other = vectors[1 - i].0;
                let (_, findings) =
                    verify_bytes(algorithm, other.as_bytes(), &signature, &key, &no_policy());
                assert_eq!(
                    error_codes(&findings),
                    ["verify.signature_invalid"],
                    "{case}"
                );
                let (signed, signer) =
                    ecdsa_sign(algorithm, &be_octets(x, length), message.as_bytes());
                assert_eq!(signer, key, "{case}");
                assert_eq!(signed, signature, "{case}: the crate's signing");
            }
        }
    }

    /// RFC 7515 A.2.1's RSA key's modulus, as the RFC prints it, a line to a string.
    const RFC7515_A2_N: &str = concat!(
        "ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddx",
        "HmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMs",
        "D1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSH",
        "SXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdV",
        "MTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8",
        "NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ",
    );

    /// RFC 7515 A.2.1's JWS, in the JWS Compact Serialization, a printed line to a string.
    const RFC7515_A2_JWS: &str = concat!(
        "eyJhbGciOiJSUzI1NiJ9",
        ".",
        "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFt",
        "cGxlLmNvbS9pc19yb290Ijp0cnVlfQ",
        ".",
        "cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7",
        "AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4",
        "BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K",
        "0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqv",
        "hJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrB",
        "p0igcN_IoypGlUPQGe77Rw",
    );

    /// RFC 7520 §3.4's RSA key, Figure 4: its modulus and private exponent and primes, as
    /// the RFC prints them, a line to a string. Its exponent is 65537 (`AQAB`).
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

    /// RFC 7520 §4's payload, base64url-encoded: Figure 8.
    const RFC7520_PAYLOAD: &str = concat!(
        "SXTigJlzIGEgZGFuZ2Vyb3VzIGJ1c2luZXNzLCBGcm9kbywgZ29pbmcgb3V0IH",
        "lvdXIgZG9vci4gWW91IHN0ZXAgb250byB0aGUgcm9hZCwgYW5kIGlmIHlvdSBk",
        "b24ndCBrZWVwIHlvdXIgZmVldCwgdGhlcmXigJlzIG5vIGtub3dpbmcgd2hlcm",
        "UgeW91IG1pZ2h0IGJlIHN3ZXB0IG9mZiB0by4",
    );

    /// RFC 7520 §4.1's JWS Protected Header and JWS Signature (RS256), Figures 10 and 12.
    const RFC7520_RS256_HEADER: &str = concat!(
        "eyJhbGciOiJSUzI1NiIsImtpZCI6ImJpbGJvLmJhZ2dpbnNAaG9iYml0b24uZX",
        "hhbXBsZSJ9",
    );
    const RFC7520_RS256_SIGNATURE: &str = concat!(
        "MRjdkly7_-oTPTS3AXP41iQIGKa80A0ZmTuV5MEaHoxnW2e5CZ5NlKtainoFmK",
        "ZopdHM1O2U4mwzJdQx996ivp83xuglII7PNDi84wnB-BDkoBwA78185hX-Es4J",
        "IwmDLJK3lfWRa-XtL0RnltuYv746iYTh_qHRD68BNt1uSNCrUCTJDt5aAE6x8w",
        "W1Kt9eRo4QPocSadnHXFxnt8Is9UzpERV0ePPQdLuW3IS_de3xyIrDaLGdjluP",
        "xUAhb6L2aXic1U12podGU0KLUQSE_oI-ZnmKJ3F4uOZDnd6QZWJushZ41Axf_f",
        "cIe8u9ipH84ogoree7vjbU5y18kDquDg",
    );

    /// RFC 7520 §4.2's JWS Protected Header and JWS Signature (PS384), Figures 17 and 19.
    const RFC7520_PS384_HEADER: &str = concat!(
        "eyJhbGciOiJQUzM4NCIsImtpZCI6ImJpbGJvLmJhZ2dpbnNAaG9iYml0b24uZX",
        "hhbXBsZSJ9",
    );
    const RFC7520_PS384_SIGNATURE: &str = concat!(
        "cu22eBqkYDKgIlTpzDXGvaFfz6WGoz7fUDcfT0kkOy42miAh2qyBzk1xEsnk2I",
        "pN6-tPid6VrklHkqsGqDqHCdP6O8TTB5dDDItllVo6_1OLPpcbUrhiUSMxbbXU",
        "vdvWXzg-UD8biiReQFlfz28zGWVsdiNAUf8ZnyPEgVFn442ZdNqiVJRmBqrYRX",
        "e8P_ijQ7p8Vdz0TTrxUeT3lm8d9shnr2lfJT8ImUjvAA2Xez2Mlp8cBE5awDzT",
        "0qI0n6uiP1aCN_2_jLAeQTlqRHtfa64QQSUmFAAjVKPbByi7xho0uTOcbH510a",
        "6GYmJUAfmWjwZ6oD4ifKo8DYM-X72Eaw",
    );

    /// RFC 7520 §3.1's P-521 public key, Figure 1: its coordinates, as the RFC prints them,
    /// a line to a string.
    const RFC7520_P521_X: &str = concat!(
        "AHKZLLOsCOzz5cY97ewNUajB957y-C-U88c3v13nmGZx6sYl_oJXu9",
        "A5RkTKqjqvjyekWF-7ytDyRXYgCF5cj0Kt",
    );
    const RFC7520_P521_Y: &str = concat!(
        "AdymlHvOiLxXkEhayXQnNCvDX4h9htZaCJN34kfmC6pV5OhQHiraVy",
        "SsUdaQkAgDPrwQrJmbnX9cwlGfP-HqHZR1",
    );

    /// RFC 7520 §4.3's JWS Protected Header and JWS Signature (ES512), Figures 24 and 26.
    const RFC7520_ES512_HEADER: &str = concat!(
        "eyJhbGciOiJFUzUxMiIsImtpZCI6ImJpbGJvLmJhZ2dpbnNAaG9iYml0b24uZX",
        "hhbXBsZSJ9",
    );
    const RFC7520_ES512_SIGNATURE: &str = concat!(
        "AE_R_YZCChjn4791jSQCrdPZCNYqHXCTZH0-JZGYNlaAjP2kqaluUIIUnC9qvb",
        "u9Plon7KRTzoNEuT4Va2cmL1eJAQy3mtPBu_u_sDDyYjnAMDxXPn7XrT0lw-kv",
        "AD890jl8e2puQens_IEKBpHABlsbEPX6sFY8OcGDqoRuBomu9xQ2",
    );

    /// A big-endian integer from its base64url octets.
    fn uint(text: &str) -> rsa::BoxedUint {
        rsa::BoxedUint::from_be_slice_vartime(&URL_SAFE_NO_PAD.decode(text).unwrap())
    }

    /// RFC 7520 §3.4's private key, which `rsa` checks: its primes' product is its
    /// modulus.
    fn rfc7520_private_key() -> rsa::PrivateKey {
        rsa::PrivateKey::from_components(
            uint(RFC7520_N),
            uint("AQAB"),
            uint(RFC7520_D),
            vec![uint(RFC7520_P), uint(RFC7520_Q)],
        )
        .unwrap()
    }

    /// A salt source for RSASSA-PSS signatures that gives the same octets on every run,
    /// SHA-512 over a counter, so that a test's signatures are fixed. Not unpredictable,
    /// which PSS asks of a signer's salt, and so for tests alone.
    struct FixedSalt {
        counter: u64,
        block: Vec<u8>,
    }

    impl FixedSalt {
        fn new() -> Self {
            FixedSalt {
                counter: 0,
                block: Vec::new(),
            }
        }
    }

    impl rand_core::TryRng for FixedSalt {
        type Error = std::convert::Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            let mut octets = [0; 4];
            self.try_fill_bytes(&mut octets)?;
            Ok(u32::from_le_bytes(octets))
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            let mut octets = [0; 8];
            self.try_fill_bytes(&mut octets)?;
            Ok(u64::from_le_bytes(octets))
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            use sha2::Digest as _;
            for octet in dst {
                if self.block.is_empty() {
                    self.block = Sha512::digest(self.counter.to_be_bytes()).to_vec();
                    self.counter += 1;
                }
                *octet = self.block.pop().unwrap();
            }
            Ok(())
        }
    }

    impl rand_core::TryCryptoRng for FixedSalt {}

    /// A signature over `message` under `algorithm` with RFC 7520 §3.4's key, by `rsa`'s
    /// signing, which the fixture generator uses (vcrd-core/tests/fixtures.rs). A PSS
    /// signature's salt is `salt_length` octets, or the hash's output length.
    fn rsa_sign(algorithm: &str, message: &[u8], salt_length: Option<usize>) -> Vec<u8> {
        use rsa::signature::{RandomizedSigner as _, SignatureEncoding as _, Signer as _};
        let key = rfc7520_private_key();
        let pss = |hash_length| salt_length.unwrap_or(hash_length);
        let mut salt = FixedSalt::new();
        match algorithm {
            "RS256" => rsa::pkcs1v15::SigningKey::<Sha256>::new(key)
                .sign(message)
                .to_vec(),
            "RS384" => rsa::pkcs1v15::SigningKey::<Sha384>::new(key)
                .sign(message)
                .to_vec(),
            "RS512" => rsa::pkcs1v15::SigningKey::<Sha512>::new(key)
                .sign(message)
                .to_vec(),
            "PS256" => rsa::pss::SigningKey::<Sha256>::new_with_salt_len(key, pss(32))
                .sign_with_rng(&mut salt, message)
                .to_vec(),
            "PS384" => rsa::pss::SigningKey::<Sha384>::new_with_salt_len(key, pss(48))
                .sign_with_rng(&mut salt, message)
                .to_vec(),
            "PS512" => rsa::pss::SigningKey::<Sha512>::new_with_salt_len(key, pss(64))
                .sign_with_rng(&mut salt, message)
                .to_vec(),
            other => panic!("{other}"),
        }
    }

    /// RFC 7520 §3.4's public key.
    fn rfc7520_key() -> PublicKey {
        PublicKey::Rsa(rfc7520_private_key().to_public_key())
    }

    /// RFC 7520 §4.1 (RS256) and §4.2 (PS384), with §3.4's key: each JWS verifies. And
    /// RSASSA-PKCS1-v1_5 is deterministic, so `rsa`'s signing, which the fixture generator
    /// uses, gives §4.1's signature exactly. PSS's salt is random, so §4.2's can only be
    /// verified.
    #[test]
    fn rfc7520_known_answers() {
        let key = rfc7520_key();
        for (algorithm, header, signature) in [
            ("RS256", RFC7520_RS256_HEADER, RFC7520_RS256_SIGNATURE),
            ("PS384", RFC7520_PS384_HEADER, RFC7520_PS384_SIGNATURE),
        ] {
            let signing_input = format!("{header}.{RFC7520_PAYLOAD}");
            let signature = URL_SAFE_NO_PAD.decode(signature).unwrap();
            let (outcome, findings) = verify_bytes(
                algorithm,
                signing_input.as_bytes(),
                &signature,
                &key,
                &no_policy(),
            );
            assert!(
                matches!(outcome, ProofOutcome::Correct { .. }),
                "{algorithm}: {findings:?}"
            );
            if algorithm == "RS256" {
                assert_eq!(
                    rsa_sign(algorithm, signing_input.as_bytes(), None),
                    signature
                );
            }
        }
    }

    /// RFC 7520 §4.3 (ES512), with §3.1's public key: the JWS verifies. ECDSA's signature
    /// is random, so §4.3's can only be verified, as RFC 7515 A.4's.
    #[test]
    fn rfc7520_es512_known_answer() {
        let jwk = format!(
            r#"{{"kty":"EC","crv":"P-521","x":"{RFC7520_P521_X}","y":"{RFC7520_P521_Y}"}}"#
        );
        let key = crate::keys::Jwk::parse(
            &crate::Json::parse(jwk.as_bytes()).unwrap(),
            &crate::Limits::default(),
        )
        .unwrap()
        .key
        .unwrap();
        let signing_input = format!("{RFC7520_ES512_HEADER}.{RFC7520_PAYLOAD}");
        let signature = URL_SAFE_NO_PAD.decode(RFC7520_ES512_SIGNATURE).unwrap();
        let (outcome, findings) = verify_bytes(
            "ES512",
            signing_input.as_bytes(),
            &signature,
            &key,
            &no_policy(),
        );
        assert!(
            matches!(outcome, ProofOutcome::Correct { .. }),
            "{findings:?}"
        );
    }

    /// RFC 7515 A.2 (RS256), A.3 (ES256) and A.4 (ES512): each JWS verifies under its JWK's
    /// public key.
    #[test]
    fn rfc7515_known_answers() {
        let rs256 = format!(r#"{{"kty":"RSA","n":"{RFC7515_A2_N}","e":"AQAB"}}"#);
        for (jwk, jws) in [
            (rs256.as_str(), RFC7515_A2_JWS),
            (
                r#"{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}"#,
                "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q",
            ),
            (
                r#"{"kty":"EC","crv":"P-521","x":"AekpBQ8ST8a8VcfVOTNl353vSrDCLLJXmPk06wTjxrrjcBpXp5EOnYG_NjFZ6OvLFV1jSfS9tsz4qUxcWceqwQGk","y":"ADSmRA43Z1DSNx_RvcLI87cdL07l6jQyyBXMoxVg_l2Th-x3S1WDhjDly79ajL4Kkd0AZMaZmh9ubmf63e3kyMj2"}"#,
                "eyJhbGciOiJFUzUxMiJ9.UGF5bG9hZA.AdwMgeerwtHoh-l192l60hp9wAHZFVJbLfD_UxMi70cwnZOYaRI1bKPWROc-mZZqwqT2SI-KGDKB34XO0aw_7XdtAG8GaSwFKdCAPZgoXD2YBJZCPEX3xKpRwcdOO8KpEHwJjyqOgzDO7iKvU8vcnwNrmxYbSW9ERBXukOXolLzeO_Jn",
            ),
        ] {
            let key = crate::keys::Jwk::parse(
                &crate::Json::parse(jwk.as_bytes()).unwrap(),
                &crate::Limits::default(),
            )
            .unwrap()
            .key
            .unwrap();
            let (signing_input, signature) = jws.rsplit_once('.').unwrap();
            let header = signing_input.split('.').next().unwrap();
            let header: serde_json::Value =
                serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).unwrap()).unwrap();
            let algorithm = header["alg"].as_str().unwrap();
            let signature = URL_SAFE_NO_PAD.decode(signature).unwrap();
            let (outcome, findings) = verify_bytes(
                algorithm,
                signing_input.as_bytes(),
                &signature,
                &key,
                &no_policy(),
            );
            assert!(
                matches!(outcome, ProofOutcome::Correct { .. }),
                "{algorithm}: {findings:?}"
            );
        }
    }

    /// A key and its correct signature over A.5's signing input, for each ECDSA
    /// algorithm, from a fixed private key.
    fn ecdsa_cases() -> Vec<(&'static str, usize, PublicKey, Vec<u8>)> {
        ECDSA_ALGORITHMS
            .iter()
            .map(|&(algorithm, length)| {
                let mut d = vec![7; length];
                d[0] = 0;
                let (signature, key) = ecdsa_sign(algorithm, &d, SIGNING_INPUT.as_bytes());
                (algorithm, length, key, signature)
            })
            .collect()
    }

    /// RFC 7518 §3.4 and FIPS 186-5 §6.4.2. R || S of any other length, another
    /// algorithm's or a DER encoding, is `verify.signature_length`, with no proof. An r or s
    /// of 0 or n is `verify.signature_scalar_out_of_range`. The form with n − s verifies as
    /// the one with s does (decided 2026-11-29).
    #[test]
    fn checks_an_ecdsa_signatures_length_and_scalars() {
        for (algorithm, length, key, signature) in ecdsa_cases() {
            let check = |signature: &[u8]| {
                verify_bytes(
                    algorithm,
                    SIGNING_INPUT.as_bytes(),
                    signature,
                    &key,
                    &no_policy(),
                )
            };
            let (outcome, findings) = check(&signature);
            assert!(
                matches!(outcome, ProofOutcome::Correct { .. }),
                "{algorithm}: {findings:?}"
            );
            let (r, s) = signature.split_at(length);
            let n = order(algorithm);
            let high = [r, &minus(&n, s)].concat();
            let (outcome, findings) = check(&high);
            assert!(
                matches!(outcome, ProofOutcome::Correct { .. }),
                "{algorithm} n − s: {findings:?}"
            );
            let zero = vec![0; length];
            for (case, signature) in [
                ("r = 0", [&zero[..], s].concat()),
                ("s = 0", [r, &zero[..]].concat()),
                ("r = n", [&n[..], s].concat()),
                ("s = n", [r, &n[..]].concat()),
            ] {
                let (outcome, findings) = check(&signature);
                assert!(
                    matches!(outcome, ProofOutcome::Incorrect),
                    "{algorithm} {case}"
                );
                assert_eq!(
                    error_codes(&findings),
                    ["verify.signature_scalar_out_of_range"],
                    "{algorithm} {case}"
                );
            }
            let der = match &key {
                PublicKey::P256(_) => p256::ecdsa::Signature::from_slice(&signature)
                    .unwrap()
                    .to_der()
                    .as_bytes()
                    .to_vec(),
                PublicKey::P384(_) => p384::ecdsa::Signature::from_slice(&signature)
                    .unwrap()
                    .to_der()
                    .as_bytes()
                    .to_vec(),
                PublicKey::P521(_) => p521::ecdsa::Signature::from_slice(&signature)
                    .unwrap()
                    .to_der()
                    .as_bytes()
                    .to_vec(),
                PublicKey::Ed25519(_) | PublicKey::Rsa(_) => panic!("{algorithm}"),
            };
            let mut lengths: Vec<usize> = ECDSA_ALGORITHMS.iter().map(|(_, l)| 2 * l).collect();
            lengths.extend([2 * length - 1, 2 * length + 1, 64 + 1]);
            lengths.retain(|&l| l != 2 * length);
            let mut wrong: Vec<Vec<u8>> = lengths.iter().map(|&l| vec![1; l]).collect();
            wrong.push(der);
            for signature in wrong {
                let (outcome, findings) = check(&signature);
                assert!(matches!(outcome, ProofOutcome::NotAttempted), "{algorithm}");
                let [finding] = findings.as_slice() else {
                    panic!("{algorithm}: {findings:?}")
                };
                assert!(
                    matches!(
                        finding.detail,
                        FindingDetail::SignatureLength { algorithm: named, expected, found }
                            if named == algorithm
                                && expected == 2 * length
                                && found == signature.len()
                    ),
                    "{algorithm}: {finding:?}"
                );
            }
        }
    }

    /// The RSA algorithms: RSASSA-PKCS1-v1_5 and RSASSA-PSS, each with SHA-256, SHA-384
    /// and SHA-512 (RFC 7518 §3.3, §3.5).
    const RSA_ALGORITHMS: [&str; 6] = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"];

    /// An RSA key with a [`test_rsa::modulus`] `bits` long and the exponent 65537, and the
    /// modulus's octets.
    fn rsa_key_of_length(bits: usize) -> (PublicKey, Vec<u8>) {
        let n = crate::keys::test_rsa::modulus(bits);
        let key = rsa::PublicKey::new(
            rsa::BoxedUint::from_be_slice_vartime(&n),
            rsa::BoxedUint::from(65_537u64),
        )
        .unwrap();
        (PublicKey::Rsa(key), n)
    }

    /// RFC 8017 §8.1.2 and §8.2.2, steps 1 and 2: an RSA signature is k octets, k the
    /// modulus's length in octets, and as an integer it is less than the modulus n. Any
    /// other length is `verify.signature_length`, with no proof. k octets not less than n
    /// are `verify.signature_scalar_out_of_range`, RFC 8017 §5.2.2's "signature
    /// representative out of range". Less than n, the signature is checked, and these are
    /// `verify.signature_invalid`. For every RS and PS algorithm, under moduli whose length
    /// is a whole number of octets and one whose length is not.
    #[test]
    fn checks_an_rsa_signatures_length_and_range() {
        for bits in [2048, 2049, 3072, 4096] {
            let (key, n) = rsa_key_of_length(bits);
            let k = n.len();
            let mut one = vec![0; k];
            *one.last_mut().unwrap() = 1;
            for algorithm in RSA_ALGORITHMS {
                let check = |signature: &[u8]| {
                    verify_bytes(
                        algorithm,
                        SIGNING_INPUT.as_bytes(),
                        signature,
                        &key,
                        &no_policy(),
                    )
                };
                for length in [0, 64, k - 1, k + 1] {
                    let (outcome, findings) = check(&vec![1; length]);
                    let case = format!("{algorithm} {bits} bits, {length} octets");
                    assert!(matches!(outcome, ProofOutcome::NotAttempted), "{case}");
                    let [finding] = findings.as_slice() else {
                        panic!("{case}: {findings:?}")
                    };
                    assert!(
                        matches!(
                            finding.detail,
                            FindingDetail::SignatureLength { algorithm: named, expected, found }
                                if named == algorithm && expected == k && found == length
                        ),
                        "{case}: {finding:?}"
                    );
                }
                for (case, signature, expected) in [
                    ("n", n.clone(), "verify.signature_scalar_out_of_range"),
                    (
                        "all ones",
                        vec![0xff; k],
                        "verify.signature_scalar_out_of_range",
                    ),
                    ("n − 1", minus(&n, &one), "verify.signature_invalid"),
                    ("zero", vec![0; k], "verify.signature_invalid"),
                ] {
                    let (outcome, findings) = check(&signature);
                    let case = format!("{algorithm} {bits} bits, {case}");
                    assert!(matches!(outcome, ProofOutcome::Incorrect), "{case}");
                    assert_eq!(error_codes(&findings), [expected], "{case}");
                }
            }
        }
    }

    /// Any one octet of the signing input or the signature changed makes the proof
    /// incorrect: `verify.signature_scalar_out_of_range` where the change takes r or s out
    /// of [1, n − 1] (FIPS 186-5 §6.4.2), `verify.signature_invalid` otherwise.
    #[test]
    fn rejects_an_ecdsa_signature_with_any_octet_changed() {
        let in_range = |scalar: &[u8], n: &[u8]| scalar.iter().any(|&b| b != 0) && scalar < n;
        for (algorithm, length, key, signature) in ecdsa_cases() {
            let n = order(algorithm);
            let input = SIGNING_INPUT.as_bytes();
            let changed = |bytes: &[u8], i: usize| {
                let mut bytes = bytes.to_vec();
                bytes[i] ^= 1;
                bytes
            };
            let mut cases: Vec<(Vec<u8>, Vec<u8>)> = (0..input.len())
                .map(|i| (changed(input, i), signature.clone()))
                .collect();
            cases.extend((0..signature.len()).map(|i| (input.to_vec(), changed(&signature, i))));
            for (i, (input, signature)) in cases.iter().enumerate() {
                let (r, s) = signature.split_at(length);
                let expected = if in_range(r, &n) && in_range(s, &n) {
                    "verify.signature_invalid"
                } else {
                    "verify.signature_scalar_out_of_range"
                };
                let (outcome, findings) =
                    verify_bytes(algorithm, input, signature, &key, &no_policy());
                assert!(
                    matches!(outcome, ProofOutcome::Incorrect),
                    "{algorithm} {i}"
                );
                assert_eq!(error_codes(&findings), [expected], "{algorithm} {i}");
            }
        }
    }

    /// Any one octet of the signing input or the signature changed makes an RS or PS
    /// proof incorrect: `verify.signature_scalar_out_of_range` where the change makes the
    /// signature not less than the modulus (RFC 8017 §5.2.2), `verify.signature_invalid`
    /// otherwise. With RFC 7520 §3.4's key, over A.5's signing input.
    #[test]
    fn rejects_an_rsa_signature_with_any_octet_changed() {
        use rsa::traits::PublicKeyParts as _;
        let key = rfc7520_key();
        let n = rfc7520_private_key().to_public_key().n_bytes().to_vec();
        let input = SIGNING_INPUT.as_bytes();
        let changed = |bytes: &[u8], i: usize| {
            let mut bytes = bytes.to_vec();
            bytes[i] ^= 1;
            bytes
        };
        for algorithm in RSA_ALGORITHMS {
            let signature = rsa_sign(algorithm, input, None);
            // Of one length, so that the two compare as the integers do.
            assert_eq!(signature.len(), n.len(), "{algorithm}");
            let (outcome, findings) =
                verify_bytes(algorithm, input, &signature, &key, &no_policy());
            assert!(
                matches!(outcome, ProofOutcome::Correct { .. }),
                "{algorithm}: {findings:?}"
            );
            let mut cases: Vec<(Vec<u8>, Vec<u8>)> = (0..input.len())
                .map(|i| (changed(input, i), signature.clone()))
                .collect();
            cases.extend((0..signature.len()).map(|i| (input.to_vec(), changed(&signature, i))));
            for (i, (input, signature)) in cases.iter().enumerate() {
                let expected = if *signature < n {
                    "verify.signature_invalid"
                } else {
                    "verify.signature_scalar_out_of_range"
                };
                let (outcome, findings) =
                    verify_bytes(algorithm, input, signature, &key, &no_policy());
                assert!(
                    matches!(outcome, ProofOutcome::Incorrect),
                    "{algorithm} {i}"
                );
                assert_eq!(error_codes(&findings), [expected], "{algorithm} {i}");
            }
        }
    }

    /// RFC 7518 §3.5: PS256, PS384 and PS512's salt is as long as the hash's output. A PSS
    /// signature with a salt of any other length is `verify.signature_invalid`; a finding
    /// of its own is a potential future feature (DEVELOPMENT-PLAN.md, milestone 2, decided
    /// 2026-12-01).
    #[test]
    fn a_pss_salt_is_as_long_as_the_hash() {
        let key = rfc7520_key();
        let input = SIGNING_INPUT.as_bytes();
        for (algorithm, hash_length) in [("PS256", 32), ("PS384", 48), ("PS512", 64)] {
            for salt_length in [0, 20, 32, 48, 64] {
                let signature = rsa_sign(algorithm, input, Some(salt_length));
                let (outcome, findings) =
                    verify_bytes(algorithm, input, &signature, &key, &no_policy());
                let case = format!("{algorithm} salt {salt_length}");
                if salt_length == hash_length {
                    assert!(matches!(outcome, ProofOutcome::Correct { .. }), "{case}");
                } else {
                    assert!(matches!(outcome, ProofOutcome::Incorrect), "{case}");
                    assert_eq!(
                        error_codes(&findings),
                        ["verify.signature_invalid"],
                        "{case}"
                    );
                }
            }
        }
    }

    /// RFC 7515 §10.6: an RSASSA-PKCS1-v1_5 signature names its hash function (RFC 8017
    /// §9.2's DigestInfo), and a verifier must make sure that it is the one `alg` names.
    /// vcrd verifies with the hash `alg` names, never with one the signature names, so a
    /// signature under each RS or PS algorithm is `verify.signature_invalid` under each of
    /// the others, with the same key. PSS uses its one hash in both roles (RFC 7518 §3.5).
    #[test]
    fn an_rsa_signature_is_incorrect_under_another_rsa_algorithm() {
        let key = rfc7520_key();
        let input = SIGNING_INPUT.as_bytes();
        for signed in RSA_ALGORITHMS {
            let signature = rsa_sign(signed, input, None);
            for declared in RSA_ALGORITHMS {
                let (outcome, findings) =
                    verify_bytes(declared, input, &signature, &key, &no_policy());
                let case = format!("signed {signed}, declared {declared}");
                if declared == signed {
                    assert!(
                        matches!(outcome, ProofOutcome::Correct { .. }),
                        "{case}: {findings:?}"
                    );
                } else {
                    assert!(matches!(outcome, ProofOutcome::Incorrect), "{case}");
                    assert_eq!(
                        error_codes(&findings),
                        ["verify.signature_invalid"],
                        "{case}"
                    );
                }
            }
        }
    }

    /// RFC 7515 A.1's key, as the RFC prints it, a line to a string, and its JWS Signing
    /// Input and signature.
    const RFC7515_A1_K: &str = concat!(
        "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75",
        "aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow",
    );
    const RFC7515_A1_SIGNING_INPUT: &str = concat!(
        "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9",
        ".",
        "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFt",
        "cGxlLmNvbS9pc19yb290Ijp0cnVlfQ",
    );
    const RFC7515_A1_SIGNATURE: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

    /// RFC 7520 §3.5's key, Figure 5, and §4.4's JWS Protected Header, Figure 31, and
    /// signature, Figure 33. Its payload is §4.1's, Figure 8.
    const RFC7520_HS256_K: &str = "hJtXIZ2uSN5kbQfbtTNWbpdmhkV8FJG-Onbc6mxCcYg";
    const RFC7520_HS256_HEADER: &str = concat!(
        "eyJhbGciOiJIUzI1NiIsImtpZCI6IjAxOGMwYWU1LTRkOWItNDcxYi1iZmQ2LW",
        "VlZjMxNGJjNzAzNyJ9",
    );
    const RFC7520_HS256_SIGNATURE: &str = "s0h6KThzkfBBBkLspW1h84VsJZFTsPPqMDA7g1Md7p0";

    /// RFC 4231 §4.7 and §4.8, test cases 6 and 7: each one's data, and its HMAC-SHA-256,
    /// HMAC-SHA-384 and HMAC-SHA-512, in hexadecimal as the RFC prints them, a line to a
    /// string. The key of both is 131 octets of 0xaa, longer than every hash's block.
    const RFC4231_DATA_6: &str = concat!(
        "54657374205573696e67204c61726765",
        "72205468616e20426c6f636b2d53697a",
        "65204b6579202d2048617368204b6579",
        "204669727374",
    );
    const RFC4231_MACS_6: [&str; 3] = [
        concat!(
            "60e431591ee0b67f0d8a26aacbf5b77f",
            "8e0bc6213728c5140546040f0ee37f54",
        ),
        concat!(
            "4ece084485813e9088d2c63a041bc5b4",
            "4f9ef1012a2b588f3cd11f05033ac4c6",
            "0c2ef6ab4030fe8296248df163f44952",
        ),
        concat!(
            "80b24263c7c1a3ebb71493c1dd7be8b4",
            "9b46d1f41b4aeec1121b013783f8f352",
            "6b56d037e05f2598bd0fd2215d6a1e52",
            "95e64f73f63f0aec8b915a985d786598",
        ),
    ];
    const RFC4231_DATA_7: &str = concat!(
        "54686973206973206120746573742075",
        "73696e672061206c6172676572207468",
        "616e20626c6f636b2d73697a65206b65",
        "7920616e642061206c61726765722074",
        "68616e20626c6f636b2d73697a652064",
        "6174612e20546865206b6579206e6565",
        "647320746f2062652068617368656420",
        "6265666f7265206265696e6720757365",
        "642062792074686520484d414320616c",
        "676f726974686d2e",
    );
    const RFC4231_MACS_7: [&str; 3] = [
        concat!(
            "9b09ffa71b942fcb27635fbcd5b0e944",
            "bfdc63644f0713938a7f51535c3a35e2",
        ),
        concat!(
            "6617178e941f020d351e2f254e8fd32c",
            "602420feb0b8fb9adccebb82461e99c5",
            "a678cc31e799176d3860e6110c46523e",
        ),
        concat!(
            "e37b6a775dc87dbaa4dfa9f96e5e3ffd",
            "debd71f8867289865df5a32d20cdc944",
            "b6022cac3c4982b10d5eeb55c3e4de15",
            "134676fb6de0446065c97440fa8c6a58",
        ),
    ];

    /// A symmetric key of these octets.
    fn oct(octets: Vec<u8>) -> Key {
        Key::Symmetric(crate::keys::SymmetricKey::new(octets))
    }

    /// The HMAC of `message` under `algorithm` and `key`, from `hmac` itself.
    fn hmac_of(algorithm: &str, key: &[u8], message: &[u8]) -> Vec<u8> {
        use hmac::{Hmac, KeyInit as _, Mac as _};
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
            other => panic!("{other} is not an HMAC algorithm"),
        }
    }

    /// RFC 7515 A.1 and RFC 7520 §4.4 (HS256): each JWS verifies under its key. RFC 4231
    /// §4.7 and §4.8: HS256, HS384 and HS512 with a key longer than every hash's block,
    /// which HMAC hashes first (RFC 2104 §2).
    #[test]
    fn hmac_known_answers() {
        let hex = |text: &str| be_octets(text, text.len() / 2);
        let b64 = |text: &str| URL_SAFE_NO_PAD.decode(text).unwrap();
        let mut cases = vec![
            (
                "HS256",
                oct(b64(RFC7515_A1_K)),
                RFC7515_A1_SIGNING_INPUT.as_bytes().to_vec(),
                b64(RFC7515_A1_SIGNATURE),
            ),
            (
                "HS256",
                oct(b64(RFC7520_HS256_K)),
                format!("{RFC7520_HS256_HEADER}.{RFC7520_PAYLOAD}").into_bytes(),
                b64(RFC7520_HS256_SIGNATURE),
            ),
        ];
        for (data, macs) in [
            (RFC4231_DATA_6, RFC4231_MACS_6),
            (RFC4231_DATA_7, RFC4231_MACS_7),
        ] {
            for (algorithm, mac) in crate::keys::HMAC_ALGORITHMS.into_iter().zip(macs) {
                cases.push((algorithm, oct(vec![0xaa; 131]), hex(data), hex(mac)));
            }
        }
        for (algorithm, key, input, mac) in &cases {
            let (outcome, findings) = verify_key(algorithm, input, mac, key, &no_policy());
            assert!(
                matches!(outcome, ProofOutcome::Correct { .. }),
                "{algorithm}: {findings:?}"
            );
        }
    }

    /// [S2]: RFC 7518 §3.2 requires a key at least as long as the hash's output, 256 bits
    /// for HS256, 384 for HS384 and 512 for HS512. A key 8 bits shorter is
    /// `verify.key_too_short`, attributed to the input, with no proof attempted, though its
    /// MAC is correct; a key of the minimum verifies (DEVELOPMENT-PLAN.md, milestone 2,
    /// decided 2026-12-04).
    #[test]
    fn an_hmac_key_shorter_than_the_hash_is_refused() {
        let input = SIGNING_INPUT.as_bytes();
        for (algorithm, minimum) in [("HS256", 256), ("HS384", 384), ("HS512", 512)] {
            for bits in [minimum - 8, minimum] {
                let key = vec![7u8; bits / 8];
                let mac = hmac_of(algorithm, &key, input);
                let (outcome, findings) =
                    verify_key(algorithm, input, &mac, &oct(key), &no_policy());
                if bits == minimum {
                    assert!(
                        matches!(outcome, ProofOutcome::Correct { .. }),
                        "{algorithm} {bits}: {findings:?}"
                    );
                    continue;
                }
                assert!(
                    matches!(outcome, ProofOutcome::NotAttempted),
                    "{algorithm} {bits}"
                );
                let [finding] = findings.as_slice() else {
                    panic!("{algorithm} {bits}: {findings:?}")
                };
                assert_eq!(
                    (finding.attribution, finding.severity),
                    (Attribution::Input, Severity::Error),
                    "{algorithm} {bits}"
                );
                assert!(
                    matches!(
                        finding.detail,
                        FindingDetail::KeyTooShort { algorithm: a, bits: b, minimum: m }
                            if a == algorithm && b == bits && m == minimum
                    ),
                    "{algorithm} {bits}: {finding:?}"
                );
            }
        }
    }

    /// RFC 7518 §3.2: the JWS Signature is the HMAC's whole output, 32 octets for HS256, 48
    /// for HS384 and 64 for HS512. A MAC one octet shorter or longer is
    /// `verify.signature_length`, with no proof attempted.
    #[test]
    fn checks_an_hmacs_length() {
        let input = SIGNING_INPUT.as_bytes();
        for (algorithm, expected) in [("HS256", 32), ("HS384", 48), ("HS512", 64)] {
            let key = vec![7u8; 64];
            let mac = hmac_of(algorithm, &key, input);
            assert_eq!(mac.len(), expected, "{algorithm}");
            for found in [expected - 1, expected + 1] {
                let signature: Vec<u8> = mac.iter().copied().chain([0]).take(found).collect();
                let (outcome, findings) = verify_key(
                    algorithm,
                    input,
                    &signature,
                    &oct(key.clone()),
                    &no_policy(),
                );
                assert!(
                    matches!(outcome, ProofOutcome::NotAttempted),
                    "{algorithm} {found}"
                );
                let [finding] = findings.as_slice() else {
                    panic!("{algorithm} {found}: {findings:?}")
                };
                assert!(
                    matches!(
                        finding.detail,
                        FindingDetail::SignatureLength { algorithm: a, expected: e, found: f }
                            if a == algorithm && e == expected && f == found
                    ),
                    "{algorithm} {found}: {finding:?}"
                );
            }
        }
    }

    /// Any one octet of the signing input or of the MAC changed: `verify.signature_invalid`,
    /// with each HMAC algorithm.
    #[test]
    fn rejects_an_hmac_with_any_octet_changed() {
        let input = SIGNING_INPUT.as_bytes();
        let key = vec![7u8; 64];
        let changed = |bytes: &[u8], i: usize| {
            let mut bytes = bytes.to_vec();
            bytes[i] ^= 1;
            bytes
        };
        for algorithm in crate::keys::HMAC_ALGORITHMS {
            let mac = hmac_of(algorithm, &key, input);
            let (outcome, findings) =
                verify_key(algorithm, input, &mac, &oct(key.clone()), &no_policy());
            assert!(
                matches!(outcome, ProofOutcome::Correct { .. }),
                "{algorithm}: {findings:?}"
            );
            let mut cases: Vec<(Vec<u8>, Vec<u8>)> = (0..input.len())
                .map(|i| (changed(input, i), mac.clone()))
                .collect();
            cases.extend((0..mac.len()).map(|i| (input.to_vec(), changed(&mac, i))));
            for (i, (input, mac)) in cases.iter().enumerate() {
                let (outcome, findings) =
                    verify_key(algorithm, input, mac, &oct(key.clone()), &no_policy());
                assert!(
                    matches!(outcome, ProofOutcome::Incorrect),
                    "{algorithm} {i}"
                );
                assert_eq!(
                    error_codes(&findings),
                    ["verify.signature_invalid"],
                    "{algorithm} {i}"
                );
            }
        }
    }

    /// Each algorithm is bound to the key types its definition names (ARCHITECTURE §8;
    /// DEVELOPMENT-PLAN.md, milestone 2, decided 2026-11-29), stated once, for every
    /// registered name but `none` against a key of every type vcrd decodes. An algorithm
    /// the suite does not implement is unsupported, whatever the key. One it implements
    /// that does not take the key's type is `verify.key_type_mismatch`, attributed to the
    /// input, naming the key's type and only types the algorithm takes, with no proof. One
    /// that takes it makes the proof, and A.5's signature verifies under the Ed25519 key.
    /// `EdDSA`'s replacement names Ed25519 for an Ed25519 key alone.
    #[test]
    fn binds_each_algorithm_to_the_key_types_it_takes() {
        let ctx = Context::builder(FixedClock(OffsetDateTime::UNIX_EPOCH)).build();
        let declared_names = crate::JWS_ALGORITHMS
            .iter()
            .copied()
            .filter(|&name| name != "none");
        for declared in declared_names {
            for key in &every_key_type() {
                let case = format!("{declared} {:?}", key.key_type());
                let (outcome, findings) = verify_with(declared, key, &ctx);
                let errors: Vec<_> = findings
                    .iter()
                    .filter(|f| f.severity == Severity::Error)
                    .map(|f| (f.code, f.attribution))
                    .collect();
                if !Jws.algorithms().contains(&declared) {
                    assert_eq!(
                        errors,
                        [("verify.algorithm_unsupported", Attribution::Vcrd)],
                        "{case}"
                    );
                    continue;
                }
                let ed25519 = matches!(key, Key::Public(PublicKey::Ed25519(_)));
                for finding in &findings {
                    if let FindingDetail::AlgorithmDeprecated { replacement, .. } = finding.detail {
                        assert_eq!(replacement, ed25519.then_some(ED25519), "{case}");
                    }
                }
                if Jws.takes_key(declared, key.key_type()) {
                    assert!(
                        errors
                            .iter()
                            .all(|(code, _)| *code != "verify.key_type_mismatch"),
                        "{case}: {findings:?}"
                    );
                    if ed25519 {
                        assert!(
                            matches!(outcome, ProofOutcome::Correct { .. }),
                            "{case}: {findings:?}"
                        );
                    }
                    continue;
                }
                assert_eq!(
                    errors,
                    [("verify.key_type_mismatch", Attribution::Input)],
                    "{case}"
                );
                assert!(matches!(outcome, ProofOutcome::NotAttempted), "{case}");
                for finding in &findings {
                    if let FindingDetail::KeyTypeMismatch {
                        algorithm,
                        key_type,
                        expected,
                    } = &finding.detail
                    {
                        assert_eq!(
                            (*algorithm, *key_type),
                            (declared, key.key_type()),
                            "{case}"
                        );
                        assert!(!expected.is_empty(), "{case}");
                        assert!(!expected.contains(key_type), "{case}");
                        assert!(
                            expected.iter().all(|&t| Jws.takes_key(declared, t)),
                            "{case}: {expected:?}"
                        );
                    }
                }
            }
        }
    }

    /// `EdDSA` and `Ed25519` are one algorithm for an Ed25519 key (RFC 8037 §3.1; RFC 9864
    /// §2.2), and only for one: with another key, a list naming one does not allow the
    /// other (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-11-28).
    #[test]
    fn the_alias_is_an_ed25519_keys_alone() {
        for key in &every_key_type() {
            for (declared, listed) in [(EDDSA, ED25519), (ED25519, EDDSA)] {
                let ctx = Context::builder(FixedClock(OffsetDateTime::UNIX_EPOCH))
                    .algorithms(AlgorithmAllowlist::new([listed]).unwrap())
                    .build();
                let (_, findings) = verify_with(declared, key, &ctx);
                let not_allowed = findings
                    .iter()
                    .any(|f| f.code == "verify.algorithm_not_allowed");
                assert_eq!(
                    not_allowed,
                    !matches!(key, Key::Public(PublicKey::Ed25519(_))),
                    "{declared} listed {listed} {:?}",
                    key.key_type()
                );
            }
        }
    }

    /// Unsupported and rejected are reported independently (ARCHITECTURE §8).
    #[test]
    fn reports_an_unimplemented_extension_and_alg_none_together() {
        let critical = ["urn:example:unimplemented".to_owned()];
        let (_, findings) = verify_critical(Some("none"), SIGNING_INPUT.as_bytes(), &critical);
        let codes: Vec<_> = findings.iter().map(|f| f.code).collect();
        assert_eq!(codes, ["verify.crit_unsupported", "verify.algorithm_none"]);
    }
}
