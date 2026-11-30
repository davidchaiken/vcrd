//! The JWS proof suite (RFC 7515): checks the declared algorithm, binds it to the key
//! type, and calls the primitive (ARCHITECTURE §5, §8).
//!
//! It verifies EdDSA over Ed25519, under two names: `Ed25519` (RFC 9864 §2.2) and `EdDSA`
//! with an Ed25519 key (RFC 8037 §3.1).

use curve25519_dalek::Scalar;
use curve25519_dalek::edwards::CompressedEdwardsY;

use crate::algorithms::AlgorithmAllowlist;
use crate::context::Context;
use crate::document::DeclaredAlgorithm;
use crate::finding::{Attribution, Finding, FindingDetail, Severity};
use crate::keys::PublicKey;
use crate::registry::{KeyType, ProofInput, ProofSuite, SuiteId};
use crate::report::{Phase, ProofOutcome};

/// The suite.
#[derive(Clone, Copy, Debug, Default)]
pub struct Jws;

const ED25519: &str = "Ed25519";
const EDDSA: &str = "EdDSA";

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
        &[ED25519, EDDSA]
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
                .is_some_and(|key| matches!(key, PublicKey::Ed25519(_)))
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
            (ED25519 | EDDSA, Some(PublicKey::Ed25519(key))) => {
                eddsa(algorithm, signing_input, signature, key)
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
fn allows(allowlist: &AlgorithmAllowlist, declared: &str, key: Option<&PublicKey>) -> bool {
    let eddsa = |name: &str| name == ED25519 || name == EDDSA;
    let ed25519_key = key.is_none_or(|key| matches!(key, PublicKey::Ed25519(_)));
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
        let key = PublicKey::Ed25519(VerifyingKey::from_bytes(&key).unwrap());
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
        let (outcome, findings) = verify(Some("ES256"), SIGNING_INPUT.as_bytes());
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
            ("ES256", &["Ed25519", "EdDSA"][..])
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
    /// for no key, taken as Ed25519's. Otherwise A.5's signature verifies under either
    /// name. Checked for every registered name and one that is not, against no list, each
    /// name alone, the supported set and every name that may be allowed, with A.5's key
    /// and with none.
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

    /// A key of every type vcrd decodes: RFC 8037 A.5's Ed25519 key, and a key on each EC
    /// curve from a fixed scalar.
    fn every_key_type() -> Vec<PublicKey> {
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
        ]
    }

    /// RFC 8037 A.5's signing input and signature under `algorithm`, with `key`.
    fn verify_with(
        algorithm: &str,
        key: &PublicKey,
        ctx: &Context,
    ) -> (ProofOutcome, Vec<Finding>) {
        let signature = URL_SAFE_NO_PAD.decode(SIGNATURE).unwrap();
        let algorithm = DeclaredAlgorithm::Name(algorithm.to_owned());
        let input = ProofInput::Jws {
            algorithm: Some(&algorithm),
            signing_input: SIGNING_INPUT.as_bytes(),
            signature: &signature,
            critical: &[],
            key: Some(key),
        };
        Jws.verify(&input, ctx)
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
                let ed25519 = matches!(key, PublicKey::Ed25519(_));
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
                    !matches!(key, PublicKey::Ed25519(_)),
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
