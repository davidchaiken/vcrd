//! Findings: one structured condition each, with no prose (REQUIREMENTS §6).

use time::OffsetDateTime;

use crate::keys::{KeySource, Refusal};
use crate::registry::{FormatId, KeyType, SuiteId};
use crate::report::{Phase, ProofOutcome};

/// One condition a phase found.
#[derive(Clone, Debug)]
pub struct Finding {
    /// A stable machine identifier, `<phase>.<condition>`.
    pub code: &'static str,
    pub phase: Phase,
    pub attribution: Attribution,
    pub severity: Severity,
    /// The facts; of a condition that can occur many times, the first occurrence's.
    pub detail: FindingDetail,
    /// How often a condition that can occur many times did ([`REPEATABLE`]), filled when
    /// the phase's findings are complete; `None` for any other. Boxed, so that a finding
    /// stays small.
    pub occurrences: Option<Box<Occurrences>>,
}

/// The occurrences of one condition: how many, and the first of them, at most
/// `Limits::max_examples`, so that the result stays small however many there are
/// (DEVELOPMENT-PLAN.md, milestone 3, decided 2026-12-26).
#[derive(Clone, Debug)]
pub struct Occurrences {
    pub total: usize,
    pub examples: Vec<FindingDetail>,
}

/// The codes of the conditions that can occur many times: once for each name, item or key
/// set member that has the problem, however many the input holds. Any other occurs once, or
/// once for each of a few places, such as the segments of a JWS or the bounds of a validity
/// period, and has a finding for each.
pub const REPEATABLE: [&str; 21] = [
    "inspect.duplicate_name",
    "inspect.crit_invalid",
    "inspect.context_entry_invalid",
    "inspect.type_missing",
    "inspect.type_not_string",
    "inspect.credential_subject_invalid",
    "inspect.credential_subject_empty",
    "inspect.credential_subject_no_claims",
    "inspect.url_invalid",
    "inspect.url_nonconforming",
    "inspect.id_missing",
    "inspect.language_value_invalid",
    "inspect.replicated_claim_mismatch",
    "verify.key_set_member_ignored",
    "verify.key_set_private_key",
    "verify.key_set_kid_repeated",
    "verify.key_set_weak_key",
    "verify.key_set_key_repeated",
    "verify.key_set_kid_not_header_kid",
    "verify.caller_key_excluded",
    "verify.caller_key_alg_alias",
];

impl Finding {
    /// A finding whose code is its detail's.
    pub fn new(
        phase: Phase,
        attribution: Attribution,
        severity: Severity,
        detail: FindingDetail,
    ) -> Self {
        Finding {
            code: detail.code(),
            phase,
            attribution,
            severity,
            detail,
            occurrences: None,
        }
    }

    pub fn error(phase: Phase, attribution: Attribution, detail: FindingDetail) -> Self {
        Finding::new(phase, attribution, Severity::Error, detail)
    }

    /// A finding for `total` occurrences of a condition in [`REPEATABLE`], with the first of
    /// them, where they were counted as they were found; `None` with no example, as there is
    /// then no occurrence to name.
    pub(crate) fn counted(
        phase: Phase,
        attribution: Attribution,
        severity: Severity,
        total: usize,
        examples: Vec<FindingDetail>,
    ) -> Option<Self> {
        let first = examples.first()?.clone();
        Some(Finding {
            occurrences: Some(Box::new(Occurrences { total, examples })),
            ..Finding::new(phase, attribution, severity, first)
        })
    }

    /// The facts of each occurrence the finding holds: the examples of a condition that
    /// can occur many times, and `detail` alone for any other.
    pub fn examples(&self) -> &[FindingDetail] {
        match &self.occurrences {
            Some(occurrences) => &occurrences.examples,
            None => std::slice::from_ref(&self.detail),
        }
    }

    /// One finding for each kind of condition that can occur many times, where its first
    /// occurrence was, with how many there were and at most `max_examples` of them; every
    /// other finding as it is. Occurrences that differ in attribution or severity are
    /// different findings. One counted already, by [`Finding::counted`], counts for its
    /// total.
    pub(crate) fn grouped(findings: Vec<Finding>, max_examples: usize) -> Vec<Finding> {
        let mut grouped: Vec<Finding> = Vec::new();
        for mut finding in findings {
            if !REPEATABLE.contains(&finding.code) {
                grouped.push(finding);
                continue;
            }
            let same = grouped.iter_mut().find(|g| {
                g.code == finding.code
                    && g.attribution == finding.attribution
                    && g.severity == finding.severity
            });
            let counted = finding.occurrences.take();
            match same.and_then(|g| g.occurrences.as_mut()) {
                Some(occurrences) => {
                    let (total, examples) = match counted {
                        Some(counted) => (counted.total, counted.examples),
                        None => (1, vec![finding.detail]),
                    };
                    occurrences.total = occurrences.total.saturating_add(total);
                    let room = max_examples.saturating_sub(occurrences.examples.len());
                    occurrences.examples.extend(examples.into_iter().take(room));
                }
                None => {
                    let mut occurrences = counted.unwrap_or_else(|| {
                        Box::new(Occurrences {
                            total: 1,
                            examples: vec![finding.detail.clone()],
                        })
                    });
                    occurrences.examples.truncate(max_examples);
                    finding.occurrences = Some(occurrences);
                    grouped.push(finding);
                }
            }
        }
        grouped
    }
}

/// The most probable origin of a finding (REQUIREMENTS §6). It decides the exit code
/// before the phase does (REQUIREMENTS §8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Attribution {
    /// The input does not conform.
    Input,
    /// The caller's policy rejected something vcrd could otherwise do.
    Policy,
    /// vcrd cannot do this.
    Vcrd,
    /// Something outside the input and vcrd, such as missing key material.
    Environment,
}

/// Only an error fails a phase (ARCHITECTURE §3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Warning,
    Error,
}

/// One variant per condition, carrying the facts a caller needs to act on it. No
/// variant carries a claim value (ARCHITECTURE §7).
///
/// Not `#[non_exhaustive]`: a new variant must break the JSON mapping in `vcrd-cli`,
/// so that someone decides how it appears (ARCHITECTURE §3). One that an input can have
/// any number of goes in [`REPEATABLE`] too.
#[derive(Clone, Debug)]
pub enum FindingDetail {
    // Parse.
    /// The input is larger than the size limit, checked before anything else. `found`
    /// is the number of bytes core was given; a frontend that stops reading at the
    /// limit passes one more than it (ARCHITECTURE §4). Attributed to caller policy.
    InputTooLarge { limit: usize, found: usize },
    /// A JSON document nests deeper than the depth limit, found by a scan before any
    /// JSON is parsed (ARCHITECTURE §4). `segment` is `None` when the input as a whole
    /// is the JSON document. Attributed to caller policy.
    NestingTooDeep {
        segment: Option<JwsSegment>,
        limit: usize,
        found: usize,
    },
    /// The header or the payload has more values than `Limits::max_values`: scalars, and
    /// empty arrays and objects. Found by the scan that finds its depth, before its JSON is
    /// parsed, so the result has nothing else of that segment. Attributed to caller policy.
    TooManyValues {
        segment: JwsSegment,
        limit: usize,
        found: usize,
    },
    /// The path to a value in the header or the payload is longer than
    /// `Limits::max_path_bytes`. The result leaves out the values at such paths. `found` is
    /// the longest path's length in bytes. Attributed to caller policy.
    PathTooLong {
        segment: JwsSegment,
        limit: usize,
        found: usize,
    },
    /// Whitespace after the last segment, which a compact JWS does not have (RFC 7515
    /// §7.1) but a file often ends with. Ignored, and reported for information.
    TrailingWhitespace { bytes: usize },
    /// No registered format recognized the input. With an empty registry, this is
    /// attributed to vcrd; otherwise to the input (ARCHITECTURE §2).
    NoFormatMatched { registered: Vec<FormatId> },
    /// A compact JWS has three segments separated by dots (RFC 7515 §7.1).
    NotCompactJws { segments: usize },
    /// A JWS in JSON serialization (RFC 7515 §7.2), which vcrd does not read yet
    /// (ARCHITECTURE §10 [F1]). Attributed to vcrd.
    JwsJsonSerialization { syntax: JwsJsonSyntax },
    /// A JSON object that is not a JWS in JSON serialization: it lacks `payload`, or
    /// both `signature` and `signatures`.
    JsonNotJws,
    /// A JSON credential or presentation, an object with `@context` and `type`, that
    /// carries an embedded `proof`, as Data Integrity secures one (VCDM 2.0 §4.12). No
    /// format reads it until milestone 5 (DEVELOPMENT-PLAN.md). Attributed to vcrd.
    DataIntegrityUnsupported,
    /// A JSON credential or presentation with no `proof`: nothing secures it, which
    /// VCDM 2.0 §1.3 requires of a conforming document.
    NotSecured,
    /// A segment is not strict base64url (RFC 7515 §2, §5.2); `problem` says how.
    Base64urlInvalid {
        segment: JwsSegment,
        problem: Base64urlProblem,
    },
    /// A JSON document is not valid JSON. `segment` is `None` when the input as a
    /// whole is the JSON document.
    JsonInvalid {
        segment: Option<JwsSegment>,
        line: usize,
        column: usize,
    },
    /// A decoded segment is JSON but not an object.
    JsonNotObject { segment: JwsSegment },

    // Inspect: JSON, JOSE and JWT (RFC 7515, RFC 7519).
    /// A member name appears more than once in one object. RFC 7515 §4 and RFC 7519
    /// §4 require unique names, and permit a parser that keeps the last, as vcrd's
    /// does; inspect reports each.
    DuplicateName {
        segment: Option<JwsSegment>,
        path: String,
        count: usize,
    },
    /// `crit` (Critical) breaks one of RFC 7515 §4.1.11's rules for its value.
    CritInvalid { problem: CritProblem },
    /// A Header Parameter RFC 7515 §4.1 defines has a value of the wrong JSON type, such
    /// as a `kid` that is a number. It is reported as this, not as absent. `jwk` and
    /// `crit` have findings of their own.
    HeaderMemberType {
        member: &'static str,
        /// `string`, or `array_of_strings` for `x5c`.
        expected: &'static str,
        /// The value's JSON type: `null`, `bool`, `number`, `string`, `array` or
        /// `object`.
        found: &'static str,
    },
    /// The header's `jwk` is not a public key in a form RFC 7517, RFC 7518 §6 and
    /// RFC 8037 §2 define; `problem` says how. It does not block verify, which takes
    /// the issuer's key from elsewhere.
    JwkInvalid { problem: JwkProblem },
    /// The header's `jwk` has a key type vcrd cannot read, so it has no thumbprint
    /// to compare. Attributed to vcrd; a warning.
    JwkKtyUnsupported { kty: String },
    /// The header's `jwk` carries private-key members, which a public key does not
    /// (RFC 7515 §4.1.3): whoever has the credential has the private key.
    JwkPrivateKey { members: Vec<&'static str> },
    /// `exp`, `nbf` or `iat` is not a number, which RFC 7519 §4.1.4–4.1.6 require.
    NumericDateInvalid { claim: &'static str },

    // Inspect: VCDM 2.0 (the Verifiable Credentials Data Model).
    /// No `@context` (VCDM 2.0 §4.3).
    ContextMissing,
    /// The first `@context` item is not `https://www.w3.org/ns/credentials/v2` (VCDM 2.0
    /// §4.3). `found` is that item when it is a string.
    ContextFirstInvalid { found: Option<String> },
    /// A later `@context` item is neither a string nor an object (VCDM 2.0 §4.3).
    ContextEntryInvalid { path: String },
    /// An object VCDM 2.0 §4.5 requires to have a `type` has none.
    TypeMissing { path: String },
    /// A `type` value is not a string (VCDM 2.0 §4.5).
    TypeNotString { path: String },
    /// The credential's `type` does not include `VerifiableCredential` (VCDM 2.0 §4.5).
    TypeLacksVerifiableCredential,
    /// No `issuer` (VCDM 2.0 §4.7). With no issuer identifier, no key can be derived
    /// from one, which blocks verify unless the caller supplied key material.
    IssuerMissing,
    /// `issuer` is neither a URL nor an object whose `id` is a URL (VCDM 2.0 §4.7). It
    /// blocks verify as `IssuerMissing` does.
    IssuerInvalid { problem: IssuerProblem },
    /// No `credentialSubject` (VCDM 2.0 §4.8).
    CredentialSubjectMissing,
    /// A subject is not an object (VCDM 2.0 §4.8).
    CredentialSubjectInvalid { path: String },
    /// An empty subject object, or an empty set of subjects: present, and the subject
    /// of no claim (VCDM 2.0 §4.8; ARCHITECTURE §10 [S5]).
    CredentialSubjectEmpty { path: String },
    /// A subject with an identifier and nothing else. VCDM 2.0 §4.8 requires each
    /// subject to be the subject of one or more claims; whether its `id` counts is
    /// arguable, so this is a warning.
    CredentialSubjectNoClaims { path: String },
    /// A value VCDM 2.0 requires to be a URL is not one under the WHATWG URL Standard,
    /// which VCDM 2.0 §2 cites. `error` names the parser's error; the value itself may
    /// be a claim, so it is not carried.
    UrlInvalid { path: String, error: String },
    /// A URL that parses only after the parser corrected it: the URL Standard calls
    /// each correction a validation error, and asks conformance checkers to report
    /// them. A warning.
    UrlNonconforming {
        path: String,
        violations: Vec<String>,
    },
    /// An object VCDM 2.0 requires an `id` of has none: a `credentialSchema` (§4.11). An
    /// `id` that is present and not a URL is [`FindingDetail::UrlInvalid`] instead.
    IdMissing { path: String },
    /// A `name` or `description` that is neither a string nor a language value object,
    /// nor an array of them (VCDM 2.0 §4.6, §11.1). A warning: the properties are
    /// optional (§1.3), and the Recommendation's own Example 40 gives `name` another
    /// form.
    LanguageValueInvalid {
        path: String,
        problem: LanguageValueProblem,
    },
    /// A validity bound is not an XML Schema 1.1 `dateTimeStamp` (VCDM 2.0 §4.9).
    /// `valid_rfc3339` says whether RFC 3339 would accept it, so that such values can
    /// be noticed where they occur (ARCHITECTURE §4).
    DateTimeInvalid {
        field: DateField,
        valid_rfc3339: bool,
    },
    /// A `dateTimeStamp` outside the years vcrd can represent, -9999 to 9999.
    /// Attributed to vcrd.
    DateTimeUnrepresentable { field: DateField },
    /// `validUntil` is earlier than `validFrom` (VCDM 2.0 §4.9; ARCHITECTURE §10 [S3]).
    ValidUntilBeforeValidFrom {
        valid_from: OffsetDateTime,
        valid_until: OffsetDateTime,
    },

    // Inspect: VC-JOSE-COSE.
    /// `typ` (Type) is absent or not `expected`, which VC-JOSE-COSE says it SHOULD be:
    /// `vc+jwt` for a credential (§3.1.1), `vp+jwt` for a presentation (§3.1.2). A
    /// warning.
    TypUnexpected {
        found: Option<String>,
        expected: &'static str,
    },
    /// `cty` (Content Type) is present and not `expected`, which VC-JOSE-COSE says it
    /// SHOULD be: `vc` for a credential (§3.1.1), `vp` for a presentation (§3.1.2). A
    /// warning.
    CtyUnexpected {
        found: String,
        expected: &'static str,
    },
    /// The payload follows VCDM 1.1's JWT encoding: the credential inside a `vc` claim,
    /// or a presentation inside `vp`, with no VCDM 2.0 `@context`. vcrd does not read
    /// it yet (ARCHITECTURE §10 [F2]). Attributed to vcrd; it blocks verify, since the
    /// encoding names the issuer in `iss`, which vcrd does not resolve.
    VcdmV1JwtEncoding { claim: &'static str },
    /// The payload is a verifiable presentation: its `type` has `VerifiablePresentation`
    /// and not `VerifiableCredential`. vcrd reads presentations from milestone 4
    /// (DEVELOPMENT-PLAN.md), so it does not check this one as a credential. Attributed
    /// to vcrd; it blocks verify, since a presentation names no issuer.
    PresentationUnsupported,
    /// A `vc` or `vp` claim beside a VCDM 2.0 payload, which VC-JOSE-COSE §3.1.3 says
    /// MUST NOT be present.
    JwtClaimForbidden { claim: &'static str },
    /// `iss` (Issuer) does not match `issuer`, or `issuer.id` (VC-JOSE-COSE §4.1.2, a
    /// MUST). Both are metadata, so both are carried. An `iss` that is not a string is
    /// [`FindingDetail::JwtClaimType`] instead.
    IssMismatch {
        location: ClaimLocation,
        iss: String,
        issuer: String,
    },
    /// A JWT claim and the credential property for the same thing are both present
    /// and differ, which VC-JOSE-COSE §3.1.3 says issuers SHOULD avoid: `jti` (JWT
    /// ID) and `id`, or `sub` (Subject) and `credentialSubject.id`. A warning. The
    /// values are claims, so they are not carried.
    JwtClaimConflict {
        claim: &'static str,
        property: &'static str,
    },
    /// A registered JWT claim whose value has another JSON type than RFC 7519 gives it:
    /// a string for `iss`, `sub` and `jti` (§4.1.1, §4.1.2, §4.1.7), a string or an array
    /// of strings for `aud` (§4.1.3). It is not compared with the credential.
    JwtClaimType {
        location: ClaimLocation,
        claim: &'static str,
        expected: &'static str,
        found: &'static str,
    },
    /// A claim replicated as a header parameter differs from the claim, which RFC 7519
    /// §5.3 says a recipient SHOULD check and VC-JOSE-COSE §3.1.3 applies to
    /// credentials. A warning. The values may be claims, so they are not carried.
    ReplicatedClaimMismatch { claim: String },
    /// No `kid` (Key ID) where VC-JOSE-COSE requires one: the issuer is a DID (§4.1.1),
    /// or `iss` is absent and the issuer is a URL (§4.2).
    KidMissing,
    /// `kid` is not an absolute URL, with `iss` absent and the issuer a URL
    /// (VC-JOSE-COSE §4.2).
    KidNotAbsolute { kid: String },
    /// `kid`, resolved against the issuer when relative, does not identify one of the
    /// issuer's keys. `expected` is the key's identifier when the DID method
    /// determines it, as `did:key` does.
    KidForeign {
        kid: String,
        issuer: String,
        expected: Option<String>,
    },
    /// The issuer is a URL that is not a DID, and `kid` does not include a JWK
    /// Thumbprint URI (RFC 7638), which VC-JOSE-COSE §4.2 recommends. A warning.
    KidWithoutThumbprint { kid: String },

    // Inspect: the validity period.
    /// `validUntil` is earlier than the clock, less the skew (VCDM 2.0 §4.9).
    Expired {
        valid_until: OffsetDateTime,
        now: OffsetDateTime,
        skew_seconds: u64,
    },
    /// `validFrom` is later than the clock, plus the skew (VCDM 2.0 §4.9).
    NotYetValid {
        valid_from: OffsetDateTime,
        now: OffsetDateTime,
        skew_seconds: u64,
    },

    // Verify.
    /// The input carries nothing to verify.
    NoProof,
    /// A proof names a suite no registered suite implements.
    SuiteUnavailable { suite: SuiteId },
    /// The JWS header has no `alg` (Algorithm) member (RFC 7515 §4.1.1).
    AlgorithmMissing,
    /// `alg` is present and not a string, so it names no algorithm (RFC 7515 §4.1.1).
    /// `found` is its JSON type.
    AlgorithmInvalid { found: &'static str },
    /// `alg` is `none`, which is always rejected (ARCHITECTURE §8).
    AlgorithmNone,
    /// vcrd does not implement the declared algorithm (REQUIREMENTS §10).
    AlgorithmUnsupported {
        declared: String,
        supported: Vec<&'static str>,
    },
    /// The caller's allowlist does not allow the declared algorithm, so no proof is made
    /// with it (REQUIREMENTS §10). `allowed` is the caller's list.
    AlgorithmNotAllowed {
        declared: String,
        allowed: Vec<&'static str>,
    },
    /// The declared algorithm's name is deprecated: new deployments should use its
    /// replacement (RFC 9864 §4.4). RFC 9864 sets no rule for a verifier, so this is
    /// information. `replacement` is the name that replaces it for the key used, and
    /// is absent when no key was resolved.
    AlgorithmDeprecated {
        declared: &'static str,
        replacement: Option<&'static str>,
    },
    /// The key is of a type the declared algorithm does not take (ARCHITECTURE §8): its
    /// `kty`, or its curve. The defense against algorithm confusion; attributed to the
    /// input, and no proof is made. `expected` lists the key types the algorithm's
    /// definition names, whether or not vcrd implements them.
    KeyTypeMismatch {
        algorithm: &'static str,
        key_type: KeyType<'static>,
        expected: Vec<KeyType<'static>>,
    },
    /// The signature has the wrong length for its algorithm.
    SignatureLength {
        algorithm: &'static str,
        expected: usize,
        found: usize,
    },
    /// The signature does not verify under the resolved key.
    SignatureInvalid { algorithm: &'static str },
    /// The R of an Ed25519 signature has small order. A verifier that checks only
    /// [s]B = R + [k]A can accept such a signature; vcrd rejects it (ARCHITECTURE §8).
    SignatureSmallOrder { algorithm: &'static str },
    /// The S of an Ed25519 signature is not less than the group order L, which RFC 8032
    /// §5.1.7 makes invalid. Checked by vcrd rather than left to `ed25519-dalek`, which
    /// accepts it when its `legacy_compatibility` feature is on (ARCHITECTURE §8).
    SignatureScalarOutOfRange { algorithm: &'static str },
    /// `crit` lists extensions the suite does not implement, so the JWS is invalid
    /// (RFC 7515 §4.1.11). The signature is still checked, and its outcome reported,
    /// for the information. Attributed to vcrd.
    CritUnsupported {
        extensions: Vec<String>,
        supported: Vec<&'static str>,
    },
    /// `exp` is not later than the clock, less the skew (RFC 7519 §4.1.4): the proof
    /// has expired, whatever the credential's validity period says.
    ProofExpired {
        claim: &'static str,
        /// The JSON number as written.
        value: String,
        /// The same instant as a date-time, when it is within the years -9999 to 9999.
        value_date_time: Option<OffsetDateTime>,
        now: OffsetDateTime,
        skew_seconds: u64,
    },
    /// `nbf` is later than the clock, plus the skew (RFC 7519 §4.1.5).
    ProofNotYetValid {
        claim: &'static str,
        value: String,
        value_date_time: Option<OffsetDateTime>,
        now: OffsetDateTime,
        skew_seconds: u64,
    },
    /// `iat` is later than the clock, plus the skew. RFC 7519 §4.1.6 sets no rule for
    /// it, so this is a warning.
    ProofIssuedInFuture {
        claim: &'static str,
        value: String,
        value_date_time: Option<OffsetDateTime>,
        now: OffsetDateTime,
        skew_seconds: u64,
    },
    /// No key material was found; `consulted` lists where vcrd looked (ARCHITECTURE §8).
    NoKeyMaterial { consulted: Vec<KeySourceKind> },
    /// The issuer identifier uses a scheme or DID method vcrd cannot resolve, and no other
    /// key decides.
    IssuerMethodUnsupported { method: String },
    /// vcrd cannot obtain the issuer key, so another key decides, as ARCHITECTURE §8's
    /// table has it, and the two keys are not compared. A warning.
    IssuerKeyNotObtained {
        issuer: String,
        method: String,
        reason: IssuerKeyUnobtainable,
    },
    /// The issuer is a `did:key` that cannot be decoded.
    DidKeyUndecodable { problem: DidKeyProblem },
    /// The `did:key` names a key type vcrd cannot use (ARCHITECTURE §8).
    DidKeyCodecUnsupported {
        codec: u64,
        name: Option<&'static str>,
    },
    /// The `did:key` holds a key-agreement key, which no verifier may use for a
    /// signature (RFC 8037 §3.2).
    DidKeyNotForSigning { codec: u64, name: &'static str },
    /// The key cannot bind a signature to a message (REQUIREMENTS §10). `criterion`
    /// says which of the algorithm's weak-key criteria it meets (ARCHITECTURE §8).
    WeakKey {
        key: Box<KeyRef>,
        criterion: WeakKeyCriterion,
    },
    /// An RSA key whose modulus is longer than `Limits::max_rsa_modulus_bits`, a limit the
    /// caller can raise (ARCHITECTURE §10 [Q4]). Attributed to caller policy.
    KeyTooLarge {
        key: Box<KeyRef>,
        /// The modulus's length in bits.
        bits: usize,
        limit: usize,
    },
    /// The key is shorter than the declared algorithm requires: for HS256, HS384 and HS512,
    /// the hash's output (RFC 7518 §3.2; ARCHITECTURE §10 [S2]). No proof is made with it,
    /// as with a key of a type the algorithm does not take (DEVELOPMENT-PLAN.md, milestone
    /// 2, decided 2026-12-04).
    KeyTooShort {
        algorithm: &'static str,
        /// The key's size in bits.
        bits: usize,
        minimum: usize,
    },
    /// The only key on offer is one the credential carries about itself, which vcrd
    /// uses only on the caller's opt-in (REQUIREMENTS §10). Attributed to caller
    /// policy.
    EmbeddedKeyRefused { location: &'static str },
    /// The credential carries two embedded keys not known to be the same key, so neither
    /// may decide, though the caller opted in to an embedded key alone.
    EmbeddedKeysDiffer { keys: Vec<KeyRef> },
    /// The embedded key is not the issuer key, though RFC 7515 §4.1.3 makes `jwk` the
    /// key that signed. A warning: it never changes the deciding proof key
    /// (ARCHITECTURE §8).
    EmbeddedKeyMismatch {
        embedded_key: Box<KeyRef>,
        /// The issuer key.
        key: Box<KeyRef>,
    },
    /// The proof with the embedded key is correct and the deciding proof is not: the
    /// signer holds the embedded key's private key, which is not the deciding proof
    /// key's (ARCHITECTURE §8). A warning: the deciding proof's findings already fail
    /// verify.
    EmbeddedKeyProofCorrect {
        embedded_key: Box<KeyRef>,
        /// The deciding proof key.
        key: Box<KeyRef>,
    },
    /// The proof with a key that is not the deciding proof key is correct, though it
    /// does not count (ARCHITECTURE §8): the signer holds that key's private key. Key
    /// substitution, where the deciding proof is not correct, is
    /// `EmbeddedKeyProofCorrect` instead.
    NonDecidingKeyProofCorrect { key: Box<KeyRef>, why: NotDeciding },
    /// The deciding proof is correct and its key is symmetric: any holder of the key, the
    /// caller included, could have made the MAC, and no one but a holder can check it (RFC
    /// 7515 §10.5). What the proof establishes, for a trust layer, not a defect. A warning
    /// attributed to the input, which chose a MAC (DEVELOPMENT-PLAN.md, milestone 2,
    /// decided 2026-12-06).
    SymmetricProof { algorithm: String, key: Box<KeyRef> },
    /// A member of the caller's key set that RFC 7517 §5 says to ignore. A warning
    /// attributed to caller policy.
    KeySetMemberIgnored {
        /// Its position in `keys`, from 0.
        index: usize,
        kid: Option<String>,
        problem: KeySetMemberProblem,
    },
    /// A member of the caller's key set carries private or secret parameters, which a
    /// verifier does not need: whoever has the file has the private key. A warning
    /// attributed to caller policy.
    KeySetPrivateKey {
        /// Its position in `keys`, from 0.
        index: usize,
        kid: Option<String>,
        parameters: Vec<&'static str>,
    },
    /// One `kid` on two or more different keys of one key type in the caller's key set,
    /// where RFC 7517 §4.5 says different keys SHOULD have distinct `kid`s. Members that
    /// share a `kid` and differ in key type are §4.5's equivalent alternatives, and not
    /// this. A warning attributed to caller policy, with `--key-set-checks lenient`; with
    /// `strict`, the set is rejected (DEVELOPMENT-PLAN.md, milestone 2, decided
    /// 2026-11-24).
    KeySetKidRepeated {
        kid: String,
        kty: String,
        crv: Option<String>,
        /// The members with the `kid` and the key type, by position in `keys`; boxed, as
        /// the members of the next findings are, so that a finding stays small.
        members: Box<[usize]>,
    },
    /// A member of the caller's key set holds a weak key (ARCHITECTURE §8, "Weak keys"),
    /// which is not used. A warning attributed to caller policy, with `--key-set-checks
    /// lenient`; with `strict`, the set is rejected (DEVELOPMENT-PLAN.md, milestone 2,
    /// decided 2026-11-29).
    KeySetWeakKey {
        /// Its position in `keys`, from 0.
        index: usize,
        kid: Option<String>,
        criterion: WeakKeyCriterion,
    },
    /// One key in two or more members of the caller's key set. A warning attributed to
    /// caller policy, in either mode.
    KeySetKeyRepeated {
        /// Absent for a symmetric key: it would be a hash of the secret.
        thumbprint: Option<String>,
        members: Vec<MemberRef>,
        /// For symmetric keys, the HMAC algorithms under which the members hold one key,
        /// which RFC 2104 §2 makes of different `k` (DEVELOPMENT-PLAN.md, milestone 2,
        /// decided 2026-12-04); absent for a public key, one key under every algorithm.
        algorithms: Option<Vec<&'static str>>,
    },
    /// A member of the caller's key set whose key's proof is correct has a `kid` that is
    /// not the header's, resolved as inspect resolves it. Attributed to caller policy:
    /// with `--key-set-checks strict`, the member is not eligible, and the finding is an
    /// error when no eligible member's key gives a correct proof; otherwise a warning.
    KeySetKidNotHeaderKid {
        key: Box<KeyRef>,
        member: Box<MemberRef>,
        header_kid: String,
    },
    /// No eligible member of the caller's key set has a key whose proof is correct, and
    /// none is chosen to explain why, so a refused caller-supplied key stands in: never a
    /// fall back to the issuer key alone. `kid` is the header's, resolved as inspect
    /// resolves it. Attributed to caller policy.
    CallerKeyNotFound { kid: Option<String> },
    /// A member of the caller's key set whose key's proof is correct, and whose own
    /// `alg`, `use` or `key_ops` excludes the declared algorithm, so it is not eligible
    /// (RFC 8725 §3.1). Attributed to caller policy: an error when no eligible member's
    /// key gives a correct proof, a warning otherwise.
    CallerKeyExcluded {
        key: Box<KeyRef>,
        member: Box<MemberRef>,
        exclusion: MemberExclusion,
        algorithm: String,
    },
    /// The caller-supplied key is of a type vcrd cannot use. Attributed to vcrd.
    CallerKeyTypeUnsupported {
        key: Box<KeyRef>,
        kty: String,
        crv: Option<String>,
    },
    /// A member of the caller's key set whose key's proof is correct has an `alg` that
    /// names the declared algorithm by its other name, `EdDSA` for `Ed25519` or the
    /// reverse, with an Ed25519 key: one algorithm (RFC 8037 §3.1; RFC 9864 §2.2), which
    /// a verifier that compares the names refuses. Attributed to caller policy: a warning
    /// with `--key-set-checks lenient`; with `strict`, the member is not eligible, and
    /// the finding is an error when no eligible member's key gives a correct proof.
    CallerKeyAlgAlias {
        key: Box<KeyRef>,
        member: Box<MemberRef>,
        alg: String,
        declared: String,
    },
    /// The caller-supplied key is not the issuer key, and the caller has not opted in to
    /// letting it decide in the issuer key's place (ARCHITECTURE §8, rule 1). Attributed
    /// to caller policy.
    CallerKeyNotIssuerKey {
        caller_key: Box<KeyRef>,
        issuer_key: Box<KeyRef>,
    },
    /// The caller-supplied key decides in place of the issuer key unlike it, as the caller
    /// opted in to (ARCHITECTURE §8, rule 1). A warning attributed to caller policy,
    /// naming the issuer key and its proof's result.
    IssuerKeyOverridden {
        issuer_key: Box<KeyRef>,
        proof: ProofOutcome,
    },
    /// Two different keys both give correct proofs, as ECDSA public-key recovery can
    /// produce: the signature binds no one key, whatever the caller's opt-ins
    /// (ARCHITECTURE §8). Attributed to the input.
    DifferentKeysCorrect { keys: Vec<KeyRef> },
}

impl FindingDetail {
    /// Whether the finding refuses the declared algorithm itself, whatever the key, so
    /// that no proof is made with any key (DEVELOPMENT-PLAN.md, milestone 2, decided
    /// 2026-11-28).
    pub fn refuses_algorithm(&self) -> bool {
        matches!(
            self,
            FindingDetail::AlgorithmMissing
                | FindingDetail::AlgorithmInvalid { .. }
                | FindingDetail::AlgorithmNone
                | FindingDetail::AlgorithmUnsupported { .. }
                | FindingDetail::AlgorithmNotAllowed { .. }
        )
    }

    /// The stable code for this condition.
    pub fn code(&self) -> &'static str {
        match self {
            FindingDetail::InputTooLarge { .. } => "parse.input_too_large",
            FindingDetail::NestingTooDeep { .. } => "parse.nesting_too_deep",
            FindingDetail::TooManyValues { .. } => "parse.too_many_values",
            FindingDetail::PathTooLong { .. } => "parse.path_too_long",
            FindingDetail::TrailingWhitespace { .. } => "parse.trailing_whitespace",
            FindingDetail::NoFormatMatched { .. } => "parse.no_format_matched",
            FindingDetail::NotCompactJws { .. } => "parse.not_compact_jws",
            FindingDetail::JwsJsonSerialization { .. } => "parse.jws_json_serialization",
            FindingDetail::JsonNotJws => "parse.json_not_jws",
            FindingDetail::DataIntegrityUnsupported => "parse.data_integrity_unsupported",
            FindingDetail::NotSecured => "parse.not_secured",
            FindingDetail::Base64urlInvalid { .. } => "parse.base64url_invalid",
            FindingDetail::JsonInvalid { .. } => "parse.json_invalid",
            FindingDetail::JsonNotObject { .. } => "parse.json_not_object",
            FindingDetail::DuplicateName { .. } => "inspect.duplicate_name",
            FindingDetail::CritInvalid { .. } => "inspect.crit_invalid",
            FindingDetail::HeaderMemberType { .. } => "inspect.header_member_type",
            FindingDetail::JwkInvalid { .. } => "inspect.jwk_invalid",
            FindingDetail::JwkKtyUnsupported { .. } => "inspect.jwk_kty_unsupported",
            FindingDetail::JwkPrivateKey { .. } => "inspect.jwk_private_key",
            FindingDetail::NumericDateInvalid { .. } => "inspect.numeric_date_invalid",
            FindingDetail::ContextMissing => "inspect.context_missing",
            FindingDetail::ContextFirstInvalid { .. } => "inspect.context_first_invalid",
            FindingDetail::ContextEntryInvalid { .. } => "inspect.context_entry_invalid",
            FindingDetail::TypeMissing { .. } => "inspect.type_missing",
            FindingDetail::TypeNotString { .. } => "inspect.type_not_string",
            FindingDetail::TypeLacksVerifiableCredential => {
                "inspect.type_lacks_verifiable_credential"
            }
            FindingDetail::IssuerMissing => "inspect.issuer_missing",
            FindingDetail::IssuerInvalid { .. } => "inspect.issuer_invalid",
            FindingDetail::CredentialSubjectMissing => "inspect.credential_subject_missing",
            FindingDetail::CredentialSubjectInvalid { .. } => "inspect.credential_subject_invalid",
            FindingDetail::CredentialSubjectEmpty { .. } => "inspect.credential_subject_empty",
            FindingDetail::CredentialSubjectNoClaims { .. } => {
                "inspect.credential_subject_no_claims"
            }
            FindingDetail::UrlInvalid { .. } => "inspect.url_invalid",
            FindingDetail::IdMissing { .. } => "inspect.id_missing",
            FindingDetail::LanguageValueInvalid { .. } => "inspect.language_value_invalid",
            FindingDetail::UrlNonconforming { .. } => "inspect.url_nonconforming",
            FindingDetail::DateTimeInvalid { .. } => "inspect.date_time_invalid",
            FindingDetail::DateTimeUnrepresentable { .. } => "inspect.date_time_unrepresentable",
            FindingDetail::ValidUntilBeforeValidFrom { .. } => {
                "inspect.valid_until_before_valid_from"
            }
            FindingDetail::TypUnexpected { .. } => "inspect.typ_unexpected",
            FindingDetail::CtyUnexpected { .. } => "inspect.cty_unexpected",
            FindingDetail::VcdmV1JwtEncoding { .. } => "inspect.vcdm_1_1_jwt_encoding",
            FindingDetail::PresentationUnsupported => "inspect.presentation_unsupported",
            FindingDetail::JwtClaimForbidden { .. } => "inspect.jwt_claim_forbidden",
            FindingDetail::IssMismatch { .. } => "inspect.iss_mismatch",
            FindingDetail::JwtClaimConflict { .. } => "inspect.jwt_claim_conflict",
            FindingDetail::JwtClaimType { .. } => "inspect.jwt_claim_type",
            FindingDetail::ReplicatedClaimMismatch { .. } => "inspect.replicated_claim_mismatch",
            FindingDetail::KidMissing => "inspect.kid_missing",
            FindingDetail::KidNotAbsolute { .. } => "inspect.kid_not_absolute",
            FindingDetail::KidForeign { .. } => "inspect.kid_foreign",
            FindingDetail::KidWithoutThumbprint { .. } => "inspect.kid_without_thumbprint",
            FindingDetail::Expired { .. } => "inspect.expired",
            FindingDetail::NotYetValid { .. } => "inspect.not_yet_valid",
            FindingDetail::NoProof => "verify.no_proof",
            FindingDetail::SuiteUnavailable { .. } => "verify.suite_unavailable",
            FindingDetail::AlgorithmMissing => "verify.algorithm_missing",
            FindingDetail::AlgorithmInvalid { .. } => "verify.algorithm_invalid",
            FindingDetail::AlgorithmNone => "verify.algorithm_none",
            FindingDetail::AlgorithmUnsupported { .. } => "verify.algorithm_unsupported",
            FindingDetail::AlgorithmNotAllowed { .. } => "verify.algorithm_not_allowed",
            FindingDetail::AlgorithmDeprecated { .. } => "verify.algorithm_deprecated",
            FindingDetail::KeyTypeMismatch { .. } => "verify.key_type_mismatch",
            FindingDetail::SignatureLength { .. } => "verify.signature_length",
            FindingDetail::SignatureInvalid { .. } => "verify.signature_invalid",
            FindingDetail::SignatureSmallOrder { .. } => "verify.signature_small_order",
            FindingDetail::SignatureScalarOutOfRange { .. } => {
                "verify.signature_scalar_out_of_range"
            }
            FindingDetail::CritUnsupported { .. } => "verify.crit_unsupported",
            FindingDetail::ProofExpired { .. } => "verify.proof_expired",
            FindingDetail::ProofNotYetValid { .. } => "verify.proof_not_yet_valid",
            FindingDetail::ProofIssuedInFuture { .. } => "verify.proof_issued_in_future",
            FindingDetail::NoKeyMaterial { .. } => "verify.no_key_material",
            FindingDetail::IssuerMethodUnsupported { .. } => "verify.issuer_method_unsupported",
            FindingDetail::IssuerKeyNotObtained { .. } => "verify.issuer_key_not_obtained",
            FindingDetail::EmbeddedKeysDiffer { .. } => "verify.embedded_keys_differ",
            FindingDetail::DidKeyUndecodable { .. } => "verify.did_key_undecodable",
            FindingDetail::DidKeyCodecUnsupported { .. } => "verify.did_key_codec_unsupported",
            FindingDetail::DidKeyNotForSigning { .. } => "verify.did_key_not_for_signing",
            FindingDetail::WeakKey { .. } => "verify.weak_key",
            FindingDetail::KeyTooLarge { .. } => "verify.key_too_large",
            FindingDetail::KeyTooShort { .. } => "verify.key_too_short",
            FindingDetail::SymmetricProof { .. } => "verify.symmetric_proof",
            FindingDetail::EmbeddedKeyRefused { .. } => "verify.embedded_key_refused",
            FindingDetail::EmbeddedKeyMismatch { .. } => "verify.embedded_key_mismatch",
            FindingDetail::EmbeddedKeyProofCorrect { .. } => "verify.embedded_key_proof_correct",
            FindingDetail::KeySetMemberIgnored { .. } => "verify.key_set_member_ignored",
            FindingDetail::KeySetPrivateKey { .. } => "verify.key_set_private_key",
            FindingDetail::KeySetKidRepeated { .. } => "verify.key_set_kid_repeated",
            FindingDetail::KeySetWeakKey { .. } => "verify.key_set_weak_key",
            FindingDetail::KeySetKeyRepeated { .. } => "verify.key_set_key_repeated",
            FindingDetail::KeySetKidNotHeaderKid { .. } => "verify.key_set_kid_not_header_kid",
            FindingDetail::CallerKeyNotFound { .. } => "verify.caller_key_not_found",
            FindingDetail::CallerKeyExcluded { .. } => "verify.caller_key_excluded",
            FindingDetail::CallerKeyTypeUnsupported { .. } => "verify.caller_key_type_unsupported",
            FindingDetail::CallerKeyAlgAlias { .. } => "verify.caller_key_alg_alias",
            FindingDetail::CallerKeyNotIssuerKey { .. } => "verify.caller_key_not_issuer_key",
            FindingDetail::IssuerKeyOverridden { .. } => "verify.issuer_key_overridden",
            FindingDetail::DifferentKeysCorrect { .. } => "verify.different_keys_correct",
            FindingDetail::NonDecidingKeyProofCorrect { .. } => {
                "verify.non_deciding_key_proof_correct"
            }
        }
    }
}

/// The segments of a compact JWS (RFC 7515 §7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JwsSegment {
    Header,
    Payload,
    Signature,
}

/// Why a segment is not strict base64url (RFC 7515 §2), as the decoder reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Base64urlProblem {
    /// A byte outside the base64url alphabet, such as standard base64's `+` and `/`.
    InvalidSymbol,
    /// The last symbol leaves non-zero bits after the last whole byte; strict
    /// base64url requires them to be zero.
    NonzeroTrailingBits,
    /// A length no unpadded base64url text has: one more than a multiple of four.
    InvalidLength,
    /// Padding (`=`), which JWS omits.
    Padding,
}

/// The two syntaxes of JWS JSON serialization (RFC 7515 §7.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JwsJsonSyntax {
    /// A `signatures` array: one or more signatures (§7.2.1).
    General,
    /// `signature` beside `payload`: exactly one (§7.2.2).
    Flattened,
}

/// The validity bounds of VCDM 2.0 §4.9.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DateField {
    ValidFrom,
    ValidUntil,
}

/// The rules RFC 7515 §4.1.11 sets for the value of `crit`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CritProblem {
    /// Not an array.
    NotArray,
    /// The empty array, which producers MUST NOT use.
    Empty,
    /// An item that is not a string; `index` is its position.
    NotString { index: usize },
    /// A name listed more than once.
    Duplicate { name: String },
    /// A name RFC 7515 defines for JWS, which producers MUST NOT list.
    Registered { name: String },
    /// A name that is not a member of the header.
    NotInHeader { name: String },
}

/// A key a finding concerns, named as `key_provenance` names it: the kinds of key it
/// is, where each came from, and its RFC 7638 thumbprint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRef {
    /// In the order of precedence: caller-supplied, issuer, embedded.
    pub kinds: Vec<KeySource>,
    /// How the issuer key was derived, e.g. `did:key`, when the key is the issuer key.
    pub method: Option<&'static str>,
    /// Where the credential carries it, e.g. `header.jwk`, when it is an embedded key.
    pub location: Option<&'static str>,
    /// The key set members holding it, when it is a caller-supplied key.
    pub members: Vec<MemberRef>,
    /// Absent for a key vcrd names but cannot decode, a symmetric key, and the refused
    /// caller-supplied key that stands in when none is found.
    pub thumbprint: Option<String>,
}

/// A member of the caller's key set, as the result names it: its position in `keys`, from
/// 0, and its own `kid`, when it has one. The set is unordered; the position only names
/// the member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberRef {
    pub index: usize,
    pub kid: Option<String>,
}

/// What, in a key set member's own parameters, excludes the declared algorithm (RFC 8725
/// §3.1; RFC 7517 §4.2–4.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MemberExclusion {
    /// `alg` names another algorithm.
    Alg { alg: String },
    /// `use` is not `sig`.
    Use { value: String },
    /// `key_ops` does not list `verify`.
    KeyOps { ops: Vec<String> },
}

/// Why vcrd cannot obtain the issuer key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IssuerKeyUnobtainable {
    /// vcrd does not resolve the identifier's scheme or DID method.
    MethodUnsupported,
}

/// Why a key whose proof is correct does not decide the outcome (ARCHITECTURE §8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotDeciding {
    /// The key is refused.
    Refused(Refusal),
    /// Another key decides, by rule 2.
    AnotherKeyDecides,
}

/// The weak-key criteria of ARCHITECTURE §8's table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WeakKeyCriterion {
    /// An EdDSA key of small order, such as the identity point (`VerifyingKey::is_weak`).
    SmallOrder,
    /// An RSA key whose modulus is shorter than RFC 7518 §3.3 and §3.5 require, 2048 bits.
    ModulusTooShort {
        /// The modulus's length in bits.
        bits: usize,
        minimum: usize,
    },
}

/// Why a `jwk` is not a public key vcrd can read (RFC 7517 §4; RFC 7518 §6; RFC 8037
/// §2; RFC 7638 §3.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JwkProblem {
    /// Not a JSON object.
    NotObject,
    /// No `kty`, or one that is not a string.
    KtyMissing,
    /// `kty` is `oct`: a symmetric key, which is secret, where RFC 7515 §4.1.3
    /// requires a public key.
    Symmetric,
    /// A key type vcrd does not know. Reported as [`FindingDetail::JwkKtyUnsupported`],
    /// attributed to vcrd, not as an invalid key.
    KtyUnknown { kty: String },
    /// A member the key type requires, and its thumbprint covers, is absent or not a
    /// string.
    MemberMissing { member: &'static str },
    /// An Ed25519 key's `x` is not 32 bytes of strict base64url, or not a point; or an EC
    /// key's `x` or `y` is not strict base64url of its curve's coordinate length, or the
    /// two are not a point on the curve (RFC 7518 §6.2.1.2–6.2.1.3); or a member the
    /// thumbprint covers holds a character JSON must escape, for which RFC 7638 §3.3
    /// defines no thumbprint.
    KeyInvalid,
}

/// Why a member of the caller's key set is ignored (RFC 7517 §5). A member is a JWK, whose
/// own JSON members RFC 7517 §4 calls parameters, as these names do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeySetMemberProblem {
    /// Not a JSON object.
    NotObject,
    /// A parameter's name appears more than once (RFC 7517 §4).
    ParameterRepeated { parameter: String },
    /// No `kty`, or one that is not a string.
    KtyMissing,
    /// A key type vcrd does not know.
    KtyUnknown { kty: String },
    /// A parameter the key type requires is absent or not a string.
    ParameterMissing { parameter: &'static str },
    /// `kid`, `alg` or `use` is not a string, or `key_ops` is not an array of strings
    /// (RFC 7517 §4.2–4.5).
    ParameterInvalid { parameter: &'static str },
    /// The parameters do not decode to a key, such as an Ed25519 `x` that is not a point,
    /// an EC `x` shorter than its curve's coordinates, or a required parameter with a
    /// character JSON must escape, for which RFC 7638 §3.3 defines no thumbprint.
    KeyInvalid,
    /// An RSA modulus longer than `Limits::max_rsa_modulus_bits`: a value out of the
    /// supported range (RFC 7517 §5; DEVELOPMENT-PLAN.md, milestone 2, decided 2026-12-01).
    ModulusTooLarge {
        /// The modulus's length in bits.
        bits: usize,
        limit: usize,
    },
}

/// Why `issuer` is not an issuer identifier (VCDM 2.0 §4.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IssuerProblem {
    /// Neither a string nor an object. VCDM 2.0 §6 makes `issuer` a single value, so an
    /// array is this case too.
    WrongType,
    /// An object without a string `id`.
    NoId,
    /// A string, or an object's `id`, that is not a URL; `error` names the parser's
    /// error.
    NotUrl { error: String },
}

/// Why a value is not a language value object (VCDM 2.0 §11.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LanguageValueProblem {
    /// Neither a string nor an object.
    WrongType,
    /// An object without a string `@value`.
    ValueMissing,
    /// An object with a member other than `@value`, `@language` and `@direction`.
    OtherMember { name: String },
}

/// Where a JWT claim was found: in the claims, or in the JOSE header, where RFC 7519
/// §5.3 lets a claim be replicated and VC-JOSE-COSE §4.1.2 reads `iss`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimLocation {
    Header,
    Payload,
}

/// The sources of key material, in precedence order (REQUIREMENTS §10).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeySourceKind {
    CallerSupplied,
    IssuerIdentifier,
    CredentialEmbedded,
}

/// Why a `did:key` could not be decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DidKeyProblem {
    /// The method-specific identifier does not start with `z`, the multibase prefix
    /// for base58btc.
    NotBase58btc,
    /// Not valid base58btc.
    Base58Invalid,
    /// The multicodec prefix is not a valid unsigned varint.
    CodecInvalid,
    /// The key bytes have the wrong length for their codec.
    KeyLength { expected: usize, found: usize },
    /// The key bytes are not a point on the curve.
    PointInvalid,
    /// The key bytes encode a point, but not as RFC 8032 §5.1.3 requires: y at or above
    /// p, or x = 0 with the sign bit set. Another encoding of the same point would give
    /// another `did:key` and another thumbprint.
    PointNotCanonical,
    /// A component precedes the multibase value, as a version would in did:key v0.9's
    /// Create algorithm, whose syntax has none.
    VersionPresent,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn missing(severity: Severity, path: &str) -> Finding {
        let path = path.to_owned();
        let detail = FindingDetail::TypeMissing { path };
        Finding::new(Phase::Inspect, Attribution::Input, severity, detail)
    }

    /// A finding's code and severity, its total, and the paths of its examples.
    type Shape<'a> = (&'static str, Severity, Option<usize>, Vec<&'a str>);

    fn shape(finding: &Finding) -> Shape<'_> {
        let paths = finding.examples().iter().filter_map(|detail| match detail {
            FindingDetail::TypeMissing { path } => Some(path.as_str()),
            _ => None,
        });
        let total = finding.occurrences.as_ref().map(|o| o.total);
        (finding.code, finding.severity, total, paths.collect())
    }

    /// A condition that can occur many times is one finding, where it first occurred,
    /// with its total and the first examples; one of another severity is another finding;
    /// and a condition that cannot is left as it is, however often it comes.
    #[test]
    fn grouping_counts_each_kind_and_keeps_the_first_examples() {
        use Severity::{Error, Warning};
        const TYPE: &str = "inspect.type_missing";
        const KID: &str = "inspect.kid_missing";
        let kid = || {
            Finding::error(
                Phase::Inspect,
                Attribution::Input,
                FindingDetail::KidMissing,
            )
        };
        let findings = vec![
            kid(),
            missing(Error, "a"),
            missing(Warning, "b"),
            missing(Error, "c"),
            kid(),
            missing(Error, "d"),
        ];
        let grouped = Finding::grouped(findings.clone(), 2);
        assert_eq!(
            grouped.iter().map(shape).collect::<Vec<_>>(),
            [
                (KID, Error, None, vec![]),
                (TYPE, Error, Some(3), vec!["a", "c"]),
                (TYPE, Warning, Some(1), vec!["b"]),
                (KID, Error, None, vec![]),
            ]
        );
        // With no examples asked for, the count alone; `detail` still says what it is.
        let grouped = Finding::grouped(findings, 0);
        assert_eq!(shape(&grouped[1]), (TYPE, Error, Some(3), vec![]));
        assert!(
            matches!(&grouped[1].detail, FindingDetail::TypeMissing { path } if path == "a"),
            "{grouped:?}"
        );
    }

    /// A finding counted already, as a key set's problems are, counts for its total, and its
    /// examples fill the room left; with no example, there is no such finding.
    #[test]
    fn grouping_adds_what_was_counted_already() {
        let counted = |total, paths: &[&str]| {
            let examples = paths.iter().map(|p| missing(Severity::Error, p).detail);
            Finding::counted(
                Phase::Inspect,
                Attribution::Input,
                Severity::Error,
                total,
                examples.collect(),
            )
        };
        let findings = vec![
            counted(5, &["a", "b"]).unwrap(),
            missing(Severity::Error, "c"),
            counted(7, &["d", "e"]).unwrap(),
        ];
        let grouped = Finding::grouped(findings, 4);
        let [finding] = grouped.as_slice() else {
            panic!("one finding: {grouped:?}")
        };
        assert_eq!(
            shape(finding),
            (
                "inspect.type_missing",
                Severity::Error,
                Some(13),
                vec!["a", "b", "c", "d"]
            )
        );
        assert!(counted(0, &[]).is_none());
    }
}
