//! VC-JOSE-COSE: a VCDM 2.0 credential secured as a JWS in compact serialization
//! (VC-JOSE-COSE §3.1.1; RFC 7515 §7.1).

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::context::{Context, Limits};
use crate::document::{
    ClassedJson, ContextEntry, DateTimeProblem, DeclaredAlgorithm, Document, DocumentKind,
    EmbeddedKey, KeyHints, Leaf, LeafClass, NumericDate, ProofDescriptor, ProofMaterial, ProofTime,
    ProofTimes, Timestamp,
};
use crate::finding::{
    Attribution, Base64urlProblem, ClaimLocation, CritProblem, Finding, FindingDetail, JwkProblem,
    JwsJsonSyntax, JwsSegment, Severity,
};
use crate::json::{Json, Path, Step, nesting_depth};
use crate::keys::{self, Jwk, PRIVATE_MEMBERS};
use crate::registry::{CredentialFormat, Detection, FormatId, ProfileId};
use crate::report::{
    Check, FormatDetail, InspectOutput, NotEvaluated, NotEvaluatedReason, ParseOutput, Phase,
    PhaseOutcome, Validity,
};
use crate::vcdm;

/// The format.
#[derive(Clone, Copy, Debug, Default)]
pub struct VcJose;

pub const ID: FormatId = FormatId("vc-jose");

/// VCDM 2.0 as the JWT payload (VC-JOSE-COSE §3.1.1).
pub const PROFILE: ProfileId = ProfileId("vc-jose-cose");

/// What only this format has. A failed parse keeps whichever segments decoded.
#[derive(Clone, Debug)]
pub struct VcJoseDetail {
    pub header: Option<JoseHeader>,
    /// The payload as parsed, every member kept.
    pub payload: Option<Json>,
}

/// The JOSE header members vcrd reads (RFC 7515 §4.1). Header values are metadata,
/// shown in full.
#[derive(Clone, Debug)]
pub struct JoseHeader {
    /// Algorithm (§4.1.1).
    pub alg: Option<DeclaredAlgorithm>,
    /// Key ID (§4.1.4).
    pub kid: Option<String>,
    /// Type (§4.1.9).
    pub typ: Option<String>,
    /// Content Type (§4.1.10).
    pub cty: Option<String>,
    /// JSON Web Key (§4.1.3): the key the JWS carries about itself, typed, or why it
    /// could not be read.
    pub jwk: Option<Result<Jwk, JwkProblem>>,
    /// The whole header, every member kept.
    pub parsed: Json,
}

impl JoseHeader {
    fn new(parsed: Json, limits: &Limits) -> Self {
        JoseHeader {
            alg: parsed.get("alg").map(|alg| match alg.as_str() {
                Some(name) => DeclaredAlgorithm::Name(name.to_owned()),
                None => DeclaredAlgorithm::NotAName {
                    found: alg.type_name(),
                },
            }),
            kid: string(parsed.get("kid")),
            typ: string(parsed.get("typ")),
            cty: string(parsed.get("cty")),
            jwk: parsed.get("jwk").map(|jwk| Jwk::parse(jwk, limits)),
            parsed,
        }
    }
}

impl CredentialFormat for VcJose {
    fn id(&self) -> FormatId {
        ID
    }

    /// Recognizes the shapes of both JWS serializations, so that parsing can say what
    /// is wrong with an input rather than detection failing on it.
    fn detect(&self, bytes: &[u8]) -> Detection {
        if compact_shaped(bytes.trim_ascii_end()) || json_serialization_shaped(bytes) {
            Detection::Maybe
        } else {
            Detection::No
        }
    }

    fn parse(&self, bytes: &[u8], ctx: &Context) -> PhaseOutcome<ParseOutput> {
        let mut findings = Vec::new();
        let output = if bytes.trim_ascii_start().first() == Some(&b'{') {
            parse_json_serialization(bytes, ctx.limits(), &mut findings)
        } else {
            parse_compact(bytes, ctx.limits(), &mut findings)
        };
        PhaseOutcome::from_findings(output, findings)
    }

    /// VCDM 2.0's checks on the payload, then VC-JOSE-COSE's on the header and the
    /// JWT claims, and RFC 7515's and RFC 7519's unique member names on both.
    fn inspect(&self, parsed: &ParseOutput, ctx: &Context) -> PhaseOutcome<InspectOutput> {
        let mut findings = Vec::new();
        let mut output = InspectOutput {
            profile: Some(PROFILE),
            validity: Validity::Unknown,
            ..InspectOutput::default()
        };
        let Some(FormatDetail::VcJose(detail)) = &parsed.detail else {
            return PhaseOutcome::from_findings(output, findings);
        };
        let header = detail.header.as_ref();
        let kind = parsed.document.as_ref().map(|d| d.kind);
        if let Some(header) = header {
            duplicates(&header.parsed, JwsSegment::Header, &mut findings);
            header_members(header, kind, &mut findings);
        }
        if let (Some(payload), Some(document)) = (&detail.payload, &parsed.document) {
            duplicates(payload, JwsSegment::Payload, &mut findings);
            inspect_payload(payload, document, header, ctx, &mut output, &mut findings);
        }
        PhaseOutcome::from_findings(output, findings)
    }
}

fn inspect_error(detail: FindingDetail) -> Finding {
    Finding::error(Phase::Inspect, Attribution::Input, detail)
}

fn inspect_warning(detail: FindingDetail) -> Finding {
    Finding::new(
        Phase::Inspect,
        Attribution::Input,
        Severity::Warning,
        detail,
    )
}

/// Repeated member names, which the parse resolved by keeping the last (RFC 7515 §4;
/// RFC 7519 §4).
fn duplicates(json: &Json, segment: JwsSegment, findings: &mut Vec<Finding>) {
    for duplicate in json.duplicate_names() {
        findings.push(inspect_error(FindingDetail::DuplicateName {
            segment: Some(segment),
            path: duplicate.path,
            count: duplicate.count,
        }));
    }
}

/// The JSON types of the registered members (RFC 7515 §4.1), `typ` and `cty`
/// (VC-JOSE-COSE §3.1.1, and §3.1.2 for a presentation), and the form of `crit`
/// (RFC 7515 §4.1.11).
fn header_members(header: &JoseHeader, kind: Option<DocumentKind>, findings: &mut Vec<Finding>) {
    let (typ_expected, cty_expected) = match kind {
        Some(DocumentKind::Presentation) => ("vp+jwt", "vp"),
        Some(DocumentKind::Credential) | None => ("vc+jwt", "vc"),
    };
    for (member, expected) in TYPED_HEADER_PARAMETERS {
        if let Some(value) = header.parsed.get(member)
            && !has_type(value, expected)
        {
            findings.push(inspect_error(FindingDetail::HeaderMemberType {
                member,
                expected,
                found: value.type_name(),
            }));
        }
    }
    // A `typ` that is not a string was reported above.
    let typ_not_string = header
        .parsed
        .get("typ")
        .is_some_and(|typ| typ.as_str().is_none());
    if !typ_not_string && header.typ.as_deref().map(media_type) != Some(media_type(typ_expected)) {
        findings.push(inspect_warning(FindingDetail::TypUnexpected {
            found: header.typ.clone(),
            expected: typ_expected,
        }));
    }
    if let Some(cty) = &header.cty
        && media_type(cty) != media_type(cty_expected)
    {
        findings.push(inspect_warning(FindingDetail::CtyUnexpected {
            found: cty.clone(),
            expected: cty_expected,
        }));
    }
    if let Some(crit) = header.parsed.get("crit") {
        check_crit(crit, &header.parsed, findings);
    }
    if let (Some(jwk), Some(read)) = (header.parsed.get("jwk"), &header.jwk) {
        check_jwk(jwk, read, findings);
    }
}

/// `jwk` (RFC 7515 §4.1.3): a public key vcrd can read, with no private members. None
/// of this blocks verify, which takes the issuer's key from elsewhere.
fn check_jwk(jwk: &Json, read: &Result<Jwk, JwkProblem>, findings: &mut Vec<Finding>) {
    match read {
        Ok(_) => {}
        Err(JwkProblem::KtyUnknown { kty }) => findings.push(Finding::new(
            Phase::Inspect,
            Attribution::Vcrd,
            Severity::Warning,
            FindingDetail::JwkKtyUnsupported { kty: kty.clone() },
        )),
        Err(problem) => findings.push(inspect_error(FindingDetail::JwkInvalid {
            problem: problem.clone(),
        })),
    }
    let members: Vec<&'static str> = PRIVATE_MEMBERS
        .iter()
        .copied()
        .filter(|member| jwk.get(member).is_some())
        .collect();
    if !members.is_empty() {
        findings.push(inspect_error(FindingDetail::JwkPrivateKey { members }));
    }
}

/// RFC 7515 §4.1.9: media types are case-insensitive, and `application/` is implied
/// before a value with no `/`.
fn media_type(value: &str) -> String {
    let value = value.to_ascii_lowercase();
    if value.contains('/') {
        value
    } else {
        format!("application/{value}")
    }
}

/// The registered Header Parameters with a JSON type of their own (RFC 7515 §4.1), in
/// that section's order: `x5c` is an array of strings, and the rest are strings. `jwk`
/// and `crit` are checked by `check_jwk` and `check_crit`.
const TYPED_HEADER_PARAMETERS: [(&str, &str); 9] = [
    ("alg", "string"),
    ("jku", "string"),
    ("kid", "string"),
    ("x5u", "string"),
    ("x5c", "array_of_strings"),
    ("x5t", "string"),
    ("x5t#S256", "string"),
    ("typ", "string"),
    ("cty", "string"),
];

fn has_type(value: &Json, expected: &str) -> bool {
    match (expected, value) {
        ("array_of_strings", Json::Array(items)) => items.iter().all(|i| i.as_str().is_some()),
        ("string", value) => value.as_str().is_some(),
        ("string_or_array_of_strings", value) => {
            has_type(value, "string") || has_type(value, "array_of_strings")
        }
        _ => false,
    }
}

/// The Header Parameters RFC 7515 §4.1 defines for JWS, which `crit` MUST NOT list.
/// RFC 7518 defines none for JWS.
const REGISTERED_HEADER_PARAMETERS: &[&str] = &[
    "alg", "jku", "jwk", "kid", "x5u", "x5c", "x5t", "x5t#S256", "typ", "cty", "crit",
];

/// RFC 7515 §4.1.11's rules for the value of `crit`. Whether vcrd implements the
/// extensions a well-formed `crit` lists is verify's question (DEVELOPMENT-PLAN.md,
/// milestone 1).
///
/// Quadratic in the names listed, as each is compared with those already seen and with
/// the header's members; `Limits::max_values` bounds both (DEVELOPMENT-PLAN.md, milestone
/// 3, decided 2026-12-26).
fn check_crit(crit: &Json, header: &Json, findings: &mut Vec<Finding>) {
    let mut invalid =
        |problem| findings.push(inspect_error(FindingDetail::CritInvalid { problem }));
    let Json::Array(items) = crit else {
        invalid(CritProblem::NotArray);
        return;
    };
    if items.is_empty() {
        invalid(CritProblem::Empty);
    }
    let mut seen: Vec<&str> = Vec::new();
    for (index, item) in items.iter().enumerate() {
        let Some(name) = item.as_str() else {
            invalid(CritProblem::NotString { index });
            continue;
        };
        let owned = || name.to_owned();
        if seen.contains(&name) {
            invalid(CritProblem::Duplicate { name: owned() });
            continue;
        }
        seen.push(name);
        if REGISTERED_HEADER_PARAMETERS.contains(&name) {
            invalid(CritProblem::Registered { name: owned() });
        } else if header.get(name).is_none() {
            invalid(CritProblem::NotInHeader { name: owned() });
        }
    }
}

/// The extensions a `crit` array lists, for the suite to implement or refuse (RFC 7515
/// §4.1.11), each once. A name RFC 7515 defines is no extension, and is left out;
/// inspect reports it, and any other way `crit` is malformed.
///
/// Quadratic in the names listed, as each is compared with those already kept.
/// `Limits::max_values` bounds them: a header over it fails parse, and only that many
/// names are read (DEVELOPMENT-PLAN.md, milestone 3, decided 2026-12-26).
fn extensions(header: &Json, limits: &Limits) -> Vec<String> {
    let Some(Json::Array(items)) = header.get("crit") else {
        return Vec::new();
    };
    let mut names: Vec<String> = Vec::new();
    let items = items.iter().take(limits.max_values);
    for name in items.filter_map(Json::as_str) {
        if !REGISTERED_HEADER_PARAMETERS.contains(&name) && !names.iter().any(|n| n == name) {
            names.push(name.to_owned());
        }
    }
    names
}

/// The JWT claims that time the signature (VC-JOSE-COSE §3.1.3): Not Before,
/// Expiration Time and Issued At (RFC 7519 §4.1.4–4.1.6).
const JWT_TIMES: [&str; 3] = ["nbf", "exp", "iat"];

/// The proof's own times, read from the JWT claims. A value that is not a number is
/// kept as unreadable, for inspect to report and verify to treat as unknown.
fn proof_times(payload: &Json) -> ProofTimes {
    let time = |claim: &'static str| {
        payload.get(claim).map(|value| ProofTime {
            claim,
            value: value
                .as_number()
                .map(|(text, seconds)| NumericDate::new(text, seconds)),
        })
    };
    ProofTimes {
        not_before: time("nbf"),
        expires: time("exp"),
        issued_at: time("iat"),
    }
}

/// The payload: VCDM 1.1's encoding is named and goes no further; anything else is
/// checked as VCDM 2.0, then against the header and JWT claims.
fn inspect_payload(
    payload: &Json,
    document: &Document,
    header: Option<&JoseHeader>,
    ctx: &Context,
    output: &mut InspectOutput,
    findings: &mut Vec<Finding>,
) {
    let v1_claim = ["vc", "vp"].into_iter().find(|c| payload.get(c).is_some());
    if let Some(claim) = v1_claim
        && payload.get("@context").is_none()
    {
        // VCDM 2.0's checks would each fail by construction, attributed to the input,
        // when the cause is that vcrd does not read this encoding (ARCHITECTURE §10
        // [F2]). Its issuer is in `iss`, which key resolution does not read.
        let finding = Finding::error(
            Phase::Inspect,
            Attribution::Vcrd,
            FindingDetail::VcdmV1JwtEncoding { claim },
        );
        output.profile = None;
        output.no_issuer_identifier = true;
        output.unsupported_document = true;
        findings.push(finding);
        return;
    }
    if document.kind == DocumentKind::Presentation {
        // As for VCDM 1.1's encoding: a presentation would fail each credential check,
        // attributed to the input, when the cause is that vcrd does not read it yet
        // (DEVELOPMENT-PLAN.md, milestone 4). It names a holder, not an issuer.
        findings.push(Finding::error(
            Phase::Inspect,
            Attribution::Vcrd,
            FindingDetail::PresentationUnsupported,
        ));
        output.no_issuer_identifier = true;
        output.unsupported_document = true;
        return;
    }
    if let Some(claim) = v1_claim {
        findings.push(inspect_error(FindingDetail::JwtClaimForbidden { claim }));
    }
    let inspected = vcdm::inspect(payload, document, ctx, findings);
    output.validity = inspected.validity;
    // The JOSE format reads `@context` values without JSON-LD processing.
    output.not_evaluated.push(NotEvaluated {
        what: Check::ContextResolution,
        why: NotEvaluatedReason::NotImplemented,
    });
    // RFC 7519 §4.1.3: vcrd is not told whom it verifies for (DEVELOPMENT-PLAN.md,
    // milestone 4), so it cannot say whether `aud` names it.
    if payload.get("aud").is_some() {
        output.not_evaluated.push(NotEvaluated {
            what: Check::Audience,
            why: NotEvaluatedReason::NoParametersSupplied,
        });
    }
    // VC-JOSE-COSE §4.1.3: `cnf` binds the credential to a holder's key, which only a
    // presentation can show is held (DEVELOPMENT-PLAN.md, milestone 4).
    if payload.get("cnf").is_some() || header.is_some_and(|h| h.parsed.get("cnf").is_some()) {
        output.not_evaluated.push(NotEvaluated {
            what: Check::HolderBinding,
            why: NotEvaluatedReason::NotImplemented,
        });
    }
    output.not_evaluated.extend(inspected.not_evaluated);
    output.no_issuer_identifier = inspected.no_issuer_identifier;

    let issuer = document
        .issuer
        .as_deref()
        .filter(|_| !output.no_issuer_identifier);
    jwt_claims(payload, header, issuer, findings);
    if let Some(header) = header {
        replicated_claims(header, payload, findings);
    }
    for claim in JWT_TIMES {
        if payload.get(claim).is_some_and(|v| v.as_number().is_none()) {
            findings.push(inspect_error(FindingDetail::NumericDateInvalid { claim }));
        }
    }
    if let (Some(header), Some(issuer)) = (header, issuer) {
        check_kid(header, payload, issuer, findings);
    }
}

/// The JSON types RFC 7519 gives the registered claims vcrd compares or reads: a
/// StringOrURI is a string (§4.1.1, §4.1.2, §4.1.7), and `aud` one or an array of them
/// (§4.1.3).
const TYPED_CLAIMS: [(&str, &str); 4] = [
    ("iss", "string"),
    ("sub", "string"),
    ("jti", "string"),
    ("aud", "string_or_array_of_strings"),
];

/// The JWT claims that duplicate credential properties: `iss` MUST match the issuer
/// (VC-JOSE-COSE §4.1.2); `jti` and `id`, and `sub` and `credentialSubject.id`, SHOULD
/// NOT conflict (§3.1.3). Compared exactly, as RFC 7519 §2 compares StringOrURI
/// values, once each is shown to be a string. `issuer` is `None` when inspect found it
/// unusable.
fn jwt_claims(
    payload: &Json,
    header: Option<&JoseHeader>,
    issuer: Option<&str>,
    findings: &mut Vec<Finding>,
) {
    let header_iss = header.and_then(|h| h.parsed.get("iss"));
    let located = TYPED_CLAIMS
        .iter()
        .map(|&(claim, expected)| (ClaimLocation::Payload, claim, expected, payload.get(claim)))
        .chain([(ClaimLocation::Header, "iss", "string", header_iss)]);
    for (location, claim, expected, value) in located {
        if let Some(value) = value
            && !has_type(value, expected)
        {
            findings.push(inspect_error(FindingDetail::JwtClaimType {
                location,
                claim,
                expected,
                found: value.type_name(),
            }));
        }
    }
    // A claim of another type was reported above, and is not compared.
    fn string(claim: Option<&Json>) -> Option<&Json> {
        claim.filter(|c| c.as_str().is_some())
    }
    if let Some(issuer) = issuer {
        for (location, iss) in [
            (ClaimLocation::Payload, payload.get("iss")),
            (ClaimLocation::Header, header_iss),
        ] {
            if let Some(iss) = iss.and_then(Json::as_str)
                && iss != issuer
            {
                findings.push(inspect_error(FindingDetail::IssMismatch {
                    location,
                    iss: iss.to_owned(),
                    issuer: issuer.to_owned(),
                }));
            }
        }
    }
    if let (Some(jti), Some(id)) = (string(payload.get("jti")), payload.get("id"))
        && jti != id
    {
        findings.push(inspect_warning(FindingDetail::JwtClaimConflict {
            claim: "jti",
            property: "id",
        }));
    }
    if let Some(sub) = string(payload.get("sub")) {
        let ids: Vec<&Json> = match payload.get("credentialSubject") {
            Some(Json::Array(subjects)) => subjects.iter().filter_map(|s| s.get("id")).collect(),
            Some(subject) => subject.get("id").into_iter().collect(),
            None => Vec::new(),
        };
        if !ids.is_empty() && !ids.contains(&sub) {
            findings.push(inspect_warning(FindingDetail::JwtClaimConflict {
                claim: "sub",
                property: "credentialSubject.id",
            }));
        }
    }
}

/// RFC 7519 §5.3, which VC-JOSE-COSE §3.1.3 applies to credentials: a claim replicated
/// as a header parameter SHOULD be identical to the claim. RFC 7515's own parameters are
/// not claims, and `iss` is compared with the issuer instead (§4.1.2). A name repeated
/// in the header is compared once, by the value the parse kept.
///
/// Quadratic in the header's members, as each name is searched for among those already
/// compared, the payload's and the header's; `Limits::max_values` bounds the members of
/// each (DEVELOPMENT-PLAN.md, milestone 3, decided 2026-12-26).
fn replicated_claims(header: &JoseHeader, payload: &Json, findings: &mut Vec<Finding>) {
    let mut compared: Vec<&str> = Vec::new();
    for member in header.parsed.members().unwrap_or_default() {
        let name = member.name.as_str();
        if name == "iss" || REGISTERED_HEADER_PARAMETERS.contains(&name) || compared.contains(&name)
        {
            continue;
        }
        compared.push(name);
        if let Some(claim) = payload.get(name)
            && header.parsed.get(name) != Some(claim)
        {
            findings.push(inspect_warning(FindingDetail::ReplicatedClaimMismatch {
                claim: name.to_owned(),
            }));
        }
    }
}

/// VC-JOSE-COSE §4.1.1 and §4.2: when `kid` must be present and absolute, and whether
/// it names one of the issuer's keys. A conformance check: it never changes which
/// key verify uses (DEVELOPMENT-PLAN.md, milestone 1, known input 4).
fn check_kid(header: &JoseHeader, payload: &Json, issuer: &str, findings: &mut Vec<Finding>) {
    let iss_present = payload.get("iss").is_some() || header.parsed.get("iss").is_some();
    let did = issuer.starts_with("did:");
    let Some(kid) = header.kid.as_deref() else {
        // A DID issuer's key is a DID URL (§4.1.1); a URL issuer with `iss` absent
        // needs an absolute `kid` (§4.2). A `kid` that is not a string was reported by
        // `header_members`.
        let kid_not_string = header
            .parsed
            .get("kid")
            .is_some_and(|kid| kid.as_str().is_none());
        if !kid_not_string && (did || !iss_present) {
            findings.push(inspect_error(FindingDetail::KidMissing));
        }
        return;
    };
    if !iss_present && url::Url::parse(kid).is_err() {
        findings.push(inspect_error(FindingDetail::KidNotAbsolute {
            kid: kid.to_owned(),
        }));
    }
    if did {
        // A relative DID URL is resolved against the DID (DID Core §3.2.2), as matching
        // a caller's key set resolves it.
        let resolved = keys::resolve_kid(kid, Some(issuer));
        // `did:key` names its one key by the method-specific identifier.
        let expected = issuer
            .strip_prefix("did:key:")
            .map(|identifier| format!("{issuer}#{identifier}"));
        let names_issuers_key = match &expected {
            Some(expected) => resolved == *expected,
            None => resolved
                .strip_prefix(issuer)
                .is_some_and(|rest| rest.starts_with('#')),
        };
        if !names_issuers_key {
            findings.push(inspect_error(FindingDetail::KidForeign {
                kid: kid.to_owned(),
                issuer: issuer.to_owned(),
                expected,
            }));
        }
    } else if !kid.contains(JWK_THUMBPRINT_URI) {
        findings.push(inspect_warning(FindingDetail::KidWithoutThumbprint {
            kid: kid.to_owned(),
        }));
    }
}

/// The prefix of a JWK Thumbprint URI (RFC 9278), whose value is an RFC 7638
/// thumbprint.
const JWK_THUMBPRINT_URI: &str = "urn:ietf:params:oauth:jwk-thumbprint:";

/// Printable ASCII with a dot in it, not starting with `{`. Deliberately loose: a
/// segment in standard base64, or with padding, is still recognized, so that parsing
/// can name the offending byte instead of detection failing on it. The `{` keeps
/// minified JSON, whose URLs have dots, from being taken for a compact JWS.
fn compact_shaped(bytes: &[u8]) -> bool {
    bytes.first() != Some(&b'{') && bytes.contains(&b'.') && bytes.iter().all(u8::is_ascii_graphic)
}

/// A JSON object that names `payload` and a signature. A byte search rather than a
/// parse, because detection has no limits to parse under.
fn json_serialization_shaped(bytes: &[u8]) -> bool {
    let contains = |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
    bytes.trim_ascii_start().first() == Some(&b'{')
        && contains(b"\"payload\"")
        && contains(b"\"signature")
}

fn parse_error(detail: FindingDetail) -> Finding {
    Finding::error(Phase::Parse, Attribution::Input, detail)
}

/// A structural limit exceeded: the caller's policy, which the caller can change
/// (ARCHITECTURE §4).
fn limit_exceeded(detail: FindingDetail) -> Finding {
    Finding::error(Phase::Parse, Attribution::Policy, detail)
}

fn parse_compact(bytes: &[u8], limits: &Limits, findings: &mut Vec<Finding>) -> ParseOutput {
    // A file often ends with a newline, which RFC 7515 §7.1 does not provide for.
    let trimmed = bytes.trim_ascii_end();
    let trailing = bytes.len().saturating_sub(trimmed.len());
    if trailing > 0 {
        findings.push(Finding::new(
            Phase::Parse,
            Attribution::Input,
            Severity::Info,
            FindingDetail::TrailingWhitespace { bytes: trailing },
        ));
    }
    let segments: Vec<&[u8]> = trimmed.split(|b| *b == b'.').collect();
    let &[header_b64, payload_b64, signature_b64] = segments.as_slice() else {
        findings.push(parse_error(FindingDetail::NotCompactJws {
            segments: segments.len(),
        }));
        return ParseOutput::default();
    };

    // Each segment is decoded on its own, so that one bad segment does not hide what
    // the others hold (REQUIREMENTS §6, graduated results).
    let mut depth = None;
    let header = decode_object(header_b64, JwsSegment::Header, limits, &mut depth, findings)
        .map(|header| JoseHeader::new(header, limits));
    let payload = decode_object(
        payload_b64,
        JwsSegment::Payload,
        limits,
        &mut depth,
        findings,
    );
    let signature = match decode(signature_b64, JwsSegment::Signature) {
        Ok(signature) => Some(signature),
        Err(finding) => {
            findings.push(finding);
            None
        }
    };

    let mut document = payload.as_ref().map(|p| document(p, limits));
    if let (Some(document), Some(payload), Some(header), Some(signature)) = (
        document.as_mut(),
        payload.as_ref(),
        header.as_ref(),
        signature,
    ) {
        let embedded = match &header.jwk {
            Some(Ok(jwk)) => Some(EmbeddedKey {
                location: "header.jwk",
                jwk: jwk.clone(),
            }),
            _ => None,
        };
        document.proofs.push(ProofDescriptor {
            suite: crate::suites::JWS,
            algorithm: header.alg.clone(),
            key_hints: KeyHints {
                issuer: document.issuer.clone(),
                kid: header.kid.clone(),
                embedded,
            },
            // The two encoded segments as they arrived (RFC 7515 §5.1).
            material: ProofMaterial::Jws {
                signing_input: [header_b64, b".", payload_b64].concat(),
                signature,
                critical: extensions(&header.parsed, limits),
            },
            times: proof_times(payload),
        });
    }
    ParseOutput {
        document,
        header: header.as_ref().map(|h| classed_header(&h.parsed, limits)),
        detail: Some(FormatDetail::VcJose(VcJoseDetail { header, payload })),
        depth,
        contained: Vec::new(),
    }
}

/// Which of a segment's values the result lists: the first `Limits::max_values`, but none
/// whose path is over `Limits::max_path_bytes`. In a segment that parses, that is every
/// one; in one over either limit, it keeps the result small.
struct Listing {
    left: usize,
    max_path_bytes: usize,
}

impl Listing {
    fn new(limits: &Limits) -> Self {
        Listing {
            left: limits.max_values,
            max_path_bytes: limits.max_path_bytes,
        }
    }

    /// Whether to list the next value, the one at `path`.
    fn lists(&mut self, path: &Path<'_>) -> bool {
        if self.left == 0 {
            return false;
        }
        self.left = self.left.saturating_sub(1);
        path.text().len() <= self.max_path_bytes
    }
}

/// The header, whole, for rendering, but for the values [`Listing`] leaves out.
fn classed_header(header: &Json, limits: &Limits) -> ClassedJson {
    // Only a scalar can be left out, and the header is an object.
    classed(header, &mut Path::default(), &mut Listing::new(limits))
        .unwrap_or_else(|| ClassedJson::Object(Vec::new()))
}

/// `json`, each scalar in its class as a header value; `None` for a scalar left out.
fn classed<'a>(json: &'a Json, path: &mut Path<'a>, listing: &mut Listing) -> Option<ClassedJson> {
    let mut at = |step, value| {
        path.push(step);
        let classed = classed(value, path, listing);
        path.pop();
        classed
    };
    Some(match json {
        Json::Scalar(value) => {
            if !listing.lists(path) {
                return None;
            }
            ClassedJson::Scalar(header_class(path), value.clone())
        }
        Json::Array(items) => ClassedJson::Array(
            items
                .iter()
                .enumerate()
                .filter_map(|(index, item)| at(Step::Index(index), item))
                .collect(),
        ),
        Json::Object(members) => ClassedJson::Object(
            members
                .iter()
                .filter_map(|m| Some((m.name.clone(), at(Step::Name(&m.name), &m.value)?)))
                .collect(),
        ),
    })
}

/// Header values are metadata, shown in full, except the private-key members of a `jwk`,
/// which are cryptographic secrets (RFC 7518 §6; RFC 8037 §2). Everything inside one, such
/// as the items of `oth`, is too.
fn header_class(path: &Path<'_>) -> LeafClass {
    let mut names = path.names();
    match (names.next(), names.next()) {
        (Some("jwk"), Some(member)) if PRIVATE_MEMBERS.contains(&member) => LeafClass::Secret,
        _ => LeafClass::Metadata,
    }
}

/// RFC 7515 §7.2. Recognized and named, not yet read (ARCHITECTURE §10 [F1]).
fn parse_json_serialization(
    bytes: &[u8],
    limits: &Limits,
    findings: &mut Vec<Finding>,
) -> ParseOutput {
    let found = nesting_depth(bytes);
    let output = ParseOutput {
        depth: Some(found),
        ..ParseOutput::default()
    };
    if found > limits.max_depth {
        findings.push(limit_exceeded(FindingDetail::NestingTooDeep {
            segment: None,
            limit: limits.max_depth,
            found,
        }));
        return output;
    }
    let json = match Json::parse(bytes) {
        Ok(json) => json,
        Err(e) => {
            findings.push(parse_error(FindingDetail::JsonInvalid {
                segment: None,
                line: e.line(),
                column: e.column(),
            }));
            return output;
        }
    };
    let syntax = match (
        json.get("payload"),
        json.get("signatures"),
        json.get("signature"),
    ) {
        (Some(_), Some(_), _) => Some(JwsJsonSyntax::General),
        (Some(_), None, Some(_)) => Some(JwsJsonSyntax::Flattened),
        _ => None,
    };
    findings.push(match syntax {
        Some(syntax) => Finding::error(
            Phase::Parse,
            Attribution::Vcrd,
            FindingDetail::JwsJsonSerialization { syntax },
        ),
        None => parse_error(FindingDetail::JsonNotJws),
    });
    output
}

/// Strict base64url: no padding, no characters outside the alphabet, and no
/// non-zero trailing bits (RFC 7515 §2).
fn decode(segment: &[u8], which: JwsSegment) -> Result<Vec<u8>, Finding> {
    URL_SAFE_NO_PAD.decode(segment).map_err(|e| {
        let problem = match e {
            base64::DecodeError::InvalidByte(..) => Base64urlProblem::InvalidSymbol,
            base64::DecodeError::InvalidLastSymbol { .. } => Base64urlProblem::NonzeroTrailingBits,
            base64::DecodeError::InvalidLength(_) => Base64urlProblem::InvalidLength,
            base64::DecodeError::InvalidPadding => Base64urlProblem::Padding,
        };
        parse_error(FindingDetail::Base64urlInvalid {
            segment: which,
            problem,
        })
    })
}

/// Decodes a segment and parses it as a JSON object, checking its depth first, and how
/// many values it has and how long their paths are before anything lists them
/// (ARCHITECTURE §4). Records the depth, and a finding for anything wrong. An object with
/// too many values or too long a path is still returned: [`Listing`] keeps what the
/// result shows of it small.
fn decode_object(
    segment: &[u8],
    which: JwsSegment,
    limits: &Limits,
    depth: &mut Option<usize>,
    findings: &mut Vec<Finding>,
) -> Option<Json> {
    let decoded = match decode(segment, which) {
        Ok(decoded) => decoded,
        Err(finding) => {
            findings.push(finding);
            return None;
        }
    };
    let found = nesting_depth(&decoded);
    *depth = Some(depth.map_or(found, |d| d.max(found)));
    if found > limits.max_depth {
        findings.push(limit_exceeded(FindingDetail::NestingTooDeep {
            segment: Some(which),
            limit: limits.max_depth,
            found,
        }));
        return None;
    }
    match Json::parse(&decoded) {
        Ok(json @ Json::Object(_)) => {
            let extent = json.extent();
            if extent.values > limits.max_values {
                findings.push(limit_exceeded(FindingDetail::TooManyValues {
                    segment: which,
                    limit: limits.max_values,
                    found: extent.values,
                }));
            }
            if extent.longest_path > limits.max_path_bytes {
                findings.push(limit_exceeded(FindingDetail::PathTooLong {
                    segment: which,
                    limit: limits.max_path_bytes,
                    found: extent.longest_path,
                }));
            }
            Some(json)
        }
        Ok(Json::Scalar(_) | Json::Array(_)) => {
            findings.push(parse_error(FindingDetail::JsonNotObject { segment: which }));
            None
        }
        Err(e) => {
            findings.push(parse_error(FindingDetail::JsonInvalid {
                segment: Some(which),
                line: e.line(),
                column: e.column(),
            }));
            None
        }
    }
}

fn string(json: Option<&Json>) -> Option<String> {
    json.and_then(Json::as_str).map(str::to_owned)
}

/// The payload's projection. Its proof is added by the caller, once the header and
/// signature have decoded too.
fn document(payload: &Json, limits: &Limits) -> Document {
    // A URL, or an object whose `id` is one (VCDM 2.0 §4.7).
    let issuer = match payload.get("issuer") {
        Some(object @ Json::Object(_)) => string(object.get("id")),
        other => string(other),
    };
    // As the values are listed: a payload with more has failed parse.
    let mut types = strings(payload.get("type"));
    types.truncate(limits.max_values);
    // VCDM 2.0's types for each. One with both is checked as a credential, which fails
    // on what it is not.
    let has = |t: &str| types.iter().any(|s| s == t);
    let kind = if has("VerifiablePresentation") && !has("VerifiableCredential") {
        DocumentKind::Presentation
    } else {
        DocumentKind::Credential
    };
    Document {
        kind,
        contexts: contexts(payload.get("@context")),
        types,
        issuer,
        valid_from: timestamp(payload.get("validFrom")),
        valid_until: timestamp(payload.get("validUntil")),
        leaves: flatten(payload, limits),
        proofs: Vec::new(),
    }
}

fn contexts(json: Option<&Json>) -> Vec<ContextEntry> {
    let entry = |item: &Json| match item {
        Json::Object(_) => ContextEntry::Object,
        other => other
            .as_str()
            .map_or(ContextEntry::Other, |s| ContextEntry::Url(s.to_owned())),
    };
    match json {
        None => Vec::new(),
        Some(Json::Array(items)) => items.iter().map(entry).collect(),
        Some(single) => vec![entry(single)],
    }
}

fn strings(json: Option<&Json>) -> Vec<String> {
    match json {
        Some(Json::Array(items)) => items.iter().filter_map(|i| string(Some(i))).collect(),
        other => string(other).into_iter().collect(),
    }
}

/// A validity bound, read as an XML Schema `dateTimeStamp` (VCDM 2.0 §4.9).
fn timestamp(json: Option<&Json>) -> Option<Timestamp> {
    let json = json?;
    Some(match json.as_str() {
        Some(lexical) => Timestamp {
            lexical: Some(lexical.to_owned()),
            parsed: vcdm::date_time_stamp(lexical),
        },
        None => Timestamp {
            lexical: None,
            parsed: Err(DateTimeProblem::NotString),
        },
    })
}

/// The payload members whose values are metadata, shown in full (REQUIREMENTS §8).
/// Everything else is a claim, masked by default, including every member vcrd does
/// not recognize. `id`, `jti` (JWT ID) and `sub` (Subject) are claims: each is unique
/// to the credential or its subject.
const METADATA: &[&str] = &[
    "@context",
    "type",
    "issuer",
    "name",
    "description",
    "validFrom",
    "validUntil",
    // Registered JWT claims (RFC 7519 §4.1): Issuer, Audience, Issued At, Not
    // Before, Expiration Time.
    "iss",
    "aud",
    "iat",
    "nbf",
    "exp",
];

fn classify(path: &Path<'_>) -> LeafClass {
    let mut names = path.names();
    match names.next() {
        Some(first) if METADATA.contains(&first) => LeafClass::Metadata,
        // The status entry's type, but not the rest of the entry (VCDM 2.0 §4.10).
        Some("credentialStatus") if names.next() == Some("type") && names.next().is_none() => {
            LeafClass::Metadata
        }
        _ => LeafClass::Claim,
    }
}

/// Every scalar in the payload, but for those [`Listing`] leaves out. An empty array or
/// object counts against the limit and is not listed (DEVELOPMENT-PLAN.md, milestone 4).
fn flatten(payload: &Json, limits: &Limits) -> Vec<Leaf> {
    let mut leaves = Vec::new();
    let mut listing = Listing::new(limits);
    payload.each_value(&mut Path::default(), &mut |path, value| {
        if listing.lists(path)
            && let Json::Scalar(value) = value
        {
            leaves.push(Leaf {
                path: path.text().to_owned(),
                class: classify(path),
                value: value.clone(),
            });
        }
        listing.left > 0
    });
    leaves
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaves(payload: &str) -> Vec<(String, LeafClass)> {
        let json = Json::parse(payload.as_bytes()).unwrap();
        let leaves = flatten(&json, &Limits::default());
        leaves.into_iter().map(|l| (l.path, l.class)).collect()
    }

    #[test]
    fn classifies_claims_and_metadata() {
        use LeafClass::{Claim, Metadata};
        let got = leaves(
            r#"{"@context": ["a"], "id": "urn:x", "issuer": {"id": "did:x", "name": "n"},
                "credentialSubject": {"id": "did:s", "degree": {"name": "BSc"}},
                "credentialStatus": [{"type": "T", "statusListIndex": "7"}],
                "sub": "did:s", "jti": "urn:x", "exp": 1, "unknown": true}"#,
        );
        let want = [
            ("@context[0]", Metadata),
            ("id", Claim),
            ("issuer.id", Metadata),
            ("issuer.name", Metadata),
            ("credentialSubject.id", Claim),
            ("credentialSubject.degree.name", Claim),
            ("credentialStatus[0].type", Metadata),
            ("credentialStatus[0].statusListIndex", Claim),
            ("sub", Claim),
            ("jti", Claim),
            ("exp", Metadata),
            ("unknown", Claim),
        ];
        let want: Vec<(String, LeafClass)> =
            want.into_iter().map(|(p, c)| (p.to_owned(), c)).collect();
        assert_eq!(got, want);
    }

    #[test]
    fn quotes_names_that_are_not_plain() {
        let got = leaves(r#"{"a.b": {"c\"d": 1}}"#);
        assert_eq!(got[0].0, r#"["a.b"]["c\"d"]"#);
    }

    use proptest::strategy::Strategy as _;

    /// The base64url alphabet (RFC 4648 §5).
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    proptest::proptest! {
        #[test]
        fn base64url_round_trips(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..64)) {
            let encoded = URL_SAFE_NO_PAD.encode(&bytes);
            proptest::prop_assert_eq!(decode(encoded.as_bytes(), JwsSegment::Payload).ok(), Some(bytes));
        }

        /// A byte outside the alphabet, anywhere, is rejected; `=` is one.
        #[test]
        fn rejects_a_byte_outside_the_alphabet(
            bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..64),
            at in proptest::prelude::any::<proptest::sample::Index>(),
            bad in proptest::prelude::any::<u8>().prop_filter("outside the alphabet", |b| !ALPHABET.contains(b)),
        ) {
            let mut encoded = URL_SAFE_NO_PAD.encode(&bytes).into_bytes();
            let at = at.index(encoded.len() + 1);
            encoded.insert(at, bad);
            proptest::prop_assert!(decode(&encoded, JwsSegment::Payload).is_err());
        }

        /// Padding is rejected: base64url in JWS has none (RFC 7515 §2).
        #[test]
        fn rejects_padding(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..64)) {
            proptest::prop_assume!(bytes.len() % 3 != 0);
            let padded = base64::engine::general_purpose::URL_SAFE.encode(&bytes);
            proptest::prop_assert!(padded.ends_with('='));
            proptest::prop_assert!(decode(padded.as_bytes(), JwsSegment::Payload).is_err());
        }

        /// When the input is not a multiple of three bytes, the last character carries
        /// bits the decoder discards (four or two of them). A canonical encoding has
        /// them zero; any other is rejected.
        #[test]
        fn rejects_non_zero_discarded_bits(
            bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 1..64),
            noise in 1u8..16,
        ) {
            proptest::prop_assume!(bytes.len() % 3 != 0);
            let discarded = if bytes.len() % 3 == 1 { 4 } else { 2 };
            let noise = noise & ((1 << discarded) - 1);
            proptest::prop_assume!(noise != 0);
            let mut encoded = URL_SAFE_NO_PAD.encode(&bytes).into_bytes();
            let last = encoded.last_mut().unwrap();
            let value = ALPHABET.iter().position(|a| a == last).unwrap() as u8;
            *last = ALPHABET[usize::from(value | noise)];
            proptest::prop_assert!(decode(&encoded, JwsSegment::Payload).is_err());
        }
    }

    /// Each decoding failure names its problem.
    #[test]
    fn names_each_decoding_problem() {
        let problem = |bytes: &[u8]| match decode(bytes, JwsSegment::Payload) {
            Err(Finding {
                detail: FindingDetail::Base64urlInvalid { problem, .. },
                ..
            }) => problem,
            other => panic!("{other:?}"),
        };
        // `t` is in the alphabet, but leaves the bits 01 after two whole bytes.
        assert_eq!(problem(b"not"), Base64urlProblem::NonzeroTrailingBits);
        assert_eq!(problem(b"a"), Base64urlProblem::InvalidLength);
        assert_eq!(problem(b"a+b"), Base64urlProblem::InvalidSymbol);
        assert_eq!(problem(b"YQ=="), Base64urlProblem::Padding);
    }

    #[test]
    fn rejects_padding_and_non_canonical_trailing_bits() {
        // "YQ" is the canonical encoding of "a"; "YR" differs only in bits the
        // decoder would discard.
        assert!(decode(b"YQ", JwsSegment::Payload).is_ok());
        assert!(decode(b"YQ==", JwsSegment::Payload).is_err());
        assert!(decode(b"YR", JwsSegment::Payload).is_err());
        assert!(decode(b"Y Q", JwsSegment::Payload).is_err());
    }
}
