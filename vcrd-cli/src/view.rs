//! The output schema, and the mapping from core's types into it (ARCHITECTURE §6).
//!
//! Core's types are not serializable. Each schema object here is filled by an
//! explicit function, so renaming something in core breaks this mapping's
//! compilation instead of silently changing what a consumer parses (REQUIREMENTS §9).

use std::collections::BTreeMap;

use serde::{Deserialize as _, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use vcrd_core::{
    Attribution, Base64urlProblem, BlockReason, Check, ClaimLocation, Context, CritProblem,
    DateField, DeclaredAlgorithm, DidKeyProblem, Document, DocumentKind, Finding, FindingDetail,
    IssuerKeyUnobtainable, IssuerProblem, JwkProblem, JwsJsonSyntax, JwsSegment, KeyRef, KeySecret,
    KeySetChecks, KeySetMemberProblem, KeySetSummary, KeySourceKind, KeyType, LanguageValueProblem,
    LeafClass, MemberExclusion, MemberRef, Missing, NotDeciding, NotEvaluatedReason, Occurrences,
    Origin, Phase, PhaseOutcome, ProofOutcome, PublicJwk, Refusal, Rendered, RenderedJson, Report,
    RevealLocation, Revealed, Severity, Treatment, Validity, ValueKind, WeakKeyCriterion, render,
};

use crate::args::MAX_UNSAFE;
use crate::settings::{Loaded, Source};

/// `0` until the schema is declared stable (REQUIREMENTS §9).
pub const SCHEMA_VERSION: u32 = 0;

/// The one JSON document an invocation prints.
#[derive(Debug, Serialize)]
pub struct Envelope {
    pub schema_version: u32,
    /// The earliest failed phase, or `passed`. Lossy; read `phases`.
    pub status: &'static str,
    pub exit_code: u8,
    /// Every claim path shown in cleartext (ARCHITECTURE §7).
    pub reveals: Vec<RevealView>,
    /// What vcrd also writes to standard error as a warning, repeated here for a
    /// reader of standard output alone.
    pub warnings: Vec<WarningView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorView>,
    /// What the sources gave, once the settings are known: absent when the command line
    /// or the configuration could not be used.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub configuration: Option<ConfigurationView>,
    #[serde(flatten)]
    pub result: ResultView,
}

impl Envelope {
    pub fn with_warnings(mut self, warnings: Vec<WarningView>) -> Self {
        self.warnings = warnings;
        self
    }

    /// The configuration, and in `reveals` each value of it shown in cleartext.
    pub fn with_configuration(mut self, loaded: &Loaded) -> Self {
        let configuration = configuration(loaded);
        let revealed = configuration.ignored.iter().filter(|i| i.value.is_some());
        self.reveals.extend(revealed.map(|ignored| RevealView {
            path: ignored.variable.clone(),
            location: "configuration.ignored",
            visibility: "revealed",
        }));
        self.configuration = Some(configuration);
        self
    }
}

/// A warning: code and message (docs/output.md).
#[derive(Clone, Debug, Serialize)]
pub struct WarningView {
    pub code: &'static str,
    pub message: String,
}

/// The warning `--unsafe` gives, at level 1 or 2 (REQUIREMENTS §8).
pub fn unsafe_warning(level: u8) -> WarningView {
    let shown = if level >= 2 {
        "claim values and cryptographic secrets, such as private keys,"
    } else {
        "claim values"
    };
    WarningView {
        code: "unsafe",
        message: format!(
            "--unsafe={level}: {shown} are printed in cleartext. Treat this output as sensitive."
        ),
    }
}

/// The configuration the sources gave: the file read, and each value the file, the
/// environment or a flag set, by key, with its source. A setting at its default is not
/// listed.
#[derive(Debug, Serialize)]
pub struct ConfigurationView {
    /// The file as `--config` or `VCRD_CONFIG` names it, or the default location's;
    /// absent when none was read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    // BTreeMap sorts by key, so the JSON, text table and plain lines always
    // come out in the same order.
    pub values: BTreeMap<String, ConfiguredView>,
    /// Each `VCRD_` variable that does not correspond to a setting, which vcrd ignored;
    /// absent when there is none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ignored: Vec<IgnoredView>,
}

/// A value, as JSON, and its source: `flag`, `environment` or `file`.
#[derive(Debug, Serialize)]
pub struct ConfiguredView {
    pub value: Value,
    pub source: &'static str,
}

/// A variable vcrd ignored. Its value may be another program's secret, so it is shown
/// only at `--unsafe=2`, with cryptographic secrets (DEVELOPMENT-PLAN.md, milestone 3,
/// decided 2026-12-30).
#[derive(Debug, Serialize)]
pub struct IgnoredView {
    pub variable: String,
    /// `masked`, or `revealed` at `--unsafe=2`.
    pub visibility: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

fn configuration(loaded: &Loaded) -> ConfigurationView {
    let values = loaded
        .sources()
        .map(|(key, value, source)| {
            let shown = Value::deserialize(value.clone())
                .unwrap_or_else(|_| Value::String(value.to_string()));
            let source = match source {
                Source::Flag => "flag",
                Source::Environment => "environment",
                Source::File => "file",
            };
            let configured = ConfiguredView {
                value: shown,
                source,
            };
            (key.to_owned(), configured)
        })
        .collect();
    // The level that shows cryptographic secrets, the highest.
    let reveal = loaded.settings.unsafe_level >= MAX_UNSAFE;
    let ignored = loaded
        .ignored
        .iter()
        .map(|(variable, value)| IgnoredView {
            variable: variable.clone(),
            visibility: if reveal { "revealed" } else { "masked" },
            value: reveal.then(|| value.clone()),
        })
        .collect();
    ConfigurationView {
        file: loaded.file_read().map(|path| path.display().to_string()),
        values,
        ignored,
    }
}

/// The warning for an opt-in the environment or the configuration file sets, beside the
/// warnings the opt-in gives itself. `origin` is `the environment` or the file's path.
pub fn standing_opt_in(flag: &str, origin: &str) -> WarningView {
    WarningView {
        code: "standing_opt_in",
        message: format!("{flag} is set by {origin}, not on the command line."),
    }
}

/// A caller error: code and message (ARCHITECTURE §6).
#[derive(Debug, Serialize)]
pub struct ErrorView {
    pub code: &'static str,
    pub message: String,
}

/// One result: the enclosing document's, or a contained credential's.
#[derive(Debug, Serialize)]
pub struct ResultView {
    pub input: InputView,
    /// The caller's key set, when verify read one; once for the run, so never in a
    /// contained result.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_set: Option<KeySetView>,
    pub phases: PhasesView,
    pub proofs: Vec<ProofView>,
    pub findings: Vec<FindingView>,
    pub not_evaluated: Vec<NotEvaluatedView>,
    pub contained: Vec<ResultView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<FormatView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential: Option<CredentialView>,
}

#[derive(Debug, Serialize)]
pub struct RevealView {
    pub path: String,
    /// The key the path is relative to: `credential.claims`, `format.header`, or
    /// `proofs`, for a caller-supplied symmetric key's secret.
    pub location: &'static str,
    /// As on the value itself: `revealed`. Milestone 3's hashed designation adds
    /// `hashed` (REQUIREMENTS §8).
    pub visibility: &'static str,
}

#[derive(Debug, Serialize)]
pub struct InputView {
    /// `file` or `stdin`; absent when the command line was not understood, so that no
    /// input was identified.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// The file's path as given on the command line, never made absolute.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub depth: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<&'static str>,
}

impl InputView {
    fn with_origin(origin: Option<&Origin>, bytes: usize) -> InputView {
        InputView {
            source: origin.map(|o| o.source.clone()),
            path: origin.and_then(|o| o.path.clone()),
            bytes,
            depth: None,
            format: None,
        }
    }
}

/// The caller's key set (DEVELOPMENT-PLAN.md, milestone 3, decided 2026-12-13).
#[derive(Debug, Serialize)]
pub struct KeySetView {
    /// As given on the command line, never made absolute.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub bytes: usize,
    /// Every JWK in its `keys`, those ignored or set aside as weak included.
    pub members: usize,
    /// `strict` or `lenient`, `--key-set-checks`.
    pub checks: &'static str,
}

impl From<&KeySetSummary> for KeySetView {
    fn from(summary: &KeySetSummary) -> Self {
        KeySetView {
            path: summary.origin.as_ref().and_then(|o| o.path.clone()),
            bytes: summary.bytes,
            members: summary.members,
            checks: match summary.checks {
                KeySetChecks::Strict => "strict",
                KeySetChecks::Lenient => "lenient",
            },
        }
    }
}

#[derive(Debug, Serialize)]
pub struct PhasesView {
    pub parse: PhaseView,
    pub inspect: PhaseView,
    pub verify: PhaseView,
}

#[derive(Debug, Serialize)]
pub struct PhaseView {
    pub outcome: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocked_by: Option<BlockedView>,
    /// The kinds of condition this phase found: each code once, in the order first
    /// found. The top-level `findings` list has each one's detail.
    pub findings: Vec<&'static str>,
}

/// Why a phase did not run. docs/output.md documents every key and value.
#[derive(Debug, Serialize)]
pub struct BlockedView {
    pub phase: &'static str,
    pub reason: &'static str,
    /// What an impossible phase lacks, when the blocking phase's name does not already
    /// say: `key_material`. A block by parse means only that parse failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub missing: Option<&'static str>,
    /// The key sources considered, when `missing` is `key_material`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub consulted: Option<Vec<&'static str>>,
}

#[derive(Debug, Serialize)]
pub struct ProofView {
    pub suite: &'static str,
    /// Absent when the proof declares none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<String>,
    pub outcome: &'static str,
    pub key_provenance: ProvenanceView,
    /// The clock against the proof's own times, such as a JWT's `nbf` and `exp`.
    /// Absent when verify did not run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub validity: Option<&'static str>,
}

#[derive(Debug, Serialize)]
pub struct ProvenanceView {
    /// The deciding proof key, as an index into `keys`; absent when no key decides.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deciding: Option<usize>,
    /// Each distinct key once; empty when verify did not run.
    pub keys: Vec<KeyView>,
}

/// One distinct key (ARCHITECTURE §8).
#[derive(Debug, Serialize)]
pub struct KeyView {
    /// The values of the open enumeration `source`, in the order of precedence.
    pub kinds: Vec<&'static str>,
    /// How the issuer key was derived from the issuer identifier, e.g. `did:key`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<&'static str>,
    /// Where the credential carries the embedded key, e.g. `header.jwk`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<&'static str>,
    /// The key set members holding it, for a caller-supplied key.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<MemberView>,
    /// The RFC 7638 thumbprint; absent for a key vcrd names but cannot decode, a
    /// symmetric key, and the caller-supplied key that stands in when none is found.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thumbprint: Option<String>,
    /// The JWK parameters the thumbprint covers, or a symmetric key's `kty`, with its `k`
    /// when that is shown.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwk: Option<Value>,
    /// A symmetric key's secret parameters left out of `jwk`, such as `k`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub masked: Vec<&'static str>,
    /// The proof's result with it as the proof key.
    pub proof: &'static str,
    /// Why it may not decide the outcome, when it may not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refused: Option<&'static str>,
}

/// A member of the caller's key set: its position in `keys`, and its `kid`.
#[derive(Debug, Serialize)]
pub struct MemberView {
    pub index: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
}

impl From<&MemberRef> for MemberView {
    fn from(member: &MemberRef) -> Self {
        MemberView {
            index: member.index,
            kid: member.kid.clone(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct FindingView {
    pub code: &'static str,
    pub phase: &'static str,
    pub attribution: &'static str,
    pub severity: &'static str,
    pub detail: Value,
}

#[derive(Debug, Serialize)]
pub struct NotEvaluatedView {
    pub what: &'static str,
    pub why: &'static str,
}

#[derive(Debug, Serialize)]
pub struct FormatView {
    pub id: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<&'static str>,
    /// The securing mechanism's header, such as the JOSE header: one entry per value,
    /// in input order, as for the claims; empty when there is none or it did not
    /// decode.
    pub header: Vec<LeafView>,
}

#[derive(Debug, Serialize)]
pub struct CredentialView {
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    pub types: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub validity: Option<&'static str>,
    /// Always shown (REQUIREMENTS §8).
    pub metadata: Vec<LeafView>,
    /// Masked unless revealed (REQUIREMENTS §8).
    pub claims: Vec<LeafView>,
}

/// One value, with whether it is sensitive and whether it is shown.
#[derive(Debug, Serialize)]
pub struct LeafView {
    pub path: String,
    #[serde(rename = "type")]
    pub kind: &'static str,
    /// `non_sensitive`: metadata, always shown; `masked`: a claim or secret, not shown;
    /// `revealed`: a claim or secret shown because `--unsafe` asked for it.
    pub visibility: &'static str,
    /// Absent where the value is masked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
}

/// A value's visibility, from its class and whether rendering showed it.
fn leaf_view(path: &str, class: LeafClass, kind: ValueKind, value: Option<&Revealed>) -> LeafView {
    LeafView {
        path: path.to_owned(),
        kind: kind.as_str(),
        visibility: match (class, value) {
            (LeafClass::Metadata, _) => "non_sensitive",
            (LeafClass::Claim | LeafClass::Secret, None) => "masked",
            (LeafClass::Claim | LeafClass::Secret, Some(_)) => "revealed",
        },
        value: value.map(revealed),
    }
}

/// The envelope for a report. `size` is the input file's size, when the frontend
/// knows it; it may exceed what core was given (ARCHITECTURE §4).
pub fn envelope(report: &Report, ctx: &Context, size: Option<u64>) -> Envelope {
    let (exit_code, status) = crate::exit::exit_code(report);
    let rendered = report.parse.output().map(|parsed| render(parsed, ctx));
    let mut reveals = rendered.as_ref().map_or_else(Vec::new, |r| {
        r.reveals
            .iter()
            .map(|r| RevealView {
                path: r.path.clone(),
                location: match r.location {
                    RevealLocation::Leaves => "credential.claims",
                    RevealLocation::Header => "format.header",
                },
                visibility: match r.treatment {
                    Treatment::Shown => "revealed",
                },
            })
            .collect()
    });
    // A caller-supplied symmetric key's secret, shown at `--unsafe=2`.
    let proofs = report
        .verify
        .output()
        .map_or(&[][..], |v| v.proofs.as_slice());
    for (p, proof) in proofs.iter().enumerate() {
        for (k, key) in proof.key_provenance.keys.iter().enumerate() {
            if let Some(KeySecret {
                parameter,
                value: Some(_),
            }) = &key.secret
            {
                reveals.push(RevealView {
                    path: key_secret_path(p, k, parameter),
                    location: "proofs",
                    visibility: "revealed",
                });
            }
        }
    }
    Envelope {
        schema_version: SCHEMA_VERSION,
        status,
        exit_code,
        reveals,
        warnings: Vec::new(),
        error: None,
        configuration: None,
        result: result(report, rendered.as_ref(), size),
    }
}

/// The envelope for a caller error: no phase ran (ARCHITECTURE §4, `vcrd-cli`). `input`
/// is the input the command line named, when it was understood.
pub fn caller_error(code: &'static str, message: String, input: Option<&Origin>) -> Envelope {
    let not_run = || PhaseView {
        outcome: "not_reached",
        blocked_by: None,
        findings: Vec::new(),
    };
    Envelope {
        schema_version: SCHEMA_VERSION,
        status: "caller_error",
        exit_code: crate::exit::CALLER_ERROR,
        reveals: Vec::new(),
        warnings: Vec::new(),
        error: Some(ErrorView { code, message }),
        configuration: None,
        result: ResultView {
            input: InputView::with_origin(input, 0),
            key_set: None,
            phases: PhasesView {
                parse: not_run(),
                inspect: not_run(),
                verify: not_run(),
            },
            proofs: Vec::new(),
            findings: Vec::new(),
            not_evaluated: Vec::new(),
            contained: Vec::new(),
            format: None,
            credential: None,
        },
    }
}

fn result(report: &Report, rendered: Option<&Rendered>, size: Option<u64>) -> ResultView {
    let validity = report.inspect.output().map(|i| i.validity);
    let document = report.parse.output().and_then(|p| p.document.as_ref());
    ResultView {
        input: InputView {
            depth: report.input.depth,
            format: report.input.format.map(|f| f.0),
            ..InputView::with_origin(report.input.origin.as_ref(), report.input.bytes)
        },
        key_set: report.key_set.as_ref().map(KeySetView::from),
        phases: PhasesView {
            parse: phase(&report.parse),
            inspect: phase(&report.inspect),
            verify: phase(&report.verify),
        },
        proofs: proofs(report),
        findings: report.findings().map(|f| finding(f, size)).collect(),
        not_evaluated: report
            .not_evaluated
            .iter()
            .map(|n| NotEvaluatedView {
                what: check(n.what),
                why: reason(n.why),
            })
            .collect(),
        // A contained credential's claims are rendered with its own result, once
        // presentations exist (DEVELOPMENT-PLAN.md, milestone 4).
        contained: report
            .contained
            .iter()
            .map(|c| result(c, None, None))
            .collect(),
        format: format(report, rendered),
        credential: document
            .zip(rendered)
            .map(|(document, rendered)| credential(document, rendered, validity)),
    }
}

fn phase<T>(outcome: &PhaseOutcome<T>) -> PhaseView {
    let mut codes: Vec<&'static str> = Vec::new();
    for finding in outcome.findings() {
        if !codes.contains(&finding.code) {
            codes.push(finding.code);
        }
    }
    match outcome {
        PhaseOutcome::NotRequested => PhaseView {
            outcome: "not_requested",
            blocked_by: None,
            findings: codes,
        },
        PhaseOutcome::NotReached(blocked) => {
            let (reason, missing, consulted) = match &blocked.reason {
                BlockReason::Impossible {
                    missing: Missing::Document,
                } => ("impossible", None, None),
                BlockReason::Impossible {
                    missing: Missing::KeyMaterial { consulted },
                } => (
                    "impossible",
                    Some("key_material"),
                    Some(consulted.iter().map(|k| key_source_kind(*k)).collect()),
                ),
                BlockReason::Dangerous => ("dangerous", None, None),
            };
            PhaseView {
                outcome: "not_reached",
                blocked_by: Some(BlockedView {
                    phase: phase_name(blocked.by),
                    reason,
                    missing,
                    consulted,
                }),
                findings: codes,
            }
        }
        PhaseOutcome::Failed { .. } => PhaseView {
            outcome: "failed",
            blocked_by: None,
            findings: codes,
        },
        PhaseOutcome::Passed { .. } => PhaseView {
            outcome: "passed",
            blocked_by: None,
            findings: codes,
        },
    }
}

pub fn phase_name(phase: Phase) -> &'static str {
    match phase {
        Phase::Parse => "parse",
        Phase::Inspect => "inspect",
        Phase::Verify => "verify",
    }
}

/// Verified proofs when verify ran; otherwise the proofs parse found, not attempted.
fn proofs(report: &Report) -> Vec<ProofView> {
    if let Some(verified) = report.verify.output() {
        return verified
            .proofs
            .iter()
            .map(|p| ProofView {
                suite: p.suite.0,
                algorithm: p.algorithm.clone(),
                outcome: proof_outcome(&p.outcome),
                key_provenance: ProvenanceView {
                    deciding: p.key_provenance.deciding,
                    keys: p
                        .key_provenance
                        .keys
                        .iter()
                        .map(|k| KeyView {
                            kinds: k.kinds.iter().map(|kind| kind.as_str()).collect(),
                            method: k.method,
                            location: k.location,
                            members: k.members.iter().map(MemberView::from).collect(),
                            thumbprint: k.thumbprint.clone(),
                            jwk: k.jwk.as_ref().map(|j| jwk(j, k.secret.as_ref())),
                            masked: k
                                .secret
                                .iter()
                                .filter(|s| s.value.is_none())
                                .map(|s| s.parameter)
                                .collect(),
                            proof: proof_outcome(&k.proof),
                            refused: k.refused.map(refusal_name),
                        })
                        .collect(),
                },
                validity: Some(validity_name(p.validity)),
            })
            .collect();
    }
    let descriptors = report.parse.output().and_then(|p| p.document.as_ref());
    descriptors.map_or_else(Vec::new, |d| {
        d.proofs
            .iter()
            .map(|p| ProofView {
                suite: p.suite.0,
                algorithm: p
                    .algorithm
                    .as_ref()
                    .and_then(DeclaredAlgorithm::name)
                    .map(str::to_owned),
                outcome: "not_attempted",
                key_provenance: ProvenanceView {
                    deciding: None,
                    keys: Vec::new(),
                },
                validity: None,
            })
            .collect()
    })
}

/// A proof's result with one proof key (ARCHITECTURE §8).
fn proof_outcome(outcome: &ProofOutcome) -> &'static str {
    match outcome {
        ProofOutcome::Correct { .. } => "correct",
        ProofOutcome::Incorrect => "incorrect",
        ProofOutcome::NotAttempted => "not_attempted",
    }
}

fn finding(f: &Finding, size: Option<u64>) -> FindingView {
    FindingView {
        code: f.code,
        phase: phase_name(f.phase),
        attribution: match f.attribution {
            Attribution::Input => "input",
            Attribution::Policy => "policy",
            Attribution::Vcrd => "vcrd",
            Attribution::Environment => "environment",
        },
        severity: match f.severity {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Error => "error",
        },
        detail: omit_absent(match &f.occurrences {
            None => detail(&f.detail, size),
            Some(occurrences) => repeated(&detail(&f.detail, size), occurrences, size),
        }),
    }
}

/// The detail of a condition that can occur many times: how many times it did, and the
/// first occurrences, each without the `type` they share (DEVELOPMENT-PLAN.md, milestone
/// 3, decided 2026-12-26). The same whether there is one occurrence or many.
fn repeated(first: &Value, occurrences: &Occurrences, size: Option<u64>) -> Value {
    let examples: Vec<Value> = occurrences
        .examples
        .iter()
        .map(|example| {
            let mut example = detail(example, size);
            if let Some(members) = example.as_object_mut() {
                members.remove("type");
            }
            example
        })
        .collect();
    json!({
        "type": first.get("type"),
        "total": occurrences.total,
        "examples": examples,
    })
}

/// A detail without the members that have no value: `detail` writes an absent `Option`
/// as `null`, and the output omits it (DEVELOPMENT-PLAN.md, milestone 3, decided
/// 2026-12-13). Every `null` in a detail is such an absence, never a credential's own
/// `null`: no `FindingDetail` holds a value of the credential's.
fn omit_absent(value: Value) -> Value {
    match value {
        Value::Object(members) => Value::Object(
            members
                .into_iter()
                .filter(|(_, member)| !member.is_null())
                .map(|(name, member)| (name, omit_absent(member)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.into_iter().map(omit_absent).collect()),
        other => other,
    }
}

/// One arm per variant, tagged by `type` (ARCHITECTURE §6). An absent `segment` means
/// the input as a whole.
fn detail(detail: &FindingDetail, size: Option<u64>) -> Value {
    match detail {
        // `read` is what core was given; `size` is the file's size, absent when the
        // input is not a file, which means more than `limit`.
        FindingDetail::InputTooLarge { limit, found } => json!({
            "type": "input_too_large",
            "limit": limit,
            "read": found,
            "size": size,
        }),
        FindingDetail::NestingTooDeep {
            segment,
            limit,
            found,
        } => json!({
            "type": "nesting_too_deep",
            "segment": segment.map(jws_segment),
            "limit": limit,
            "found": found,
        }),
        FindingDetail::TooManyValues {
            segment,
            limit,
            found,
        } => json!({
            "type": "too_many_values",
            "segment": jws_segment(*segment),
            "limit": limit,
            "found": found,
        }),
        FindingDetail::PathTooLong {
            segment,
            limit,
            found,
        } => json!({
            "type": "path_too_long",
            "segment": jws_segment(*segment),
            "limit": limit,
            "found": found,
        }),
        FindingDetail::TrailingWhitespace { bytes } => {
            json!({"type": "trailing_whitespace", "bytes": bytes})
        }
        FindingDetail::JwsJsonSerialization { syntax } => json!({
            "type": "jws_json_serialization",
            "syntax": match syntax {
                JwsJsonSyntax::General => "general",
                JwsJsonSyntax::Flattened => "flattened",
            },
        }),
        FindingDetail::JsonNotJws => json!({"type": "json_not_jws"}),
        FindingDetail::DataIntegrityUnsupported => json!({"type": "data_integrity_unsupported"}),
        FindingDetail::NotSecured => json!({"type": "not_secured"}),
        FindingDetail::NoFormatMatched { registered } => json!({
            "type": "no_format_matched",
            "registered": registered.iter().map(|f| f.0).collect::<Vec<_>>(),
        }),
        FindingDetail::NotCompactJws { segments } => {
            json!({"type": "not_compact_jws", "segments": segments})
        }
        FindingDetail::Base64urlInvalid { segment, problem } => json!({
            "type": "base64url_invalid",
            "segment": jws_segment(*segment),
            "problem": match problem {
                Base64urlProblem::InvalidSymbol => "invalid_symbol",
                Base64urlProblem::NonzeroTrailingBits => "nonzero_trailing_bits",
                Base64urlProblem::InvalidLength => "invalid_length",
                Base64urlProblem::Padding => "padding",
            },
        }),
        FindingDetail::JsonInvalid {
            segment,
            line,
            column,
        } => json!({
            "type": "json_invalid",
            "segment": segment.map(jws_segment),
            "line": line,
            "column": column,
        }),
        FindingDetail::JsonNotObject { segment } => {
            json!({"type": "json_not_object", "segment": jws_segment(*segment)})
        }
        FindingDetail::DuplicateName {
            segment,
            path,
            count,
        } => json!({
            "type": "duplicate_name",
            "segment": segment.map(jws_segment),
            "path": path,
            "count": count,
        }),
        FindingDetail::CritInvalid { problem } => {
            json!({"type": "crit_invalid", "problem": crit_problem(problem)})
        }
        FindingDetail::HeaderMemberType {
            member,
            expected,
            found,
        } => json!({
            "type": "header_member_type",
            "member": member,
            "expected": expected,
            "found": found,
        }),
        FindingDetail::JwkInvalid { problem } => {
            json!({"type": "jwk_invalid", "problem": jwk_problem(problem)})
        }
        FindingDetail::JwkKtyUnsupported { kty } => {
            json!({"type": "jwk_kty_unsupported", "kty": kty})
        }
        FindingDetail::JwkPrivateKey { members } => {
            json!({"type": "jwk_private_key", "members": members})
        }
        FindingDetail::NumericDateInvalid { claim } => {
            json!({"type": "numeric_date_invalid", "claim": claim})
        }
        FindingDetail::ContextMissing => json!({"type": "context_missing"}),
        FindingDetail::ContextFirstInvalid { found } => {
            json!({"type": "context_first_invalid", "found": found})
        }
        FindingDetail::ContextEntryInvalid { path } => {
            json!({"type": "context_entry_invalid", "path": path})
        }
        FindingDetail::TypeMissing { path } => json!({"type": "type_missing", "path": path}),
        FindingDetail::TypeNotString { path } => {
            json!({"type": "type_not_string", "path": path})
        }
        FindingDetail::TypeLacksVerifiableCredential => {
            json!({"type": "type_lacks_verifiable_credential"})
        }
        FindingDetail::IssuerMissing => json!({"type": "issuer_missing"}),
        FindingDetail::IssuerInvalid { problem } => json!({
            "type": "issuer_invalid",
            "problem": match problem {
                IssuerProblem::WrongType => json!("wrong_type"),
                IssuerProblem::NoId => json!("no_id"),
                IssuerProblem::NotUrl { error } => json!({"not_url": error}),
            },
        }),
        FindingDetail::CredentialSubjectMissing => json!({"type": "credential_subject_missing"}),
        FindingDetail::CredentialSubjectInvalid { path } => {
            json!({"type": "credential_subject_invalid", "path": path})
        }
        FindingDetail::CredentialSubjectEmpty { path } => {
            json!({"type": "credential_subject_empty", "path": path})
        }
        FindingDetail::CredentialSubjectNoClaims { path } => {
            json!({"type": "credential_subject_no_claims", "path": path})
        }
        FindingDetail::UrlInvalid { path, error } => {
            json!({"type": "url_invalid", "path": path, "error": error})
        }
        FindingDetail::UrlNonconforming { path, violations } => json!({
            "type": "url_nonconforming",
            "path": path,
            "violations": violations,
        }),
        FindingDetail::IdMissing { path } => json!({"type": "id_missing", "path": path}),
        FindingDetail::LanguageValueInvalid { path, problem } => json!({
            "type": "language_value_invalid",
            "path": path,
            "problem": match problem {
                LanguageValueProblem::WrongType => json!("wrong_type"),
                LanguageValueProblem::ValueMissing => json!("value_missing"),
                LanguageValueProblem::OtherMember { name } => json!({"other_member": name}),
            },
        }),
        FindingDetail::DateTimeInvalid {
            field,
            valid_rfc3339,
        } => json!({
            "type": "date_time_invalid",
            "field": date_field(*field),
            "valid_rfc3339": valid_rfc3339,
        }),
        FindingDetail::DateTimeUnrepresentable { field } => {
            json!({"type": "date_time_unrepresentable", "field": date_field(*field)})
        }
        FindingDetail::ValidUntilBeforeValidFrom {
            valid_from,
            valid_until,
        } => json!({
            "type": "valid_until_before_valid_from",
            "valid_from": rfc3339(*valid_from),
            "valid_until": rfc3339(*valid_until),
        }),
        FindingDetail::TypUnexpected { found, expected } => {
            json!({"type": "typ_unexpected", "found": found, "expected": expected})
        }
        FindingDetail::CtyUnexpected { found, expected } => {
            json!({"type": "cty_unexpected", "found": found, "expected": expected})
        }
        FindingDetail::VcdmV1JwtEncoding { claim } => {
            json!({"type": "vcdm_1_1_jwt_encoding", "claim": claim})
        }
        FindingDetail::PresentationUnsupported => json!({"type": "presentation_unsupported"}),
        FindingDetail::JwtClaimForbidden { claim } => {
            json!({"type": "jwt_claim_forbidden", "claim": claim})
        }
        FindingDetail::IssMismatch {
            location,
            iss,
            issuer,
        } => json!({
            "type": "iss_mismatch",
            "location": claim_location(*location),
            "iss": iss,
            "issuer": issuer,
        }),
        FindingDetail::JwtClaimConflict { claim, property } => {
            json!({"type": "jwt_claim_conflict", "claim": claim, "property": property})
        }
        FindingDetail::JwtClaimType {
            location,
            claim,
            expected,
            found,
        } => json!({
            "type": "jwt_claim_type",
            "location": claim_location(*location),
            "claim": claim,
            "expected": expected,
            "found": found,
        }),
        FindingDetail::ReplicatedClaimMismatch { claim } => {
            json!({"type": "replicated_claim_mismatch", "claim": claim})
        }
        FindingDetail::KidMissing => json!({"type": "kid_missing"}),
        FindingDetail::KidNotAbsolute { kid } => {
            json!({"type": "kid_not_absolute", "kid": kid})
        }
        FindingDetail::KidForeign {
            kid,
            issuer,
            expected,
        } => json!({
            "type": "kid_foreign",
            "kid": kid,
            "issuer": issuer,
            "expected": expected,
        }),
        FindingDetail::KidWithoutThumbprint { kid } => {
            json!({"type": "kid_without_thumbprint", "kid": kid})
        }
        FindingDetail::Expired {
            valid_until,
            now,
            skew_seconds,
        } => json!({
            "type": "expired",
            "valid_until": rfc3339(*valid_until),
            "now": rfc3339(*now),
            "skew_seconds": skew_seconds,
        }),
        FindingDetail::NotYetValid {
            valid_from,
            now,
            skew_seconds,
        } => json!({
            "type": "not_yet_valid",
            "valid_from": rfc3339(*valid_from),
            "now": rfc3339(*now),
            "skew_seconds": skew_seconds,
        }),
        FindingDetail::NoProof => json!({"type": "no_proof"}),
        FindingDetail::SuiteUnavailable { suite } => {
            json!({"type": "suite_unavailable", "suite": suite.0})
        }
        FindingDetail::AlgorithmMissing => json!({"type": "algorithm_missing"}),
        FindingDetail::AlgorithmInvalid { found } => {
            json!({"type": "algorithm_invalid", "found": found})
        }
        FindingDetail::AlgorithmNone => json!({"type": "algorithm_none"}),
        FindingDetail::AlgorithmDeprecated {
            declared,
            replacement,
        } => json!({
            "type": "algorithm_deprecated",
            "declared": declared,
            "replacement": replacement,
        }),
        FindingDetail::KeyTypeMismatch {
            algorithm,
            key_type,
            expected,
        } => json!({
            "type": "key_type_mismatch",
            "algorithm": algorithm,
            "key_type": key_type_view(key_type),
            "expected": expected.iter().map(key_type_view).collect::<Vec<_>>(),
        }),
        FindingDetail::AlgorithmUnsupported {
            declared,
            supported,
        } => json!({
            "type": "algorithm_unsupported",
            "declared": declared,
            "supported": supported,
        }),
        FindingDetail::AlgorithmNotAllowed { declared, allowed } => json!({
            "type": "algorithm_not_allowed",
            "declared": declared,
            "allowed": allowed,
        }),
        FindingDetail::SignatureLength {
            algorithm,
            expected,
            found,
        } => json!({
            "type": "signature_length",
            "algorithm": algorithm,
            "expected": expected,
            "found": found,
        }),
        FindingDetail::SignatureInvalid { algorithm } => {
            json!({"type": "signature_invalid", "algorithm": algorithm})
        }
        FindingDetail::SignatureSmallOrder { algorithm } => {
            json!({"type": "signature_small_order", "algorithm": algorithm})
        }
        FindingDetail::SignatureScalarOutOfRange { algorithm } => {
            json!({"type": "signature_scalar_out_of_range", "algorithm": algorithm})
        }
        FindingDetail::CritUnsupported {
            extensions,
            supported,
        } => json!({
            "type": "crit_unsupported",
            "extensions": extensions,
            "supported": supported,
        }),
        FindingDetail::ProofExpired {
            claim,
            value,
            value_date_time,
            now,
            skew_seconds,
        } => proof_time(
            "proof_expired",
            claim,
            value,
            *value_date_time,
            *now,
            *skew_seconds,
        ),
        FindingDetail::ProofNotYetValid {
            claim,
            value,
            value_date_time,
            now,
            skew_seconds,
        } => proof_time(
            "proof_not_yet_valid",
            claim,
            value,
            *value_date_time,
            *now,
            *skew_seconds,
        ),
        FindingDetail::ProofIssuedInFuture {
            claim,
            value,
            value_date_time,
            now,
            skew_seconds,
        } => proof_time(
            "proof_issued_in_future",
            claim,
            value,
            *value_date_time,
            *now,
            *skew_seconds,
        ),
        FindingDetail::NoKeyMaterial { consulted } => json!({
            "type": "no_key_material",
            "consulted": consulted.iter().map(|k| key_source_kind(*k)).collect::<Vec<_>>(),
        }),
        FindingDetail::IssuerMethodUnsupported { method } => {
            json!({"type": "issuer_method_unsupported", "method": method})
        }
        FindingDetail::IssuerKeyNotObtained {
            issuer,
            method,
            reason,
        } => json!({
            "type": "issuer_key_not_obtained",
            "issuer": issuer,
            "method": method,
            "reason": match reason {
                IssuerKeyUnobtainable::MethodUnsupported => "method_unsupported",
            },
        }),
        FindingDetail::DidKeyUndecodable { problem } => {
            json!({"type": "did_key_undecodable", "problem": did_key_problem(*problem)})
        }
        FindingDetail::DidKeyCodecUnsupported { codec, name } => json!({
            "type": "did_key_codec_unsupported",
            "codec": format!("0x{codec:x}"),
            "name": name,
        }),
        FindingDetail::DidKeyNotForSigning { codec, name } => json!({
            "type": "did_key_not_for_signing",
            "codec": format!("0x{codec:x}"),
            "name": name,
        }),
        FindingDetail::WeakKey { key, criterion } => json!({
            "type": "weak_key",
            "key": key_ref(key),
            "criterion": weak_key_criterion(*criterion),
        }),
        FindingDetail::KeyTooLarge { key, bits, limit } => json!({
            "type": "key_too_large",
            "key": key_ref(key),
            "bits": bits,
            "limit": limit,
        }),
        FindingDetail::KeyTooShort {
            algorithm,
            bits,
            minimum,
        } => json!({
            "type": "key_too_short",
            "algorithm": algorithm,
            "bits": bits,
            "minimum": minimum,
        }),
        FindingDetail::SymmetricProof { algorithm, key } => json!({
            "type": "symmetric_proof",
            "algorithm": algorithm,
            "key": key_ref(key),
        }),
        FindingDetail::EmbeddedKeyRefused { location } => {
            json!({"type": "embedded_key_refused", "location": location})
        }
        FindingDetail::EmbeddedKeysDiffer { keys } => json!({
            "type": "embedded_keys_differ",
            "keys": keys.iter().map(key_ref).collect::<Vec<_>>(),
        }),
        FindingDetail::EmbeddedKeyMismatch { embedded_key, key } => json!({
            "type": "embedded_key_mismatch",
            "embedded_key": key_ref(embedded_key),
            "key": key_ref(key),
        }),
        FindingDetail::EmbeddedKeyProofCorrect { embedded_key, key } => json!({
            "type": "embedded_key_proof_correct",
            "embedded_key": key_ref(embedded_key),
            "key": key_ref(key),
        }),
        FindingDetail::NonDecidingKeyProofCorrect { key, why } => json!({
            "type": "non_deciding_key_proof_correct",
            "key": key_ref(key),
            "why": match why {
                NotDeciding::Refused(refusal) => refusal_name(*refusal),
                NotDeciding::AnotherKeyDecides => "another_key_decides",
            },
        }),
        FindingDetail::KeySetMemberIgnored {
            index,
            kid,
            problem,
        } => key_set_member(
            "key_set_member_ignored",
            *index,
            kid.as_deref(),
            "problem",
            key_set_member_problem(problem),
        ),
        FindingDetail::KeySetPrivateKey {
            index,
            kid,
            parameters,
        } => key_set_member(
            "key_set_private_key",
            *index,
            kid.as_deref(),
            "parameters",
            json!(parameters),
        ),
        FindingDetail::KeySetKidRepeated {
            kid,
            kty,
            crv,
            members,
        } => json!({
            "type": "key_set_kid_repeated",
            "kid": kid,
            "kty": kty,
            "crv": crv,
            "members": members,
        }),
        FindingDetail::KeySetWeakKey {
            index,
            kid,
            criterion,
        } => json!({
            "type": "key_set_weak_key",
            "index": index,
            "kid": kid,
            "criterion": weak_key_criterion(*criterion),
        }),
        FindingDetail::KeySetKeyRepeated {
            thumbprint,
            members,
            algorithms,
        } => json!({
            "type": "key_set_key_repeated",
            "thumbprint": thumbprint,
            "members": members.iter().map(MemberView::from).collect::<Vec<_>>(),
            "algorithms": algorithms,
        }),
        FindingDetail::KeySetKidNotHeaderKid {
            key,
            member,
            header_kid,
        } => json!({
            "type": "key_set_kid_not_header_kid",
            "key": key_ref(key),
            "member": MemberView::from(&**member),
            "header_kid": header_kid,
        }),
        FindingDetail::CallerKeyNotFound { kid } => {
            json!({"type": "caller_key_not_found", "kid": kid})
        }
        FindingDetail::CallerKeyExcluded {
            key,
            member,
            exclusion,
            algorithm,
        } => {
            let (parameter, value) = match exclusion {
                MemberExclusion::Alg { alg } => ("alg", json!(alg)),
                MemberExclusion::Use { value } => ("use", json!(value)),
                MemberExclusion::KeyOps { ops } => ("key_ops", json!(ops)),
            };
            json!({
                "type": "caller_key_excluded",
                "key": key_ref(key),
                "member": MemberView::from(&**member),
                "parameter": parameter,
                "value": value,
                "algorithm": algorithm,
            })
        }
        FindingDetail::CallerKeyTypeUnsupported { key, kty, crv } => json!({
            "type": "caller_key_type_unsupported",
            "key": key_ref(key),
            "kty": kty,
            "crv": crv,
        }),
        FindingDetail::CallerKeyAlgAlias {
            key,
            member,
            alg,
            declared,
        } => json!({
            "type": "caller_key_alg_alias",
            "key": key_ref(key),
            "member": MemberView::from(&**member),
            "alg": alg,
            "declared": declared,
        }),
        FindingDetail::CallerKeyNotIssuerKey {
            caller_key,
            issuer_key,
        } => json!({
            "type": "caller_key_not_issuer_key",
            "caller_key": key_ref(caller_key),
            "issuer_key": key_ref(issuer_key),
        }),
        FindingDetail::IssuerKeyOverridden { issuer_key, proof } => json!({
            "type": "issuer_key_overridden",
            "issuer_key": key_ref(issuer_key),
            "proof": proof_outcome(proof),
        }),
        FindingDetail::DifferentKeysCorrect { keys } => json!({
            "type": "different_keys_correct",
            "keys": keys.iter().map(key_ref).collect::<Vec<_>>(),
        }),
    }
}

/// A finding about one member of the caller's key set: its position in `keys`, its
/// `kid` when it has one, and one more JSON member of the detail.
fn key_set_member(kind: &str, index: usize, kid: Option<&str>, name: &str, value: Value) -> Value {
    let mut detail = serde_json::Map::new();
    detail.insert("type".to_owned(), json!(kind));
    detail.insert("index".to_owned(), json!(index));
    if let Some(kid) = kid {
        detail.insert("kid".to_owned(), json!(kid));
    }
    detail.insert(name.to_owned(), value);
    Value::Object(detail)
}

fn key_set_member_problem(problem: &KeySetMemberProblem) -> Value {
    match problem {
        KeySetMemberProblem::NotObject => json!("not_object"),
        KeySetMemberProblem::ParameterRepeated { parameter } => {
            json!({"parameter_repeated": parameter})
        }
        KeySetMemberProblem::KtyMissing => json!("kty_missing"),
        KeySetMemberProblem::KtyUnknown { kty } => json!({"kty_unknown": kty}),
        KeySetMemberProblem::ParameterMissing { parameter } => {
            json!({"parameter_missing": parameter})
        }
        KeySetMemberProblem::ParameterInvalid { parameter } => {
            json!({"parameter_invalid": parameter})
        }
        KeySetMemberProblem::KeyInvalid => json!("key_invalid"),
        KeySetMemberProblem::ModulusTooLarge { bits, limit } => {
            json!({"modulus_too_large": {"bits": bits, "limit": limit}})
        }
    }
}

/// Why a key may not decide the outcome (ARCHITECTURE §8, "Refused").
fn refusal_name(refusal: Refusal) -> &'static str {
    match refusal {
        Refusal::WeakKey => "weak_key",
        Refusal::TooLarge => "too_large",
        Refusal::NotForSigning => "not_for_signing",
        Refusal::TypeUnsupported => "type_unsupported",
        Refusal::EmbeddedKeyAlone => "embedded_key_alone",
        Refusal::EmbeddedKeysDiffer => "embedded_keys_differ",
        Refusal::CallerKeyNotFound => "not_found",
        Refusal::ExcludedByMember => "excluded_by_member",
        Refusal::KidNotHeaderKid => "kid_not_header_kid",
        Refusal::AlgAlias => "alg_alias",
    }
}

/// A weak-key criterion of ARCHITECTURE §8's table: its name, and with a measure, the
/// key's and the criterion's.
fn weak_key_criterion(criterion: WeakKeyCriterion) -> Value {
    match criterion {
        WeakKeyCriterion::SmallOrder => json!("small_order"),
        WeakKeyCriterion::ModulusTooShort { bits, minimum } => {
            json!({"modulus_too_short": {"bits": bits, "minimum": minimum}})
        }
    }
}

/// A key type as a JWK names it: `kty`, and `crv` where it has one.
fn key_type_view(key_type: &KeyType<'_>) -> Value {
    json!({"kty": key_type.kty, "crv": key_type.crv})
}

/// A key as a finding names it, as `key_provenance` does: its kinds, where each came
/// from, and its thumbprint, each present only when it applies.
fn key_ref(key: &KeyRef) -> Value {
    let kinds: Vec<&str> = key.kinds.iter().map(|k| k.as_str()).collect();
    let mut members = serde_json::Map::new();
    members.insert("kinds".to_owned(), json!(kinds));
    if let Some(method) = key.method {
        members.insert("method".to_owned(), json!(method));
    }
    if let Some(location) = key.location {
        members.insert("location".to_owned(), json!(location));
    }
    if !key.members.is_empty() {
        let refs: Vec<MemberView> = key.members.iter().map(MemberView::from).collect();
        members.insert("members".to_owned(), json!(refs));
    }
    if let Some(thumbprint) = &key.thumbprint {
        members.insert("thumbprint".to_owned(), json!(thumbprint));
    }
    Value::Object(members)
}

/// A key's JWK parameters as a JSON object, with a symmetric key's secret when it is
/// shown.
fn jwk(jwk: &PublicJwk, secret: Option<&KeySecret>) -> Value {
    let mut parameters: serde_json::Map<String, Value> = jwk
        .members
        .iter()
        .map(|(name, value)| ((*name).to_owned(), Value::String(value.clone())))
        .collect();
    if let Some(KeySecret {
        parameter,
        value: Some(value),
    }) = secret
    {
        parameters.insert((*parameter).to_owned(), revealed(value));
    }
    Value::Object(parameters)
}

/// Where a key's shown secret is, relative to `proofs`, for `reveals`.
fn key_secret_path(proof: usize, key: usize, parameter: &str) -> String {
    format!("[{proof}].key_provenance.keys[{key}].jwk.{parameter}")
}

/// A proof's time and the clock it was compared with. `value` is the JSON number as
/// written; `value_date_time` is the same instant in RFC 3339, absent when it is
/// outside the years -9999 to 9999.
fn proof_time(
    kind: &str,
    claim: &str,
    value: &str,
    value_date_time: Option<OffsetDateTime>,
    now: OffsetDateTime,
    skew_seconds: u64,
) -> Value {
    json!({
        "type": kind,
        "claim": claim,
        "value": serde_json::from_str::<Value>(value).unwrap_or(Value::Null),
        "value_date_time": value_date_time.map_or(Value::Null, rfc3339),
        "now": rfc3339(now),
        "skew_seconds": skew_seconds,
    })
}

fn jws_segment(segment: JwsSegment) -> &'static str {
    match segment {
        JwsSegment::Header => "header",
        JwsSegment::Payload => "payload",
        JwsSegment::Signature => "signature",
    }
}

fn date_field(field: DateField) -> &'static str {
    match field {
        DateField::ValidFrom => "validFrom",
        DateField::ValidUntil => "validUntil",
    }
}

fn crit_problem(problem: &CritProblem) -> Value {
    match problem {
        CritProblem::NotArray => json!("not_array"),
        CritProblem::Empty => json!("empty"),
        CritProblem::NotString { index } => json!({"not_string": index}),
        CritProblem::Duplicate { name } => json!({"duplicate": name}),
        CritProblem::Registered { name } => json!({"registered": name}),
        CritProblem::NotInHeader { name } => json!({"not_in_header": name}),
    }
}

fn jwk_problem(problem: &JwkProblem) -> Value {
    match problem {
        JwkProblem::NotObject => json!("not_object"),
        JwkProblem::KtyMissing => json!("kty_missing"),
        JwkProblem::Symmetric => json!("symmetric"),
        // Reported as `jwk_kty_unsupported`; kept here so that the mapping is total.
        JwkProblem::KtyUnknown { kty } => json!({"kty_unknown": kty}),
        JwkProblem::MemberMissing { member } => json!({"member_missing": member}),
        JwkProblem::KeyInvalid => json!("key_invalid"),
    }
}

fn key_source_kind(kind: KeySourceKind) -> &'static str {
    match kind {
        KeySourceKind::CallerSupplied => "caller_supplied",
        KeySourceKind::IssuerIdentifier => "issuer_identifier",
        KeySourceKind::CredentialEmbedded => "credential_embedded",
    }
}

fn claim_location(location: ClaimLocation) -> &'static str {
    match location {
        ClaimLocation::Header => "header",
        ClaimLocation::Payload => "payload",
    }
}

fn did_key_problem(problem: DidKeyProblem) -> Value {
    match problem {
        DidKeyProblem::NotBase58btc => json!("not_base58btc"),
        DidKeyProblem::Base58Invalid => json!("base58_invalid"),
        DidKeyProblem::CodecInvalid => json!("codec_invalid"),
        DidKeyProblem::KeyLength { expected, found } => {
            json!({"key_length": {"expected": expected, "found": found}})
        }
        DidKeyProblem::PointInvalid => json!("point_invalid"),
        DidKeyProblem::PointNotCanonical => json!("point_not_canonical"),
        DidKeyProblem::VersionPresent => json!("version_present"),
    }
}

fn check(check: Check) -> &'static str {
    match check {
        Check::RevocationStatus => "revocation_status",
        Check::ContextResolution => "context_resolution",
        Check::Audience => "audience",
        Check::HolderBinding => "holder_binding",
        Check::ReplayBinding => "replay_binding",
        Check::IssuerAccreditation => "issuer_accreditation",
        Check::SchemaConformance => "schema_conformance",
    }
}

fn reason(reason: NotEvaluatedReason) -> &'static str {
    match reason {
        NotEvaluatedReason::RequiresNetwork => "requires_network",
        NotEvaluatedReason::NoParametersSupplied => "no_parameters_supplied",
        NotEvaluatedReason::NotImplemented => "not_implemented",
        NotEvaluatedReason::OutOfScope => "out_of_scope",
        NotEvaluatedReason::PhaseNotReached => "phase_not_reached",
    }
}

fn rfc3339(t: OffsetDateTime) -> Value {
    t.format(&Rfc3339).map_or(Value::Null, Value::String)
}

fn format(report: &Report, rendered: Option<&Rendered>) -> Option<FormatView> {
    let id = report.input.format?.0;
    let profile = report.inspect.output().and_then(|i| i.profile).map(|p| p.0);
    let mut header = Vec::new();
    if let Some(rendered) = rendered.and_then(|r| r.header.as_ref()) {
        header_leaves(rendered, &mut header);
    }
    Some(FormatView {
        id,
        profile,
        header,
    })
}

/// The header's scalars in input order, as the claims are listed. A repeated member
/// name lists each occurrence, as the input has them.
fn header_leaves(json: &RenderedJson, out: &mut Vec<LeafView>) {
    match json {
        RenderedJson::Scalar {
            path,
            class,
            kind,
            value,
        } => out.push(leaf_view(path, *class, *kind, value.as_ref())),
        RenderedJson::Array(items) => items.iter().for_each(|i| header_leaves(i, out)),
        RenderedJson::Object(members) => members.iter().for_each(|(_, v)| header_leaves(v, out)),
    }
}

fn credential(
    document: &Document,
    rendered: &Rendered,
    validity: Option<Validity>,
) -> CredentialView {
    let leaf = |l: &vcrd_core::RenderedLeaf| leaf_view(&l.path, l.class, l.kind, l.value.as_ref());
    let of_class = |wanted: fn(LeafClass) -> bool| {
        rendered
            .leaves
            .iter()
            .filter(|l| wanted(l.class))
            .map(leaf)
            .collect()
    };
    CredentialView {
        kind: match document.kind {
            DocumentKind::Credential => "credential",
            DocumentKind::Presentation => "presentation",
        },
        issuer: document.issuer.clone(),
        types: document.types.clone(),
        valid_from: document.valid_from.as_ref().and_then(|t| t.lexical.clone()),
        valid_until: document
            .valid_until
            .as_ref()
            .and_then(|t| t.lexical.clone()),
        validity: validity.map(validity_name),
        metadata: of_class(|c| c == LeafClass::Metadata),
        // A secret among a document's leaves is masked with the claims; formats
        // class header members, not leaves, as secrets today.
        claims: of_class(|c| c != LeafClass::Metadata),
    }
}

fn validity_name(validity: Validity) -> &'static str {
    match validity {
        Validity::Current => "current",
        Validity::Expired => "expired",
        Validity::NotYetValid => "not_yet_valid",
        Validity::Unbounded => "unbounded",
        Validity::Unknown => "unknown",
    }
}

fn revealed(value: &Revealed) -> Value {
    match value {
        Revealed::Null => Value::Null,
        Revealed::Bool(b) => Value::Bool(*b),
        // The number's own JSON text, so it prints as written.
        Revealed::Number(n) => serde_json::from_str(n).unwrap_or(Value::Null),
        Revealed::String(s) => Value::String(s.clone()),
    }
}
