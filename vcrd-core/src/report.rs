//! The result of an operation (ARCHITECTURE §3).

use crate::document::{ClassedJson, ContainedInput, Document};
use crate::finding::{Finding, KeySourceKind, Severity};
use crate::key_set::KeySetSummary;
use crate::keys::KeyProvenance;
use crate::registry::{FormatId, ProfileId, SuiteId};

/// The complete result of [`inspect`](crate::inspect) or [`verify`](crate::verify).
///
/// Never wrapped in a `Result`: a malformed, expired or forged credential is the
/// answer, not an error in vcrd's operation (ARCHITECTURE §3).
#[derive(Clone, Debug)]
pub struct Report {
    pub input: InputSummary,
    /// The caller's key set, when the operation is verify and the context holds one.
    /// `None` in a contained result: the run's key set is reported once.
    pub key_set: Option<KeySetSummary>,
    pub parse: PhaseOutcome<ParseOutput>,
    pub inspect: PhaseOutcome<InspectOutput>,
    pub verify: PhaseOutcome<VerifyOutput>,
    /// Checks not performed, each with the reason (REQUIREMENTS §12).
    pub not_evaluated: Vec<NotEvaluated>,
    /// One complete result per credential found inside this one. Empty for a bare
    /// credential; a presentation fills it.
    pub contained: Vec<Report>,
}

impl Report {
    /// This result's own findings, in phase order. Excludes `contained`.
    pub fn findings(&self) -> impl Iterator<Item = &Finding> {
        self.parse
            .findings()
            .iter()
            .chain(self.inspect.findings())
            .chain(self.verify.findings())
    }
}

/// The three phases, in the order they run (REQUIREMENTS §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Phase {
    Parse,
    Inspect,
    Verify,
}

/// One phase's outcome: the four cases of REQUIREMENTS §6.
#[derive(Clone, Debug)]
pub enum PhaseOutcome<T> {
    /// The operation does not run this phase: `inspect` does not verify.
    NotRequested,
    /// An earlier phase prevented this one (REQUIREMENTS §4).
    NotReached(Blocked),
    /// Ran and found at least one error. `output` holds what the phase established
    /// before failing.
    Failed { output: T, findings: Vec<Finding> },
    /// Ran with no error. Warnings and informational findings ride along.
    Passed { output: T, findings: Vec<Finding> },
}

impl<T> PhaseOutcome<T> {
    /// `Failed` if any finding is an error, otherwise `Passed`: only error-severity
    /// findings fail a phase (ARCHITECTURE §3).
    pub fn from_findings(output: T, findings: Vec<Finding>) -> Self {
        if findings.iter().any(|f| f.severity == Severity::Error) {
            PhaseOutcome::Failed { output, findings }
        } else {
            PhaseOutcome::Passed { output, findings }
        }
    }

    /// The outcome with its findings grouped, at most `max_examples` examples to a kind
    /// ([`Finding::grouped`]). The runner does this once each phase is complete, so that
    /// formats and suites report each occurrence as they find it.
    pub(crate) fn grouped(self, max_examples: usize) -> Self {
        match self {
            PhaseOutcome::Failed { output, findings } => PhaseOutcome::Failed {
                output,
                findings: Finding::grouped(findings, max_examples),
            },
            PhaseOutcome::Passed { output, findings } => PhaseOutcome::Passed {
                output,
                findings: Finding::grouped(findings, max_examples),
            },
            not_run => not_run,
        }
    }

    /// What the phase established, whether it passed or failed.
    pub fn output(&self) -> Option<&T> {
        match self {
            PhaseOutcome::Failed { output, .. } | PhaseOutcome::Passed { output, .. } => {
                Some(output)
            }
            PhaseOutcome::NotRequested | PhaseOutcome::NotReached(_) => None,
        }
    }

    /// The phase's findings; empty if it did not run.
    pub fn findings(&self) -> &[Finding] {
        match self {
            PhaseOutcome::Failed { findings, .. } | PhaseOutcome::Passed { findings, .. } => {
                findings
            }
            PhaseOutcome::NotRequested | PhaseOutcome::NotReached(_) => &[],
        }
    }

    pub fn is_failed(&self) -> bool {
        matches!(self, PhaseOutcome::Failed { .. })
    }
}

/// Why a requested phase did not run (REQUIREMENTS §4; §16 item 20).
#[derive(Clone, Debug)]
pub struct Blocked {
    /// The phase whose findings prevented this one; they are that phase's own.
    pub by: Phase,
    pub reason: BlockReason,
}

/// The two reasons REQUIREMENTS §4 allows for one phase to stop the next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlockReason {
    /// The materials the phase needs are not available; `missing` says which.
    Impossible { missing: Missing },
    /// Running the phase could expose vcrd to an exploit, or would fetch material
    /// such as a key from a suspicious source.
    Dangerous,
}

/// What an impossible phase lacks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Missing {
    /// Nothing was parsed, so there is nothing to work on.
    Document,
    /// No source of key material remains. `consulted` lists the sources considered:
    /// in milestone 1, the issuer identifier alone, which an inspect finding showed
    /// to be absent or malformed (ARCHITECTURE §4).
    KeyMaterial { consulted: Vec<KeySourceKind> },
}

/// Where an input or a key set came from, in the terms of the access mode that read it:
/// for the CLI, `file` with the path as the caller gave it, or `stdin`. Core passes it
/// through to the result and never reads it, so that every access mode reports where
/// its inputs came from alike (DEVELOPMENT-PLAN.md, milestone 3, decided 2026-12-13).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origin {
    /// The kind of source, such as `file` or `stdin`.
    pub source: String,
    /// The source's name as the caller gave it, such as a file's path; none for
    /// standard input.
    pub path: Option<String>,
}

/// What is known about the input before and during parsing.
#[derive(Clone, Debug, Default)]
pub struct InputSummary {
    /// Where the input came from, when the access mode says.
    pub origin: Option<Origin>,
    /// The input's length in bytes.
    pub bytes: usize,
    /// The nesting depth of the decoded payload, once measured (ARCHITECTURE §4).
    pub depth: Option<usize>,
    /// The format detection chose.
    pub format: Option<FormatId>,
}

/// What parsing established. Every field is optional or may be empty, because a
/// failed parse carries whatever it got to (ARCHITECTURE §3).
#[derive(Clone, Debug, Default)]
pub struct ParseOutput {
    /// The format-neutral view.
    pub document: Option<Document>,
    /// What only this format has.
    pub detail: Option<FormatDetail>,
    /// The nesting depth of the decoded payload.
    pub depth: Option<usize>,
    /// Credentials found inside this one, for the runner to dispatch (ARCHITECTURE §4).
    pub contained: Vec<ContainedInput>,
    /// The securing mechanism's header, such as a JOSE header, when the format has
    /// one and it decoded. Shown whole rather than flattened, each value classed by
    /// the format; present even when the rest did not parse.
    pub header: Option<ClassedJson>,
}

/// One variant per format. Not `#[non_exhaustive]`: a new variant must break every
/// match on it, including the JSON mapping in `vcrd-cli` (ARCHITECTURE §3).
#[derive(Clone, Debug)]
pub enum FormatDetail {
    #[cfg(feature = "vc-jose")]
    VcJose(crate::formats::vc_jose::VcJoseDetail),
}

/// What inspection established.
#[derive(Clone, Debug, Default)]
pub struct InspectOutput {
    /// The profile of the format the input follows, when recognized.
    pub profile: Option<ProfileId>,
    /// The validity period against the injected clock.
    pub validity: Validity,
    /// Checks the format did not perform, for the runner to add to
    /// [`Report::not_evaluated`].
    pub not_evaluated: Vec<NotEvaluated>,
    /// Whether an error finding showed that the input names no usable issuer
    /// identifier. The runner decides whether that blocks verify, with the caller's
    /// key material in hand (ARCHITECTURE §4).
    pub no_issuer_identifier: bool,
    /// Whether vcrd does not read this kind of document yet, such as VCDM 1.1's JWT
    /// encoding or a presentation, so that verify does not run whatever keys it carries.
    pub unsupported_document: bool,
}

/// Where the injected clock falls relative to a validity period.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Validity {
    Current,
    Expired,
    NotYetValid,
    /// Neither bound is present.
    Unbounded,
    /// A bound is present but could not be read.
    #[default]
    Unknown,
}

/// What verification established.
#[derive(Clone, Debug, Default)]
pub struct VerifyOutput {
    pub proofs: Vec<ProofResult>,
}

/// One proof's result, reported whether verification succeeds or fails.
#[derive(Clone, Debug)]
pub struct ProofResult {
    pub suite: SuiteId,
    /// The algorithm the input declares, which is checked and never obeyed
    /// (ARCHITECTURE §8).
    pub algorithm: Option<String>,
    /// The proof's result with the deciding proof key (ARCHITECTURE §8), the key
    /// `key_provenance` names; not attempted when there is none.
    pub outcome: ProofOutcome,
    pub key_provenance: KeyProvenance,
    /// Where the clock falls relative to the proof's own times, such as a JWT's `nbf`
    /// and `exp`: separate from the credential's validity period, and from whether
    /// the signature verifies.
    pub validity: Validity,
}

/// A proof's result with one proof key (ARCHITECTURE §8): correct when the suite's
/// cryptographic check holds for that key, incorrect when it does not, and not attempted
/// when the check was not made, with findings that say why. Not `#[non_exhaustive]`,
/// for the reason given on [`FormatDetail`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProofOutcome {
    /// `disclosed` exists so that selective disclosure is not designed out
    /// (ARCHITECTURE §3).
    Correct {
        disclosed: Option<Disclosure>,
    },
    Incorrect,
    NotAttempted,
}

/// Which claims a selective-disclosure proof revealed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Disclosure {
    pub disclosed: Vec<String>,
    pub withheld: usize,
}

/// A check vcrd did not perform, and why (REQUIREMENTS §12).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotEvaluated {
    pub what: Check,
    pub why: NotEvaluatedReason,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Check {
    RevocationStatus,
    ContextResolution,
    /// Whether vcrd is a processor the JWT's `aud` names (RFC 7519 §4.1.3).
    Audience,
    HolderBinding,
    ReplayBinding,
    IssuerAccreditation,
    SchemaConformance,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotEvaluatedReason {
    RequiresNetwork,
    NoParametersSupplied,
    NotImplemented,
    OutOfScope,
    PhaseNotReached,
}
