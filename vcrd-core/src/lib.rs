//! Parse, inspect and verify verifiable credentials.
//!
//! The library behind the `vcrd` command. See `REQUIREMENTS.md` for what it does
//! and `ARCHITECTURE.md` for how it is built.
//!
//! [`inspect`] and [`verify`] take the input's bytes, a [`Context`] holding
//! everything injected, and a [`Registry`] of formats and proof suites. They return
//! a [`Report`], never a `Result`: a malformed, expired or forged credential is an
//! answer, not an error in vcrd's operation (ARCHITECTURE §3).

#![forbid(unsafe_code)]

mod algorithms;
mod context;
mod document;
mod finding;
pub mod formats;
mod json;
mod key_set;
mod keys;
mod redact;
mod registry;
mod report;
mod runner;
pub mod suites;
// The VCDM 2.0 checks, for the formats whose payload is a VCDM 2.0 credential.
#[cfg(feature = "vc-jose")]
mod vcdm;

pub use algorithms::{
    AlgorithmAllowlist, AllowlistError, JWS_ALGORITHMS, JWS_ALGORITHMS_READ, NameProblem,
};
#[cfg(feature = "std-clock")]
pub use context::SystemClock;
pub use context::{Clock, Context, ContextBuilder, FixedClock, KeyPolicy, Limits};
pub use document::{
    ClassedJson, ContainedInput, ContextEntry, DateTimeProblem, DeclaredAlgorithm, Document,
    DocumentKind, EmbeddedKey, KeyHints, Leaf, LeafClass, NumericDate, ProofDescriptor,
    ProofMaterial, ProofTime, ProofTimes, Timestamp,
};
pub use finding::{
    Attribution, Base64urlProblem, ClaimLocation, CritProblem, DateField, DidKeyProblem, Finding,
    FindingDetail, IssuerKeyUnobtainable, IssuerProblem, JwkProblem, JwsJsonSyntax, JwsSegment,
    KeyRef, KeySetMemberProblem, KeySourceKind, LanguageValueProblem, MemberExclusion, MemberRef,
    NotDeciding, Occurrences, REPEATABLE, Severity, WeakKeyCriterion,
};
pub use json::{DuplicateName, Extent, Json, Member, extent};
pub use key_set::{KeySet, KeySetChecks, KeySetError, KeySetProblem, KeySetSummary, NotJwkSet};
pub use keys::{
    Jwk, Key, KeyProvenance, KeyReport, KeySecret, KeySource, PublicJwk, PublicKey, Refusal,
    SymmetricKey,
};
pub use redact::{
    ClaimValue, Designations, Rendered, RenderedJson, RenderedLeaf, Reveal, RevealLocation,
    Revealed, Treatment, ValueKind, render,
};
pub use registry::{
    CredentialFormat, Detection, FormatId, KeyType, ProfileId, ProofInput, ProofSuite, Registry,
    SuiteId,
};
pub use report::{
    BlockReason, Blocked, Check, Disclosure, FormatDetail, InputSummary, InspectOutput, Missing,
    NotEvaluated, NotEvaluatedReason, Origin, ParseOutput, Phase, PhaseOutcome, ProofOutcome,
    ProofResult, Report, Validity, VerifyOutput,
};

/// Runs the parse and inspect phases (REQUIREMENTS §4, §8).
pub fn inspect(bytes: &[u8], ctx: &Context, registry: &Registry) -> Report {
    runner::run(bytes, ctx, registry, Phase::Inspect)
}

/// Runs the parse, inspect and verify phases (REQUIREMENTS §4, §8).
pub fn verify(bytes: &[u8], ctx: &Context, registry: &Registry) -> Report {
    runner::run(bytes, ctx, registry, Phase::Verify)
}
