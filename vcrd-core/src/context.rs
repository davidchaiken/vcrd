//! Everything injected into an operation (REQUIREMENTS §6; ARCHITECTURE §3).

use std::time::Duration;

use time::OffsetDateTime;

use crate::algorithms::AlgorithmAllowlist;
use crate::key_set::KeySet;
use crate::redact::Designations;
use crate::report::Origin;

/// The current time. Core has no default clock (REQUIREMENTS §6).
pub trait Clock: Send + Sync {
    fn now(&self) -> OffsetDateTime;
}

/// A clock that always reads the same time: `--now`, and tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FixedClock(pub OffsetDateTime);

impl Clock for FixedClock {
    fn now(&self) -> OffsetDateTime {
        self.0
    }
}

/// The system clock. Behind the `std-clock` feature, which `vcrd-core` does not
/// enable by default (ARCHITECTURE §2).
#[cfg(feature = "std-clock")]
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

#[cfg(feature = "std-clock")]
impl Clock for SystemClock {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }
}

/// Structural limits on untrusted input, each applied before the work it bounds
/// (REQUIREMENTS §6; ARCHITECTURE §4). `max_values`, `max_path_bytes` and `max_examples`
/// also bound the result, which lists values with their paths and examples of each
/// problem (DEVELOPMENT-PLAN.md, milestone 3, decided 2026-12-26).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Size of the encoded input, in bytes.
    pub max_input_bytes: usize,
    /// Nesting depth of each decoded JSON document. Above [`Limits::DEEPEST_PARSED`] it
    /// bounds nothing: the parser refuses deeper JSON itself, as invalid.
    pub max_depth: usize,
    /// Number of values in each decoded JSON document, such as a JWS's header or its
    /// payload: its scalars, and its empty arrays and objects.
    pub max_values: usize,
    /// Length of the path to a value, in bytes, as the result writes it.
    pub max_path_bytes: usize,
    /// How many examples a finding holds of a problem that can occur many times, beside
    /// how many times it did.
    pub max_examples: usize,
    /// Levels of credentials inside credentials.
    pub max_containment_depth: usize,
    /// Credentials inside one credential or presentation.
    pub max_contained: usize,
    /// Size of the caller's key set, in bytes.
    pub max_key_set_bytes: usize,
    /// Length of an RSA key's modulus, in bits, checked before the key is built: the
    /// arithmetic of its proof grows with it (ARCHITECTURE §10 [Q4]).
    pub max_rsa_modulus_bits: usize,
}

impl Default for Limits {
    /// Provisional: the prototype's values, until defaults are measured on a real
    /// corpus (ARCHITECTURE §10 [T6]).
    fn default() -> Self {
        Limits {
            max_input_bytes: 256 * 1024,
            max_depth: 32,
            max_values: 512,
            // About twice the longest realistic path we could write, four names deep with
            // each a URL (DEVELOPMENT-PLAN.md, milestone 3, decided 2026-12-26).
            max_path_bytes: 512,
            max_examples: 10,
            max_containment_depth: 1,
            max_contained: 64,
            // About 80 public RSA-4096 keys (DEVELOPMENT-PLAN.md, milestone 2, decided
            // 2026-11-18).
            max_key_set_bytes: 64 * 1024,
            // DEVELOPMENT-PLAN.md, milestone 2, decided 2026-11-13 and 2026-12-01.
            max_rsa_modulus_bits: 4096,
        }
    }
}

impl Limits {
    /// The deepest nesting `max_depth` can usefully allow: `serde_json` refuses 128 levels
    /// itself, so a higher limit would have vcrd call valid JSON invalid instead of saying
    /// that a limit was reached (DEVELOPMENT-PLAN.md, milestone 3, decided 2026-12-26).
    pub const DEEPEST_PARSED: usize = 127;
}

/// The caller's opt-ins to ARCHITECTURE §8's rules of keys and proofs. Neither is on by
/// default.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeyPolicy {
    /// The embedded key may decide when there is neither a caller-supplied key nor an
    /// issuer key (rule 2).
    pub allow_embedded_key_alone: bool,
    /// A caller-supplied key unlike the issuer key decides in its place (rule 1).
    pub allow_caller_key_override: bool,
}

/// Everything an operation consults that is not its input.
pub struct Context {
    clock: Box<dyn Clock>,
    clock_skew: Duration,
    limits: Limits,
    designations: Designations,
    key_policy: KeyPolicy,
    key_set: Option<KeySet>,
    algorithms: Option<AlgorithmAllowlist>,
    input_origin: Option<Origin>,
}

impl Context {
    /// The clock is positional because it has no default.
    pub fn builder(clock: impl Clock + 'static) -> ContextBuilder {
        ContextBuilder {
            context: Context {
                clock: Box::new(clock),
                clock_skew: Duration::ZERO,
                limits: Limits::default(),
                designations: Designations::default(),
                key_policy: KeyPolicy::default(),
                key_set: None,
                algorithms: None,
                input_origin: None,
            },
        }
    }

    pub fn now(&self) -> OffsetDateTime {
        self.clock.now()
    }

    /// Tolerance applied to validity periods; zero by default (REQUIREMENTS §16
    /// item 17).
    pub fn clock_skew(&self) -> Duration {
        self.clock_skew
    }

    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    pub fn designations(&self) -> &Designations {
        &self.designations
    }

    pub fn key_policy(&self) -> KeyPolicy {
        self.key_policy
    }

    /// The caller's keys, from which the caller-supplied key is matched; none by
    /// default.
    pub fn key_set(&self) -> Option<&KeySet> {
        self.key_set.as_ref()
    }

    /// The algorithms the caller allows verification to accept; without an allowlist,
    /// every algorithm vcrd supports, and nothing is rejected by policy (REQUIREMENTS §10).
    pub fn algorithms(&self) -> Option<&AlgorithmAllowlist> {
        self.algorithms.as_ref()
    }

    /// Where the input came from, as the access mode says; the result reports it, and
    /// no phase consults it.
    pub fn input_origin(&self) -> Option<&Origin> {
        self.input_origin.as_ref()
    }
}

impl std::fmt::Debug for Context {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Context")
            .field("now", &self.clock.now())
            .field("clock_skew", &self.clock_skew)
            .field("limits", &self.limits)
            .field("designations", &self.designations)
            .field("key_policy", &self.key_policy)
            .field("key_set", &self.key_set)
            .field("algorithms", &self.algorithms)
            .field("input_origin", &self.input_origin)
            .finish()
    }
}

pub struct ContextBuilder {
    context: Context,
}

impl ContextBuilder {
    pub fn clock_skew(mut self, skew: Duration) -> Self {
        self.context.clock_skew = skew;
        self
    }

    pub fn limits(mut self, limits: Limits) -> Self {
        self.context.limits = limits;
        self
    }

    pub fn designations(mut self, designations: Designations) -> Self {
        self.context.designations = designations;
        self
    }

    pub fn key_policy(mut self, key_policy: KeyPolicy) -> Self {
        self.context.key_policy = key_policy;
        self
    }

    pub fn key_set(mut self, key_set: KeySet) -> Self {
        self.context.key_set = Some(key_set);
        self
    }

    pub fn algorithms(mut self, algorithms: AlgorithmAllowlist) -> Self {
        self.context.algorithms = Some(algorithms);
        self
    }

    pub fn input_origin(mut self, origin: Origin) -> Self {
        self.context.input_origin = Some(origin);
        self
    }

    pub fn build(self) -> Context {
        self.context
    }
}
