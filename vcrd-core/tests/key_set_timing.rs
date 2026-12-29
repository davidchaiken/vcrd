//! How long verify takes, the key set's reading included, with a key set as large as
//! `Limits::max_key_set_bytes` allows. The time should grow about in step with the members,
//! as maps find each one's key; searching for it, as vcrd did at first, was quadratic
//! (DEVELOPMENT-PLAN.md, milestone 3, decided 2026-12-26). Each set is made here, its
//! members as short as the test can make them, so that a set at the limit holds as many as
//! it can, with the key that decides last. Each kind of set is timed at a quarter, a half
//! and all of the limit, so that the growth shows.
//!
//! Ignored, since the times depend on the machine and the build: `make test-timing` runs
//! it, optimized, on demand, as when those maps or the limit change.

#[cfg(test)]
mod support;

use helpers::time_up_to_the_limit;
use support::{issuer_jwk, maced, oct_jwk_of, signed, unused_jwk};

/// Members holding 16-bit `oct` keys, the shortest spelling with enough distinct keys,
/// under an HS256 MAC: each is looked up among the keys listed before it, under RFC 2104's
/// padding, listed and proved, and before any proof the keys are compared under each HMAC
/// algorithm. A key that short is too short for HS256, so its proof is not attempted;
/// the key that decides is 256 bits, the least HS256 allows.
#[test]
#[ignore = "times depend on the machine and the build: run with `make test-timing`"]
fn oct_members_under_hs256() {
    let key = [7; 32];
    time_up_to_the_limit(
        "oct members, HS256",
        &maced("HS256", &key, |_, _| {}),
        |n| oct_jwk_of(&u16::try_from(n).unwrap().to_be_bytes()),
        oct_jwk_of(&key),
    );
}

/// Members holding Ed25519 keys under an Ed25519 signature: each is read and checked for
/// weakness, looked up by thumbprint among the keys listed before it, listed, and proved.
/// The issuer's key decides.
#[test]
#[ignore = "times depend on the machine and the build: run with `make test-timing`"]
fn ed25519_members_under_ed25519() {
    time_up_to_the_limit(
        "Ed25519 members, Ed25519",
        &signed(|_, _| {}),
        unused_jwk,
        issuer_jwk(),
    );
}

/// In a `#[cfg(test)]` module so that the workspace's panic lints exempt it, as they do
/// test functions (docs/reviews/milestone-0.md, gap 1).
#[cfg(test)]
mod helpers {
    use std::time::{Duration, Instant};

    use serde_json::{Value, json};
    use time::macros::datetime;
    use vcrd_core::{
        Context, FixedClock, KeySet, KeySetChecks, Limits, ProofOutcome, Registry, Report,
        Severity, verify,
    };

    use super::support::proof_of;

    /// The longest verify may take, the set's reading included, with a set at the limit:
    /// generous for an optimized build, and far less than loops cubic in the members would
    /// take.
    const BUDGET: Duration = Duration::from_secs(1);

    /// How many times each set is timed. The least time is kept, as the one least
    /// disturbed by other work on the machine.
    const RUNS: usize = 3;

    /// The fractions of the limit each kind of set is timed at, as divisors.
    const DIVISORS: [usize; 3] = [4, 2, 1];

    /// Times verify of `credential` with sets of members from `member`, one for each `n`,
    /// then `last`, the key that decides, at each fraction of the limit; prints each least
    /// time, and holds the set at the limit to [`BUDGET`].
    pub fn time_up_to_the_limit(
        kind: &str,
        credential: &[u8],
        member: impl Fn(usize) -> Value,
        last: Value,
    ) {
        // At run time, not in a `const` block, so that a debug build still compiles it.
        if cfg!(debug_assertions) {
            panic!("the budget is for an optimized build: run with `make test-timing`");
        }
        let limit = Limits::default().max_key_set_bytes;
        let registry = Registry::builtin();
        for divisor in DIVISORS {
            let (set, members) = key_set(limit / divisor, &member, &last);
            let least = (0..RUNS)
                .map(|_| {
                    let start = Instant::now();
                    let report = verified(credential, &set, &registry);
                    let elapsed = start.elapsed();
                    // Verify passes, not only the deciding proof: an issuer key's proof
                    // is correct whatever the set holds.
                    let (proof, findings) = proof_of(&report);
                    assert!(
                        matches!(proof.outcome, ProofOutcome::Correct { .. })
                            && findings.iter().all(|&(_, _, s)| s != Severity::Error),
                        "{kind}: {findings:?}"
                    );
                    elapsed
                })
                .min()
                .unwrap();
            println!("{kind}: {members} members, {} bytes: {least:?}", set.len());
            if divisor == 1 {
                assert!(least <= BUDGET, "{kind}: {least:?}, over {BUDGET:?}");
            }
        }
    }

    /// A key set of at most `bytes` bytes, serialized compactly: as many members from
    /// `member` as fit, then `last`. Returns the set and how many members it has.
    fn key_set(bytes: usize, member: impl Fn(usize) -> Value, last: &Value) -> (Vec<u8>, usize) {
        let mut size = json!({"keys": [last]}).to_string().len();
        let mut keys = Vec::new();
        loop {
            let next = member(keys.len());
            size += next.to_string().len() + ",".len();
            if size > bytes {
                break;
            }
            keys.push(next);
        }
        keys.push(last.clone());
        let set = json!({"keys": keys}).to_string().into_bytes();
        assert!(set.len() <= bytes, "{} bytes, over {bytes}", set.len());
        (set, keys.len())
    }

    /// Verified with `set` read as the caller's key set, checked strictly, so that a member
    /// vcrd would ignore fails the test rather than shrinking the set.
    fn verified(credential: &[u8], set: &[u8], registry: &Registry) -> Report {
        let set = KeySet::parse(set, &Limits::default(), KeySetChecks::Strict)
            .expect("strict checks find no problem");
        let ctx = Context::builder(FixedClock(datetime!(2026-10-01 0:00 UTC)))
            .key_set(set)
            .build();
        verify(credential, &ctx, registry)
    }
}
