//! The performance tripwire (REQUIREMENTS §11): a loose timing test in the normal suite, to
//! catch a gross regression, such as a loop over a key set's members that is quadratic
//! again, in every build `make test` and `make coverage` run. Its key set is many times
//! `Limits::max_key_set_bytes`, the limit raised for it, so that a quadratic loop would take
//! about a minute where the maps take about a second, and the threshold is far from both
//! (DEVELOPMENT-PLAN.md, milestone 3, decided 2026-12-31). `make test-timing` times sets of
//! the same kind, optimized, up to the default limit.
//!
//! `cargo test -p vcrd-core --test tripwire -- --nocapture` prints the time.

#[cfg(test)]
mod support;

use helpers::read_and_verified_within_the_threshold;
use support::{maced, oct_jwk_of};

/// Members holding 3-byte `oct` keys, distinct under RFC 2104's padding, under an HS256 MAC,
/// as in `key_set_timing.rs`, where the keys have 2 bytes: there are too few of those to
/// fill this set. The key that decides is last.
#[test]
fn oct_members_far_over_the_key_set_limit() {
    let key = [7; 32];
    read_and_verified_within_the_threshold(
        &maced("HS256", &key, |_, _| {}),
        |n| oct_jwk_of(&u32::try_from(n).unwrap().to_be_bytes()[1..]),
        oct_jwk_of(&key),
    );
}

/// In a `#[cfg(test)]` module so that the workspace's panic lints exempt it, as they do
/// test functions (docs/reviews/milestone-0.md, gap 1).
#[cfg(test)]
mod helpers {
    use std::sync::mpsc::{self, RecvTimeoutError};
    use std::thread;
    use std::time::{Duration, Instant};

    use serde_json::Value;
    use time::macros::datetime;
    use vcrd_core::{
        Context, FixedClock, KeySet, KeySetChecks, Limits, ProofOutcome, Registry, Severity, verify,
    };

    use super::support::{key_set_of_size, proof_of};

    /// How many times `Limits::max_key_set_bytes` the set is.
    const MULTIPLE: usize = 32;

    /// The longest the set's reading and verify may take: generous for a debug build, for
    /// the instrumented build of `make coverage` and for a slow CI runner, and far less than
    /// one quadratic search over the members would take.
    const THRESHOLD: Duration = Duration::from_secs(10);

    /// Reads a set of members from `member`, one for each `n`, then `last`, the key that
    /// decides, [`MULTIPLE`] times the limit, and verifies `credential` with it, within
    /// [`THRESHOLD`].
    pub fn read_and_verified_within_the_threshold(
        credential: &[u8],
        member: impl Fn(usize) -> Value,
        last: Value,
    ) {
        let limits = Limits {
            max_key_set_bytes: Limits::default().max_key_set_bytes * MULTIPLE,
            ..Limits::default()
        };
        let (set, members) = key_set_of_size(limits.max_key_set_bytes, member, &last);
        let bytes = set.len();
        let credential = credential.to_vec();
        // On a thread of its own, so that a run over the threshold fails when it reaches the
        // threshold, not when it ends; the thread ends with the test's process.
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let start = Instant::now();
            let set = KeySet::parse(&set, &limits, KeySetChecks::Strict)
                .expect("strict checks find no problem");
            let ctx = Context::builder(FixedClock(datetime!(2026-10-01 0:00 UTC)))
                .limits(limits)
                .key_set(set)
                .build();
            let report = verify(&credential, &ctx, &Registry::builtin());
            let elapsed = start.elapsed();
            // Verify passes, not only the deciding proof, so that nothing was cut short.
            let (proof, findings) = proof_of(&report);
            assert!(
                matches!(proof.outcome, ProofOutcome::Correct { .. })
                    && findings.iter().all(|&(_, _, s)| s != Severity::Error),
                "{findings:?}"
            );
            // The test may have failed and gone already.
            sender.send(elapsed).ok();
        });
        let set = format!("{members} members, {bytes} bytes");
        match receiver.recv_timeout(THRESHOLD) {
            Ok(elapsed) => println!("{set}: {elapsed:?}, within {THRESHOLD:?}"),
            Err(RecvTimeoutError::Timeout) => panic!("{set}: over {THRESHOLD:?}"),
            Err(RecvTimeoutError::Disconnected) => panic!("{set}: the timed run panicked"),
        }
    }
}
