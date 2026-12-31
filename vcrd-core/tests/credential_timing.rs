//! How long verify takes with credentials that are the worst cases of the loops over a
//! credential's names, which stay quadratic: `Json::duplicate_names`, and `vc_jose.rs`'s
//! `check_crit`, `extensions` and `replicated_claims` (DEVELOPMENT-PLAN.md, milestone 3,
//! decided 2026-12-26). `Limits::max_values` bounds them. Here it is raised to
//! `max_input_bytes`, more values than an input that long can hold, so that the length of
//! the input alone bounds them, and each kind of credential is timed at a quarter, a half
//! and all of that limit, so that the growth shows (decided 2026-12-31).
//!
//! Ignored, since the times depend on the machine and the build: `make test-timing` runs
//! it, optimized, on demand, as when those loops or the limits change.

#[cfg(test)]
mod support;

use serde_json::json;

use helpers::{names, time_up_to_the_input_limit};
use support::signed;

/// Names listed in `crit`, each also a header parameter. Inspect compares each with those
/// listed before it and looks it up among the header's members (`check_crit`), and verify
/// compares it with the extensions kept (`extensions`); the header's names are compared
/// with each other (`duplicate_names`), and each is looked up in the payload
/// (`replicated_claims`).
#[test]
#[ignore = "times depend on the machine and the build: run with `make test-timing`"]
fn crit_names() {
    time_up_to_the_input_limit("crit names", |n| {
        signed(|header, _| {
            let names = names(n);
            for name in &names {
                header[name.as_str()] = json!(0);
            }
            header["crit"] = json!(names);
        })
    });
}

/// Header parameters, each also a claim with the same value: each is compared with those
/// compared before it and looked up in the payload and the header (`replicated_claims`),
/// and the names of the header and of the payload are compared with each other
/// (`duplicate_names`).
#[test]
#[ignore = "times depend on the machine and the build: run with `make test-timing`"]
fn header_parameters() {
    time_up_to_the_input_limit("header parameters", |n| {
        signed(|header, payload| {
            for name in names(n) {
                header[name.as_str()] = json!(0);
                payload[name.as_str()] = json!(0);
            }
        })
    });
}

/// Members of the payload, whose names are compared with each other (`duplicate_names`).
#[test]
#[ignore = "times depend on the machine and the build: run with `make test-timing`"]
fn payload_members() {
    time_up_to_the_input_limit("payload members", |n| {
        signed(|_, payload| {
            for name in names(n) {
                payload[name.as_str()] = json!(0);
            }
        })
    });
}

/// In a `#[cfg(test)]` module so that the workspace's panic lints exempt it, as they do
/// test functions (docs/reviews/milestone-0.md, gap 1).
#[cfg(test)]
mod helpers {
    use std::time::Instant;

    use time::macros::datetime;
    use vcrd_core::{Context, FixedClock, Limits, Registry, verify};

    use super::support::timing::{BUDGET, DIVISORS, least_of_runs, require_optimized_build};

    /// `n` distinct names, short, in hexadecimal: none is a name the credential has
    /// already, or one RFC 7515 registers.
    pub fn names(n: usize) -> Vec<String> {
        (0..n).map(|i| format!("{i:x}")).collect()
    }

    /// Times verify of the credentials from `credential`, with `n` names, at each fraction
    /// of `Limits::max_input_bytes`, each holding as many names as fit; prints each least
    /// time, and holds the credential at the limit to [`BUDGET`].
    pub fn time_up_to_the_input_limit(kind: &str, credential: impl Fn(usize) -> Vec<u8>) {
        require_optimized_build();
        let limit = Limits::default().max_input_bytes;
        // Each value takes at least a byte, so no input within the limit holds this many.
        let limits = Limits {
            max_values: limit,
            ..Limits::default()
        };
        let ctx = Context::builder(FixedClock(datetime!(2026-10-01 0:00 UTC)))
            .limits(limits)
            .build();
        let registry = Registry::builtin();
        for divisor in DIVISORS {
            let (bytes, names) = largest(limit / divisor, &credential);
            let least = least_of_runs(|| {
                let start = Instant::now();
                let report = verify(&bytes, &ctx, &registry);
                let elapsed = start.elapsed();
                // Nothing refused for its size, so that the loops ran over every name.
                let parse: Vec<_> = report.parse.findings().iter().map(|f| f.code).collect();
                assert!(parse.is_empty(), "{kind}: {parse:?}");
                elapsed
            });
            println!("{kind}: {names} names, {} bytes: {least:?}", bytes.len());
            if divisor == 1 {
                assert!(least <= BUDGET, "{kind}: {least:?}, over {BUDGET:?}");
            }
        }
    }

    /// The credential from `credential` with the most names that is at most `bytes` long,
    /// and how many names it has: a binary search, since each name adds at least a byte.
    fn largest(bytes: usize, credential: impl Fn(usize) -> Vec<u8>) -> (Vec<u8>, usize) {
        let (mut low, mut high) = (0, bytes);
        while low < high {
            let middle = (low + high).div_ceil(2);
            if credential(middle).len() <= bytes {
                low = middle;
            } else {
                high = middle - 1;
            }
        }
        (credential(low), low)
    }
}
