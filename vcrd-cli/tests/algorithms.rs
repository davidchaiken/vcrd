//! `--algorithms`: the caller's allowlist, read by verify. A name that cannot be allowed
//! is a caller error, exit 1 (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-11-28).

#[cfg(test)]
mod support;

use support::{EXAMPLE, NOW, json, vcrd};
use vcrd_core::AlgorithmAllowlist;

/// Each value of `--algorithms` that cannot be an allowlist, with its names split at the
/// commas: the caller error is core's, for those names.
#[test]
fn a_list_that_cannot_be_allowed_is_a_caller_error_with_cores_message() {
    for value in [
        "es256",
        "none",
        "",
        "ES256,,Ed25519",
        "RSA-OAEP",
        "Ed25519,ed448,none",
    ] {
        let names: Vec<&str> = value.split(',').collect();
        let expected = AlgorithmAllowlist::new(&names).unwrap_err().to_string();
        let out = json(
            vcrd().args(["verify", EXAMPLE, "--now", NOW, "--algorithms", value]),
            1,
        );
        assert_eq!(out["status"], "caller_error", "{value:?} {out}");
        assert_eq!(
            out["error"]["code"], "algorithms_invalid",
            "{value:?} {out}"
        );
        assert_eq!(
            out["error"]["message"],
            format!("--algorithms: {expected}"),
            "{value:?}"
        );
        assert_eq!(
            out["phases"]["parse"]["outcome"], "not_reached",
            "{value:?}"
        );
    }
}

/// Comma-separated names and a repeated flag make one list.
#[test]
fn commas_and_a_repeated_flag_make_one_list() {
    let output = |args: &[&str]| {
        let output = vcrd()
            .args(["verify", EXAMPLE, "--now", NOW, "--format", "json"])
            .args(args)
            .output()
            .unwrap();
        (
            output.status.code(),
            String::from_utf8(output.stdout).unwrap(),
        )
    };
    for (commas, repeated) in [
        (
            &["--algorithms", "es256,none"][..],
            &["--algorithms", "es256", "--algorithms", "none"][..],
        ),
        (
            &["--algorithms", "Ed25519,EdDSA"],
            &["--algorithms", "Ed25519", "--algorithms", "EdDSA"],
        ),
    ] {
        assert_eq!(output(commas), output(repeated), "{commas:?}");
    }
}

#[test]
fn registered_names_are_accepted() {
    json(
        vcrd().args([
            "verify",
            EXAMPLE,
            "--now",
            NOW,
            "--algorithms",
            "Ed25519,EdDSA",
        ]),
        0,
    );
}

/// Inspect ignores the flag, as it ignores the key options.
#[test]
fn inspect_ignores_the_flag() {
    json(
        vcrd().args(["inspect", EXAMPLE, "--now", NOW, "--algorithms", "none"]),
        0,
    );
}
