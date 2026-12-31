//! The caller's algorithm allowlist: the algorithms verification may accept, which the
//! caller decides and the credential never does (REQUIREMENTS §10; DEVELOPMENT-PLAN.md,
//! milestone 2, decided 2026-11-28).
//!
//! Only the algorithms' names and the caller's policy are here. Each proof suite
//! verifies its own algorithms: the JWS algorithms in `suites/jws.rs`.

use std::fmt;

/// The JWS algorithms of IANA's "JSON Web Signature and Encryption Algorithms" registry
/// (<https://www.iana.org/assignments/jose/jose.xhtml>), in its order, read on
/// 2026-11-28 and again on 2026-12-11, in milestone 2's review, from the page last updated
/// 2026-11-16: the entries whose usage location is
/// `alg` and whose description is a signature or MAC algorithm. No column of the
/// registry separates JWS from JWE, both being `alg`, so the JWE key-management names,
/// the `enc` names, and WebCrypto's `JWK` names (`RS1` and `HS1`, prohibited) are left
/// out by their descriptions. The `ML-DSA` names are RFC 9964's, for JWS with its key
/// type `AKP`.
///
/// Compiled whether or not the build has the `jws` feature, since every build's
/// [`Context`](crate::Context) can hold an allowlist. Rereading the registry is
/// maintenance (DEVELOPMENT-PLAN.md, milestone 6, the maintenance document).
pub const JWS_ALGORITHMS: &[&str] = &[
    "HS256",
    "HS384",
    "HS512",
    "RS256",
    "RS384",
    "RS512",
    "ES256",
    "ES384",
    "ES512",
    "PS256",
    "PS384",
    "PS512",
    "none",
    "EdDSA",
    "ES256K",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
    "Ed25519",
    "Ed448",
];

/// When vcrd read the registry. A caller error names it, so that a name registered since
/// explains itself.
pub const JWS_ALGORITHMS_READ: &str = "2026-12-11";

/// Always rejected, and never a policy question (ARCHITECTURE §8), so never allowed.
const NONE: &str = "none";

/// The algorithms a caller allows (REQUIREMENTS §10): registered JWS algorithm names,
/// each once, in the caller's order. Without an allowlist, every algorithm vcrd supports
/// is allowed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlgorithmAllowlist {
    names: Vec<&'static str>,
}

/// Why names are not an allowlist: a caller error (ARCHITECTURE §6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AllowlistError {
    /// No names: an allowlist of none would allow nothing.
    NoNames,
    /// Names that cannot be allowed, each once, in the caller's order.
    Names(Vec<NameProblem>),
}

/// A name that cannot be allowed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NameProblem {
    /// An empty name, such as one between two commas.
    Empty,
    /// `none`, which vcrd always rejects (ARCHITECTURE §8).
    None,
    /// Not in [`JWS_ALGORITHMS`]. `suggestion` is the registered name it matches but for
    /// case, which RFC 7515 §4.1.1 makes significant, unless that name is `none`.
    Unregistered {
        name: String,
        suggestion: Option<&'static str>,
    },
}

impl AlgorithmAllowlist {
    /// The allowlist of `names`, each a registered JWS algorithm other than `none`.
    /// Every name that is not is reported, once.
    ///
    /// Quadratic in the names refused, as each is compared with those already refused;
    /// the caller's own settings hold them: the command line, the environment or the
    /// configuration file. The names allowed are at most [`JWS_ALGORITHMS`].
    pub fn new<I>(names: I) -> Result<Self, AllowlistError>
    where
        I: IntoIterator,
        I::Item: AsRef<str>,
    {
        let mut allowed: Vec<&'static str> = Vec::new();
        let mut problems: Vec<NameProblem> = Vec::new();
        let mut any = false;
        for name in names {
            any = true;
            let name = name.as_ref();
            let problem = match JWS_ALGORITHMS
                .iter()
                .find(|&&registered| registered == name)
            {
                Some(&NONE) => NameProblem::None,
                Some(&registered) => {
                    if !allowed.contains(&registered) {
                        allowed.push(registered);
                    }
                    continue;
                }
                None if name.is_empty() => NameProblem::Empty,
                None => NameProblem::Unregistered {
                    name: name.to_owned(),
                    suggestion: JWS_ALGORITHMS.iter().copied().find(|&registered| {
                        registered != NONE && registered.eq_ignore_ascii_case(name)
                    }),
                },
            };
            if !problems.contains(&problem) {
                problems.push(problem);
            }
        }
        if !any {
            Err(AllowlistError::NoNames)
        } else if !problems.is_empty() {
            Err(AllowlistError::Names(problems))
        } else {
            Ok(AlgorithmAllowlist { names: allowed })
        }
    }

    /// The names allowed, each once, in the caller's order.
    pub fn names(&self) -> &[&'static str] {
        &self.names
    }
}

impl fmt::Display for AllowlistError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AllowlistError::NoNames => {
                write!(
                    f,
                    "no algorithms named: an allowlist of none would allow nothing"
                )
            }
            AllowlistError::Names(problems) => {
                let problems: Vec<String> = problems.iter().map(ToString::to_string).collect();
                let allowable: Vec<&str> = JWS_ALGORITHMS
                    .iter()
                    .copied()
                    .filter(|&name| name != NONE)
                    .collect();
                write!(
                    f,
                    "{}. Names allowed (but not necessarily supported) are IANA's JWS algorithms as \
                     of {JWS_ALGORITHMS_READ}: {}",
                    problems.join("; "),
                    allowable.join(", ")
                )
            }
        }
    }
}

impl std::error::Error for AllowlistError {}

impl fmt::Display for NameProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NameProblem::Empty => write!(f, "an empty name"),
            NameProblem::None => write!(
                f,
                "\"none\" is never allowed: vcrd always rejects an Unsecured JWS (RFC 7518 §3.6)"
            ),
            NameProblem::Unregistered {
                name,
                suggestion: Some(registered),
            } => write!(
                f,
                "{name:?} is not a JWS algorithm: names are case-sensitive (RFC 7515 §4.1.1), \
                 and the registered name is {registered:?}"
            ),
            NameProblem::Unregistered {
                name,
                suggestion: None,
            } => write!(f, "{name:?} is not a JWS algorithm in IANA's registry"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The registered names that may be allowed: all but `none`.
    fn allowable() -> impl DoubleEndedIterator<Item = &'static str> {
        JWS_ALGORITHMS.iter().copied().filter(|&name| name != NONE)
    }

    #[test]
    fn allows_each_registered_name_but_none() {
        for name in allowable() {
            let list = AlgorithmAllowlist::new([name]);
            assert_eq!(
                list.as_ref().map(AlgorithmAllowlist::names),
                Ok(&[name][..])
            );
        }
        assert_eq!(
            AlgorithmAllowlist::new([NONE]),
            Err(AllowlistError::Names(vec![NameProblem::None]))
        );
    }

    #[test]
    fn keeps_each_name_once_in_the_callers_order() {
        let reversed: Vec<&str> = allowable().rev().collect();
        let list = AlgorithmAllowlist::new(reversed.iter().chain(&reversed)).unwrap();
        assert_eq!(list.names(), reversed.as_slice());
    }

    /// Names are case-sensitive (RFC 7515 §4.1.1), so a name in another case is not
    /// registered, and the registered one is suggested, except `none`. The suggestion is
    /// unambiguous only while no two registered names differ in case alone.
    #[test]
    fn suggests_the_registered_name_for_one_in_another_case() {
        for (i, a) in JWS_ALGORITHMS.iter().enumerate() {
            for b in &JWS_ALGORITHMS[i + 1..] {
                assert!(!a.eq_ignore_ascii_case(b), "{a} {b}");
            }
        }
        for &registered in JWS_ALGORITHMS {
            for name in [
                registered.to_ascii_lowercase(),
                registered.to_ascii_uppercase(),
            ] {
                if name == registered {
                    continue;
                }
                let suggestion = (registered != NONE).then_some(registered);
                assert_eq!(
                    AlgorithmAllowlist::new([&name]),
                    Err(AllowlistError::Names(vec![NameProblem::Unregistered {
                        name: name.clone(),
                        suggestion
                    }])),
                    "{name}"
                );
            }
        }
    }

    /// Each name refused is reported once, in the caller's order, whatever else is
    /// allowed. `RSA-OAEP` is in IANA's registry as a JWE algorithm.
    #[test]
    fn refuses_none_an_empty_name_and_a_name_not_registered() {
        let names = ["Ed25519", "", "none", "RSA-OAEP", "", "none", "ES256"];
        assert_eq!(
            AlgorithmAllowlist::new(names),
            Err(AllowlistError::Names(vec![
                NameProblem::Empty,
                NameProblem::None,
                NameProblem::Unregistered {
                    name: "RSA-OAEP".to_owned(),
                    suggestion: None
                },
            ]))
        );
        assert_eq!(
            AlgorithmAllowlist::new(Vec::<&str>::new()),
            Err(AllowlistError::NoNames)
        );
    }

    /// The message names each problem, the date the registry was read, and every name
    /// that may be allowed.
    #[test]
    fn the_message_names_each_problem_and_the_names_that_may_be_allowed() {
        let message = AlgorithmAllowlist::new(["es256", "none"])
            .unwrap_err()
            .to_string();
        let (problems, names) = message.split_once(". ").unwrap();
        assert!(problems.contains("\"es256\""), "{message}");
        assert!(problems.contains("\"ES256\""), "{message}");
        assert!(problems.contains("\"none\" is never allowed"), "{message}");
        assert!(names.contains(JWS_ALGORITHMS_READ), "{message}");
        let (_, listed) = names.rsplit_once(": ").unwrap();
        assert_eq!(
            listed.split(", ").collect::<Vec<_>>(),
            allowable().collect::<Vec<_>>()
        );
    }
}
