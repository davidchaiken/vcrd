//! The caller-supplied key set: a JWK Set (RFC 7517 §5) the caller passes in, from which
//! the caller-supplied key is chosen (ARCHITECTURE §8; DEVELOPMENT-PLAN.md, milestone 2,
//! decided 2026-11-18 and 2026-11-24).

use std::collections::BTreeMap;
use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::context::Limits;
use crate::finding::{
    Attribution, Finding, FindingDetail, JwkProblem, KeySetMemberProblem, MemberRef, Severity,
    WeakKeyCriterion,
};
use crate::json::{self, Json};
use crate::keys::{HMAC_ALGORITHMS, Jwk, PRIVATE_MEMBERS, PublicKey, SymmetricKey, Unusable};
use crate::redact::ClaimValue;
use crate::registry::KeyType;
use crate::report::{Origin, Phase};

/// A JWK Set the caller supplies (RFC 7517 §5): the members vcrd uses, and the problems
/// found in it. A set, unordered: `index` only names a member, by its position in the file.
/// Its `Debug` shows no key material.
#[derive(Clone, Default)]
pub struct KeySet {
    /// Without those RFC 7517 §5 says to ignore, and those holding weak keys.
    pub(crate) members: Vec<KeySetMember>,
    /// With [`KeySetChecks::Strict`], none: a set with any is rejected.
    problems: Problems,
    pub(crate) checks: KeySetChecks,
    /// Where the set came from, when the access mode says.
    origin: Option<Origin>,
    /// The length of what was read, in bytes.
    bytes: usize,
    /// The JWKs in `keys`, each kept, ignored or set aside as weak.
    jwks: usize,
}

/// What the result says of the caller's key set (DEVELOPMENT-PLAN.md, milestone 3,
/// decided 2026-12-13).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeySetSummary {
    /// Where the set came from, when the access mode says.
    pub origin: Option<Origin>,
    /// The length of what was read, in bytes.
    pub bytes: usize,
    /// The JWKs in its `keys`, those ignored or set aside as weak included.
    pub members: usize,
    pub checks: KeySetChecks,
}

/// How the caller's key set is checked, `--key-set-checks` (DEVELOPMENT-PLAN.md, milestone
/// 2, decided 2026-11-24). Strict rejects a set with any [`KeySetProblem`], and makes a
/// member that is not eligible of one whose `kid` is not the header's or whose `alg`
/// names the declared algorithm by its other name. Lenient warns of each, and uses the
/// rest of the set.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum KeySetChecks {
    #[default]
    Strict,
    Lenient,
}

/// A problem found when the caller's key set is read: with [`KeySetChecks::Strict`], the
/// set is rejected; with lenient, each is a warning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeySetProblem {
    /// A member RFC 7517 §5 says to ignore.
    MemberIgnored {
        index: usize,
        kid: Option<String>,
        problem: KeySetMemberProblem,
    },
    /// A member with private or secret parameters.
    PrivateParameters {
        index: usize,
        kid: Option<String>,
        parameters: Vec<&'static str>,
    },
    /// One `kid` on two or more different keys of one key type (RFC 7517 §4.5).
    KidRepeated {
        kid: String,
        kty: String,
        crv: Option<String>,
        members: Vec<usize>,
    },
    /// A member holding a weak key (ARCHITECTURE §8, "Weak keys").
    WeakKey {
        index: usize,
        kid: Option<String>,
        criterion: WeakKeyCriterion,
    },
}

/// The problems found in a key set, by kind. Each is counted as it is found, and only the
/// first of its kind are kept, so that a set with many takes little more memory than one
/// with few (DEVELOPMENT-PLAN.md, milestone 3, decided 2026-12-28).
#[derive(Clone, Debug, Default)]
struct Problems {
    /// The members RFC 7517 §5 says to ignore.
    ignored: Counted,
    /// The members with private parameters (decided 2026-11-24).
    private: Counted,
    /// Each `kid` on two or more different keys of one key type (decided 2026-11-24).
    kids: Counted,
    /// The members holding weak keys, which are not used (decided 2026-11-29).
    weak: Counted,
}

/// The problems of one kind: how many there are, and the first of them, each with the
/// position in `keys` of its first member, in the order of those positions.
#[derive(Clone, Debug, Default)]
struct Counted {
    total: usize,
    first: Vec<(usize, KeySetProblem)>,
}

/// One member vcrd keeps: a JWK, with the parameters that constrain its use (RFC 7517
/// §4.2–4.4).
#[derive(Clone)]
pub(crate) struct KeySetMember {
    /// Its position in `keys`, from 0.
    pub index: usize,
    pub kid: Option<String>,
    pub alg: Option<String>,
    /// `use` (RFC 7517 §4.2).
    pub key_use: Option<String>,
    pub key_ops: Option<Vec<String>>,
    pub key: MemberKey,
    /// The private or secret parameters it carries, besides an `oct` key's `k`.
    pub private_parameters: Vec<&'static str>,
}

/// A member's key.
#[derive(Clone)]
pub(crate) enum MemberKey {
    /// An asymmetric key's public parameters, and the key, when vcrd can use it. Boxed,
    /// as it is many times the size of the other variant.
    Public(Box<Jwk>),
    /// A symmetric key (RFC 7518 §6.4): `k` as written, which the result shows only as the
    /// caller's designations allow, and the key it encodes.
    Symmetric { k: ClaimValue, key: SymmetricKey },
}

/// Why bytes are not a key set vcrd can use: a caller error (ARCHITECTURE §6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeySetError {
    /// More than `Limits::max_key_set_bytes`, checked before anything is parsed.
    TooLarge { limit: usize, found: usize },
    /// Nested deeper than `Limits::max_depth`, checked before anything is parsed.
    TooDeep { limit: usize, found: usize },
    /// Not JSON; `message` is the parser's.
    NotJson { message: String },
    /// JSON, but not a JWK Set.
    NotJwkSet(NotJwkSet),
    /// A JWK Set with problems, which [`KeySetChecks::Strict`] rejects: how many, and the
    /// first of them by the position of each one's first member, at most
    /// `Limits::max_examples`.
    Rejected {
        total: usize,
        problems: Vec<KeySetProblem>,
    },
}

/// What was found in place of a JWK Set (RFC 7517 §5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NotJwkSet {
    /// Not an object; `found` is its JSON type.
    NotObject { found: &'static str },
    /// A single JWK: an object with `kty` and no `keys`.
    SingleJwk,
    /// An object with neither `keys` nor `kty`.
    KeysMissing,
    /// `keys` is not an array; `found` is its JSON type.
    KeysNotArray { found: &'static str },
    /// `keys` appears more than once (RFC 7517 §5 applies §4's rule on parameter names).
    KeysRepeated,
}

impl KeySet {
    /// Reads a JWK Set, its size and depth checked against `limits` before it is
    /// parsed (ARCHITECTURE §4). With [`KeySetChecks::Strict`], a set with problems is
    /// rejected; with lenient, the set is used without the members RFC 7517 §5 says to
    /// ignore and those holding weak keys, and the problems are reported as warnings.
    pub fn parse(
        bytes: &[u8],
        limits: &Limits,
        checks: KeySetChecks,
    ) -> Result<KeySet, KeySetError> {
        if bytes.len() > limits.max_key_set_bytes {
            return Err(KeySetError::TooLarge {
                limit: limits.max_key_set_bytes,
                found: bytes.len(),
            });
        }
        let depth = json::extent(bytes).depth;
        if depth > limits.max_depth {
            return Err(KeySetError::TooDeep {
                limit: limits.max_depth,
                found: depth,
            });
        }
        let json = Json::parse(bytes).map_err(|e| KeySetError::NotJson {
            message: e.to_string(),
        })?;
        let not_set = |found| Err(KeySetError::NotJwkSet(found));
        // The JWK Set's own JSON members, which RFC 7517 §5 calls parameters.
        let Some(parameters) = json.members() else {
            return not_set(NotJwkSet::NotObject {
                found: json.type_name(),
            });
        };
        let keys: Vec<&Json> = parameters
            .iter()
            .filter(|m| m.name == "keys")
            .map(|m| &m.value)
            .collect();
        let items = match keys[..] {
            [] if json.get("kty").is_some() => return not_set(NotJwkSet::SingleJwk),
            [] => return not_set(NotJwkSet::KeysMissing),
            [Json::Array(items)] => items,
            [other] => {
                return not_set(NotJwkSet::KeysNotArray {
                    found: other.type_name(),
                });
            }
            [_, _, ..] => return not_set(NotJwkSet::KeysRepeated),
        };
        let mut set = KeySet {
            checks,
            bytes: bytes.len(),
            jwks: items.len(),
            ..KeySet::default()
        };
        for (index, item) in items.iter().enumerate() {
            let member = match member(index, item, limits) {
                Ok(member) => member,
                Err(problem) => {
                    set.problems.ignored.add(limits, index, || problem);
                    continue;
                }
            };
            if let Some(criterion) = member.weakness() {
                let kid = member.kid;
                set.problems
                    .weak
                    .add(limits, index, || KeySetProblem::WeakKey {
                        index,
                        kid,
                        criterion,
                    });
                continue;
            }
            if !member.private_parameters.is_empty() {
                set.problems
                    .private
                    .add(limits, index, || KeySetProblem::PrivateParameters {
                        index,
                        kid: member.kid.clone(),
                        parameters: member.private_parameters.clone(),
                    });
            }
            set.members.push(member);
        }
        set.problems.kids = kids_repeated(&set.members, limits);
        if checks == KeySetChecks::Strict && set.problems.total() > 0 {
            return Err(set.problems.rejection(limits));
        }
        Ok(set)
    }

    /// The set with its origin, which the access mode supplies and the result reports.
    pub fn with_origin(mut self, origin: Origin) -> KeySet {
        self.origin = Some(origin);
        self
    }

    /// What the result says of the set.
    pub fn summary(&self) -> KeySetSummary {
        KeySetSummary {
            origin: self.origin.clone(),
            bytes: self.bytes,
            members: self.jwks,
            checks: self.checks,
        }
    }

    /// The warnings about the set itself, one for each kind, by the position of the first
    /// member each names, attributed to caller policy, the set being the caller's: with
    /// lenient checks, the problems, which strict checks reject; with either, the keys that
    /// two or more members hold (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-11-18 and
    /// 2026-11-24). `limits` bounds the examples of repeated keys; those of a problem were
    /// bounded when the set was read.
    pub(crate) fn findings(&self, limits: &Limits) -> Vec<Finding> {
        let warning = |total, examples| {
            Finding::counted(
                Phase::Verify,
                Attribution::Policy,
                Severity::Warning,
                total,
                examples,
            )
        };
        let mut findings: Vec<(usize, Finding)> = Vec::new();
        for kind in self.problems.kinds() {
            let examples = kind.first.iter().map(|(_, p)| p.detail()).collect();
            if let (Some((first, _)), Some(finding)) =
                (kind.first.first(), warning(kind.total, examples))
            {
                findings.push((*first, finding));
            }
        }
        let mut repeated = self.public_keys_repeated();
        repeated.extend(self.hmac_keys_repeated());
        repeated.sort_by_key(|key| key.holders.first().copied());
        let named = repeated.iter().take(limits.max_examples.max(1));
        let examples = named.map(|key| self.repeated_detail(key)).collect();
        if let (Some(first), Some(finding)) = (
            repeated.first().and_then(|key| self.holders(key).next()),
            warning(repeated.len(), examples),
        ) {
            findings.push((first.index, finding));
        }
        findings.sort_by_key(|(first, _)| *first);
        findings.into_iter().map(|(_, finding)| finding).collect()
    }

    /// Each public key that two or more members hold, by thumbprint, in the order of the
    /// first member holding each.
    fn public_keys_repeated(&self) -> Vec<RepeatedKey> {
        let thumbprints = self.members.iter().enumerate().filter_map(|(p, m)| {
            let MemberKey::Public(jwk) = &m.key else {
                return None;
            };
            Some((p, jwk.thumbprint.as_str()))
        });
        repeated_positions(thumbprints)
            .into_iter()
            .map(|holders| RepeatedKey {
                holders,
                algorithms: None,
            })
            .collect()
    }

    /// Each set of `oct` members that hold one key under some HMAC algorithm, with the
    /// algorithms under which they do, in the order of each set's first member and then of
    /// its first algorithm: HMAC makes different `k` one key when their block keys are equal
    /// (RFC 2104 §2; DEVELOPMENT-PLAN.md, milestone 2, decided 2026-12-04). Members with the
    /// same `k` hold one key under every HMAC algorithm.
    fn hmac_keys_repeated(&self) -> Vec<RepeatedKey> {
        // Each set of members, with where it was first found and its algorithms.
        let mut sets: BTreeMap<Vec<usize>, (usize, Vec<&'static str>)> = BTreeMap::new();
        for algorithm in HMAC_ALGORITHMS {
            let block_keys = self.members.iter().enumerate().filter_map(|(p, m)| {
                let MemberKey::Symmetric { key, .. } = &m.key else {
                    return None;
                };
                Some((p, key.hmac_block_key(algorithm)?))
            });
            for holders in repeated_positions(block_keys) {
                let found = sets.len();
                let (_, algorithms) = sets.entry(holders).or_insert((found, Vec::new()));
                algorithms.push(algorithm);
            }
        }
        let mut sets: Vec<_> = sets.into_iter().collect();
        sets.sort_by_key(|(holders, (found, _))| (holders.first().copied(), *found));
        sets.into_iter()
            .map(|(holders, (_, algorithms))| RepeatedKey {
                holders,
                algorithms: Some(algorithms),
            })
            .collect()
    }

    /// The members holding a repeated key.
    fn holders<'a>(&'a self, key: &'a RepeatedKey) -> impl Iterator<Item = &'a KeySetMember> {
        key.holders.iter().filter_map(|&p| self.members.get(p))
    }

    /// A repeated key, as `verify.key_set_key_repeated` names it.
    fn repeated_detail(&self, key: &RepeatedKey) -> FindingDetail {
        let thumbprint = self.holders(key).next().and_then(|m| match &m.key {
            MemberKey::Public(jwk) => Some(jwk.thumbprint.clone()),
            MemberKey::Symmetric { .. } => None,
        });
        FindingDetail::KeySetKeyRepeated {
            thumbprint,
            members: self.holders(key).map(KeySetMember::reference).collect(),
            algorithms: key.algorithms.clone(),
        }
    }
}

/// A key that two or more members hold.
struct RepeatedKey {
    /// The members' positions in [`KeySet::members`], in order.
    holders: Vec<usize>,
    /// For a symmetric key, the HMAC algorithms under which they hold one key.
    algorithms: Option<Vec<&'static str>>,
}

impl Problems {
    /// Each kind. Of two problems with the same first member, the one whose kind comes
    /// first here is named first.
    fn kinds(&self) -> [&Counted; 4] {
        [&self.ignored, &self.private, &self.kids, &self.weak]
    }

    fn total(&self) -> usize {
        self.kinds()
            .iter()
            .fold(0, |total, kind| total.saturating_add(kind.total))
    }

    /// The error for a set with these problems, under [`KeySetChecks::Strict`]. The first of
    /// all the problems are among the first of each kind.
    fn rejection(&self, limits: &Limits) -> KeySetError {
        let mut first: Vec<&(usize, KeySetProblem)> =
            self.kinds().iter().flat_map(|kind| &kind.first).collect();
        first.sort_by_key(|(index, _)| *index);
        KeySetError::Rejected {
            total: self.total(),
            problems: first
                .into_iter()
                .take(limits.max_examples)
                .map(|(_, problem)| problem.clone())
                .collect(),
        }
    }
}

impl Counted {
    /// Counts a problem whose first member is at `index`, which is after those of the
    /// problems already counted. Keeps it when fewer than `Limits::max_examples` are kept,
    /// and always keeps the first, which a warning names even with no examples.
    fn add(&mut self, limits: &Limits, index: usize, problem: impl FnOnce() -> KeySetProblem) {
        self.total = self.total.saturating_add(1);
        if self.first.is_empty() || self.first.len() < limits.max_examples {
            self.first.push((index, problem()));
        }
    }
}

impl KeySetProblem {
    /// The problem as a warning's detail, with [`KeySetChecks::Lenient`].
    fn detail(&self) -> FindingDetail {
        match self.clone() {
            KeySetProblem::MemberIgnored {
                index,
                kid,
                problem,
            } => FindingDetail::KeySetMemberIgnored {
                index,
                kid,
                problem,
            },
            KeySetProblem::PrivateParameters {
                index,
                kid,
                parameters,
            } => FindingDetail::KeySetPrivateKey {
                index,
                kid,
                parameters,
            },
            KeySetProblem::KidRepeated {
                kid,
                kty,
                crv,
                members,
            } => FindingDetail::KeySetKidRepeated {
                kid,
                kty,
                crv,
                members: members.into(),
            },
            KeySetProblem::WeakKey {
                index,
                kid,
                criterion,
            } => FindingDetail::KeySetWeakKey {
                index,
                kid,
                criterion,
            },
        }
    }
}

impl KeySetMember {
    /// The member as the result names it.
    pub(crate) fn reference(&self) -> MemberRef {
        MemberRef {
            index: self.index,
            kid: self.kid.clone(),
        }
    }

    /// Whether the two members hold one key: by RFC 7638 thumbprint, or, for symmetric
    /// keys, by `k`.
    pub(crate) fn same_key(&self, other: &KeySetMember) -> bool {
        match (&self.key, &other.key) {
            (MemberKey::Public(a), MemberKey::Public(b)) => a.thumbprint == b.thumbprint,
            (MemberKey::Symmetric { k: a, .. }, MemberKey::Symmetric { k: b, .. }) => a == b,
            _ => false,
        }
    }

    /// Which of its key's weak-key criteria the member's key meets, if any: the check
    /// every key source shares (ARCHITECTURE §8, "Weak keys").
    fn weakness(&self) -> Option<WeakKeyCriterion> {
        match &self.key {
            MemberKey::Public(jwk) => jwk.key.as_ref().ok().and_then(PublicKey::weakness),
            MemberKey::Symmetric { .. } => None,
        }
    }

    /// The member's key type: its `kty`, and its `crv` where it has one.
    pub(crate) fn key_type(&self) -> KeyType<'_> {
        match &self.key {
            MemberKey::Public(jwk) => {
                let parameter = |name| {
                    jwk.public
                        .members
                        .iter()
                        .find(|(n, _)| *n == name)
                        .map(|(_, v)| v.as_str())
                };
                KeyType {
                    kty: parameter("kty").unwrap_or_default(),
                    crv: parameter("crv"),
                }
            }
            MemberKey::Symmetric { .. } => KeyType {
                kty: "oct",
                crv: None,
            },
        }
    }
}

/// Of values with their positions, in order, the positions of each value that appears more
/// than once, in the order the values first appear. By map, as a key set may have thousands
/// of members (DEVELOPMENT-PLAN.md, milestone 3, decided 2026-12-26).
fn repeated_positions<T: Ord>(values: impl Iterator<Item = (usize, T)>) -> Vec<Vec<usize>> {
    let mut positions: BTreeMap<T, Vec<usize>> = BTreeMap::new();
    for (position, value) in values {
        positions.entry(value).or_default().push(position);
    }
    let mut repeated: Vec<Vec<usize>> = positions
        .into_values()
        .filter(|positions| positions.len() > 1)
        .collect();
    // Each position is one value's, so the first positions differ, and order the values.
    repeated.sort_unstable();
    repeated
}

/// Each `kid` that two or more different keys of one key type share, from its first member
/// (RFC 7517 §4.5). Members that share a `kid` and differ in key type are alternatives, and
/// members with one key repeat it, not the `kid`.
fn kids_repeated(members: &[KeySetMember], limits: &Limits) -> Counted {
    let kids = members.iter().enumerate();
    let kids = kids.filter_map(|(p, m)| Some((p, (m.kid.as_deref()?, m.key_type()))));
    let mut repeated = Counted::default();
    for positions in repeated_positions(kids) {
        let alike = || positions.iter().filter_map(|&p| members.get(p));
        let Some(first) = alike().next() else {
            continue;
        };
        if alike().all(|m| m.same_key(first)) {
            continue;
        }
        repeated.add(limits, first.index, || {
            let key_type = first.key_type();
            KeySetProblem::KidRepeated {
                kid: first.kid.clone().unwrap_or_default(),
                kty: key_type.kty.to_owned(),
                crv: key_type.crv.map(str::to_owned),
                members: alike().map(|m| m.index).collect(),
            }
        });
    }
    repeated
}

/// One member of `keys`, or why RFC 7517 §5 says to ignore it, as a problem of the set's.
/// The member is a JWK, whose own JSON members RFC 7517 §4 calls parameters.
fn member(index: usize, json: &Json, limits: &Limits) -> Result<KeySetMember, KeySetProblem> {
    let kid_text = json.get("kid").and_then(Json::as_str).map(str::to_owned);
    let ignored = |problem| KeySetProblem::MemberIgnored {
        index,
        kid: kid_text.clone(),
        problem,
    };
    let Some(parameters) = json.members() else {
        return Err(ignored(KeySetMemberProblem::NotObject));
    };
    // RFC 7517 §4 lets a parser reject a JWK whose parameter names repeat.
    let names = parameters.iter().enumerate();
    let repeated = repeated_positions(names.map(|(p, parameter)| (p, parameter.name.as_str())));
    let first = repeated.first().and_then(|positions| positions.first());
    if let Some(parameter) = first.and_then(|&p| parameters.get(p)) {
        return Err(ignored(KeySetMemberProblem::ParameterRepeated {
            parameter: parameter.name.clone(),
        }));
    }
    let string = |parameter: &'static str| match json.get(parameter) {
        None => Ok(None),
        Some(value) => value
            .as_str()
            .map(|s| Some(s.to_owned()))
            .ok_or_else(|| ignored(KeySetMemberProblem::ParameterInvalid { parameter })),
    };
    let kid = string("kid")?;
    let alg = string("alg")?;
    let key_use = string("use")?;
    let key_ops = match json.get("key_ops") {
        None => None,
        Some(Json::Array(ops)) => Some(
            ops.iter()
                .map(|op| op.as_str().map(str::to_owned))
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| {
                    ignored(KeySetMemberProblem::ParameterInvalid {
                        parameter: "key_ops",
                    })
                })?,
        ),
        Some(_) => {
            return Err(ignored(KeySetMemberProblem::ParameterInvalid {
                parameter: "key_ops",
            }));
        }
    };
    let symmetric = json.get("kty").and_then(Json::as_str) == Some("oct");
    let key = if symmetric {
        let (k, text) = match json.get("k") {
            Some(Json::Scalar(k)) => match k.as_str() {
                Some(text) => (k, text),
                None => {
                    return Err(ignored(KeySetMemberProblem::ParameterMissing {
                        parameter: "k",
                    }));
                }
            },
            _ => {
                return Err(ignored(KeySetMemberProblem::ParameterMissing {
                    parameter: "k",
                }));
            }
        };
        // Strict base64url (RFC 7518 §6.4.1; RFC 7515 §2): `URL_SAFE_NO_PAD` refuses
        // padding, stray trailing bits and any other alphabet, so that one key has one
        // spelling (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-12-04).
        let Ok(octets) = URL_SAFE_NO_PAD.decode(text) else {
            return Err(ignored(KeySetMemberProblem::KeyInvalid));
        };
        MemberKey::Symmetric {
            k: k.clone(),
            key: SymmetricKey::new(octets),
        }
    } else {
        let jwk = Jwk::parse(json, limits).map_err(|problem| {
            ignored(match problem {
                JwkProblem::NotObject => KeySetMemberProblem::NotObject,
                JwkProblem::KtyMissing => KeySetMemberProblem::KtyMissing,
                JwkProblem::KtyUnknown { kty } => KeySetMemberProblem::KtyUnknown { kty },
                JwkProblem::MemberMissing { member } => {
                    KeySetMemberProblem::ParameterMissing { parameter: member }
                }
                // `oct` is read above, so `Jwk::parse` does not see it.
                JwkProblem::Symmetric | JwkProblem::KeyInvalid => KeySetMemberProblem::KeyInvalid,
            })
        })?;
        // A value out of the supported range, which RFC 7517 §5 says to ignore
        // (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-12-01).
        if let Err(Unusable::TooLarge { bits, limit }) = jwk.key {
            return Err(ignored(KeySetMemberProblem::ModulusTooLarge {
                bits,
                limit,
            }));
        }
        MemberKey::Public(Box::new(jwk))
    };
    // An `oct` key's `k` is the key itself, not a private parameter beside it.
    let private_parameters = PRIVATE_MEMBERS
        .iter()
        .copied()
        .filter(|&parameter| !(symmetric && parameter == "k") && json.get(parameter).is_some())
        .collect();
    Ok(KeySetMember {
        index,
        kid,
        alg,
        key_use,
        key_ops,
        key,
        private_parameters,
    })
}

impl fmt::Debug for KeySet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeySet")
            .field("origin", &self.origin)
            .field("bytes", &self.bytes)
            .field("members", &self.members.len())
            .field("problems", &self.problems)
            .finish()
    }
}

impl fmt::Display for KeySetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeySetError::TooLarge { limit, .. } => {
                write!(f, "over the key set size limit of {limit} bytes")
            }
            KeySetError::TooDeep { limit, found } => write!(
                f,
                "nested {found} levels deep, over the limit of {limit} levels"
            ),
            KeySetError::NotJson { message } => write!(f, "not JSON: {message}"),
            KeySetError::NotJwkSet(found) => write!(f, "{found}"),
            KeySetError::Rejected { total, problems } => {
                write!(f, "rejected by --key-set-checks strict")?;
                let listed = problems.len();
                if listed < *total {
                    write!(f, ", {total} problems, the first {listed} of them")?;
                }
                write!(f, ": ")?;
                for (i, problem) in problems.iter().enumerate() {
                    if i > 0 {
                        write!(f, "; ")?;
                    }
                    write!(f, "{problem}")?;
                }
                Ok(())
            }
        }
    }
}

impl fmt::Display for KeySetProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let member = |index: &usize, kid: &Option<String>| match kid {
            Some(kid) => format!("member {index} (kid {kid})"),
            None => format!("member {index}"),
        };
        match self {
            KeySetProblem::MemberIgnored {
                index,
                kid,
                problem,
            } => {
                let why = match problem {
                    KeySetMemberProblem::NotObject => "not a JSON object".to_owned(),
                    KeySetMemberProblem::ParameterRepeated { parameter } => {
                        format!("parameter {parameter} repeated")
                    }
                    KeySetMemberProblem::KtyMissing => "no kty".to_owned(),
                    KeySetMemberProblem::KtyUnknown { kty } => format!("key type {kty} unknown"),
                    KeySetMemberProblem::ParameterMissing { parameter } => {
                        format!("parameter {parameter} missing")
                    }
                    KeySetMemberProblem::ParameterInvalid { parameter } => {
                        format!("parameter {parameter} invalid")
                    }
                    KeySetMemberProblem::KeyInvalid => "not a key".to_owned(),
                    KeySetMemberProblem::ModulusTooLarge { bits, limit } => {
                        format!("an RSA modulus of {bits} bits, over the limit of {limit}")
                    }
                };
                write!(
                    f,
                    "{} is one RFC 7517 §5 says to ignore ({why})",
                    member(index, kid)
                )
            }
            KeySetProblem::PrivateParameters {
                index,
                kid,
                parameters,
            } => write!(
                f,
                "{} carries private parameters ({})",
                member(index, kid),
                parameters.join(", ")
            ),
            KeySetProblem::KidRepeated {
                kid,
                kty,
                crv,
                members,
            } => {
                let key_type = crv
                    .as_ref()
                    .map_or_else(|| kty.clone(), |crv| format!("{kty} {crv}"));
                let members: Vec<String> = members.iter().map(usize::to_string).collect();
                write!(
                    f,
                    "members {} share kid {kid} on different {key_type} keys (RFC 7517 §4.5)",
                    members.join(", ")
                )
            }
            KeySetProblem::WeakKey {
                index,
                kid,
                criterion,
            } => {
                let why = match criterion {
                    WeakKeyCriterion::SmallOrder => "an Ed25519 key of small order".to_owned(),
                    WeakKeyCriterion::ModulusTooShort { bits, minimum } => {
                        format!("an RSA modulus of {bits} bits, under {minimum}")
                    }
                };
                write!(f, "{} holds a weak key ({why})", member(index, kid))
            }
        }
    }
}

impl std::error::Error for KeySetError {}

impl fmt::Display for NotJwkSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const SET: &str = "a JWK Set is an object whose \"keys\" parameter is an array of \
                           JWKs, the set's members (RFC 7517 §5)";
        match self {
            NotJwkSet::NotObject { found: "array" } => write!(
                f,
                "a JSON array, not a JWK Set: put the keys in {{\"keys\": [...]}}; {SET}"
            ),
            NotJwkSet::NotObject { found } => write!(f, "a JSON {found}, not a JWK Set; {SET}"),
            NotJwkSet::SingleJwk => write!(
                f,
                "a single JWK, not a JWK Set: put it in {{\"keys\": [...]}}; {SET}"
            ),
            NotJwkSet::KeysMissing => write!(f, "an object with no \"keys\" parameter; {SET}"),
            NotJwkSet::KeysNotArray { found } => {
                write!(f, "\"keys\" is a JSON {found}, not an array; {SET}")
            }
            NotJwkSet::KeysRepeated => write!(
                f,
                "\"keys\" appears more than once, where parameter names must be unique \
                 (RFC 7517 §4, §5)"
            ),
        }
    }
}

/// Random key sets for tests, as JSON.
#[cfg(test)]
pub(crate) mod test_sets {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use proptest::prelude::*;
    use sha2::{Digest, Sha256};

    /// The Ed25519 public key of a private key that is `seed` repeated.
    pub(crate) fn ed25519(seed: u8) -> [u8; 32] {
        let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        key.verifying_key().to_bytes()
    }

    /// A key set of up to 15 members whose keys are a few, so that keys repeat: [`ed25519`]
    /// with 1 to 3, and `oct` keys that HMAC makes one under some algorithms only. Half the
    /// sets have a `kid` on some members, private parameters, weak keys and members RFC 7517
    /// §5 says to ignore; the others have no problems.
    pub(crate) fn random_set() -> impl Strategy<Value = String> {
        any::<bool>()
            .prop_flat_map(|clean| prop::collection::vec(random_member(clean), 0..16))
            .prop_map(|members| format!(r#"{{"keys": [{}]}}"#, members.join(", ")))
    }

    fn random_member(clean: bool) -> impl Strategy<Value = String> {
        // HMAC makes `long` one key with `appended` under the longer blocks, and with
        // `digest` under the shorter: two sets of members that may have the same first.
        let long = [0x61u8; 100];
        let appended = [&long[..], &[0]].concat();
        let digest = Sha256::digest(long);
        let encoded = |octets: &[u8]| URL_SAFE_NO_PAD.encode(octets);
        let okp = |x: &[u8]| format!(r#""kty": "OKP", "crv": "Ed25519", "x": "{}""#, encoded(x));
        let mut keys: Vec<String> = [&long[..], &appended, &digest, b"", &[0], b"another"]
            .iter()
            .map(|octets| format!(r#""kty": "oct", "k": "{}""#, encoded(octets)))
            .collect();
        keys.extend((1..=3).map(|seed| okp(&ed25519(seed))));
        // A key vcrd cannot use.
        keys.push(r#""kty": "OKP", "crv": "Ed448", "x": "AA""#.to_owned());
        let mut kids = vec![""];
        if !clean {
            let private: Vec<String> = keys.iter().map(|k| format!(r#"{k}, "d": 0"#)).collect();
            keys.extend(private);
            let mut identity = [0u8; 32];
            identity[0] = 1;
            keys.push(okp(&identity));
            keys.push(r#""kty": "unknown""#.to_owned());
            keys.push(r#""kty": "oct""#.to_owned());
            kids.extend([r#", "kid": "a""#, r#", "kid": "b""#]);
        }
        let (keys, kids) = (prop::sample::select(keys), prop::sample::select(kids));
        (keys, kids).prop_map(|(key, kid)| format!("{{{key}{kid}}}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 8037 appendix A.1–A.2's key: its private and public parameters.
    const D: &str = "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A";
    const X: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
    const K: &str = "c2VjcmV0IGtleSBtYXRlcmlhbA";

    fn parse(text: &str) -> Result<KeySet, KeySetError> {
        KeySet::parse(text.as_bytes(), &Limits::default(), KeySetChecks::Lenient)
    }

    /// The problems of one kind, when all of them were kept.
    fn all(kind: &Counted) -> Vec<KeySetProblem> {
        assert_eq!(kind.total, kind.first.len(), "more than the examples");
        kind.first.iter().map(|(_, p)| p.clone()).collect()
    }

    fn not_jwk_set(found: NotJwkSet) -> Result<(), KeySetError> {
        Err(KeySetError::NotJwkSet(found))
    }

    /// RFC 7517 §5: a JWK Set is an object with a `keys` array, and nothing else is one,
    /// a single JWK included (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-11-13).
    #[test]
    fn a_jwk_set_is_read_and_anything_else_is_named() {
        let empty = parse(r#"{"keys": []}"#).unwrap();
        assert!(empty.members.is_empty() && empty.problems.total() == 0);
        for (text, expected) in [
            ("[]", not_jwk_set(NotJwkSet::NotObject { found: "array" })),
            (
                r#""keys""#,
                not_jwk_set(NotJwkSet::NotObject { found: "string" }),
            ),
            (
                &format!(r#"{{"kty": "OKP", "crv": "Ed25519", "x": "{X}"}}"#),
                not_jwk_set(NotJwkSet::SingleJwk),
            ),
            ("{}", not_jwk_set(NotJwkSet::KeysMissing)),
            (
                r#"{"keys": {}}"#,
                not_jwk_set(NotJwkSet::KeysNotArray { found: "object" }),
            ),
            (
                r#"{"keys": [], "keys": []}"#,
                not_jwk_set(NotJwkSet::KeysRepeated),
            ),
        ] {
            assert_eq!(parse(text).map(|_| ()), expected, "{text}");
        }
        assert!(
            matches!(parse("{\"keys\": ["), Err(KeySetError::NotJson { .. })),
            "truncated"
        );
    }

    /// ARCHITECTURE §4: each limit applies before the work it bounds, so input that is
    /// not JSON at all is refused for its size or depth, not parsed. The size limit is
    /// the caller's to raise.
    #[test]
    fn size_and_depth_are_checked_before_parsing_and_the_size_limit_can_be_raised() {
        let limits = Limits::default();
        let set = r#"{"keys": []}"#;
        // Padded with whitespace, which JSON allows, to one byte past the limit.
        let padded = format!(
            "{set}{}",
            " ".repeat(limits.max_key_set_bytes + 1 - set.len())
        );
        assert_eq!(
            KeySet::parse(padded.as_bytes(), &limits, KeySetChecks::Lenient).map(|_| ()),
            Err(KeySetError::TooLarge {
                limit: limits.max_key_set_bytes,
                found: padded.len(),
            })
        );
        let raised = Limits {
            max_key_set_bytes: padded.len(),
            ..limits
        };
        assert!(KeySet::parse(padded.as_bytes(), &raised, KeySetChecks::Lenient).is_ok());
        let oversize_garbage = "x".repeat(limits.max_key_set_bytes + 1);
        assert!(matches!(
            KeySet::parse(oversize_garbage.as_bytes(), &limits, KeySetChecks::Lenient),
            Err(KeySetError::TooLarge { .. })
        ));
        let deep = "[".repeat(limits.max_depth + 1);
        assert_eq!(
            KeySet::parse(deep.as_bytes(), &limits, KeySetChecks::Lenient).map(|_| ()),
            Err(KeySetError::TooDeep {
                limit: limits.max_depth,
                found: deep.len(),
            })
        );
    }

    /// RFC 7517 §5: a member with a key type vcrd does not know, a required parameter
    /// missing, or a value out of range is ignored, and the set is still read. Each is a
    /// problem that says why, by its position in `keys`.
    #[test]
    fn an_ignored_member_says_why_and_the_rest_are_kept() {
        let text = format!(
            r#"{{"keys": [
                7,
                {{"kty": "OKP", "crv": "Ed25519"}},
                {{"kty": "XYZ", "kid": "k2"}},
                {{"kid": "k3"}},
                {{"kty": "OKP", "crv": "Ed25519", "x": "AAAA"}},
                {{"kty": "OKP", "crv": "Ed25519", "x": "{X}", "kid": 5}},
                {{"kty": "OKP", "crv": "Ed25519", "x": "{X}", "use": 1}},
                {{"kty": "OKP", "crv": "Ed25519", "x": "{X}", "key_ops": "verify"}},
                {{"kty": "OKP", "crv": "Ed25519", "x": "{X}", "alg": 1}},
                {{"kty": "OKP", "crv": "Ed25519", "x": "{X}", "x": "{X}", "kid": "k9"}},
                {{"kty": "OKP", "crv": "Ed25519", "x": "{X}", "kid": "k10",
                  "alg": "Ed25519", "use": "sig", "key_ops": ["verify"]}}
            ]}}"#
        );
        let set = parse(&text).unwrap();
        let ignored = |index, kid: Option<&str>, problem| KeySetProblem::MemberIgnored {
            index,
            kid: kid.map(str::to_owned),
            problem,
        };
        use KeySetMemberProblem::*;
        assert_eq!(
            all(&set.problems.ignored),
            [
                ignored(0, None, NotObject),
                ignored(1, None, ParameterMissing { parameter: "x" }),
                ignored(
                    2,
                    Some("k2"),
                    KtyUnknown {
                        kty: "XYZ".to_owned()
                    }
                ),
                ignored(3, Some("k3"), KtyMissing),
                ignored(4, None, KeyInvalid),
                ignored(5, None, ParameterInvalid { parameter: "kid" }),
                ignored(6, None, ParameterInvalid { parameter: "use" }),
                ignored(
                    7,
                    None,
                    ParameterInvalid {
                        parameter: "key_ops"
                    }
                ),
                ignored(8, None, ParameterInvalid { parameter: "alg" }),
                ignored(
                    9,
                    Some("k9"),
                    ParameterRepeated {
                        parameter: "x".to_owned()
                    }
                ),
            ]
        );
        let [member] = set.members.as_slice() else {
            panic!("one member kept: {set:?}")
        };
        assert_eq!(member.index, 10);
        assert_eq!(member.kid.as_deref(), Some("k10"));
        assert_eq!(member.alg.as_deref(), Some("Ed25519"));
        assert_eq!(member.key_use.as_deref(), Some("sig"));
        assert_eq!(member.key_ops, Some(vec!["verify".to_owned()]));
        assert!(member.private_parameters.is_empty());
        assert!(matches!(&member.key, MemberKey::Public(jwk) if jwk.key.is_ok()));
    }

    /// An `oct` member is kept (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-11-16); its
    /// `k` is the key, not a private parameter. An asymmetric key's private parameters are
    /// noted, to be reported.
    #[test]
    fn an_oct_member_is_kept_and_private_parameters_are_noted() {
        let text = format!(
            r#"{{"keys": [
                {{"kty": "oct", "k": "{K}"}},
                {{"kty": "OKP", "crv": "Ed25519", "x": "{X}", "d": "{D}"}},
                {{"kty": "oct"}}
            ]}}"#
        );
        let set = parse(&text).unwrap();
        let [oct, private] = set.members.as_slice() else {
            panic!("two members kept: {set:?}")
        };
        assert!(matches!(&oct.key, MemberKey::Symmetric { k, .. } if k.as_str() == Some(K)));
        assert!(oct.private_parameters.is_empty());
        assert_eq!(private.private_parameters, ["d"]);
        assert_eq!(
            all(&set.problems.ignored),
            [KeySetProblem::MemberIgnored {
                index: 2,
                kid: None,
                problem: KeySetMemberProblem::ParameterMissing { parameter: "k" },
            }]
        );
    }

    /// An `oct` member's `k` is strict base64url (RFC 7518 §6.4.1; RFC 7515 §2), with no
    /// padding, no stray trailing bits and only the URL-safe alphabet, so that one key has
    /// one spelling; any other is a key RFC 7517 §5 says to ignore. It is decoded when the
    /// set is read, and an empty `k` is a key of 0 bits (DEVELOPMENT-PLAN.md, milestone 2,
    /// decided 2026-12-04).
    #[test]
    fn an_oct_members_k_is_strict_base64url() {
        // Each `k`, and the octets it encodes when it is strict base64url.
        let cases: [(&str, Option<&[u8]>); 7] = [
            (K, Some(b"secret key material")),
            ("", Some(b"")),
            ("-_8", Some(&[0xfb, 0xff])),
            ("c2VjcmV0IGtleSBtYXRlcmlhbA==", None),
            // `K` with its last character's unused bits not zero.
            ("c2VjcmV0IGtleSBtYXRlcmlhbB", None),
            // "-_8" in the standard alphabet.
            ("+/8", None),
            ("c2Vj cmV0", None),
        ];
        let members: Vec<String> = cases
            .iter()
            .map(|(k, _)| format!(r#"{{"kty": "oct", "k": "{k}"}}"#))
            .collect();
        let set = parse(&format!(r#"{{"keys": [{}]}}"#, members.join(", "))).unwrap();
        for (index, (k, expected)) in cases.iter().enumerate() {
            let kept = set.members.iter().find(|m| m.index == index);
            let ignored = all(&set.problems.ignored)
                .into_iter()
                .find_map(|p| match p {
                    KeySetProblem::MemberIgnored {
                        index: i, problem, ..
                    } => (i == index).then_some(problem),
                    other => panic!("{other:?}"),
                });
            match expected {
                Some(octets) => {
                    let Some(MemberKey::Symmetric { key, .. }) = kept.map(|m| &m.key) else {
                        panic!("{k:?} kept: {set:?}")
                    };
                    assert_eq!(key.octets(), *octets, "{k:?}");
                    assert_eq!(key.bits(), octets.len() * 8, "{k:?}");
                    assert!(ignored.is_none(), "{k:?}");
                }
                None => {
                    assert!(kept.is_none(), "{k:?}: {set:?}");
                    assert_eq!(ignored, Some(KeySetMemberProblem::KeyInvalid), "{k:?}");
                }
            }
        }
    }

    /// HMAC treats some different `k` as the same key (RFC 2104 §2), and which ones depends
    /// on the hash: its block is 64 octets for SHA-256 and 128 for SHA-384 and SHA-512.
    /// When the set is read, `verify.key_set_key_repeated` names the members holding one
    /// key and the algorithms under which they do (DEVELOPMENT-PLAN.md, milestone 2,
    /// decided 2026-12-04). Members holding one public key are named with no algorithms.
    #[test]
    fn hmac_equivalent_members_are_named_with_their_algorithms() {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use sha2::{Digest, Sha256, Sha512};
        const ALL: &[&str] = &["HS256", "HS384", "HS512"];
        let appended = |octets: &[u8]| [octets, &[0]].concat();
        let (a, b, c, d, e) = (
            [0x61u8; 32],
            [0x62u8; 64],
            [0x63u8; 129],
            [0x64u8; 16],
            [0x65u8; 129],
        );
        let keys: [Vec<u8>; 10] = [
            // Padded alike under every hash.
            a.to_vec(),
            appended(&a),
            // Padded alike under SHA-384 and SHA-512; the second, longer than SHA-256's
            // block, is hashed under SHA-256.
            b.to_vec(),
            appended(&b),
            // Hashed under SHA-256 to the second.
            c.to_vec(),
            Sha256::digest(c).to_vec(),
            // Hashed under SHA-512 to the second.
            e.to_vec(),
            Sha512::digest(e).to_vec(),
            // The same `k` twice.
            d.to_vec(),
            d.to_vec(),
        ];
        let mut members: Vec<String> = keys
            .iter()
            .map(|key| {
                let k = URL_SAFE_NO_PAD.encode(key);
                format!(r#"{{"kty": "oct", "k": "{k}"}}"#)
            })
            .collect();
        let public = format!(r#"{{"kty": "OKP", "crv": "Ed25519", "x": "{X}"}}"#);
        members.extend([public.clone(), public]);
        let set = parse(&format!(r#"{{"keys": [{}]}}"#, members.join(", "))).unwrap();
        let named: Vec<(Vec<usize>, Option<Vec<&str>>)> = set
            .findings(&Limits::default())
            .iter()
            .flat_map(Finding::examples)
            .map(|detail| match detail {
                FindingDetail::KeySetKeyRepeated {
                    members,
                    algorithms,
                    ..
                } => (
                    members.iter().map(|m| m.index).collect(),
                    algorithms.clone(),
                ),
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(
            named,
            [
                (vec![0, 1], Some(ALL.to_vec())),
                (vec![2, 3], Some(vec!["HS384", "HS512"])),
                (vec![4, 5], Some(vec!["HS256"])),
                (vec![6, 7], Some(vec!["HS512"])),
                (vec![8, 9], Some(ALL.to_vec())),
                (vec![10, 11], None),
            ]
        );
    }

    /// A weak key in the caller's set is a problem found when the set is read, as private
    /// parameters are (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-11-29): lenient, a
    /// warning attributed to caller policy, and the member is not used; strict, the set
    /// is rejected.
    #[test]
    fn a_weak_member_is_a_problem_found_when_the_set_is_read() {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        // The Ed25519 identity point (y = 1), which has small order.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let weak = URL_SAFE_NO_PAD.encode(identity);
        let text = format!(
            r#"{{"keys": [
                {{"kty": "OKP", "crv": "Ed25519", "x": "{weak}", "kid": "weak"}},
                {{"kty": "OKP", "crv": "Ed25519", "x": "{X}"}}
            ]}}"#
        );
        let set = parse(&text).unwrap();
        let used: Vec<usize> = set.members.iter().map(|m| m.index).collect();
        assert_eq!(used, [1], "the weak member is not used");
        let findings: Vec<_> = set
            .findings(&Limits::default())
            .iter()
            .map(|f| (f.code, f.attribution, f.severity))
            .collect();
        assert_eq!(
            findings,
            [(
                "verify.key_set_weak_key",
                Attribution::Policy,
                Severity::Warning
            )]
        );
        let strict = KeySet::parse(text.as_bytes(), &Limits::default(), KeySetChecks::Strict);
        let Err(KeySetError::Rejected { total, problems }) = strict else {
            panic!("{strict:?}")
        };
        assert_eq!((total, problems.len()), (1, 1), "{problems:?}");
    }

    /// An RSA member: one whose modulus is shorter than 2048 bits holds a weak key, as any
    /// weak member does (RFC 7518 §3.3; ARCHITECTURE §10 [S1]); one whose modulus is longer
    /// than `Limits::max_rsa_modulus_bits` holds a value out of the supported range, which
    /// RFC 7517 §5 says to ignore (ARCHITECTURE §10 [Q4]; DEVELOPMENT-PLAN.md, milestone 2,
    /// decided 2026-12-01). Strict checks reject the set for either.
    #[test]
    fn an_rsa_member_too_short_is_weak_and_one_too_long_is_ignored() {
        use crate::keys::test_rsa;
        let limit = Limits::default().max_rsa_modulus_bits;
        let member = |bits, kid| {
            let jwk = test_rsa::jwk_of_length(bits);
            format!(r#"{}, "kid": "{kid}"}}"#, jwk.trim_end_matches('}'))
        };
        let text = format!(
            r#"{{"keys": [{}, {}, {}, {}]}}"#,
            member(1024, "short"),
            member(2048, "minimum"),
            member(limit, "limit"),
            member(limit + 1, "long"),
        );
        let set = parse(&text).unwrap();
        let used: Vec<usize> = set.members.iter().map(|m| m.index).collect();
        assert_eq!(used, [1, 2]);
        assert_eq!(
            all(&set.problems.weak),
            [KeySetProblem::WeakKey {
                index: 0,
                kid: Some("short".to_owned()),
                criterion: WeakKeyCriterion::ModulusTooShort {
                    bits: 1024,
                    minimum: 2048
                },
            }]
        );
        assert_eq!(
            all(&set.problems.ignored),
            [KeySetProblem::MemberIgnored {
                index: 3,
                kid: Some("long".to_owned()),
                problem: KeySetMemberProblem::ModulusTooLarge {
                    bits: limit + 1,
                    limit
                },
            }]
        );
        let findings: Vec<_> = set
            .findings(&Limits::default())
            .iter()
            .map(|f| (f.code, f.attribution, f.severity))
            .collect();
        assert_eq!(
            findings,
            [
                (
                    "verify.key_set_weak_key",
                    Attribution::Policy,
                    Severity::Warning
                ),
                (
                    "verify.key_set_member_ignored",
                    Attribution::Policy,
                    Severity::Warning
                ),
            ]
        );
        let strict = KeySet::parse(text.as_bytes(), &Limits::default(), KeySetChecks::Strict);
        let Err(KeySetError::Rejected { total, problems }) = strict else {
            panic!("{strict:?}")
        };
        assert_eq!((total, problems.len()), (2, 2), "{problems:?}");
    }

    /// A set with more problems than `Limits::max_examples` is rejected with how many it
    /// has and the first of them, in the message too; with as many, all are named and
    /// there is nothing to count.
    #[test]
    fn a_rejected_set_counts_its_problems_and_names_the_first() {
        let max_examples = 2;
        let limits = Limits {
            max_examples,
            ..Limits::default()
        };
        let rejected = |members: usize| {
            let text = format!(r#"{{"keys": [{}]}}"#, vec!["{}"; members].join(", "));
            KeySet::parse(text.as_bytes(), &limits, KeySetChecks::Strict).unwrap_err()
        };
        let why = |index| format!("member {index} is one RFC 7517 §5 says to ignore (no kty)");
        let over = rejected(max_examples + 1);
        assert!(
            matches!(&over, KeySetError::Rejected { total: 3, problems } if problems.len() == 2),
            "{over:?}"
        );
        assert_eq!(
            over.to_string(),
            format!(
                "rejected by --key-set-checks strict, 3 problems, the first 2 of them: {}; {}",
                why(0),
                why(1)
            )
        );
        assert_eq!(
            rejected(max_examples).to_string(),
            format!(
                "rejected by --key-set-checks strict: {}; {}",
                why(0),
                why(1)
            )
        );
    }

    /// The positions of the items alike, for each item like a later one and no earlier one: a
    /// search of every pair, which the maps replaced (DEVELOPMENT-PLAN.md, milestone 3,
    /// decided 2026-12-26).
    fn groups<T>(items: &[T], alike: impl Fn(&T, &T) -> bool) -> Vec<Vec<usize>> {
        (0..items.len())
            .filter(|&i| !items[..i].iter().any(|earlier| alike(earlier, &items[i])))
            .map(|i| {
                let like = (0..items.len()).filter(|&j| alike(&items[i], &items[j]));
                like.collect::<Vec<usize>>()
            })
            .filter(|group| group.len() > 1)
            .collect()
    }

    /// The members of a set that vcrd uses, and every problem in it with the position of its
    /// first member, the simple way: all collected, then sorted.
    fn simply_read(text: &str) -> (Vec<KeySetMember>, Vec<(usize, KeySetProblem)>) {
        let json = Json::parse(text.as_bytes()).unwrap();
        let Some(Json::Array(items)) = json.get("keys") else {
            panic!("{text}")
        };
        let (mut ignored, mut private, mut kids, mut weak) = (vec![], vec![], vec![], vec![]);
        let mut members = Vec::new();
        for (index, item) in items.iter().enumerate() {
            let member = match member(index, item, &Limits::default()) {
                Ok(member) => member,
                Err(problem) => {
                    ignored.push((index, problem));
                    continue;
                }
            };
            let kid = member.kid.clone();
            if let Some(criterion) = member.weakness() {
                weak.push((
                    index,
                    KeySetProblem::WeakKey {
                        index,
                        kid,
                        criterion,
                    },
                ));
                continue;
            }
            if !member.private_parameters.is_empty() {
                let parameters = member.private_parameters.clone();
                private.push((
                    index,
                    KeySetProblem::PrivateParameters {
                        index,
                        kid,
                        parameters,
                    },
                ));
            }
            members.push(member);
        }
        for group in groups(&members, |a, b| {
            a.kid.is_some() && a.kid == b.kid && a.key_type() == b.key_type()
        }) {
            let group: Vec<&KeySetMember> = group.iter().map(|&p| &members[p]).collect();
            if group.iter().any(|m| !m.same_key(group[0])) {
                let key_type = group[0].key_type();
                kids.push((
                    group[0].index,
                    KeySetProblem::KidRepeated {
                        kid: group[0].kid.clone().unwrap(),
                        kty: key_type.kty.to_owned(),
                        crv: key_type.crv.map(str::to_owned),
                        members: group.iter().map(|m| m.index).collect(),
                    },
                ));
            }
        }
        let mut problems = [ignored, private, kids, weak].concat();
        problems.sort_by_key(|(index, _)| *index);
        (members, problems)
    }

    /// Each key that two or more members hold, with the position of its first member, the
    /// simple way.
    fn simply_repeated(members: &[KeySetMember]) -> Vec<(usize, FindingDetail)> {
        let detail = |group: &[usize], algorithms| {
            let first = &members[group[0]];
            let thumbprint = match &first.key {
                MemberKey::Public(jwk) => Some(jwk.thumbprint.clone()),
                MemberKey::Symmetric { .. } => None,
            };
            let holders = group.iter().map(|&p| members[p].reference()).collect();
            let detail = FindingDetail::KeySetKeyRepeated {
                thumbprint,
                members: holders,
                algorithms,
            };
            (first.index, detail)
        };
        let public = groups(members, |a, b| match (&a.key, &b.key) {
            (MemberKey::Public(a), MemberKey::Public(b)) => a.thumbprint == b.thumbprint,
            _ => false,
        });
        let mut symmetric: Vec<(Vec<usize>, Vec<&'static str>)> = Vec::new();
        for algorithm in HMAC_ALGORITHMS {
            for group in groups(members, |a, b| match (&a.key, &b.key) {
                (MemberKey::Symmetric { key: a, .. }, MemberKey::Symmetric { key: b, .. }) => {
                    a.hmac_block_key(algorithm) == b.hmac_block_key(algorithm)
                }
                _ => false,
            }) {
                match symmetric.iter_mut().find(|(earlier, _)| *earlier == group) {
                    Some((_, algorithms)) => algorithms.push(algorithm),
                    None => symmetric.push((group, vec![algorithm])),
                }
            }
        }
        let public = public.iter().map(|group| detail(group, None));
        let symmetric = symmetric.iter().map(|(g, a)| detail(g, Some(a.clone())));
        public.chain(symmetric).collect()
    }

    proptest::proptest! {
        /// Problems counted as they are found, with the first of each kind kept, give what
        /// collecting them all, sorting them and dropping the rest gives: with strict checks,
        /// the total and the first problems; with lenient, and for a set strict checks
        /// accept, the same findings in the same order. So do the keys two members hold.
        #[test]
        fn counting_problems_gives_what_collecting_them_all_does(
            text in test_sets::random_set(),
            max_examples in 0usize..5,
        ) {
            let limits = Limits { max_examples, ..Limits::default() };
            let (members, problems) = simply_read(&text);
            let simple = |problems: &[(usize, KeySetProblem)]| {
                let mut details: Vec<(usize, FindingDetail)> =
                    problems.iter().map(|(first, p)| (*first, p.detail())).collect();
                details.extend(simply_repeated(&members));
                details.sort_by_key(|(first, _)| *first);
                let findings = details.into_iter().map(|(_, detail)| {
                    Finding::new(Phase::Verify, Attribution::Policy, Severity::Warning, detail)
                });
                format!("{:?}", Finding::grouped(findings.collect(), max_examples))
            };
            let counted = |set: &KeySet| {
                format!("{:?}", Finding::grouped(set.findings(&limits), max_examples))
            };

            let lenient = KeySet::parse(text.as_bytes(), &limits, KeySetChecks::Lenient).unwrap();
            proptest::prop_assert_eq!(counted(&lenient), simple(&problems));

            match KeySet::parse(text.as_bytes(), &limits, KeySetChecks::Strict) {
                Ok(strict) => {
                    proptest::prop_assert!(problems.is_empty(), "{:?}", problems);
                    proptest::prop_assert_eq!(counted(&strict), simple(&[]));
                }
                Err(error) => {
                    let total = problems.len();
                    proptest::prop_assert!(total > 0, "{:?}", error);
                    let problems = problems.into_iter().map(|(_, p)| p).take(max_examples).collect();
                    proptest::prop_assert_eq!(error, KeySetError::Rejected { total, problems });
                }
            }
        }

        /// Of a JWK's parameters that repeat, the one named is the first in the JWK.
        #[test]
        fn the_repeated_parameter_named_is_the_first(
            names in proptest::collection::vec(proptest::sample::select(vec!["a", "b", "c", "d", "e"]), 0..8),
        ) {
            let parameters: Vec<String> = names.iter().map(|n| format!(r#""{n}": 0"#)).collect();
            let json = Json::parse(format!("{{{}}}", parameters.join(", ")).as_bytes()).unwrap();
            let named = match member(0, &json, &Limits::default()) {
                Err(KeySetProblem::MemberIgnored {
                    problem: KeySetMemberProblem::ParameterRepeated { parameter },
                    ..
                }) => Some(parameter),
                _ => None,
            };
            let first = (0..names.len()).find(|&i| names[i + 1..].contains(&names[i]));
            proptest::prop_assert_eq!(named.as_deref(), first.map(|i| names[i]));
        }
    }

    /// The caller's secrets stay out of debug output, as the credential's claims do
    /// (ARCHITECTURE §7).
    #[test]
    fn debug_output_shows_no_key_material() {
        let text = format!(
            r#"{{"keys": [
                {{"kty": "oct", "k": "{K}", "kid": "secret"}},
                {{"kty": "OKP", "crv": "Ed25519", "x": "{X}", "d": "{D}", "kid": "private"}}
            ]}}"#
        );
        let set = parse(&text).unwrap();
        assert_eq!(set.members.len(), 2);
        let debug = format!("{set:?}");
        for value in [K, X, D] {
            assert!(!debug.contains(value), "{debug}");
        }
    }
}
