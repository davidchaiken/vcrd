# Finding codes

vcrd reports each condition it finds as a finding with a code, `<phase>.<condition>`,
such as `parse.base64url_invalid`. This reference lists every code `vcrd-core` reports,
grouped by phase. [output.md](output.md) describes a finding's keys, and
`vcrd-core/tests/finding_reference.rs` fails when a code is missing here, or listed here
and no longer reported. [Checks not evaluated](#checks-not-evaluated), at the end,
describes each check a result can list as not evaluated, and each reason;
`vcrd-cli/tests/not_evaluated_reference.rs` checks those the same way.

**Note: This document is read by `vcrd-core/tests/finding_reference.rs` (each code's
`<a id>` anchor, and whether its entry has "Detail" or "Detail of each example"),
`vcrd-cli/tests/not_evaluated_reference.rs` (each check's and reason's
anchor, under "Checks not evaluated") and `vcrd-cli/tests/output.rs` (that section's
heading). Changes to this documentation will likely cause code tests to fail, which will
need to be fixed with code updates.**

Each entry gives:

- **Meaning**: the condition.
- **Attribution and severity**, as the finding's `attribution` and `severity` report them.
  Only an error fails its phase. An error attributed to `vcrd` makes the exit code 6, one
  attributed to `policy` makes it 5, and one attributed to the `input` or the
  `environment` gives the code of its phase: 2 for parse, 3 for inspect, 4 for verify.
- **Detail**: the members of `detail` besides `type`, which repeats the condition. Some
  conditions can occur many times, once for each name, item or key set member that has the
  problem. Such a condition has one finding, however many there are: `detail` has `total`,
  how many, and `examples`, the first of them, at most 10 by default (`max_examples`,
  [configuration.md], "Limits"). Its entry says **Detail of each example** instead, and
  lists the members each example has.
- **Standard**: the text the condition comes from, or "none" for a rule of vcrd's own.
- **Remedy**: what the reader can do about it.

Abbreviations: JWS is JSON Web Signature ([RFC 7515]), JWT is JSON Web Token ([RFC 7519]),
JWK is JSON Web Key ([RFC 7517]), JOSE is JSON Object Signing and Encryption, VCDM is the
Verifiable Credentials Data Model, and DID is a Decentralized Identifier.

Each document named is linked to the version cited: an RFC, which never changes once
published; a W3C Recommendation by its dated address; and a document in this repository
relatively, so that it opens at the same commit as this one. The WHATWG URL Standard is a
living standard, with no fixed version to link. The did:key method, v0.9, is a W3C
Credentials Community Group draft, and the multicodec table a registry kept in a
repository; neither has a dated copy, so each is linked where it is published now.

## Parse

### <a id="parse.input_too_large"></a>`parse.input_too_large`

- **Meaning.** The input is larger than the size limit, 256 KiB by default. vcrd checks
  this before anything else, and reads at most one byte past the limit.
- **Attribution and severity.** `policy`, `error`.
- **Detail.** `limit`: the limit, in bytes. `read`: how many bytes vcrd read. `size`: the
  file's size, absent when the input is not a file.
- **Standard.** None: a structural limit ([REQUIREMENTS] §6, [ARCHITECTURE] §4).
- **Remedy.** Check that the input is the credential alone. To accept larger inputs, raise
  `max_input_bytes` in the configuration file's `[limits]` table ([configuration.md],
  "Limits").

### <a id="parse.nesting_too_deep"></a>`parse.nesting_too_deep`

- **Meaning.** A JSON document nests deeper than the depth limit, 32 levels by default. A
  scan finds this before any JSON is parsed.
- **Attribution and severity.** `policy`, `error`.
- **Detail.** `segment`: `header`, `payload` or `signature`, absent when the input as a
  whole is the JSON document. `limit`: the limit. `found`: the depth the scan reached.
- **Standard.** None: a structural limit ([ARCHITECTURE] §4).
- **Remedy.** As for `parse.input_too_large`, with `max_depth`, at most 127, the deepest
  JSON vcrd's parser reads.

### <a id="parse.too_many_values"></a>`parse.too_many_values`

- **Meaning.** The header or the payload has more values than the limit, 512 in each by
  default. Every scalar is a value, and so is every empty array and empty object. A scan
  counts them before any JSON is parsed, so the result has none of that segment's values,
  and does not say whether the segment is valid JSON.
- **Attribution and severity.** `policy`, `error`.
- **Detail.** `segment`: `header` or `payload`. `limit`: the limit. `found`: how many values
  the scan counted.
- **Standard.** None: a structural limit ([ARCHITECTURE] §4). Parsed, a credential of many
  small values takes many times its size in memory.
- **Remedy.** As for `parse.input_too_large`, with `max_values`.

### <a id="parse.path_too_long"></a>`parse.path_too_long`

- **Meaning.** The path to a value in the header or the payload is longer than the limit,
  512 bytes by default, as vcrd writes it, such as `credentialSubject.degree.name`. A path
  that long has a very long member name in it, or many names. The result leaves out every
  value at a path over the limit, and lists the others.
- **Attribution and severity.** `policy`, `error`.
- **Detail.** `segment`: `header` or `payload`. `limit`: the limit, in bytes. `found`: the
  longest path's length.
- **Standard.** None: a structural limit ([ARCHITECTURE] §4). vcrd writes a path beside
  each value it lists, so without the limit a small credential could make a result many
  times its size.
- **Remedy.** As for `parse.input_too_large`, with `max_path_bytes`.

### <a id="parse.trailing_whitespace"></a>`parse.trailing_whitespace`

- **Meaning.** Whitespace follows the last segment, as when a file ends with a newline. A
  compact JWS has none; vcrd ignores it and says so.
- **Attribution and severity.** `input`, `info`.
- **Detail.** `bytes`: how many bytes of whitespace.
- **Standard.** [RFC 7515] §7.1. Ignoring it is vcrd's decision ([DEVELOPMENT-PLAN.md],
  milestone 1, 2026-09-29).
- **Remedy.** None needed. A stricter verifier may reject the token unless the whitespace
  is removed.

### <a id="parse.no_format_matched"></a>`parse.no_format_matched`

- **Meaning.** None of the formats vcrd knows recognized the input.
- **Attribution and severity.** `input`, `error`; `vcrd` when vcrd was built with no
  format.
- **Detail.** `registered`: the formats vcrd tried, such as `vc-jose`.
- **Standard.** None: vcrd's format detection ([ARCHITECTURE] §4).
- **Remedy.** Check that the input is a credential in one of the formats `registered`
  lists. Whitespace before a compact JWS, for instance, is not part of it.

### <a id="parse.not_compact_jws"></a>`parse.not_compact_jws`

- **Meaning.** The input looks like a compact JWS but does not have three segments.
- **Attribution and severity.** `input`, `error`.
- **Detail.** `segments`: how many dot-separated segments it has.
- **Standard.** [RFC 7515] §7.1 and §5.2 step 1.
- **Remedy.** A compact JWS is three base64url segments joined by two dots. Check that
  the token was not cut short or joined to another.

### <a id="parse.jws_json_serialization"></a>`parse.jws_json_serialization`

- **Meaning.** A JWS in JSON serialization, which vcrd does not read yet.
- **Attribution and severity.** `vcrd`, `error`.
- **Detail.** `syntax`: `general`, a `signatures` array, or `flattened`, one `signature`
  beside `payload`.
- **Standard.** [RFC 7515] §7.2. [VC-JOSE-COSE] requires implementations to support the
  compact serialization and does not recommend the JSON one, at the end of §3.1.2.
- **Remedy.** Use a verifier that reads JSON serialization. Reading it is planned
  ([ARCHITECTURE] §10 [F1]; [DEVELOPMENT-PLAN.md], milestone 4).

### <a id="parse.json_not_jws"></a>`parse.json_not_jws`

- **Meaning.** A JSON object that is not a JWS in JSON serialization: it has no
  `payload`, or neither `signature` nor `signatures`.
- **Attribution and severity.** `input`, `error`.
- **Detail.** None.
- **Standard.** [RFC 7515] §7.2.
- **Remedy.** Check that the input is a credential, not another JSON document.

### <a id="parse.data_integrity_unsupported"></a>`parse.data_integrity_unsupported`

- **Meaning.** The input is a JSON credential or presentation, an object with `@context`
  and `type`, secured by a proof inside it, as Data Integrity secures one. No format vcrd
  has reads it yet.
- **Attribution and severity.** `vcrd`, `error`.
- **Detail.** None.
- **Standard.** [VCDM 2.0] §4.12 names Data Integrity as an embedded securing mechanism.
- **Remedy.** Use a verifier that reads Data Integrity proofs. vcrd plans to read them
  in milestone 5 ([DEVELOPMENT-PLAN.md]).

### <a id="parse.not_secured"></a>`parse.not_secured`

- **Meaning.** The input is a JSON credential or presentation, an object with `@context`
  and `type`, with no `proof`: nothing secures it, so there is nothing to verify.
- **Attribution and severity.** `input`, `error`.
- **Detail.** None.
- **Standard.** [VCDM 2.0] §1.3: a conforming document MUST be secured by at least one
  securing mechanism (§4.12).
- **Remedy.** Nothing shows who made the credential, or that it is unchanged. Obtain it
  secured, as a JWS or with a proof.

### <a id="parse.base64url_invalid"></a>`parse.base64url_invalid`

- **Meaning.** A segment is not strict base64url.
- **Attribution and severity.** `input`, `error`.
- **Detail.** `segment`: `header`, `payload` or `signature`. `problem`:
  `invalid_symbol`, a byte outside the base64url alphabet, such as `+`, `/`, a space or a
  line break; `nonzero_trailing_bits`, bits after the last whole byte that must be zero;
  `invalid_length`, one more than a multiple of four, which no base64url text has; or
  `padding`, an `=`, which JWS omits.
- **Standard.** [RFC 7515] §2, and §5.2 steps 2, 6 and 7.
- **Remedy.** A token copied from a document or a terminal may have gained line breaks or
  spaces, and removing them restores it. Otherwise the issuer encoded it incorrectly.

### <a id="parse.json_invalid"></a>`parse.json_invalid`

- **Meaning.** A decoded segment, or the input as a whole, is not valid JSON in UTF-8.
- **Attribution and severity.** `input`, `error`.
- **Detail.** `segment`: `header`, `payload` or `signature`, absent for the input as a
  whole. `line`, `column`: where the JSON parser stopped.
- **Standard.** [RFC 7515] §5.2 step 3 for the header; [RFC 7519] §7.2 step 10 for the
  claims; [RFC 8259] for JSON.
- **Remedy.** Decoding the segment shows its text, and `line` and `column` point into it.
  The issuer must fix the credential.

### <a id="parse.json_not_object"></a>`parse.json_not_object`

- **Meaning.** A decoded segment is JSON but not an object.
- **Attribution and severity.** `input`, `error`.
- **Detail.** `segment`: `header` or `payload`.
- **Standard.** [RFC 7515] §5.2 step 3; [RFC 7519] §7.2 step 10.
- **Remedy.** The issuer must fix the credential.

## Inspect

### <a id="inspect.duplicate_name"></a>`inspect.duplicate_name`

- **Meaning.** A member name appears more than once in one object. vcrd keeps the last
  value, as [RFC 7515] §4 and [RFC 7519] §4 permit, reports each repeated name, and still
  verifies.
- **Attribution and severity.** `input`, `error`.
- **Detail of each example.** `segment`: `header` or `payload`, absent when the input as a
  whole is the JSON document. `path`: where the name repeats. `count`: how many times it
  appears. `total` is how many names repeat.
- **Standard.** [RFC 7515] §4; [RFC 7519] §4.
- **Remedy.** Software that keeps the first value instead reads a different credential
  from the same bytes. The issuer must reissue it with unique names.

### <a id="inspect.crit_invalid"></a>`inspect.crit_invalid`

- **Meaning.** The header's `crit` (Critical) breaks one of the rules for its value.
- **Attribution and severity.** `input`, `error`.
- **Detail of each example.** `problem`: `not_array`; `empty`; `{"not_string": index}`, the
  item at that position; `{"duplicate": name}`; `{"registered": name}`, a name [RFC 7515]
  defines, which `crit` must not list; or `{"not_in_header": name}`.
- **Standard.** [RFC 7515] §4.1.11.
- **Remedy.** The issuer must fix the header.

### <a id="inspect.header_member_type"></a>`inspect.header_member_type`

- **Meaning.** A Header Parameter [RFC 7515] defines has a value of the wrong JSON type,
  such as a `kid` that is a number. It is reported as this, not as absent. `jwk` and
  `crit` have findings of their own.
- **Attribution and severity.** `input`, `error`.
- **Detail.** `member`: one of `alg`, `jku`, `kid`, `x5u`, `x5c`, `x5t`, `x5t#S256`,
  `typ` or `cty`. `expected`: `string`, or `array_of_strings` for `x5c`. `found`: the
  value's JSON type, `null`, `bool`, `number`, `string`, `array` or `object`; `array`
  for an `x5c` with an item that is not a string.
- **Standard.** [RFC 7515] §4.1.1–4.1.10.
- **Remedy.** The issuer must fix the header. An `alg` of the wrong type also stops
  verify (`verify.algorithm_invalid`).

### <a id="inspect.jwk_invalid"></a>`inspect.jwk_invalid`

- **Meaning.** The header's `jwk` is not a public key in a form the JWK specifications
  define. It does not stop verify, which takes the key from the issuer identifier.
- **Attribution and severity.** `input`, `error`.
- **Detail.** `problem`: `not_object`; `kty_missing`; `symmetric`, a `kty` of `oct`,
  which is a secret key; `{"member_missing": member}`, a member the key type requires; or
  `key_invalid`, members that do not decode to a key: an Ed25519 `x` that is not 32 bytes
  of strict base64url, or not a point; an EC `x` or `y` that is not strict base64url of
  its curve's coordinate length, or not a point on the curve; or an RSA `n` or `e` that is
  not strict base64url in the fewest octets, a leading zero octet included, or values RFC
  8017 does not allow: an even `n`, or an `e` that is even, below 3, or not less than `n`;
  or, for any key type, a member the thumbprint covers that holds a quotation mark, a
  reverse solidus or a control character, which JSON must escape, so that [RFC 7638]
  defines no thumbprint for the key.
- **Standard.** [RFC 7515] §4.1.3; [RFC 7517] §4; [RFC 7518] §2 and §6; [RFC 8037] §2;
  [RFC 8017] §3.1; [RFC 7638] §3.3.
- **Remedy.** The issuer must fix the header. A `symmetric` key in a credential is
  exposed to every reader of it, and anything it protects can be forged.

### <a id="inspect.jwk_kty_unsupported"></a>`inspect.jwk_kty_unsupported`

- **Meaning.** The header's `jwk` has a key type vcrd cannot read, so vcrd cannot compare
  it with the issuer key or make a proof with it.
- **Attribution and severity.** `vcrd`, `warning`.
- **Detail.** `kty`: the key type.
- **Standard.** [RFC 7517] §4.1.
- **Remedy.** None needed: an embedded key never decides the outcome when there is an
  issuer key, and this one is treated as not present ([ARCHITECTURE] §8, "Keys and
  proofs"). Only the comparison and its proof are missing.

### <a id="inspect.jwk_private_key"></a>`inspect.jwk_private_key`

- **Meaning.** The header's `jwk` carries private-key members, such as `d`, so whoever
  has the credential has the private key. vcrd shows their values only at `--unsafe 2`.
- **Attribution and severity.** `input`, `error`.
- **Detail.** `members`: the private members present.
- **Standard.** [RFC 7515] §4.1.3: `jwk` is the public key.
- **Remedy.** Treat the key as compromised: anything it signed can be forged. Its holder
  must replace it.

### <a id="inspect.numeric_date_invalid"></a>`inspect.numeric_date_invalid`

- **Meaning.** `exp`, `nbf` or `iat` is not a number. The proof's `validity` is then
  `unknown`.
- **Attribution and severity.** `input`, `error`.
- **Detail.** `claim`: the claim.
- **Standard.** [RFC 7519] §2 (NumericDate) and §4.1.4–4.1.6.
- **Remedy.** The issuer must fix the claim.

### <a id="inspect.context_missing"></a>`inspect.context_missing`

- **Meaning.** The credential has no `@context`.
- **Attribution and severity.** `input`, `error`.
- **Detail.** None.
- **Standard.** [VCDM 2.0] §4.3: credentials MUST include `@context`.
- **Remedy.** The payload is not a [VCDM 2.0] credential. One with a `vc` claim is
  [VCDM 1.1]'s encoding, reported as `inspect.vcdm_1_1_jwt_encoding` instead.

### <a id="inspect.context_first_invalid"></a>`inspect.context_first_invalid`

- **Meaning.** The first `@context` item is not `https://www.w3.org/ns/credentials/v2`.
- **Attribution and severity.** `input`, `error`.
- **Detail.** `found`: that item when it is a string, otherwise absent.
- **Standard.** [VCDM 2.0] §4.3: `@context` MUST be an ordered set whose first item is
  that URL. A single value is read as a set of one.
- **Remedy.** `https://www.w3.org/2018/credentials/v1` first means a [VCDM 1.1]
  credential, which vcrd does not read yet ([ARCHITECTURE] §10 [F2]).

### <a id="inspect.context_entry_invalid"></a>`inspect.context_entry_invalid`

- **Meaning.** A later `@context` item is neither a string nor an object.
- **Attribution and severity.** `input`, `error`.
- **Detail of each example.** `path`: the item.
- **Standard.** [VCDM 2.0] §4.3: later items MUST be URLs and objects, each processable
  as a JSON-LD context. A string item is checked as a URL (`inspect.url_invalid`);
  whether an item is processable needs JSON-LD, which vcrd does not do yet, and
  `not_evaluated` says so as `context_resolution`.
- **Remedy.** The issuer must list contexts as URLs or objects.

### <a id="inspect.type_missing"></a>`inspect.type_missing`

- **Meaning.** An object that must have a `type` has none, or an empty one.
- **Attribution and severity.** `input`, `error`.
- **Detail of each example.** `path`: the object.
- **Standard.** [VCDM 2.0] §4.5: credentials MUST contain `type`, and its table lists the
  objects that MUST have one: `credentialStatus` (also §4.10), `termsOfUse`, `evidence`,
  `refreshService` and `credentialSchema` (also §4.11).
- **Remedy.** The issuer must give the object its type.

### <a id="inspect.type_not_string"></a>`inspect.type_not_string`

- **Meaning.** A `type` value is not a string.
- **Attribution and severity.** `input`, `error`.
- **Detail of each example.** `path`: the value.
- **Standard.** [VCDM 2.0] §4.5: the value of `type` MUST be one or more terms and
  absolute URL strings. Whether a string is a term or an absolute URL depends on the
  contexts, which vcrd does not process yet.
- **Remedy.** The issuer must write each type as a string.

### <a id="inspect.type_lacks_verifiable_credential"></a>`inspect.type_lacks_verifiable_credential`

- **Meaning.** The credential's `type` does not include `VerifiableCredential`.
- **Attribution and severity.** `input`, `error`.
- **Detail.** None.
- **Standard.** [VCDM 2.0] §4.5's table: a credential's type includes
  `VerifiableCredential`.
- **Remedy.** A `type` with `VerifiablePresentation` instead is a presentation, reported
  as `inspect.presentation_unsupported`. Otherwise the issuer must add the type.

### <a id="inspect.issuer_missing"></a>`inspect.issuer_missing`

- **Meaning.** The credential has no `issuer`. With no issuer identifier, no key can be
  derived from one, so verify does not run unless another key source is available.
- **Attribution and severity.** `input`, `error`.
- **Detail.** None.
- **Standard.** [VCDM 2.0] §4.7: a verifiable credential MUST have an `issuer`.
- **Remedy.** Nothing says who issued the credential. `phases.verify.blocked_by` says
  where vcrd looked for a key.

### <a id="inspect.issuer_invalid"></a>`inspect.issuer_invalid`

- **Meaning.** `issuer` is neither a URL nor an object whose `id` is a URL. Verify is
  blocked as for `inspect.issuer_missing`.
- **Attribution and severity.** `input`, `error`.
- **Detail.** `problem`: `wrong_type`, neither a string nor an object; `no_id`, an object
  without a string `id`; or `{"not_url": error}`, with the URL parser's error.
- **Standard.** [VCDM 2.0] §4.7: `issuer` MUST be a URL or an object whose `id` is a URL;
  §2 defines a URL by the [WHATWG URL Standard].
- **Remedy.** As for `inspect.issuer_missing`.

### <a id="inspect.credential_subject_missing"></a>`inspect.credential_subject_missing`

- **Meaning.** The credential has no `credentialSubject`.
- **Attribution and severity.** `input`, `error`.
- **Detail.** None.
- **Standard.** [VCDM 2.0] §4.8: a verifiable credential MUST contain a
  `credentialSubject`.
- **Remedy.** The credential states no claims. The issuer must add its subjects.

### <a id="inspect.credential_subject_invalid"></a>`inspect.credential_subject_invalid`

- **Meaning.** A subject is not an object.
- **Attribution and severity.** `input`, `error`.
- **Detail of each example.** `path`: the subject.
- **Standard.** [VCDM 2.0] §4.8: `credentialSubject` is a set of objects.
- **Remedy.** The issuer must write each subject as an object.

### <a id="inspect.credential_subject_empty"></a>`inspect.credential_subject_empty`

- **Meaning.** An empty subject object, or an empty set of subjects: present, and the
  subject of no claim.
- **Attribution and severity.** `input`, `error`.
- **Detail of each example.** `path`: the subject, or the set.
- **Standard.** [VCDM 2.0] §4.8: each object MUST be the subject of one or more claims
  ([ARCHITECTURE] §10 [S5]).
- **Remedy.** As for `inspect.credential_subject_missing`.

### <a id="inspect.credential_subject_no_claims"></a>`inspect.credential_subject_no_claims`

- **Meaning.** A subject with an `id` and nothing else.
- **Attribution and severity.** `input`, `warning`.
- **Detail of each example.** `path`: the subject.
- **Standard.** [VCDM 2.0] §4.8: each object MUST be the subject of one or more claims.
  vcrd reports one with only an `id` as a warning, not an error ([DEVELOPMENT-PLAN.md],
  milestone 1, decided 2026-10-01).
- **Remedy.** The credential names a subject and says nothing about it. Check that
  nothing was removed from it.

### <a id="inspect.url_invalid"></a>`inspect.url_invalid`

- **Meaning.** A value that must be a URL is not one under the [WHATWG URL Standard]. The
  value is not shown, since it may be a claim.
- **Attribution and severity.** `input`, `error`.
- **Detail of each example.** `path`: the value. `error`: the URL parser's error.
- **Standard.** [VCDM 2.0] §2 defines a URL by the [WHATWG URL Standard]; §4.3 for a
  `@context` item, §4.4 for an `id`.
- **Remedy.** The issuer must write the value as a URL. A relative one, such as
  `/credentials/1`, is not.

### <a id="inspect.url_nonconforming"></a>`inspect.url_nonconforming`

- **Meaning.** A URL parses only after the parser corrected it, which the URL Standard
  calls a validation error.
- **Attribution and severity.** `input`, `warning`.
- **Detail of each example.** `path`: the value. `violations`: the corrections, by the URL
  Standard's names.
- **Standard.** The [WHATWG URL Standard]'s validation errors. A warning, since the URL
  parses ([DEVELOPMENT-PLAN.md], milestone 1, decided 2026-10-01).
- **Remedy.** Another parser may read the URL differently, or reject it. The issuer can
  write it as the parser corrected it.

### <a id="inspect.id_missing"></a>`inspect.id_missing`

- **Meaning.** An object that must have an `id` has none: a `credentialSchema`. An `id`
  that is present and not a URL is `inspect.url_invalid` instead.
- **Attribution and severity.** `input`, `error`.
- **Detail of each example.** `path`: the object, such as `credentialSchema[1]`.
- **Standard.** [VCDM 2.0] §4.11: each `credentialSchema` MUST have an `id`, a URL
  identifying the schema.
- **Remedy.** Without it, no verifier can find the schema. vcrd does not check schemas
  yet, and `not_evaluated` lists `schema_conformance`.

### <a id="inspect.language_value_invalid"></a>`inspect.language_value_invalid`

- **Meaning.** The credential's `name` or `description` is neither a string nor a
  language value object, nor an array of them.
- **Attribution and severity.** `input`, `warning`. A warning, though [VCDM 2.0] §4.6
  says MUST: both properties are optional, which §1.3 lets a verifier ignore, and the
  Recommendation's own Example 40 gives `name` a map keyed by language.
- **Detail of each example.** `path`: the value, such as `name` or `description[0]`.
  `problem`: `wrong_type`, neither a string nor an object; `value_missing`, an object
  without a string `@value`; or `{"other_member": name}`, an object with a member other
  than `@value`, `@language` and `@direction`.
- **Standard.** [VCDM 2.0] §4.6 and §11.1.
- **Remedy.** Software that shows the credential's name may show nothing, or the wrong
  text. The issuer can write it as a string, or as `{"@value": …, "@language": …}`.

### <a id="inspect.date_time_invalid"></a>`inspect.date_time_invalid`

- **Meaning.** A validity bound is not an [XML Schema 1.1] `dateTimeStamp`.
- **Attribution and severity.** `input`, `error`.
- **Detail.** `field`: `validFrom` or `validUntil`. `valid_rfc3339`: whether [RFC 3339]
  would accept the value.
- **Standard.** [VCDM 2.0] §4.9: each MUST be a `dateTimeStamp` string. Where XML Schema
  and [RFC 3339] differ, vcrd follows XML Schema; [ARCHITECTURE] §4 lists the
  differences.
- **Remedy.** With `valid_rfc3339: true`, a verifier that reads RFC 3339 accepts the
  value; the issuer can write it as a `dateTimeStamp`, such as `2026-10-01T00:00:00Z`.

### <a id="inspect.date_time_unrepresentable"></a>`inspect.date_time_unrepresentable`

- **Meaning.** A `dateTimeStamp` outside the years vcrd can represent, -9999 to 9999.
- **Attribution and severity.** `vcrd`, `error`.
- **Detail.** `field`: `validFrom` or `validUntil`.
- **Standard.** None: [VCDM 2.0] §4.9 allows any year XML Schema does, and the `time`
  crate vcrd reads dates with stops at 9999 ([ARCHITECTURE] §4).
- **Remedy.** Use a verifier that represents the year. vcrd cannot compare the bound with
  the clock, so the credential's `validity` is `unknown`.

### <a id="inspect.valid_until_before_valid_from"></a>`inspect.valid_until_before_valid_from`

- **Meaning.** `validUntil` is earlier than `validFrom`.
- **Attribution and severity.** `input`, `error`.
- **Detail.** `valid_from`, `valid_until`: the two bounds.
- **Standard.** [VCDM 2.0] §4.9: `validUntil` MUST be the same as or later than
  `validFrom` ([ARCHITECTURE] §10 [S3]).
- **Remedy.** The credential is never valid. The issuer may have swapped the bounds.

### <a id="inspect.typ_unexpected"></a>`inspect.typ_unexpected`

- **Meaning.** The header's `typ` (Type) is absent, or not `vc+jwt`: `vp+jwt` for a
  presentation.
- **Attribution and severity.** `input`, `warning`.
- **Detail.** `found`: the value, absent when the header has none. `expected`: `vc+jwt`
  or `vp+jwt`.
  A `typ` that is not a string is `inspect.header_member_type` instead.
- **Standard.** [VC-JOSE-COSE] §3.1.1: `typ` SHOULD be `vc+jwt`; §3.1.2: `vp+jwt` for a
  presentation. Compared as a media type, ignoring case, with `application/` implied
  before a value with no `/` ([RFC 7515] §4.1.9).
- **Remedy.** None needed to verify. A verifier that checks `typ` may reject the token;
  the issuer can set it to `expected`.

### <a id="inspect.cty_unexpected"></a>`inspect.cty_unexpected`

- **Meaning.** The header's `cty` (Content Type) is present and not `vc`: `vp` for a
  presentation.
- **Attribution and severity.** `input`, `warning`.
- **Detail.** `found`: the value. `expected`: `vc` or `vp`.
- **Standard.** [VC-JOSE-COSE] §3.1.1 and §3.1.2: when present, `cty` SHOULD be `vc`, or
  `vp` for a presentation. Compared as `typ` is ([RFC 7515] §4.1.10).
- **Remedy.** As for `inspect.typ_unexpected`; the issuer can also leave `cty` out.

### <a id="inspect.vcdm_1_1_jwt_encoding"></a>`inspect.vcdm_1_1_jwt_encoding`

- **Meaning.** The payload follows [VCDM 1.1]'s JWT encoding: the credential inside a `vc`
  claim, or a presentation inside `vp`, with no [VCDM 2.0] `@context`. vcrd does not read
  it yet, and does not verify it.
- **Attribution and severity.** `vcrd`, `error`.
- **Detail.** `claim`: `vc` or `vp`.
- **Standard.** [VCDM 1.1]'s JWT encoding. [VC-JOSE-COSE] §1.1.2.1 forbids `vc` and `vp`
  in a credential it secures, so this is not a [VC-JOSE-COSE] credential.
- **Remedy.** Use a verifier that reads [VCDM 1.1]'s JWTs. vcrd plans to read them in
  milestone 5 ([ARCHITECTURE] §10 [F2]).

### <a id="inspect.presentation_unsupported"></a>`inspect.presentation_unsupported`

- **Meaning.** The payload is a verifiable presentation: its `type` has
  `VerifiablePresentation` and not `VerifiableCredential`. vcrd does not read
  presentations yet, so it does not check this one as a credential, and does not verify
  it: a presentation names a holder, not an issuer. `credential.kind` is
  `presentation`.
- **Attribution and severity.** `vcrd`, `error`.
- **Detail.** None.
- **Standard.** [VC-JOSE-COSE] §3.1.2 secures presentations; [VCDM 2.0] defines them.
- **Remedy.** Use a verifier that reads presentations, or verify each credential the
  presentation carries on its own. vcrd reads presentations from milestone 4
  ([DEVELOPMENT-PLAN.md]).

### <a id="inspect.jwt_claim_forbidden"></a>`inspect.jwt_claim_forbidden`

- **Meaning.** A `vc` or `vp` claim beside a [VCDM 2.0] payload.
- **Attribution and severity.** `input`, `error`.
- **Detail.** `claim`: `vc` or `vp`.
- **Standard.** [VC-JOSE-COSE] §1.1.2.1: `vc` and `vp` MUST NOT be present in a JWT
  Claims Set that is a credential or a presentation.
- **Remedy.** The payload mixes [VCDM 1.1]'s encoding with [VCDM 2.0]'s. Obtain the
  credential again from its issuer, in one of them.

### <a id="inspect.iss_mismatch"></a>`inspect.iss_mismatch`

- **Meaning.** `iss` (Issuer) does not match `issuer`, or `issuer.id`.
- **Attribution and severity.** `input`, `error`.
- **Detail.** `location`: `header` or `payload`, where the `iss` is. `iss`: its value.
  `issuer`: the credential's issuer identifier. An `iss` that is not a string is
  `inspect.jwt_claim_type` instead.
- **Standard.** [VC-JOSE-COSE] §4.1.2: `iss`, if present, MUST match `issuer`, or
  `issuer.id` when `issuer` is an object. Compared exactly, as [RFC 7519] §7.3 compares
  strings.
- **Remedy.** vcrd takes the key from `issuer`, so the finding says that the two
  disagree, not which is right. A verifier that reads `iss` would look for another
  issuer's key.

### <a id="inspect.jwt_claim_conflict"></a>`inspect.jwt_claim_conflict`

- **Meaning.** A JWT claim and the credential property for the same thing are both
  present and differ: `jti` and `id`, or `sub` and `credentialSubject.id`. The values are
  not shown, since they are claims.
- **Attribution and severity.** `input`, `warning`.
- **Detail.** `claim`: `jti` or `sub`. `property`: `id` or `credentialSubject.id`.
- **Standard.** [VC-JOSE-COSE] §3.1.3, a non-normative section: implementers SHOULD avoid
  JWT claims whose values conflict with the credential's properties.
- **Remedy.** A reader of the JWT claims and a reader of the credential would identify
  different things. `--unsafe` shows both values. A claim that is not a string is
  `inspect.jwt_claim_type` instead.

### <a id="inspect.jwt_claim_type"></a>`inspect.jwt_claim_type`

- **Meaning.** A registered JWT claim's value has the wrong JSON type. It is reported as
  that, and not compared with the credential.
- **Attribution and severity.** `input`, `error`.
- **Detail.** `location`: `payload`, or `header` for an `iss` there. `claim`: `iss`,
  `sub`, `jti` or `aud`. `expected`: `string`, or for `aud`
  `string_or_array_of_strings`. `found`: the value's JSON type.
- **Standard.** [RFC 7519] §4.1.1, §4.1.2 and §4.1.7 make `iss`, `sub` and `jti` strings,
  and §4.1.3 makes `aud` a string or an array of strings. [VC-JOSE-COSE] §3.1.3 has
  registered claims interpreted as their specifications define.
- **Remedy.** The issuer must give the claim the type its specification does.

### <a id="inspect.replicated_claim_mismatch"></a>`inspect.replicated_claim_mismatch`

- **Meaning.** A claim replicated as a header parameter differs from the claim in the
  payload. The values are not shown, since they may be claims.
- **Attribution and severity.** `input`, `warning`.
- **Detail of each example.** `claim`: its name. `iss` is compared with the issuer instead,
  as `inspect.iss_mismatch`, and the header parameters [RFC 7515] defines are not claims.
- **Standard.** [RFC 7519] §5.3: a recipient SHOULD check that a replicated claim is
  identical to the claim. [VC-JOSE-COSE] §3.1.3 applies §5.3 to credentials.
- **Remedy.** vcrd reads claims from the payload. A reader of the header sees another
  value; `--unsafe` shows the payload's.

### <a id="inspect.kid_missing"></a>`inspect.kid_missing`

- **Meaning.** No `kid` (Key ID) where one is required: the issuer is a DID, or `iss` is
  absent and the issuer is a URL. A `kid` that is not a string is
  `inspect.header_member_type` instead.
- **Attribution and severity.** `input`, `error`.
- **Detail.** None.
- **Standard.** [VC-JOSE-COSE] §4.1.1: `kid` MUST be present when the issuer's key is
  expressed as a DID URL. §4.2: with `iss` absent and the issuer a URL, `kid` MUST be an
  absolute URL to a verification method.
- **Remedy.** vcrd never chooses the key by `kid`, so verify is unaffected. A verifier
  that does may not find the key.

### <a id="inspect.kid_not_absolute"></a>`inspect.kid_not_absolute`

- **Meaning.** `kid` is not an absolute URL, where `iss` is absent and the issuer is a
  URL.
- **Attribution and severity.** `input`, `error`.
- **Detail.** `kid`: its value.
- **Standard.** [VC-JOSE-COSE] §4.2.
- **Remedy.** As for `inspect.kid_missing`. With `iss` present, a relative `kid` is
  resolved against the issuer instead, and is not reported.

### <a id="inspect.kid_foreign"></a>`inspect.kid_foreign`

- **Meaning.** `kid`, resolved against the issuer when relative, does not identify one of
  the issuer's keys.
- **Attribution and severity.** `input`, `error`.
- **Detail.** `kid`: its value. `issuer`: the issuer identifier. `expected`: the key's
  identifier when the DID method determines it, as `did:key` does, otherwise absent.
- **Standard.** [VC-JOSE-COSE] §4.1.1 requires `kid` when the issuer's key is a DID URL;
  vcrd reads that as requiring the issuer's key's DID URL, not another one
  ([DEVELOPMENT-PLAN.md], milestone 1, known input 4). [RFC 7515] §4.1.4 makes `kid` a
  hint.
- **Remedy.** vcrd verifies with the issuer's key whatever `kid` says. A verifier that
  follows `kid` would look for another key.

### <a id="inspect.kid_without_thumbprint"></a>`inspect.kid_without_thumbprint`

- **Meaning.** The issuer is a URL that is not a DID, and `kid` does not include a JWK
  Thumbprint URI.
- **Attribution and severity.** `input`, `warning`.
- **Detail.** `kid`: its value.
- **Standard.** [VC-JOSE-COSE] §4.2: with URL identifiers, `kid` is RECOMMENDED to be an
  absolute URL that includes a JWK Thumbprint URI ([RFC 7638]). vcrd applies it to URLs
  other than DIDs, whose key identifiers each DID method defines ([DEVELOPMENT-PLAN.md],
  milestone 1).
- **Remedy.** None needed to verify. A thumbprint in `kid` lets a verifier check the key
  it finds against the one the issuer meant.

### <a id="inspect.expired"></a>`inspect.expired`

- **Meaning.** `validUntil` is earlier than the clock, less the skew.
- **Attribution and severity.** `input`, `error`.
- **Detail.** `valid_until`, `now`, `skew_seconds`.
- **Standard.** [VCDM 2.0] §4.9 defines `validUntil`, and §2 makes verification ask
  whether the credential is a current statement. The signature's own expiry is
  `verify.proof_expired`.
- **Remedy.** `--now` checks the credential as of another time, and `--clock-skew`
  allows for clocks that differ.

### <a id="inspect.not_yet_valid"></a>`inspect.not_yet_valid`

- **Meaning.** `validFrom` is later than the clock, plus the skew.
- **Attribution and severity.** `input`, `error`.
- **Detail.** `valid_from`, `now`, `skew_seconds`.
- **Standard.** As for `inspect.expired`, with `validFrom`.
- **Remedy.** As for `inspect.expired`.

## Verify

### <a id="verify.no_proof"></a>`verify.no_proof`

- **Meaning.** The input carries nothing to verify.
- **Attribution and severity.** `input`, `error`.
- **Detail.** None.
- **Standard.** [VCDM 2.0] §1.3: a conforming document MUST be secured by at least one
  securing mechanism (§4.12).
- **Remedy.** Not reported in milestone 1: a compact JWS whose header or signature does
  not decode fails parse, which blocks verify. A format whose credentials carry the proof
  inside them, as Data Integrity's do, reports it for a credential with none.

### <a id="verify.suite_unavailable"></a>`verify.suite_unavailable`

- **Meaning.** A proof needs a proof suite this build of vcrd does not include.
- **Attribution and severity.** `vcrd`, `error`.
- **Detail.** `suite`: the suite, such as `jws`.
- **Standard.** None: vcrd's suite registry ([ARCHITECTURE] §5).
- **Remedy.** Use a build of vcrd with that suite's Cargo feature enabled.

### <a id="verify.algorithm_missing"></a>`verify.algorithm_missing`

- **Meaning.** The JWS header has no `alg` (Algorithm). Verify does not check the
  signature.
- **Attribution and severity.** `input`, `error`.
- **Detail.** None.
- **Standard.** [RFC 7515] §4.1.1 and §5.2 step 8.
- **Remedy.** The issuer must name the algorithm.

### <a id="verify.algorithm_invalid"></a>`verify.algorithm_invalid`

- **Meaning.** `alg` is present and not a string, so it names no algorithm. Verify does
  not check the signature. Inspect reports the same member as
  `inspect.header_member_type`.
- **Attribution and severity.** `input`, `error`.
- **Detail.** `found`: the value's JSON type.
- **Standard.** [RFC 7515] §4.1.1.
- **Remedy.** The issuer must name the algorithm as a string.

### <a id="verify.algorithm_none"></a>`verify.algorithm_none`

- **Meaning.** `alg` is `none`: the JWS is unsecured. vcrd always rejects it, whatever
  the caller's policy.
- **Attribution and severity.** `input`, `error`.
- **Detail.** None.
- **Standard.** [RFC 7515] §5.2, which tells a verifier to reject an algorithm it does not
  accept; [RFC 7518] §3.6 defines `none`, and says that an implementation must not accept
  an unsecured JWS by default, nor let an application accept them all at once. vcrd
  accepts no unsecured JWS, and no option changes that. IANA's registry lists `none` as deprecated.
  vcrd's rule is [ARCHITECTURE] §8.
- **Remedy.** The credential is not signed. Obtain a signed one.

### <a id="verify.algorithm_unsupported"></a>`verify.algorithm_unsupported`

- **Meaning.** vcrd does not implement the declared algorithm, so it does not check the
  signature.
- **Attribution and severity.** `vcrd`, `error`.
- **Detail.** `declared`: the algorithm the header names. `supported`: those vcrd
  implements.
- **Standard.** [RFC 7515] §4.1.1, which requires a verifier to understand `alg`;
  [REQUIREMENTS] §10.
- **Remedy.** Use a verifier that implements `declared`. ES256K is a named follow-on
  ([ARCHITECTURE] §10 [C3], [C4]).

### <a id="verify.algorithm_not_allowed"></a>`verify.algorithm_not_allowed`

- **Meaning.** The caller's allowlist, `--algorithms`, does not allow the declared
  algorithm, so vcrd makes no proof with it, with any key. `EdDSA` and `Ed25519` are one
  algorithm for an Ed25519 key: either name in the list allows either. Reported beside
  `verify.algorithm_unsupported` when vcrd does not implement the algorithm either. Never
  reported for `none`, which `verify.algorithm_none` rejects whatever the list.
- **Attribution and severity.** `policy`, `error`.
- **Detail.** `declared`: the algorithm the header names. `allowed`: the caller's list,
  each name once, in the caller's order.
- **Standard.** [RFC 8725] §3.1: a library must let the caller specify the algorithms it
  accepts, and must use no other. [REQUIREMENTS] §10: the caller, not the credential,
  decides which algorithms verification accepts.
- **Remedy.** To accept `declared`, add it to `--algorithms`. Otherwise the credential is
  refused as the caller's policy intends.

### <a id="verify.algorithm_deprecated"></a>`verify.algorithm_deprecated`

- **Meaning.** The header names its algorithm by a deprecated name: `EdDSA`, which
  [RFC 9864] replaces with one name per curve. vcrd checks the signature as usual, and
  this alone never fails verify.
- **Attribution and severity.** `input`, `info`. `text` and `plain` list it from
  verbosity level 2, and count it at level 1.
- **Detail.** `declared`: the name in the header. `replacement`: the name that replaces
  it for the key vcrd resolved, such as `Ed25519`, absent when no key was resolved.
- **Standard.** [RFC 9864] §2.2 and §4.1.2. Its §4.4 says new deployments SHOULD use the
  replacement, and it sets no rule for a verifier.
- **Remedy.** None needed. An issuer can declare `replacement` instead; a verifier
  written before [RFC 9864] may not know the new name.

### <a id="verify.key_type_mismatch"></a>`verify.key_type_mismatch`

- **Meaning.** The key is of a type the declared algorithm does not take: another `kty`,
  or another curve, such as `ES384` with a P-256 key. No proof is made with it. This is
  the defense against algorithm confusion, where a credential names one algorithm and a
  verifier that follows the key checks it with another.
- **Attribution and severity.** `input`, `error`. Reported for the deciding proof key;
  another key's proof is `not_attempted` for the same reason.
- **Detail.** `algorithm`: as the header names it. `key_type`: the key's `kty`, and `crv`
  when the key type has one. `expected`: each `kty` and `crv` the algorithm's definition
  names, whether or not vcrd implements it.
- **Standard.** [RFC 7518] §3.2 binds HS256 to HS512 to an `oct` key, §3.3 and §3.5
  RS256 to RS512 and PS256 to PS512 to an RSA key, §3.4 each ECDSA algorithm to one
  curve, and §6 defines the key types;
  [RFC 8037] §3.1 and [RFC 9864] §2.2 the EdDSA ones. [RFC 8725] §3.1 has each key
  used with exactly one algorithm. [ARCHITECTURE] §8.
- **Remedy.** The credential's algorithm does not fit its key. Obtain the credential
  again from its issuer.

### <a id="verify.signature_length"></a>`verify.signature_length`

- **Meaning.** The signature has the wrong length for its algorithm, so it is not
  checked.
- **Attribution and severity.** `input`, `error`.
- **Detail.** `algorithm`: as the header names it. `expected`, `found`: lengths, in
  bytes.
- **Standard.** [RFC 8037] §3.1 makes the JWS Signature the EdDSA signature, which
  [RFC 8032] §5.1.7 step 1 splits into two 32-byte halves. [RFC 7518] §3.4 makes an ECDSA
  JWS Signature R and S side by side, 64 bytes for ES256, 96 for ES384 and 132 for ES512,
  not the DER encoding (ASN.1's Distinguished Encoding Rules, ITU-T X.690) that X.509 and
  most libraries use: a sequence of two integers whose length varies, 70 to 72 bytes for
  P-256. For RS256 to RS512 and PS256 to PS512, [RFC 8017] §8.2.2 and §8.1.2, step 1: the
  signature is as long as the key's modulus, 256 bytes for a 2048-bit key. For HS256 to
  HS512, [RFC 7518] §3.2: the MAC is the HMAC's whole output, 32, 48 or 64 bytes.
- **Remedy.** Check that the third segment is the whole signature, that the algorithm is
  the one the issuer used, and, for ECDSA, that the signer did not write DER.

### <a id="verify.signature_invalid"></a>`verify.signature_invalid`

- **Meaning.** The signature does not verify under the key vcrd resolved: the header or
  payload changed after signing, or a different key signed it.
- **Attribution and severity.** `input`, `error`.
- **Detail.** `algorithm`: the algorithm checked.
- **Standard.** [RFC 7515] §5.2 steps 9 and 10; for Ed25519, [RFC 8032] §5.1.7. vcrd
  checks [S]B = R + [k]A', which §5.1.7 allows in place of the same equation multiplied
  by 8; a verifier that checks that one can accept a signature vcrd rejects (§8.8). For
  ECDSA, [RFC 7518] §3.4 with FIPS 186-5 §6.4.2, the hash SHA-256, SHA-384 or SHA-512 as
  the algorithm names. For RSA, [RFC 7518] §3.3 with [RFC 8017] §8.2.2 (RSASSA-PKCS1-v1_5),
  and §3.5 with [RFC 8017] §8.1.2 (RSASSA-PSS, with MGF1 on the same hash and a salt as
  long as the hash's output). A PSS signature with a salt of another length is this
  finding too, and so is a signature under another RS or PS algorithm: vcrd verifies with
  the hash `alg` names, never with the one an RSASSA-PKCS1-v1_5 signature names
  ([RFC 7515] §10.6). For HMAC, [RFC 7518] §3.2, compared with `hmac`'s `Mac::verify_slice`, as
  its documentation shows, for the comparison "in a constant-time manner" §3.2 requires.
- **Remedy.** Any change to a segment invalidates the signature, re-encoding included.
  Compare `key_provenance` with the key the issuer says it signed with.

### <a id="verify.signature_small_order"></a>`verify.signature_small_order`

- **Meaning.** The R of an Ed25519 signature has small order. A verifier that checks only
  the group equation can accept such a signature; vcrd rejects it.
- **Attribution and severity.** `input`, `error`.
- **Detail.** `algorithm`: as the header names it.
- **Standard.** None requires the rejection: [RFC 8032] §5.1.7 accepts any R that
  decodes. Signing never produces such an R, so the signature was constructed some other
  way. vcrd uses the strictest verification its library offers, which rejects it, and
  names the reason ([REQUIREMENTS] §10; [ARCHITECTURE] §8).
- **Remedy.** Obtain the credential again from its issuer. Another verifier may accept
  this signature.

### <a id="verify.signature_scalar_out_of_range"></a>`verify.signature_scalar_out_of_range`

- **Meaning.** A number in the signature is outside the range its algorithm allows, so
  the signature is invalid. For Ed25519, S is not less than the group order L: signing
  never produces such an S, and a verifier that does not check the range accepts S + L
  wherever it accepts S, so it is usually a valid signature changed afterward. For ES256,
  ES384 and ES512, r or s is 0, or not less than the group order n. For RS256 to RS512 and
  PS256 to PS512, the signature, as an integer, is not less than the key's modulus.
- **Attribution and severity.** `input`, `error`.
- **Detail.** `algorithm`: as the header names it.
- **Standard.** For Ed25519, [RFC 8032] §5.1.7 step 1, and §8.4 on why the check matters.
  vcrd checks it itself, since `ed25519-dalek` skips it when another crate in the same
  build turns on its `legacy_compatibility` feature ([ARCHITECTURE] §8). For ECDSA,
  FIPS 186-5 §6.4.2 step 1. An s above n/2 is in range, and accepted: anyone can turn
  (r, s) into (r, n − s), so the form says nothing the other does not. For RSA,
  [RFC 8017] §5.2.2 step 1, "signature representative out of range". `rsa` checks it too,
  with the error it gives every failure, so vcrd checks it first, to name it.
- **Remedy.** Obtain the credential again from its issuer. Another verifier may accept
  this signature.

### <a id="verify.crit_unsupported"></a>`verify.crit_unsupported`

- **Meaning.** `crit` lists extensions vcrd does not implement, so the JWS is invalid.
  vcrd still checks the signature and reports its outcome, for information.
- **Attribution and severity.** `vcrd`, `error`.
- **Detail.** `extensions`: those vcrd does not implement. `supported`: those it does,
  none yet.
- **Standard.** [RFC 7515] §4.1.11.
- **Remedy.** Use a verifier that implements the extensions.

### <a id="verify.proof_expired"></a>`verify.proof_expired`

- **Meaning.** `exp` is not later than the clock, less the skew: the signature has
  expired, whatever the credential's own validity period says.
- **Attribution and severity.** `input`, `error`.
- **Detail.** `claim`: `exp`. `value`: the number as written. `value_date_time`: the same
  instant as an [RFC 3339] date-time, absent outside the years -9999 to 9999. `now`: the
  clock. `skew_seconds`: the skew allowed.
- **Standard.** [RFC 7519] §4.1.4; [VC-JOSE-COSE] §3.1.3.
- **Remedy.** `--now` checks the signature as of another time, and `--clock-skew` allows
  for clocks that differ.

### <a id="verify.proof_not_yet_valid"></a>`verify.proof_not_yet_valid`

- **Meaning.** `nbf` (Not Before) is later than the clock, plus the skew.
- **Attribution and severity.** `input`, `error`.
- **Detail.** As for `verify.proof_expired`, with `claim` `nbf`.
- **Standard.** [RFC 7519] §4.1.5.
- **Remedy.** As for `verify.proof_expired`.

### <a id="verify.proof_issued_in_future"></a>`verify.proof_issued_in_future`

- **Meaning.** `iat` (Issued At) is later than the clock, plus the skew. [RFC 7519] sets no
  rule for it, so this is a warning.
- **Attribution and severity.** `input`, `warning`.
- **Detail.** As for `verify.proof_expired`, with `claim` `iat`.
- **Standard.** [RFC 7519] §4.1.6.
- **Remedy.** Usually a difference between the issuer's clock and the verifier's;
  `--clock-skew` allows for it.

### <a id="verify.no_key_material"></a>`verify.no_key_material`

- **Meaning.** vcrd found no key to verify with.
- **Attribution and severity.** `environment`, `error`.
- **Detail.** `consulted`: where vcrd looked: `issuer_identifier`, `caller_supplied`,
  `credential_embedded`.
- **Standard.** None: vcrd's order of key sources ([REQUIREMENTS] §10; [ARCHITECTURE]
  §8).
- **Remedy.** When a credential gives no key at all, verify does not run, and
  `phases.verify.blocked_by` reports `missing: key_material` instead. This finding says
  that verify ran and no key could decide, with nothing else to say why: for example,
  the caller opted in to an embedded key alone, and the only key the credential carries
  is of a type vcrd cannot use. Supply a key vcrd can use.

### <a id="verify.issuer_method_unsupported"></a>`verify.issuer_method_unsupported`

- **Meaning.** The issuer identifier uses a URL scheme or DID method vcrd cannot resolve
  to a key, and no other key decides. When another key does, this is
  `verify.issuer_key_not_obtained` instead.
- **Attribution and severity.** `vcrd`, `error`.
- **Detail.** `method`: the scheme, such as `https`, or the method, such as `did:web`.
- **Standard.** None: vcrd resolves offline methods first, `did:key` alone in milestone 1,
  and methods that need the network only with the caller's opt-in ([REQUIREMENTS] §8,
  §10).
- **Remedy.** Use a verifier that resolves `method`, or let another key decide: an
  embedded key with `--allow-embedded-key`, or, in milestone 2, a key of your own
  ([DEVELOPMENT-PLAN.md]).

### <a id="verify.issuer_key_not_obtained"></a>`verify.issuer_key_not_obtained`

- **Meaning.** vcrd cannot obtain the issuer key, so another key decides, as
  [ARCHITECTURE] §8's key and proof table has it, counting that issuer key as not
  present. The deciding proof key is not compared with the issuer key.
- **Attribution and severity.** `vcrd`, `warning`.
- **Detail.** `issuer`: the issuer identifier. `method`: its scheme, such as `https`, or
  its DID method, such as `did:web`. `reason`: `method_unsupported`, a scheme or method
  vcrd does not resolve.
- **Standard.** [ARCHITECTURE] §8, "Keys and proofs"; the decision of 2026-11-16
  ([DEVELOPMENT-PLAN.md], milestone 2). [RFC 8725] §3.8 has the application check that
  the keys belong to the issuer, which vcrd cannot do here.
- **Remedy.** The result establishes that the deciding proof key's proof is correct,
  not that the key is the issuer's. A trust layer that needs that binding must obtain the
  issuer key another way.

### <a id="verify.did_key_undecodable"></a>`verify.did_key_undecodable`

- **Meaning.** The issuer is a `did:key` that cannot be decoded.
- **Attribution and severity.** `input`, `error`.
- **Detail.** `problem`, one of:
  - `version_present`: a component, such as `1`, comes before the multibase value;
  - `not_base58btc`: the multibase value does not start with `z`;
  - `base58_invalid`: it is not valid base58btc;
  - `codec_invalid`: the multicodec header is not a valid unsigned varint;
  - `{"key_length": {"expected": n, "found": m}}`: the key has the wrong length for its
    codec; a P-256, P-384 or P-521 key is a compressed point, 33, 49 or 67 bytes, so an
    uncompressed one is this;
  - `point_invalid`: the key is not a point on the curve, or not in compressed form: its
    first octet is not `0x02` or `0x03` (SEC 1 v2.0 §2.3.4);
  - `point_not_canonical`: the key is a point, encoded other than as [RFC 8032] §5.1.3
    requires, so that the same point would have another `did:key` and thumbprint.
- **Standard.** [did:key] v0.9: the Create algorithm's step 3, the Decode Public Key
  algorithm, and the Signature Method Creation algorithm's steps 3 and 4, whose table
  gives P-256 and P-384 keys as compressed; the [multicodec table] for `p521-pub`, which
  did:key's table does not list; [RFC 8032] §5.1.3 for `point_not_canonical`. The method's syntax has no version, though its
  Create algorithm reads one.
- **Remedy.** The issuer identifier is malformed. Obtain the credential again from its
  issuer.

### <a id="verify.did_key_codec_unsupported"></a>`verify.did_key_codec_unsupported`

- **Meaning.** The `did:key` names a signing key type vcrd cannot use.
- **Attribution and severity.** `vcrd`, `error`; a `warning` when the issuer key does not
  decide because the caller's own key overrides it (`--allow-key-override`), since a
  refusal of a key that does not decide leaves the outcome as the rules have it.
- **Detail.** `codec`: the multicodec code, in hexadecimal. `name`: its name in the
  [multicodec table], when vcrd knows it, otherwise absent.
- **Standard.** None: the key types vcrd implements ([ARCHITECTURE] §8).
- **Remedy.** Use a verifier that implements `name`. vcrd decodes `ed25519-pub`,
  `p256-pub`, `p384-pub` and `p521-pub` ([ARCHITECTURE] §8). `key_provenance` lists the
  key as the issuer key, refused (`type_unsupported`), with no thumbprint, since vcrd does
  not decode it.

### <a id="verify.did_key_not_for_signing"></a>`verify.did_key_not_for_signing`

- **Meaning.** The `did:key` holds a key-agreement key, X25519 or X448, which cannot
  verify a signature.
- **Attribution and severity.** `input`, `error`; a `warning` when the caller's own key
  overrides the issuer key (`--allow-key-override`), as for
  `verify.did_key_codec_unsupported`.
- **Detail.** `codec`: the multicodec code, in hexadecimal. `name`: `x25519-pub` or
  `x448-pub`.
- **Standard.** [RFC 8037] §3.2: these keys MUST NOT be used for signing.
- **Remedy.** The issuer identifier names a key the issuer cannot sign with. Obtain the
  credential again from its issuer.

### <a id="verify.weak_key"></a>`verify.weak_key`

- **Meaning.** The key cannot bind a signature to a message, so vcrd refuses it, and makes
  no proof with it. The key is the issuer's `did:key`, a `did:key` that `kid` names, or the
  header's `jwk`: one check, wherever the key came from. A weak key in the caller's key
  set is `verify.key_set_weak_key`, and an HMAC key shorter than its algorithm allows is
  `verify.key_too_short`.
- **Attribution and severity.** `input`, `error`; a `warning` when the key does not decide,
  as when the caller's own key overrides the issuer key (`--allow-key-override`).
- **Detail.** `key`: the key, named as `key_provenance.keys` names it, by its `kinds`,
  `method`, `location` or `kid`, and `thumbprint`. `criterion`: the weak-key test it fails;
  for Ed25519, `small_order`; for RSA, `{"modulus_too_short": {"bits": b, "minimum":
  2048}}`, with `b` the modulus's length in bits.
- **Standard.** [REQUIREMENTS] §10, with the criteria in [ARCHITECTURE] §8. [RFC 8032]
  does not ask a verifier to check the key; vcrd checks it when the key is resolved, so
  that the finding names it. [RFC 7518] §3.3 and §3.5: a key of 2048 bits or larger MUST
  be used with RS256 to RS512 and PS256 to PS512.
- **Remedy.** The signature establishes nothing: under a small-order Ed25519 key,
  signatures that verify for almost any message can be made without a private key. An
  RSA key shorter than 2048 bits is one the algorithm's definition forbids; the issuer
  must sign with a longer key.

### <a id="verify.key_too_large"></a>`verify.key_too_large`

- **Meaning.** An RSA key's modulus is longer than the caller's limit, 4096 bits by
  default, so vcrd does not build the key, and makes no proof with it: the work of a
  proof grows with the modulus. The key is the header's `jwk`. A member of the caller's
  key set over the limit is `verify.key_set_member_ignored`, with `modulus_too_large`.
- **Attribution and severity.** `policy`; an `error` when the key decides, and a `warning`
  otherwise. A refused embedded key never decides, so for a header `jwk` it is a warning.
- **Detail.** `key`: the key, named as `key_provenance.keys` names it, with its
  thumbprint. `bits`: the modulus's length in bits. `limit`: the limit, in bits.
- **Standard.** None: a limit of vcrd's own, the caller's to raise ([ARCHITECTURE] §10
  [Q4]; the decision of 2026-12-01, [DEVELOPMENT-PLAN.md], milestone 2). [RFC 7518] §3.3
  sets a minimum and no maximum.
- **Remedy.** A caller that expects keys this long can raise `max_rsa_modulus_bits` in the
  configuration file's `[limits]` table ([configuration.md], "Limits").

### <a id="verify.key_too_short"></a>`verify.key_too_short`

- **Meaning.** The key is shorter than the declared algorithm requires, so no proof is
  made with it: for HS256, HS384 and HS512, an `oct` key shorter than the hash's output,
  256, 384 or 512 bits. It is checked where the algorithm is bound to the key, not when the
  key set is read, since whether a key is too short depends on the algorithm: a 128-bit
  `oct` key serves A128KW. A short key with zero octets appended meets the minimum, and
  vcrd cannot tell it from a random key that ends in zero octets.
- **Attribution and severity.** `input`, `error`, as `verify.key_type_mismatch` is,
  reported for the deciding proof key. The key is not refused: its `proof` is
  `not_attempted`, and a member holding it is as one whose key did not sign.
- **Detail.** `algorithm`: the declared algorithm. `bits`: the key's size in bits.
  `minimum`: the least size the algorithm allows, in bits.
- **Standard.** [RFC 7518] §3.2: "A key of the same size as the hash output (for instance,
  256 bits for "HS256") or larger MUST be used with this algorithm." [ARCHITECTURE] §10
  [S2]; the decision of 2026-12-04 ([DEVELOPMENT-PLAN.md], milestone 2).
- **Remedy.** The issuer and its verifiers share a key at least `minimum` bits long.

### <a id="verify.embedded_key_refused"></a>`verify.embedded_key_refused`

- **Meaning.** The only key on offer is the embedded key, one the credential carries
  about its own proof, which vcrd lets decide the outcome only if the caller opts in.
- **Attribution and severity.** `policy`, `error`.
- **Detail.** `location`: where the key is, such as `header.jwk`.
- **Standard.** [REQUIREMENTS] §10's key sources, with the rules in [ARCHITECTURE] §8,
  "Keys and proofs". [RFC 7515] §4.1.3 defines `jwk`.
- **Remedy.** The proof with the embedded key, its `proof` in `key_provenance.keys`,
  establishes only that whoever made the credential holds its private key;
  `verify.non_deciding_key_proof_correct` says when that proof is correct. With
  `--allow-embedded-key`, the embedded key decides.

### <a id="verify.embedded_keys_differ"></a>`verify.embedded_keys_differ`

- **Meaning.** The credential carries two embedded keys not known to be the same key,
  the header's `jwk` and the `did:key` its `kid` names, and the caller opted in to an
  embedded key alone. Neither may decide, so no key does.
- **Attribution and severity.** `input`, `error`.
- **Detail.** `keys`: each embedded key, named as `key_provenance.keys` names it, by its
  `kinds`, `location` and `thumbprint`.
- **Standard.** [RFC 7515] §4.1.3 makes `jwk` the key that signed; the decision of
  2026-11-16 ([DEVELOPMENT-PLAN.md], milestone 2). Two keys the credential asserts about
  itself that disagree leave nothing to choose between them.
- **Remedy.** The credential contradicts itself about the key that signed. Each key's
  `proof` in `key_provenance.keys` says which, if either, gives a correct proof.

### <a id="verify.embedded_key_mismatch"></a>`verify.embedded_key_mismatch`

- **Meaning.** The embedded key is not the issuer key. It never changes the deciding
  proof key.
- **Attribution and severity.** `input`, `warning`.
- **Detail.** `embedded_key`: the embedded key, and `key`: the issuer key, each named as
  `key_provenance.keys` names it, by its `kinds`, `method` or `location`, and
  `thumbprint`.
- **Standard.** [RFC 7515] §4.1.3 makes `jwk` the public key that corresponds to the key
  that signed; [ARCHITECTURE] §8.
- **Remedy.** The credential carries a key other than the one its issuer identifier
  gives. The embedded key's `proof` in `key_provenance.keys` says whether the proof with
  it is correct; when it is and the deciding proof is not,
  `verify.embedded_key_proof_correct` says so too.

### <a id="verify.embedded_key_proof_correct"></a>`verify.embedded_key_proof_correct`

- **Meaning.** The proof with the embedded key is correct and the deciding proof is not,
  and the two keys are known to differ: whoever signed holds the embedded key's private
  key, and the embedded key is not the deciding proof key.
- **Attribution and severity.** `input`, `warning`. The deciding proof's own findings
  already fail verify.
- **Detail.** `embedded_key`: the embedded key, and `key`: the deciding proof key, each
  named as `key_provenance.keys` names it, by its `kinds`, `method` or `location`, and
  `thumbprint`.
- **Standard.** [RFC 8725] §3.8: the keys must belong to the issuer, or the application
  must reject the JWT. [ARCHITECTURE] §8's key and proof table, the row with the
  embedded proof correct and the issuer proof incorrect.
- **Remedy.** This is key substitution: a credential that names an issuer, signed with a
  key that is not the issuer's. The signature establishes nothing about the issuer.

### <a id="verify.non_deciding_key_proof_correct"></a>`verify.non_deciding_key_proof_correct`

- **Meaning.** The proof with a key that is not the deciding proof key is correct, though
  it does not count toward the outcome: whoever signed holds that key's private key, or,
  for a symmetric key, whoever made the MAC holds the key. Where that is key substitution, `verify.embedded_key_proof_correct` is reported
  instead; where it is the key of a key set member that is not eligible, the member's own
  finding says so instead (`verify.caller_key_excluded`,
  `verify.key_set_kid_not_header_kid` or `verify.caller_key_alg_alias`).
- **Attribution and severity.** `input`, `warning`.
- **Detail.** `key`: the key, named as `key_provenance.keys` names it, by its `kinds`,
  `method`, `location` or `members`, and `thumbprint`. `why`: why its proof does not
  count, either the reason it is refused, such as `embedded_key_alone` for an embedded key
  alone without the caller's opt-in, or `another_key_decides`, as when the issuer key
  decides but vcrd cannot compare it with this key.
- **Standard.** [ARCHITECTURE] §8, "Keys and proofs": the rules that say which key
  decides, and the proofs with the other keys, made for information.
- **Remedy.** Nothing fails because of it. It says what the credential's signature
  establishes beside the outcome: a trust layer that accepts this key on other grounds,
  or a caller that opts in to it, would find the signature correct.

### <a id="verify.symmetric_proof"></a>`verify.symmetric_proof`

- **Meaning.** The deciding proof is correct, and its key is symmetric: the proof is a
  MAC, under HS256, HS384 or HS512. A correct MAC establishes only that some holder of the
  key made it, the caller included, and no one but a holder can check it. Whether the
  issuer made it is a trust layer's question: a holder that knows the key is shared with
  the issuer alone, and that did not make the credential itself, can take the issuer as
  its origin. It never fails verify.
- **Attribution and severity.** `input`, which chose a MAC; `warning`.
- **Detail.** `algorithm`: the declared algorithm. `key`: the deciding key, named as
  `key_provenance.keys` names it, by its `kinds` and `members`; it has no thumbprint,
  which would be a hash of the secret.
- **Standard.** [RFC 7515] §10.5: "Validation of a MAC only provides corroboration that
  the message was generated by one of the parties that knows the symmetric MAC key", and
  "MAC validation cannot be used to prove origination to a third party." The decision of
  2026-12-06 ([DEVELOPMENT-PLAN.md], milestone 2).
- **Remedy.** None needed: it says what the proof establishes. A proof that others can
  check is a signature, by a private key.

### <a id="verify.key_set_member_ignored"></a>`verify.key_set_member_ignored`

- **Meaning.** With `--key-set-checks lenient`, a member of the key set passed with
  `--key-set` is ignored, and the rest of the set is used. Reported once per verify,
  before the proof's findings. With `strict`, the default, the set is rejected instead, a
  caller error (`key_set_rejected`, [output.md](output.md)). A member is a JWK, whose own
  JSON members RFC 7517 §4 calls parameters, as here.
- **Attribution and severity.** `policy`, `warning`: the key set is the caller's.
- **Detail of each example.** `index`: the member's position in `keys`, from 0, which names
  it and gives it no precedence. `kid`: its `kid`, when that is a string. `problem`, one
  of:
  - `not_object`: the member is not a JSON object;
  - `{"parameter_repeated": name}`: a parameter's name appears more than once;
  - `kty_missing`: no `kty`, or one that is not a string;
  - `{"kty_unknown": kty}`: a key type vcrd does not know;
  - `{"parameter_missing": name}`: a parameter the key type requires is absent or not a
    string;
  - `{"parameter_invalid": name}`: `kid`, `alg` or `use` is not a string, or `key_ops`
    is not an array of strings;
  - `key_invalid`: the parameters do not decode to a key, such as an Ed25519 `x` that is
    not a point, an RSA `n` with a leading zero octet, or an `oct` key's `k` that is not
    strict base64url, with padding, stray trailing bits or the standard alphabet's `+`
    and `/`, so that one key has one spelling; or a parameter the thumbprint covers that
    holds a character JSON must escape, for which [RFC 7638] §3.3 defines no thumbprint;
  - `{"modulus_too_large": {"bits": b, "limit": l}}`: an RSA modulus `b` bits long, over
    the caller's limit `l`, 4096 bits by default, which vcrd does not build.
- **Standard.** [RFC 7517] §5: an implementation should ignore a member whose `kty` it
  does not understand, that lacks required parameters, or whose values are out of range.
  §4 lets a parser reject a JWK whose parameter names repeat; §4.2–4.5 define `use`,
  `key_ops`, `alg` and `kid`.
- **Remedy.** Correct the member, or remove it if it is not meant for vcrd.

### <a id="verify.key_set_private_key"></a>`verify.key_set_private_key`

- **Meaning.** With `--key-set-checks lenient`, a member of the key set passed with
  `--key-set` carries private-key parameters, such as `d`, which verifying does not need:
  whoever has the file has the private key. vcrd uses the member's public parameters, and
  never shows the private ones. An `oct` key's `k` is the key itself, and is not reported
  here. Reported once per verify, before the proof's findings. With `strict`, the
  default, the set is rejected instead (`key_set_rejected`).
- **Attribution and severity.** `policy`, `warning`: the key set is the caller's.
- **Detail of each example.** `index`: the member's position in `keys`, from 0. `kid`: its
  `kid`, when that is a string. `parameters`: the private parameters present.
- **Standard.** [RFC 7518] §6.2.2 and §6.3.2, and [RFC 8037] §2, define the private
  parameters; a verifier needs only the public ones.
- **Remedy.** Give vcrd a key set of public keys only, and keep the private key where its
  holder alone can read it.

### <a id="verify.key_set_kid_repeated"></a>`verify.key_set_kid_repeated`

- **Meaning.** With `--key-set-checks lenient`, two or more different keys of one key type
  in the key set passed with `--key-set` share a `kid`, and the rest of the set is used.
  With `strict`, the default, the set is rejected instead (`key_set_rejected`). Members
  that share a `kid` and differ in key type, by `kty` and `crv`, are alternatives and not
  this; members that hold one key are `verify.key_set_key_repeated`. Reported once per
  verify, before the proof's findings.
- **Attribution and severity.** `policy`, `warning`.
- **Detail of each example.** `kid`: the shared `kid`. `kty`, and `crv` when the key type
  has one. `members`: the positions in `keys` of the members with the `kid` and the key
  type.
- **Standard.** [RFC 7517] §4.5: different keys within a JWK Set should have distinct
  `kid`s; keys of different types may share one as equivalent alternatives. The decision
  of 2026-11-24 ([DEVELOPMENT-PLAN.md], milestone 2).
- **Remedy.** Give each key its own `kid`.

### <a id="verify.key_set_weak_key"></a>`verify.key_set_weak_key`

- **Meaning.** With `--key-set-checks lenient`, a member of the key set passed with
  `--key-set` holds a weak key, one that cannot bind a signature to a message, and the
  member is not used; the rest of the set is. With `strict`, the default, the set is
  rejected instead (`key_set_rejected`). Reported once per verify, before the proof's
  findings. A weak key the credential names is `verify.weak_key`.
- **Attribution and severity.** `policy`, `warning`: the key set is the caller's.
- **Detail of each example.** `index`: the member's position in `keys`, from 0. `kid`: its
  `kid`, when that is a string. `criterion`: the weak-key test it fails, as
  `verify.weak_key` names it; for Ed25519, `small_order`.
- **Standard.** [REQUIREMENTS] §10, with the criteria in [ARCHITECTURE] §8. The decision
  of 2026-11-29 ([DEVELOPMENT-PLAN.md], milestone 2).
- **Remedy.** Remove the member: no proof under its key establishes anything.

### <a id="verify.key_set_key_repeated"></a>`verify.key_set_key_repeated`

- **Meaning.** One key appears in two or more members of the key set passed with
  `--key-set`. The key is listed once in `key_provenance.keys`, with every member holding
  it. Reported once per verify, before the proof's findings, whatever `--key-set-checks`
  says: it is confusing, not wrong. `oct` members hold one key under an HMAC algorithm
  when HMAC makes their keys one, though their `k` differ: a `k` and the same `k` with
  zero octets appended, up to the hash's block of 64 octets for SHA-256 and 128 for
  SHA-384 and SHA-512, or a `k` longer than the block and its hash. The key listed for an
  HMAC proof is then the shortest spelling, its length the one HS256, HS384 and HS512's
  minimum checks.
- **Attribution and severity.** `policy`, `warning`.
- **Detail of each example.** `thumbprint`: the key's RFC 7638 thumbprint; absent for an
  `oct` key, whose thumbprint would be a hash of the secret. `members`: each member
  holding it, by `index` and `kid`. `algorithms`: for `oct` members, the HMAC algorithms
  under which they hold one key, such as `["HS384", "HS512"]`; absent for a public key, one
  key under every algorithm. Members that hold one key under some algorithms and another
  set under others are named once for each set.
- **Standard.** [RFC 7517] §5: a JWK Set is a set of keys. [RFC 2104] §2: a key no longer
  than the hash's block is padded with zero octets, and a longer one is hashed first. The
  decisions of 2026-11-24 and 2026-12-04 ([DEVELOPMENT-PLAN.md], milestone 2).
- **Remedy.** Keep one member for the key, with the parameters meant for it.

### <a id="verify.key_set_kid_not_header_kid"></a>`verify.key_set_kid_not_header_kid`

- **Meaning.** A member of the key set passed with `--key-set`, whose key's proof is
  correct, has a `kid` that is not the header's, resolved as inspect resolves it (the
  member's is compared as written). With `--key-set-checks strict`, the default, the
  member is not eligible to be the caller-supplied key, and its key is listed refused,
  `refused: kid_not_header_kid`, unless it is also the issuer key or an embedded key. With
  `lenient`, the member is eligible. A member whose key did not sign is not named.
- **Attribution and severity.** `policy`. With `strict`, an `error` when no eligible
  member's key gives a correct proof, which is then why verify fails, beside
  `verify.caller_key_not_found`; a `warning` otherwise. With `lenient`, a `warning`.
- **Detail of each example.** `key`: the key, as `key_provenance.keys` names it, without its
  `members`. `member`: the member, by `index` and `kid`. `header_kid`: the header's,
  resolved.
- **Standard.** [RFC 7517] §4.5: `kid` selects a key within a JWK Set, and a key's `kid`
  is the one its holder gave it. The decision of 2026-11-24 ([DEVELOPMENT-PLAN.md],
  milestone 2).
- **Remedy.** Give the member the header's `kid`, or no `kid`, if the key is meant to
  verify credentials that name it so; or pass `--key-set-checks lenient`.

### <a id="verify.caller_key_not_found"></a>`verify.caller_key_not_found`

- **Meaning.** No eligible member of the key set passed with `--key-set` has a key whose
  proof is correct, and none is chosen to explain why: neither a member holding the issuer
  key nor one key that every eligible member holds. A refused caller-supplied key stands
  in `key_provenance.keys`, `refused: not_found`, so that vcrd never falls back to the
  issuer key alone. A member is eligible when the algorithm takes its key type, its own
  `alg`, `use` and `key_ops` allow the algorithm, and, with `--key-set-checks strict`,
  its `kid` is the header's or absent and its `alg` does not name the algorithm by its
  other name. A member whose key's proof is correct and which is not eligible is named by
  its own finding. Not reported when the declared algorithm itself is refused, by
  `verify.algorithm_missing`, `verify.algorithm_invalid`, `verify.algorithm_none`,
  `verify.algorithm_unsupported` or `verify.algorithm_not_allowed`: then no member's proof
  was made, and that finding says why; the refused key still stands in.
- **Attribution and severity.** `policy`, `error`.
- **Detail.** `kid`: the header's `kid`, resolved; absent when the header has none.
- **Standard.** [RFC 8725] §3.8: a key set bound to no issuer identifier binds its keys
  to no issuer, so vcrd uses only a key that verifies and that the set allows. The
  decision of 2026-11-24 ([DEVELOPMENT-PLAN.md], milestone 2).
- **Remedy.** Check that the key set holds the signer's key, and that the member's
  parameters allow the algorithm. A key listed refused with a correct proof signed the
  credential; its own finding says why it is not eligible.

### <a id="verify.caller_key_excluded"></a>`verify.caller_key_excluded`

- **Meaning.** A member of the key set passed with `--key-set`, whose key's proof is
  correct, has its own `alg`, `use` or `key_ops` excluding the algorithm the credential
  declares, so it is not eligible to be the caller-supplied key: its key is listed
  refused, `refused: excluded_by_member`, unless it is also the issuer key or an embedded
  key. A member whose `alg` is `EdDSA` with a header's `Ed25519`, or the reverse, with an
  Ed25519 key, is not excluded; see `verify.caller_key_alg_alias`. A member whose key did
  not sign is not named.
- **Attribution and severity.** `policy`: a member's parameters are the caller's policy.
  An `error` when no eligible member's key gives a correct proof, which is then why verify
  fails, beside `verify.caller_key_not_found`; a `warning` otherwise.
- **Detail of each example.** `key`: the key, as `key_provenance.keys` names it, without its
  `members`. `member`: the member, by `index` and `kid`. `parameter`: `alg`, `use` or
  `key_ops`. `value`: the parameter's value, an array for `key_ops`. `algorithm`: the
  declared algorithm.
- **Standard.** [RFC 8725] §3.1: each key is used with exactly one algorithm, checked
  when the cryptographic operation is done. [RFC 7517] §4.2–4.4: `use` (`sig` for a
  signature), `key_ops` (`verify`) and `alg`.
- **Remedy.** If the key is meant to verify this credential, correct the member's
  parameter; otherwise the credential is signed with an algorithm the key's holder did
  not intend.

### <a id="verify.caller_key_alg_alias"></a>`verify.caller_key_alg_alias`

- **Meaning.** A member of the key set passed with `--key-set`, whose key's proof is
  correct, has an `alg` that names the declared algorithm by its other name: `EdDSA` for
  `Ed25519`, or the reverse, with an Ed25519 key. The two are one algorithm; a verifier
  that compares the names would refuse the key. With `--key-set-checks lenient`, the
  member is eligible. With `strict`, the default, it is not, and its key is listed
  refused, `refused: alg_alias`, unless it is also the issuer key or an embedded key.
- **Attribution and severity.** `policy`. With `strict`, an `error` when no eligible
  member's key gives a correct proof, beside `verify.caller_key_not_found`; a `warning`
  otherwise. With `lenient`, a `warning`.
- **Detail of each example.** `key`: the key, as `key_provenance.keys` names it, without its
  `members`. `member`: the member, by `index` and `kid`. `alg`: the member's. `declared`:
  the credential's.
- **Standard.** [RFC 8037] §3.1 defines `EdDSA`, whose curve the key gives; [RFC 9864]
  §2.2 defines `Ed25519` and deprecates the polymorphic name. The decisions of 2026-11-19
  and 2026-11-24 ([DEVELOPMENT-PLAN.md], milestone 2).
- **Remedy.** Write the member's `alg` as the credential's header does, `Ed25519` by
  preference, if other verifiers will use the set; or pass `--key-set-checks lenient`.

### <a id="verify.caller_key_type_unsupported"></a>`verify.caller_key_type_unsupported`

- **Meaning.** The caller-supplied key, the key every eligible member of the key set
  holds when none gives a correct proof, is of a type vcrd cannot use, such as an Ed448
  key with `EdDSA`: the key is refused, `refused: type_unsupported`. A refused caller-supplied key may still decide, so that no
  other key can.
- **Attribution and severity.** `vcrd`, `error` when the key decides; a `warning` when the
  issuer key decides instead, and `verify.caller_key_not_issuer_key` is the error.
- **Detail.** `key`: the key, as `key_provenance.keys` names it. `kty`, and `crv` when the
  key type has one.
- **Standard.** None: what vcrd supports ([DEVELOPMENT-PLAN.md], milestone 2, adds the
  RFC 7518 signature algorithms).
- **Remedy.** Use a verifier that supports the key type, or a release of vcrd that does.

### <a id="verify.caller_key_not_issuer_key"></a>`verify.caller_key_not_issuer_key`

- **Meaning.** The caller-supplied key is not the issuer key. The issuer key decides, and
  the caller-supplied key may not take its place. An issuer key vcrd cannot decode is
  not known to be the same key, so this applies to it too.
- **Attribution and severity.** `policy`, `error`.
- **Detail.** `caller_key` and `issuer_key`: the two keys, as `key_provenance.keys` names
  them.
- **Standard.** [ARCHITECTURE] §8, "Keys and proofs", rule 1: a caller-supplied key and an
  issuer key, when both are present, must be the same key, unless the caller opts in to
  the override.
- **Remedy.** Check that the key set holds the issuer's key. The proof with the
  caller-supplied key, in its `proof`, says whether that key signed the credential. To
  let it decide in the issuer key's place, pass `--allow-key-override`.

### <a id="verify.issuer_key_overridden"></a>`verify.issuer_key_overridden`

- **Meaning.** The caller-supplied key is not the issuer key, and decides in its place,
  as `--allow-key-override` allows. The result says nothing of the issuer key beyond
  this warning: its proof's result, which does not count. A finding that refuses the
  issuer key, such as `verify.did_key_codec_unsupported`, is a warning too.
- **Attribution and severity.** `policy`, `warning`.
- **Detail.** `issuer_key`: the key, as `key_provenance.keys` names it. `proof`: its
  proof's result, `correct`, `incorrect` or `not_attempted`.
- **Standard.** [ARCHITECTURE] §8, "Keys and proofs", rule 1, and the decision of
  2026-11-13 ([DEVELOPMENT-PLAN.md], milestone 2). [RFC 8725] §3.8 has an application
  check that a JWT's keys belong to its issuer, which the override sets aside.
- **Remedy.** The result establishes that the caller's key signed the credential, not that
  the issuer did. With `proof: correct`, the issuer key also signed it.

### <a id="verify.different_keys_correct"></a>`verify.different_keys_correct`

- **Meaning.** Two different keys both give correct proofs, so the signature binds no one
  key, and vcrd does not succeed, whatever the caller's opt-ins. ECDSA public-key
  recovery computes, from any signature, a second public key under which it verifies.
  That key depends on the signature, so it cannot be in the credential the signature
  covers: it comes with the caller's keys, as in `fixtures/different-keys-correct.jwt`
  and its key set.
- **Attribution and severity.** `input`, `error`.
- **Detail.** `keys`: each key whose proof is correct, as `key_provenance.keys` names it.
- **Standard.** [ARCHITECTURE] §8, "Keys and proofs"; the decision of 2026-11-13
  ([DEVELOPMENT-PLAN.md], milestone 2). [SEC 1] §4.1.6 describes public-key recovery.
- **Remedy.** Treat the signature as establishing nothing about who signed: obtain the
  credential again from its issuer.

## Checks not evaluated

A result's `not_evaluated` lists the checks vcrd did not make, each as `what`, the check,
and `why`, the reason, so that a result never reads as more than it checked
([REQUIREMENTS] §12, and §15's *Not evaluated*). A check is listed only when it applies
to the input: `revocation_status`, for example, only when the credential has
`credentialStatus`. When parse fails, only `issuer_accreditation` is listed, and `phases`
says which phases did not run.

vcrd does not assess trust ([REQUIREMENTS] §1, §4). These entries, with the rest of the
result, are information for the layer that decides whether to rely on a credential: each
says what the result does not establish, so that the layer can establish it another way,
or decide without it.

`text` names this section below its table of the checks not evaluated; `plain` and JSON
give the names alone. Each entry gives:

- **Meaning**: what the check would establish.
- **Listed**: when a result lists the check, and with which reason.
- **Standard**: the text the check comes from.
- **Takeaway**: what a result establishes without the check, and what it leaves to its
  reader.

### <a id="not_evaluated.issuer_accreditation"></a>`issuer_accreditation`

- **Meaning.** Whether a trust anchor the caller supplies, such as a list of accredited
  issuers, includes the credential's issuer. The anchor, and what inclusion in it means,
  are the caller's; vcrd would report whether the issuer is in it.
- **Listed.** In every result, as `not_implemented`: no caller can supply a trust anchor
  yet ([REQUIREMENTS] §9, §16 item 14). Once one can, a result made without one lists
  the check as `no_parameters_supplied`.
- **Standard.** [VCDM 2.0] Appendix A.3: the `issuer` property identifies the issuer to
  the verifier, and some ecosystems keep lists of verified issuers. Appendix A gives no
  conformance criteria for validation, the verifier's decision whether to rely on a
  credential.
- **Takeaway.** `passed` establishes that the signature verifies under the key the
  issuer identifier names: `key_provenance` says how vcrd derived that key, and its
  thumbprint names it. It does not establish who controls the identifier: anyone can
  generate a `did:key`, with no registration. The issuer identifier, the thumbprint and
  the provenance are what a trust layer needs to decide whether this issuer may issue
  this kind of credential.

### <a id="not_evaluated.context_resolution"></a>`context_resolution`

- **Meaning.** What the credential's `@context` documents define its terms to mean:
  obtaining each context and expanding the credential with [JSON-LD 1.1], so that each
  term, such as a type or a claim's name, maps to the IRI (Internationalized Resource
  Identifier) its issuer intended.
- **Listed.** For every VC-JOSE-COSE credential, as `not_implemented`.
- **Standard.** [VCDM 2.0] §4.3: each `@context` item after the first must be
  processable as a JSON-LD context. §5.3 lets an issuer give the digest of a context
  document, in `relatedResource`, for a verifier to compare. §6.3 describes processing
  without JSON-LD: accepting only the `@context` values an application knows, in the
  order it expects, with documents that match known digests.
- **Takeaway.** vcrd read the types and the claims' names as JSON strings. It checked
  that the first `@context` item is the VCDM 2.0 context and that later items are URLs or
  objects (`inspect.context_missing`, `inspect.context_first_invalid`,
  `inspect.context_entry_invalid`). It retrieved no context document, so it compared
  none with a digest. What a name such as `degree` means is whatever the listed contexts
  define. An application that depends on that meaning processes JSON-LD itself or, as
  §6.3 describes, accepts only the `@context` values it knows. They are in
  `credential.metadata`, as `@context[0]`, `@context[1]` and so on.

### <a id="not_evaluated.audience"></a>`audience`

- **Meaning.** Whether the JWT's `aud` claim names the recipient processing it.
- **Listed.** When the JWT has `aud`, as `no_parameters_supplied`: no caller can supply
  an expected audience until milestone 4 ([DEVELOPMENT-PLAN.md]).
- **Standard.** [RFC 7519] §4.1.3: when `aud` is present, a recipient that does not
  identify itself with one of its values must reject the JWT.
- **Takeaway.** A credential addressed to another recipient verifies the same. A
  recipient compares `aud`, in `credential.metadata`, with its own identifiers.

### <a id="not_evaluated.holder_binding"></a>`holder_binding`

- **Meaning.** Whether whoever presents the credential holds the private key that `cnf`
  names ([RFC 7800] §3.1).
- **Listed.** When the JWS header or the claims have `cnf`, as `not_implemented`: the
  check needs a presentation, which vcrd verifies from milestone 4 ([DEVELOPMENT-PLAN.md]).
- **Standard.** [VC-JOSE-COSE] §4.1.3: `cnf` identifies a proof-of-possession key, and
  binding a credential to its holder is recommended.
- **Takeaway.** A credential alone shows nothing about who presents it: a copy verifies
  the same. Possession of the `cnf` key is shown by a presentation signed with it, over
  a challenge from the verifier.

### <a id="not_evaluated.revocation_status"></a>`revocation_status`

- **Meaning.** The status the credential's `credentialStatus` points to, such as whether
  its issuer has revoked or suspended it.
- **Listed.** When the credential has `credentialStatus`, as `not_implemented`: checking
  it means fetching a status list ([REQUIREMENTS] §15's *Verify*).
- **Standard.** [VCDM 2.0] §4.10. VCDM 2.0 §2's *verification* includes the status check
  when `credentialStatus` is present.
- **Takeaway.** A credential its issuer has since revoked verifies the same. The
  `credentialStatus` entry says where the status is published.

### <a id="not_evaluated.schema_conformance"></a>`schema_conformance`

- **Meaning.** Whether the credential conforms to the schemas its `credentialSchema`
  names.
- **Listed.** When the credential has `credentialSchema`, as `not_implemented`.
- **Standard.** [VCDM 2.0] §4.11.
- **Takeaway.** vcrd checked the structure the data model requires, not the issuer's
  schema for this kind of credential: a claim that schema requires may be missing, or of
  another type.

### <a id="not_evaluated.replay_binding"></a>`replay_binding`

- **Meaning.** Whether a presentation is bound to the request it answers, by the
  verifier's challenge and domain, so that a recorded presentation cannot be replayed.
- **Listed.** Not yet: vcrd verifies presentations from milestone 4
  ([DEVELOPMENT-PLAN.md]). [REQUIREMENTS] §10 has a presentation verified without an
  expected challenge and domain report replay binding as not evaluated; the reason would
  be `no_parameters_supplied`.
- **Standard.** [REQUIREMENTS] §10, on presentation verification.
- **Takeaway.** A replayed presentation's signature verifies the same as the original's:
  only a comparison with the verifier's own challenge shows that it answers this request.

### Reasons

| `why` | Meaning | Listed |
|---|---|---|
| <a id="not_evaluated.reason.not_implemented"></a>`not_implemented` | vcrd does not make the check yet | for `issuer_accreditation`, `context_resolution`, `holder_binding`, `revocation_status` and `schema_conformance` |
| <a id="not_evaluated.reason.no_parameters_supplied"></a>`no_parameters_supplied` | the check needs a value from the caller, such as an expected audience, and none was supplied | for `audience` |
| <a id="not_evaluated.reason.requires_network"></a>`requires_network` | the check needs network access, which vcrd does not use by default ([REQUIREMENTS] §6) | not yet: for a check that fetches, such as `revocation_status` once vcrd reads status lists, run without network access |
| <a id="not_evaluated.reason.out_of_scope"></a>`out_of_scope` | vcrd does not intend to make the check | not yet: none of the checks above is out of scope |
| <a id="not_evaluated.reason.phase_not_reached"></a>`phase_not_reached` | the check belongs to a phase that did not run | not yet: when parse fails, the later phases' checks are left out, and `phases` says which phases did not run |

[ARCHITECTURE]: ../ARCHITECTURE.md
[configuration.md]: configuration.md
[DEVELOPMENT-PLAN.md]: ../DEVELOPMENT-PLAN.md
[did:key]: https://w3c-ccg.github.io/did-key-spec/
[JSON-LD 1.1]: https://www.w3.org/TR/2020/REC-json-ld11-20200716/
[multicodec table]: https://github.com/multiformats/multicodec/blob/master/table.csv
[REQUIREMENTS]: ../REQUIREMENTS.md
[RFC 2104]: https://www.rfc-editor.org/rfc/rfc2104
[RFC 3339]: https://www.rfc-editor.org/rfc/rfc3339
[RFC 7515]: https://www.rfc-editor.org/rfc/rfc7515
[RFC 7517]: https://www.rfc-editor.org/rfc/rfc7517
[RFC 7518]: https://www.rfc-editor.org/rfc/rfc7518
[RFC 7519]: https://www.rfc-editor.org/rfc/rfc7519
[RFC 7638]: https://www.rfc-editor.org/rfc/rfc7638
[RFC 7800]: https://www.rfc-editor.org/rfc/rfc7800
[RFC 8017]: https://www.rfc-editor.org/rfc/rfc8017
[RFC 8032]: https://www.rfc-editor.org/rfc/rfc8032
[RFC 8037]: https://www.rfc-editor.org/rfc/rfc8037
[RFC 8259]: https://www.rfc-editor.org/rfc/rfc8259
[RFC 8725]: https://www.rfc-editor.org/rfc/rfc8725
[RFC 9864]: https://www.rfc-editor.org/rfc/rfc9864
[SEC 1]: https://www.secg.org/sec1-v2.pdf
[VC-JOSE-COSE]: https://www.w3.org/TR/2026/REC-vc-jose-cose-20261013/
[VCDM 1.1]: https://www.w3.org/TR/2022/REC-vc-data-model-20220303/
[VCDM 2.0]: https://www.w3.org/TR/2025/REC-vc-data-model-2.0-20250515/
[WHATWG URL Standard]: https://url.spec.whatwg.org/
[XML Schema 1.1]: https://www.w3.org/TR/2012/REC-xmlschema11-2-20120405/
