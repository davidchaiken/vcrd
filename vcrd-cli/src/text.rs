//! The `text` and `plain` output (REQUIREMENTS §8; docs/output.md).
//!
//! Both print the same sections, chosen by the verbosity level from the envelope that
//! JSON prints whole, so that neither shows what the other lacks (ARCHITECTURE §6).
//! `text` lays each section out as a table; `plain` prints one `name: value` line per
//! item. Every string taken from the input is escaped before it is printed, so that a
//! credential cannot move the cursor, recolor the terminal or reorder what follows.

use std::fmt::Write as _;

use serde_json::Value;
use tabled::builder::Builder;
use tabled::settings::object::{Cell as TableCell, Columns};
use tabled::settings::{Style, Width};

use crate::view::{
    ConfigurationView, Envelope, FindingView, KeyView, LeafView, MemberView, PhaseView, ProofView,
    ResultView,
};

/// The `text` output at this verbosity, 1 to 3.
pub fn text(envelope: &Envelope, verbosity: u8) -> String {
    let mut out = String::new();
    for (index, section) in sections(envelope, verbosity).iter().enumerate() {
        if index > 0 {
            out.push('\n');
        }
        if let Some(title) = section.title {
            out.push_str(title);
            out.push('\n');
        }
        let mut builder = Builder::default();
        let table = match &section.body {
            Body::Fields(fields) => {
                let fields: Vec<&Field> =
                    fields.iter().filter(|f| f.shown != Shown::Plain).collect();
                for field in &fields {
                    builder.push_record([field.label.to_owned(), printable(&field.value)]);
                }
                let mut table = builder.build();
                table.with(Style::blank());
                for (row, field) in fields.iter().enumerate() {
                    if field.prose {
                        table.modify(TableCell::new(row, 1), wrap());
                    }
                }
                table.to_string()
            }
            Body::Table { columns, rows, .. } => {
                builder.push_record(columns.iter().map(|c| c.label.to_owned()));
                for row in rows {
                    builder.push_record(row.cells.iter().map(Cell::text));
                }
                let mut table = builder.build();
                table.with(Style::psql());
                for (index, column) in columns.iter().enumerate() {
                    if column.prose {
                        table.modify(Columns::one(index), wrap());
                    }
                }
                table.to_string()
            }
        };
        // tabled pads every cell, the last included.
        for line in table.lines() {
            out.push_str(line.trim_end());
            out.push('\n');
        }
    }
    out
}

/// The `plain` output at this verbosity, 1 to 3: a field as `name: value`, a table
/// row as `name: column=value …`, with a value quoted as a JSON string where it has
/// spaces, `=` or quotes, or is empty.
pub fn plain(envelope: &Envelope, verbosity: u8) -> String {
    let mut out = String::new();
    for section in sections(envelope, verbosity) {
        match section.body {
            Body::Fields(fields) => {
                for field in fields.iter().filter(|f| f.shown != Shown::Text) {
                    let name = join(&section.name, &field.name);
                    let _ = writeln!(out, "{}: {}", printable(&name), printable(&field.value));
                }
            }
            Body::Table {
                columns,
                rows,
                named_by_first,
            } => {
                for row in rows {
                    let mut line = format!("{}:", printable(&join(&section.name, &row.name)));
                    let skip = usize::from(named_by_first);
                    for (column, cell) in columns.iter().zip(&row.cells).skip(skip) {
                        cell.plain(column.key, &mut line);
                    }
                    out.push_str(&line);
                    out.push('\n');
                }
            }
        }
    }
    out
}

/// One part of the output.
struct Section {
    /// The JSON key it comes from, which names its lines in `plain`; empty for the
    /// top-level fields.
    name: String,
    /// Its heading in `text`; none for the summary at the top.
    title: Option<&'static str>,
    body: Body,
}

enum Body {
    Fields(Vec<Field>),
    Table {
        columns: Vec<Column>,
        rows: Vec<Row>,
        /// Whether the first column holds the row's name, which `plain` then prints
        /// once, before the colon.
        named_by_first: bool,
    },
}

struct Field {
    /// The JSON path, relative to the section's.
    name: String,
    label: &'static str,
    value: String,
    /// Wrapped at word boundaries in `text`; see [`PROSE_WIDTH`].
    prose: bool,
    shown: Shown,
}

/// Which formats print a field. `text` gives a few values as a phrase, such as where a
/// key came from, that `plain` gives as the values the phrase is made of, one per line.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Shown {
    Both,
    Text,
    Plain,
}

impl Field {
    fn text_only(self) -> Field {
        Field {
            shown: Shown::Text,
            ..self
        }
    }

    fn plain_only(self) -> Field {
        Field {
            shown: Shown::Plain,
            ..self
        }
    }
}

struct Column {
    label: &'static str,
    /// The name in `plain`.
    key: &'static str,
    /// Wrapped at word boundaries in `text`; see [`PROSE_WIDTH`].
    prose: bool,
}

/// The width at which `text` wraps prose, such as a warning. Values are never wrapped:
/// an identifier split across lines is hard to copy or search for.
const PROSE_WIDTH: usize = 72;

fn wrap() -> tabled::settings::width::Wrap<usize> {
    Width::wrap(PROSE_WIDTH).keep_words(true)
}

struct Row {
    /// The JSON path of the row, relative to the section's: a name or `[index]`.
    name: String,
    /// One per column.
    cells: Vec<Cell>,
}

enum Cell {
    Text(String),
    /// A finding's detail: one `name: value` line each in `text`, `name=value` in
    /// `plain`.
    Pairs(Vec<(String, String)>),
    /// One value on several lines in `text`, and on one in `plain`.
    Lines(Vec<String>),
}

impl Cell {
    fn text(&self) -> String {
        match self {
            Cell::Text(s) => printable(s),
            Cell::Pairs(pairs) => pairs
                .iter()
                .map(|(k, v)| format!("{}: {}", printable(k), printable(v)))
                .collect::<Vec<_>>()
                .join("\n"),
            Cell::Lines(lines) => lines
                .iter()
                .map(|l| printable(l))
                .collect::<Vec<_>>()
                .join("\n"),
        }
    }

    fn plain(&self, key: &str, line: &mut String) {
        match self {
            Cell::Text(s) if s.is_empty() => {}
            Cell::Text(s) => {
                let _ = write!(line, " {key}={}", quoted(s));
            }
            Cell::Pairs(pairs) => {
                for (k, v) in pairs {
                    let _ = write!(line, " {}={}", quoted(k), quoted(v));
                }
            }
            Cell::Lines(lines) => {
                let _ = write!(line, " {key}={}", quoted(&lines.concat()));
            }
        }
    }
}

fn field(name: &str, label: &'static str, value: impl Into<String>) -> Field {
    Field {
        name: name.to_owned(),
        label,
        value: value.into(),
        prose: false,
        shown: Shown::Both,
    }
}

fn prose_field(name: &str, label: &'static str, value: impl Into<String>) -> Field {
    Field {
        prose: true,
        ..field(name, label, value)
    }
}

fn column(label: &'static str, key: &'static str) -> Column {
    Column {
        label,
        key,
        prose: false,
    }
}

fn prose_column(label: &'static str, key: &'static str) -> Column {
    Column {
        prose: true,
        ..column(label, key)
    }
}

fn text_cell(value: impl Into<String>) -> Cell {
    Cell::Text(value.into())
}

/// The sections a verbosity level prints. Level 1 answers "did it pass, and what is
/// it"; level 2 adds everything else except the credential's metadata, which level 3
/// adds.
fn sections(envelope: &Envelope, verbosity: u8) -> Vec<Section> {
    let full = verbosity >= 2;
    let result = &envelope.result;
    let mut sections = Vec::new();
    sections.push(Section {
        name: String::new(),
        title: None,
        body: Body::Fields(summary(envelope, full)),
    });
    // No phase ran: the error says why.
    if envelope.error.is_some() && !full {
        sections.extend(warnings(envelope));
        return sections;
    }
    // Level 1 lists the warnings and errors, and counts the rest, so that nothing is
    // left out silently.
    let listed: Vec<(usize, &FindingView)> = result
        .findings
        .iter()
        .enumerate()
        .filter(|(_, f)| full || f.severity != "info")
        .collect();
    let is_listed = |code: &str| listed.iter().any(|(_, f)| f.code == code);
    let verify_requested = result.phases.verify.outcome != "not_requested";
    sections.push(phases(result, full, verify_requested, is_listed));
    if full || verify_requested {
        for (index, proof) in result.proofs.iter().enumerate() {
            sections.push(proof_section(index, proof, full));
        }
    }
    if full
        && let Some(format) = &result.format
        && !format.header.is_empty()
    {
        sections.push(leaves("format.header", "Header", &format.header));
    }
    if let Some(credential) = &result.credential {
        if !credential.claims.is_empty() {
            sections.push(leaves("credential.claims", "Claims", &credential.claims));
        }
        if verbosity >= 3 && !credential.metadata.is_empty() {
            sections.push(leaves(
                "credential.metadata",
                "Metadata",
                &credential.metadata,
            ));
        }
    }
    if !listed.is_empty() {
        sections.push(findings(&listed));
    }
    let left_out = result.findings.len() - listed.len();
    if left_out > 0 {
        let s = if left_out == 1 { "" } else { "s" };
        sections.push(Section {
            name: String::new(),
            // Under the table's heading when there is a table.
            title: listed.is_empty().then_some("Findings"),
            body: Body::Fields(vec![field(
                "findings",
                "Not shown",
                format!("{left_out} info finding{s} (see --verbosity 2)"),
            )]),
        });
    }
    // After the findings: the status is always the first line.
    sections.extend(warnings(envelope));
    if !result.not_evaluated.is_empty() {
        let rows = result
            .not_evaluated
            .iter()
            .map(|n| Row {
                name: n.what.to_owned(),
                cells: vec![text_cell(n.what), text_cell(n.why)],
            })
            .collect();
        sections.push(Section {
            name: "not_evaluated".to_owned(),
            title: Some("Not evaluated"),
            body: Body::Table {
                columns: vec![column("Check", "check"), column("Reason", "reason")],
                rows,
                named_by_first: true,
            },
        });
        // Under the table: what each check is, and what a result does not establish
        // without it. `plain` names the checks, which its readers look up there.
        sections.push(Section {
            name: String::new(),
            title: None,
            body: Body::Fields(vec![
                field(
                    "not_evaluated",
                    "Described in",
                    r#"docs/findings.md, section "Checks not evaluated""#,
                )
                .text_only(),
            ]),
        });
    }
    // Always empty until presentations (DEVELOPMENT-PLAN.md, milestone 4); counted
    // here so that nothing is dropped silently before then.
    if full && !result.contained.is_empty() {
        sections.push(Section {
            name: String::new(),
            title: Some("Contained"),
            body: Body::Fields(vec![field(
                "contained",
                "Results",
                format!("{} (see --format json)", result.contained.len()),
            )]),
        });
    }
    // What the sources gave, at the most detail; JSON always has it.
    if verbosity >= 3
        && let Some(configuration) = &envelope.configuration
    {
        sections.extend(configuration_sections(configuration));
    }
    sections
}

/// The configuration: the file read, each value a source gave, with its source, and each
/// variable vcrd ignored, its value masked as a claim's is.
fn configuration_sections(configuration: &ConfigurationView) -> Vec<Section> {
    let mut sections = Vec::new();
    let mut title = Some("Configuration");
    if let Some(file) = &configuration.file {
        sections.push(Section {
            name: "configuration".to_owned(),
            title: title.take(),
            body: Body::Fields(vec![field("file", "File", file.clone())]),
        });
    }
    if !configuration.values.is_empty() {
        let rows = configuration
            .values
            .iter()
            .map(|(key, configured)| Row {
                name: key.clone(),
                cells: vec![
                    text_cell(key.clone()),
                    text_cell(show(&configured.value)),
                    text_cell(configured.source),
                ],
            })
            .collect();
        sections.push(Section {
            name: "configuration.values".to_owned(),
            title: title.take(),
            body: Body::Table {
                columns: vec![
                    column("Setting", "setting"),
                    column("Value", "value"),
                    column("Source", "source"),
                ],
                rows,
                named_by_first: true,
            },
        });
    }
    if !configuration.ignored.is_empty() {
        let rows = configuration
            .ignored
            .iter()
            .map(|ignored| Row {
                name: ignored.variable.clone(),
                cells: vec![
                    text_cell(ignored.variable.clone()),
                    text_cell(ignored.visibility),
                    text_cell(ignored.value.clone().unwrap_or_else(|| MASKED.to_owned())),
                ],
            })
            .collect();
        sections.push(Section {
            name: "configuration.ignored".to_owned(),
            title,
            body: Body::Table {
                columns: vec![
                    column("Ignored variable", "variable"),
                    column("Visibility", "visibility"),
                    column("Value", "value"),
                ],
                rows,
                named_by_first: true,
            },
        });
    }
    sections
}

/// What vcrd also wrote to stderr as a warning, such as `--unsafe`'s.
fn warnings(envelope: &Envelope) -> Option<Section> {
    if envelope.warnings.is_empty() {
        return None;
    }
    let rows = envelope
        .warnings
        .iter()
        .enumerate()
        .map(|(index, w)| Row {
            name: format!("[{index}]"),
            cells: vec![text_cell(w.code), text_cell(w.message.clone())],
        })
        .collect();
    Some(Section {
        name: "warnings".to_owned(),
        title: Some("Warnings"),
        body: Body::Table {
            columns: vec![column("Code", "code"), prose_column("Message", "message")],
            rows,
            named_by_first: false,
        },
    })
}

fn summary(envelope: &Envelope, full: bool) -> Vec<Field> {
    let result = &envelope.result;
    let mut fields = vec![field("status", "Status", envelope.status)];
    origins(result, full, &mut fields);
    if let Some(error) = &envelope.error {
        fields.push(field("error.code", "Error", error.code));
        // On one line: clap's messages span several, which stderr shows as written.
        let message = error
            .message
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        fields.push(prose_field("error.message", "Message", message));
    }
    if full {
        fields.push(field(
            "exit_code",
            "Exit code",
            envelope.exit_code.to_string(),
        ));
        fields.push(field(
            "input.bytes",
            "Bytes",
            result.input.bytes.to_string(),
        ));
        if let Some(depth) = result.input.depth {
            fields.push(field("input.depth", "Depth", depth.to_string()));
        }
        if let Some(format) = &result.format {
            fields.push(field("format.id", "Format", format.id));
            if let Some(profile) = format.profile {
                fields.push(field("format.profile", "Profile", profile));
            }
        }
    }
    if let Some(credential) = &result.credential {
        fields.push(field("credential.kind", "Kind", credential.kind));
        if let Some(issuer) = &credential.issuer {
            fields.push(field("credential.issuer", "Issuer", issuer.clone()));
        }
        if !credential.types.is_empty() {
            fields.push(field(
                "credential.types",
                "Types",
                credential.types.join(", "),
            ));
        }
        // Named for the credential: a proof has a validity of its own.
        if let Some(validity) = credential.validity {
            let period = period(
                validity,
                credential.valid_from.as_deref(),
                credential.valid_until.as_deref(),
            );
            fields.push(field("credential.validity", "Credential validity", period).text_only());
            fields.push(field("credential.validity", "Validity", validity).plain_only());
        }
        if let Some(from) = &credential.valid_from {
            fields.push(field("credential.valid_from", "Valid from", from.clone()).plain_only());
        }
        if let Some(until) = &credential.valid_until {
            fields.push(field("credential.valid_until", "Valid until", until.clone()).plain_only());
        }
    }
    fields
}

/// Where the input and the key set came from, just after the status (DEVELOPMENT-PLAN.md,
/// milestone 3, decided 2026-12-13): in `text` a phrase each, such as
/// `keys.jwks.json: 1 member, strict checks`, and in `plain` the values the phrases are
/// made of. The key set's size from level 2, as the input's is.
fn origins(result: &ResultView, full: bool, fields: &mut Vec<Field>) {
    let input = &result.input;
    if let Some(source) = &input.source {
        let place = match (&input.path, source.as_str()) {
            (Some(path), _) => path.clone(),
            (None, "stdin") => "standard input".to_owned(),
            (None, other) => other.to_owned(),
        };
        fields.push(field("input", "Input", place).text_only());
        fields.push(field("input.source", "Source", source.clone()).plain_only());
        if let Some(path) = &input.path {
            fields.push(field("input.path", "Path", path.clone()).plain_only());
        }
    }
    if let Some(key_set) = &result.key_set {
        let mut parts = Vec::new();
        if full {
            parts.push(format!("{} bytes", key_set.bytes));
        }
        let s = if key_set.members == 1 { "" } else { "s" };
        parts.push(format!("{} member{s}", key_set.members));
        parts.push(format!("{} checks", key_set.checks));
        let parts = parts.join(", ");
        let phrase = match &key_set.path {
            Some(path) => format!("{path}: {parts}"),
            None => parts,
        };
        fields.push(field("key_set", "Key set", phrase).text_only());
        if let Some(path) = &key_set.path {
            fields.push(field("key_set.path", "Path", path.clone()).plain_only());
        }
        if full {
            fields.push(field("key_set.bytes", "Bytes", key_set.bytes.to_string()).plain_only());
        }
        fields.push(field("key_set.members", "Members", key_set.members.to_string()).plain_only());
        fields.push(field("key_set.checks", "Checks", key_set.checks).plain_only());
    }
}

/// A validity and the bounds it was judged by, such as `current, 2026-01-01T00:00:00Z
/// to 2031-01-01T00:00:00Z`.
fn period(validity: &str, from: Option<&str>, until: Option<&str>) -> String {
    match (from, until) {
        (Some(from), Some(until)) => format!("{validity}, {from} to {until}"),
        (Some(from), None) => format!("{validity}, from {from}"),
        (None, Some(until)) => format!("{validity}, until {until}"),
        (None, None) => validity.to_owned(),
    }
}

/// Level 1 leaves out parse, whose failure the other phases' `blocked_by` reports,
/// and verify when it was not requested. Each phase names only the codes of findings
/// the level lists.
fn phases(
    result: &ResultView,
    full: bool,
    verify_requested: bool,
    is_listed: impl Fn(&str) -> bool,
) -> Section {
    let phases = &result.phases;
    let mut rows = Vec::new();
    for (name, phase, shown) in [
        ("parse", &phases.parse, full),
        ("inspect", &phases.inspect, true),
        ("verify", &phases.verify, full || verify_requested),
    ] {
        if shown {
            rows.push(phase_row(name, phase, &is_listed));
        }
    }
    Section {
        name: "phases".to_owned(),
        title: Some("Phases"),
        body: Body::Table {
            columns: vec![
                column("Phase", "phase"),
                column("Outcome", "outcome"),
                column("Findings", "findings"),
                column("Blocked by", "blocked_by"),
            ],
            rows,
            named_by_first: true,
        },
    }
}

fn phase_row(name: &str, phase: &PhaseView, is_listed: impl Fn(&str) -> bool) -> Row {
    // In the reader's terms: what failed, or what is lacking and where vcrd looked.
    let blocked =
        phase
            .blocked_by
            .as_ref()
            .map_or_else(String::new, |b| match (b.phase, b.missing) {
                ("parse", _) => "parse failed".to_owned(),
                (by, Some("key_material")) => {
                    let mut text = format!("{by}: no key for verify");
                    if let Some(consulted) = &b.consulted {
                        let places: Vec<String> =
                            consulted.iter().map(|c| c.replace('_', " ")).collect();
                        let _ = write!(text, "; looked in: {}", places.join(", "));
                    }
                    text
                }
                (by, _) => format!("{by} ({})", b.reason),
            });
    Row {
        name: name.to_owned(),
        cells: vec![
            text_cell(name),
            text_cell(phase.outcome),
            text_cell(
                phase
                    .findings
                    .iter()
                    .copied()
                    .filter(|code| is_listed(code))
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
            text_cell(blocked),
        ],
    }
}

/// A proof as fields rather than a table row: at level 2 it has too many values for
/// a terminal's width.
fn proof_section(index: usize, proof: &ProofView, full: bool) -> Section {
    let name = format!("proofs[{index}]");
    let mut fields = vec![
        field("suite", "Suite", proof.suite),
        field(
            "algorithm",
            "Algorithm",
            proof
                .algorithm
                .clone()
                .unwrap_or_else(|| "none declared".to_owned()),
        ),
        field("outcome", "Outcome", proof.outcome),
    ];
    // The signature's own times, beside the outcome: a signature can verify and have
    // expired.
    if let Some(validity) = proof.validity {
        fields.push(field("validity", "Validity", validity));
    }
    // Every key, at every level: without the keys that do not decide and their proofs'
    // results, a refused key reads as if nothing was tried. The deciding proof key
    // comes first. Level 1 says which kinds of key each is and where each came from;
    // which key, by its thumbprint, is level 2's (decided 2026-11-16).
    let provenance = &proof.key_provenance;
    // "none" only when verify ran, which `validity` marks: otherwise no key was tried.
    if provenance.deciding.is_none() && proof.validity.is_some() {
        fields.push(field("key_provenance.deciding", "Deciding proof key", "none").text_only());
    }
    let order = provenance
        .deciding
        .into_iter()
        .chain((0..provenance.keys.len()).filter(|&i| Some(i) != provenance.deciding));
    for index in order {
        let Some(key) = provenance.keys.get(index) else {
            continue;
        };
        let deciding = Some(index) == provenance.deciding;
        let name = format!("key_provenance.keys[{index}]");
        let member = |m: &str| format!("{name}.{m}");
        if deciding {
            fields.push(
                field(
                    "key_provenance.deciding",
                    "Deciding proof key",
                    index.to_string(),
                )
                .plain_only(),
            );
        }
        let (label, phrase) = if deciding {
            ("Deciding proof key", key_phrase(key, false))
        } else {
            ("Other key", key_phrase(key, true))
        };
        fields.push(field(&name, label, phrase).text_only());
        fields.push(field(&member("kinds"), "Kinds", key.kinds.join(", ")).plain_only());
        if let Some(method) = key.method {
            fields.push(field(&member("method"), "Method", method).plain_only());
        }
        if let Some(location) = key.location {
            fields.push(field(&member("location"), "Location", location).plain_only());
        }
        for (j, set_member) in key.members.iter().enumerate() {
            let at = |m: &str| member(&format!("members[{j}].{m}"));
            fields.push(field(&at("index"), "Member", set_member.index.to_string()).plain_only());
            if let Some(kid) = &set_member.kid {
                fields.push(field(&at("kid"), "Kid", kid.clone()).plain_only());
            }
        }
        if let Some(thumbprint) = key.thumbprint.as_ref().filter(|_| full) {
            fields.push(field(
                &member("thumbprint"),
                "Thumbprint",
                thumbprint.clone(),
            ));
        }
        if full && let Some(jwk) = &key.jwk {
            fields.push(field(&member("jwk"), "JWK", jwk.to_string()));
        }
        if full && !key.masked.is_empty() {
            fields.push(field(&member("masked"), "Masked", key.masked.join(", ")));
        }
        fields.push(field(&member("proof"), "Proof", key.proof).plain_only());
        if let Some(refused) = key.refused {
            fields.push(field(&member("refused"), "Refused", refused).plain_only());
        }
    }
    Section {
        name,
        title: Some("Proof"),
        body: Body::Fields(fields),
    }
}

/// A key in ARCHITECTURE §8's terms: the kinds of key it is and where each came from,
/// with, for a key that does not decide, its proof's result, and why it is refused,
/// such as `embedded key, at header.jwk; proof correct`.
fn key_phrase(key: &KeyView, with_proof: bool) -> String {
    let kinds: Vec<String> = key
        .kinds
        .iter()
        .map(|kind| match *kind {
            "issuer_identifier" => match key.method {
                Some(method) => format!("issuer key, from {method}"),
                None => "issuer key".to_owned(),
            },
            "credential_embedded" => match key.location {
                Some(location) => format!("embedded key, at {location}"),
                None => "embedded key".to_owned(),
            },
            "caller_supplied" => match members_phrase(&key.members) {
                Some(members) => format!("caller-supplied key, from key set {members}"),
                None => "caller-supplied key".to_owned(),
            },
            other => other.to_owned(),
        })
        .collect();
    let mut phrase = kinds.join(", and ");
    if with_proof {
        phrase.push_str(&format!("; proof {}", key.proof.replace('_', " ")));
    }
    if let Some(refused) = key.refused {
        let why = match refused {
            "weak_key" => "a weak key",
            "too_large" => "longer than the caller's limit",
            "not_for_signing" => "not a signing key",
            "type_unsupported" => "a type vcrd cannot use",
            "embedded_key_alone" => "alone, without the opt-in",
            "embedded_keys_differ" => "one of two embedded keys that differ",
            // No claim about the members' proofs, which are not made when the algorithm
            // itself is refused; the findings say why (DEVELOPMENT-PLAN.md, milestone 2,
            // decided 2026-11-28).
            "not_found" => "no key set member is chosen",
            "excluded_by_member" => "the member's own alg, use or key_ops excludes the algorithm",
            "kid_not_header_kid" => "the member's kid is not the header's",
            "alg_alias" => "the member's alg names the algorithm by its other name",
            other => other,
        };
        phrase.push_str(&format!("; refused: {why}"));
    }
    phrase
}

/// The key set members a key came from, such as `member 0 (kid k1)` or `members 0 (kid
/// a) and 3`; `None` for none.
fn members_phrase(members: &[MemberView]) -> Option<String> {
    let each: Vec<String> = members
        .iter()
        .map(|m| match &m.kid {
            Some(kid) => format!("{} (kid {kid})", m.index),
            None => m.index.to_string(),
        })
        .collect();
    match each.as_slice() {
        [] => None,
        [one] => Some(format!("member {one}")),
        [rest @ .., last] => Some(format!("members {} and {last}", rest.join(", "))),
    }
}

/// Values: the claims, the metadata or the header. The Visibility column says
/// whether each is sensitive and, if so, whether it is shown, which is how `text` and
/// `plain` report a reveal. The value comes last: `text` pads every other column to its
/// widest cell, and a value can be as long as the input (DEVELOPMENT-PLAN.md, milestone 3,
/// decided 2026-12-28).
fn leaves(name: &'static str, title: &'static str, leaves: &[LeafView]) -> Section {
    let columns = vec![
        column("Path", "path"),
        column("Type", "type"),
        column("Visibility", "visibility"),
        column("Value", "value"),
    ];
    let rows = leaves
        .iter()
        .map(|leaf| Row {
            name: leaf.path.clone(),
            cells: vec![
                text_cell(leaf.path.clone()),
                text_cell(leaf.kind),
                text_cell(leaf.visibility),
                value_cell(name, leaf),
            ],
        })
        .collect();
    Section {
        name: name.to_owned(),
        title: Some(title),
        body: Body::Table {
            columns,
            rows,
            named_by_first: true,
        },
    }
}

/// The findings a level lists, each with its index in the JSON `findings`, which
/// names it in `plain`.
fn findings(listed: &[(usize, &FindingView)]) -> Section {
    let rows = listed
        .iter()
        .map(|&(index, f)| Row {
            name: format!("[{index}]"),
            cells: vec![
                text_cell(f.code),
                text_cell(f.attribution),
                text_cell(f.severity),
                Cell::Pairs(detail_pairs(&f.detail)),
            ],
        })
        .collect();
    Section {
        name: "findings".to_owned(),
        title: Some("Findings"),
        body: Body::Table {
            columns: vec![
                column("Code", "code"),
                column("Attribution", "attribution"),
                column("Severity", "severity"),
                column("Detail", "detail"),
            ],
            rows,
            named_by_first: false,
        },
    }
}

/// A finding's detail as name and value pairs, nested objects flattened to dotted
/// names, and a repeated condition's examples to a name for each, such as
/// `examples[0].path`. `type` is left out: the code already says it.
fn detail_pairs(detail: &Value) -> Vec<(String, String)> {
    fn walk(prefix: &str, value: &Value, out: &mut Vec<(String, String)>) {
        match value {
            Value::Array(examples) if prefix == "examples" => {
                for (index, example) in examples.iter().enumerate() {
                    walk(&format!("{prefix}[{index}]"), example, out);
                }
            }
            Value::Object(members) => {
                for (name, value) in members {
                    let name = if prefix.is_empty() {
                        name.clone()
                    } else {
                        format!("{prefix}.{name}")
                    };
                    walk(&name, value, out);
                }
            }
            other => out.push((prefix.to_owned(), show(other))),
        }
    }
    let mut out = Vec::new();
    if let Value::Object(members) = detail {
        for (name, value) in members {
            if name != "type" {
                walk(name, value, &mut out);
            }
        }
    } else {
        walk("", detail, &mut out);
    }
    out
}

/// A value's cell. The header's `kid` breaks before its fragment, at `#`: a DID URL
/// such as a `did:key` key's repeats the DID after it, and on one line it widens the
/// Header table past a terminal's width. `plain` keeps it on one line.
fn value_cell(section: &str, leaf: &LeafView) -> Cell {
    let value = leaf.value.as_ref().map_or_else(|| MASKED.to_owned(), show);
    if section == "format.header"
        && leaf.path == "kid"
        && let Some((did, fragment)) = value.split_once('#')
    {
        return Cell::Lines(vec![did.to_owned(), format!("#{fragment}")]);
    }
    text_cell(value)
}

/// How a masked value prints.
const MASKED: &str = "(masked)";

/// A JSON value for display: a string as its text, an array as its items separated
/// by commas, anything else as JSON.
fn show(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Array(items) => items.iter().map(show).collect::<Vec<_>>().join(", "),
        other => other.to_string(),
    }
}

/// Joins a section's name and a row's or field's, as JSON paths join.
fn join(section: &str, name: &str) -> String {
    if section.is_empty() {
        name.to_owned()
    } else if name.starts_with('[') {
        format!("{section}{name}")
    } else {
        format!("{section}.{name}")
    }
}

/// The string with every control character, and every character that reorders
/// bidirectional text, written as a `\u{…}` escape, so that printing it cannot act on
/// the terminal or disguise what surrounds it.
fn printable(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        let reorders = matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
        if c.is_control() || reorders {
            let _ = write!(out, "\\u{{{:04x}}}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    out
}

/// A `plain` value: printable, and quoted as a JSON string where a reader splitting
/// on spaces and `=` would otherwise misread it.
fn quoted(s: &str) -> String {
    let s = printable(s);
    if s.is_empty() || s.contains(|c: char| c.is_whitespace() || c == '=' || c == '"') {
        Value::String(s).to_string()
    } else {
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A credential's strings cannot act on the terminal: an escape sequence, a
    /// newline that would fake a line of output, and a right-to-left override that
    /// would reorder what follows are all written as escapes.
    #[test]
    fn escapes_what_would_act_on_the_terminal() {
        assert_eq!(printable("a\u{1b}[31mb"), "a\\u{001b}[31mb");
        assert_eq!(printable("a\nstatus: passed"), "a\\u{000a}status: passed");
        assert_eq!(printable("a\u{202e}b"), "a\\u{202e}b");
        assert_eq!(printable("did:example:é"), "did:example:é");
    }

    #[test]
    fn quotes_a_plain_value_only_where_it_would_be_misread() {
        assert_eq!(quoted("passed"), "passed");
        assert_eq!(quoted("a b"), r#""a b""#);
        assert_eq!(quoted("a=b"), r#""a=b""#);
        assert_eq!(quoted(""), r#""""#);
        assert_eq!(quoted("a\u{1b}b"), "a\\u{001b}b");
    }
}
