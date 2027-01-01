//! The debugging guide (docs/debugging.md; ARCHITECTURE §10 [G1]), the launch
//! configuration it uses and the image it builds, checked against the repository, so that
//! a new fixture, a renamed function, an edited script or a new version of CodeLLDB cannot
//! leave them behind.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use helpers::{
    CODELLDB_MARKERS, ROOT, arguments, configured_tables, fixed_arguments, guide, input_options,
    launch, picked, tables, versions_after,
};

/// In a `#[cfg(test)]` module so that the workspace's panic lints exempt it, as they
/// do test functions (docs/reviews/milestone-0.md, gap 1).
#[cfg(test)]
mod helpers {
    use std::collections::BTreeSet;
    use std::fs;

    use serde_json::Value;

    pub const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/..");

    pub fn guide() -> String {
        fs::read_to_string(format!("{ROOT}/docs/debugging.md")).unwrap()
    }

    pub fn launch() -> Value {
        serde_json::from_str(&fs::read_to_string(format!("{ROOT}/.vscode/launch.json")).unwrap())
            .unwrap()
    }

    /// The inputs the input picker offers.
    pub fn picked(launch: &Value) -> BTreeSet<String> {
        let input = launch["inputs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|input| input["id"] == "input")
            .unwrap();
        input["options"]
            .as_array()
            .unwrap()
            .iter()
            .map(|option| option.as_str().unwrap().to_owned())
            .collect()
    }

    /// A configuration's arguments, each that holds a picker of the configuration's own,
    /// `${input:ID}` for any input but the input picker, once for each option it offers,
    /// as in `fixtures/${input:hmacExample}.jwt`. The input picker, which cannot pass
    /// `--key-set`, is read apart, by [`picked`].
    pub fn arguments(launch: &Value, configuration: &Value) -> Vec<String> {
        let pickers = launch["inputs"].as_array().unwrap();
        configuration["args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|arg| arg.as_str().unwrap())
            .flat_map(|arg| {
                let picker = pickers.iter().find(|picker| {
                    let id = picker["id"].as_str().unwrap();
                    id != "input" && arg.contains(&format!("${{input:{id}}}"))
                });
                match picker {
                    None => vec![arg.to_owned()],
                    Some(picker) => {
                        let variable = format!("${{input:{}}}", picker["id"].as_str().unwrap());
                        picker["options"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|option| arg.replace(&variable, option.as_str().unwrap()))
                            .collect()
                    }
                }
            })
            .collect()
    }

    /// A configuration's arguments as they are, without a picker's options put in.
    pub fn fixed_arguments(configuration: &Value) -> Vec<String> {
        configuration["args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|arg| arg.as_str().unwrap().to_owned())
            .filter(|arg| !arg.contains("${input:"))
            .collect()
    }

    /// The options of each picker of a configuration's own that chooses its input, as
    /// `fixtures/${input:hmacExample}.jwt` does: the text the reader selects in VS Code.
    pub fn input_options(launch: &Value, configuration: &Value) -> BTreeSet<String> {
        let pickers = launch["inputs"].as_array().unwrap();
        let mut options = BTreeSet::new();
        for arg in configuration["args"].as_array().unwrap() {
            let arg = arg.as_str().unwrap();
            if !["examples/", "fixtures/"]
                .iter()
                .any(|d| arg.starts_with(d))
            {
                continue;
            }
            for picker in pickers {
                let id = picker["id"].as_str().unwrap();
                if id != "input" && arg.contains(&format!("${{input:{id}}}")) {
                    for option in picker["options"].as_array().unwrap() {
                        options.insert(option.as_str().unwrap().to_owned());
                    }
                }
            }
        }
        options
    }

    /// The rows of every table in the guide's section `heading`, its subsections
    /// included, each as its cells with the backticks removed. Header rows, which a
    /// delimiter row follows, are left out.
    pub fn tables(guide: &str, heading: &str) -> Vec<Vec<String>> {
        let section = guide.split_once(&format!("\n## {heading}\n")).unwrap().1;
        let section = section.split_once("\n## ").map_or(section, |(s, _)| s);
        let lines: Vec<&str> = section.lines().collect();
        lines
            .iter()
            .zip(lines.iter().skip(1).map(Some).chain([None]))
            .filter(|(line, next)| {
                line.starts_with('|')
                    && !line.starts_with("|---")
                    && !next.is_some_and(|n| n.starts_with("|---"))
            })
            .map(|(line, _)| cells(line))
            .collect()
    }

    fn cells(line: &str) -> Vec<String> {
        line.trim_matches('|')
            .split('|')
            .map(|cell| cell.trim().replace('`', ""))
            .collect()
    }

    /// Each table in the guide's section `heading`, its subsections included: the launch
    /// configuration the line before it names in bold, if it names one alone, and its
    /// rows, as [`tables`] gives them.
    pub fn configured_tables(
        guide: &str,
        heading: &str,
    ) -> Vec<(Option<String>, Vec<Vec<String>>)> {
        let section = guide.split_once(&format!("\n## {heading}\n")).unwrap().1;
        let section = section.split_once("\n## ").map_or(section, |(s, _)| s);
        let mut found = Vec::new();
        let mut before = "";
        let mut lines = section.lines().peekable();
        while let Some(line) = lines.next() {
            if !line.starts_with('|') {
                if !line.trim().is_empty() {
                    before = line;
                }
                continue;
            }
            // A header row, which the delimiter row follows; then the rows.
            lines.next();
            let mut rows = Vec::new();
            while let Some(row) = lines.next_if(|l| l.starts_with('|')) {
                rows.push(cells(row));
            }
            let named: Vec<&str> = before
                .split("**")
                .skip(1)
                .step_by(2)
                .filter(|span| span.starts_with("vcrd: "))
                .collect();
            let configuration = match named[..] {
                [one] => Some(one.to_owned()),
                _ => None,
            };
            found.push((configuration, rows));
        }
        found
    }

    /// What comes before CodeLLDB's version where the guide or the image gives one: in
    /// prose, such as `CodeLLDB 1.12.3's`; in the directory of its lldb on macOS; and in the
    /// URL of a package the image downloads.
    pub const CODELLDB_MARKERS: [&str; 3] = [
        "CodeLLDB ",
        "vadimcn.vscode-lldb-",
        "codelldb/releases/download/v",
    ];

    /// Each version `text` gives just after `marker`: the digits and dots there, less a
    /// full stop that ends a sentence. A marker followed by anything else gives none.
    pub fn versions_after(text: &str, marker: &str) -> Vec<String> {
        text.split(marker)
            .skip(1)
            .filter_map(|rest| {
                let version: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_digit() || *c == '.')
                    .collect();
                let version = version.trim_end_matches('.');
                (!version.is_empty()).then(|| version.to_owned())
            })
            .collect()
    }
}

/// Each example and fixture is offered by the input picker, or named by a configuration
/// of its own, directly or through a picker of its own. A key set, and a credential with
/// its key set beside it, are named by a configuration of their own only: the input picker
/// cannot pass `--key-set` (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-11-25 and
/// 2026-12-04).
#[test]
fn the_launch_configurations_offer_every_example_and_fixture() {
    let launch = launch();
    let picked = picked(&launch);
    let dirs = ["examples", "fixtures"];
    let named: BTreeSet<String> = launch["configurations"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|c| arguments(&launch, c))
        .filter(|arg| dirs.iter().any(|d| arg.starts_with(&format!("{d}/"))))
        .collect();

    let mut inputs = BTreeSet::new();
    for dir in dirs {
        for entry in fs::read_dir(format!("{ROOT}/{dir}")).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            if name != "README.md" {
                inputs.insert(format!("{dir}/{name}"));
            }
        }
    }
    let with_key_set = |path: &str| {
        path.ends_with(".jwks.json")
            || path
                .strip_suffix(".jwt")
                .is_some_and(|stem| inputs.contains(&format!("{stem}.jwks.json")))
    };
    let missing: Vec<_> = inputs
        .iter()
        .filter(|p| !picked.contains(*p) && !named.contains(*p))
        .collect();
    let absent: Vec<_> = picked
        .union(&named)
        .filter(|p| !inputs.contains(*p))
        .collect();
    let misplaced: Vec<_> = picked.iter().filter(|p| with_key_set(p)).collect();
    assert!(
        missing.is_empty() && absent.is_empty() && misplaced.is_empty(),
        "offer in .vscode/launch.json: {missing:?}; remove from it, as they do not exist: \
         {absent:?}; take out of the input picker, which cannot pass --key-set: {misplaced:?}"
    );
}

/// Each launch configuration passes `--no-config`, so that a configuration file of the
/// reader's own cannot change what the guide says a session shows.
#[test]
fn the_launch_configurations_read_no_configuration_file() {
    let launch = launch();
    for configuration in launch["configurations"].as_array().unwrap() {
        assert!(
            arguments(&launch, configuration).contains(&"--no-config".to_owned()),
            "{} in .vscode/launch.json lacks --no-config",
            configuration["name"]
        );
    }
}

/// Each function the guide says to break in is defined in the file it names.
#[test]
fn the_guide_breaks_in_functions_that_exist() {
    let guide = guide();
    let rows = tables(&guide, "Where to break");
    assert!(
        !rows.is_empty(),
        "docs/debugging.md: no rows in \"Where to break\""
    );
    for row in rows {
        let [_, _, function, _, file] = &row[..] else {
            panic!("a row of five cells: {row:?}")
        };
        let source = fs::read_to_string(format!("{ROOT}/{file}")).unwrap();
        assert!(
            ['(', '<']
                .iter()
                .any(|c| source.contains(&format!("fn {function}{c}"))),
            "docs/debugging.md: no function {function} in {file}"
        );
    }
}

/// The line before each table of where to break names, alone, the launch configuration
/// to run its rows with, and that configuration offers each row's input: in the input
/// picker, or in its own arguments (DEVELOPMENT-PLAN.md, milestone 2, decided 2026-11-25
/// and 2026-12-04). Where a picker of its own chooses the input, the row gives the option
/// to select, the text VS Code shows, not the path the picker makes of it.
#[test]
fn each_table_names_a_configuration_that_offers_its_inputs() {
    let guide = guide();
    let launch = launch();
    let picked = picked(&launch);
    let tables = configured_tables(&guide, "Where to break");
    assert!(
        !tables.is_empty(),
        "docs/debugging.md: no tables in \"Where to break\""
    );
    for (configuration, rows) in tables {
        let Some(configuration) = configuration else {
            panic!(
                "docs/debugging.md: the line before the table of {rows:?} names no one configuration in bold"
            )
        };
        let found = launch["configurations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == configuration.as_str())
            .unwrap_or_else(|| {
                panic!("docs/debugging.md: no configuration {configuration} in .vscode/launch.json")
            });
        let args = arguments(&launch, found);
        let fixed = fixed_arguments(found);
        let options = input_options(&launch, found);
        for row in rows {
            let input = &row[1];
            let offered = if args.iter().any(|arg| arg == "${input:input}") {
                picked.contains(input)
            } else {
                fixed.contains(input) || options.contains(input)
            };
            assert!(
                offered,
                "docs/debugging.md: {configuration} does not offer {input}, as its arguments \
                 give it or as an option of its picker, {options:?}"
            );
        }
    }
}

/// Each launch configuration that runs a committed input, one that its arguments name or
/// the input picker offers, is the configuration of a table of where to break, so that a
/// new configuration cannot be left out of the guide (DEVELOPMENT-PLAN.md, milestone 2,
/// decided 2026-11-25).
#[test]
fn every_configuration_for_a_committed_input_has_a_table() {
    let guide = guide();
    let used: BTreeSet<String> = configured_tables(&guide, "Where to break")
        .into_iter()
        .filter_map(|(configuration, _)| configuration)
        .collect();
    let committed = |arg: &str| {
        arg == "${input:input}"
            || ["examples/", "fixtures/"]
                .iter()
                .any(|d| arg.starts_with(d))
    };
    let launch = launch();
    let missing: Vec<&str> = launch["configurations"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| arguments(&launch, c).iter().any(|arg| committed(arg)))
        .map(|c| c["name"].as_str().unwrap())
        .filter(|name| !used.contains(*name))
        .collect();
    assert!(
        missing.is_empty(),
        "docs/debugging.md: no table of where to break runs {missing:?}"
    );
}

/// Each path in the repository that the guide's text names, outside its code blocks,
/// exists.
#[test]
fn the_guide_names_paths_that_exist() {
    let guide = guide();
    let mut fenced = false;
    let text: Vec<&str> = guide
        .lines()
        .filter(|l| {
            if l.trim_start().starts_with("```") {
                fenced = !fenced;
            }
            !fenced && !l.trim_start().starts_with("```")
        })
        .collect();
    let text = text.join("\n");
    let prefixes = [
        ".vscode/",
        "docker/",
        "docs/",
        "examples/",
        "fixtures/",
        "scripts/",
        "vcrd-cli/",
        "vcrd-core/",
    ];
    let named: Vec<&str> = text
        .split('`')
        .skip(1)
        .step_by(2)
        .filter(|span| prefixes.iter().any(|p| span.starts_with(p)) && !span.contains(' '))
        .collect();
    assert!(!named.is_empty(), "docs/debugging.md names no paths");
    let missing: Vec<&&str> = named
        .iter()
        .filter(|path| !Path::new(&format!("{ROOT}/{path}")).exists())
        .collect();
    assert!(
        missing.is_empty(),
        "docs/debugging.md names paths that do not exist: {missing:?}"
    );
}

/// CodeLLDB's version is the one the guide's table of what is known to work gives,
/// wherever the guide or `docker/debugging/Dockerfile` gives one: in the text, in the
/// `PATH` to its lldb on macOS, and in the URLs of the packages the image downloads, so
/// that a move to a new version cannot leave one behind.
#[test]
fn codelldb_has_one_version() {
    let guide = guide();
    let version = tables(&guide, "Known to work")
        .into_iter()
        .find(|row| row.first().is_some_and(|cell| cell == "CodeLLDB"))
        .map(|row| row[1].clone())
        .expect("docs/debugging.md: a CodeLLDB row in \"Known to work\"");
    let dockerfile = "docker/debugging/Dockerfile";
    let image = fs::read_to_string(format!("{ROOT}/{dockerfile}")).unwrap();
    let files = [("docs/debugging.md", &guide), (dockerfile, &image)];
    let mut given = Vec::new();
    for (file, text) in files {
        for marker in CODELLDB_MARKERS {
            for found in versions_after(text, marker) {
                given.push((file, marker, found));
            }
        }
    }
    // The macOS `PATH` and the image's packages are found, so that the test cannot pass
    // by finding no version at all.
    let [_, path, package] = CODELLDB_MARKERS;
    for (file, marker) in [("docs/debugging.md", path), (dockerfile, package)] {
        assert!(
            given.iter().any(|&(f, m, _)| f == file && m == marker),
            "{file}: no version after {marker:?}"
        );
    }
    let other: Vec<_> = given.iter().filter(|(_, _, v)| *v != version).collect();
    assert!(
        other.is_empty(),
        "docs/debugging.md's table gives CodeLLDB {version}, but these give another: {other:?}"
    );
}

/// Each helper script is quoted in full in the guide, so that the two cannot differ.
#[test]
fn the_guide_quotes_every_helper_script() {
    let guide = guide();
    let dir = format!("{ROOT}/scripts/debugging");
    let mut quoted = 0;
    for entry in fs::read_dir(&dir).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        if !name.ends_with(".sh") {
            continue;
        }
        let script = fs::read_to_string(format!("{dir}/{name}")).unwrap();
        assert!(
            guide.contains(&format!(
                "`scripts/debugging/{name}`:\n\n```bash\n{script}```\n"
            )),
            "docs/debugging.md does not quote scripts/debugging/{name} as it is"
        );
        quoted += 1;
    }
    assert!(quoted > 0, "no scripts in scripts/debugging");
}
