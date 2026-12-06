//! Which configuration source decides a file's checks: an explicit `--config`
//! over a discovered one, a CLI flag over the file, and a file's own per-path
//! override over the override of whichever file led pedant to it.

use std::fs;
use std::path::Path;

use crate::pedant_run::run_pedant_in;
use crate::process_guard::Completed;

/// Three nested `match` expressions: depth 3, over the limit at 2.
const DEPTH_THREE: &str = concat!(
    "pub fn deep(a: bool, b: bool, c: bool) -> u8 {\n",
    "    match a {\n",
    "        true => match b {\n",
    "            true => match c { true => 1, false => 2 },\n",
    "            false => 3,\n",
    "        },\n",
    "        false => 4,\n",
    "    }\n",
    "}\n",
);

/// One `if` nested in another, which `nested-if` reports.
const NESTED_IF: &str = "pub fn f(a: bool, b: bool) {\n    if a {\n        if b {}\n    }\n}\n";

/// A five-line body, over a `long-function-body` limit of 1.
const FIVE_LINE_BODY: &str = "pub fn f() -> u8 {\n    let a = 1;\n    let b = 2;\n    a + b\n}\n";

/// The same depth-3 nest as a build script's entry point.
const DEPTH_THREE_BUILD_SCRIPT: &str = concat!(
    "fn main() {\n",
    "    let (a, b, c) = (true, true, true);\n",
    "    match a {\n",
    "        true => match b {\n",
    "            true => match c { true => {}, false => {} },\n",
    "            false => {}\n",
    "        },\n",
    "        false => {}\n",
    "    }\n",
    "}\n",
);

/// A one-package crate holding `library` and the stated config file.
fn package(library: &str, config: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a temporary directory should be available");
    write(
        dir.path(),
        "Cargo.toml",
        "[package]\nname = \"t\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(dir.path(), "src/lib.rs", library);
    write(dir.path(), ".pedant.toml", config);
    dir
}

fn write(root: &Path, relative: &str, contents: &str) {
    let path = root.join(relative);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("a fixture directory should be creatable");
    }
    fs::write(&path, contents)
        .unwrap_or_else(|error| panic!("{} should be writable: {error}", path.display()));
}

fn check(root: &Path, args: &[&str]) -> Completed {
    let mut full = vec!["check"];
    full.extend_from_slice(args);
    full.extend_from_slice(&["-f", "github"]);
    run_pedant_in(root, &full, None)
}

/// An explicit `--config` is the only source: a broken discovered file is
/// neither read nor reported.
#[test]
fn explicit_config_ignores_a_broken_discovered_config() {
    let dir = package(DEPTH_THREE, "not toml [[[\n");
    write(dir.path(), "explicit.toml", "max_depth = 2\n");

    let output = check(dir.path(), &["src/lib.rs", "-c", "explicit.toml"]);
    assert!(
        !output.stderr.contains("warning"),
        "the discovered file must not be read beside an explicit one: {}",
        output.transcript()
    );
    assert!(
        output.stdout.contains("title=max-depth") && output.code() == Some(1),
        "the explicit file's max_depth = 2 must apply: {}",
        output.transcript()
    );
}

/// One config, the flags of a run, and the report that says which source
/// decided.
struct AuthorityRow {
    label: &'static str,
    library: &'static str,
    /// A `build.rs` the crate also holds, when the row is about one.
    build_script: Option<&'static str>,
    config: &'static str,
    /// The paths named on the command line, one run each.
    inputs: &'static [&'static str],
    flags: &'static [&'static str],
    /// The annotation text that marks the report the row is about.
    marker: &'static str,
    /// Whether every run must report `marker` and exit 1, rather than report
    /// no `marker` and exit 0.
    reported: bool,
}

/// The one path a flag row names.
const LIBRARY: &[&str] = &["src/lib.rs"];

const FLAG_ROWS: &[AuthorityRow] = &[
    AuthorityRow {
        label: "a looser depth flag over a stricter override",
        library: DEPTH_THREE,
        build_script: None,
        config: "[overrides.\"src/**\"]\nmax_depth = 2\n",
        inputs: LIBRARY,
        flags: &["-d", "5", "--no-nested-match"],
        marker: "title=max-depth",
        reported: false,
    },
    AuthorityRow {
        label: "a stricter depth flag over a looser override",
        library: DEPTH_THREE,
        build_script: None,
        config: "[overrides.\"src/**\"]\nmax_depth = 5\n",
        inputs: LIBRARY,
        flags: &["-d", "2", "--no-nested-match"],
        marker: "title=max-depth",
        reported: true,
    },
    AuthorityRow {
        label: "no depth flag, so the override decides",
        library: DEPTH_THREE,
        build_script: None,
        config: "[overrides.\"src/**\"]\nmax_depth = 2\n",
        inputs: LIBRARY,
        flags: &["--no-nested-match"],
        marker: "title=max-depth",
        reported: true,
    },
    AuthorityRow {
        label: "a disabling flag over an enabling override",
        library: NESTED_IF,
        build_script: None,
        config: "[overrides.\"src/**\"]\ncheck_nested_if = true\n",
        inputs: LIBRARY,
        flags: &["--no-nested-if"],
        marker: "title=nested-if",
        reported: false,
    },
    AuthorityRow {
        label: "a disabling flag over an override that enables and limits",
        library: FIVE_LINE_BODY,
        build_script: None,
        config: "[overrides.\"src/**\"]\ncheck_long_function_body = true\nmax_function_body_lines = 1\n",
        inputs: LIBRARY,
        flags: &["--no-long-function-body"],
        marker: "title=long-function-body",
        reported: false,
    },
    AuthorityRow {
        label: "a disabling flag beats its own threshold flag over an override",
        library: FIVE_LINE_BODY,
        build_script: None,
        config: "[overrides.\"src/**\"]\ncheck_long_function_body = true\n",
        inputs: LIBRARY,
        flags: &["--max-function-body", "1", "--no-long-function-body"],
        marker: "title=long-function-body",
        reported: false,
    },
    AuthorityRow {
        label: "no body flag, so the override enables and limits",
        library: FIVE_LINE_BODY,
        build_script: None,
        config: "[overrides.\"src/**\"]\ncheck_long_function_body = true\nmax_function_body_lines = 1\n",
        inputs: LIBRARY,
        flags: &[],
        marker: "title=long-function-body",
        reported: true,
    },
];

/// A CLI flag beats a per-path override, as it beats the base of the file,
/// and an override still decides every setting no flag names.
///
/// The flag is the caller's explicit word for this run. Every row runs before
/// any is judged, so one failure names every row that broke the rule.
#[test]
fn cli_flags_override_per_path_overrides() {
    assert_rows(FLAG_ROWS, "every flag beats its override");
}

/// The library is clean, and each row runs once with `build.rs` named and once
/// with `src/lib.rs` named and the build script discovered.
const BUILD_SCRIPT_INPUTS: &[&str] = &["build.rs", "src/lib.rs"];

/// A build script row: the clean library, the depth-3 build script, and its
/// `max-depth` report.
const fn build_script_row(
    label: &'static str,
    config: &'static str,
    flags: &'static [&'static str],
    reported: bool,
) -> AuthorityRow {
    AuthorityRow {
        label,
        library: "pub fn lib_fn() {}\n",
        build_script: Some(DEPTH_THREE_BUILD_SCRIPT),
        config,
        inputs: BUILD_SCRIPT_INPUTS,
        flags,
        marker: "file=build.rs,",
        reported,
    }
}

const BUILD_SCRIPT_ROWS: &[AuthorityRow] = &[
    build_script_row(
        "an override that relaxes build.rs",
        "max_depth = 2\n[overrides.\"build.rs\"]\nmax_depth = 5\n",
        &["--no-nested-match"],
        false,
    ),
    build_script_row(
        "an override that disables build.rs",
        "max_depth = 2\n[overrides.\"build.rs\"]\nenabled = false\n",
        &["--no-nested-match"],
        false,
    ),
    build_script_row(
        "the base alone",
        "max_depth = 2\n",
        &["--no-nested-match"],
        true,
    ),
    build_script_row(
        "an override that disables the library",
        "max_depth = 2\n[overrides.\"src/**\"]\nenabled = false\n",
        &["--no-nested-match"],
        true,
    ),
    build_script_row(
        "a depth flag over a build.rs override",
        "max_depth = 5\n[overrides.\"build.rs\"]\nmax_depth = 5\n",
        &["-d", "2", "--no-nested-match"],
        true,
    ),
];

/// A build script pedant discovers is judged by its own path's config, exactly
/// as when it is named on the command line, and a CLI flag beats that config
/// in both.
///
/// A row that overrides `build.rs` to stay quiet would report `max-depth` if
/// the build script were judged by the library's config. The base-only row
/// proves a discovered build script is judged at all, and the row that
/// disables the library proves its discovery does not depend on the library's
/// config.
#[test]
fn discovered_build_script_is_judged_by_its_own_path_override() {
    assert_rows(
        BUILD_SCRIPT_ROWS,
        "a discovered build script follows its own override",
    );
}

/// Run every row before judging any, so one failure names every row that
/// broke the rule.
fn assert_rows(rows: &[AuthorityRow], rule: &str) {
    let broken: Vec<String> = rows.iter().flat_map(row_violations).collect();
    assert_eq!(broken, Vec::<String>::new(), "{rule}");
}

/// What one row's runs did instead of what the row requires.
fn row_violations(row: &AuthorityRow) -> Vec<String> {
    let dir = package(row.library, row.config);
    if let Some(build_script) = row.build_script {
        write(dir.path(), "build.rs", build_script);
    }
    row.inputs
        .iter()
        .filter_map(|input| {
            let mut command_line = vec![*input];
            command_line.extend_from_slice(row.flags);
            let run = check(dir.path(), &command_line);
            let marked = run.stdout.contains(row.marker);
            let agrees = match row.reported {
                true => marked && run.code() == Some(1),
                false => !marked && run.success(),
            };
            match agrees {
                true => None,
                false => Some(format!(
                    "{} naming {input}: {:?} under {:?} must {} {}: {}",
                    row.label,
                    row.flags,
                    row.config,
                    verb(row.reported),
                    row.marker,
                    run.transcript()
                )),
            }
        })
        .collect()
}

/// How a failure message states what a row requires.
fn verb(reported: bool) -> &'static str {
    match reported {
        true => "report",
        false => "not report",
    }
}
