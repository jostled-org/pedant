//! What the README says of the check catalog and of Kotlin.
//!
//! The README is tracked, so it is read through the crate's own directory.

use std::collections::BTreeSet;
use std::path::Path;

use pedant_core::checks::ALL_CHECKS;

fn readme() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../README.md");
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// The one line of `text` that starts with `start`.
fn line<'a>(text: &'a str, start: &str) -> &'a str {
    let mut found = text.lines().filter(|line| line.starts_with(start));
    let line = found
        .next()
        .unwrap_or_else(|| panic!("no line starts with `{start}`"));
    assert_eq!(found.next(), None, "two lines start with `{start}`");
    line
}

/// The text of each code span in a line.
fn code_spans(line: &str) -> Vec<&str> {
    line.split('`').skip(1).step_by(2).collect()
}

pub(crate) fn kotlin_check_row_lists_exactly_the_kotlin_codes() {
    let readme = readme();
    let listed = code_spans(line(&readme, "| Kotlin | `"));
    let codes: BTreeSet<&str> = ALL_CHECKS
        .iter()
        .filter(|check| check.category == "kotlin")
        .map(|check| check.code)
        .collect();
    assert_eq!(codes.len(), listed.len(), "a code is listed twice");
    assert_eq!(codes, listed.into_iter().collect());
}

/// The table of check categories lists every check, and the line above it
/// counts them.
pub(crate) fn check_table_lists_every_check_once() {
    let readme = readme();
    let table = readme
        .split_once("| Category | Checks |\n")
        .and_then(|(_, rest)| rest.split_once("\n\n"))
        .map(|(table, _)| table)
        .expect("the check table ends at a blank line");
    let mut listed: Vec<&str> = table.lines().flat_map(code_spans).collect();
    let mut codes: Vec<&str> = ALL_CHECKS.iter().map(|check| check.code).collect();
    listed.sort_unstable();
    codes.sort_unstable();
    assert_eq!(listed, codes);

    let count = format!("{} checks across ", ALL_CHECKS.len());
    line(&readme, &count);
}

pub(crate) fn readme_language_lists_name_kotlin() {
    let readme = readme();
    for start in [
        "**pedant** maps what code can do",
        "# Rust, Python, JS/TS, ",
        "## Style Checks (",
        "`pedant-snippet` indexes one repository",
    ] {
        let line = line(&readme, start);
        assert!(line.contains("Kotlin"), "{line}");
    }
}

pub(crate) fn readme_build_hook_note_names_the_context_table() {
    let readme = readme();
    let note = line(&readme, "Gradle runs some Kotlin files at build time");
    for named in [
        "`.gradle.kts`",
        "`buildSrc`",
        "`Plugin<Project>`",
        "`Plugin<Settings>`",
        "`Plugin<Gradle>`",
        "gives no `network` finding",
    ] {
        assert!(note.contains(named), "the note lacks {named}: {note}");
    }
}
