//! Keep the README and the public guides consistent with the check registry.

use std::collections::BTreeSet;
use std::path::Path;

use pedant_core::checks::ALL_CHECKS;

const STYLE: &str = "docs/style-checks.md";
const CAPABILITIES: &str = "examples/capability-detection.md";

fn document(relative: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join(relative);
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn guide(relative: &str) -> String {
    let readme = document("README.md");
    assert!(
        readme.contains(&format!("]({relative})")),
        "missing README link to {relative}"
    );
    document(relative)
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
    let catalog = guide(STYLE);
    let listed = code_spans(line(&catalog, "| Kotlin | `"));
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
    let catalog = guide(STYLE);
    let table = catalog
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
    line(&catalog, &count);
}

pub(crate) fn readme_language_lists_name_kotlin() {
    let readme = document("README.md");
    let row = readme
        .lines()
        .find(|row| row.starts_with('|') && row.contains("Kotlin"))
        .expect("the README language table covers Kotlin");
    assert!(row.ends_with("| Yes | Yes |"), "{row}");
    for path in [STYLE, CAPABILITIES, "docs/navigation.md"] {
        let text = guide(path);
        assert!(
            text.lines().any(|row| row.starts_with("| Kotlin |")),
            "Kotlin missing from {path}"
        );
    }
}

pub(crate) fn readme_build_hook_note_names_the_context_table() {
    let capabilities = guide(CAPABILITIES);
    let note = capabilities
        .split_once("### Kotlin and Gradle")
        .and_then(|(_, section)| section.split_once("\n### "))
        .expect("Gradle context table")
        .0;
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
