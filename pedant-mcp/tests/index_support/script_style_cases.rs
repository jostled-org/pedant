//! The index judges a JavaScript, TypeScript, or Svelte file's style beside its
//! capabilities, under the workspace config, and keeps serving a file the
//! grammar cannot read: its capabilities stay, and the file is marked degraded
//! with the reason, as a file that could not be read again is.

use std::fs;
use std::path::Path;

use pedant_mcp::index::WorkspaceIndex;
use pedant_types::Capability;

use crate::reindex_support::assert_reindexed;
use crate::workspace_fixtures::write_file;

/// Four levels of nesting: the innermost `if` is over the default limit of 3.
const DEEP: &str = "\
export function f(a, b, c, d) {
  if (a) {
    for (const x of b) {
      while (c) {
        if (d) { return x; }
      }
    }
  }
}
";

/// A script whose import the capability scan reads, but whose function the
/// grammar cannot parse.
const BROKEN: &str = "import net from 'net';\nexport function (\n";

/// A component with a capability and a style finding in its script, and a
/// style finding in its markup.
const WIDGET: &str =
    "<script>\n  console.log(fetch('/x'));\n</script>\n<div>{@html marked(t)}</div>\n";

/// A component whose markup the Svelte grammar cannot read.
const BROKEN_WIDGET: &str = "<script>\n  import net from 'net';\n</script>\n<div>{#if a}</p>\n";

/// A crate holding scripts beside its Rust source, and a workspace config
/// that switches one script check on and disables `gen/`.
fn make_script_workspace() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    for directory in ["src", "web", "gen"] {
        fs::create_dir_all(tmp.path().join(directory)).unwrap();
    }
    write_file(
        &tmp.path().join("Cargo.toml"),
        "[package]\nname = \"script-crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&tmp.path().join("src/lib.rs"), "pub fn rust_side() {}\n");
    write_file(&tmp.path().join("web/deep.ts"), DEEP);
    write_file(&tmp.path().join("web/log.js"), "console.log(1);\n");
    write_file(&tmp.path().join("web/broken.ts"), BROKEN);
    write_file(&tmp.path().join("gen/deep.ts"), DEEP);
    write_file(&tmp.path().join("web/Widget.svelte"), WIDGET);
    write_file(&tmp.path().join("web/Broken.svelte"), BROKEN_WIDGET);
    write_file(
        &tmp.path().join(".pedant.toml"),
        "check_console_log = true\ncheck_raw_html = true\n\n\
         [overrides.\"**/gen/**\"]\nenabled = false\n",
    );
    tmp
}

/// The `(code, line, column)` of each violation the index holds for `path`.
fn violations(index: &WorkspaceIndex, path: &Path) -> Vec<(&'static str, usize, usize)> {
    let key = path.to_string_lossy();
    let result = index
        .file_result(&key)
        .unwrap_or_else(|| panic!("{key} must be indexed"));
    result
        .violations
        .iter()
        .map(|v| (v.violation_type.code(), v.line, v.column))
        .collect()
}

#[test]
fn index_judges_script_style_under_the_workspace_config() {
    let tmp = make_script_workspace();
    let index = WorkspaceIndex::build(tmp.path(), None).unwrap();
    assert_eq!(
        violations(&index, &tmp.path().join("web/deep.ts")),
        [("max-depth", 5, 9), ("nested-if", 5, 9)]
    );
    assert_eq!(
        violations(&index, &tmp.path().join("web/log.js")),
        [("console-log", 1, 1)]
    );
    assert_eq!(
        violations(&index, &tmp.path().join("gen/deep.ts")),
        [],
        "a disabled path keeps its capabilities and gets no style"
    );
}

#[test]
fn an_unparsable_script_stays_indexed_and_degraded() {
    let tmp = make_script_workspace();
    let broken = tmp.path().join("web/broken.ts");
    let mut index = WorkspaceIndex::build(tmp.path(), None).unwrap();

    assert!(
        index.is_degraded(&broken),
        "the style pass could not read it"
    );
    assert_eq!(violations(&index, &broken), []);
    let broken_key = broken.to_string_lossy();
    let network_from_broken = index
        .crate_profile("script-crate")
        .unwrap()
        .findings
        .iter()
        .any(|f| f.capability == Capability::Network && *f.location.file == *broken_key);
    assert!(network_from_broken, "its capabilities are still served");

    write_file(&broken, "import net from 'net';\nexport function ok() {}\n");
    assert_reindexed(&mut index, &broken);
    assert!(
        !index.is_degraded(&broken),
        "a clean read withdraws the mark"
    );

    let log = tmp.path().join("web/log.js");
    write_file(&log, "console.log(\n");
    assert_reindexed(&mut index, &log);
    assert!(
        index.is_degraded(&log),
        "a read that breaks the file marks it"
    );
    assert_eq!(violations(&index, &log), []);
}

/// Whether the crate profile holds a `capability` finding from `path`.
fn serves(index: &WorkspaceIndex, path: &Path, capability: Capability) -> bool {
    let key = path.to_string_lossy();
    index
        .crate_profile("script-crate")
        .unwrap()
        .findings
        .iter()
        .any(|f| f.capability == capability && *f.location.file == *key)
}

#[test]
fn index_judges_a_component_and_serves_its_capabilities() {
    let tmp = make_script_workspace();
    let widget = tmp.path().join("web/Widget.svelte");
    let broken = tmp.path().join("web/Broken.svelte");
    let index = WorkspaceIndex::build(tmp.path(), None).unwrap();

    assert_eq!(
        violations(&index, &widget),
        [("console-log", 2, 3), ("raw-html", 4, 13)]
    );
    assert!(!index.is_degraded(&widget));
    assert!(serves(&index, &widget, Capability::Network));

    assert!(
        index.is_degraded(&broken),
        "the style pass could not read it"
    );
    assert_eq!(violations(&index, &broken), []);
    assert!(
        serves(&index, &broken, Capability::Network),
        "the text tier still reads its capabilities"
    );
}
