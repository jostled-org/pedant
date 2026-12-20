//! How often a Kotlin source is parsed, read from the code that could parse it.

use std::path::{Path, PathBuf};

/// Every source file at or below `path`.
fn sources(path: &Path) -> Vec<PathBuf> {
    if !path.is_dir() {
        return vec![path.to_path_buf()];
    }
    let entries =
        std::fs::read_dir(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    entries
        .flat_map(|entry| sources(&entry.expect("a readable entry").path()))
        .collect()
}

/// The code at or below `path` in the crate's `src`, with each line that holds
/// only a comment dropped.
fn code(path: &str) -> String {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src").join(path);
    sources(&root)
        .iter()
        .map(|source| std::fs::read_to_string(source).expect("a readable source"))
        .flat_map(|source| source.lines().map(String::from).collect::<Vec<_>>())
        .filter(|line| !line.trim_start().starts_with("//"))
        .map(|line| line + "\n")
        .collect()
}

pub(crate) fn kotlin_extraction_binds_one_session() {
    let code = code("ir/kotlin");
    assert_eq!(code.matches("parse_bound(").count(), 1);
    for raw in [" parse(", "::parse(", "Parser", "root_node("] {
        assert!(!code.contains(raw), "`{raw}` is a second parse route");
    }
}

/// With one parse inside the extraction, one call of it is one parse a pass.
#[cfg(feature = "kotlin-checks")]
pub(crate) fn kotlin_style_pass_extracts_once() {
    let calls = |path| code(path).matches("extract_kotlin(").count();
    assert_eq!((calls("lint"), calls("style")), (1, 0));
    assert_eq!(calls("lint/kotlin.rs"), 1);
}
