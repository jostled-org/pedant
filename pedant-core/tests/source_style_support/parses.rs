//! How often a language's style pass parses a source, read from the code.

/// Every source file at or below `path`.
fn sources(path: &std::path::Path) -> Vec<std::path::PathBuf> {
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
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src")
        .join(path);
    sources(&root)
        .iter()
        .map(|source| std::fs::read_to_string(source).expect("a readable source"))
        .flat_map(|source| source.lines().map(String::from).collect::<Vec<_>>())
        .filter(|line| !line.trim_start().starts_with("//"))
        .map(|line| line + "\n")
        .collect()
}

/// The facts of `language` come from one parse, and its style pass extracts
/// them once.
pub(crate) fn assert_one_parse(language: &str) {
    let facts = code(&format!("ir/{language}"));
    assert_eq!(facts.matches("parse_bound(").count(), 1, "{language}");
    for raw in [" parse(", "::parse(", "Parser", "root_node("] {
        assert!(!facts.contains(raw), "`{raw}` is a second parse route");
    }
    let extract = format!("extract_{language}(");
    let calls = |path: &str| code(path).matches(extract.as_str()).count();
    assert_eq!((calls("lint"), calls("style")), (1, 0), "{language}");
    assert_eq!(calls(&format!("lint/{language}.rs")), 1, "{language}");
}
