//! A Kotlin file inside a crate is indexed as non-Rust source: its findings
//! reach `query_capabilities` under the `kotlin` language, and the
//! `search_by_capability` filter accepts that token.

use pedant_mcp::index::WorkspaceIndex;
use pedant_mcp::tools::{
    QueryCapabilitiesParams, QueryViolationsParams, SearchByCapabilityParams, query_capabilities,
    query_violations, search_by_capability,
};
use pedant_types::{Capability, Language};
use rmcp::model::CallToolResult;
use serde_json::Value;

use crate::reindex_support::assert_reindexed;
use crate::workspace_fixtures::write_file;

/// A crate whose one non-Rust source is Kotlin that opens a socket.
fn kotlin_workspace() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    for directory in ["src", "android/src/main/kotlin"] {
        std::fs::create_dir_all(tmp.path().join(directory)).unwrap();
    }
    write_file(
        &tmp.path().join("Cargo.toml"),
        "[package]\nname = \"kotlin-crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&tmp.path().join("src/lib.rs"), "pub fn marker() {}\n");
    write_file(
        &tmp.path().join("android/src/main/kotlin/Client.kt"),
        "import java.net.Socket\n\nfun connect() = Socket(\"localhost\", 80)\n",
    );
    tmp
}

/// The JSON text one tool call answered.
fn answer(result: &CallToolResult) -> Value {
    assert_ne!(result.is_error, Some(true), "{result:?}");
    let text: String = result
        .content
        .iter()
        .filter_map(|content| match content {
            rmcp::model::ContentBlock::Text(text) => Some(text.text.as_str()),
            _ => None,
        })
        .collect();
    serde_json::from_str(&text).unwrap_or_else(|error| panic!("JSON ({error}): {text}"))
}

/// 2.T11: the Kotlin file's analysis is stored, its finding reaches the tools
/// under the `kotlin` language, and the filter finds the crate by that token.
#[test]
fn kotlin_file_capabilities_are_indexed() {
    let workspace = kotlin_workspace();
    let index = WorkspaceIndex::build(workspace.path(), None).unwrap();

    let path = workspace.path().join("android/src/main/kotlin/Client.kt");
    let stored = index
        .file_result(&path.to_string_lossy())
        .expect("the Kotlin file is indexed");
    assert!(
        stored
            .capabilities
            .profile
            .findings
            .iter()
            .all(|finding| finding.language == Some(Language::Kotlin)),
        "every stored finding is Kotlin: {:?}",
        stored.capabilities.profile.findings
    );

    let findings = answer(&query_capabilities(
        QueryCapabilitiesParams {
            scope: "kotlin-crate".into(),
            capability: None,
            execution_context: None,
        },
        &index,
    ));
    let kotlin: Box<[(&str, &str)]> = findings
        .as_array()
        .expect("a finding array")
        .iter()
        .filter(|finding| finding["language"] == "kotlin")
        .map(|finding| {
            (
                finding["capability"].as_str().unwrap_or_default(),
                finding["evidence"].as_str().unwrap_or_default(),
            )
        })
        .collect();
    assert_eq!(&*kotlin, &[("network", "java.net.Socket")], "{findings}");

    let results = answer(&search_by_capability(
        SearchByCapabilityParams {
            pattern: "network".into(),
            language: Some("kotlin".into()),
        },
        &index,
    ));
    assert!(
        results
            .as_array()
            .expect("a result array")
            .iter()
            .any(|entry| entry["crate_name"] == "kotlin-crate"),
        "the kotlin filter finds the crate: {results}"
    );
}

/// A nested `if`, which the default config reports.
const NESTED_IF: &str = "fun f() {\n    if (a) {\n        if (b) c()\n    }\n}\n";

#[test]
fn kotlin_violations_are_indexed() {
    let tmp = kotlin_workspace();
    let path = tmp.path().join("android/src/main/kotlin/Client.kt");
    write_file(&path, NESTED_IF);
    let index = WorkspaceIndex::build(tmp.path(), None).unwrap();
    let found = answer(&query_violations(
        QueryViolationsParams {
            scope: "kotlin-crate".into(),
            check: Some("nested-if".into()),
            category: None,
        },
        &index,
    ));
    let text = found.to_string();
    assert!(
        text.contains("Client.kt") && text.contains("nested-if"),
        "the Kotlin violation is served: {text}"
    );
    assert!(!index.is_degraded(&path));
}

#[test]
fn kotlin_syntax_error_marks_the_file_degraded() {
    let tmp = kotlin_workspace();
    let path = tmp.path().join("android/src/main/kotlin/Client.kt");
    let source = "import java.net.Socket\n\nfun connect( {\n";
    write_file(&path, source);
    let mut index = WorkspaceIndex::build(tmp.path(), None).unwrap();
    let key = path.to_string_lossy().into_owned();

    let reasons: Vec<(String, String)> = index
        .crate_degraded_files("kotlin-crate")
        .expect("the crate is indexed")
        .map(|(path, reason)| (path.into(), reason.into()))
        .collect();
    let expected = format!("failed to judge the Kotlin style of {key}: Kotlin syntax error at 3:1");
    assert_eq!(reasons, [(key.clone(), expected)]);
    let stored = index.file_result(&key).expect("the file stays indexed");
    assert!(stored.violations.is_empty());
    assert!(
        stored
            .capabilities
            .profile
            .findings
            .iter()
            .any(|finding| finding.capability == Capability::Network),
        "its capabilities are still served"
    );

    write_file(&path, NESTED_IF);
    assert_reindexed(&mut index, &path);
    assert!(!index.is_degraded(&path), "a clean read withdraws the mark");
}
