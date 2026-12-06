//! What the tools report for non-Rust sources: the language tag, the mixed
//! audit, the language filter, and manifest hooks with their execution context.

use std::collections::BTreeSet;
use std::fs;

use pedant_mcp::index::WorkspaceIndex;
use pedant_mcp::registry;
use pedant_mcp::tools::{
    AuditCrateParams, QueryCapabilitiesParams, SearchByCapabilityParams, audit_crate,
    query_capabilities, search_by_capability,
};
use pedant_types::Language;
use serde_json::Value;

use crate::tool_fixture::{assert_no_symbol_evidence, fixture_index, is_error, result_text};

// ---------------------------------------------------------------------------
// 6.T1: query_capabilities includes language field for non-Rust findings
// ---------------------------------------------------------------------------

#[test]
fn test_mcp_query_capabilities_includes_language() {
    let index = fixture_index();
    let result = query_capabilities(
        QueryCapabilitiesParams {
            scope: "lib-a".into(),
            capability: None,
            execution_context: None,
        },
        &index,
    );

    assert!(!is_error(&result));
    let text = result_text(&result);
    let findings: Vec<Value> = serde_json::from_str(&text).unwrap();

    // lib-a has scripts/fetch_data.py with `import requests` → network finding
    let python_findings: Box<[_]> = findings
        .iter()
        .filter(|f| f["language"].as_str() == Some("python"))
        .collect::<Vec<_>>()
        .into_boxed_slice();
    assert!(
        !python_findings.is_empty(),
        "expected Python-language findings in lib-a: {text}"
    );

    // 4.T14 (Invariant 14): the MCP index takes the flat projection from each
    // `pedant-lang` analysis, so a language finding keeps its exact current
    // fields and no symbol evidence reaches the protocol payload. The Python
    // rows above prove this payload holds language findings to judge.
    assert_no_symbol_evidence(&text, "language capability");
}

// ---------------------------------------------------------------------------
// 6.T2: audit_crate includes findings from both Rust and non-Rust sources
// ---------------------------------------------------------------------------

#[test]
fn test_mcp_audit_crate_multi_language() {
    let index = fixture_index();
    let result = audit_crate(
        AuditCrateParams {
            scope: "lib-a".into(),
        },
        &index,
    );

    assert!(!is_error(&result));
    let text = result_text(&result);
    let audit: Value = serde_json::from_str(&text).unwrap();
    let capabilities = audit["capabilities"]
        .as_array()
        .expect("expected capabilities array");

    // Should have both Rust findings (no language field) and Python findings
    let has_rust = capabilities
        .iter()
        .any(|f| f.get("language").is_none() || f["language"].is_null());
    let has_python = capabilities
        .iter()
        .any(|f| f["language"].as_str() == Some("python"));
    assert!(has_rust, "expected Rust findings in audit: {text}");
    assert!(has_python, "expected Python findings in audit: {text}");
}

// ---------------------------------------------------------------------------
// 6.T3: search_by_capability with language filter
// ---------------------------------------------------------------------------

#[test]
fn test_mcp_search_by_capability_language_filter() {
    let index = fixture_index();

    // Search for network with language filter "python"
    let result = search_by_capability(
        SearchByCapabilityParams {
            pattern: "network".into(),
            language: Some("python".into()),
        },
        &index,
    );

    assert!(!is_error(&result));
    let text = result_text(&result);
    let results: Vec<Value> = serde_json::from_str(&text).unwrap();

    // lib-a has Python network findings (fetch_data.py)
    let lib_a = results.iter().find(|r| r["crate_name"] == "lib-a");
    assert!(
        lib_a.is_some(),
        "expected lib-a in Python network search: {text}"
    );

    // All returned findings should be Python. A result object carrying an empty
    // findings array would judge nothing, so the count is asserted too: the
    // filter must return findings, not just crates.
    let mut judged = 0_usize;
    for result_obj in &results {
        let findings = result_obj["findings"].as_array().unwrap();
        for f in findings {
            assert_eq!(
                f["language"].as_str(),
                Some("python"),
                "expected only Python findings with language filter: {text}"
            );
            judged += 1;
        }
    }
    assert!(
        judged > 0,
        "expected at least one Python finding to judge: {text}"
    );

    // lib-c has Rust network findings but no Python → should not appear
    let lib_c = results.iter().find(|r| r["crate_name"] == "lib-c");
    assert!(
        lib_c.is_none(),
        "lib-c has no Python network findings, should not appear: {text}"
    );
}

// ---------------------------------------------------------------------------
// 6.T4: manifest/hook findings are indexed with execution context
// ---------------------------------------------------------------------------

#[test]
fn test_mcp_manifest_hook_findings_indexed() {
    let index = fixture_index();
    let result = query_capabilities(
        QueryCapabilitiesParams {
            scope: "lib-a".into(),
            capability: None,
            execution_context: Some("install_hook".into()),
        },
        &index,
    );

    assert!(!is_error(&result));
    let text = result_text(&result);
    let findings: Vec<Value> = serde_json::from_str(&text).unwrap();

    // lib-a/package.json has a postinstall hook → install_hook context
    assert!(
        !findings.is_empty(),
        "expected install_hook findings from package.json: {text}"
    );

    let has_postinstall = findings
        .iter()
        .any(|f| f["evidence"].as_str() == Some("postinstall"));
    assert!(
        has_postinstall,
        "expected postinstall evidence in hook findings: {text}"
    );
}

// ---------------------------------------------------------------------------
// The language token a finding carries is accepted back as a filter
// ---------------------------------------------------------------------------

/// A one-crate workspace whose JavaScript and TypeScript sources each import a
/// network module, so each language has a finding the filter must find.
fn script_language_workspace() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().expect("failed to create temp dir");
    let files = [
        (
            "Cargo.toml",
            "[package]\nname = \"web-client\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        ),
        ("src/lib.rs", "pub fn marker() {}\n"),
        ("web/client.js", "const http = require('http');\n"),
        ("web/client.ts", "import * as https from 'https';\n"),
    ];
    for (relative, contents) in files {
        let path = tmp.path().join(relative);
        let parent = path.parent().expect("a fixture path has a parent");
        fs::create_dir_all(parent).expect("failed to create fixture directory");
        fs::write(&path, contents).expect("failed to write fixture file");
    }
    tmp
}

/// Every distinct `language` token `query_capabilities` wrote for a crate.
fn emitted_language_tokens(index: &WorkspaceIndex, scope: &str) -> BTreeSet<String> {
    let result = query_capabilities(
        QueryCapabilitiesParams {
            scope: scope.into(),
            capability: None,
            execution_context: None,
        },
        index,
    );
    assert!(!is_error(&result), "{}", result_text(&result));
    let findings: Vec<Value> = serde_json::from_str(&result_text(&result))
        .expect("query_capabilities answers a finding array");
    findings
        .iter()
        .filter_map(|finding| finding["language"].as_str())
        .map(String::from)
        .collect()
}

#[test]
fn search_by_capability_accepts_the_language_tokens_its_findings_carry() {
    let workspace = script_language_workspace();
    let index = WorkspaceIndex::build(workspace.path(), None).unwrap();

    let tokens = emitted_language_tokens(&index, "web-client");
    assert_eq!(
        tokens.len(),
        2,
        "the JavaScript and TypeScript sources each yield one language token: {tokens:?}"
    );

    for token in &tokens {
        let result = search_by_capability(
            SearchByCapabilityParams {
                pattern: "network".into(),
                language: Some(token.as_str().into()),
            },
            &index,
        );
        assert!(
            !is_error(&result),
            "the token `{token}` came from a finding, so the filter must accept it: {}",
            result_text(&result)
        );
        let results: Vec<Value> = serde_json::from_str(&result_text(&result))
            .expect("search_by_capability answers a result array");
        assert!(
            results
                .iter()
                .any(|entry| entry["crate_name"] == "web-client"),
            "filtering by `{token}` must find the crate that carries it: {results:?}"
        );
    }
}

/// The results `search_by_capability` answers for one language token.
fn network_search(index: &WorkspaceIndex, token: &str) -> Value {
    let result = search_by_capability(
        SearchByCapabilityParams {
            pattern: "network".into(),
            language: Some(token.into()),
        },
        index,
    );
    assert!(
        !is_error(&result),
        "`{token}` is accepted: {}",
        result_text(&result)
    );
    serde_json::from_str(&result_text(&result)).expect("search_by_capability answers JSON")
}

#[test]
fn search_by_capability_keeps_the_spelling_it_used_to_advertise() {
    let workspace = script_language_workspace();
    let index = WorkspaceIndex::build(workspace.path(), None).unwrap();

    // Clients built against the earlier schema send `javascript` and
    // `typescript`. Each is an alias of the canonical token, not a second
    // language, so the answers are the same.
    for (alias, canonical) in [("javascript", "java_script"), ("typescript", "type_script")] {
        let through_alias = network_search(&index, alias);
        assert_eq!(
            through_alias,
            network_search(&index, canonical),
            "`{alias}` answers what `{canonical}` answers"
        );
        assert_ne!(
            through_alias,
            Value::Array(Vec::new()),
            "`{alias}` finds the crate that carries the language"
        );
    }
}

#[test]
fn search_by_capability_schema_offers_the_canonical_language_tokens() {
    let tool = registry::all_tools()
        .iter()
        .find(|tool| tool.name == "search_by_capability")
        .expect("search_by_capability is registered");
    let offered: Box<[&str]> = tool.input_schema["properties"]["language"]["enum"]
        .as_array()
        .expect("the language parameter states an enum")
        .iter()
        .map(|token| token.as_str().expect("each offered token is a string"))
        .collect();

    // Rust findings carry no language tag, so `rust` is not offered: see
    // `rust_language_token_is_refused_without_tool_surface_change`.
    let canonical: Box<[&str]> = Language::ALL
        .into_iter()
        .filter(|language| *language != Language::Rust)
        .map(Language::token)
        .collect();
    assert_eq!(
        offered, canonical,
        "the schema offers the tokens findings carry"
    );

    let index = fixture_index();
    for token in offered.iter().copied() {
        network_search(&index, token);
    }
}
