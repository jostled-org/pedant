//! What a Svelte component's capabilities are, and where each is reported.
//!
//! Every finding names the component file and the line and column the author
//! wrote, whichever region held the code: a script, a markup expression, or a
//! literal attribute value.

use std::path::Path;

use pedant_types::{Capability, CapabilityAnalysis, Language, SymbolAttributionStatus};

const PATH: &str = "web/src/Widget.svelte";

fn analyze(source: &str) -> CapabilityAnalysis {
    pedant_lang::analyze_component(Path::new(PATH), source)
}

/// `(capability, evidence, line, column, language)` of every finding.
fn rows(analysis: &CapabilityAnalysis) -> Vec<(Capability, String, usize, usize, Language)> {
    analysis
        .profile
        .findings
        .iter()
        .map(|finding| {
            assert_eq!(&*finding.location.file, PATH);
            (
                finding.capability,
                finding.evidence.to_string(),
                finding.location.line,
                finding.location.column,
                finding.language.unwrap(),
            )
        })
        .collect()
}

/// Every region kind that can hold a capability.
#[cfg(feature = "ts-svelte")]
const WIDGET: &str = r#"<script module lang="ts">
  import { readFileSync } from 'node:fs';
</script>
<script lang="ts">
  import net from 'net';
  export function load() { return fetch(base); }
</script>

<button onclick={() => fetch('/api')}>go</button>
{#await fetch(url) then r}{r}{/await}
<img src="https://cdn.example.com/x.png" />
{@html eval(code)}
"#;

#[cfg(feature = "ts-svelte")]
#[test]
fn component_regions_report_at_their_component_positions() {
    let analysis = analyze(WIDGET);
    let mut found = rows(&analysis);
    found.sort_by_key(|row| (row.2, row.3));
    let ts = Language::TypeScript;
    assert_eq!(
        found,
        [
            (Capability::FileRead, "fs".into(), 2, 3, ts),
            (Capability::Network, "net".into(), 5, 3, ts),
            (Capability::Network, "fetch".into(), 6, 35, ts),
            (Capability::Network, "fetch".into(), 9, 24, ts),
            (Capability::Network, "fetch".into(), 10, 9, ts),
            (
                Capability::Network,
                "https://cdn.example.com/x.png".into(),
                11,
                11,
                ts
            ),
            (Capability::DynamicCode, "eval".into(), 12, 8, ts),
        ]
    );
    assert_eq!(
        analysis.symbol_attribution,
        SymbolAttributionStatus::Complete
    );
}

#[cfg(feature = "ts-svelte")]
#[test]
fn a_callable_in_a_component_is_declared_where_the_author_wrote_it() {
    let analysis = analyze(WIDGET);
    let load = analysis
        .symbols
        .iter()
        .find(|symbol| &*symbol.symbol.name == "load")
        .unwrap_or_else(|| panic!("`load` owns its fetch: {:?}", analysis.symbols));
    // A declaration opens at its unit's first byte, which for an exported
    // function is `export`, as in a `.ts` file.
    assert_eq!(
        (load.symbol.declaration.line, load.symbol.declaration.column),
        (6, 3)
    );
    assert_eq!(&*load.symbol.declaration.file, PATH);
    assert_eq!(
        load.profile
            .findings
            .iter()
            .map(|f| (f.location.line, f.location.column))
            .collect::<Vec<_>>(),
        [(6, 35)]
    );
}

/// Markup the Svelte grammar's own scan misreads or has no rule for is read
/// by region, not as text: each capability is the TypeScript the script's
/// `lang` names, at its place in the component.
#[cfg(feature = "ts-svelte")]
#[test]
fn markup_the_grammar_misreads_is_read_by_region() {
    let source = r#"<script lang="ts">
  let { url, areas } = $props();
</script>
{#if /^https?:\/\//.test(url)}{fetch(url)}{/if}
<div {@attach (node) => fetch(node.id)}></div>
{#each areas as area}{eval(area)}{/each}
{const page = fetch(url)}
"#;
    let analysis = analyze(source);
    let mut found = rows(&analysis);
    found.sort_by_key(|row| (row.2, row.3));
    let ts = Language::TypeScript;
    assert_eq!(
        found,
        [
            (Capability::Network, "fetch".into(), 4, 32, ts),
            (Capability::Network, "fetch".into(), 5, 25, ts),
            (Capability::DynamicCode, "eval".into(), 6, 23, ts),
            (Capability::Network, "fetch".into(), 7, 15, ts),
        ]
    );
    assert_eq!(
        analysis.symbol_attribution,
        SymbolAttributionStatus::Complete
    );
}

#[cfg(feature = "ts-svelte")]
#[test]
fn an_unparsable_component_falls_back_to_the_text_tier() {
    let broken = "<script>\nimport net from 'net';\n</script>\n<div>{#if a}</p>\n";
    let analysis = analyze(broken);
    assert_eq!(
        rows(&analysis),
        [(
            Capability::Network,
            "net".into(),
            2,
            1,
            Language::JavaScript
        )]
    );
    assert_eq!(
        analysis.symbol_attribution,
        SymbolAttributionStatus::Unavailable
    );
}

#[cfg(not(feature = "ts-svelte"))]
#[test]
fn a_build_without_the_svelte_grammar_reads_a_component_as_text() {
    let source = "<script lang=\"ts\">\nimport net from 'net';\n</script>\n\
                  <img src=\"https://cdn.example.com/x.png\" />\n";
    let analysis = analyze(source);
    let found = rows(&analysis);
    assert!(
        found.contains(&(
            Capability::Network,
            "net".into(),
            2,
            1,
            Language::JavaScript
        )),
        "{found:?}"
    );
    assert!(
        found
            .iter()
            .any(|row| row.1 == "https://cdn.example.com/x.png"),
        "{found:?}"
    );
    assert_eq!(
        analysis.symbol_attribution,
        SymbolAttributionStatus::Unavailable
    );
}
