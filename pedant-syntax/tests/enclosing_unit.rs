//! Contract tests for the `pedant-syntax` public substrate.
//!
//! This root owns the boundary model, syntax-language dispatch, and the shared
//! location rules. It stays the crate's only integration executable: the
//! fixtures, the table driver, the tree-sitter support cases, and one module
//! per extraction backend reach it through `#[path]` support modules, which
//! Cargo links into this same binary instead of a second one.

#[path = "enclosing_unit_support/fixtures.rs"]
mod fixtures;

/// The closed vocabularies every coverage guard compares a table against.
#[path = "enclosing_unit_support/variants.rs"]
mod variants;

#[path = "enclosing_unit_support/fixture_support.rs"]
mod fixture_support;

#[path = "enclosing_unit_support/positions.rs"]
mod positions;

#[cfg(any(feature = "rust", feature = "_ts"))]
#[path = "enclosing_unit_support/table.rs"]
mod table;

#[cfg(feature = "_ts")]
#[path = "enclosing_unit_support/tree_sitter_support.rs"]
mod tree_sitter_support;

/// The session claim every case is written in, and the probe that asserts it.
#[cfg(feature = "_ts")]
#[path = "enclosing_unit_support/session_probe.rs"]
mod session_probe;

/// What one bound parse session answers about the source it was built from.
#[cfg(feature = "_ts")]
#[path = "enclosing_unit_support/session_cases.rs"]
mod session_cases;

/// Deeply nested sources, read in bounded time.
#[cfg(any(
    feature = "ts-javascript",
    feature = "ts-typescript",
    feature = "ts-go",
    feature = "ts-kotlin"
))]
#[path = "enclosing_unit_support/nesting.rs"]
mod nesting;

/// Who may build a parser, and what a bound session may do. Needs `syn` to
/// scan this crate's own source, so it carries the `rust` gate as well.
#[cfg(all(feature = "rust", feature = "_ts"))]
#[path = "enclosing_unit_support/ownership/mod.rs"]
mod ownership;

#[cfg(any(feature = "rust", feature = "_ts"))]
#[path = "enclosing_unit_support/location.rs"]
mod location;

#[cfg(feature = "rust")]
#[path = "enclosing_unit_support/shared_language.rs"]
mod shared_language;

mod model {
    use pedant_syntax::{LineSpan, Location, SourceUnit, SourceUnitKind, SyntaxLanguage};
    use serde_json::json;

    #[cfg(any(feature = "rust", feature = "_ts"))]
    use pedant_syntax::enclosing_unit;

    #[cfg(any(feature = "rust", feature = "_ts"))]
    use crate::fixtures;
    use crate::variants;
    // The serialized spelling of every variant. Generated beside the variant
    // arrays themselves, so a variant the model gains fails to compile until
    // both this table and the array it feeds name it.
    #[cfg(any(feature = "rust", feature = "_ts"))]
    use crate::positions::point_of;
    use crate::variants::{kind_name, language_name};

    #[test]
    fn serde_contract_uses_snake_case_and_public_fields() {
        for language in variants::ALL_LANGUAGES {
            let name = language_name(language);
            let encoded = serde_json::to_value(language).expect("language serializes");
            assert_eq!(encoded, json!(name), "{language:?} serializes as {name}");
            let decoded: SyntaxLanguage =
                serde_json::from_value(encoded).expect("language deserializes");
            assert_eq!(decoded, language);
        }

        for kind in variants::ALL_KINDS {
            let name = kind_name(kind);
            let encoded = serde_json::to_value(kind).expect("kind serializes");
            assert_eq!(encoded, json!(name), "{kind:?} serializes as {name}");
            let decoded: SourceUnitKind = serde_json::from_value(encoded).expect("kind decodes");
            assert_eq!(decoded, kind);
        }

        let located = Location {
            line: 4,
            column: Some(7),
        };
        assert_eq!(
            serde_json::to_value(located).expect("location serializes"),
            json!({ "line": 4, "column": 7 })
        );
        let line_only = Location {
            line: 4,
            column: None,
        };
        assert_eq!(
            serde_json::to_value(line_only).expect("location serializes"),
            json!({ "line": 4, "column": null })
        );
        let decoded: Location =
            serde_json::from_value(json!({ "line": 4, "column": null })).expect("location decodes");
        assert_eq!(decoded, line_only);

        let unit = SourceUnit {
            kind: SourceUnitKind::Method,
            name: Some("run".into()),
            span: LineSpan { start: 3, end: 5 },
            text: "fn run(&self) {}".into(),
        };
        let encoded = serde_json::to_value(&unit).expect("unit serializes");
        assert_eq!(
            encoded,
            json!({
                "kind": "method",
                "name": "run",
                "span": { "start": 3, "end": 5 },
                "text": "fn run(&self) {}",
            })
        );
        let decoded: SourceUnit = serde_json::from_value(encoded).expect("unit decodes");
        assert_eq!(decoded, unit);

        let anonymous = SourceUnit {
            kind: SourceUnitKind::Impl,
            name: None,
            span: LineSpan { start: 1, end: 9 },
            text: "impl Run for Job {}".into(),
        };
        let encoded = serde_json::to_value(&anonymous).expect("unit serializes");
        assert_eq!(encoded["name"], json!(null));
        let decoded: SourceUnit = serde_json::from_value(encoded).expect("unit decodes");
        assert_eq!(decoded, anonymous);
    }

    /// Extraction keeps no state that changes its answer.
    ///
    /// What that answer is belongs to the location rules, and absence belongs
    /// to the fixtures' own absence helper. Only repetition is stated here: the
    /// first call fixes the expectation the rest must match. The one thing this
    /// borrows from elsewhere is that the first call answers at all, without
    /// which repeating `None` would satisfy the loop.
    ///
    /// Needs at least one linked backend: [`fixtures::ENABLED`] is empty
    /// otherwise and the loop below asserts nothing.
    #[cfg(any(feature = "rust", feature = "_ts"))]
    #[test]
    fn repeated_extraction_is_identical() {
        let mut reached = 0_usize;
        for fixture in fixtures::ENABLED {
            let at = Location::from(point_of(fixture.source, fixture.target.needle));
            let first = enclosing_unit(fixture.source, fixture.language, at);
            assert!(
                first.is_some(),
                "{:?} resolves a declaration to repeat",
                fixture.language
            );

            for pass in 2..=3 {
                assert_eq!(
                    enclosing_unit(fixture.source, fixture.language, at),
                    first,
                    "{:?} pass {pass} repeats the first extraction",
                    fixture.language
                );
            }
            reached += 1;
        }
        crate::fixture_support::assert_covered(
            reached,
            crate::variants::ALL_LANGUAGES,
            "extraction backend",
        );
    }
}

/// Which language a path names, for syntax dispatch and for capabilities.
#[path = "enclosing_unit_support/syntax_language.rs"]
mod syntax_language;

/// Kotlin paths, in every build: classification reads the path alone.
#[path = "enclosing_unit_support/kotlin_classification.rs"]
mod kotlin_classification;

#[path = "enclosing_unit_support/dispatch.rs"]
mod dispatch;

#[cfg(feature = "rust")]
#[path = "enclosing_unit_support/rust.rs"]
mod rust;

#[cfg(feature = "ts-python")]
#[path = "enclosing_unit_support/python.rs"]
mod python;

#[cfg(feature = "ts-javascript")]
#[path = "enclosing_unit_support/javascript.rs"]
mod javascript;

#[cfg(feature = "ts-typescript")]
#[path = "enclosing_unit_support/typescript.rs"]
mod typescript;

#[cfg(feature = "ts-go")]
#[path = "enclosing_unit_support/go.rs"]
mod go;

/// The one Go source every fact claim is read from.
#[cfg(feature = "ts-go")]
#[path = "enclosing_unit_support/go_fact_source.rs"]
mod go_fact_source;

/// What the bounded Go fact inventory states.
#[cfg(feature = "ts-go")]
#[path = "enclosing_unit_support/go_facts.rs"]
mod go_facts;

/// The enclosing units the bounded Go fact inventory anchors.
#[cfg(feature = "ts-go")]
#[path = "enclosing_unit_support/go_fact_anchors.rs"]
mod go_fact_anchors;

/// What a short Go source states at the edge of one fact.
#[cfg(feature = "ts-go")]
#[path = "enclosing_unit_support/go_fact_edges.rs"]
mod go_fact_edges;

/// What that inventory states as the type of every name the source binds.
#[cfg(feature = "ts-go")]
#[path = "enclosing_unit_support/go_type_facts.rs"]
mod go_type_facts;

/// What a lowered Go fact ceiling refuses, and when.
#[cfg(feature = "ts-go")]
#[path = "enclosing_unit_support/go_fact_limits.rs"]
mod go_fact_limits;

#[cfg(feature = "ts-bash")]
#[path = "enclosing_unit_support/bash.rs"]
mod bash;

/// The Kotlin structure table, current Kotlin syntax, and its units.
#[cfg(feature = "ts-kotlin")]
#[path = "enclosing_unit_support/kotlin/mod.rs"]
mod kotlin;

/// What a Svelte component's regions are, and where each sits.
#[cfg(feature = "ts-svelte")]
#[path = "enclosing_unit_support/svelte.rs"]
mod svelte;

/// How deep and how long a component may be, read in bounded time.
#[cfg(feature = "ts-svelte")]
#[path = "enclosing_unit_support/svelte_limits.rs"]
mod svelte_limits;

/// The view of a component that the grammar parses.
#[cfg(feature = "ts-svelte")]
#[path = "enclosing_unit_support/svelte_view.rs"]
mod svelte_view;

/// Needs every backend linked, so it runs in the all-features configuration the
/// plan proof names.
#[cfg(all(
    feature = "rust",
    feature = "ts-python",
    feature = "ts-javascript",
    feature = "ts-typescript",
    feature = "ts-go",
    feature = "ts-bash",
    feature = "ts-kotlin"
))]
#[path = "enclosing_unit_support/kind_coverage.rs"]
mod kind_coverage;

/// Source-bound structure inventories, which the same all-features
/// configuration proves for every grammar at once.
#[cfg(all(
    feature = "rust",
    feature = "ts-python",
    feature = "ts-javascript",
    feature = "ts-typescript",
    feature = "ts-go",
    feature = "ts-bash",
    feature = "ts-kotlin"
))]
#[path = "enclosing_unit_support/structure_inventory/mod.rs"]
mod structure_inventory;

/// The shared `Language` enum gains Rust, and the exhaustive conversion sends
/// it to the Rust backend, which extracts what the fixtures' Rust row already
/// writes down. Path classification and detection exemption stay with
/// `rust_is_syntax_only`, which states them for `.rs` itself.
#[cfg(feature = "rust")]
#[test]
fn rust_language_conversion_preserves_existing_rust_extraction() {
    shared_language::rust_conversion_preserves_extraction();
}
