//! Semantic enrichment over one-file workspaces: the column a resolved type
//! is looked up at, whatever text precedes it on its line, and the outer form
//! of each resolved type.
//!
//! A submodule of `tests/ir_extraction.rs`, reached through a `#[path]`
//! attribute and not a test root of its own: this directory carries no
//! `main.rs`, so cargo declares no test executable for it.

use pedant_core::SemanticContext;
use pedant_core::ir;

/// One binding typed through an alias, written twice: once after ASCII text
/// and once after a multibyte character on the same line.
const COLUMN_UNITS_SOURCE: &str = r#"use std::sync::Arc;

pub type Handle = Arc<String>;

pub fn plain() {
    let label = "nee"; let h: Handle = Arc::new(String::new()); drop((label, h));
}

pub fn accented() {
    let label = "née"; let h: Handle = Arc::new(String::new()); drop((label, h));
}
"#;

/// A temporary single-crate workspace whose `src/lib.rs` is `source`.
fn single_file_workspace(source: &str) -> tempfile::TempDir {
    let workspace = tempfile::tempdir().expect("temporary workspace should exist");
    std::fs::create_dir(workspace.path().join("src")).expect("workspace source should exist");
    std::fs::write(
        workspace.path().join("Cargo.toml"),
        "[package]\nname = \"column-units\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace]\n",
    )
    .expect("workspace manifest should be writable");
    std::fs::write(workspace.path().join("src").join("lib.rs"), source)
        .expect("workspace source should be writable");
    workspace
}

/// Enrichment resolves a typed binding whatever text precedes it on its line.
/// The `plain` binding fixes the expectation; the `accented` one sits after a
/// two-byte `é`, where a character column and a byte column differ by one.
#[test]
fn test_extract_semantic_enrichment_resolves_binding_after_multibyte_text() {
    let workspace = single_file_workspace(COLUMN_UNITS_SOURCE);
    let root = workspace
        .path()
        .canonicalize()
        .expect("workspace root should canonicalize");
    let ctx = SemanticContext::load(&root).expect("workspace should load");
    let lib_path = root.join("src").join("lib.rs");
    let syntax = syn::parse_file(COLUMN_UNITS_SOURCE).expect("source should parse");

    let mut enriched = ir::extract(&lib_path.to_string_lossy(), &syntax);
    ir::enrich(
        &mut enriched,
        ir::SemanticInput {
            context: &ctx,
            source: COLUMN_UNITS_SOURCE,
        },
    )
    .expect("the workspace should hold the extracted text");

    let resolved_in = |function: &str| {
        let fn_index = enriched
            .functions
            .iter()
            .position(|fact| &*fact.name == function)
            .unwrap_or_else(|| panic!("{function} should be extracted"));
        let binding = enriched
            .bindings
            .iter()
            .find(|binding| &*binding.name == "h" && binding.containing_fn == Some(fn_index))
            .unwrap_or_else(|| panic!("{function} should bind h"));
        (binding.resolved_type.clone(), binding.is_refcounted)
    };

    let (plain_type, plain_refcounted) = resolved_in("plain");
    assert!(
        plain_type.is_some() && plain_refcounted,
        "after ASCII text, Handle resolves to Arc<String>: {plain_type:?}"
    );
    let (accented_type, accented_refcounted) = resolved_in("accented");
    assert!(
        accented_type.is_some() && accented_refcounted,
        "after multibyte text, Handle still resolves to Arc<String>: {accented_type:?}"
    );
}

/// Sources whose first token follows text that is not ASCII on its own line:
/// a comment holding a two-byte `é`, and a byte order mark. In each, the
/// binding `h` in `leading` sits on the first token's line.
const LEADING_TEXT_SOURCES: [(&str, &str); 2] = [
    (
        "a comment before the first token",
        "/* é */ pub fn leading() { let h: Handle = Handle::default(); drop(h); }\n\npub type Handle = std::sync::Arc<String>;\n",
    ),
    (
        "a byte order mark before the first token",
        "\u{feff}pub fn leading() { let h: Handle = Handle::default(); drop(h); }\n\npub type Handle = std::sync::Arc<String>;\n",
    ),
];

/// Enrichment reads the byte column of a position on the first token's line
/// from that line's own text, whatever precedes the first token.
#[test]
fn test_extract_semantic_enrichment_resolves_binding_after_leading_text() {
    for (case, source) in LEADING_TEXT_SOURCES {
        let workspace = single_file_workspace(source);
        let root = workspace
            .path()
            .canonicalize()
            .expect("workspace root should canonicalize");
        let ctx = SemanticContext::load(&root).expect("workspace should load");
        let lib_path = root.join("src").join("lib.rs");
        let syntax = syn::parse_file(source).expect("source should parse");

        let mut enriched = ir::extract(&lib_path.to_string_lossy(), &syntax);
        ir::enrich(
            &mut enriched,
            ir::SemanticInput {
                context: &ctx,
                source,
            },
        )
        .expect("the workspace should hold the extracted text");

        let binding = enriched
            .bindings
            .iter()
            .find(|binding| &*binding.name == "h")
            .unwrap_or_else(|| panic!("{case}: leading should bind h"));
        assert!(
            binding.resolved_type.is_some() && binding.is_refcounted,
            "{case}: Handle resolves to Arc<String>: {:?}",
            binding.resolved_type
        );
    }
}

/// Aliases that hide a trait object, a refcounted element, and a default
/// hasher, beside the same types written out. The `map` binding sits after a
/// two-byte `é` on its line.
const RESOLVED_FORM_SOURCE: &str = r#"use std::collections::HashMap;
use std::sync::Arc;

pub type Names = Vec<Arc<str>>;
pub type BoxErr = Box<dyn std::error::Error>;
pub type Map = HashMap<u8, u8>;

pub fn aliased() -> Result<(), BoxErr> { Ok(()) }

pub fn written() -> Result<(), Box<dyn std::error::Error>> { Ok(()) }

pub fn names(input: Names) -> usize {
    let label = "née"; let held: Names = input; let map: Map = Map::new(); drop((label, map)); held.len()
}
"#;

/// Enrichment classifies a resolved type by its own outer form, as the syntax
/// classifies a written one: one dispatch finding per boxed trait object,
/// whether an alias hides it or the source writes it, and a default-hasher
/// finding for a map alias that follows multibyte text on its line.
#[test]
fn test_analyze_semantic_reports_each_resolved_form_once() {
    let workspace = single_file_workspace(RESOLVED_FORM_SOURCE);
    let root = workspace
        .path()
        .canonicalize()
        .expect("workspace root should canonicalize");
    let ctx = SemanticContext::load(&root).expect("workspace should load");
    let lib_path = root.join("src").join("lib.rs");
    let config = pedant_core::check_config::CheckConfig {
        check_dyn_return: true,
        check_default_hasher: true,
        ..pedant_core::check_config::CheckConfig::default()
    };

    let result = pedant_core::lint::analyze(
        &lib_path.to_string_lossy(),
        RESOLVED_FORM_SOURCE,
        &config,
        Some(&ctx),
    )
    .expect("source should parse");
    let lines_of = |kind: pedant_core::violation::ViolationType| {
        result
            .violations
            .iter()
            .filter(|violation| violation.violation_type == kind)
            .map(|violation| violation.line)
            .collect::<Vec<usize>>()
    };

    assert_eq!(
        lines_of(pedant_core::violation::ViolationType::DynReturn),
        vec![8, 10],
        "one finding for the aliased and for the written boxed error"
    );
    assert_eq!(
        lines_of(pedant_core::violation::ViolationType::DefaultHasher),
        vec![6, 13],
        "the written map in the alias and the aliased map after `é`"
    );
}

/// A map that writes another crate's hasher named `RandomState`. Its resolved
/// type displays that hasher by its bare name, like the std one.
const CUSTOM_HASHER_SOURCE: &str = r#"use std::collections::HashMap;

pub mod fast {
    #[derive(Default, Clone)]
    pub struct RandomState;
    impl std::hash::BuildHasher for RandomState {
        type Hasher = std::collections::hash_map::DefaultHasher;
        fn build_hasher(&self) -> Self::Hasher { Default::default() }
    }
}

pub fn custom(map: HashMap<u64, u8, fast::RandomState>) -> usize { map.len() }

pub fn standard(map: HashMap<u64, u8, std::hash::RandomState>) -> usize { map.len() }
"#;

/// Enrichment never overrides the hasher a written map names: the written
/// path tells the custom hasher from the std one, and the resolved display
/// does not.
#[test]
fn test_analyze_semantic_keeps_a_written_custom_hasher() {
    let workspace = single_file_workspace(CUSTOM_HASHER_SOURCE);
    let root = workspace
        .path()
        .canonicalize()
        .expect("workspace root should canonicalize");
    let ctx = SemanticContext::load(&root).expect("workspace should load");
    let lib_path = root.join("src").join("lib.rs");
    let config = pedant_core::check_config::CheckConfig {
        check_default_hasher: true,
        ..pedant_core::check_config::CheckConfig::default()
    };

    let result = pedant_core::lint::analyze(
        &lib_path.to_string_lossy(),
        CUSTOM_HASHER_SOURCE,
        &config,
        Some(&ctx),
    )
    .expect("source should parse");
    let hasher_lines: Vec<usize> = result
        .violations
        .iter()
        .filter(|violation| {
            violation.violation_type == pedant_core::violation::ViolationType::DefaultHasher
        })
        .map(|violation| violation.line)
        .collect();

    assert_eq!(
        hasher_lines,
        vec![14],
        "only the map that names the std hasher"
    );
}

/// A binding whose alias resolves to a `Vec` of `Arc` elements is a `Vec`:
/// its clone is a deep copy, not a refcount bump.
#[test]
fn test_extract_semantic_enrichment_reads_the_outer_type_of_a_binding() {
    let workspace = single_file_workspace(RESOLVED_FORM_SOURCE);
    let root = workspace
        .path()
        .canonicalize()
        .expect("workspace root should canonicalize");
    let ctx = SemanticContext::load(&root).expect("workspace should load");
    let lib_path = root.join("src").join("lib.rs");
    let syntax = syn::parse_file(RESOLVED_FORM_SOURCE).expect("source should parse");

    let mut enriched = ir::extract(&lib_path.to_string_lossy(), &syntax);
    ir::enrich(
        &mut enriched,
        ir::SemanticInput {
            context: &ctx,
            source: RESOLVED_FORM_SOURCE,
        },
    )
    .expect("the workspace should hold the extracted text");

    let held = enriched
        .bindings
        .iter()
        .find(|binding| &*binding.name == "held")
        .expect("names should bind held");
    assert!(
        held.resolved_type
            .as_deref()
            .is_some_and(|text| text.starts_with("Vec<")),
        "held resolves after the `é` on its line: {:?}",
        held.resolved_type
    );
    assert!(
        !held.is_refcounted,
        "a Vec of Arc elements is not refcounted"
    );
}
