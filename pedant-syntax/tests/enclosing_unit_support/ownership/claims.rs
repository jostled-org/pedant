//! Who in this crate may build a parser, and what a bound session may do.
//!
//! It reads the crate's own tracked source rather than its behavior, because
//! "this analysis parsed the source once" is a claim about ownership: a second
//! parse can produce identical output and still be a second parse.
//!
//! The claims live here and the subjects they are asked of live beside them,
//! one sibling each: the discovered module closure, the `mod` resolution that
//! finds it, and the single walk that answers what a parsed source names.

use super::closure::{Member, crate_path, discover_closure, member, parse_rust_file};
use super::scan::{SourceScan, method_owner, owner};

/// Every production source `lib.rs` owns, written out rather than derived.
///
/// [`discover_closure`] finds the same set independently by resolving `mod`
/// declarations, and the two must agree, so a new or moved module fails here
/// instead of arriving unscanned.
const MODULE_INVENTORY: &[&str] = &[
    "backend.rs",
    "classify.rs",
    "extract/dispatch.rs",
    "extract/index.rs",
    "extract/mod.rs",
    "extract/rust.rs",
    "extract/select.rs",
    "extract/ts.rs",
    "go/binding.rs",
    "go/condition.rs",
    "go/context.rs",
    "go/declaration.rs",
    "go/error.rs",
    "go/facts.rs",
    "go/frame.rs",
    "go/import.rs",
    "go/inventory.rs",
    "go/limits.rs",
    "go/mod.rs",
    "go/reference.rs",
    "go/retention.rs",
    "go/scope.rs",
    "go/signature.rs",
    "go/span.rs",
    "go/walk.rs",
    "go/written_type.rs",
    "language.rs",
    "lib.rs",
    "local/calls.rs",
    "local/collect.rs",
    "local/facts.rs",
    "local/imports.rs",
    "local/mod.rs",
    "location.rs",
    "span.rs",
    "structure/bound.rs",
    "structure/builder.rs",
    "structure/compiled.rs",
    "structure/dispatch.rs",
    "structure/error.rs",
    "structure/fact.rs",
    "structure/go.rs",
    "structure/inventory.rs",
    "structure/items.rs",
    "structure/kotlin.rs",
    "structure/limits.rs",
    "structure/mod.rs",
    "structure/recognize.rs",
    "structure/rust.rs",
    "structure/ts.rs",
    "svelte/depth.rs",
    "svelte/error.rs",
    "svelte/extract.rs",
    "svelte/lexer.rs",
    "svelte/mod.rs",
    "svelte/model.rs",
    "svelte/position.rs",
    "svelte/split.rs",
    "svelte/view.rs",
    "tree_sitter/mod.rs",
    "tree_sitter/parser.rs",
    "tree_sitter/session.rs",
    "tree_sitter/traversal.rs",
    "unit.rs",
];

/// The sole parser owner.
const PARSER_MODULE: &str = "tree_sitter/parser.rs";

/// The sole session owner.
const SESSION_MODULE: &str = "tree_sitter/session.rs";

/// The tree-sitter parser type. Only [`PARSER_MODULE`] may name it.
const PARSER_TYPE: &str = "Parser";

/// The shared declaration recognizer a session delegates to.
const RECOGNIZER: &str = "offer_declarations";

/// The module holding the shared declaration recognizer.
const RECOGNIZER_MODULE: &str = "extract/ts.rs";

/// Go grammar node kinds only the fact inventory may write down.
///
/// Each is a kind the shared recognizer never names for another language, so a
/// module outside `go/` quoting one is a second Go grammar mapping — exactly
/// what one fact authority exists to prevent. `type_spec` is the regression
/// this list was written for: the recognizer used to classify it itself.
const GO_GRAMMAR: &[&str] = &[
    "package_clause",
    "import_spec",
    "selector_expression",
    "method_declaration",
    "type_spec",
    "field_declaration",
    "method_elem",
];

/// The shared checked source index, reached through the one selector route
/// that resolves a whole batch of locations against a single index.
const SELECTOR_ROUTE: &str = "UnitSelector::over";

/// The session method that answers every declaration question at once.
const ANCHOR_METHOD: &str = "enclosing_unit_anchors";

/// The single-location form, which must delegate rather than select again.
const SINGLE_ANCHOR_METHOD: &str = "enclosing_unit_anchor";

/// The two parse entry points a session must not call.
const PARSE_ROUTES: &[&str] = &["parse", "parse_bound"];

/// Ways a body could invent a tree instead of reporting absence.
const FALLBACK_ROUTES: &[&str] = &[
    "unwrap",
    "unwrap_or",
    "unwrap_or_else",
    "unwrap_or_default",
    "expect",
    "default",
];

/// 4.T2 (Invariants 9 and 17): the production module universe is exactly the
/// hand-written inventory, one module constructs the parser, and the session
/// owner parses nothing and delegates to the shared recognizer and index.
#[test]
fn parsed_syntax_attribution_owner_inventory_is_exact() {
    let discovered = discover_closure();
    assert!(
        !discovered.is_empty(),
        "the production module universe must not be empty"
    );
    let relative: Box<[&str]> = discovered.iter().map(|member| &*member.label).collect();
    assert_eq!(
        &*relative, MODULE_INVENTORY,
        "the discovered module universe must equal the hand-written inventory"
    );

    assert_parser_is_owned_once(&discovered);
    assert_session_parses_nothing(&discovered);
    assert_session_delegates_once(&discovered);
    assert_go_grammar_is_owned_by_the_fact_inventory(&discovered);
}

/// The Go grammar is written down inside the fact inventory and nowhere else.
///
/// The recognizer is named on its own as well as filtered out of the closure,
/// because it is the module that used to hold a Go matcher: a claim that only
/// says "some module outside `go/`" would still pass if the matcher came back
/// to the one place it was removed from.
fn assert_go_grammar_is_owned_by_the_fact_inventory(closure: &[Member]) {
    for kind in GO_GRAMMAR {
        let naming: Box<[&str]> = closure
            .iter()
            .filter(|member| member.scan.quotes(kind))
            .filter(|member| {
                !matches!(
                    (member.label.as_ref(), *kind),
                    (
                        "structure/compiled.rs" | "local/collect.rs",
                        "method_declaration" | "field_declaration"
                    )
                )
            })
            .map(|member| member.label.as_ref())
            .collect();
        // `all` holds over nothing, so a kind no production module writes down
        // at all passes the ownership claim below in silence — which is the
        // shape of the `type_spec` regression this list was written for, one
        // step further along.
        assert!(
            !naming.is_empty(),
            "some production module must name `{kind}`, and none does"
        );
        assert!(
            naming.iter().all(|label| label.starts_with("go/")),
            "only the Go fact inventory may name `{kind}`, but {naming:?} do"
        );
    }

    let recognizer = member(closure, RECOGNIZER_MODULE);
    let quoted: Box<[&&str]> = GO_GRAMMAR
        .iter()
        .filter(|kind| recognizer.scan.quotes(kind))
        .collect();
    assert!(
        quoted.is_empty(),
        "{RECOGNIZER_MODULE} must recognize no Go declaration, but names {quoted:?}"
    );
}

/// One module builds parsers, and it builds exactly one.
fn assert_parser_is_owned_once(closure: &[Member]) {
    let naming: Box<[&str]> = closure
        .iter()
        .filter(|member| member.scan.names(PARSER_TYPE))
        .map(|member| member.label.as_ref())
        .collect();
    assert_eq!(
        &*naming,
        &[PARSER_MODULE],
        "only {PARSER_MODULE} may name `{PARSER_TYPE}`"
    );
    assert_eq!(
        member(closure, PARSER_MODULE)
            .scan
            .constructions(PARSER_TYPE),
        1,
        "{PARSER_MODULE} must hold exactly one `{PARSER_TYPE}::new` call"
    );
}

/// The session owner constructs no parser and reaches no parse entry point.
///
/// A free call and a method call are both reaches: `self.inner.parse(...)`
/// lands in `method_calls` and would otherwise pass a free-call count alone.
fn assert_session_parses_nothing(closure: &[Member]) {
    let session = member(closure, SESSION_MODULE);
    assert_eq!(
        session.scan.constructions(PARSER_TYPE),
        0,
        "{SESSION_MODULE} must construct no parser"
    );
    for route in PARSE_ROUTES {
        assert_eq!(
            session.scan.reaches(route),
            0,
            "{SESSION_MODULE} must not reach `{route}`"
        );
    }
}

/// The batch answer runs the shared recognizer and the shared index once, and
/// the single-location answer asks that batch rather than selecting again.
fn assert_session_delegates_once(closure: &[Member]) {
    let file = &member(closure, SESSION_MODULE).file;
    let batch = method_owner(file, ANCHOR_METHOD, SESSION_MODULE);
    let scan = SourceScan::of_block(&batch.block);

    assert_eq!(
        scan.calls(RECOGNIZER),
        1,
        "`{ANCHOR_METHOD}` must offer declarations through `{RECOGNIZER}` exactly once"
    );
    assert_eq!(
        scan.associated_calls(SELECTOR_ROUTE),
        1,
        "`{ANCHOR_METHOD}` must resolve every location through one `{SELECTOR_ROUTE}`"
    );
    assert!(
        scan.reads("tree"),
        "`{ANCHOR_METHOD}` must answer from the bound tree"
    );
    assert!(
        scan.reads("source"),
        "`{ANCHOR_METHOD}` must index the bound source"
    );

    let single = method_owner(file, SINGLE_ANCHOR_METHOD, SESSION_MODULE);
    let single_scan = SourceScan::of_block(&single.block);
    assert_eq!(
        single_scan.method_calls(ANCHOR_METHOD),
        1,
        "`{SINGLE_ANCHOR_METHOD}` must answer through `{ANCHOR_METHOD}` exactly once"
    );
    assert_eq!(
        single_scan.calls(RECOGNIZER),
        0,
        "`{SINGLE_ANCHOR_METHOD}` must recognize no declaration of its own"
    );
    assert_eq!(
        single_scan.associated_calls(SELECTOR_ROUTE),
        0,
        "`{SINGLE_ANCHOR_METHOD}` must resolve no location of its own"
    );
}

/// 4.T7 (Invariant 10): `parse_bound` reports `Parser::parse` absence as `None`
/// and synthesizes no fallback tree.
///
/// A behavioral claim is not available here: production configures no
/// cancellation flag, timeout, or invalid included range, so nothing can force
/// `Parser::parse` to answer `None` deterministically. The ownership boundary
/// is where the propagation is decided, so it is proven where it is written.
#[test]
fn parse_bound_propagates_parser_failure_as_absence() {
    let parser_source = crate_path("src").join(PARSER_MODULE);
    let file = parse_rust_file(&parser_source);

    let bound = owner(&file, "parse_bound", PARSER_MODULE);
    let bound_scan = SourceScan::of_block(&bound.block);
    assert_eq!(
        bound_scan.calls("parse"),
        1,
        "`parse_bound` must take the one parse route exactly once"
    );
    assert_eq!(
        bound_scan.try_expressions, 1,
        "`parse_bound` must propagate that route's absence with `?`"
    );
    assert_no_fallback(&bound_scan, "parse_bound");

    let parse = owner(&file, "parse", PARSER_MODULE);
    let parse_scan = SourceScan::of_block(&parse.block);
    assert_eq!(
        parse_scan.calls("parse_with"),
        1,
        "`parse` must take the one parser route exactly once"
    );
    assert_eq!(
        parse_scan.try_expressions, 1,
        "`parse` must propagate a missing grammar with `?`"
    );
    assert_no_fallback(&parse_scan, "parse");

    // The Svelte component parse and the language parse share one route, so
    // the propagation is proven once, where the parser runs.
    let parse_with = owner(&file, "parse_with", PARSER_MODULE);
    let route_scan = SourceScan::of_block(&parse_with.block);
    assert_eq!(
        route_scan.method_calls("parse"),
        1,
        "`parse_with` must call `Parser::parse` exactly once"
    );
    assert_no_fallback(&route_scan, "parse_with");
}

/// No body on the absence path may invent a value in place of `None`.
fn assert_no_fallback(scan: &SourceScan, label: &str) {
    for route in FALLBACK_ROUTES {
        assert_eq!(
            scan.reaches(route),
            0,
            "`{label}` must not reach for `{route}` in place of absence"
        );
    }
}
