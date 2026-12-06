//! Concrete method sets: which receiver evidence a snapshot can complete, and
//! what it says when it cannot.
//!
//! A receiver whose named type is written, named by a composite literal, taken
//! by address, produced by a conversion, or returned by a callable the snapshot
//! holds is statically known. A receiver reached through an expression the
//! model states no type for is not, and says so rather than guessing.
//!
//! What the known receiver then answers is decided by embedding depth. Go
//! widens the search one level at a time and stops at the first level that
//! answers, so a direct member beats a promoted one and a shallow promotion
//! beats a deep one. Two answers at one level are two candidates, because an
//! ambiguous selector is a Go program error rather than a choice.

use crate::resolution::go::fixture::resolve_default;
use crate::resolution::go::resolution_fixtures::METHOD_SETS;
use crate::resolution::go::resolution_method_facts::{
    DECLARED_RESULTS, DECLARED_TYPES, RETAINED_INITIALIZERS,
};
use crate::resolution::go::resolution_views::{member_answers, unit_definitions, unit_references};
use crate::resolution::go::snapshot_views::{
    source_declared_types, source_initializers, source_results,
};
use crate::resolution::go::views::borrowed;

/// The package unit stating every receiver form.
const APP: &str = "x#production#x";

/// The second package, which declares the type one receiver is written from and
/// the method that receiver reaches.
const STORE: &str = "x/store#production#x";

/// Every definition the package states, which is what a method's parent claim
/// is read against: a concrete method is a child of its receiver's named type.
///
/// `Orphan` is the one method with no parent at all. Its receiver names an
/// `Unknown` no source declares, so the type that would hold it is not in the
/// corpus and the row states no holder. Filing it under `app` instead would make
/// the package a method holder — a containment Go declares for nothing — and
/// would disagree with the method set beside it, which records `Orphan` under no
/// type.
const APP_DEFINITIONS: &[&str] = &[
    "x#production#x|Package|app|foreign.go:0|",
    "x#production#x|Function|Foreign|foreign.go:4|app",
    "x#production#x|Function|Fetch|foreign.go:9|app",
    "x#production#x|Function|Crossed|foreign.go:13|app",
    "x#production#x|Method|Platform|plat_linux.go:2|Node",
    "x#production#x|Method|Platform|plat_windows.go:2|Node",
    "x#production#x|Function|Platform|platform.go:2|app",
    "x#production#x|Function|Literal|receivers.go:2|app",
    "x#production#x|Function|Address|receivers.go:7|app",
    "x#production#x|Function|Result|receivers.go:12|app",
    "x#production#x|Function|Converted|receivers.go:17|app",
    "x#production#x|Function|Declared|receivers.go:22|app",
    "x#production#x|Function|Indexed|receivers.go:27|app",
    "x#production#x|Function|Renamed|receivers.go:31|app",
    "x#production#x|Function|Pointed|receivers.go:37|app",
    "x#production#x|Function|Dereferenced|receivers.go:43|app",
    "x#production#x|Function|Addressed|receivers.go:48|app",
    "x#production#x|Function|Promoted|receivers.go:53|app",
    "x#production#x|Function|MissingMember|receivers.go:58|app",
    "x#production#x|Struct|Root|types.go:2|app",
    "x#production#x|Method|Trace|types.go:4|Root",
    "x#production#x|Method|Ping|types.go:8|Root",
    "x#production#x|Struct|Base|types.go:12|app",
    "x#production#x|Field|Root|types.go:13|Base",
    "x#production#x|Method|Ping|types.go:16|Base",
    "x#production#x|Method|Label|types.go:20|Base",
    "x#production#x|Struct|Node|types.go:24|app",
    "x#production#x|Field|Base|types.go:25|Node",
    "x#production#x|Field|Name|types.go:26|Node",
    "x#production#x|Method|Rename|types.go:29|Node",
    "x#production#x|Method|Label|types.go:33|Node",
    "x#production#x|Function|NewNode|types.go:37|app",
    "x#production#x|Struct|Shared|zembed.go:4|app",
    "x#production#x|Method|Promote|zembed.go:6|Shared",
    "x#production#x|Struct|ForeignBase|zembed.go:10|app",
    "x#production#x|Field|Shared|zembed.go:11|ForeignBase",
    "x#production#x|Function|Embedded|zembed.go:14|app",
    "x#production#x|Struct|Boxed|zembed.go:19|app",
    "x#production#x|Field|Base|zembed.go:20|Boxed",
    "x#production#x|Function|Boxing|zembed.go:23|app",
    "x#production#x|Struct|Stringer|zgaps.go:4|app",
    "x#production#x|Method|String|zgaps.go:6|Stringer",
    "x#production#x|Struct|Printed|zgaps.go:10|app",
    "x#production#x|Field|Stringer|zgaps.go:11|Printed",
    "x#production#x|Struct|Unbound|zgaps.go:14|app",
    "x#production#x|Field|Shared|zgaps.go:15|Unbound",
    "x#production#x|Function|Outside|zgaps.go:18|app",
    "x#production#x|Function|Unimported|zgaps.go:23|app",
    "x#production#x|Method|Orphan|zowner.go:2|",
    "x#production#x|Struct|Upper|zpaths.go:2|app",
    "x#production#x|Field|Base|zpaths.go:3|Upper",
    "x#production#x|Struct|Lower|zpaths.go:6|app",
    "x#production#x|Field|Base|zpaths.go:7|Lower",
    "x#production#x|Struct|Diamond|zpaths.go:10|app",
    "x#production#x|Field|Upper|zpaths.go:11|Diamond",
    "x#production#x|Field|Lower|zpaths.go:12|Diamond",
    "x#production#x|Function|Ambiguous|zpaths.go:15|app",
    "x#production#x|Struct|Doubled|zshadow.go:4|app",
    "x#production#x|Field|Shared|zshadow.go:5|Doubled",
    "x#production#x|Function|Twinned|zshadow.go:8|app",
];

/// Every reference the package states, compared whole.
///
/// The method calls are the claim, and the type and field occurrences beside
/// them are what keeps the claim honest: a receiver's type is read from the same
/// corpus the type rows name, so a gained, lost, or re-certified type reference
/// is a change to the evidence the method answers stand on.
///
/// Four rows carry the pointer-or-value rule. `Renamed` calls `Rename` — a
/// pointer-form method — on a value-typed receiver, `Pointed` calls it through a
/// pointer, `Result` reaches value-form `Label` through a pointer, and `Address`
/// reaches promoted value-form `Ping` through one. A resolver that matched a
/// receiver's pointer form against its method's would answer `MissingDefinition`
/// for the crossing rows.
///
/// `Dereferenced` and `Addressed` write the receiver the parentheses Go requires
/// around a dereference or an address before a selector, so the receiver text
/// itself carries `*` and `&` rather than only the binding beneath it.
///
/// `Foreign` carries the cross-package rule. Its receiver is declared
/// `store.Node`, and both packages declare a `Node` holding a `Label`, so the
/// package the receiver's type names decides which `Label` the call reaches. The
/// row names `x/store#production#x::Label`; a resolver that read the type name
/// without its qualifier would name `x#production#x::Label` here and stay green
/// everywhere else.
///
/// `Crossed` carries the same rule over a *result*. `Fetch` returns
/// `store.Node`, and a declared result names its package through the imports of
/// the file that declared it rather than the file asking, so this tier states no
/// receiver type and `foreign.go:15` keeps the unsupported-syntax gap. That gap
/// is the honest answer, and it is the row that moves: a resolver reading the
/// result's name without its qualifier finds `app`'s own `Node` and publishes a
/// resolved edge into the wrong package.
///
/// The gap is `UnsupportedSyntax` rather than `DynamicDispatch` at every such
/// row — `foreign.go:15`, `receivers.go:28`, and `zgaps.go:15`. Nothing is
/// chosen at run time there: `Fetch()`'s result is one function's one declared
/// type, `all[0]` indexes a slice of one named type, and `zgaps.go:15` is a
/// *type* reference, which no dispatch can reach. Each is a receiver form this
/// tier does not read, and a consumer counting dynamic-dispatch sites over Go
/// would otherwise count every one of them.
///
/// The last four call rows are the embedding this tier admits and the three it
/// refuses, each written beside a local decoy. `zembed.go:25` reaches `Ping`
/// through `*Base`, so a pointer embedding promotes exactly as a value one
/// does. `zgaps.go:20` calls `String` on a type embedding `fmt.Stringer`,
/// `zgaps.go:25` calls `Promote` on one embedding `store.Shared` in a file no
/// import binds `store` in, and `zshadow.go:10` calls it on one embedding a
/// bare `Shared` two packages answer. All three state `MissingDefinition`: the
/// corpus cannot name a member promoted from a type it does not hold, and the
/// same-named local `Stringer` and `Shared` are what a resolver reaching for an
/// answer would publish instead.
///
/// The embedded type sites beside them carry the same claim one step earlier.
/// `zgaps.go:11` stays external rather than binding the local `Stringer`,
/// `zgaps.go:15` keeps the unsupported-syntax gap an unbound qualifier leaves at
/// every other site, and `zshadow.go:5` names both packages' `Shared` rather
/// than choosing.
///
/// `zowner.go` states the receiver the corpus does not hold. `Unknown` is
/// missing and `Orphan`'s definition states no holder, so the pair of rows is
/// what a consumer reads instead of an owner the resolver invented.
///
/// `zpaths.go:17` closes the table with the selector depth alone cannot decide.
/// `Upper` and `Lower` each embed `Base`, and `Diamond` embeds both, so
/// `d.Ping()` reaches one `Ping` through two embedding paths at one depth. Go
/// counts paths rather than types, so the selector is ambiguous and the row
/// stays possible with that gap. A resolver keying its widened level by the type
/// reached collapses the two paths, resolves the call, and publishes a static
/// target for a program `go build` rejects — and every other row here stays
/// green while it does.
const APP_REFERENCES: &[&str] = &[
    "x#production#x|Import|x/store|foreign.go:2|resolved|x/store#production#x::store|",
    "x#production#x|Type|string|foreign.go:4|-||ExternalDefinition",
    "x#production#x|Type|Node|foreign.go:5|resolved|x/store#production#x::Node|",
    "x#production#x|Call|Label|foreign.go:6|resolved|x/store#production#x::Label|",
    "x#production#x|Type|Node|foreign.go:9|resolved|x/store#production#x::Node|",
    "x#production#x|Type|Node|foreign.go:10|resolved|x/store#production#x::Node|",
    "x#production#x|Type|string|foreign.go:13|-||ExternalDefinition",
    "x#production#x|Call|Fetch|foreign.go:14|resolved|x#production#x::Fetch|",
    "x#production#x|Call|Label|foreign.go:15|-||UnsupportedSyntax",
    "x#production#x|Type|Node|plat_linux.go:2|possible|x#production#x::Node|ConditionalCompilation",
    "x#production#x|Type|string|plat_linux.go:2|-||ExternalDefinition,ConditionalCompilation",
    "x#production#x|Type|Node|plat_windows.go:2|possible|x#production#x::Node|ConditionalCompilation",
    "x#production#x|Type|string|plat_windows.go:2|-||ExternalDefinition,ConditionalCompilation",
    "x#production#x|Type|string|platform.go:2|-||ExternalDefinition",
    "x#production#x|Call|NewNode|platform.go:3|resolved|x#production#x::NewNode|",
    "x#production#x|Call|Platform|platform.go:4|possible|x#production#x::Platform,x#production#x::Platform|ConditionalCompilation,Ambiguous",
    "x#production#x|Type|string|receivers.go:2|-||ExternalDefinition",
    "x#production#x|Type|Node|receivers.go:3|resolved|x#production#x::Node|",
    "x#production#x|Call|Label|receivers.go:4|resolved|x#production#x::Label|",
    "x#production#x|Type|string|receivers.go:7|-||ExternalDefinition",
    "x#production#x|Type|Node|receivers.go:8|resolved|x#production#x::Node|",
    "x#production#x|Call|Ping|receivers.go:9|resolved|x#production#x::Ping|",
    "x#production#x|Type|string|receivers.go:12|-||ExternalDefinition",
    "x#production#x|Call|NewNode|receivers.go:13|resolved|x#production#x::NewNode|",
    "x#production#x|Call|Label|receivers.go:14|resolved|x#production#x::Label|",
    "x#production#x|Type|Node|receivers.go:17|resolved|x#production#x::Node|",
    "x#production#x|Type|string|receivers.go:17|-||ExternalDefinition",
    "x#production#x|Type|Node|receivers.go:18|resolved|x#production#x::Node|",
    "x#production#x|Call|Label|receivers.go:19|resolved|x#production#x::Label|",
    "x#production#x|Type|string|receivers.go:22|-||ExternalDefinition",
    "x#production#x|Type|Node|receivers.go:23|resolved|x#production#x::Node|",
    "x#production#x|Call|Label|receivers.go:24|resolved|x#production#x::Label|",
    "x#production#x|Type|Node|receivers.go:27|resolved|x#production#x::Node|",
    "x#production#x|Type|string|receivers.go:27|-||ExternalDefinition",
    "x#production#x|Call|Label|receivers.go:28|-||UnsupportedSyntax",
    "x#production#x|Type|string|receivers.go:31|-||ExternalDefinition",
    "x#production#x|Type|Node|receivers.go:32|resolved|x#production#x::Node|",
    "x#production#x|Call|Rename|receivers.go:33|resolved|x#production#x::Rename|",
    "x#production#x|Call|Label|receivers.go:34|resolved|x#production#x::Label|",
    "x#production#x|Type|string|receivers.go:37|-||ExternalDefinition",
    "x#production#x|Call|NewNode|receivers.go:38|resolved|x#production#x::NewNode|",
    "x#production#x|Call|Rename|receivers.go:39|resolved|x#production#x::Rename|",
    "x#production#x|Call|Label|receivers.go:40|resolved|x#production#x::Label|",
    "x#production#x|Type|string|receivers.go:43|-||ExternalDefinition",
    "x#production#x|Call|NewNode|receivers.go:44|resolved|x#production#x::NewNode|",
    "x#production#x|Call|Label|receivers.go:45|resolved|x#production#x::Label|",
    "x#production#x|Type|string|receivers.go:48|-||ExternalDefinition",
    "x#production#x|Type|Node|receivers.go:49|resolved|x#production#x::Node|",
    "x#production#x|Call|Ping|receivers.go:50|resolved|x#production#x::Ping|",
    "x#production#x|Type|string|receivers.go:53|-||ExternalDefinition",
    "x#production#x|Type|Node|receivers.go:54|resolved|x#production#x::Node|",
    "x#production#x|Call|Trace|receivers.go:55|resolved|x#production#x::Trace|",
    "x#production#x|Type|string|receivers.go:58|-||ExternalDefinition",
    "x#production#x|Type|Node|receivers.go:59|resolved|x#production#x::Node|",
    "x#production#x|Call|Absent|receivers.go:60|-||MissingDefinition",
    "x#production#x|Type|Root|types.go:4|resolved|x#production#x::Root|",
    "x#production#x|Type|string|types.go:4|-||ExternalDefinition",
    "x#production#x|Type|Root|types.go:8|resolved|x#production#x::Root|",
    "x#production#x|Type|string|types.go:8|-||ExternalDefinition",
    "x#production#x|Type|Root|types.go:13|resolved|x#production#x::Root|",
    "x#production#x|Type|Base|types.go:16|resolved|x#production#x::Base|",
    "x#production#x|Type|string|types.go:16|-||ExternalDefinition",
    "x#production#x|Type|Base|types.go:20|resolved|x#production#x::Base|",
    "x#production#x|Type|string|types.go:20|-||ExternalDefinition",
    "x#production#x|Type|Base|types.go:25|resolved|x#production#x::Base|",
    "x#production#x|Type|string|types.go:26|-||ExternalDefinition",
    "x#production#x|Type|Node|types.go:29|resolved|x#production#x::Node|",
    "x#production#x|Type|string|types.go:29|-||ExternalDefinition",
    "x#production#x|Value|Name|types.go:30|resolved|x#production#x::Name|",
    "x#production#x|Type|Node|types.go:33|resolved|x#production#x::Node|",
    "x#production#x|Type|string|types.go:33|-||ExternalDefinition",
    "x#production#x|Value|Name|types.go:34|resolved|x#production#x::Name|",
    "x#production#x|Type|Node|types.go:37|resolved|x#production#x::Node|",
    "x#production#x|Type|Node|types.go:38|resolved|x#production#x::Node|",
    "x#production#x|Import|x/store|zembed.go:2|resolved|x/store#production#x::store|",
    "x#production#x|Type|Shared|zembed.go:6|resolved|x#production#x::Shared|",
    "x#production#x|Type|string|zembed.go:6|-||ExternalDefinition",
    "x#production#x|Type|Shared|zembed.go:11|resolved|x/store#production#x::Shared|",
    "x#production#x|Type|string|zembed.go:14|-||ExternalDefinition",
    "x#production#x|Type|ForeignBase|zembed.go:15|resolved|x#production#x::ForeignBase|",
    "x#production#x|Call|Promote|zembed.go:16|resolved|x/store#production#x::Promote|",
    "x#production#x|Type|Base|zembed.go:20|resolved|x#production#x::Base|",
    "x#production#x|Type|string|zembed.go:23|-||ExternalDefinition",
    "x#production#x|Type|Boxed|zembed.go:24|resolved|x#production#x::Boxed|",
    "x#production#x|Call|Ping|zembed.go:25|resolved|x#production#x::Ping|",
    "x#production#x|Import|fmt|zgaps.go:2|-||ExternalDefinition",
    "x#production#x|Type|Stringer|zgaps.go:6|resolved|x#production#x::Stringer|",
    "x#production#x|Type|string|zgaps.go:6|-||ExternalDefinition",
    "x#production#x|Type|Stringer|zgaps.go:11|-||ExternalDefinition",
    "x#production#x|Type|Shared|zgaps.go:15|-||UnsupportedSyntax",
    "x#production#x|Type|string|zgaps.go:18|-||ExternalDefinition",
    "x#production#x|Type|Printed|zgaps.go:19|resolved|x#production#x::Printed|",
    "x#production#x|Call|String|zgaps.go:20|-||MissingDefinition",
    "x#production#x|Type|string|zgaps.go:23|-||ExternalDefinition",
    "x#production#x|Type|Unbound|zgaps.go:24|resolved|x#production#x::Unbound|",
    "x#production#x|Call|Promote|zgaps.go:25|-||MissingDefinition",
    "x#production#x|Type|Unknown|zowner.go:2|-||MissingDefinition",
    "x#production#x|Type|string|zowner.go:2|-||ExternalDefinition",
    "x#production#x|Type|Base|zpaths.go:3|resolved|x#production#x::Base|",
    "x#production#x|Type|Base|zpaths.go:7|resolved|x#production#x::Base|",
    "x#production#x|Type|Upper|zpaths.go:11|resolved|x#production#x::Upper|",
    "x#production#x|Type|Lower|zpaths.go:12|resolved|x#production#x::Lower|",
    "x#production#x|Type|string|zpaths.go:15|-||ExternalDefinition",
    "x#production#x|Type|Diamond|zpaths.go:16|resolved|x#production#x::Diamond|",
    "x#production#x|Call|Ping|zpaths.go:17|possible|x#production#x::Ping|Ambiguous",
    "x#production#x|Import|x/store|zshadow.go:2|resolved|x/store#production#x::store|",
    "x#production#x|Type|Shared|zshadow.go:5|possible|x#production#x::Shared,x/store#production#x::Shared|Ambiguous",
    "x#production#x|Type|string|zshadow.go:8|-||ExternalDefinition",
    "x#production#x|Type|Doubled|zshadow.go:9|resolved|x#production#x::Doubled|",
    "x#production#x|Call|Promote|zshadow.go:10|-||MissingDefinition",
];

/// Every definition the second package states, which is what the crossing call
/// resolves into.
const STORE_DEFINITIONS: &[&str] = &[
    "x/store#production#x|Package|store|store/store.go:0|",
    "x/store#production#x|Struct|Node|store/store.go:2|store",
    "x/store#production#x|Method|Label|store/store.go:4|Node",
    "x/store#production#x|Struct|Shared|store/store.go:8|store",
    "x/store#production#x|Method|Promote|store/store.go:10|Shared",
];

/// Every reference the second package states, compared whole.
///
/// The package declares its `Label` and calls none, so a resolved `Label` this
/// unit does not state is one the crossing row in `app` reached rather than one
/// `store` reached for itself.
const STORE_REFERENCES: &[&str] = &[
    "x/store#production#x|Type|Node|store/store.go:4|resolved|x/store#production#x::Node|",
    "x/store#production#x|Type|string|store/store.go:4|-||ExternalDefinition",
    "x/store#production#x|Type|Shared|store/store.go:10|resolved|x/store#production#x::Shared|",
    "x/store#production#x|Type|string|store/store.go:10|-||ExternalDefinition",
];

/// The names the embedding chain answers, at one depth or several.
const PROMOTED_NAMES: &[&str] = &["Label", "Ping", "Promote", "String", "Trace"];

/// Which declaration each of those names reached, by the site it is written at.
///
/// Every other table labels a candidate `<unit>::<name>`, which is the same text
/// for `Node`'s `Label` and `Base`'s. Depth is the whole claim here, so these
/// rows name the line instead. `Node` declares `Label` at `types.go:33` and
/// `Base` promotes one from `types.go:20`, so depth 0 wins; `Base` declares
/// `Ping` at `types.go:16` and `Root` promotes one from `types.go:8`, so depth 1
/// wins over depth 2; `Trace` is declared only on `Root`, so reaching it at all
/// is reaching depth 2.
///
/// A resolver that gathered every depth into one candidate set would answer two
/// sites for `Label` and two for `Ping`, and one that widened past the first
/// answering level would answer `types.go:20` and `types.go:8`. Both stay green
/// in every other table.
///
/// The last rows are what the embedding boundary decides. `zembed.go:25`
/// reaches `types.go:16` through `*Base`, so the star the source wrote changes
/// no identity and no depth. The three empty rows are the embeddings this tier
/// cannot admit — external, unbound, and ambiguous — and each names a site the
/// same corpus holds: `zgaps.go:6` declares a local `String`, and `zembed.go:6`
/// a local `Promote`. A resolver that answered from the embedding package
/// rather than the embedded one would fill all three.
///
/// `zpaths.go:17` reaches `types.go:16` too, and the site alone cannot tell it
/// apart from `zembed.go:25`: both name one declaration at one depth. What
/// separates them is the certainty in `APP_REFERENCES` — the diamond's row is
/// possible with an `Ambiguous` gap, and the pointer embedding's is resolved.
const PROMOTION_DEPTHS: &[&str] = &[
    "Call|Label|foreign.go:6|store/store.go:4",
    "Call|Label|foreign.go:15|",
    "Call|Label|receivers.go:4|types.go:33",
    "Call|Ping|receivers.go:9|types.go:16",
    "Call|Label|receivers.go:14|types.go:33",
    "Call|Label|receivers.go:19|types.go:33",
    "Call|Label|receivers.go:24|types.go:33",
    "Call|Label|receivers.go:28|",
    "Call|Label|receivers.go:34|types.go:33",
    "Call|Label|receivers.go:40|types.go:33",
    "Call|Label|receivers.go:45|types.go:33",
    "Call|Ping|receivers.go:50|types.go:16",
    "Call|Trace|receivers.go:55|types.go:4",
    "Call|Promote|zembed.go:16|store/store.go:10",
    "Call|Ping|zembed.go:25|types.go:16",
    "Call|String|zgaps.go:20|",
    "Call|Promote|zgaps.go:25|",
    "Call|Ping|zpaths.go:17|types.go:16",
    "Call|Promote|zshadow.go:10|",
];

/// 7.T1 (Invariant 16): a unique method on a statically known concrete
/// receiver resolves according to its pointer or value method set, a promoted
/// method resolves at the shallowest depth that answers it, a receiver whose
/// declared type names another package resolves in that package, and incomplete
/// or ambiguous receiver evidence stays explicit.
#[test]
fn go_concrete_method_sets_resolve_unique_and_promoted_receivers() {
    let (tree, snapshot, resolution) = resolve_default(METHOD_SETS);

    assert_eq!(
        &*borrowed(&source_declared_types(&snapshot)),
        DECLARED_TYPES,
        "the snapshot retains the type each binding writes, with the package that type names"
    );
    assert_eq!(
        &*borrowed(&source_initializers(&snapshot)),
        RETAINED_INITIALIZERS,
        "the snapshot retains the initializer each receiver's type is inferred from"
    );
    assert_eq!(
        &*borrowed(&source_results(&snapshot)),
        DECLARED_RESULTS,
        "the snapshot retains the result each callable declares, in the form its source writes"
    );
    assert_eq!(
        &*borrowed(&unit_definitions(&resolution, APP)),
        APP_DEFINITIONS,
        "every concrete method is a child of its receiver's named type"
    );
    assert_eq!(
        &*borrowed(&unit_references(&resolution, APP)),
        APP_REFERENCES,
        "each receiver form states exactly the evidence its source gives it"
    );
    assert_eq!(
        &*borrowed(&member_answers(&resolution, APP, PROMOTED_NAMES)),
        PROMOTION_DEPTHS,
        "a promoted member resolves at the shallowest embedding depth that answers it"
    );
    assert_eq!(
        &*borrowed(&unit_definitions(&resolution, STORE)),
        STORE_DEFINITIONS,
        "the second package declares the type and the method the crossing receiver reaches"
    );
    assert_eq!(
        &*borrowed(&unit_references(&resolution, STORE)),
        STORE_REFERENCES,
        "the second package states only its own occurrences"
    );

    drop(resolution);
    drop(snapshot);
    drop(tree);
}
