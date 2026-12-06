//! What a call denotes, and the call shapes that denote no static target.
//!
//! A direct call and a package-qualified call resolve when the snapshot holds
//! their target, whether they are written at the top of a function body or
//! inside a function literal nested in one. A call whose callee names a type
//! converts rather than calls, and a call through a value held by a parameter, a
//! local, or a captured local is chosen at run time, so none of them states a
//! resolved call target.

use crate::resolution::go::fixture::resolve_default;
use crate::resolution::go::resolution_fixtures::CALL_SHAPES;
use crate::resolution::go::resolution_views::{unit_definitions, unit_references};
use crate::resolution::go::views::borrowed;

/// The package unit stating every call shape.
const APP: &str = "x#production#x";

/// Every definition in the calling package, compared whole so each Go
/// declaration kind is mapped rather than merely admitted by wrapper
/// validation.
const APP_DEFINITIONS: &[&str] = &[
    "x#production#x|Package|app|calls.go:0|",
    "x#production#x|DefinedType|Label|calls.go:7|app",
    "x#production#x|Function|Local|calls.go:9|app",
    "x#production#x|Function|Direct|calls.go:13|app",
    "x#production#x|Function|Qualified|calls.go:17|app",
    "x#production#x|Function|External|calls.go:21|app",
    "x#production#x|Function|Convert|calls.go:25|app",
    "x#production#x|Function|Indirect|calls.go:29|app",
    "x#production#x|Function|Held|calls.go:33|app",
    "x#production#x|Function|Missing|calls.go:38|app",
    "x#production#x|Function|MissingQualified|calls.go:42|app",
    "x#production#x|Function|Universe|calls.go:46|app",
    "x#production#x|Function|Literal|calls.go:50|app",
    "x#production#x|Function|Captured|calls.go:57|app",
    "x#production#x|DefinedType|Code|kinds.go:2|app",
    "x#production#x|TypeAlias|CodeAlias|kinds.go:4|app",
    "x#production#x|Constant|DefaultCode|kinds.go:6|app",
    "x#production#x|Variable|CurrentCode|kinds.go:8|app",
    "x#production#x|Function|ConvertAlias|kinds.go:10|app",
];

/// Every reference the calling package states.
const APP_REFERENCES: &[&str] = &[
    "x#production#x|Import|fmt|calls.go:3|-||ExternalDefinition",
    "x#production#x|Import|x/util|calls.go:4|resolved|x/util#production#x::util|",
    "x#production#x|Type|string|calls.go:7|-||ExternalDefinition",
    "x#production#x|Type|string|calls.go:9|-||ExternalDefinition",
    "x#production#x|Type|string|calls.go:13|-||ExternalDefinition",
    "x#production#x|Call|Local|calls.go:14|resolved|x#production#x::Local|",
    "x#production#x|Type|string|calls.go:17|-||ExternalDefinition",
    "x#production#x|Call|Name|calls.go:18|resolved|x/util#production#x::Name|",
    "x#production#x|Type|string|calls.go:21|-||ExternalDefinition",
    "x#production#x|Call|Sprint|calls.go:22|-||ExternalDefinition",
    "x#production#x|Type|string|calls.go:25|-||ExternalDefinition",
    "x#production#x|Type|Label|calls.go:25|resolved|x#production#x::Label|",
    "x#production#x|Type|Label|calls.go:26|resolved|x#production#x::Label|",
    "x#production#x|Type|string|calls.go:29|-||ExternalDefinition",
    "x#production#x|Type|string|calls.go:29|-||ExternalDefinition",
    "x#production#x|Call|fn|calls.go:30|-||DynamicDispatch",
    "x#production#x|Type|string|calls.go:33|-||ExternalDefinition",
    "x#production#x|Value|Local|calls.go:34|resolved|x#production#x::Local|",
    "x#production#x|Call|fn|calls.go:35|-||DynamicDispatch",
    "x#production#x|Type|string|calls.go:38|-||ExternalDefinition",
    "x#production#x|Call|DoesNotExist|calls.go:39|-||MissingDefinition",
    "x#production#x|Type|string|calls.go:42|-||ExternalDefinition",
    "x#production#x|Call|Nope|calls.go:43|-||MissingDefinition",
    "x#production#x|Type|string|calls.go:46|-||ExternalDefinition",
    "x#production#x|Type|int|calls.go:46|-||ExternalDefinition",
    "x#production#x|Type|error|calls.go:46|-||ExternalDefinition",
    "x#production#x|Call|len|calls.go:47|-||ExternalDefinition",
    "x#production#x|Call|append|calls.go:47|-||ExternalDefinition",
    "x#production#x|Type|string|calls.go:50|-||ExternalDefinition",
    "x#production#x|Type|string|calls.go:51|-||ExternalDefinition",
    "x#production#x|Call|Local|calls.go:52|resolved|x#production#x::Local|",
    "x#production#x|Call|inner|calls.go:54|-||DynamicDispatch",
    "x#production#x|Type|string|calls.go:57|-||ExternalDefinition",
    "x#production#x|Value|Local|calls.go:58|resolved|x#production#x::Local|",
    "x#production#x|Type|string|calls.go:59|-||ExternalDefinition",
    "x#production#x|Call|fn|calls.go:60|-||DynamicDispatch",
    "x#production#x|Call|inner|calls.go:62|-||DynamicDispatch",
    "x#production#x|Type|int|kinds.go:2|-||ExternalDefinition",
    "x#production#x|Type|Code|kinds.go:4|resolved|x#production#x::Code|",
    "x#production#x|Type|Code|kinds.go:6|resolved|x#production#x::Code|",
    "x#production#x|Type|Code|kinds.go:8|resolved|x#production#x::Code|",
    "x#production#x|Type|Code|kinds.go:10|resolved|x#production#x::Code|",
    "x#production#x|Type|CodeAlias|kinds.go:10|resolved|x#production#x::CodeAlias|",
    "x#production#x|Type|CodeAlias|kinds.go:11|resolved|x#production#x::CodeAlias|",
];

/// Every name this corpus mentions and no unit in it declares: the imported
/// package and the member read through it, and the three predeclared names the
/// universe answers. A report definition under any of them is a fabricated node,
/// wherever it was filed.
const UNDECLARED: &[&str] = &["fmt", "Sprint", "len", "append", "error"];

/// 6.T1 (Invariant 14): a direct and a package-qualified target in the snapshot
/// resolve, and an external target keeps its gap with no fabricated node.
#[test]
fn go_function_calls_resolve_only_in_snapshot_targets() {
    let (tree, snapshot, resolution) = resolve_default(CALL_SHAPES);

    assert_eq!(
        &*borrowed(&unit_definitions(&resolution, APP)),
        APP_DEFINITIONS,
        "every written Go declaration kind is mapped exactly"
    );
    assert_eq!(
        &*borrowed(&unit_references(&resolution, APP)),
        APP_REFERENCES,
        "the in-snapshot targets resolve and the external one keeps its gap"
    );

    let fabricated: Box<[&str]> = resolution
        .report()
        .definitions()
        .iter()
        .filter(|definition| UNDECLARED.contains(&definition.name()))
        .map(|definition| definition.name())
        .collect();
    assert!(
        fabricated.is_empty(),
        "an external or universe name fabricates no definition: {fabricated:?}"
    );

    drop(resolution);
    drop(snapshot);
    drop(tree);
}

/// 6.T2 (Invariant 15): a conversion is a type reference rather than a call, and
/// a call through a function value, a function literal, or a local a literal
/// captured states no resolved target.
#[test]
fn go_conversions_and_runtime_function_values_are_not_static_calls() {
    let (tree, snapshot, resolution) = resolve_default(CALL_SHAPES);

    let stated = unit_references(&resolution, APP);
    let conversions: Box<[&str]> = stated
        .iter()
        .filter(|line| line.contains("|Label|"))
        .map(|line| &**line)
        .collect();
    assert_eq!(
        &*conversions,
        [
            "x#production#x|Type|Label|calls.go:25|resolved|x#production#x::Label|",
            "x#production#x|Type|Label|calls.go:26|resolved|x#production#x::Label|",
        ],
        "a call whose callee names a type is a type reference, never a call"
    );

    let dynamic: Box<[&str]> = stated
        .iter()
        .filter(|line| line.contains("|Call|") && line.contains("DynamicDispatch"))
        .map(|line| &**line)
        .collect();
    assert_eq!(
        &*dynamic,
        [
            "x#production#x|Call|fn|calls.go:30|-||DynamicDispatch",
            "x#production#x|Call|fn|calls.go:35|-||DynamicDispatch",
            "x#production#x|Call|inner|calls.go:54|-||DynamicDispatch",
            "x#production#x|Call|fn|calls.go:60|-||DynamicDispatch",
            "x#production#x|Call|inner|calls.go:62|-||DynamicDispatch",
        ],
        "a call through a parameter, a local, a function literal, or a local the \
         literal captured all stay dynamic"
    );

    let alias_conversions: Box<[&str]> = stated
        .iter()
        .filter(|line| line.contains("|CodeAlias|"))
        .map(|line| &**line)
        .collect();
    assert_eq!(
        &*alias_conversions,
        [
            "x#production#x|Type|CodeAlias|kinds.go:10|resolved|x#production#x::CodeAlias|",
            "x#production#x|Type|CodeAlias|kinds.go:11|resolved|x#production#x::CodeAlias|",
        ],
        "a call whose callee names a type alias is a type reference, never a call"
    );

    let resolved_calls: Box<[&str]> = stated
        .iter()
        .filter(|line| line.contains("|Call|") && line.contains("|resolved|"))
        .map(|line| &**line)
        .collect();
    assert_eq!(
        &*resolved_calls,
        [
            "x#production#x|Call|Local|calls.go:14|resolved|x#production#x::Local|",
            "x#production#x|Call|Name|calls.go:18|resolved|x/util#production#x::Name|",
            "x#production#x|Call|Local|calls.go:52|resolved|x#production#x::Local|",
        ],
        "exactly the three static targets are resolved calls, one of them written \
         inside a function literal"
    );

    drop(resolution);
    drop(snapshot);
    drop(tree);
}
