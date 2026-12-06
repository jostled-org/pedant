//! File-scoped import bindings, and the exact names each import form binds.
//!
//! Go binds an import in the file that writes it, never in the package. Two
//! files of one package importing the same path therefore hold two bindings,
//! and a name one file aliases is not that name in the other.
//!
//! A dot import binds no name at all: it pulls the imported package's names into
//! the file. What that binds is decided by the corpus, so a dot import the
//! snapshot holds and one it does not answer differently for the same
//! unresolved name.

use pedant_core::resolution::go::GoResolutionLimits;

use crate::resolution::fixture::FixtureFile;
use crate::resolution::go::fixture::{resolve, resolve_default};
use crate::resolution::go::resolution_fixtures::IMPORT_FORMS;
use crate::resolution::go::resolution_views::{unit_definitions, unit_references};
use crate::resolution::go::snapshot_views::units;
use crate::resolution::go::views::borrowed;

/// The package unit whose two files state every import form.
const APP: &str = "x#production#x";

/// Every definition the importing package states.
const APP_DEFINITIONS: &[&str] = &[
    "x#production#x|Package|app|aliased.go:0|",
    "x#production#x|Function|Aliased|aliased.go:8|app",
    "x#production#x|Function|Dotted|dotted.go:7|app",
    "x#production#x|Function|Outside|outside.go:4|app",
    "x#production#x|Function|Renamed|renamed.go:4|app",
];

/// Every reference the importing package states, with the target each import
/// form binds.
///
/// The `outside.go` rows carry the dot import whose package is outside the
/// snapshot. `Elsewhere` is declared by no package the corpus holds, and the file
/// that reads it pulls unspelled names from a package the corpus cannot see, so
/// the answer is `ExternalDefinition` rather than `MissingDefinition`: the report
/// says the name is not here, not that it exists nowhere.
///
/// `blank.Zero()` and `text.Join()` state what the blank and dot forms do not
/// bind. Both packages declare the member the call names, so both calls would
/// resolve if either form bound a qualifier; the qualifier binds nothing, so the
/// call names a receiver this tier cannot read and states `UnsupportedSyntax`.
/// The gap is not `DynamicDispatch`: nothing here is chosen at run time, and a
/// consumer counting dispatch sites over Go would count each unbound qualifier
/// as one.
const APP_REFERENCES: &[&str] = &[
    "x#production#x|Import|x/util|aliased.go:3|resolved|x/util#production#x::util|",
    "x#production#x|Import|x/text|aliased.go:4|resolved|x/text#production#x::text|",
    "x#production#x|Import|x/blank|aliased.go:5|resolved|x/blank#production#x::blank|",
    "x#production#x|Type|string|aliased.go:8|-||ExternalDefinition",
    "x#production#x|Call|Name|aliased.go:9|resolved|x/util#production#x::Name|",
    "x#production#x|Call|Join|aliased.go:9|resolved|x/text#production#x::Join|",
    "x#production#x|Call|Join|aliased.go:9|-||MissingDefinition",
    "x#production#x|Value|blank|aliased.go:9|-||MissingDefinition",
    "x#production#x|Call|Zero|aliased.go:9|-||UnsupportedSyntax",
    "x#production#x|Import|x/text|dotted.go:3|resolved|x/text#production#x::text|",
    "x#production#x|Import|x/util|dotted.go:4|resolved|x/util#production#x::util|",
    "x#production#x|Type|string|dotted.go:7|-||ExternalDefinition",
    "x#production#x|Call|Join|dotted.go:8|resolved|x/text#production#x::Join|",
    "x#production#x|Call|Name|dotted.go:8|resolved|x/util#production#x::Name|",
    "x#production#x|Value|tx|dotted.go:8|-||MissingDefinition",
    "x#production#x|Call|Join|dotted.go:8|-||UnsupportedSyntax",
    "x#production#x|Value|text|dotted.go:8|-||MissingDefinition",
    "x#production#x|Call|Join|dotted.go:8|-||UnsupportedSyntax",
    "x#production#x|Import|example.com/outside|outside.go:2|-||ExternalDefinition",
    "x#production#x|Type|string|outside.go:4|-||ExternalDefinition",
    "x#production#x|Call|Elsewhere|outside.go:5|-||ExternalDefinition",
    "x#production#x|Import|x/textutil|renamed.go:2|resolved|x/textutil#production#x::text|",
    "x#production#x|Type|string|renamed.go:4|-||ExternalDefinition",
    "x#production#x|Call|Join|renamed.go:5|resolved|x/textutil#production#x::Join|",
    "x#production#x|Value|textutil|renamed.go:5|-||MissingDefinition",
    "x#production#x|Call|Join|renamed.go:5|-||UnsupportedSyntax",
];

/// 5.T1 (Invariant 12): imports are file-scoped, and the default name, the
/// explicit alias, the dot import, and the blank import each bind exactly what
/// Go says they bind.
#[test]
fn go_import_bindings_are_file_scoped_and_form_exact() {
    let (tree, snapshot, resolution) = resolve_default(IMPORT_FORMS);

    assert_eq!(
        &*borrowed(&unit_definitions(&resolution, APP)),
        APP_DEFINITIONS,
        "the importing package states one package definition and its two functions"
    );
    assert_eq!(
        &*borrowed(&unit_references(&resolution, APP)),
        APP_REFERENCES,
        "each import form binds exactly the names Go gives it, in its own file"
    );

    drop(resolution);
    drop(snapshot);
    drop(tree);
}

/// Two admitted modules that both provide the package `example.com/a/b`: one
/// as the `b` directory of module `example.com/a`, one as the root of module
/// `example.com/a/b`. Go accepts the build until a source imports that path,
/// and then reports the import as ambiguous. `root.go` imports it by name and
/// `dotted.go` pulls its names in with a dot import.
const SHARED_IMPORT_PATH: &[FixtureFile] = &[
    (
        "repo/go.mod",
        "module example.com/root\n\nrequire (\n\texample.com/a v1.0.0\n\texample.com/a/b v1.0.0\n)\n\nreplace example.com/a => ./local/a\n\nreplace example.com/a/b => ./local/ab\n",
    ),
    (
        "repo/root.go",
        "package root\n\nimport \"example.com/a/b\"\n\nfunc Run() {\n\tb.FromA()\n\tb.FromAB()\n}\n",
    ),
    (
        "repo/dotted.go",
        "package root\n\nimport . \"example.com/a/b\"\n\nfunc Dot() {\n\tFromA()\n}\n",
    ),
    ("repo/local/a/go.mod", "module example.com/a\n"),
    ("repo/local/a/b/b.go", "package b\n\nfunc FromA() {}\n"),
    ("repo/local/ab/go.mod", "module example.com/a/b\n"),
    ("repo/local/ab/b.go", "package b\n\nfunc FromAB() {}\n"),
];

/// The two production units the snapshot holds for one import path.
const SHARED_IMPORT_UNITS: &[&str] = &[
    "example.com/a|production|example.com/a/b|b|local/a/b|local/a/b/b.go",
    "example.com/a/b|production|example.com/a/b|b|local/ab|local/ab/b.go",
];

/// The key of the importing package, and the keys of the two packages that
/// share one import path: the module that provides each one tells them apart.
const SHARED_ROOT: &str = "example.com/root#production#example.com/root";
const SHARED_PROVIDERS: &[&str] = &[
    "example.com/a/b#production#example.com/a",
    "example.com/a/b#production#example.com/a/b",
];

/// Every reference the importing package states. Each import of the shared
/// path names both packages as possible and states `Ambiguous`, and so does
/// every name read through it, even a name only one of the two declares.
const SHARED_REFERENCES: &[&str] = &[
    "example.com/root#production#example.com/root|Import|example.com/a/b|dotted.go:2|possible|example.com/a/b#production#example.com/a::b,example.com/a/b#production#example.com/a/b::b|Ambiguous",
    "example.com/root#production#example.com/root|Call|FromA|dotted.go:5|possible|example.com/a/b#production#example.com/a::FromA|Ambiguous",
    "example.com/root#production#example.com/root|Import|example.com/a/b|root.go:2|possible|example.com/a/b#production#example.com/a::b,example.com/a/b#production#example.com/a/b::b|Ambiguous",
    "example.com/root#production#example.com/root|Call|FromA|root.go:5|possible|example.com/a/b#production#example.com/a::FromA|Ambiguous",
    "example.com/root#production#example.com/root|Call|FromAB|root.go:6|possible|example.com/a/b#production#example.com/a/b::FromAB|Ambiguous",
];

/// An import path two production units share names neither of them alone. The
/// resolution still completes: the ambiguity is a gap at each import of that
/// path and at each name read through it, never a refusal of the whole
/// resolution, and never a silent pick of one unit.
#[test]
fn go_import_of_a_path_two_modules_provide_is_ambiguous_at_the_import() {
    let (tree, snapshot, resolved) = resolve(SHARED_IMPORT_PATH, GoResolutionLimits::default());
    let shared: Box<[Box<str>]> = units(&snapshot)
        .iter()
        .filter(|line| line.contains("|production|example.com/a/b|"))
        .cloned()
        .collect();
    assert_eq!(
        &*borrowed(&shared),
        SHARED_IMPORT_UNITS,
        "the snapshot holds two production units with one import path"
    );
    let resolution = resolved.unwrap_or_else(|error| {
        panic!("a shared import path must not refuse the resolution: {error}")
    });
    let keys: Box<[&str]> = resolution
        .report()
        .units()
        .iter()
        .map(|unit| unit.key())
        .filter(|key| key.starts_with("example.com/a/b#"))
        .collect();
    assert_eq!(
        &*keys, SHARED_PROVIDERS,
        "each package context is keyed by the module that provides it"
    );
    assert_eq!(
        &*borrowed(&unit_references(&resolution, SHARED_ROOT)),
        SHARED_REFERENCES,
        "every import of the shared path, and every name read through it, is ambiguous"
    );
    drop(resolution);
    drop(snapshot);
    drop(tree);
}
