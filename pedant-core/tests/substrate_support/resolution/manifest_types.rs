//! Manifest keys that hold a value of a type Cargo's schema does not give them.
//!
//! Each row names one key the loader reads and gives it a value Cargo rejects.
//! The load must refuse it as `InvalidManifestValue`, naming the key as TOML
//! spells it and the value as the manifest wrote it. Reading the key as absent
//! instead loads what Cargo refuses: `edition = 2021` as Rust 2015, or
//! `path = 5` as a registry dependency.

use pedant_core::resolution::rust::{ResolutionLimits, RustProjectError};

use crate::resolution::fixture::{self, FixtureFile};

/// The `[package]` header every single-manifest row starts from.
macro_rules! package {
    ($rest:literal) => {
        concat!(
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            $rest
        )
    };
}

/// A top-level key ahead of the same `[package]` header, so TOML does not
/// read it as a key of `[package]`.
macro_rules! top_level {
    ($key:literal) => {
        concat!(
            $key,
            "\n[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"
        )
    };
}

/// One wrong-typed key: the root manifest, an optional `member` manifest, and
/// the key and value the refusal must name.
struct TypeCase {
    manifest: &'static str,
    member: Option<&'static str>,
    key: &'static str,
    value: &'static str,
}

/// A member that inherits every package field it can.
const INHERITING_MEMBER: &str = "[package]\nname = \"member\"\nversion.workspace = true\nedition.workspace = true\nrust-version.workspace = true\n";

/// A member with one inherited dependency.
const INHERITING_DEPENDENCY: &str = "[package]\nname = \"member\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ndep = { workspace = true }\n";

/// A workspace whose `[workspace.package]` answers every inherited field.
macro_rules! workspace {
    ($rest:literal) => {
        concat!(
            "[workspace]\nmembers = [\"member\"]\n\n[workspace.package]\nversion = \"0.1.0\"\nedition = \"2021\"\nrust-version = \"1.85\"\n",
            $rest
        )
    };
}

const fn root(manifest: &'static str, key: &'static str, value: &'static str) -> TypeCase {
    TypeCase {
        manifest,
        member: None,
        key,
        value,
    }
}

const fn inherited(
    manifest: &'static str,
    member: &'static str,
    key: &'static str,
    value: &'static str,
) -> TypeCase {
    TypeCase {
        manifest,
        member: Some(member),
        key,
        value,
    }
}

const TYPE_CASES: &[TypeCase] = &[
    // Top-level tables.
    root("package = 5\n", "package", "5"),
    root(top_level!("workspace = 5"), "workspace", "5"),
    // Package fields, stated and inherited.
    root(
        "[package]\nname = 7\nversion = \"0.1.0\"\n",
        "package.name",
        "7",
    ),
    root(
        "[package]\nname = \"app\"\nversion = 1\n",
        "package.version",
        "1",
    ),
    root(
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = 2021\n",
        "package.edition",
        "2021",
    ),
    root(
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = { workspace = false }\n",
        "package.edition",
        "{ workspace = false }",
    ),
    root(
        package!("rust-version = 1.85\n"),
        "package.rust-version",
        "1.85",
    ),
    inherited(
        "[workspace]\nmembers = [\"member\"]\n\n[workspace.package]\nversion = 1\nedition = \"2021\"\nrust-version = \"1.85\"\n",
        INHERITING_MEMBER,
        "workspace.package.version",
        "1",
    ),
    inherited(
        "[workspace]\nmembers = [\"member\"]\n\n[workspace.package]\nversion = \"0.1.0\"\nedition = 2021\nrust-version = \"1.85\"\n",
        INHERITING_MEMBER,
        "workspace.package.edition",
        "2021",
    ),
    inherited(
        "[workspace]\nmembers = [\"member\"]\n\n[workspace.package]\nversion = \"0.1.0\"\nedition = \"2021\"\nrust-version = 1.85\n",
        INHERITING_MEMBER,
        "workspace.package.rust-version",
        "1.85",
    ),
    inherited(
        "[workspace]\nmembers = [\"member\"]\npackage = 5\n",
        INHERITING_MEMBER,
        "workspace.package",
        "5",
    ),
    // Workspace membership.
    root(
        "[workspace]\nmembers = \"crates/*\"\n",
        "workspace.members",
        "\"crates/*\"",
    ),
    root(
        "[workspace]\nmembers = [\"crates/*\", 5]\n",
        "workspace.members",
        "5",
    ),
    root(
        "[workspace]\nmembers = []\nexclude = 5\n",
        "workspace.exclude",
        "5",
    ),
    // Target tables and the keys of each.
    root(top_level!("lib = 5"), "lib", "5"),
    root(package!("\n[lib]\nname = 5\n"), "lib.name", "5"),
    root(package!("\n[lib]\npath = 5\n"), "lib.path", "5"),
    root(top_level!("bin = 5"), "bin", "5"),
    root(top_level!("bin = [5]"), "bin", "5"),
    root(package!("\n[[bin]]\nname = 5\n"), "bin.name", "5"),
    root(
        package!("\n[[bin]]\nname = \"tool\"\npath = 5\n"),
        "bin.path",
        "5",
    ),
    root(
        package!("\n[[example]]\nname = \"demo\"\npath = 5\n"),
        "example.path",
        "5",
    ),
    root(package!("\n[[test]]\nname = 5\n"), "test.name", "5"),
    root(
        package!("\n[[bench]]\nname = \"speed\"\npath = 5\n"),
        "bench.path",
        "5",
    ),
    // Automatic discovery and the build script.
    root(package!("autolib = \"no\"\n"), "package.autolib", "\"no\""),
    root(
        package!("autobins = \"no\"\n"),
        "package.autobins",
        "\"no\"",
    ),
    root(package!("autoexamples = 0\n"), "package.autoexamples", "0"),
    root(package!("autotests = 0\n"), "package.autotests", "0"),
    root(package!("autobenches = 0\n"), "package.autobenches", "0"),
    root(package!("build = 5\n"), "package.build", "5"),
    // Dependency tables and the keys of each entry.
    root(top_level!("dependencies = 5"), "dependencies", "5"),
    root(
        package!("\n[dependencies]\ndep = 5\n"),
        "dependencies.dep",
        "5",
    ),
    root(
        package!("\n[dependencies]\ndep = { path = 5 }\n"),
        "dependencies.dep.path",
        "5",
    ),
    root(
        package!("\n[dependencies]\ndep = { package = 5, path = \"dep\" }\n"),
        "dependencies.dep.package",
        "5",
    ),
    root(
        package!("\n[dependencies]\ndep = { version = 1 }\n"),
        "dependencies.dep.version",
        "1",
    ),
    root(
        package!("\n[dependencies]\ndep = { version = \"1\", optional = \"yes\" }\n"),
        "dependencies.dep.optional",
        "\"yes\"",
    ),
    root(
        package!("\n[dependencies]\ndep = { workspace = false }\n"),
        "dependencies.dep.workspace",
        "false",
    ),
    root(
        package!("\n[dev-dependencies]\ndep = { path = 5 }\n"),
        "dev-dependencies.dep.path",
        "5",
    ),
    root(
        package!("\n[build_dependencies]\ndep = { path = 5 }\n"),
        "build_dependencies.dep.path",
        "5",
    ),
    root(top_level!("target = 5"), "target", "5"),
    root(
        package!("\n[target]\n'cfg(unix)' = 5\n"),
        "target.'cfg(unix)'",
        "5",
    ),
    root(
        package!("\n[target.'cfg(unix)'.dependencies]\ndep = { path = 5 }\n"),
        "target.'cfg(unix)'.dependencies.dep.path",
        "5",
    ),
    // Inherited dependencies.
    inherited(
        workspace!("\n[workspace.dependencies]\ndep = 5\n"),
        INHERITING_DEPENDENCY,
        "workspace.dependencies.dep",
        "5",
    ),
    inherited(
        workspace!("\n[workspace.dependencies]\ndep = { path = 5 }\n"),
        INHERITING_DEPENDENCY,
        "workspace.dependencies.dep.path",
        "5",
    ),
];

/// The repository one row describes.
fn files(case: &TypeCase) -> Vec<FixtureFile> {
    let mut files = vec![
        ("repo/Cargo.toml", case.manifest),
        ("repo/src/lib.rs", "pub fn app() {}\n"),
    ];
    files.extend(case.member.map(|member| ("repo/member/Cargo.toml", member)));
    files.extend(
        case.member
            .map(|_| ("repo/member/src/lib.rs", "pub fn member() {}\n")),
    );
    files
}

/// Every wrong-typed key is refused with its key path and its written value.
#[test]
fn a_manifest_key_holding_another_type_is_refused_by_name() {
    let mismatches: Vec<String> = TYPE_CASES
        .iter()
        .filter_map(|case| {
            let tmp = fixture::build_repository(&files(case), false);
            let outcome = fixture::load_project(&tmp, ResolutionLimits::default());
            match outcome {
                Err(RustProjectError::InvalidManifestValue { key, value, .. })
                    if (&*key, &*value) == (case.key, case.value) =>
                {
                    None
                }
                Err(error) => Some(format!("{}: refused with {error}", case.key)),
                Ok(_) => Some(format!("{}: loaded", case.key)),
            }
        })
        .collect();
    assert_eq!(
        mismatches,
        Vec::<String>::new(),
        "every row must name its key and value"
    );
}

/// An inheritance the workspace does not answer is refused, as Cargo refuses
/// it, rather than read as a dependency with no path.
#[test]
fn an_inherited_dependency_the_workspace_does_not_declare_is_refused() {
    let case = inherited(workspace!(""), INHERITING_DEPENDENCY, "unused", "unused");
    let tmp = fixture::build_repository(&files(&case), false);
    let outcome = fixture::load_project(&tmp, ResolutionLimits::default());
    assert!(
        matches!(
            &outcome,
            Err(RustProjectError::ManifestParse { message, .. })
                if message.contains("`dep` inherits from `workspace.dependencies`")
        ),
        "the undeclared inheritance must be refused, but the load gave {:?}",
        outcome.map(|_| ()).map_err(|error| error.to_string())
    );
}

/// The values Cargo accepts still load: `build = true`, a version-only
/// dependency, an inherited dependency the workspace declares, and an explicit
/// `autobins = false`.
#[test]
fn a_manifest_key_holding_an_accepted_type_still_loads() {
    let accepted = [
        root(package!("build = true\n"), "", ""),
        root(
            package!("autobins = false\n\n[dependencies]\nserde = \"1\"\n"),
            "",
            "",
        ),
        inherited(
            workspace!("\n[workspace.dependencies]\ndep = \"1\"\n"),
            INHERITING_DEPENDENCY,
            "",
            "",
        ),
    ];
    for case in &accepted {
        let tmp = fixture::build_repository(&files(case), false);
        fixture::load_project(&tmp, ResolutionLimits::default())
            .unwrap_or_else(|error| panic!("{} loads: {error}", case.manifest));
    }
}
