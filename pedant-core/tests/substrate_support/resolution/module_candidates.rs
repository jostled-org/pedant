//! Which file a `mod` item selects when its only path overrides are
//! conditional.
//!
//! A `cfg_attr` path applies only when its predicate holds. On every other
//! build the compiler looks the module up at `name.rs` or `name/mod.rs`, so
//! that file is a candidate too. This tier evaluates no predicate, so it must
//! keep both.

use crate::resolution::fixture::{self, FixtureFile};
use crate::resolution::views::{app_library, source_paths};

/// One conditional override whose file is absent, beside the standard file.
const ONE_CONDITIONAL_PATH: &[FixtureFile] = &[
    (
        "repo/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    ),
    (
        "repo/src/lib.rs",
        "#[cfg_attr(windows, path = \"win.rs\")]\npub mod imp;\n",
    ),
    ("repo/src/imp.rs", "pub fn imp() {}\n"),
];

/// Two conditional overrides, neither file present, beside the standard file.
/// A target that is neither `unix` nor `windows` compiles `imp.rs`.
const TWO_CONDITIONAL_PATHS: &[FixtureFile] = &[
    (
        "repo/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    ),
    (
        "repo/src/lib.rs",
        "#[cfg_attr(unix, path = \"posix.rs\")]\n#[cfg_attr(windows, path = \"win.rs\")]\npub mod imp;\n",
    ),
    ("repo/src/imp.rs", "pub fn imp() {}\n"),
];

/// A conditional path override leaves the standard lookup in the candidate
/// set, so the module's ordinary file is part of the closure.
#[test]
fn a_conditional_path_override_keeps_the_standard_module_file() {
    let outcomes: Vec<String> = [ONE_CONDITIONAL_PATH, TWO_CONDITIONAL_PATHS]
        .into_iter()
        .map(closure_outcome)
        .collect();
    assert_eq!(
        outcomes,
        ["src/imp.rs,src/lib.rs", "src/imp.rs,src/lib.rs"],
        "the standard file is reached when no override applies"
    );
}

const MANIFEST: (&str, &str) = (
    "repo/Cargo.toml",
    "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
);

/// A bare `#[path]` applies on every build, so the standard file is not a
/// candidate even when it exists.
const BARE_PATH: &[FixtureFile] = &[
    MANIFEST,
    ("repo/src/lib.rs", "#[path = \"other.rs\"]\npub mod imp;\n"),
    ("repo/src/other.rs", "pub fn other() {}\n"),
    ("repo/src/imp.rs", "pub fn imp() {}\n"),
];

/// A conditional override whose file exists, beside the standard file: each
/// build selects one of them.
const CONDITIONAL_AND_STANDARD: &[FixtureFile] = &[
    MANIFEST,
    (
        "repo/src/lib.rs",
        "#[cfg_attr(windows, path = \"win.rs\")]\npub mod imp;\n",
    ),
    ("repo/src/win.rs", "pub fn win() {}\n"),
    ("repo/src/imp.rs", "pub fn imp() {}\n"),
];

/// A conditional override with neither its file nor the standard file.
const CONDITIONAL_WITHOUT_SOURCE: &[FixtureFile] = &[
    MANIFEST,
    (
        "repo/src/lib.rs",
        "#[cfg_attr(windows, path = \"win.rs\")]\npub mod imp;\n",
    ),
];

/// The standard file a conditional override falls back to resolves its own
/// children from `imp/`, as any non-root module does.
const STANDARD_FILE_CHILDREN: &[FixtureFile] = &[
    MANIFEST,
    (
        "repo/src/lib.rs",
        "#[cfg_attr(windows, path = \"win.rs\")]\npub mod imp;\n",
    ),
    ("repo/src/imp.rs", "mod child;\n"),
    ("repo/src/imp/child.rs", "pub fn child() {}\n"),
];

/// An inline module whose only override is conditional resolves its children
/// from the standard directory when the declared one is not shipped.
const CONDITIONAL_INLINE: &[FixtureFile] = &[
    MANIFEST,
    (
        "repo/src/lib.rs",
        "#[cfg_attr(windows, path = \"win\")]\npub mod outer {\n    pub mod inner;\n}\n",
    ),
    ("repo/src/outer/inner.rs", "pub fn inner() {}\n"),
];

/// Each override form selects the sources a build of it can compile.
#[test]
fn each_path_override_form_selects_the_sources_a_build_can_compile() {
    let outcomes: Vec<String> = [
        BARE_PATH,
        CONDITIONAL_AND_STANDARD,
        STANDARD_FILE_CHILDREN,
        CONDITIONAL_INLINE,
    ]
    .into_iter()
    .map(closure_outcome)
    .collect();
    assert_eq!(
        outcomes,
        [
            "src/lib.rs,src/other.rs",
            "src/imp.rs,src/lib.rs,src/win.rs",
            "src/imp.rs,src/imp/child.rs,src/lib.rs",
            "src/lib.rs,src/outer/inner.rs",
        ],
        "a bare override replaces the standard file; a conditional one joins it"
    );
}

/// A conditional override with no source on any build is refused.
#[test]
fn a_conditional_path_override_with_no_source_is_refused() {
    let outcome = closure_outcome(CONDITIONAL_WITHOUT_SOURCE);
    assert!(
        outcome.starts_with("refused: ") && outcome.contains("no source exists"),
        "neither win.rs nor imp.rs exists: {outcome}"
    );
}

/// The sources one fixture's library closure reaches, or the refusal it gave.
fn closure_outcome(files: &[FixtureFile]) -> String {
    let tmp = fixture::build_repository(files, false);
    let project = fixture::load_default(&tmp);
    match project.snapshot_target(app_library(&project)) {
        Ok(snapshot) => source_paths(&snapshot).join(","),
        Err(error) => format!("refused: {error}"),
    }
}
