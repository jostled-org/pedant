//! Which writes the ignore rules keep out of a batch, and which rule changes
//! reopen them.
//!
//! The rules a live update keys against are the corpus walk's own, so every
//! case here is a place the two could disagree: a nested repository, a `.git`
//! that appears, an exclude file, and an ignored source a project loader still
//! admits.

use pedant_snippet::ChangeKind;

use super::harness::{LIVE_REPOSITORY, Live, admits, batch_rows, declared_names, project_keys};
use super::tree::Tree;
use crate::index::sources::NESTED_REPOSITORY;

/// A source the crate compiles and the repository's own ignore file excludes.
const GENERATED: &str = "crate-a/src/generated.rs";

/// The library that compiles it, with the declaration the fixture already had.
const GENERATING_LIBRARY: &str = "pub mod generated;\n\npub fn make() -> u32 {\n    0\n}\n";

/// An ignored source that a project compiles belongs to that project, so an
/// edit to it rebuilds like an edit to any other source the index admitted.
///
/// The ignore rules decide the loose corpus, not what a compiler sees, so the
/// project loader admits the generated module. A live index that then keyed
/// the edit against the ignore rules alone would discard it, and serve the old
/// text as current until something else changed: a rebuild would not reach the
/// same conclusion, because a rebuild reads the new bytes.
#[test]
fn live_index_rebuilds_an_ignored_source_a_project_compiles() {
    let tree = Tree::of(LIVE_REPOSITORY);
    tree.write("crate-a/src/lib.rs", GENERATING_LIBRARY);
    tree.write(GENERATED, "pub fn first() -> u32 {\n    1\n}\n");
    tree.write(".gitignore", "generated.rs\n");
    let live = Live::over(tree, &[]);
    assert_eq!(
        &*declared_names(&live.state(), GENERATED),
        ["first"],
        "the crate compiles the ignored module, so the index admits it"
    );

    live.tree()
        .write(GENERATED, "pub fn second() -> u32 {\n    2\n}\n");
    let changed = live.apply(&[(GENERATED, ChangeKind::Modified)]);
    assert_eq!(
        &*declared_names(&live.state(), GENERATED),
        ["second"],
        "an edit to a source the index admitted is served once it is applied; the batch \
         held {:?}",
        batch_rows(changed.batch())
    );
}

/// A write inside a nested repository is keyed against that repository's own
/// ignore rules, which are the rules the corpus walk admits it by.
#[test]
fn live_index_keys_a_nested_repository_source_against_its_own_ignore_rules() {
    let tree = Tree::of(LIVE_REPOSITORY);
    for (path, contents) in NESTED_REPOSITORY {
        tree.write(path, contents);
    }
    let live = Live::over(tree, &[]);

    let nested = live.batch(&[
        ("nested/inner.py", ChangeKind::Modified),
        ("nested/inner.sh", ChangeKind::Modified),
        ("nested/skipped.py", ChangeKind::Modified),
        ("top.py", ChangeKind::Modified),
    ]);
    assert_eq!(
        &*batch_rows(&nested),
        [
            "source|nested/inner.py|modified",
            "source|nested/inner.sh|modified"
        ],
        "the outer rules stop at the nested .git, and the nested .gitignore applies beneath it"
    );
}

/// An ignored module a crate declares is served once it is written, though no
/// index held it before.
///
/// The boundary of the rule above. Nothing published names the path, and the
/// crate is no project at all while the module it declares is missing, so
/// nothing but the source's language says that a rebuild reads it.
#[test]
fn live_index_admits_an_ignored_module_a_project_declares_once_it_exists() {
    let tree = Tree::of(LIVE_REPOSITORY);
    tree.write("crate-a/src/lib.rs", GENERATING_LIBRARY);
    tree.write(".gitignore", "generated.rs\n");
    let live = Live::over(tree, &[]);
    assert!(
        !admits(&live.state(), GENERATED),
        "the declared module is not written yet, so no index holds it"
    );

    live.tree()
        .place(GENERATED, "pub fn first() -> u32 {\n    1\n}\n");
    let created = live.apply(&[(GENERATED, ChangeKind::Created)]);
    assert_eq!(
        &*batch_rows(created.batch()),
        ["source|crate-a/src/generated.rs|created"],
        "a new ignored source a project can compile is a source row"
    );
    assert_eq!(
        &*declared_names(&live.state(), GENERATED),
        ["first"],
        "and the rebuild it forces admits the module the crate declares"
    );
}

/// A Rust package beside an ignored Rust source and an ignored Python one.
const IGNORED_BESIDE_A_PACKAGE: &[(&str, &str)] = &[
    (
        "crate-a/Cargo.toml",
        "[package]\nname = \"crate-a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    ),
    ("crate-a/src/lib.rs", "pub fn make() -> u32 {\n    0\n}\n"),
    ("crate-a/gen/tool.py", "def tool():\n    return 1\n"),
    ("tools/gen.rs", "pub fn tool() -> u32 {\n    2\n}\n"),
    (".gitignore", "gen.rs\ngen/\n"),
];

/// An ignored source reaches a batch exactly where a project loader reads its
/// language.
///
/// No path says which ignored sources a compilation closure reaches: a Rust
/// module may sit wherever a `#[path]` names, outside its package too. So the
/// ignored Rust source outside the only package reaches the batch, and the
/// ignored Python source inside it does not, because no project loader reads
/// Python and a rebuild leaves it out exactly as the rules do.
#[test]
fn live_index_keys_an_ignored_source_by_whether_a_project_loader_reads_it() {
    let live = Live::over(Tree::of(IGNORED_BESIDE_A_PACKAGE), &[]);
    let keys = project_keys(&live.state());
    assert!(
        keys.iter()
            .any(|key| key.starts_with("Rust|crate-a/Cargo.toml|")),
        "the package is a project whose authority sits beneath the root: {keys:?}"
    );

    let batch = live.batch(&[
        ("tools/gen.rs", ChangeKind::Modified),
        ("crate-a/gen/tool.py", ChangeKind::Modified),
    ]);
    assert_eq!(
        &*batch_rows(&batch),
        ["source|tools/gen.rs|modified"],
        "the ignored Rust source is one a rebuild may read, and the ignored Python one is not"
    );
}

/// A `.git` that appears or goes moves where the outer rules stop, and the
/// live rules follow it there; a `.git` directory that changed only inside
/// changes no rule.
#[test]
fn live_index_follows_a_repository_boundary_as_it_appears_and_goes() {
    let tree = Tree::of(LIVE_REPOSITORY);
    tree.write(".gitignore", "vendor/*.py\n");
    tree.write("vendor/tool.py", "def vendored():\n    return 1\n");
    let live = Live::over(tree, &[]);
    assert!(
        !admits(&live.state(), "vendor/tool.py"),
        "the outer rule excludes the source while vendor/ is no repository of its own"
    );

    live.tree()
        .place("vendor/.git/HEAD", "ref: refs/heads/main\n");
    let appeared = live.apply(&[("vendor/.git", ChangeKind::Created)]);
    assert_eq!(
        &*batch_rows(appeared.batch()),
        ["ignore|vendor/.git|created"],
        "a new .git is a rule change"
    );
    assert!(
        admits(&live.state(), "vendor/tool.py"),
        "the outer rule stops at the new repository"
    );
    let written = live.batch(&[("vendor/tool.py", ChangeKind::Modified)]);
    assert_eq!(
        &*batch_rows(&written),
        ["source|vendor/tool.py|modified"],
        "and the reopened rules key a write inside it as the walk admits it"
    );

    let busy = live.batch(&[("vendor/.git", ChangeKind::Modified)]);
    assert!(
        busy.is_empty(),
        "a git command writing inside a .git directory changes no rule: {:?}",
        batch_rows(&busy)
    );

    std::fs::remove_dir_all(live.tree().at("vendor/.git")).expect("the nested .git is removed");
    let gone = live.apply(&[("vendor/.git", ChangeKind::Removed)]);
    assert_eq!(
        &*batch_rows(gone.batch()),
        ["ignore|vendor/.git|removed"],
        "a removed .git is a rule change too"
    );
    assert!(
        !admits(&live.state(), "vendor/tool.py"),
        "and the outer rule reaches the source again"
    );
}

/// A repository's own exclude file is a rule source like an ignore file, and a
/// rule source inside an excluded directory is none.
#[test]
fn live_index_reloads_the_rules_when_an_exclude_file_changes() {
    let live = Live::opened();
    live.tree().place(".git/info/exclude", "scripts/\n");
    let created = live.apply(&[(".git/info/exclude", ChangeKind::Created)]);
    assert_eq!(
        &*batch_rows(created.batch()),
        ["ignore|.git/info/exclude|created"],
        "an exclude file is an ignore row"
    );
    assert!(
        !admits(&live.state(), "scripts/tool.py"),
        "and the rebuild it forces reads it"
    );
    let ignored = live.batch(&[("scripts/tool.py", ChangeKind::Modified)]);
    assert!(
        ignored.is_empty(),
        "the reopened rules read it too: {:?}",
        batch_rows(&ignored)
    );

    let excluded = live.batch(&[
        ("target/.gitignore", ChangeKind::Created),
        ("node_modules/pkg/.git", ChangeKind::Created),
        ("node_modules/pkg/.git/info/exclude", ChangeKind::Modified),
        (".git/info/attributes", ChangeKind::Modified),
    ]);
    assert!(
        excluded.is_empty(),
        "a rule source the walk never reads, and a git file that states no rule, change \
         nothing: {:?}",
        batch_rows(&excluded)
    );
}
