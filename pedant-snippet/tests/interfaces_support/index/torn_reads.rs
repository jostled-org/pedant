//! An index published while a manifest changes names a tree that existed.
//!
//! A build reads each manifest to load its project, and the bytes it parsed are
//! the bytes its revision states. A second read of the same file for the
//! revision could see a later edit, and the index would then pair units parsed
//! from one manifest with the identity of another: a revision of a tree that
//! never existed. A live index that then refuses the next rebuild keeps that
//! revision as its last good one.
//!
//! The manifest here alternates between two complete versions, each placed by a
//! rename, so every read sees one whole version. A build may still refuse when a
//! manifest changes under it. What no build may do is publish a revision that
//! neither version's tree has.
//!
//! The two versions name different packages. Versions that differed only in
//! bytes would load the same units, and units of one version under the digest
//! of the other would be exactly the other tree's revision. One indexer builds
//! every revision, as a live index's does.
//!
//! A manifest that appears and disappears is the same claim about a different
//! read. A Go module's package walk stops at any directory that holds its own
//! `go.mod`, and it asks that question when it snapshots, not when the build
//! discovered its authorities. So the published tree is compared whole: its
//! revision, and the sources each of its projects compiled. A revision names
//! the authorities and project keys but not which sources a graph reached, so
//! two trees can share one revision and still answer differently.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use pedant_snippet::{CodeIntelligenceIndexer, CodeIntelligenceLimits, CodeIntelligenceState};

use crate::index::fixture::{Repository, parented};
use crate::index::harness::indexed;
use crate::index::root::TempRoot;
use crate::index::sources::CRATE_A_MANIFEST;

/// Builds attempted while the manifest alternates. Enough that an edit lands
/// between a build's reads many times over when a build makes two.
const BUILDS: usize = 300;

/// A repository, the manifest in it that alternates, and its two versions.
///
/// An absent version is a manifest that does not exist in that tree.
struct EditedRepository {
    files: &'static [(&'static str, &'static str)],
    manifest: &'static str,
    versions: [Option<&'static str>; 2],
}

/// What one published index says the tree is: its revision, and each project
/// key beside the sources that project compiled.
type PublishedTree = (String, Box<[(String, Box<[String]>)]>);

/// A Cargo workspace whose one member is renamed.
const RUST_MEMBER: EditedRepository = EditedRepository {
    files: &[
        (
            "Cargo.toml",
            "[workspace]\nmembers = [\"crate-a\"]\nresolver = \"3\"\n",
        ),
        ("crate-a/src/lib.rs", "pub fn make() -> u32 {\n    1\n}\n"),
    ],
    manifest: "crate-a/Cargo.toml",
    versions: [
        Some(CRATE_A_MANIFEST),
        Some("[package]\nname = \"crate-b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"),
    ],
};

/// A Go module whose module path is renamed.
const GO_MODULE: EditedRepository = EditedRepository {
    files: &[("main.go", "package main\n\nfunc main() {}\n")],
    manifest: "go.mod",
    versions: [
        Some("module example.com/first\n\ngo 1.22\n"),
        Some("module example.com/second\n\ngo 1.22\n"),
    ],
};

/// A Go module whose `sub` directory becomes its own module and stops being
/// one.
///
/// Without `sub/go.mod`, `sub/sub.go` is a package of the root module. With it,
/// the root module stops at `sub` and `sub` is a second project. No tree holds
/// a root module that stops at `sub` beside no `sub` project.
const GO_NESTED_MODULE: EditedRepository = EditedRepository {
    files: &[
        ("go.mod", "module example.com/root\n\ngo 1.22\n"),
        ("main.go", "package main\n\nfunc main() {}\n"),
        ("sub/sub.go", "package sub\n\nfunc Sub() {}\n"),
    ],
    manifest: "sub/go.mod",
    versions: [None, Some("module example.com/sub\n\ngo 1.22\n")],
};

#[test]
fn a_rust_index_built_during_a_manifest_edit_names_a_tree_that_existed() {
    assert_every_published_tree_existed(&RUST_MEMBER);
}

#[test]
fn a_go_index_built_during_a_manifest_edit_names_a_tree_that_existed() {
    assert_every_published_tree_existed(&GO_MODULE);
}

#[test]
fn a_go_index_built_while_a_nested_module_appears_names_a_tree_that_existed() {
    assert_every_published_tree_existed(&GO_NESTED_MODULE);
}

fn assert_every_published_tree_existed(edited: &'static EditedRepository) {
    let existed = edited
        .versions
        .map(|version| published_tree(&indexed(&edited.holding(version))));
    assert_ne!(
        existed[0].0, existed[1].0,
        "the two manifests must publish different revisions, or a torn one hides"
    );

    let repository = Arc::new(edited.holding(edited.versions[0]));
    let running = Arc::new(AtomicBool::new(true));
    let editor = {
        let repository = Arc::clone(&repository);
        let running = Arc::clone(&running);
        thread::spawn(move || edited.alternate_until_stopped(&repository, &running))
    };

    let mut indexer = CodeIntelligenceIndexer::new(CodeIntelligenceLimits::default());
    let published: Vec<PublishedTree> = (0..BUILDS)
        .filter_map(|_| indexer.index(repository.root(), &[]).ok())
        .map(|state| published_tree(&state))
        .collect();
    running.store(false, Ordering::Relaxed);
    editor.join().expect("the editing thread ends cleanly");

    assert!(
        !published.is_empty(),
        "no build published, so nothing here was compared"
    );
    let torn: Vec<&PublishedTree> = published
        .iter()
        .filter(|tree| !existed.contains(tree))
        .collect();
    let distinct: BTreeSet<&PublishedTree> = torn.iter().copied().collect();
    assert!(
        torn.is_empty(),
        "{} of {} published trees are neither tree {existed:?}: {distinct:?}",
        torn.len(),
        published.len()
    );
}

/// A Go module beside nested modules the build's own walk never looks at: one
/// in a directory the repository ignores, one in a hard-excluded `target`.
/// Go's walk still stops at both, so the main module ends there although the
/// build discovered neither manifest.
const UNSEEN_NESTED_MODULES: &[(&str, &str)] = &[
    (".gitignore", "generated/\n"),
    ("go.mod", "module example.com/root\n\ngo 1.22\n"),
    ("main.go", "package main\n\nfunc main() {}\n"),
    ("generated/go.mod", "module example.com/generated\n"),
    ("generated/gen.go", "package generated\n"),
    ("target/go.mod", "module example.com/target\n"),
    ("target/built.go", "package target\n"),
];

/// A module boundary the build could never have discovered is no edit: the
/// index builds, and the main module holds only its own source.
#[test]
fn a_go_module_boundary_the_build_never_sees_is_not_an_edit() {
    let state = indexed(&Repository::of(UNSEEN_NESTED_MODULES));
    let (_, projects) = published_tree(&state);
    assert_eq!(
        &*projects,
        [(
            "Go|go.mod|example.com/root".to_owned(),
            Box::from(["main.go".to_owned()])
        )],
        "the main module stops at both unseen boundaries, and the build is not refused"
    );
}

/// The revision one state publishes, and each project beside its sources.
fn published_tree(state: &CodeIntelligenceState) -> PublishedTree {
    let index = state.index();
    let projects = index
        .projects()
        .iter()
        .map(|project| {
            let key = project.key();
            let row = format!("{:?}|{}|{}", key.language(), key.authority(), key.unit());
            let sources = project
                .sources()
                .iter()
                .map(|source| source.to_string())
                .collect();
            (row, sources)
        })
        .collect();
    (index.revision().to_string(), projects)
}

impl EditedRepository {
    /// The repository with its manifest at one version.
    fn holding(&self, version: Option<&str>) -> Repository {
        let repository = Repository::of(self.files);
        if let Some(contents) = version {
            repository.write(self.manifest, contents);
        }
        repository
    }

    /// Swap the manifest between its two versions until told to stop, each
    /// time by renaming complete bytes over it or by removing it.
    fn alternate_until_stopped(&self, repository: &Repository, running: &AtomicBool) {
        let staging = TempRoot::new();
        let staged = staging.canonical().join("staged");
        let target = repository.root().join(self.manifest);
        for version in self.versions.iter().rev().cycle() {
            if !running.load(Ordering::Relaxed) {
                return;
            }
            match version {
                Some(contents) => {
                    std::fs::write(&staged, contents).expect("the staged manifest is written");
                    std::fs::rename(&staged, parented(&target))
                        .expect("the staged manifest is placed");
                }
                None => std::fs::remove_file(&target).expect("the manifest is removed"),
            }
        }
    }
}
