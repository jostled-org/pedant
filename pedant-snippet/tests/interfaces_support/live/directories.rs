//! A directory that arrives or leaves moves files no report names.
//!
//! A host starts to watch a new directory after it reports it, so a file
//! written there at once is written unseen. A directory moved in or out is one
//! report. Only a walk reaches what either holds.

use pedant_snippet::{ChangeKind, TransactionOutcome};

use super::harness::{LIVE_REPOSITORY, Live, UNPARSABLE, admits, issue_rows};
use super::tree::Tree;

/// Every directory the walk enters is worth a rebuild when it arrives.
#[test]
fn live_index_reads_the_files_of_a_directory_that_arrives() {
    a_created_directory_is_read_for_what_it_holds();
    nothing_else_unrecognized_rebuilds();
    a_directory_moved_in_is_indexed();
}

fn a_created_directory_is_read_for_what_it_holds() {
    let live = Live::opened();
    live.tree().write("app/Main.kt", "fun main() {}\n");

    let batch = live.batch(&[("app", ChangeKind::Created)]);
    assert!(batch.changes().is_empty(), "a directory is no source");
    assert_eq!(batch.directories(), 1);
    assert!(!batch.is_empty());

    let applied = live.applied(batch);
    assert_eq!(applied.outcome(), TransactionOutcome::Published);
    assert!(admits(&live.state(), "app/Main.kt"));
}

/// The walk enters none of these, or they hold nothing to read.
fn nothing_else_unrecognized_rebuilds() {
    let live = Live::opened();
    live.tree().write(".gitignore", "dist/\nlinked\n");
    live.tree().write("dist/inner/out.py", "a = 1\n");
    live.tree().write("dist/target/out.rs", "fn a() {}\n");
    #[cfg(unix)]
    std::os::unix::fs::symlink(live.tree().at("crate-a"), live.tree().at("linked-crate"))
        .expect("the fixture link is made");
    live.tree().write("target/debug/out.rs", "fn a() {}\n");
    live.tree().write("docs/notes.txt", "notes\n");

    for (path, kind) in [
        ("dist", ChangeKind::Created),
        ("dist/inner", ChangeKind::Created),
        ("linked-crate", ChangeKind::Created),
        ("script", ChangeKind::Removed),
        ("scripts", ChangeKind::Modified),
        ("target", ChangeKind::Created),
        ("target/debug", ChangeKind::Created),
        ("docs/notes.txt", ChangeKind::Created),
        ("docs", ChangeKind::Modified),
        ("gone", ChangeKind::Created),
        ("gone", ChangeKind::Removed),
        ("absent", ChangeKind::Removed),
    ] {
        let batch = live.batch(&[(path, kind)]);
        assert!(batch.is_empty(), "{path} {}", kind.token());
        assert_eq!(live.applied(batch).outcome(), TransactionOutcome::Ignored);
    }
}

fn a_directory_moved_in_is_indexed() {
    let mut live = Live::watching();
    live.tree()
        .write("target/held/inner/Moved.kt", "class Moved\n");
    live.tree().rename("target/held", "moved");
    live.wait_for("the moved directory's source is indexed", |state| {
        admits(state, "moved/inner/Moved.kt").then_some(())
    });
    live.stop().expect("the applying thread ends cleanly");
}

/// Two reports about one directory are one directory.
#[test]
fn live_index_counts_a_directory_once() {
    let live = Live::opened();
    live.tree().write("app/Main.kt", "fun main() {}\n");
    let batch = live.batch(&[("app", ChangeKind::Created), ("app", ChangeKind::Created)]);
    assert_eq!(batch.directories(), 1);
}

/// A project loader reads an ignored source its closure reaches, so an ignored
/// directory that holds one is worth a rebuild.
#[test]
#[cfg(feature = "graph-rust")]
fn live_index_reads_an_ignored_directory_that_holds_project_sources() {
    let live = Live::over(Tree::of(LIVE_REPOSITORY), &[]);
    live.tree().write(".gitignore", "generated/\n");
    live.tree().write("crate-a/src/lib.rs", "mod generated;\n");
    live.apply(&[
        (".gitignore", ChangeKind::Created),
        ("crate-a/src/lib.rs", ChangeKind::Modified),
    ]);
    live.tree()
        .write("crate-a/src/generated/mod.rs", "mod deep;\n");
    live.tree()
        .write("crate-a/src/generated/deep/mod.rs", "pub fn made() {}\n");

    let batch = live.batch(&[("crate-a/src/generated", ChangeKind::Created)]);
    assert_eq!(batch.directories(), 1);
    live.applied(batch);
    assert!(admits(&live.state(), "crate-a/src/generated/deep/mod.rs"));
}

/// Past a fixed number of entries, a rebuild is cheaper than a longer look.
#[test]
fn live_index_counts_a_large_ignored_directory_unread() {
    let live = Live::opened();
    live.tree().write(".gitignore", "dist/\n");
    live.apply(&[(".gitignore", ChangeKind::Created)]);
    for (count, directories) in [(9_000, 0), (10_001, 1)] {
        for index in 0..count {
            live.tree().write(&format!("dist/{index}.txt"), "");
        }
        let batch = live.batch(&[("dist", ChangeKind::Created)]);
        assert_eq!(batch.directories(), directories, "{count}");
    }
}

/// A directory put in another's place brings its own ignore rules.
#[test]
fn live_index_reads_the_rules_of_a_directory_that_replaces_another() {
    let live = Live::opened();
    live.tree().write("scripts/.gitignore", "*.py\n");
    live.apply(&[("scripts/.gitignore", ChangeKind::Created)]);
    let edit = [("scripts/tool.py", ChangeKind::Modified)];
    assert!(live.batch(&edit).is_empty(), "the old rules ignore it");

    live.tree().rename("scripts", "target/old");
    live.tree().write("target/new/tool.py", "a = 1\n");
    live.tree().rename("target/new", "scripts");
    live.apply(&[("scripts", ChangeKind::Created)]);

    assert!(admits(&live.state(), "scripts/tool.py"));
    assert!(!live.batch(&edit).is_empty(), "no rule ignores it now");
}

/// A directory that leaves takes every file and every issue beneath it.
#[test]
fn live_index_drops_the_files_of_a_directory_that_leaves() {
    let live = Live::over(Tree::of(LIVE_REPOSITORY), &[]);
    live.tree().write("broken/Cargo.toml", UNPARSABLE);
    live.apply(&[("broken/Cargo.toml", ChangeKind::Created)]);
    assert!(
        issue_rows(&live.state())
            .iter()
            .any(|row| row.contains("broken/"))
    );

    // A name that sorts between a directory and the files in it.
    live.tree().write("scripts-old/a.py", "a = 1\n");
    live.apply(&[("scripts-old/a.py", ChangeKind::Created)]);
    live.tree()
        .write("lone/go.mod", "module example.com/lone\n\ngo 1.22\n");
    live.apply(&[("lone/go.mod", ChangeKind::Created)]);

    for name in ["scripts", "broken", "lone"] {
        live.tree().rename(name, &format!("target/{name}"));
        let batch = live.batch(&[(name, ChangeKind::Removed)]);
        assert_eq!(batch.directories(), 1, "{name}");
        live.applied(batch);
    }
    assert!(!admits(&live.state(), "scripts/tool.py"));
    assert!(
        !issue_rows(&live.state())
            .iter()
            .any(|row| row.contains("broken/"))
    );

    for successor in [None, Some("a file in its place")] {
        let mut live = Live::watching();
        live.tree().write("target/next", "");
        live.tree().rename("scripts", "target/scripts");
        if successor.is_some() {
            live.tree().rename("target/next", "scripts");
        }
        live.wait_for("the moved directory's source is gone", |state| {
            (!admits(state, "scripts/tool.py")).then_some(())
        });
        live.stop().expect("the applying thread ends cleanly");
    }
}

/// The walk files an unreadable directory under the directory's own name.
#[test]
#[cfg(unix)]
fn live_index_drops_the_issue_of_an_unreadable_directory_that_leaves() {
    use std::fs::{Permissions, read_dir, set_permissions};
    use std::os::unix::fs::PermissionsExt;

    let live = Live::opened();
    live.tree().write("secret/a.py", "a = 1\n");
    let sealed = live.tree().at("secret");
    set_permissions(&sealed, Permissions::from_mode(0o000)).expect("the directory is sealed");
    let is_bypassed = read_dir(&sealed).is_ok();
    live.apply(&[("secret", ChangeKind::Created)]);
    let is_stated = issue_rows(&live.state())
        .iter()
        .any(|row| row.contains("secret"));

    set_permissions(&sealed, Permissions::from_mode(0o700)).expect("the directory is opened again");
    live.tree().rename("secret", "target/secret");
    let batch = live.batch(&[("secret", ChangeKind::Removed)]);
    // A privileged run reads the directory, and then no issue is stated.
    assert_eq!(is_stated, !is_bypassed);
    assert_eq!(batch.directories(), 1);
    live.applied(batch);
    assert!(
        !issue_rows(&live.state())
            .iter()
            .any(|row| row.contains("secret"))
    );
}
