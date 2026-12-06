//! The one confined open every source and manifest read goes through.
//!
//! Confinement answers for a path, and a read answers for a handle. On Unix
//! the open walks the path one entry at a time from a held directory, so a
//! directory swapped for a link between two steps redirects nothing. These
//! rows drive that race by hand through the owner's own step seam: each one
//! changes the tree just before a named step, then reads what the open did.

use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use pedant_types::{ConfinedOpenError, open_confined, open_confined_stepwise};

/// A scratch tree that is removed when the row ends.
struct Scratch {
    base: PathBuf,
}

impl Scratch {
    /// A fresh directory holding a `root` and an `outside` beside it.
    fn new(label: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let unique = NEXT.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "pedant-types-confined-{label}-{}-{unique}",
            std::process::id()
        ));
        for directory in ["root/inner", "outside"] {
            fs::create_dir_all(base.join(directory))
                .unwrap_or_else(|error| panic!("the scratch tree should be created: {error}"));
        }
        Self { base }
    }

    /// The canonical repository root.
    fn root(&self) -> PathBuf {
        canonical(&self.base.join("root"))
    }

    /// Write one file beneath the scratch tree.
    fn write(&self, relative: &str, contents: &str) -> PathBuf {
        let path = self.base.join(relative);
        fs::write(&path, contents)
            .unwrap_or_else(|error| panic!("{relative} should be written: {error}"));
        path
    }

    /// The scratch tree with `root/inner/data.txt` reading "inside" and
    /// `outside/data.txt` reading "outside".
    fn with_both_files(label: &str) -> Self {
        let scratch = Self::new(label);
        scratch.write("root/inner/data.txt", "inside");
        scratch.write("outside/data.txt", "outside");
        scratch
    }

    /// Leave a link at `relative` beneath the scratch tree.
    #[cfg(unix)]
    fn link(&self, relative: &str, target: &Path) {
        std::os::unix::fs::symlink(target, self.base.join(relative))
            .unwrap_or_else(|error| panic!("the link {relative} should be created: {error}"));
    }
}

/// The tree is removed when the row ends. A removal that fails is reported
/// rather than raised: a panic while a failing row unwinds would abort the
/// whole test binary and hide that row's own message.
impl Drop for Scratch {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.base) {
            eprintln!(
                "the scratch tree {} was not removed: {error}",
                self.base.display()
            );
        }
    }
}

/// The canonical spelling of a path the row just created.
fn canonical(path: &Path) -> PathBuf {
    fs::canonicalize(path)
        .unwrap_or_else(|error| panic!("{} should resolve: {error}", path.display()))
}

/// The text an admitted handle reads.
fn text_of(opened: Result<File, ConfinedOpenError>) -> String {
    let mut file = opened.unwrap_or_else(|error| panic!("a confined file should open: {error}"));
    let mut text = String::new();
    file.read_to_string(&mut text)
        .unwrap_or_else(|error| panic!("an admitted handle should read: {error}"));
    text
}

/// A file the root holds, opened without interference, reads as itself.
#[test]
fn confined_open_reads_the_file_the_root_holds() {
    let scratch = Scratch::with_both_files("plain");
    let root = scratch.root();
    assert_eq!(
        text_of(open_confined(&root, &root.join("inner/data.txt"))),
        "inside"
    );
}

/// A path that climbs by name, or that is not absolute, is refused before
/// anything is opened: its meaning depends on links the walk has not yet read
/// or on the working directory, so the caller must state the path it means.
#[test]
fn confined_open_refuses_a_path_that_climbs_by_name_or_is_relative() {
    let scratch = Scratch::with_both_files("climbs");
    let root = scratch.root();
    for requested in [
        root.join("inner/../inner/data.txt"),
        PathBuf::from("inner/data.txt"),
    ] {
        let refused = open_confined(&root, &requested);
        assert!(
            matches!(&refused, Err(ConfinedOpenError::Unreadable(error)) if error.kind() == ErrorKind::InvalidInput),
            "{} is refused as a request: {refused:?}",
            requested.display()
        );
    }
}

/// An entry that is no link and cannot be opened reports the open's own
/// refusal: a missing file and a link to nothing are not found, and a file
/// where a directory was needed is no directory.
#[cfg(unix)]
#[test]
fn confined_open_reports_an_entry_it_cannot_open() {
    let scratch = Scratch::with_both_files("unopenable");
    let root = scratch.root();
    scratch.link("root/dangling", Path::new("missing.txt"));
    for (requested, kind) in [
        ("inner/missing.txt", ErrorKind::NotFound),
        ("dangling", ErrorKind::NotFound),
        ("inner/data.txt/below", ErrorKind::NotADirectory),
    ] {
        let refused = open_confined(&root, &root.join(requested));
        assert!(
            matches!(&refused, Err(ConfinedOpenError::Unreadable(error)) if error.kind() == kind),
            "{requested} is refused as {kind:?}: {refused:?}"
        );
    }
}

/// A path spelled outside the root lands outside it, and says where.
#[test]
fn confined_open_refuses_a_path_spelled_outside_the_root() {
    let scratch = Scratch::with_both_files("spelled-outside");
    let outside = canonical(&scratch.base.join("outside/data.txt"));
    let refused = open_confined(&scratch.root(), &outside);
    assert!(
        matches!(&refused, Err(ConfinedOpenError::Escaped { landing }) if *landing == outside),
        "a path the root does not hold is refused: {refused:?}"
    );
}

/// Every in-root link that resolves inside the root is followed, as
/// confinement admits it: relative or absolute, through `..`, and through a
/// detour that leaves the root by name and comes back.
#[cfg(unix)]
#[test]
fn confined_open_follows_in_root_links_that_land_inside() {
    let scratch = Scratch::with_both_files("inside-links");
    let root = scratch.root();
    scratch.link("root/alias", Path::new("inner"));
    scratch.link("root/inner/sibling.txt", Path::new("../inner/data.txt"));
    scratch.link("root/absolute", &root.join("inner"));
    scratch.link("root/detour", Path::new("../root/inner"));
    scratch.link("root/chained", Path::new("alias"));
    for opened in [
        "alias/data.txt",
        "inner/sibling.txt",
        "absolute/data.txt",
        "detour/data.txt",
        "chained/data.txt",
    ] {
        assert_eq!(
            text_of(open_confined(&root, &root.join(opened))),
            "inside",
            "{opened} resolves inside the root"
        );
    }
}

/// An in-root link that resolves outside the root is refused, with where it
/// landed, whether the link is relative, absolute, or the file itself.
#[cfg(unix)]
#[test]
fn confined_open_refuses_in_root_links_that_land_outside() {
    let scratch = Scratch::with_both_files("outside-links");
    let root = scratch.root();
    let outside = canonical(&scratch.base.join("outside"));
    scratch.link("root/relative", Path::new("../outside"));
    scratch.link("root/absolute", &outside);
    scratch.link("root/inner/file.txt", &outside.join("data.txt"));
    for opened in ["relative/data.txt", "absolute/data.txt", "inner/file.txt"] {
        let refused = open_confined(&root, &root.join(opened));
        assert!(
            matches!(&refused, Err(ConfinedOpenError::Escaped { landing }) if *landing == outside.join("data.txt")),
            "{opened} lands outside the root: {refused:?}"
        );
    }
}

/// The step seam names each entry before the walk opens it, links included,
/// so a row can change the tree at exactly one step.
#[cfg(unix)]
#[test]
fn confined_open_names_each_entry_before_its_step() {
    let scratch = Scratch::with_both_files("steps");
    let root = scratch.root();
    scratch.link("root/alias", Path::new("inner"));
    let mut entries = Vec::new();
    let opened = open_confined_stepwise(&root, &root.join("alias/data.txt"), |entry| {
        entries.push(entry.to_path_buf());
    });
    assert_eq!(text_of(opened), "inside");
    assert_eq!(
        entries,
        [
            root.join("alias"),
            root.join("inner"),
            root.join("inner/data.txt")
        ],
        "the link is one step, and its target is walked from the root"
    );
}

/// A directory swapped for a link to an outside directory just before the walk
/// steps through it: the step reads the link and lands outside.
#[cfg(unix)]
#[test]
fn confined_open_refuses_a_component_swapped_outside_before_its_step() {
    let scratch = Scratch::with_both_files("swapped-before");
    let root = scratch.root();
    let inner = root.join("inner");
    let refused = open_confined_stepwise(&root, &inner.join("data.txt"), |entry| {
        if entry == inner {
            swap_out(&scratch);
        }
    });
    assert!(
        matches!(&refused, Err(ConfinedOpenError::Escaped { landing }) if *landing == canonical(&scratch.base.join("outside/data.txt"))),
        "a component swapped outside before its step is refused: {refused:?}"
    );
}

/// The same swap, put back before the last step: the walk already stands in
/// the outside directory, so restoring the name changes nothing.
#[cfg(unix)]
#[test]
fn confined_open_refuses_a_swap_put_back_before_the_last_step() {
    let scratch = Scratch::with_both_files("swapped-back");
    let root = scratch.root();
    let inner = root.join("inner");
    let refused = open_confined_stepwise(&root, &inner.join("data.txt"), |entry| {
        match (entry == inner, entry.ends_with("data.txt")) {
            (true, _) => swap_out(&scratch),
            (false, true) => swap_back(&scratch),
            (false, false) => {}
        }
    });
    assert!(
        matches!(&refused, Err(ConfinedOpenError::Escaped { .. })),
        "a swap put back after the walk followed it is still refused: {refused:?}"
    );
}

/// A directory swapped for an outside link after the walk stepped through it:
/// the walk holds the directory itself, so the read is the inside file and
/// never the file the new link names.
#[cfg(unix)]
#[test]
fn confined_open_reads_the_held_directory_when_a_component_is_swapped_after_its_step() {
    let scratch = Scratch::with_both_files("swapped-after");
    let root = scratch.root();
    let path = root.join("inner/data.txt");
    let opened = open_confined_stepwise(&root, &path, |entry| {
        if entry == path {
            swap_out(&scratch);
        }
    });
    assert_eq!(text_of(opened), "inside");
}

/// Two links naming each other are refused as the loop the platform itself
/// reports, after a bounded number of hops.
#[cfg(unix)]
#[test]
fn confined_open_bounds_a_link_loop() {
    let scratch = Scratch::with_both_files("loop");
    let root = scratch.root();
    scratch.link("root/first", Path::new("second"));
    scratch.link("root/second", Path::new("first"));
    let path = root.join("first");
    let platform = fs::canonicalize(&path)
        .expect_err("the platform refuses a link loop")
        .raw_os_error();
    let refused = open_confined(&root, &path);
    assert!(
        matches!(&refused, Err(ConfinedOpenError::Unreadable(error)) if error.raw_os_error() == platform),
        "a link loop is refused as the platform names it: {refused:?}"
    );
}

/// The hop bound is forty links: a chain of forty is followed, and one more
/// is refused as a loop.
#[cfg(unix)]
#[test]
fn confined_open_follows_forty_links_and_refuses_the_forty_first() {
    let scratch = Scratch::with_both_files("chain");
    let root = scratch.root();
    for hop in 1..=40 {
        let next = format!("hop{}", hop + 1);
        scratch.link(&format!("root/hop{hop}"), Path::new(&next));
    }
    scratch.link("root/hop41", Path::new("inner/data.txt"));
    assert_eq!(
        text_of(open_confined(&root, &root.join("hop2"))),
        "inside",
        "hop2 through hop41 is forty links"
    );
    let longest = root.join("hop1");
    let platform = fs::canonicalize(&longest)
        .expect_err("the platform refuses forty-one links")
        .raw_os_error();
    let refused = open_confined(&root, &longest);
    assert!(
        matches!(&refused, Err(ConfinedOpenError::Unreadable(error)) if error.raw_os_error() == platform),
        "a forty-first link is refused as the platform names a loop: {refused:?}"
    );
}

/// Move `root/inner` aside and leave a link to `outside` in its place.
#[cfg(unix)]
fn swap_out(scratch: &Scratch) {
    let inner = scratch.base.join("root/inner");
    fs::rename(&inner, scratch.base.join("root/held"))
        .unwrap_or_else(|error| panic!("the inside directory should move aside: {error}"));
    scratch.link("root/inner", &scratch.base.join("outside"));
}

/// Remove the link and put `root/inner` back.
#[cfg(unix)]
fn swap_back(scratch: &Scratch) {
    let inner = scratch.base.join("root/inner");
    fs::remove_file(&inner)
        .unwrap_or_else(|error| panic!("the outside link should be removed: {error}"));
    fs::rename(scratch.base.join("root/held"), &inner)
        .unwrap_or_else(|error| panic!("the inside directory should move back: {error}"));
}
