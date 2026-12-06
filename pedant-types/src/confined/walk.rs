//! The Unix confined open: one step per entry, each relative to a held
//! directory, and no link ever followed by name.
//!
//! The walk keeps the absolute names of the directories from the filesystem
//! root down to where it stands, and a handle for each one it stepped into.
//! A link is read, never opened, and its target walked as entries of its own:
//! a relative target from the link's directory, an absolute one from the
//! filesystem root, and `..` by leaving the directory the walk itself entered
//! rather than by asking the filesystem for a parent. Where the walk lands is
//! therefore the names it stepped through, whatever the tree did meanwhile,
//! and that is what is held to the root.
//!
//! The root and its ancestors are the one place a name is trusted. The caller
//! names the root, so a directory on the root's own path is opened by name
//! when the walk first needs a handle there, and never stepped through.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::os::unix::ffi::OsStringExt;
use std::path::{Component, Path, PathBuf};

use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::fs::{Mode, OFlags, openat, readlinkat};
use rustix::io::Errno;

use super::error::ConfinedOpenError;

/// The most links one open follows: Linux's own bound, so a chain the kernel
/// would resolve is not refused here.
const MAX_LINK_HOPS: usize = 40;

/// How a directory the walk steps through is opened: never through a link,
/// and never inherited by a spawned child.
///
/// Where the platform offers `O_PATH`, the handle is for lookup only, so a
/// directory that may be searched but not listed is still walked, as a
/// resolution by name would walk it.
#[cfg(any(target_os = "linux", target_os = "android", target_os = "freebsd"))]
const DIRECTORY: OFlags = OFlags::PATH
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// How a directory the walk steps through is opened: never through a link,
/// and never inherited by a spawned child.
#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "freebsd")))]
const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// How the file the walk ends on is opened: for reading, never through a link.
const FILE: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// One entry still to walk.
enum Step {
    /// Step into the named entry of the directory the walk stands in.
    Name(OsString),
    /// Leave the directory the walk stands in, from a link target's `..`.
    Parent,
}

/// Open `path` by walking it from the filesystem root, and admit the file only
/// when the entries walked land inside `root`.
pub(super) fn open<Before: FnMut(&Path)>(
    root: &Path,
    path: &Path,
    before_step: Before,
) -> Result<File, ConfinedOpenError> {
    let mut walk = Walk {
        root,
        root_names: names_of(root),
        names: Vec::new(),
        held: None,
        above: Vec::new(),
        pending: Vec::new(),
        hops_left: MAX_LINK_HOPS,
        before_step,
    };
    walk.queue(path);
    walk.run()
}

/// The walk in progress.
struct Walk<'request, Before> {
    /// The canonical root the landing is held to.
    root: &'request Path,
    /// The root's own components, below the filesystem root.
    root_names: Box<[&'request OsStr]>,
    /// The components from the filesystem root down to where the walk stands.
    names: Vec<OsString>,
    /// The handle of the directory the walk stands in, once it holds one.
    held: Option<OwnedFd>,
    /// Handles of the directories above `held` the walk stepped into, the
    /// nearest last. Every directory above those is on the root's own path.
    above: Vec<OwnedFd>,
    /// The entries still to walk, the next one last.
    pending: Vec<Step>,
    /// How many more links this open may follow.
    hops_left: usize,
    /// Told each entry just before the walk steps through it.
    before_step: Before,
}

impl<Before: FnMut(&Path)> Walk<'_, Before> {
    /// Walk every pending entry, and open the last one as the file.
    fn run(mut self) -> Result<File, ConfinedOpenError> {
        while let Some(step) = self.pending.pop() {
            let opened = match step {
                Step::Name(name) => self.step(name)?,
                Step::Parent => {
                    self.leave();
                    None
                }
            };
            if let Some(file) = opened {
                return Ok(file);
            }
        }
        Err(ConfinedOpenError::Unreadable(std::io::Error::new(
            std::io::ErrorKind::IsADirectory,
            format!(
                "{} names a directory, not a file",
                self.location().display()
            ),
        )))
    }

    /// Step through one named entry: into it when entries follow, open it as
    /// the file when none do, and walk its target when it is a link.
    fn step(&mut self, name: OsString) -> Result<Option<File>, ConfinedOpenError> {
        let last = self.pending.is_empty();
        if !last && self.on_root_path(&name) {
            self.names.push(name);
            return Ok(None);
        }
        let entry = self.location().join(&name);
        (self.before_step)(&entry);
        if last && !entry.starts_with(self.root) {
            return Err(ConfinedOpenError::Escaped { landing: entry });
        }
        let flags = match last {
            true => FILE,
            false => DIRECTORY,
        };
        match openat(self.directory()?, &name, flags, Mode::empty()) {
            Ok(handle) if last => Ok(Some(File::from(handle))),
            Ok(handle) => {
                self.enter(name, handle);
                Ok(None)
            }
            Err(refused) => self.follow(&name, refused).map(|()| None),
        }
    }

    /// Whether `name`, entered from where the walk stands, is still on the
    /// root's own path and needs no handle yet.
    fn on_root_path(&self, name: &OsStr) -> bool {
        self.held.is_none() && self.root_names.get(self.names.len()) == Some(&name)
    }

    /// The handle of the directory the walk stands in.
    ///
    /// Opened by name only when the walk holds none, which is only on the
    /// root's own path.
    fn directory(&mut self) -> Result<BorrowedFd<'_>, ConfinedOpenError> {
        let handle = match self.held.take() {
            Some(handle) => handle,
            None => {
                rustix::fs::open(self.location(), DIRECTORY, Mode::empty()).map_err(unreadable)?
            }
        };
        let held: &OwnedFd = self.held.insert(handle);
        Ok(held.as_fd())
    }

    /// Stand in the directory `handle` holds, entered as `name`.
    fn enter(&mut self, name: OsString, handle: OwnedFd) {
        self.names.push(name);
        if let Some(parent) = self.held.replace(handle) {
            self.above.push(parent);
        }
    }

    /// Leave the directory the walk stands in for the one it entered from.
    /// The filesystem root is its own parent.
    fn leave(&mut self) {
        self.names.pop();
        self.held = self.above.pop();
    }

    /// Walk the target of the link `name`, or report the refused open when it
    /// is no link.
    ///
    /// The open is what tried the entry first, so its refusal is the answer
    /// for anything that is not a link: a missing file, a denied permission,
    /// or a file where a directory was needed.
    fn follow(&mut self, name: &OsStr, refused: Errno) -> Result<(), ConfinedOpenError> {
        let target = match readlinkat(self.directory()?, name, Vec::new()) {
            Ok(target) => PathBuf::from(OsString::from_vec(target.into_bytes())),
            Err(_) => return Err(unreadable(refused)),
        };
        self.hops_left = self
            .hops_left
            .checked_sub(1)
            .ok_or_else(|| unreadable(Errno::LOOP))?;
        if target.as_os_str().is_empty() {
            return Err(unreadable(Errno::NOENT));
        }
        if target.has_root() {
            self.names.clear();
            self.held = None;
            self.above.clear();
        }
        self.queue(&target);
        Ok(())
    }

    /// Put every entry of `path` ahead of the entries still pending.
    fn queue(&mut self, path: &Path) {
        let steps = path
            .components()
            .rev()
            .filter_map(|component| match component {
                Component::Normal(name) => Some(Step::Name(name.to_os_string())),
                Component::ParentDir => Some(Step::Parent),
                Component::RootDir | Component::CurDir | Component::Prefix(_) => None,
            });
        self.pending.extend(steps);
    }

    /// The absolute path of the directory the walk stands in.
    fn location(&self) -> PathBuf {
        let mut location = PathBuf::from("/");
        location.extend(&self.names);
        location
    }
}

/// The components of an absolute path below the filesystem root.
fn names_of(path: &Path) -> Box<[&OsStr]> {
    path.components()
        .filter_map(|component| match component {
            Component::Normal(name) => Some(name),
            Component::RootDir
            | Component::CurDir
            | Component::ParentDir
            | Component::Prefix(_) => None,
        })
        .collect()
}

/// One refused system call, as the unreadable entry it is.
fn unreadable(errno: Errno) -> ConfinedOpenError {
    ConfinedOpenError::Unreadable(errno.into())
}
