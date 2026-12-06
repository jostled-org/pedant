//! The repository's ignore rules: one owner for the corpus walk and the live
//! key.
//!
//! Three files state the rules, and they do not reach equally far. A `.ignore`
//! file is ripgrep's convention rather than git's, and it applies to everything
//! beneath its directory, nested repositories included. A `.gitignore` file and
//! a repository's `.git/info/exclude` are git's, and git reads them for one
//! repository only: an outer repository's rules stop at a directory that holds
//! its own `.git`, which is what `git check-ignore` answers inside it. The root
//! is a repository whether it holds a `.git` or not, so a tree that is not a
//! checkout still answers to its own `.gitignore`.
//!
//! Precedence is ripgrep's. The innermost `.ignore` that matches decides. Where
//! none does, the innermost `.gitignore` of the path's own repository decides,
//! and where none of those does, that repository's `info/exclude`. A directory
//! the rules ignore is not entered, so nothing beneath it is admitted whatever a
//! deeper rule says: a whitelist cannot reach into an ignored directory, in git
//! or here.
//!
//! The `ignore` crate's walker states the same precedence, but it cannot stop
//! git's rules at a nested repository and still apply them at a root with no
//! `.git`: its `require_git` switch does both or neither. So the rules are
//! compiled here, by the crate's own `.gitignore` parser, and the walk asks them
//! through its entry filter. The walk and a live update then ask one owner one
//! question, and cannot disagree about which files a repository ignores.

use std::collections::BTreeMap;
use std::fs::{self, FileType};
use std::io;
use std::mem;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ignore::gitignore::{Gitignore, GitignoreBuilder};

use super::source::{EXCLUDE_FILE, GITIGNORE_FILE, IGNORE_FILE, REPOSITORY_MARKER};

/// The prefix a `.git` file states its repository's real directory with.
const GITDIR_PREFIX: &str = "gitdir: ";

/// The rules one repository root states, compiled one directory at a time.
///
/// A directory's rules are read the first time a path beneath it is asked
/// about and held afterwards, so a walk reads each rule file once and a live
/// index reads each once for the life of the rules. Held is also what makes a
/// reopening necessary: an edit to a rule file is not seen by rules that had
/// already read it.
pub(crate) struct IgnoreRules {
    root: PathBuf,
    directories: BTreeMap<PathBuf, Directory>,
    refusals: Vec<ignore::Error>,
}

/// What one directory is to the rules.
#[derive(Clone)]
enum Directory {
    /// The directory, or one above it, is ignored: so is everything beneath.
    Ignored,
    /// The directory is entered, and these are the rules its entries answer to.
    Entered(Arc<Layer>),
}

/// The rules one entered directory adds to those above it.
struct Layer {
    /// Its `.ignore` file's rules.
    ignore: Gitignore,
    /// Its `.gitignore` file's rules.
    gitignore: Gitignore,
    /// Its exclude file's rules, where the directory is a repository root.
    /// Present for the root whether or not it holds a `.git`.
    exclude: Option<Gitignore>,
    /// The layer of the directory above it, absent only at the root.
    parent: Option<Arc<Layer>>,
}

impl IgnoreRules {
    /// The rules of the repository rooted at `root`, with nothing read yet.
    pub(crate) fn opened(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
            directories: BTreeMap::new(),
            refusals: Vec::new(),
        }
    }

    /// Whether the rules leave one repository-relative path out of the corpus.
    ///
    /// A path beneath an ignored directory is ignored, whatever its own name
    /// matches. The root itself is never ignored.
    pub(crate) fn ignores(&mut self, relative: &Path, is_dir: bool) -> bool {
        let Some(parent) = relative.parent() else {
            return false;
        };
        match self.directory(parent) {
            Directory::Ignored => true,
            Directory::Entered(layer) => layer.ignores(&self.root.join(relative), is_dir),
        }
    }

    /// Every rule source the rules could not read, handed over once.
    ///
    /// A source that is not there is no refusal: most directories hold no
    /// rule file. A source that is there and cannot be read, or holds a line
    /// that is not a rule, is one, and the walk records it as an issue against
    /// that file. A live update leaves these unread, because the rebuild it
    /// forces re-reads the same files and records the same refusals; they are
    /// held no longer than the rules, which read each directory once.
    pub(crate) fn refusals(&mut self) -> Vec<ignore::Error> {
        mem::take(&mut self.refusals)
    }

    /// The rules one directory's entries answer to, read on first use.
    fn directory(&mut self, relative: &Path) -> Directory {
        if let Some(held) = self.directories.get(relative) {
            return held.clone();
        }
        let reached = self.reached(relative);
        self.directories
            .insert(relative.to_path_buf(), reached.clone());
        reached
    }

    /// What one directory not yet held is, given the directories above it.
    fn reached(&mut self, relative: &Path) -> Directory {
        let path = self.root.join(relative);
        let Some(parent) = relative.parent() else {
            return Directory::Entered(self.layer(&path, None));
        };
        match self.directory(parent) {
            Directory::Ignored => Directory::Ignored,
            Directory::Entered(above) if above.ignores(&path, true) => Directory::Ignored,
            Directory::Entered(above) => Directory::Entered(self.layer(&path, Some(above))),
        }
    }

    /// One entered directory's own rules.
    ///
    /// A directory that states no rule and is no repository adds nothing to the
    /// layer above it, so it shares that one: most directories hold no rule
    /// file, and a chain one layer per directory deep would be walked on every
    /// question for nothing.
    fn layer(&mut self, path: &Path, parent: Option<Arc<Layer>>) -> Arc<Layer> {
        let ignore = self.compiled(path, &path.join(IGNORE_FILE));
        let gitignore = self.compiled(path, &path.join(GITIGNORE_FILE));
        let exclude = self.repository(path, parent.is_none());
        let states_nothing = ignore.is_empty() && gitignore.is_empty() && exclude.is_none();
        match (parent, states_nothing) {
            (Some(above), true) => above,
            (parent, _) => Arc::new(Layer {
                ignore,
                gitignore,
                exclude,
                parent,
            }),
        }
    }

    /// The exclude rules of the repository rooted at `directory`, if it is one.
    ///
    /// The root is one whatever it holds, and its exclude file is read only
    /// where it holds a `.git`. Any other directory is one exactly where it
    /// holds a `.git`.
    fn repository(&mut self, directory: &Path, root: bool) -> Option<Gitignore> {
        let marker = directory.join(REPOSITORY_MARKER);
        match (self.marker(&marker), root) {
            (Some(kind), _) => Some(self.exclude(directory, &marker, kind)),
            (None, true) => Some(Gitignore::empty()),
            (None, false) => None,
        }
    }

    /// What kind of entry one `.git` is, if there is one.
    ///
    /// A `.git` that cannot be asked about is recorded and read as absent: the
    /// outer rules then reach beneath it, and the refusal says why.
    fn marker(&mut self, marker: &Path) -> Option<FileType> {
        match fs::metadata(marker) {
            Ok(metadata) => Some(metadata.file_type()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => {
                self.refusals.push(io_refusal(marker, error));
                None
            }
        }
    }

    /// One repository's exclude rules, wherever its git directory keeps them.
    fn exclude(&mut self, directory: &Path, marker: &Path, kind: FileType) -> Gitignore {
        match common_directory(directory, marker, kind) {
            Ok(common) => self.compiled(directory, &common.join(EXCLUDE_FILE)),
            Err(refusal) => {
                self.refusals.push(refusal);
                Gitignore::empty()
            }
        }
    }

    /// The rules one file states for the directory that governs them.
    ///
    /// A file that is not there states none. A line that is not a rule is
    /// recorded and the file's other lines still apply, as git applies them.
    fn compiled(&mut self, directory: &Path, file: &Path) -> Gitignore {
        let mut builder = GitignoreBuilder::new(directory);
        match builder.add(file) {
            Some(refusal) if absent(&refusal) => return Gitignore::empty(),
            Some(refusal) => self.refusals.push(refusal),
            None => (),
        }
        match builder.build() {
            Ok(rules) => rules,
            Err(refusal) => {
                self.refusals.push(refusal);
                Gitignore::empty()
            }
        }
    }
}

impl Layer {
    /// Whether one path in this layer's directory is ignored.
    fn ignores(&self, path: &Path, is_dir: bool) -> bool {
        let stated = self
            .chain()
            .map(|layer| layer.ignore.matched(path, is_dir))
            .find(|stated| !stated.is_none());
        match stated {
            Some(stated) => stated.is_ignore(),
            None => self.git_ignores(path, is_dir),
        }
    }

    /// Whether git's rules ignore one path, read up to its repository's root.
    fn git_ignores(&self, path: &Path, is_dir: bool) -> bool {
        std::iter::successors(Some(self), |layer| layer.repository_parent())
            .map(|layer| layer.git_stated(path, is_dir))
            .find(|stated| !stated.is_none())
            .is_some_and(|stated| stated.is_ignore())
    }

    /// What this layer's own git rules say about one path.
    fn git_stated<'rules>(
        &'rules self,
        path: &Path,
        is_dir: bool,
    ) -> ignore::Match<&'rules ignore::gitignore::Glob> {
        let stated = self.gitignore.matched(path, is_dir);
        match &self.exclude {
            Some(exclude) => stated.or(exclude.matched(path, is_dir)),
            None => stated,
        }
    }

    /// This layer and every layer above it, innermost first.
    fn chain(&self) -> impl Iterator<Item = &Self> {
        std::iter::successors(Some(self), |layer| layer.parent.as_deref())
    }

    /// The layer above this one, while it is still this repository's.
    fn repository_parent(&self) -> Option<&Self> {
        match self.exclude {
            Some(_) => None,
            None => self.parent.as_deref(),
        }
    }
}

/// Whether one refusal says only that the file was not there.
fn absent(refusal: &ignore::Error) -> bool {
    refusal
        .io_error()
        .is_some_and(|error| error.kind() == io::ErrorKind::NotFound)
}

/// The directory a repository keeps its exclude file beneath.
///
/// A `.git` directory is its own. A `.git` file names the real one, relative
/// to the directory that holds it where the name is relative; a linked
/// worktree's real directory then names, in its `commondir` file, the one it
/// shares with the main checkout, and that shared one holds the exclude file.
fn common_directory(
    directory: &Path,
    marker: &Path,
    kind: FileType,
) -> Result<PathBuf, ignore::Error> {
    if kind.is_dir() {
        return Ok(marker.to_path_buf());
    }
    let stated = first_line(marker)?;
    let named = stated
        .strip_prefix(GITDIR_PREFIX)
        .ok_or_else(|| malformed(marker))?;
    let git_directory = directory.join(named);
    let commondir = git_directory.join("commondir");
    match fs::read_to_string(&commondir) {
        Ok(text) => Ok(git_directory.join(leading(&text))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(git_directory),
        Err(error) => Err(io_refusal(&commondir, error)),
    }
}

/// The first line of one small git control file, without its line ending.
fn first_line(path: &Path) -> Result<Box<str>, ignore::Error> {
    let text = fs::read_to_string(path).map_err(|error| io_refusal(path, error))?;
    Ok(Box::from(leading(&text)))
}

/// The first line of one control file's text, trailing whitespace removed.
///
/// An empty file states an empty line, which names no directory: the caller
/// then reads the exclude file of a path that holds none.
fn leading(text: &str) -> &str {
    match text.lines().next() {
        Some(line) => line.trim_end(),
        None => "",
    }
}

/// The refusal a `.git` file that names no git directory states.
fn malformed(marker: &Path) -> ignore::Error {
    io_refusal(
        marker,
        io::Error::new(
            io::ErrorKind::InvalidData,
            "a .git file that does not begin with `gitdir: `",
        ),
    )
}

/// One I/O refusal, against the path it was met at.
fn io_refusal(path: &Path, error: io::Error) -> ignore::Error {
    ignore::Error::WithPath {
        path: path.to_path_buf(),
        err: Box::new(ignore::Error::Io(error)),
    }
}
