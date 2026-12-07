//! Reading indexed files again: what one read finds, and how it changes the
//! crates' results and the degraded marks.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;
use std::path::Path;

use pedant_core::SemanticContext;

use super::config::WorkspaceConfig;
use super::crate_index::{Analyzed, CrateIndex, analyze_role};
use super::error::IndexError;
use super::layout::FileRole;

/// One file to read again, under the workspace config, and how to load the
/// semantic workspace if the file needs it.
pub(super) struct Reread<'a, L> {
    /// The workspace config, with its path overrides.
    pub(super) config: &'a WorkspaceConfig,
    /// The file.
    pub(super) path: &'a Path,
    /// Loads the semantic workspace.
    pub(super) load: L,
}

impl<L: FnOnce() -> Option<SemanticContext>> Reread<'_, L> {
    /// Read the file again and bring `crates` and `degraded` in line.
    ///
    /// A result replaces the last one and withdraws the file's mark. A path
    /// that holds nothing indexed takes every result and mark at or below it
    /// out. `semantic` holds the workspace once one file has loaded it, for
    /// the rest of a pass to share. Gives back the name of each crate that
    /// changed, or why the file could not be read; a file that could not be
    /// read keeps its last result.
    pub(super) fn apply(
        self,
        crates: &mut BTreeMap<Box<str>, CrateIndex>,
        degraded: &mut BTreeMap<Box<str>, Box<str>>,
        semantic: &mut Option<Option<SemanticContext>>,
    ) -> Result<BTreeSet<Box<str>>, IndexError> {
        let path = self.path;
        match self.reanalyze(crates, semantic)? {
            Reanalyzed::Held(owner, analyzed) => Ok(hold(crates, degraded, path, owner, analyzed)),
            Reanalyzed::Gone => Ok(drop_at_or_below(crates, degraded, path)),
        }
    }

    /// Analyze the file under the crate that owns it. Only a Rust file the
    /// path overrides leave in loads the semantic workspace.
    fn reanalyze(
        self,
        crates: &BTreeMap<Box<str>, CrateIndex>,
        semantic: &mut Option<Option<SemanticContext>>,
    ) -> Result<Reanalyzed, IndexError> {
        let Some((owner, role)) = locate(crates, self.path) else {
            return Ok(Reanalyzed::Gone);
        };
        let load = self.load;
        let loaded = move || semantic.get_or_insert_with(load).as_ref();
        match analyze_role(role, self.path, self.config, loaded) {
            Ok(Some(analyzed)) => Ok(Reanalyzed::Held(owner, analyzed)),
            Ok(None) => Ok(Reanalyzed::Gone),
            Err(error) if error.names_a_vanished_path() => Ok(Reanalyzed::Gone),
            Err(error) => Err(error),
        }
    }
}

/// What reading one file again found.
enum Reanalyzed {
    /// The file has a result, owned by the named crate.
    Held(Box<str>, Analyzed),
    /// Nothing at the path is indexed: no crate holds it, a path override
    /// keeps it out, or it was gone when it was read.
    Gone,
}

/// Store `analyzed` as the result of `path` in `owner`, withdraw the path's
/// mark, and give back the crate that changed.
///
/// A script whose style could not be judged is stored all the same, for its
/// capabilities, and marked again with the reason.
fn hold(
    crates: &mut BTreeMap<Box<str>, CrateIndex>,
    degraded: &mut BTreeMap<Box<str>, Box<str>>,
    path: &Path,
    owner: Box<str>,
    analyzed: Analyzed,
) -> BTreeSet<Box<str>> {
    let key: Box<str> = path.to_string_lossy().into();
    degraded.remove(&key);
    let Some(crate_index) = crates.get_mut(&owner) else {
        return BTreeSet::new();
    };
    if let Some(unjudged) = crate_index.insert(key.clone(), analyzed) {
        degraded.insert(key, unjudged.to_string().into_boxed_str());
    }
    BTreeSet::from([owner])
}

/// Drop every result and degraded mark at or below `path`, and give back the
/// name of each crate that lost a result.
pub(super) fn drop_at_or_below(
    crates: &mut BTreeMap<Box<str>, CrateIndex>,
    degraded: &mut BTreeMap<Box<str>, Box<str>>,
    path: &Path,
) -> BTreeSet<Box<str>> {
    let path_lossy = path.to_string_lossy();
    for key in keys_at_or_below(degraded, path, &path_lossy) {
        degraded.remove(&key);
    }
    crates
        .iter_mut()
        .filter_map(|(name, crate_index)| {
            let gone = keys_at_or_below(&crate_index.files, path, &path_lossy);
            gone.iter().for_each(|key| {
                crate_index.remove(key);
            });
            (!gone.is_empty()).then(|| name.clone())
        })
        .collect()
}

/// The crate that holds `path`, and what the file is to it.
///
/// A build script belongs to the crate whose manifest names it, wherever it
/// lives. Any other file belongs to the deepest crate root whose layout holds
/// it; the package boundary already keeps a parent crate from claiming a
/// nested package's files.
fn locate(crates: &BTreeMap<Box<str>, CrateIndex>, path: &Path) -> Option<(Box<str>, FileRole)> {
    crates
        .iter()
        .filter_map(|(name, crate_index)| {
            crate_index
                .layout
                .role(path)
                .map(|role| (name, role, crate_index.layout.root().components().count()))
        })
        .max_by_key(|(_, role, depth)| (*role == FileRole::BuildScript, *depth))
        .map(|(name, role, _)| (name.clone(), role))
}
/// The keys of `map` that name `path`, spelled `text`, or a path below it.
///
/// Found by range: every key that starts with `text` sorts in one run from
/// `text` onwards, and the component check drops a sibling such as `src/a0`
/// that shares the text of `src/a` without lying below it.
fn keys_at_or_below<V>(map: &BTreeMap<Box<str>, V>, path: &Path, text: &str) -> Vec<Box<str>> {
    map.range::<str, _>((Bound::Included(text), Bound::Unbounded))
        .map(|(key, _)| key)
        .take_while(|key| key.starts_with(text))
        .filter(|key| Path::new(key.as_ref()).starts_with(path))
        .cloned()
        .collect()
}
