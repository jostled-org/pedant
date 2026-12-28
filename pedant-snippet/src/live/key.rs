//! What one reported path is to this repository, before a batch folds it.
//!
//! A path is keyed, discarded, unrecognized, or beneath the
//! root with no repository spelling at all — and that last answer used to be
//! folded into "discarded". The corpus walk records exactly that refusal as an
//! issue against the file it names, so a live update that discarded it left the
//! two readers of one tree disagreeing about the same name: a newly created
//! unkeyable name was an issue in a rebuild and invisible to a live update, and
//! because it selected nothing it triggered no rebuild that would have recorded
//! it.
//!
//! The order of the tests is what makes them cheap. Confinement, the rule
//! sources, the hard exclusions, and the corpus role are string comparisons
//! over a path this index has already spelled, so a write inside a build
//! directory costs no file read and no `stat`. Only a source that survives all
//! of them is measured against the ignore rules.

use std::path::{Component, Path};

use pedant_types::Language;

use crate::index::{
    CanonicalRoot, EXCLUDED_DIRECTORIES, IgnoreRules, RuleSource, authority_language, recognized,
    resolves, rule_source,
};

use super::change::ChangeRole;

/// What normalization made of one reported path.
pub(super) enum Keyed {
    /// Not this repository's, or in a place the walk never enters: outside the
    /// root, or inside a hard exclusion.
    Discarded,
    /// A repository key and the role that path plays in the corpus.
    Admitted {
        /// The normalized repository spelling.
        relative: Box<str>,
        /// What the path is to the corpus.
        role: ChangeRole,
    },
    /// A name that is no corpus member: not one the corpus reads, or one the
    /// repository's ignore rules keep out. It may name a directory, whose files
    /// can be members. [`Directories`](super::directory::Directories) decides.
    Unrecognized {
        /// The normalized repository spelling.
        relative: Box<str>,
    },
    /// A `.git` entry: where a repository's git rules stop. Whether a report
    /// about it changes the rules depends on what the report says happened,
    /// which only the batch settles.
    Boundary {
        /// The normalized repository spelling.
        relative: Box<str>,
    },
    /// A name beneath the root, in a directory the walk enters, that this index
    /// has no repository spelling for at all.
    Unkeyable,
}

/// The repository key and corpus role one reported path has, if it has one.
///
/// Discarded for a path outside the root and one inside a hard exclusion. A
/// rebuild would reach exactly the same conclusion about either, and reaching
/// it here costs no rebuild. A name the index would never admit, or one the
/// ignore rules keep out, is unrecognized, because it may be a directory's.
///
/// A stated refusal is none of those. The `Result` is read rather than
/// discarded, because a path escape and a name with no UTF-8 spelling are
/// refusals this repository owns rather than facts about somebody else's tree.
pub(super) fn keyed(root: &CanonicalRoot, rules: &mut IgnoreRules, path: &Path) -> Keyed {
    match root.relative(path) {
        Ok(None) => Keyed::Discarded,
        Ok(Some(relative)) => keyable(rules, relative),
        Err(_) => unkeyable(root, path),
    }
}

/// What one path with a repository spelling is to this batch.
///
/// The key comes back owned but unshared. A batch of a checkout's size names
/// most paths more than once, and the shared key is taken only where the batch
/// does not already hold the path — so a second report about one file costs a
/// lookup rather than a second copy of its name.
fn keyable(rules: &mut IgnoreRules, relative: Box<str>) -> Keyed {
    match rule_source(&relative) {
        Some((source, directory)) => ruled(source, excluded(directory.split('/')), relative),
        None => corpus_member(rules, relative),
    }
}

/// What one rule source is to this batch.
///
/// Its directory, not its own name, is asked the hard exclusions: a `.git`
/// entry is named by a segment those exclusions refuse, and it is still the
/// entry that decides where the directory above it stops answering to outer
/// rules. A rule source inside an excluded directory is one the walk never
/// reads, so it is discarded with that directory.
fn ruled(source: RuleSource, excluded: bool, relative: Box<str>) -> Keyed {
    match (excluded, source) {
        (true, _) => Keyed::Discarded,
        (false, RuleSource::File) => Keyed::Admitted {
            relative,
            role: ChangeRole::Ignore,
        },
        (false, RuleSource::Boundary) => Keyed::Boundary { relative },
    }
}

/// What one path that states no rule is to this batch.
fn corpus_member(rules: &mut IgnoreRules, relative: Box<str>) -> Keyed {
    if excluded(relative.split('/')) {
        return Keyed::Discarded;
    }
    match admitted(rules, &relative) {
        Some(role) => Keyed::Admitted { relative, role },
        None => Keyed::Unrecognized { relative },
    }
}

/// What one name beneath the root with no repository spelling is worth.
///
/// A rebuild, and nothing else. The refusal itself is dropped because the
/// corpus walk re-derives it from the same path and records it as an issue
/// under its own classification — so a live update states the refusal by making
/// that walk happen, rather than by keeping a second copy of the walk's
/// vocabulary here.
///
/// Discarded beneath a hard exclusion, because the walk refuses to enter those
/// directories before it keys anything inside them: a rebuild forced there
/// would record nothing and publish the index it already had.
///
/// The exclusion is asked of the host's own segments, since this is the one
/// path with no repository spelling to ask it of. Absent only where the path is
/// not beneath the root, which the refusal being handled has already ruled out.
fn unkeyable(root: &CanonicalRoot, path: &Path) -> Keyed {
    let Ok(suffix) = path.strip_prefix(root.as_path()) else {
        return Keyed::Discarded;
    };
    if suffix
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Keyed::Discarded;
    }
    match excluded(suffix.components().filter_map(segment)) {
        true => Keyed::Discarded,
        false => Keyed::Unkeyable,
    }
}

/// Whether one path's segments name a directory the walk never enters.
///
/// Asked of a repository spelling where the path has one and of the host's own
/// segments where it does not. The walk refuses those directories before it
/// keys anything inside them, so both readings owe the same answer.
fn excluded<'segment>(mut segments: impl Iterator<Item = &'segment str>) -> bool {
    segments.any(|segment| EXCLUDED_DIRECTORIES.contains(&segment))
}

/// The host's own spelling of one ordinary path segment.
///
/// Absent for a component that is not a plain segment and for one with no UTF-8
/// spelling. Neither can equal an excluded directory's name, which is a UTF-8
/// literal, so neither excludes anything.
fn segment<'path>(component: Component<'path>) -> Option<&'path str> {
    match component {
        Component::Normal(segment) => segment.to_str(),
        _ => None,
    }
}

/// The corpus role one repository path has, unless the walk ignores it.
///
/// The ignore rules are asked of a source and of nothing else. A source is what
/// the rules exist to select, and it is the role a generated tree produces by
/// the thousand: without this test a build script writing into `dist/` admitted
/// every file it wrote and rebuilt the whole repository for an index that came
/// back byte-identical. A source a project loader could compile is kept
/// whatever the rules say; [`loose_and_ignored`] states which those are.
///
/// An authority and a rule source are admitted whatever the rules say, and the
/// asymmetry is deliberate. Those two roles are what *redefine* the corpus, and
/// the rules are a snapshot as they stood: a rule change has to reach the index
/// through the very change that reopens the rules, so rules that had gone stale
/// over their own reload trigger would leave this index following rules the
/// repository has stopped using. Admitting them costs at most one rebuild that
/// publishes the index it already had, and the two conventional authority names
/// are far too few for that to be a storm.
///
/// The questions are the corpus walk's own, asked in the walk's own order: a
/// manifest is an authority whatever its extension says, and everything else
/// is a source only if this build links an inventory for its language. A build
/// without the Python feature therefore rebuilds nothing when a Python file is
/// written, which is the same answer its corpus already gives.
fn admitted(rules: &mut IgnoreRules, relative: &str) -> Option<ChangeRole> {
    let name = relative.rsplit('/').next()?;
    if authority_language(name).is_some() {
        return Some(ChangeRole::Authority);
    }
    let language = recognized(Path::new(relative))?;
    match loose_and_ignored(rules, relative, language) {
        true => None,
        false => Some(ChangeRole::Source),
    }
}

/// Whether one source is ignored and no project loader could admit it anyway.
///
/// The ignore rules decide the loose corpus, not what a compiler sees: a
/// project loader admits an ignored source its compilation closure reaches, so
/// a write to one is a write a rebuild reads. Which ignored sources a closure
/// reaches is not something a path can say. A Rust module may sit anywhere a
/// `#[path]` names, a declared module may not exist yet, and a Go package takes
/// every file in its directory. So every ignored source in a language this
/// build resolves projects for is kept, and only one in a language no project
/// loader reads is left out — the one a rebuild would leave out exactly as the
/// rules do. The language is asked first, because it costs no rule read.
fn loose_and_ignored(rules: &mut IgnoreRules, relative: &str, language: Language) -> bool {
    !(matches!(language, Language::Rust | Language::Go) && resolves(language))
        && rules.ignores(Path::new(relative), false)
}
