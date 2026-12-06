//! Checking and recording the authority files one build selected projects from.
//!
//! Every authority a selection accounts for is read once more after its
//! project loaded, so the index's identity carries the manifests that decide
//! which sources a project reaches. A manifest the loader already parsed is
//! identified by the bytes it parsed; one the check finds gone, replaced, or
//! outside the root changed during the build and refuses it.

use std::collections::BTreeSet;
use std::sync::Arc;

use super::error::CodeIntelligenceError;
use super::issue::{IndexIssue, IssueCode, IssueScope, IssueStage};
use super::limits::CodeIntelligenceLimits;
use super::path::CanonicalRoot;
use super::read;
use super::seal::AdmittedAuthority;
use super::slice::Selection;

/// What one build is writing down as it selects projects.
///
/// One value rather than a pair, so the two collections travel to
/// [`record_authorities`] under their own names. Held inside this profile
/// rather than in the signature above: the profile that links no graph producer
/// writes nothing down, and a context it is handed and never reads is a context
/// its compiler stops checking.
pub(super) struct BuildRecords<'records> {
    /// What the build could not do.
    pub(super) issues: &'records mut Vec<IndexIssue>,
    /// Every authority file this build read and hashed.
    pub(super) admitted: &'records mut Vec<AdmittedAuthority>,
}

/// Check and record every authority one selection accounts for, each one once.
///
/// A claimed package manifest and the authority that selected the project are
/// the same path whenever the authority sits at its own package's root, which
/// is the ordinary case for a root `Cargo.toml` or `go.mod`. The claim set
/// answers whether this build already recorded a path, so one selected
/// authority costs one check rather than two — and states one issue rather than
/// two when it cannot be read at all.
pub(super) fn record_authorities(
    root: &CanonicalRoot,
    selection: &Selection,
    authority: &Arc<str>,
    limits: CodeIntelligenceLimits,
    claimed: &mut BTreeSet<Arc<str>>,
    records: &mut BuildRecords<'_>,
) -> Result<(), CodeIntelligenceError> {
    for path in selection.claimed.iter().chain([authority]) {
        if claimed.insert(Arc::clone(path)) {
            let parsed = selection
                .parsed
                .iter()
                .find(|manifest| manifest.path == *path)
                .map(|manifest| &manifest.digest);
            record_authority(root, path, parsed, limits, records)?;
        }
    }
    Ok(())
}

/// Check one selected authority file and retain the digest of the bytes the
/// index was built from.
///
/// The manifests are part of the index's identity: a workspace member added to
/// a `[workspace]` list changes which sources the project reaches without
/// changing one byte of any source that was already admitted.
///
/// The read here checks the file: that it resolves inside the root and fits
/// the byte ceiling. Its bytes are the identity only of a manifest no loader
/// parsed. A manifest the loader parsed is identified by the digest of the
/// bytes it parsed, because this read comes later and can see an edit made in
/// between — and a revision of the edited bytes over slices of the original
/// ones names a tree that never existed. A live index that then refuses the
/// next rebuild keeps that revision as its last good one.
///
/// The stage is pinned and the code is the refusal's own. `resolve` and
/// `bounded` state four different things — an escaping link, a malformed path,
/// a manifest past the byte ceiling, and a read that failed — and the one
/// classification table already separates them. Recording all four as
/// `authority_unreadable` left an operator filtering on `capacity_refused`
/// unable to see a manifest that blew a ceiling.
///
/// A manifest the loader parsed and this read cannot read, finds replaced, or
/// finds resolving outside the root is refused instead, as [`edited_refusal`]
/// refuses: the loader read it moments ago, so it was removed or replaced
/// during the build, and recording that beside the projects the loader built
/// from it would name a tree that never existed.
fn record_authority(
    root: &CanonicalRoot,
    path: &Arc<str>,
    parsed: Option<&[u8; 32]>,
    limits: CodeIntelligenceLimits,
    records: &mut BuildRecords<'_>,
) -> Result<(), CodeIntelligenceError> {
    let read = root.resolve(path).and_then(|canonical| {
        read::bounded(
            root.as_path(),
            &canonical,
            (path, limits.repository.max_source_file_bytes),
        )
    });
    match (read, parsed) {
        (Ok(bytes), held) => records.admitted.push(AdmittedAuthority {
            path: Arc::clone(path),
            digest: authority_digest(held, &bytes),
        }),
        (
            Err(
                error @ (CodeIntelligenceError::SourceRead { .. }
                | CodeIntelligenceError::SourceReplaced { .. }
                | CodeIntelligenceError::SymlinkEscape { .. }),
            ),
            Some(_),
        ) => {
            return Err(CodeIntelligenceError::Project {
                authority: Box::from(&**path),
                stage: IssueStage::Authority,
                reason: format!("the manifest changed after the loader parsed it: {error}")
                    .into_boxed_str(),
            });
        }
        (Err(error), _) => records.issues.push(IndexIssue::recorded(
            IssueScope::Project {
                authority: Arc::clone(path),
            },
            IssueStage::Authority,
            IssueCode::of(&error),
            Arc::from(error.to_string()),
        )),
    }
    Ok(())
}

/// The digest one authority is identified by: the bytes the loader parsed
/// when it parsed them, else the bytes this build's check read.
fn authority_digest(parsed: Option<&[u8; 32]>, read: &[u8]) -> [u8; 32] {
    match parsed {
        Some(digest) => *digest,
        None => read::digest(read),
    }
}
