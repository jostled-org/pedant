//! The refusal semantic enrichment returns for a workspace that read another
//! text of the file than the one extracted.

/// The loaded semantic workspace holds a different text of the file than the
/// text being extracted.
///
/// The workspace reads each file once, when it loads. A file changed since
/// then has resolved types, positions, and data flows that describe the old
/// text, so enrichment refuses rather than attach them to the new one. Reload
/// the workspace, or analyze the text it holds.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "the semantic workspace holds a different text of {file} than the one analyzed; reload the workspace"
)]
pub struct SemanticSourceMismatch {
    /// The file whose loaded text differs.
    pub file: Box<str>,
}
