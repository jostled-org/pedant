//! Why a source, or the project around it, could not be analyzed.

use std::path::PathBuf;

use crate::ir;

/// Why one source could not be analyzed.
#[derive(Debug, thiserror::Error)]
pub enum AnalyzeError {
    /// `syn` could not parse the Rust source.
    #[error("parse error: {0}")]
    Parse(#[from] syn::Error),
    /// The semantic workspace read another text of the file than the source
    /// given: its answers describe that text, not this one.
    #[error(transparent)]
    SemanticSourceMismatch(#[from] ir::SemanticSourceMismatch),
}

/// Failure modes for the lint pipeline (I/O, parse, config).
#[derive(Debug, thiserror::Error)]
pub enum LintError {
    /// Disk I/O failure reading source or config.
    #[error("IO error: {0}")]
    IoError(#[from] std::io::Error),
    /// `syn` could not parse the Rust source.
    #[error("parse error: {0}")]
    ParseError(#[from] syn::Error),
    /// The semantic workspace read another text of the file than the source.
    #[error(transparent)]
    SemanticSourceMismatch(#[from] ir::SemanticSourceMismatch),
    /// TOML syntax or schema error in a config file.
    #[error("TOML parse error: {0}")]
    TomlParseError(#[from] toml::de::Error),
    /// A package's explicit workspace manifest could not be read.
    #[error("failed to read pointed workspace manifest {path}: {source}")]
    PointedWorkspaceRead {
        /// The `Cargo.toml` selected by `package.workspace`.
        path: PathBuf,
        /// The filesystem failure.
        #[source]
        source: std::io::Error,
    },
    /// A package's explicit workspace manifest is not valid TOML.
    #[error("failed to parse pointed workspace manifest {path}: {source}")]
    PointedWorkspaceParse {
        /// The `Cargo.toml` selected by `package.workspace`.
        path: PathBuf,
        /// The TOML parser failure.
        #[source]
        source: toml::de::Error,
    },
    /// A package's explicit workspace manifest lacks its required table.
    #[error("pointed workspace manifest {path} does not declare [workspace]")]
    PointedWorkspaceDeclarationMissing {
        /// The `Cargo.toml` selected by `package.workspace`.
        path: PathBuf,
    },
    /// A package's explicit workspace pointer is not a TOML string.
    #[error("package.workspace in {path} must be a string")]
    WorkspacePointerNotString {
        /// The package manifest holding the invalid pointer.
        path: PathBuf,
    },
    /// One manifest cannot be both the local workspace and point elsewhere.
    #[error("manifest {path} declares both [workspace] and package.workspace")]
    WorkspacePointerWithLocalWorkspace {
        /// The contradictory package manifest.
        path: PathBuf,
    },
}

impl From<AnalyzeError> for LintError {
    fn from(error: AnalyzeError) -> Self {
        match error {
            AnalyzeError::Parse(parse) => Self::ParseError(parse),
            AnalyzeError::SemanticSourceMismatch(mismatch) => {
                Self::SemanticSourceMismatch(mismatch)
            }
        }
    }
}
