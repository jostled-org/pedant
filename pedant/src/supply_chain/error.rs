use std::path::Path;

use super::coverage::{CoverageError, closure_errors};
use pedant_core::resolution::rust::{
    RustPackage, RustPackageSnapshotError, RustProject, RustProjectError,
};

#[derive(Debug, thiserror::Error)]
pub(super) enum SupplyChainError {
    #[error("no Cargo.lock found in {0}; generate and commit a lockfile first")]
    MissingLockfile(Box<str>),
    #[error("failed to determine current directory: {0}")]
    CurrentDir(#[source] std::io::Error),
    #[error("failed to create temp directory: {0}")]
    TempDir(#[source] std::io::Error),
    #[error("failed to run cargo vendor: {0}")]
    CargoVendorSpawn(#[source] std::io::Error),
    #[error("cargo vendor failed: {0}")]
    CargoVendor(Box<str>),
    #[error("failed to read directory {path}: {source}")]
    ReadDir {
        path: Box<str>,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to read file {path}: {source}")]
    ReadFile {
        path: Box<str>,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to write file {path}: {source}")]
    WriteFile {
        path: Box<str>,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to delete path {path}: {source}")]
    DeletePath {
        path: Box<str>,
        #[source]
        source: std::io::Error,
    },
    #[error("the vendored Cargo project at {path} publishes no package")]
    PublishesNothing { path: Box<str> },
    #[error("failed to load a vendored Cargo project: {source}")]
    Project {
        #[from]
        source: RustProjectError,
    },
    #[error("{package}: {}", render_errors(.errors))]
    TargetSourceClosure {
        package: Box<str>,
        errors: Box<[CoverageError]>,
    },
    #[error("invalid workspace .pedant.toml: {0}")]
    Policy(#[from] pedant_core::check_config::ConfigError),
    #[error("expected a regular file at {0}")]
    NotFile(Box<str>),
    #[error("{package} reaches {path}, which lies outside the package directory")]
    SourceOutsidePackage { package: Box<str>, path: Box<str> },
    #[error("package snapshot stored {path} without a primary-target owner")]
    UnownedSnapshotSource { path: Box<str> },
    #[error("failed to parse baseline {path}: {source}")]
    BaselineParse {
        path: Box<str>,
        #[source]
        source: serde_json::Error,
    },
    #[error("crate version {version} is not SemVer: {source}")]
    CrateVersion {
        version: Box<str>,
        #[source]
        source: semver::Error,
    },
    #[error("failed to serialize the baseline for {path}: {source}")]
    BaselineSerialize {
        path: Box<str>,
        #[source]
        source: serde_json::Error,
    },
    #[error("failed to serialize the report for {path}: {source}")]
    ReportSerialize {
        path: Box<str>,
        #[source]
        source: serde_json::Error,
    },
    #[error("failed to serialize the proof receipt for {path}: {source}")]
    #[cfg(feature = "resolution-test-support")]
    ReceiptSerialize {
        path: Box<str>,
        #[source]
        source: serde_json::Error,
    },
    #[error("failed to compute attestation timestamp: {0}")]
    Timestamp(#[source] std::time::SystemTimeError),
    #[error("failed to persist temporary report: {0}")]
    PersistReport(#[source] std::io::Error),
    #[error("failed to write GitHub output {path}: {source}")]
    GithubOutput {
        path: Box<str>,
        #[source]
        source: std::io::Error,
    },
}

/// Render a path for an error payload without borrowing it.
pub(super) fn path_text(path: &Path) -> Box<str> {
    path.display().to_string().into_boxed_str()
}

/// Bind a write failure to the path it was attempted on.
pub(super) fn write_error(path: &Path) -> impl Fn(std::io::Error) -> SupplyChainError {
    let path = path_text(path);
    move |source| SupplyChainError::WriteFile {
        path: path.clone(),
        source,
    }
}

pub(super) fn map_package_snapshot_error(
    project: &RustProject,
    package: &RustPackage,
    error: RustPackageSnapshotError,
) -> SupplyChainError {
    SupplyChainError::TargetSourceClosure {
        package: Box::from(package.name()),
        errors: closure_errors(project, package, &error),
    }
}

fn render_errors(errors: &[CoverageError]) -> String {
    errors
        .iter()
        .map(|error| error.detail.as_ref())
        .collect::<Vec<_>>()
        .join("; ")
}
