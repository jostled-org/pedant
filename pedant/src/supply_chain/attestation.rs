use std::path::Path;
use std::time::SystemTime;

#[cfg(feature = "resolution-test-support")]
use pedant_core::resolution::ResolutionProbe;
use pedant_core::resolution::rust::{RustPackage, RustProject};
use pedant_types::{AnalysisTier, AttestationContent};

use super::discovery::{load_vendored_project, vendored_project_dirs};
use super::error::SupplyChainError;
use super::selection::PackageSnapshots;
use super::source_input::{SourceFileInput, SourceInputs, collect_source_inputs};

const SPEC_VERSION: &str = "0.1.0";

/// One crate's attested content, plus the file list backing `--debug-package`.
pub(super) struct CrateAttestation {
    pub(super) name: Box<str>,
    pub(super) version: Box<str>,
    pub(super) content: AttestationContent,
    pub(super) source_files: Box<[SourceFileInput]>,
}

/// Attest every package the vendored tree publishes.
///
/// The whole set is built before a caller may write anything, so one crate's
/// incomplete closure aborts the command with no baseline touched.
pub(super) fn collect_attestations(
    vendor_root: &Path,
) -> Result<Box<[CrateAttestation]>, SupplyChainError> {
    let mut attestations = Vec::new();
    visit_attestations(vendor_root, |_, _, result| {
        attestations.push(result?);
        Ok(())
    })?;
    Ok(attestations.into_boxed_slice())
}

/// A project refusal has no trustworthy member identity. Each consumer decides
/// whether a local error ends traversal. Workspace failures always end it.
pub(super) fn visit_attestations(
    vendor_root: &Path,
    mut visit: impl FnMut(
        &Path,
        Option<&RustPackage>,
        Result<CrateAttestation, SupplyChainError>,
    ) -> Result<(), SupplyChainError>,
) -> Result<(), SupplyChainError> {
    let dirs = vendored_project_dirs(vendor_root)?;
    #[cfg(feature = "resolution-test-support")]
    let mut ledger = super::receipt::Ledger::open();
    for dir in &dirs {
        // The project index drops at the end of this iteration, so the vendor
        // tree costs one live index rather than one per vendored crate.
        let directory = dir.strip_prefix(vendor_root).unwrap_or(dir);
        let project = match load_vendored_project(dir) {
            Ok(project) => project,
            Err(error) => {
                visit(directory, None, Err(error))?;
                continue;
            }
        };
        for package in project.workspace_members() {
            // The probe is installed per package so the observed paths stay
            // unambiguous: two vendored packages both name `src/lib.rs`, and
            // one shared probe could not say which of them a parse belonged to.
            #[cfg(feature = "resolution-test-support")]
            let probe = ResolutionProbe::install();
            let result = attest_package(&project, package, timestamp()?);
            #[cfg(feature = "resolution-test-support")]
            let result = result.inspect(|attestation| {
                ledger.record(&probe, package.relative_directory(), attestation);
            });
            visit(directory, Some(package), result)?;
        }
    }
    #[cfg(feature = "resolution-test-support")]
    ledger.finish()?;
    Ok(())
}

fn timestamp() -> Result<u64, SupplyChainError> {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(SupplyChainError::Timestamp)
}

fn attest_package(
    project: &RustProject,
    package: &RustPackage,
    timestamp: u64,
) -> Result<CrateAttestation, SupplyChainError> {
    let snapshots = PackageSnapshots::take(project, package)?;
    let selected = snapshots.selected()?;
    // Destructured so the profile and completeness move into the content
    // rather than being cloned out of a borrow.
    let SourceInputs {
        source_hash,
        files,
        profile,
        completeness,
    } = collect_source_inputs(&selected);
    let content = AttestationContent {
        spec_version: Box::from(SPEC_VERSION),
        source_hash,
        crate_name: Box::from(package.name()),
        crate_version: Box::from(package.version().as_str()),
        analysis_tier: AnalysisTier::Syntactic,
        timestamp,
        analysis_completeness: Some(completeness),
        rust_version: package.rust_version().map(Box::<str>::from),
        profile,
    };
    Ok(CrateAttestation {
        name: Box::from(package.name()),
        version: Box::from(package.version().as_str()),
        content,
        source_files: files,
    })
}
