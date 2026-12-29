//! Coverage belongs to the verification run. It never enters a baseline.
use pedant_core::check_config::{MissingModuleException, SupplyChainConfig};
use pedant_core::resolution::rust::{
    CargoTargetKind, ClosureSite, RustPackage, RustPackageSnapshotError, RustProject, RustTarget,
    SourceClosureFailure, SourceClosureFailureKind,
};
use serde::Serialize;
use std::path::Path;

use super::error::{SupplyChainError, path_text};
use super::selection::crate_relative;

#[derive(Serialize)]
pub(super) struct CoverageGap {
    pub(super) stage: &'static str,
    pub(super) directory: Box<str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) name: Option<Box<str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) version: Option<Box<str>>,
    pub(super) accepted: bool,
    pub(super) errors: Box<[CoverageError]>,
}

impl CoverageGap {
    pub(super) fn refusal(
        directory: &Path,
        package: Option<&RustPackage>,
        error: SupplyChainError,
        policy: &SupplyChainConfig,
    ) -> Self {
        let mut errors = match error {
            SupplyChainError::TargetSourceClosure { errors, .. } => errors,
            other => Box::from([CoverageError::other(other.to_string())]),
        };
        if let Some(member) = package {
            for cause in &mut errors {
                cause.reason = policy
                    .missing_module
                    .iter()
                    .find(|rule| cause.matches(member, rule))
                    .map(|rule| Box::from(rule.reason.as_ref()));
            }
        }
        Self {
            stage: package.map_or("project", |_| "attestation"),
            directory: path_text(directory),
            name: package.map(|member| Box::from(member.name())),
            version: package.map(|member| Box::from(member.version().as_str())),
            accepted: !errors.is_empty() && errors.iter().all(|cause| cause.reason.is_some()),
            errors,
        }
    }

    pub(super) fn comparison(
        directory: &Path,
        name: Box<str>,
        version: Box<str>,
        error: SupplyChainError,
    ) -> Self {
        Self {
            stage: "comparison",
            directory: path_text(directory),
            name: Some(name),
            version: Some(version),
            accepted: false,
            errors: Box::from([CoverageError::other(error.to_string())]),
        }
    }
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum FailureKind {
    MissingModule,
    Other,
}

#[derive(Debug, Serialize)]
pub(super) struct CoverageError {
    kind: FailureKind,
    pub(super) detail: Box<str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_kind: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<Box<str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    declared_in: Option<Box<str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    module: Option<Box<str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    attempted: Option<Box<str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) reason: Option<Box<str>>,
}

impl CoverageError {
    fn other(detail: String) -> Self {
        Self {
            kind: FailureKind::Other,
            detail: detail.into_boxed_str(),
            target_kind: None,
            target: None,
            declared_in: None,
            module: None,
            attempted: None,
            reason: None,
        }
    }

    fn matches(&self, member: &RustPackage, rule: &MissingModuleException) -> bool {
        self.kind == FailureKind::MissingModule
            && member.name() == rule.crate_name.as_ref()
            && member.version().as_str() == rule.version.as_ref()
            && self.target_kind == Some(&rule.target_kind)
            && self.target.as_deref() == Some(&rule.target)
            && self.declared_in.as_deref() == Some(&rule.declared_in)
            && self.module.as_deref() == Some(&rule.module)
            && self.attempted.as_deref() == Some(&rule.attempted)
    }

    fn closure(target: &RustTarget, package: &RustPackage, failure: &SourceClosureFailure) -> Self {
        let site = failure.site();
        let name = target.name();
        let mut detail = format!(
            "target {name} has no complete source closure: {}",
            failure.message()
        );
        if !detail.contains(&site.to_string()) {
            detail.push_str(&format!(" [{site}]"));
        }
        if let Some(path) = failure.attempted() {
            detail.push_str(&format!(" (attempted {path})"));
        }
        let relative =
            |path: &str| crate_relative(path, package.relative_directory()).map(Box::from);
        let mut cause = Self::other(detail);
        cause.target = Some(Box::from(name));
        cause.target_kind = match target.kind() {
            CargoTargetKind::Library => Some("lib"),
            CargoTargetKind::Binary => Some("bin"),
            CargoTargetKind::BuildScript => Some("build-script"),
            CargoTargetKind::Example | CargoTargetKind::Test | CargoTargetKind::Benchmark => None,
        };
        cause.attempted = failure.attempted().and_then(relative);
        if let ClosureSite::Module { file, module } = site {
            cause.declared_in = relative(file);
            cause.module = Some(Box::from(module.as_ref()));
        }
        if failure.kind() == SourceClosureFailureKind::MissingModule {
            cause.kind = FailureKind::MissingModule;
        }
        cause
    }
}

/// Resolve target IDs while the issuing project is live. No string parsing
/// or filesystem re-probing can turn an unrelated refusal into a match.
pub(super) fn closure_errors(
    project: &RustProject,
    package: &RustPackage,
    error: &RustPackageSnapshotError,
) -> Box<[CoverageError]> {
    let mut errors = Vec::new();
    for (id, failures) in error.target_failures() {
        match project.target(id) {
            Some(target) if target.package() == package.id() && !failures.is_empty() => {
                errors.extend(
                    failures
                        .iter()
                        .map(|failure| CoverageError::closure(target, package, failure)),
                );
            }
            _ => errors.push(CoverageError::other(format!(
                "unidentified target failure: {error}"
            ))),
        }
    }
    if errors.is_empty() {
        errors.push(CoverageError::other(format!(
            "target primary-target set has no complete source closure: {error}"
        )));
    }
    errors.into_boxed_slice()
}
