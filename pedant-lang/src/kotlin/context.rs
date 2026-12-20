//! Where one Kotlin file's code runs, and what that changes about its
//! literals.
//!
//! The one place the spec's execution-context table is written down. Both tiers
//! read the path the same way and answer the one source question the table
//! asks: whether a named class, a named object, or a companion object in the
//! file names a Gradle plugin among its supertypes. The tree tier reads the
//! grammar's supertype nodes; the line scan reads each header in a view of the
//! source with its comments and strings blanked, part by part in the order
//! Kotlin writes them. Only the tree tier resolves an import alias, so a
//! plugin type under another name counts there alone.

use std::path::{Component, Path};

use pedant_types::{CapabilityFinding, ExecutionContext};

use crate::string_analysis::EndpointLiterals;

/// What one tier read from a source: its findings, and whether a class in it
/// names a Gradle plugin among its supertypes.
pub(super) struct Reading {
    pub(super) findings: Vec<CapabilityFinding>,
    pub(super) declares_plugin: bool,
}

/// The ending Gradle gives every Kotlin build script.
const GRADLE_SCRIPT: &str = ".gradle.kts";

/// The directory Gradle compiles into the build before any project runs.
const BUILD_SOURCE: &str = "buildSrc";

/// Whether `path` is a Kotlin script, whose file annotations run before it.
pub(super) fn is_script(path: &str) -> bool {
    Path::new(path)
        .extension()
        .is_some_and(|extension| extension == "kts")
}

/// The context every finding of the file at `path` carries.
///
/// A Gradle script, any file under `buildSrc`, and a file that declares a
/// Gradle plugin run at build time. Anything else carries no context, which the
/// gate reads as runtime.
pub(super) fn execution_context(path: &str, declares_plugin: bool) -> Option<ExecutionContext> {
    let path = Path::new(path);
    let gradle_script = path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.ends_with(GRADLE_SCRIPT));
    let build_source = path
        .components()
        .any(|component| component == Component::Normal(BUILD_SOURCE.as_ref()));
    (gradle_script || build_source || declares_plugin).then_some(ExecutionContext::BuildHook)
}

/// What an endpoint literal means in a file of `context`.
///
/// In build-time code a URL is configuration Gradle resolves itself: a
/// repository mirror, a documentation link, a build-cache server. A request
/// the script makes goes through a network call, which the call tables report.
pub(super) fn endpoint_literals(context: Option<ExecutionContext>) -> EndpointLiterals {
    match context {
        Some(ExecutionContext::BuildHook) => EndpointLiterals::Ignore,
        Some(
            ExecutionContext::Runtime | ExecutionContext::InstallHook | ExecutionContext::Generator,
        )
        | None => EndpointLiterals::Report,
    }
}

/// Tag every finding with the file's one context.
pub(super) fn tag(findings: &mut [CapabilityFinding], context: Option<ExecutionContext>) {
    for finding in findings {
        finding.execution_context = context;
    }
}
