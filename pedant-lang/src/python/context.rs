//! Where one Python file's code runs, and what that changes about its
//! literals.

use std::path::Path;

use pedant_types::{CapabilityFinding, ExecutionContext};

use crate::manifest::names_setup_hook;
use crate::string_analysis::EndpointLiterals;

/// The script `pip` runs to build or install a package.
const SETUP_SCRIPT: &str = "setup.py";

/// The context every finding of the file at `path` carries.
///
/// A `setup.py` runs when its package is built, if it imports the build
/// library or names custom build commands, which only a build takes. The
/// manifest reading of the same file asks the same question of `cmdclass`, so
/// every finding of one script carries one context. Any other file called
/// `setup.py` is an ordinary program.
pub(super) fn execution_context(
    path: &str,
    source: &str,
    imports_build_module: bool,
) -> Option<ExecutionContext> {
    let named = Path::new(path)
        .file_name()
        .is_some_and(|name| name == SETUP_SCRIPT);
    let builds = imports_build_module || source.lines().any(names_setup_hook);
    (named && builds).then_some(ExecutionContext::BuildHook)
}

/// What an endpoint literal means in a file of `context`.
///
/// A URL in a package's `setup.py` is metadata: a home page, a source link. A
/// request the script makes goes through a module or call the tables report.
pub(super) fn endpoint_literals(context: Option<ExecutionContext>) -> EndpointLiterals {
    match context {
        Some(_) => EndpointLiterals::Ignore,
        None => EndpointLiterals::Report,
    }
}

/// Tag every finding with the file's one context.
pub(super) fn tag(findings: &mut [CapabilityFinding], context: Option<ExecutionContext>) {
    for finding in findings {
        finding.execution_context = context;
    }
}
