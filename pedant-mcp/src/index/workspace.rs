use std::path::{Path, PathBuf};

use pedant_core::resolution::rust::{
    CargoTargetKind, ResolutionLimits, RustPackage, RustProject, RustProjectError,
};
use pedant_types::AnalysisTier;

use super::IndexError;
use super::layout::CrateLayout;

pub use pedant_core::lint::discover_workspace_root;

/// One workspace member: its package name and where its files live.
pub(super) struct WorkspaceMember {
    /// The member's package name.
    pub(super) name: Box<str>,
    /// The member's directory and build script.
    pub(super) layout: CrateLayout,
}

/// Every workspace member's name, directory, and build script.
///
/// The shared Cargo project authority owns membership, so a root manifest that
/// is both a workspace and a package contributes its own crate here, and an
/// in-root path dependency that no member list names does not. It owns the
/// build script too: the path `package.build` names, none when it is `false`,
/// and otherwise `build.rs` beside the manifest when that file exists.
///
/// Paths are re-based onto the caller's `workspace_root`. The project loader
/// canonicalizes its root, and cached file keys must keep the spelling the
/// caller indexed with.
pub(super) fn workspace_members(
    workspace_root: &Path,
) -> Result<Box<[WorkspaceMember]>, IndexError> {
    let project = RustProject::load(workspace_root, ResolutionLimits::default())
        .map_err(map_project_error)?;
    Ok(project
        .workspace_members()
        .map(|package| WorkspaceMember {
            name: Box::from(package.name()),
            layout: CrateLayout::new(
                rebase(workspace_root, package.relative_directory()),
                build_script(&project, package, workspace_root),
            ),
        })
        .collect())
}

/// The build script Cargo runs for `package`, under the caller's root spelling.
fn build_script(project: &RustProject, package: &RustPackage, root: &Path) -> Option<PathBuf> {
    project
        .package_targets(package.id())
        .find(|target| target.kind() == CargoTargetKind::BuildScript)
        .map(|target| rebase(root, target.entry_path()))
}

/// Join a repository-relative, `/`-separated path onto `root` one segment at a
/// time, so the result uses the platform's own separator the way paths a walk
/// or a watcher reports do.
fn rebase(root: &Path, relative: &str) -> PathBuf {
    relative
        .split('/')
        .filter(|segment| !segment.is_empty())
        .fold(root.to_path_buf(), |path, segment| path.join(segment))
}

fn map_project_error(source: RustProjectError) -> IndexError {
    IndexError::Project { source }
}

pub(super) fn crate_tier(has_flows: bool, semantic_available: bool) -> AnalysisTier {
    match (has_flows, semantic_available) {
        (true, _) => AnalysisTier::DataFlow,
        (false, true) => AnalysisTier::Semantic,
        (false, false) => AnalysisTier::Syntactic,
    }
}
