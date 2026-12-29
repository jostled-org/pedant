//! A package refusal must retain every failed target possible within the budget.
use super::{closure_fixtures::PRIMARY_TARGET_OVERLAP, fixture};
use pedant_core::resolution::rust::{CargoTargetKind, SourceClosureFailureKind};

#[test]
fn package_failure_groups_retain_each_site_and_later_targets() {
    let tmp = fixture::build_repository(PRIMARY_TARGET_OVERLAP, false);
    fixture::write_file(tmp.path(), "repo/src/lib.rs", b"mod one; mod two;");
    fixture::write_file(tmp.path(), "repo/src/main.rs", b"fn ( {");
    fixture::write_file(tmp.path(), "repo/build.rs", b"mod third;");
    let project = fixture::load_default(&tmp);
    let package = project.workspace_members().next().unwrap();
    let error = project
        .snapshot_package_primary_targets(package.id())
        .unwrap_err();
    let groups: Vec<_> = error
        .target_failures()
        .map(|(id, failures)| {
            (
                project.target(id).unwrap().kind(),
                failures
                    .iter()
                    .map(|failure| failure.kind())
                    .collect::<Vec<_>>(),
            )
        })
        .collect();
    let missing = SourceClosureFailureKind::MissingModule;
    assert_eq!(
        groups,
        [
            (CargoTargetKind::Library, vec![missing, missing]),
            (
                CargoTargetKind::Binary,
                vec![SourceClosureFailureKind::SourceParse]
            ),
            (CargoTargetKind::BuildScript, vec![missing]),
        ]
    );
}

#[test]
#[cfg(unix)]
fn failed_candidate_lookups_never_become_missing_modules() {
    for (source, link) in [
        ("mod ghost;", "ghost.rs"),
        ("mod ghost;", "ghost"),
        ("#[path=\"other.rs\"] mod ghost;", "other.rs"),
        ("#[cfg_attr(test,path=\"other.rs\")] mod ghost;", "other.rs"),
        ("#[path=\"sub\"] mod ghost {mod inner;}", "sub"),
    ] {
        let tmp = fixture::build_repository(PRIMARY_TARGET_OVERLAP, false);
        fixture::write_file(tmp.path(), "repo/src/lib.rs", source.as_bytes());
        std::os::unix::fs::symlink(link, tmp.path().join("repo/src").join(link)).unwrap();
        let project = fixture::load_default(&tmp);
        let package = project.workspace_members().next().unwrap();
        let error = project
            .snapshot_package_primary_targets(package.id())
            .unwrap_err();
        assert_eq!(
            super::views::closure_kinds(&error.into_source()),
            [SourceClosureFailureKind::ModuleRead],
            "{source}"
        );
    }
}
