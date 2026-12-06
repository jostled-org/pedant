//! Every typed refusal the Go module loader owes its caller.
//!
//! Each row builds its own repository and drops it before the next runs, so no
//! row can read a directory another row wrote.
//!
//! A row states the variant it is owed as well as the text, because the message
//! is the weaker half of the claim: two refusals can share a phrase, and a
//! loader that returned `MissingReplacementManifest` where the boundary owes
//! `OutOfRoot` would still be reporting a manifest it never should have reached.

use std::path::Path;

use pedant_core::resolution::go::{GoProject, GoProjectError, GoResolutionLimits};

use crate::resolution::fixture::{FixtureFile, build_repository, repository_root, write_file};
use crate::resolution::go::fixture::{load, refusal};
use crate::resolution::go::views::requirements;

/// One refusal row: what it declares, the variant its loader owes, and the text
/// that variant must render.
type RefusalRow = (
    &'static str,
    &'static [FixtureFile],
    &'static str,
    &'static str,
);

/// The complete refusal table for declarations the loader can decide from the
/// manifests alone.
const DECLARED_REFUSALS: &[RefusalRow] = &[
    (
        "a module path required twice in one manifest",
        &[(
            "repo/go.mod",
            "module example.com/root\n\nrequire example.com/a v1.0.0\nrequire example.com/a v2.0.0\n",
        )],
        "DuplicateRequirement",
        "manifest go.mod requires example.com/a more than once",
    ),
    (
        "the same exact exclusion twice",
        &[(
            "repo/go.mod",
            "module example.com/root\n\nexclude example.com/a v1.0.0\nexclude example.com/a v1.0.0\n",
        )],
        "DuplicateExclusion",
        "manifest go.mod excludes example.com/a v1.0.0 more than once",
    ),
    (
        "the same replacement key twice",
        &[(
            "repo/go.mod",
            "module example.com/root\n\nreplace example.com/a => ./local/one\nreplace example.com/a => ./local/two\n",
        )],
        "DuplicateReplacement",
        "manifest go.mod replaces example.com/a at any version more than once",
    ),
    (
        "an exclusion that matches an admitted requirement",
        &[(
            "repo/go.mod",
            "module example.com/root\n\nrequire example.com/a v1.0.0\n\nexclude example.com/a v1.0.0\n",
        )],
        "ExcludedRequirement",
        "requirement example.com/a v1.0.0 is excluded by the root manifest",
    ),
    (
        "a required version that is not a Go version",
        &[(
            "repo/go.mod",
            "module example.com/root\n\nrequire example.com/a 1.0\n",
        )],
        "InvalidVersion",
        "manifest go.mod declares an invalid version 1.0 for example.com/a",
    ),
    (
        "a replacement to a bare module path with no version",
        &[(
            "repo/go.mod",
            "module example.com/root\n\nreplace example.com/a => example.com/b\n",
        )],
        "ManifestParse",
        "failed to parse manifest go.mod at line 3: a replacement without a version must name a directory path",
    ),
    (
        "a manifest with no module directive",
        &[("repo/go.mod", "go 1.22\n")],
        "MissingModuleDeclaration",
        "manifest go.mod declares no module path",
    ),
    (
        "a directive the go.mod grammar does not define",
        &[("repo/go.mod", "module example.com/root\n\nvendorize ./x\n")],
        "ManifestParse",
        "failed to parse manifest go.mod at line 3: unknown directive vendorize",
    ),
    (
        "an unclosed directive block",
        &[(
            "repo/go.mod",
            "module example.com/root\n\nrequire (\n\texample.com/a v1.0.0\n",
        )],
        "ManifestParse",
        "failed to parse manifest go.mod at line 3: the require block is never closed",
    ),
];

/// The refusal table for replacement targets, which the loader decides only
/// after it has looked at the filesystem.
const TARGET_REFUSALS: &[RefusalRow] = &[
    (
        "a replacement directory that does not exist",
        &[(
            "repo/go.mod",
            "module example.com/root\n\nrequire example.com/a v1.0.0\n\nreplace example.com/a => ./local/absent\n",
        )],
        "MissingReplacementManifest",
        "replacement directory local/absent for example.com/a holds no readable go.mod",
    ),
    (
        "a replacement directory that holds no manifest",
        &[
            (
                "repo/go.mod",
                "module example.com/root\n\nrequire example.com/a v1.0.0\n\nreplace example.com/a => ./local/bare\n",
            ),
            ("repo/local/bare/a.go", "package a\n"),
        ],
        "MissingReplacementManifest",
        "replacement directory local/bare for example.com/a holds no readable go.mod",
    ),
    (
        "a replacement module that declares another path",
        &[
            (
                "repo/go.mod",
                "module example.com/root\n\nrequire example.com/a v1.0.0\n\nreplace example.com/a => ./local/other\n",
            ),
            ("repo/local/other/go.mod", "module example.com/other\n"),
        ],
        "ReplacementModuleMismatch",
        "replacement directory local/other declares example.com/other, not example.com/a",
    ),
    (
        "a replacement target outside the repository root",
        &[
            (
                "repo/go.mod",
                "module example.com/root\n\nrequire example.com/a v1.0.0\n\nreplace example.com/a => ../outside\n",
            ),
            ("outside/go.mod", "module example.com/a\n"),
        ],
        "OutOfRoot",
        "lies outside the project root",
    ),
];

/// 3.T2 (Invariants 4, 26): every conflict, missing manifest, mismatch, and
/// root escape is a typed refusal that publishes no project.
#[test]
fn go_project_refuses_conflicts_missing_manifests_mismatches_and_root_escape() {
    for (subject, files, variant, expected) in DECLARED_REFUSALS.iter().chain(TARGET_REFUSALS) {
        assert_refusal(subject, refusal(files), (variant, expected));
    }

    assert_conflicting_local_modules();
    assert_unreadable_manifest();
    assert_missing_root_manifest();
    assert_symlinked_escape();
}

/// One refusal carries the variant it is owed and renders the text that variant
/// owes. The rendered text is returned for the rows that check more of it.
fn assert_refusal(subject: &str, error: GoProjectError, owed: (&str, &str)) -> String {
    let (variant, expected) = owed;
    assert_eq!(
        variant_of(&error),
        variant,
        "{subject}: expected a {variant} refusal, got {error:?}"
    );
    let text = error.to_string();
    assert!(
        text.contains(expected),
        "{subject}: expected a refusal naming {expected:?}, got {text:?}"
    );
    text
}

/// The variant one refusal carries, read from the enum rather than its message.
///
/// The match is exhaustive on purpose. `GoProjectError` is public and closed, so
/// a variant added to the loader cannot reach a caller until this table names
/// it and some row claims it.
fn variant_of(error: &GoProjectError) -> &'static str {
    match error {
        GoProjectError::InvalidRoot { .. } => "InvalidRoot",
        GoProjectError::OutOfRoot { .. } => "OutOfRoot",
        GoProjectError::NonUtf8Path { .. } => "NonUtf8Path",
        GoProjectError::PathRead { .. } => "PathRead",
        GoProjectError::ManifestRead { .. } => "ManifestRead",
        GoProjectError::ManifestReplaced { .. } => "ManifestReplaced",
        GoProjectError::ManifestParse { .. } => "ManifestParse",
        GoProjectError::MissingModuleDeclaration { .. } => "MissingModuleDeclaration",
        GoProjectError::DuplicateRequirement { .. } => "DuplicateRequirement",
        GoProjectError::DuplicateExclusion { .. } => "DuplicateExclusion",
        GoProjectError::DuplicateReplacement { .. } => "DuplicateReplacement",
        GoProjectError::InvalidVersion { .. } => "InvalidVersion",
        GoProjectError::ExcludedRequirement { .. } => "ExcludedRequirement",
        GoProjectError::MissingReplacementManifest { .. } => "MissingReplacementManifest",
        GoProjectError::ReplacementModuleMismatch { .. } => "ReplacementModuleMismatch",
        GoProjectError::ConflictingLocalModules { .. } => "ConflictingLocalModules",
        GoProjectError::MissingAdmittedModule { .. } => "MissingAdmittedModule",
        GoProjectError::ManifestLimitExceeded { .. } => "ManifestLimitExceeded",
        GoProjectError::DependencyDepthLimitExceeded { .. } => "DependencyDepthLimitExceeded",
    }
}

/// Two modules requiring one path at two versions, each replaced by its own
/// exact local directory, leave the loader with two answers for one module.
fn assert_conflicting_local_modules() {
    let error = refusal(&[
        (
            "repo/go.mod",
            r#"module example.com/root

require (
	example.com/first v1.0.0
	example.com/twin v1.0.0
)

replace (
	example.com/first => ./local/first
	example.com/twin v1.0.0 => ./local/left
	example.com/twin v2.0.0 => ./local/right
)
"#,
        ),
        (
            "repo/local/first/go.mod",
            "module example.com/first\n\nrequire example.com/twin v2.0.0\n",
        ),
        ("repo/local/left/go.mod", "module example.com/twin\n"),
        ("repo/local/right/go.mod", "module example.com/twin\n"),
    ]);
    assert_refusal(
        "two directories may not declare one module path",
        error,
        (
            "ConflictingLocalModules",
            "module example.com/twin is declared by local/left and local/right",
        ),
    );
}

/// A `go.mod` that is a directory is unreadable, not absent: the loader reports
/// the read rather than treating the module as manifest-free.
fn assert_unreadable_manifest() {
    let tree = build_repository(
        &[(
            "repo/go.mod",
            "module example.com/root\n\nrequire example.com/a v1.0.0\n\nreplace example.com/a => ./local/a\n",
        )],
        false,
    );
    write_file(
        tree.path(),
        "repo/local/a/go.mod/inner",
        b"not a manifest\n",
    );

    let text = assert_refusal(
        "an unreadable replacement manifest is reported, not skipped",
        load_error(&repository_root(&tree)),
        ("ManifestRead", "failed to read"),
    );
    assert!(
        text.contains("go.mod"),
        "the read failure names the manifest it could not read: {text:?}"
    );
    drop(tree);
}

/// A root without a readable `go.mod` anchors no main module.
fn assert_missing_root_manifest() {
    let tree = build_repository(&[("repo/main.go", "package main\n")], false);
    assert_refusal(
        "a root without go.mod is an invalid root",
        load_error(&repository_root(&tree)),
        ("InvalidRoot", "invalid project root"),
    );
    drop(tree);
}

/// A symlinked replacement target resolves outside the root and is refused
/// there, so a link cannot widen what the loader reads.
#[cfg(unix)]
fn assert_symlinked_escape() {
    let tree = build_repository(
        &[
            (
                "repo/go.mod",
                "module example.com/root\n\nrequire example.com/a v1.0.0\n\nreplace example.com/a => ./local/link\n",
            ),
            ("outside/go.mod", "module example.com/a\n"),
        ],
        false,
    );
    std::fs::create_dir_all(tree.path().join("repo/local")).expect("the link's parent exists");
    std::os::unix::fs::symlink(
        tree.path().join("outside"),
        tree.path().join("repo/local/link"),
    )
    .expect("the fixture can link a sibling directory");

    assert_refusal(
        "a symlinked escape is refused",
        load_error(&repository_root(&tree)),
        ("OutOfRoot", "lies outside the project root"),
    );
    drop(tree);
}

/// Windows needs a privilege for directory symlinks, so the escape claim is
/// carried by the relative-path row alone there.
#[cfg(not(unix))]
fn assert_symlinked_escape() {}

fn load_error(root: &Path) -> GoProjectError {
    match GoProject::load(root, GoResolutionLimits::default()) {
        Ok(project) => panic!("the fixture should be refused, not loaded: {project:?}"),
        Err(error) => error,
    }
}

/// Replacements that reach a directory already admitted for another module
/// path. Go refuses both: the directory's `go.mod` declares one path, and the
/// requirement names another.
const REUSED_DIRECTORY_REFUSALS: &[RefusalRow] = &[
    (
        "a second requirement replaced with an admitted local module's directory",
        &[
            (
                "repo/go.mod",
                "module example.com/root\n\nrequire (\n\texample.com/a v1.0.0\n\texample.com/b v1.0.0\n)\n\nreplace example.com/a => ./x\n\nreplace example.com/b => ./x\n",
            ),
            ("repo/x/go.mod", "module example.com/a\n"),
        ],
        "ReplacementModuleMismatch",
        "declares example.com/a, not example.com/b",
    ),
    (
        "a requirement replaced with the main module's own directory",
        &[(
            "repo/go.mod",
            "module example.com/root\n\nrequire example.com/other v1.0.0\n\nreplace example.com/other => ./\n",
        )],
        "ReplacementModuleMismatch",
        "declares example.com/root, not example.com/other",
    ),
];

/// A directory admitted once is still held to the module path each later
/// requirement names, so it cannot answer for a module it does not declare.
#[test]
fn go_project_refuses_a_reused_replacement_directory_that_declares_another_module() {
    let outcomes: Box<[String]> = REUSED_DIRECTORY_REFUSALS
        .iter()
        .map(|(subject, files, _, _)| {
            let (tree, loaded) = load(files, GoResolutionLimits::default());
            let outcome = match loaded {
                Ok(project) => format!(
                    "{subject}: loaded with requirements {:?}",
                    requirements(&project)
                ),
                Err(error) => format!("{subject}: {} {error}", variant_of(&error)),
            };
            drop(tree);
            outcome
        })
        .collect();
    for ((subject, _, variant, expected), outcome) in
        REUSED_DIRECTORY_REFUSALS.iter().zip(outcomes.iter())
    {
        assert!(
            outcome.contains(variant) && outcome.contains(expected),
            "{subject}: expected a {variant} refusal naming {expected:?}; every row gave {outcomes:#?}"
        );
    }
}

/// The control for the reused-directory refusals: two requirements for the
/// module path a directory declares share that one admitted module.
const SHARED_DIRECTORY: &[FixtureFile] = &[
    (
        "repo/go.mod",
        "module example.com/root\n\nrequire (\n\texample.com/a v1.0.0\n\texample.com/b v1.0.0\n)\n\nreplace example.com/a => ./x\n\nreplace example.com/b => ./y\n",
    ),
    ("repo/x/go.mod", "module example.com/a\n"),
    (
        "repo/y/go.mod",
        "module example.com/b\n\nrequire example.com/a v1.2.0\n",
    ),
];

/// A directory reached again for the path it declares is the module already
/// admitted, so the module check refuses only a path the directory does not
/// declare.
#[test]
fn go_project_shares_a_replacement_directory_reached_again_for_its_own_module() {
    let (tree, loaded) = load(SHARED_DIRECTORY, GoResolutionLimits::default());
    let project = loaded.expect("a directory reached twice for its own module path loads");
    assert_eq!(
        &*requirements(&project),
        [
            "example.com/root|example.com/a|v1.0.0|local:example.com/a",
            "example.com/root|example.com/b|v1.0.0|local:example.com/b",
            "example.com/b|example.com/a|v1.2.0|local:example.com/a",
        ]
        .map(Box::<str>::from),
        "both requirements for example.com/a resolve to the one admitted module"
    );
    drop(tree);
}
