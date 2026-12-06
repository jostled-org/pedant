//! What `supply-chain verify` leaves on the runner when it publishes to
//! `$GITHUB_OUTPUT`.
//!
//! Every row points `TMPDIR` at a directory this fixture owns, so a report file
//! the binary kept is visible after its tree is gone.

use std::fs;
use std::path::{Path, PathBuf};

use crate::baseline_store::VendoredWorkspace;
use crate::fixtures::{VendorFixture, manifest, write_library_crate};
use crate::process_guard::Completed;

/// What a `$GITHUB_OUTPUT` value means to the binary.
#[derive(Clone, Copy)]
enum Meaning {
    /// An empty value is an unset one: nothing is published, and the exit
    /// code is the one a run without the variable gives.
    Unset,
    /// A set value the binary cannot open is a failed publication: exit 2.
    Unwritable,
}

/// One `$GITHUB_OUTPUT` value the binary cannot publish to.
struct UnpublishedOutput {
    label: &'static str,
    value: fn(&Path) -> String,
    meaning: Meaning,
}

const UNPUBLISHED_OUTPUTS: &[UnpublishedOutput] = &[
    UnpublishedOutput {
        label: "an empty GITHUB_OUTPUT",
        value: |_| String::new(),
        meaning: Meaning::Unset,
    },
    UnpublishedOutput {
        label: "a GITHUB_OUTPUT below a missing directory",
        value: |scratch| path_text(&scratch.join("missing/output")).to_owned(),
        meaning: Meaning::Unwritable,
    },
];

/// A run that publishes no outputs keeps no report file for a workflow that
/// will never be told where it is.
///
/// Every row runs before any is judged, so one failure report names every row
/// that broke the contract.
#[test]
fn verify_leaves_no_report_file_when_github_output_cannot_be_opened() {
    let broken: Vec<String> = UNPUBLISHED_OUTPUTS
        .iter()
        .flat_map(row_violations)
        .collect();
    assert_eq!(broken, Vec::<String>::new(), "every unpublished output row");
}

/// A writable `$GITHUB_OUTPUT` receives the overall status and the path of a
/// report file that outlives the run and holds the run's findings.
#[test]
fn verify_publishes_its_status_and_a_kept_report_to_a_writable_github_output() {
    let published = PublishingFixture::new();
    let github_output = published.fixture.script_dir().join("github-output");
    let github_output_text = path_text(&github_output);

    let verify = published.verify(github_output_text);
    assert!(verify.success(), "verify failed: {}", verify.transcript());

    let written = fs::read_to_string(&github_output)
        .unwrap_or_else(|error| panic!("the GitHub output was written: {error}"));
    let lines: Vec<&str> = written.lines().collect();
    let [status, report] = lines.as_slice() else {
        panic!("exactly a status and a report line: {written:?}");
    };
    assert_eq!(*status, "status=new-dependency", "{written:?}");

    let report_path = report
        .strip_prefix("report=")
        .unwrap_or_else(|| panic!("the second line names the report: {written:?}"));
    let kept = entries(&published.temporary);
    assert_eq!(
        kept.len(),
        1,
        "the one kept file is the published report: {kept:?}"
    );
    assert_eq!(
        Path::new(report_path).parent(),
        Some(published.temporary.as_path()),
        "the report lives in the run's temporary directory: {report_path}"
    );
    let report: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(report_path)
            .unwrap_or_else(|error| panic!("{report_path} outlived the run: {error}")),
    )
    .unwrap_or_else(|error| panic!("{report_path} is JSON: {error}"));
    assert_eq!(
        report["findings"][0]["name"], "published",
        "the report holds the run's findings: {report}"
    );
}

/// A vendored workspace with one new dependency, and the `TMPDIR` its runs
/// receive.
struct PublishingFixture {
    fixture: VendorFixture,
    temporary: PathBuf,
}

impl PublishingFixture {
    fn new() -> Self {
        let fixture = VendorFixture::new();
        write_library_crate(
            &fixture.crate_dir("published"),
            &manifest("published", "0.1.0"),
            "pub fn api() {}\n",
        );
        let temporary = owned_temporary_directory(fixture.script_dir());
        Self { fixture, temporary }
    }

    /// `supply-chain verify` with `GITHUB_OUTPUT` set to `github_output`.
    fn verify(&self, github_output: &str) -> Completed {
        self.fixture.run_with_env(
            &self.verify_arguments(),
            &[
                ("GITHUB_OUTPUT", github_output),
                ("TMPDIR", path_text(&self.temporary)),
            ],
        )
    }

    /// `supply-chain verify` with no `GITHUB_OUTPUT` at all.
    fn verify_without_output(&self) -> Completed {
        self.fixture.run_with_env(
            &self.verify_arguments(),
            &[("TMPDIR", path_text(&self.temporary))],
        )
    }

    fn verify_arguments(&self) -> [&str; 4] {
        [
            "supply-chain",
            "verify",
            "--baseline-path",
            self.fixture.baselines().argument(),
        ]
    }
}

/// What one row did that the contract forbids, each as a sentence.
fn row_violations(row: &UnpublishedOutput) -> Vec<String> {
    let published = PublishingFixture::new();
    let github_output = (row.value)(published.fixture.script_dir());
    let verify = published.verify(&github_output);

    let mut violations = Vec::new();
    violations.extend(exit_violation(row, &published, &verify));
    let left_behind = entries(&published.temporary);
    if !left_behind.is_empty() {
        violations.push(format!(
            "{}: {left_behind:?} outlived a run that could not publish it: {}",
            row.label,
            verify.transcript()
        ));
    }
    violations
}

/// The exit code a row's meaning requires, if the run gave another.
fn exit_violation(
    row: &UnpublishedOutput,
    published: &PublishingFixture,
    verify: &Completed,
) -> Option<String> {
    let (expected, reason) = match row.meaning {
        Meaning::Unset => (
            published.verify_without_output().code(),
            "an unset output must not change the exit code",
        ),
        Meaning::Unwritable => (Some(2), "a failed publication must exit 2"),
    };
    match verify.code() == expected {
        true => None,
        false => Some(format!(
            "{}: {reason} (expected {expected:?}): {}",
            row.label,
            verify.transcript()
        )),
    }
}

/// An empty directory the guarded child receives as its `TMPDIR`.
fn owned_temporary_directory(scratch: &Path) -> PathBuf {
    let directory = scratch.join("report-tmp");
    fs::create_dir_all(&directory).expect("the owned temporary directory is creatable");
    directory
}

/// A temporary path as text, which every fixture path is.
fn path_text(path: &Path) -> &str {
    path.to_str().expect("a temporary path is valid UTF-8")
}

/// Every name directly beneath one directory, sorted.
fn entries(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(directory)
        .unwrap_or_else(|error| panic!("{} is readable: {error}", directory.display()))
        .map(|entry| {
            entry
                .expect("a directory entry is readable")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}
