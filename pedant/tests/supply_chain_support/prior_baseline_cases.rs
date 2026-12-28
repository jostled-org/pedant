//! Which prior baseline an upgraded dependency is compared against.

use crate::baseline_cases::legacy_partial_baseline;
use crate::baseline_store::VendoredWorkspace;
use crate::fixtures::{VendorFixture, manifest, write, write_library_crate};

/// The crate is at `2.0.0` in every row.
const CURRENT: &str = "2.0.0";

/// One crate directory of prior baselines, and the prior verify must choose.
struct PriorRow {
    label: &'static str,
    priors: fn() -> Vec<String>,
    /// The prior the report names, or `None` when the crate is new.
    chosen: Option<&'static str>,
}

const PRIOR_ROWS: &[PriorRow] = &[
    PriorRow {
        // `1.10.0` outranks `1.9.0` as SemVer and sorts below it as text. A
        // stem that is not SemVer (`1.2`) sits between them in filename
        // order, and a sort that ordered such a pair by path and a SemVer pair
        // by version would have no single order to settle on.
        label: "a non-SemVer stem between two SemVer priors",
        priors: || owned(&["1.10.0", "1.2", "1.9.0"]),
        chosen: Some("1.10.0"),
    },
    PriorRow {
        label: "a pre-release of the current version",
        priors: || owned(&["1.9.0", "2.0.0-rc.1"]),
        chosen: Some("2.0.0-rc.1"),
    },
    PriorRow {
        label: "only a newer prior and a non-SemVer stem",
        priors: || owned(&["1.2", "3.0.0"]),
        chosen: None,
    },
    PriorRow {
        // Enough entries that a sort with no total order has room to
        // contradict itself.
        label: "many interleaved SemVer and non-SemVer stems",
        priors: || {
            (1..=12)
                .flat_map(|minor| [format!("1.{minor}.0"), format!("1.{minor}")])
                .collect()
        },
        chosen: Some("1.12.0"),
    },
];

/// An upgrade compares against the newest SemVer baseline below it, whatever
/// else the crate directory holds, and a directory with no such baseline makes
/// the crate a new dependency.
///
/// The report names the prior it chose, so the choice is observable: every
/// prior here is a partial analysis, so each one yields the same
/// skipped-comparison finding and only its version differs.
#[test]
fn verify_compares_an_upgrade_against_the_newest_semver_prior_beside_a_non_semver_stem() {
    let broken: Vec<String> = PRIOR_ROWS.iter().filter_map(row_violation).collect();
    assert_eq!(broken, Vec::<String>::new(), "every prior-baseline row");
}

/// What one row's report said instead of the prior it must name.
fn row_violation(row: &PriorRow) -> Option<String> {
    let fixture = VendorFixture::new();
    write_library_crate(
        &fixture.crate_dir("prior-order"),
        &manifest("prior-order", CURRENT),
        "pub fn api() {}\n",
    );
    for prior in (row.priors)() {
        write(
            &fixture.baselines().path_for("prior-order", &prior),
            legacy_partial_baseline("prior-order", None),
        );
    }

    let verify = fixture.supply_chain("verify");
    let reported = match row.chosen {
        Some(prior) => verify.stdout.contains(&format!("upgraded from {prior} —")),
        None => {
            verify
                .stdout
                .contains(&format!("prior-order@{CURRENT} — capabilities:"))
                && !verify.stdout.contains("upgraded")
        }
    };
    match (verify.success(), reported) {
        (true, true) => None,
        _ => Some(format!(
            "{}: expected prior {:?}: {}",
            row.label,
            row.chosen,
            verify.transcript()
        )),
    }
}

fn owned(stems: &[&str]) -> Vec<String> {
    stems.iter().map(|stem| (*stem).to_owned()).collect()
}

#[test]
fn endpoint_only_upgrade_preserves_the_first_network_api_alert() {
    let fixture = VendorFixture::new();
    let dir = fixture.crate_dir("endpoint");
    write_library_crate(&dir, &manifest("endpoint", "0.1.0"), "pub fn api() {}");
    assert!(fixture.supply_chain("init").success());
    write(&dir.join("Cargo.toml"), manifest("endpoint", "0.2.0"));
    write(
        &dir.join("src/lib.rs"),
        r#"pub const URL: &str = "https://example.org";"#,
    );
    let literal = crate::baseline_cases::verify_failing_on_new_capability(&fixture);
    assert!(literal.success(), "{}", literal.transcript());
    assert!(fixture.supply_chain("update").success());
    write(&dir.join("Cargo.toml"), manifest("endpoint", "0.3.0"));
    write(
        &dir.join("src/lib.rs"),
        "pub fn api() { std::net::TcpStream::connect(addr); }",
    );
    let api = crate::baseline_cases::verify_failing_on_new_capability(&fixture);
    assert_eq!(api.code(), Some(1), "{}", api.transcript());
    assert!(api.stdout.contains("new capabilities: network"));
}
