use crate::baseline_store::VendoredWorkspace;
use crate::fixtures::{VendorFixture, manifest, write, write_library_crate};
use crate::process_guard::Completed;
use serde_json::Value;
use std::fs;

const RULE: &str = r#"
[[supply-chain.missing-module]]
crate = "broken"
version = "1.0.0"
target-kind = "lib"
target = "broken"
declared-in = "src/lib.rs"
module = "ghost"
attempted = "src/ghost.rs"
reason = "reviewed 100% missing test helper"
"#;
const VERIFY: &[&str] = &["supply-chain", "verify"];
const NONE: &[&str] = &["supply-chain", "verify", "--fail-on", "none"];

fn library(fixture: &VendorFixture, name: &str, source: &str) {
    write_library_crate(&fixture.crate_dir(name), &manifest(name, "1.0.0"), source);
}

fn policy(fixture: &VendorFixture, rule: &str) {
    write(&fixture.consumer().join(".pedant.toml"), rule);
}

fn broken() -> VendorFixture {
    let fixture = VendorFixture::new();
    library(&fixture, "broken", "#[cfg(test)] mod ghost;");
    fixture
}

fn check_exit(run: &Completed, code: i32) {
    assert_eq!(run.code(), Some(code), "{}", run.transcript());
}

fn published(fixture: &VendorFixture, args: &[&str], code: i32, status: &str) -> Value {
    let root = fixture.script_dir();
    let output = root.join("outputs");
    write(&output, "");
    let run = fixture.run_with_env(
        args,
        &[
            ("GITHUB_OUTPUT", output.to_str().unwrap()),
            ("TMPDIR", root.to_str().unwrap()),
        ],
    );
    check_exit(&run, code);
    assert!(
        !run.stdout.contains("All dependencies match"),
        "{}",
        run.transcript()
    );
    let lines = fs::read_to_string(output).unwrap();
    let mut lines = lines.lines();
    assert_eq!(lines.next().unwrap(), format!("status={status}"));
    let path = lines.next().unwrap().strip_prefix("report=").unwrap();
    assert!(lines.next().is_none());
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

#[test]
fn verify_keeps_both_siblings_and_publishes_rejected_and_reviewed_gaps() {
    let fixture = broken();
    library(&fixture, "after", "pub fn ok() {}");
    library(&fixture, "zulu", "pub fn ok() {}");
    for args in [VERIFY, NONE] {
        let run = fixture.run(args);
        check_exit(&run, 2);
        for name in ["after", "zulu"] {
            assert_eq!(
                run.stdout.matches(&format!("{name}@1.0.0")).count(),
                1,
                "{}",
                run.transcript()
            );
        }
    }
    let report = published(&fixture, NONE, 2, "new-dependency");
    assert_eq!(report["coverage_gaps"][0]["accepted"], false);
    policy(&fixture, RULE);
    let report = published(&fixture, VERIFY, 0, "new-dependency");
    assert_eq!(report["findings"].as_array().unwrap().len(), 2);
    let gap = &report["coverage_gaps"][0];
    assert_eq!(gap["accepted"], true);
    assert_eq!(gap["name"], "broken");
    assert_eq!(
        gap["errors"][0]["reason"],
        "reviewed 100% missing test helper"
    );
    let debug = fixture.debug_package("broken");
    assert!(
        debug.stderr.contains("incomplete"),
        "{}",
        debug.transcript()
    );
    assert!(!debug.stderr.contains("source_hash:"));
    assert!(debug.stdout.contains("::warning::"));
    assert!(debug.stdout.contains("100%25"));
    check_exit(
        &fixture.run(&["supply-chain", "verify", "--fail-on", "new-dependency"]),
        1,
    );
}

#[test]
fn accepted_gap_does_not_mute_a_hash_mismatch_or_allow_writes() {
    let fixture = VendorFixture::new();
    library(&fixture, "alpha", "pub fn before() {}");
    check_exit(&fixture.supply_chain("init"), 0);
    write(&fixture.baselines().path_for("stale", "1.0.0"), "{}");
    let before = fixture.baselines().bytes();
    library(&fixture, "alpha", "pub fn after() {}");
    library(&fixture, "broken", "mod ghost;");
    published(&fixture, NONE, 2, "hash-mismatch");
    policy(&fixture, RULE);
    for cmd in ["init", "update"] {
        check_exit(&fixture.supply_chain(cmd), 2);
        assert_eq!(fixture.baselines().bytes(), before);
    }
    let report = published(&fixture, VERIFY, 1, "hash-mismatch");
    assert_eq!(report["findings"][0]["name"], "alpha");
    published(&fixture, NONE, 0, "hash-mismatch");
    library(&fixture, "second", "mod ghost;");
    let mixed = published(&fixture, NONE, 2, "hash-mismatch");
    assert_eq!(mixed["coverage_gaps"].as_array().unwrap().len(), 2);
    assert_eq!(fixture.baselines().bytes(), before);
}

#[test]
fn published_webpki_preserves_other_comparisons_at_every_threshold() {
    use crate::pedant_run::run_pedant_in;
    let root = tempfile::tempdir().unwrap();
    let manifest = format!(
        "{}\n[dependencies]\nrustls-webpki = {{ version = \"=0.103.17\", default-features = false }}\n",
        manifest("webpki-repro", "0.1.0")
    );
    write_library_crate(root.path(), &manifest, "");
    write(&root.path().join("Cargo.lock"), include_str!("webpki.lock"));
    let verify = |args: &[&str], code, accepted| {
        let run = run_pedant_in(root.path(), args, None);
        check_exit(&run, code);
        for name in ["rustls-pki-types@1.16.0", "untrusted@0.9.0"] {
            assert!(
                run.stdout.contains(&format!("::notice::[cargo] {name}")),
                "{}",
                run.transcript()
            );
        }
        assert!(run.stdout.contains("rustls-webpki@0.103.17"));
        assert!(run.stdout.contains("test_utils"));
        assert_eq!(run.stdout.contains("reviewed exception"), accepted);
    };
    verify(VERIFY, 2, false);
    verify(NONE, 2, false);
    let rule = RULE
        .replace("crate = \"broken\"", "crate = \"rustls-webpki\"")
        .replace("broken", "webpki")
        .replace("1.0.0", "0.103.17")
        .replace("ghost", "test_utils");
    write(&root.path().join(".pedant.toml"), rule);
    verify(VERIFY, 0, true);
    verify(NONE, 0, true);
    verify(
        &["supply-chain", "verify", "--fail-on", "new-dependency"],
        1,
        true,
    );
}

#[test]
fn every_selector_is_required_and_repaired_packages_are_compared() {
    let fixture = broken();
    for (from, to) in [
        ("crate = \"broken\"", "crate = \"other\""),
        ("1.0.0", "1.0.0+other"),
        ("\"lib\"", "\"bin\""),
        ("target = \"broken\"", "target = \"other\""),
        ("src/lib.rs", "src/other.rs"),
        ("\"ghost\"", "\"other\""),
        ("src/ghost.rs", "src/other.rs"),
    ] {
        policy(&fixture, &RULE.replace(from, to));
        let gap = published(&fixture, NONE, 2, "verification-incomplete");
        assert_eq!(gap["coverage_gaps"][0]["accepted"], false, "{from}");
        assert!(gap["coverage_gaps"][0]["errors"][0].get("reason").is_none());
    }
    policy(&fixture, RULE);
    published(&fixture, NONE, 0, "verification-incomplete");
    for command in ["init", "update"] {
        check_exit(&fixture.supply_chain(command), 2);
        assert!(!fixture.baselines().path().exists());
    }
    library(&fixture, "broken", "pub fn first() {}");
    check_exit(&fixture.supply_chain("init"), 0);
    library(&fixture, "broken", "pub fn changed() {}");
    let report = published(&fixture, VERIFY, 1, "hash-mismatch");
    assert!(report.get("coverage_gaps").is_none());
}

#[test]
fn a_second_site_target_or_parse_failure_requires_independent_evidence() {
    let fixture = broken();
    let dir = fixture.crate_dir("broken");
    policy(&fixture, RULE);
    write(&dir.join("src/lib.rs"), "mod ghost; mod second;");
    write(&dir.join("src/main.rs"), "mod ghost; fn main() {}");
    let report = published(&fixture, NONE, 2, "verification-incomplete");
    let errors = report["coverage_gaps"][0]["errors"].as_array().unwrap();
    assert_eq!(errors.len(), 3);
    assert_eq!(errors[0]["target_kind"], "lib");
    assert!(errors[0]["reason"].is_string());
    assert_eq!(errors[1]["module"], "second");
    assert_eq!(errors[2]["target_kind"], "bin");
    assert!(errors[2].get("reason").is_none());
    let second = RULE.replace("ghost", "second");
    let binary = RULE
        .replace("\"lib\"", "\"bin\"")
        .replace("src/lib.rs", "src/main.rs");
    policy(&fixture, &format!("{RULE}{second}{binary}"));
    published(&fixture, VERIFY, 0, "verification-incomplete");
    write(&dir.join("build.rs"), "fn ( {");
    let mixed = published(&fixture, NONE, 2, "verification-incomplete");
    let last = &mixed["coverage_gaps"][0]["errors"][3];
    assert_eq!(last["target_kind"], "build-script");
    assert_eq!(last["kind"], "other");
    write(&dir.join("build.rs"), vec![b' '; 8 * 1024 * 1024 + 1]);
    let run = fixture.run(NONE);
    check_exit(&run, 2);
    assert!(run.stderr.contains("ceiling"), "{}", run.transcript());
}

#[test]
fn project_and_comparison_errors_are_isolated_from_workspace_members() {
    let fixture = VendorFixture::new();
    let workspace = fixture.crate_dir("workspace");
    write(
        &workspace.join("Cargo.toml"),
        "[workspace]\nmembers=[\"broken\",\"healthy\"]",
    );
    write_library_crate(
        &workspace.join("broken"),
        &manifest("broken", "1.0.0"),
        "mod ghost;",
    );
    write_library_crate(
        &workspace.join("healthy"),
        &manifest("healthy", "1.0.0"),
        "",
    );
    write(&fixture.crate_dir("bad").join("Cargo.toml"), "[package");
    for (name, version) in [("corrupt", "1.0.0"), ("prior", "0.1.0")] {
        library(&fixture, name, "");
        write(&fixture.baselines().path_for(name, version), "not JSON");
    }
    library(&fixture, "wrong", "");
    fs::create_dir_all(fixture.baselines().path_for("wrong", "1.0.0")).unwrap();
    policy(&fixture, RULE);
    let report = published(&fixture, NONE, 2, "new-dependency");
    assert_eq!(report["findings"][0]["name"], "healthy");
    let gaps = report["coverage_gaps"].as_array().unwrap();
    assert_eq!(gaps.len(), 5);
    assert_eq!(gaps[0]["stage"], "project");
    assert_eq!(gaps[0]["directory"], "bad");
    assert!(gaps[0].get("name").is_none());
    assert_eq!(
        gaps.iter()
            .filter(|gap| gap["stage"] == "comparison" && gap["accepted"] == false)
            .count(),
        3
    );
    assert_eq!(gaps[3]["accepted"], true);
    assert_eq!(gaps[3]["errors"][0]["declared_in"], "src/lib.rs");
}

#[test]
#[cfg(unix)]
fn a_matching_rule_cannot_excuse_an_unreadable_module() {
    let fixture = broken();
    policy(&fixture, RULE);
    library(&fixture, "healthy", "");
    std::os::unix::fs::symlink("ghost.rs", fixture.crate_dir("broken").join("src/ghost.rs"))
        .unwrap();
    let report = published(&fixture, NONE, 2, "new-dependency");
    let cause = &report["coverage_gaps"][0]["errors"][0];
    assert_eq!(cause["kind"], "other");
    assert!(
        cause["detail"]
            .as_str()
            .unwrap()
            .contains("could not be resolved")
    );
    assert!(cause.get("reason").is_none());
    assert_eq!(report["findings"][0]["name"], "healthy");
}

#[test]
fn global_policy_cannot_authorize_a_gap() {
    let fixture = broken();
    let root = fixture.script_dir();
    write(&root.join("pedant/config.toml"), RULE);
    write(&root.join(".pedant.toml"), RULE);
    let run = fixture.run_with_env(NONE, &[("XDG_CONFIG_HOME", root.to_str().unwrap())]);
    check_exit(&run, 2);
    assert!(run.stdout.contains("unaccepted"));
}

#[test]
#[cfg(unix)]
fn invalid_policy_stops_before_vendoring_or_publishing() {
    use crate::fake_cargo::run_with_fake_cargo;
    for case in ["parse", "read", "link", "dangling", "directory", "valid"] {
        let fixture = broken();
        let root = fixture.script_dir();
        let path = fixture.consumer().join(".pedant.toml");
        let external = root.join("policy");
        let output = root.join("outputs");
        write(&external, RULE);
        match case {
            "parse" => write(&path, "["),
            "read" => write(&path, [0xff]),
            "link" => std::os::unix::fs::symlink(&external, &path).unwrap(),
            "dangling" => std::os::unix::fs::symlink("absent", &path).unwrap(),
            "directory" => fs::create_dir(&path).unwrap(),
            _ => write(&path, RULE),
        }
        let run = run_with_fake_cargo(
            root,
            fixture.consumer(),
            "touch invoked; exit 1",
            NONE,
            &[("GITHUB_OUTPUT", output.to_str().unwrap())],
        );
        check_exit(&run, 2);
        assert_eq!(
            fixture.consumer().join("invoked").exists(),
            case == "valid",
            "{}",
            run.transcript()
        );
        assert_eq!(
            run.stderr.contains(".pedant.toml"),
            case != "valid",
            "{}",
            run.transcript()
        );
        assert!(!output.exists());
    }
}

#[test]
#[cfg(feature = "resolution-test-support")]
fn receipt_omits_unverified_packages() {
    use crate::probe_receipt::{Expected, RECEIPT_ENV, consume};
    let fixture = broken();
    library(&fixture, "healthy", "pub fn sample() {}");
    let path = fixture.script_dir().join("receipt.json");
    let run = fixture.run_with_env(VERIFY, &[(RECEIPT_ENV, path.to_str().unwrap())]);
    check_exit(&run, 2);
    consume(
        &path,
        &Expected {
            name: "healthy",
            version: "1.0.0",
            files: &[(
                "./src/lib.rs",
                fixture.crate_dir("healthy").join("src/lib.rs"),
            )],
        },
    )
    .unwrap();
}

#[test]
fn an_accepted_gap_preserves_upgrade_policy_and_legacy_notices() {
    let fixture = VendorFixture::new();
    library(&fixture, "upgrade", "pub fn before() {}");
    check_exit(&fixture.supply_chain("init"), 0);
    library(&fixture, "broken", "mod ghost;");
    policy(&fixture, RULE);
    write_library_crate(
        &fixture.crate_dir("upgrade"),
        &manifest("upgrade", "2.0.0"),
        "use std::fs; pub fn after() { let _ = fs::metadata(\".\"); }",
    );
    let args = &["supply-chain", "verify", "--fail-on", "new-capability"];
    published(&fixture, args, 1, "new-capability");
    write(
        &fixture.baselines().path_for("upgrade", "1.0.0"),
        crate::baseline_cases::legacy_partial_baseline("upgrade", Some("1.65")),
    );
    let report = published(&fixture, args, 0, "verification-incomplete");
    assert_eq!(report["findings"][0]["level"], "analysis-incomplete");
    assert!(
        report["findings"][0]["detail"]
            .as_str()
            .unwrap()
            .contains("1.65")
    );
}

#[test]
fn workspace_failure_never_publishes_a_completed_report() {
    let fixture = broken();
    policy(&fixture, RULE);
    let output = fixture.script_dir().join("outputs");
    let env = [("GITHUB_OUTPUT", output.to_str().unwrap())];
    let run = crate::fake_cargo::run_with_fake_cargo(
        fixture.script_dir(),
        fixture.consumer(),
        "exit 0",
        NONE,
        &env,
    );
    check_exit(&run, 2);
    assert!(
        run.stderr.contains("failed to read directory"),
        "{}",
        run.transcript()
    );
    assert!(!output.exists());
    fs::rename(
        fixture.consumer().join("Cargo.lock"),
        fixture.consumer().join("missing"),
    )
    .unwrap();
    let run = fixture.run_with_env(NONE, &env);
    check_exit(&run, 2);
    assert!(run.stderr.contains("no Cargo.lock"));
    assert!(!output.exists());
}

#[test]
fn failed_publication_does_not_hide_results_from_the_operator() {
    let fixture = broken();
    library(&fixture, "healthy", "");
    let run = fixture.run_with_env(NONE, &[("GITHUB_OUTPUT", "nonexistent/outputs")]);
    check_exit(&run, 2);
    assert!(run.stderr.contains("failed to write GitHub output"));
    assert!(run.stdout.contains("healthy@1.0.0"), "{}", run.transcript());
    assert!(run.stdout.contains("broken@1.0.0"));
}
