//! `pedant` reads Kotlin: `capabilities` reports its findings under the `kotlin`
//! language, `gate` judges a Gradle Kotlin script by the build-script rules and
//! ordinary Kotlin source not, and `check` judges the style of both.

use std::fs;
use std::path::Path;

use serde_json::Value;

use crate::pedant_run::run_pedant_in;
use crate::process_guard::Completed;

/// A directory holding each `(relative path, contents)` pair.
///
/// `script_check` keeps a private twin of this: it is a retained file the plan
/// holds byte for byte, so its helper cannot be opened up to share.
fn tree(files: &[(&str, &str)]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a temporary directory should be available");
    for (relative, contents) in files {
        let path = dir.path().join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("a fixture directory should be creatable");
        }
        fs::write(&path, contents).expect("a fixture file should be writable");
    }
    dir
}

/// `pedant <args>` run in `dir`.
fn pedant(dir: &Path, args: &[&str]) -> Completed {
    run_pedant_in(dir, args, None)
}

/// A Gradle build script that names a repository by URL and runs `git`.
///
/// The URL is configuration Gradle resolves itself, so it must not fire the
/// deny-level `build-script-network`; the `exec` block runs a process at build
/// time, which `build-script-exec` warns about.
const BUILD_SCRIPT: &str = "\
repositories {
    maven { url = uri(\"https://repo.example.test/maven\") }
}

tasks.register(\"version\") {
    doLast {
        exec { commandLine(\"git\", \"describe\") }
    }
}
";

/// Ordinary Kotlin source that spawns a process at runtime.
const RUNTIME_SOURCE: &str = "\
fun run() {
    ProcessBuilder(\"ls\").start()
}
";

/// The rule names a `pedant gate -f json` run reports.
fn gate_rules(dir: &Path, files: &[&str]) -> Box<[String]> {
    let mut args = vec!["gate", "-f", "json"];
    args.extend_from_slice(files);
    let run = pedant(dir, &args);
    let stdout = run.stdout.to_string();
    assert_eq!(
        run.code(),
        Some(0),
        "no deny verdict fires on {files:?}:\n{stdout}\n{}",
        run.stderr
    );
    let report: Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|error| panic!("gate answers JSON ({error}):\n{stdout}"));
    report["gate_verdicts"]
        .as_array()
        .unwrap_or_else(|| panic!("gate states a verdict array:\n{stdout}"))
        .iter()
        .map(|verdict| {
            let rule = verdict["rule"].as_str().expect("a verdict names its rule");
            let severity = verdict["severity"]
                .as_str()
                .expect("a verdict states a severity");
            format!("{rule}:{severity}")
        })
        .collect()
}

#[test]
fn capabilities_report_kotlin_findings() {
    let dir = tree(&[(
        "src/main/kotlin/App.kt",
        "import java.net.Socket\n\nfun main() {\n    ProcessBuilder(\"ls\").start()\n}\n",
    )]);
    let run = pedant(dir.path(), &["capabilities", "src/main/kotlin/App.kt"]);
    let stdout = run.stdout.to_string();
    assert_eq!(
        run.code(),
        Some(0),
        "stdout:\n{stdout}\nstderr:\n{}",
        run.stderr
    );
    let profile: Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|error| panic!("capabilities answers JSON ({error}):\n{stdout}"));
    let findings: Box<[(&str, &str, &str)]> = profile["findings"]
        .as_array()
        .unwrap_or_else(|| panic!("a finding array:\n{stdout}"))
        .iter()
        .map(|finding| {
            (
                finding["capability"].as_str().unwrap_or_default(),
                finding["evidence"].as_str().unwrap_or_default(),
                finding["language"].as_str().unwrap_or_default(),
            )
        })
        .collect();
    assert_eq!(
        &*findings,
        &[
            ("network", "java.net.Socket", "kotlin"),
            ("process_exec", "ProcessBuilder", "kotlin"),
        ],
        "both findings report under the kotlin language:\n{stdout}"
    );
}

#[test]
fn gate_judges_gradle_scripts_as_build_hooks() {
    let dir = tree(&[
        ("build.gradle.kts", BUILD_SCRIPT),
        ("src/main/kotlin/A.kt", RUNTIME_SOURCE),
    ]);

    let both = gate_rules(dir.path(), &["build.gradle.kts", "src/main/kotlin/A.kt"]);
    assert_eq!(
        &*both,
        &["build-script-exec:warn".to_owned()],
        "the script's exec block warns, its repository URL is not a request, and \
         the runtime source's process is no build-script verdict"
    );

    let runtime = gate_rules(dir.path(), &["src/main/kotlin/A.kt"]);
    assert!(
        runtime
            .iter()
            .all(|rule| !rule.starts_with("build-script-")),
        "ordinary Kotlin source runs at runtime, got {runtime:?}"
    );
}

/// An `if` nested in an `if`.
const NESTED_IF: &str = "\
fun f(a: Boolean, b: Boolean) {
    if (a) {
        if (b) println(1)
    }
}
";

#[test]
fn check_reports_kotlin_violations() {
    let dir = tree(&[
        ("src/main/kotlin/A.kt", NESTED_IF),
        ("build.gradle.kts", NESTED_IF),
    ]);
    let run = pedant(
        dir.path(),
        &["check", "--format", "json", "build.gradle.kts", "src"],
    );
    let stdout = run.stdout.to_string();
    assert_eq!(run.code(), Some(1), "{stdout}\n{}", run.stderr);
    let report: Value = serde_json::from_str(&stdout).expect("check answers JSON");
    let found: Box<[(&str, &str, u64, u64)]> = report["violations"]
        .as_array()
        .expect("a violation array")
        .iter()
        .map(|violation| {
            assert!(
                violation["fix"]
                    .as_str()
                    .is_some_and(|fix| fix.contains("Kotlin: one subject-less `when`")),
                "the fix names Kotlin's alternatives: {violation}"
            );
            (
                violation["file"].as_str().unwrap_or_default(),
                violation["check"].as_str().unwrap_or_default(),
                violation["line"].as_u64().unwrap_or_default(),
                violation["column"].as_u64().unwrap_or_default(),
            )
        })
        .collect();
    assert_eq!(
        &*found,
        &[
            ("build.gradle.kts", "nested-if", 3, 9),
            ("src/main/kotlin/A.kt", "nested-if", 3, 9),
        ]
    );
}

#[test]
fn kotlin_syntax_error_is_reported_and_exits_2() {
    let dir = tree(&[
        ("src/Broken.kt", "fun ok() {}\nfun broken( {\n"),
        ("src/Nested.kt", NESTED_IF),
    ]);
    let run = pedant(dir.path(), &["check", "src"]);
    let (stdout, stderr) = (run.stdout.to_string(), run.stderr.to_string());
    assert_eq!(run.code(), Some(2), "{stdout}\n{stderr}");
    assert!(
        stderr.contains("src/Broken.kt: Kotlin syntax error at 2:1"),
        "{stderr}"
    );
    assert!(
        stdout.contains("src/Nested.kt:3:9: nested-if"),
        "the other file is still judged:\n{stdout}"
    );

    for command in ["capabilities", "gate"] {
        let run = pedant(dir.path(), &[command, "src/Broken.kt"]);
        assert_eq!(run.code(), Some(0), "{command}: {}", run.stderr);
    }
}

#[test]
fn a_disabled_path_skips_kotlin_style() {
    let dir = tree(&[
        ("gen/A.kt", NESTED_IF),
        ("gen/Broken.kt", "fun broken( {\n"),
        (".pedant.toml", "[overrides.\"gen/**\"]\nenabled = false\n"),
    ]);
    let run = pedant(dir.path(), &["check", "gen"]);
    assert_eq!(run.code(), Some(0), "{}\n{}", run.stdout, run.stderr);
}

#[test]
fn enabled_idiom_check_reports_with_its_fix() {
    let dir = tree(&[
        ("src/A.kt", "val a = b!!\n"),
        (".pedant.toml", "check_not_null_assertion = true\n"),
    ]);
    let run = pedant(dir.path(), &["check", "--format", "json", "src"]);
    let stdout = run.stdout.to_string();
    assert_eq!(run.code(), Some(1), "{stdout}\n{}", run.stderr);
    let report: Value = serde_json::from_str(&stdout).expect("check answers JSON");
    let violation = &report["violations"][0];
    assert_eq!(violation["check"], "not-null-assertion", "{stdout}");
    assert!(
        violation["fix"]
            .as_str()
            .is_some_and(|fix| fix.contains("requireNotNull")),
        "{stdout}"
    );
}
