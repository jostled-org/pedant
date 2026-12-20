//! `pedant capabilities` and `pedant gate` read Kotlin: a source reports its
//! findings under the `kotlin` language, and a Gradle Kotlin script is judged
//! by the build-script rules while ordinary Kotlin source is not.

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
