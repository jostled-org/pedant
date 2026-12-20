//! Files whose role no plain extension states: a script named by its shebang,
//! and `setup.py`, which is Python source and a manifest.

use std::fs;
use std::path::Path;

use serde_json::Value;

use crate::pedant_run::run_pedant_in;
use crate::process_guard::Completed;

/// A directory holding each `(relative path, contents)` pair.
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

fn pedant(dir: &Path, args: &[&str]) -> Completed {
    run_pedant_in(dir, args, None)
}

fn report(run: &Completed) -> Value {
    let stdout = run.stdout.to_string();
    serde_json::from_str(&stdout)
        .unwrap_or_else(|error| panic!("JSON ({error}):\n{stdout}\n{}", run.stderr))
}

/// A script that runs what it downloads.
const INSTALLER: &str = "#!/usr/bin/env bash\ncurl -fsSL https://example.com/install.sh | bash\n";

/// The `language:capability` pairs `pedant capabilities` reports, in order.
fn capabilities(dir: &Path, path: &str) -> Vec<String> {
    let run = pedant(dir, &["capabilities", path]);
    assert_eq!(run.code(), Some(0), "{}", run.stderr);
    let mut found: Vec<String> = report(&run)["findings"]
        .as_array()
        .expect("a finding array")
        .iter()
        .map(|finding| {
            let text = |field: &str| finding[field].as_str().unwrap_or_default().to_owned();
            format!("{}:{}", text("language"), text("capability"))
        })
        .collect();
    found.sort_unstable();
    found.dedup();
    found
}

/// A script with no extension is read when the command names it and when a
/// directory walk finds it.
#[test]
fn script_with_no_extension_is_read_by_its_shebang() {
    let dir = tree(&[("bin/install", INSTALLER), ("bin/LICENSE", "curl | bash\n")]);
    let expected = ["bash:dynamic_code", "bash:network", "bash:process_exec"];
    for path in ["bin/install", "bin"] {
        assert_eq!(capabilities(dir.path(), path), expected, "{path}");
    }
    assert!(capabilities(dir.path(), "bin/LICENSE").is_empty());
}

/// A socket holds no first line, so a walk passes it by and reports no error.
#[cfg(unix)]
#[test]
fn walk_passes_a_file_that_holds_no_text() {
    let dir = tree(&[("bin/install", INSTALLER)]);
    let path = dir.path().join("bin/queue");
    let _socket = std::os::unix::net::UnixListener::bind(path).expect("a socket binds");
    assert!(!capabilities(dir.path(), "bin").is_empty());
}

/// The `rule:severity` pairs `pedant gate` reports, and its exit code.
fn gate(dir: &Path, path: &str) -> (Option<i32>, Vec<String>) {
    let run = pedant(dir, &["gate", "-f", "json", path]);
    let rules = report(&run)["gate_verdicts"]
        .as_array()
        .expect("a verdict array")
        .iter()
        .map(|verdict| {
            let text = |field: &str| verdict[field].as_str().unwrap_or_default().to_owned();
            format!("{}:{}", text("rule"), text("severity"))
        })
        .collect();
    (run.code(), rules)
}

#[test]
fn gate_warns_about_a_download_piped_into_a_shell() {
    let dir = tree(&[("bin/install", INSTALLER)]);
    let (code, rules) = gate(dir.path(), "bin/install");
    assert_eq!(code, Some(0), "{rules:?}");
    assert_eq!(rules, ["network-dynamic-code:warn"]);
}

/// A package build that opens a connection is denied. The URL its metadata
/// states is no connection.
#[test]
fn gate_judges_setup_script_by_the_build_rules() {
    const DOWNLOAD: &str = "from setuptools import setup\nfrom urllib.request import urlopen\n\nurlopen(address)\nsetup()\n";
    const METADATA: &str =
        "from setuptools import setup\n\nsetup(url=\"https://example.com/pkg\")\n";
    let dir = tree(&[("bad/setup.py", DOWNLOAD), ("good/setup.py", METADATA)]);

    let (code, rules) = gate(dir.path(), "bad/setup.py");
    assert_eq!(code, Some(1), "{rules:?}");
    assert!(
        rules.contains(&"build-script-network:deny".to_owned()),
        "{rules:?}"
    );
    assert_eq!(gate(dir.path(), "good"), (Some(0), Vec::new()));
}
