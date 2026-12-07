//! `pedant check` judges JavaScript and TypeScript files under the same
//! config, overrides, and exit codes as Rust files. Only `check` judges
//! style, so a script the grammar cannot read fails `check` and nothing else.

use std::fs;
use std::path::Path;

use crate::pedant_run::run_pedant_in;
use crate::process_guard::Completed;

/// Four levels of nesting: the innermost `if` is over the default limit of 3,
/// and it sits inside an `if`.
const DEEP: &str = "\
export function f(a, b, c, d) {
  if (a) {
    for (const x of b) {
      while (c) {
        if (d) { return x; }
      }
    }
  }
}
";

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

/// `pedant <args>` run in `dir`.
fn pedant(dir: &Path, args: &[&str]) -> Completed {
    run_pedant_in(dir, args, None)
}

#[test]
fn check_reports_script_style_under_the_project_config() {
    let dir = tree(&[
        ("src/deep.ts", DEEP),
        ("src/log.js", "console.log(1);\n"),
        (".pedant.toml", "check_console_log = true\n"),
    ]);
    let run = pedant(dir.path(), &["check", "src"]);
    let stdout = run.stdout.to_string();
    assert_eq!(
        run.code(),
        Some(1),
        "a deny violation fails the run:\n{stdout}"
    );
    for expected in [
        "src/deep.ts:5:9: max-depth",
        "src/deep.ts:5:9: nested-if",
        "src/log.js:1:1: console-log",
    ] {
        assert!(
            stdout.contains(expected),
            "expected {expected}, got:\n{stdout}"
        );
    }
}

#[test]
fn check_passes_a_clean_script() {
    let dir = tree(&[(
        "src/ok.ts",
        "export const add = (a: number, b: number) => a + b;\n",
    )]);
    let run = pedant(dir.path(), &["check", "src"]);
    assert_eq!(
        run.code(),
        Some(0),
        "stdout:\n{}\nstderr:\n{}",
        run.stdout,
        run.stderr
    );
}

#[test]
fn an_unparsable_script_fails_check_and_nothing_else() {
    let dir = tree(&[("src/broken.ts", "export function (\n")]);
    let check = pedant(dir.path(), &["check", "src"]);
    let stderr = check.stderr.to_string();
    assert_eq!(check.code(), Some(2), "stderr:\n{stderr}");
    assert!(
        stderr.contains("src/broken.ts: TypeScript syntax error at 1:"),
        "got:\n{stderr}"
    );

    let capabilities = pedant(dir.path(), &["capabilities", "src"]);
    assert_eq!(
        capabilities.code(),
        Some(0),
        "capability detection reads what it can: {}",
        capabilities.stderr
    );
}

#[test]
fn a_disabled_path_skips_script_style() {
    let dir = tree(&[
        ("gen/deep.ts", DEEP),
        (".pedant.toml", "[overrides.\"gen/**\"]\nenabled = false\n"),
    ]);
    let run = pedant(dir.path(), &["check", "gen"]);
    assert_eq!(run.code(), Some(0), "stdout:\n{}", run.stdout);
}

/// A Svelte component with one script finding and one markup finding.
const WIDGET: &str = "<script>\n  console.log(1);\n</script>\n<div>{@html marked(t)}</div>\n";

#[test]
fn check_reports_component_style_at_component_positions() {
    let dir = tree(&[
        ("src/Widget.svelte", WIDGET),
        (
            ".pedant.toml",
            "check_console_log = true\ncheck_raw_html = true\n",
        ),
    ]);
    let run = pedant(dir.path(), &["check", "src"]);
    let stdout = run.stdout.to_string();
    for expected in [
        "src/Widget.svelte:2:3: console-log",
        "src/Widget.svelte:4:13: raw-html",
    ] {
        assert!(
            stdout.contains(expected),
            "expected {expected}, got:\n{stdout}"
        );
    }
    assert_eq!(run.code(), Some(1), "stderr:\n{}", run.stderr);
}

#[test]
fn an_unparsable_component_fails_check_and_its_capabilities_are_still_read() {
    let dir = tree(&[(
        "src/Bad.svelte",
        "<script>\n  import net from 'net';\n</script>\n<div>{#if a}</p>\n",
    )]);
    let check = pedant(dir.path(), &["check", "src"]);
    let stderr = check.stderr.to_string();
    assert_eq!(check.code(), Some(2), "stderr:\n{stderr}");
    assert!(
        stderr.contains("src/Bad.svelte: Svelte syntax error at "),
        "got:\n{stderr}"
    );

    let capabilities = pedant(dir.path(), &["capabilities", "src"]);
    let stdout = capabilities.stdout.to_string();
    assert_eq!(capabilities.code(), Some(0), "{}", capabilities.stderr);
    assert!(stdout.contains("\"network\""), "got:\n{stdout}");
}
