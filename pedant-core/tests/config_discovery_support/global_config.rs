//! Global config discovery: `$XDG_CONFIG_HOME/pedant/config.toml` when that
//! variable is an absolute path, else `$HOME/.config/pedant/config.toml`.
//!
//! A submodule of `tests/config_discovery.rs`, reached through a `#[path]`
//! attribute and not a test root of its own.

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use pedant_core::check_config::find_global_config_file;

/// Set in a re-executed copy of this test binary. The copy runs one global
/// config case in its own process, so the case can choose `HOME`,
/// `XDG_CONFIG_HOME` and the working directory without writing the
/// environment of this process, which edition 2024 makes `unsafe` and which
/// every sibling case would race.
const GLOBAL_CONFIG_CHILD: &str = "PEDANT_CORE_GLOBAL_CONFIG_CHILD";

/// The path the child must find.
const GLOBAL_CONFIG_EXPECTED: &str = "PEDANT_CORE_GLOBAL_CONFIG_EXPECTED";

/// The longest a child case may run before it counts as hung.
const GLOBAL_CONFIG_CHILD_BUDGET: Duration = Duration::from_secs(30);

/// One global config discovery case: the environment it runs under and the
/// path it must find.
struct GlobalConfigCase<'a> {
    /// The exact libtest name of the case that re-executes itself, module
    /// path included.
    test_name: &'a str,
    home: &'a Path,
    /// `None` removes the variable from the child's environment.
    xdg_config_home: Option<&'a OsStr>,
    current_dir: &'a Path,
    expected: &'a Path,
}

/// In the child, check discovery against the expected path and return `true`.
/// In the parent, return `false` so the caller runs the case.
fn run_global_config_child() -> bool {
    if std::env::var_os(GLOBAL_CONFIG_CHILD).is_none() {
        return false;
    }
    let expected = std::env::var_os(GLOBAL_CONFIG_EXPECTED).map(PathBuf::from);
    assert_eq!(
        find_global_config_file(),
        expected,
        "global config discovery under HOME={:?} XDG_CONFIG_HOME={:?} in {:?}",
        std::env::var_os("HOME"),
        std::env::var_os("XDG_CONFIG_HOME"),
        std::env::current_dir(),
    );
    true
}

/// Re-execute this test binary for one case and require the child to pass.
fn assert_global_config_case(case: &GlobalConfigCase<'_>) {
    let mut command =
        Command::new(std::env::current_exe().expect("test binary should have a path"));
    command
        .args(["--exact", case.test_name, "--nocapture", "--test-threads=1"])
        .current_dir(case.current_dir)
        .env(GLOBAL_CONFIG_CHILD, "1")
        .env(GLOBAL_CONFIG_EXPECTED, case.expected)
        .env("HOME", case.home);
    match case.xdg_config_home {
        Some(value) => command.env("XDG_CONFIG_HOME", value),
        None => command.env_remove("XDG_CONFIG_HOME"),
    };
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("global config child should start");
    let deadline = Instant::now() + GLOBAL_CONFIG_CHILD_BUDGET;
    loop {
        let status = child.try_wait().expect("child status should be readable");
        match (status, Instant::now() >= deadline) {
            (Some(_), _) => break,
            (None, true) => {
                let killed = child.kill();
                panic!(
                    "global config child exceeded {GLOBAL_CONFIG_CHILD_BUDGET:?}: kill {killed:?}"
                );
            }
            (None, false) => std::thread::sleep(Duration::from_millis(10)),
        }
    }
    let output = child
        .wait_with_output()
        .expect("child output should be readable");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{} failed in its child process:\n{stdout}{}",
        case.test_name,
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        stdout.contains("1 passed"),
        "{} ran no case in its child process:\n{stdout}",
        case.test_name
    );
}

/// A home directory holding `.config/pedant/config.toml`, and a working
/// directory holding a decoy `pedant/config.toml` that a relative lookup would
/// find.
fn global_config_dirs() -> (tempfile::TempDir, PathBuf, tempfile::TempDir) {
    let home = tempfile::tempdir().expect("temporary home should exist");
    let home_config = home
        .path()
        .join(".config")
        .join("pedant")
        .join("config.toml");
    fs::create_dir_all(home_config.parent().expect("config path has a parent"))
        .expect("home config directory should be creatable");
    fs::write(&home_config, "").expect("home config should be writable");
    let cwd = tempfile::tempdir().expect("temporary working directory should exist");
    fs::create_dir(cwd.path().join("pedant")).expect("decoy directory should be creatable");
    fs::write(cwd.path().join("pedant").join("config.toml"), "")
        .expect("decoy config should be writable");
    (home, home_config, cwd)
}

/// The XDG Base Directory specification treats an empty `XDG_CONFIG_HOME` as
/// unset, so discovery falls back to `$HOME/.config` and never reads a
/// `pedant/config.toml` relative to the working directory.
#[test]
fn global_config_treats_empty_xdg_config_home_as_unset() {
    if run_global_config_child() {
        return;
    }
    let (home, home_config, cwd) = global_config_dirs();
    assert_global_config_case(&GlobalConfigCase {
        test_name: "global_config::global_config_treats_empty_xdg_config_home_as_unset",
        home: home.path(),
        xdg_config_home: Some(OsStr::new("")),
        current_dir: cwd.path(),
        expected: &home_config,
    });
}

/// A non-empty `XDG_CONFIG_HOME` is the global config base.
#[test]
fn global_config_reads_a_set_xdg_config_home() {
    if run_global_config_child() {
        return;
    }
    let (home, _home_config, cwd) = global_config_dirs();
    let xdg = tempfile::tempdir().expect("temporary XDG config home should exist");
    let xdg_config = xdg.path().join("pedant").join("config.toml");
    fs::create_dir(xdg.path().join("pedant")).expect("XDG config directory should be creatable");
    fs::write(&xdg_config, "").expect("XDG config should be writable");
    assert_global_config_case(&GlobalConfigCase {
        test_name: "global_config::global_config_reads_a_set_xdg_config_home",
        home: home.path(),
        xdg_config_home: Some(xdg.path().as_os_str()),
        current_dir: cwd.path(),
        expected: &xdg_config,
    });
}

/// An unset `XDG_CONFIG_HOME` falls back to `$HOME/.config`.
#[test]
fn global_config_reads_home_when_xdg_config_home_is_unset() {
    if run_global_config_child() {
        return;
    }
    let (home, home_config, cwd) = global_config_dirs();
    assert_global_config_case(&GlobalConfigCase {
        test_name: "global_config::global_config_reads_home_when_xdg_config_home_is_unset",
        home: home.path(),
        xdg_config_home: None,
        current_dir: cwd.path(),
        expected: &home_config,
    });
}

/// The XDG Base Directory specification makes a relative `XDG_CONFIG_HOME`
/// invalid, so discovery ignores it like an unset one and never reads the
/// decoy `pedant/config.toml` below the working directory.
#[test]
fn global_config_ignores_a_relative_xdg_config_home() {
    if run_global_config_child() {
        return;
    }
    let (home, home_config, cwd) = global_config_dirs();
    assert_global_config_case(&GlobalConfigCase {
        test_name: "global_config::global_config_ignores_a_relative_xdg_config_home",
        home: home.path(),
        xdg_config_home: Some(OsStr::new(".")),
        current_dir: cwd.path(),
        expected: &home_config,
    });
}
