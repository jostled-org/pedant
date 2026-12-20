//! The Python capability tables, and how a name matches them.

use pedant_types::Capability;

use crate::string_analysis::matches_module_prefix;

/// A row of a call-site table: the text it matches, the capability, and the
/// evidence. Text that ends in `(` is a call; any other text is a use.
pub(super) type Row = (&'static str, Capability, &'static str);

/// Import-level pattern: a module, whole or as the package of a submodule,
/// mapped to capability.
const IMPORT_PATTERNS: &[(&str, Capability)] = &[
    // Network
    ("socket", Capability::Network),
    ("socketserver", Capability::Network),
    ("urllib", Capability::Network),
    ("requests", Capability::Network),
    ("httpx", Capability::Network),
    ("aiohttp", Capability::Network),
    // Process execution
    ("subprocess", Capability::ProcessExec),
    // Env access
    ("dotenv", Capability::EnvAccess),
    // Crypto
    ("cryptography", Capability::Crypto),
    ("hashlib", Capability::Crypto),
    ("hmac", Capability::Crypto),
    ("Crypto", Capability::Crypto),
    // FFI
    ("ctypes", Capability::Ffi),
    ("cffi", Capability::Ffi),
];

/// Files, processes, and the environment. Both tiers scan lines for these, so
/// `path.open(` counts as `open(` does.
pub(super) const CALL_SITE_PATTERNS: &[Row] = &[
    ("os.system(", Capability::ProcessExec, "os.system"),
    ("os.execl(", Capability::ProcessExec, "os.exec*"),
    ("os.execle(", Capability::ProcessExec, "os.exec*"),
    ("os.execlp(", Capability::ProcessExec, "os.exec*"),
    ("os.execlpe(", Capability::ProcessExec, "os.exec*"),
    ("os.execv(", Capability::ProcessExec, "os.exec*"),
    ("os.execve(", Capability::ProcessExec, "os.exec*"),
    ("os.execvp(", Capability::ProcessExec, "os.exec*"),
    ("os.execvpe(", Capability::ProcessExec, "os.exec*"),
    ("os.environ", Capability::EnvAccess, "os.environ"),
    ("os.getenv(", Capability::EnvAccess, "os.getenv"),
    ("open(", Capability::FileRead, "open()"),
    ("shutil.copy(", Capability::FileWrite, "shutil.copy"),
    ("shutil.copy2(", Capability::FileWrite, "shutil.copy"),
    ("shutil.copytree(", Capability::FileWrite, "shutil.copy"),
    ("shutil.move(", Capability::FileWrite, "shutil.move"),
    ("shutil.rmtree(", Capability::FileWrite, "shutil.rmtree"),
];

/// Clock reads. `datetime` and `date` are modules' classes that code imports
/// by name, so each has its short spelling too.
pub(super) const CLOCK_PATTERNS: &[Row] = &[
    ("time.time(", Capability::SystemTime, "time.time"),
    ("time.time_ns(", Capability::SystemTime, "time.time_ns"),
    ("time.monotonic(", Capability::SystemTime, "time.monotonic"),
    (
        "time.monotonic_ns(",
        Capability::SystemTime,
        "time.monotonic_ns",
    ),
    (
        "time.perf_counter(",
        Capability::SystemTime,
        "time.perf_counter",
    ),
    (
        "time.perf_counter_ns(",
        Capability::SystemTime,
        "time.perf_counter_ns",
    ),
    (
        "datetime.datetime.now(",
        Capability::SystemTime,
        "datetime.now",
    ),
    (
        "datetime.datetime.utcnow(",
        Capability::SystemTime,
        "datetime.utcnow",
    ),
    (
        "datetime.datetime.today(",
        Capability::SystemTime,
        "datetime.today",
    ),
    ("datetime.date.today(", Capability::SystemTime, "date.today"),
    ("datetime.now(", Capability::SystemTime, "datetime.now"),
    (
        "datetime.utcnow(",
        Capability::SystemTime,
        "datetime.utcnow",
    ),
    ("datetime.today(", Capability::SystemTime, "datetime.today"),
    ("date.today(", Capability::SystemTime, "date.today"),
];

/// Code built at runtime and run. A builtin here is never a method, so
/// `model.eval()` is not a row.
pub(super) const DYNAMIC_CODE_PATTERNS: &[Row] = &[
    ("eval(", Capability::DynamicCode, "eval"),
    ("exec(", Capability::DynamicCode, "exec"),
    ("compile(", Capability::DynamicCode, "compile"),
    ("__import__(", Capability::DynamicCode, "__import__"),
    (
        "importlib.import_module(",
        Capability::DynamicCode,
        "importlib.import_module",
    ),
    ("runpy.run_path(", Capability::DynamicCode, "runpy.run_path"),
    (
        "runpy.run_module(",
        Capability::DynamicCode,
        "runpy.run_module",
    ),
    (
        "types.FunctionType(",
        Capability::DynamicCode,
        "types.FunctionType",
    ),
    ("types.CodeType(", Capability::DynamicCode, "types.CodeType"),
];

/// The module that holds every builtin, for a call that names it.
pub(super) const BUILTINS: &str = "builtins.";

/// The modules that make a `setup.py` the script a package build runs.
const BUILD_MODULES: [&str; 2] = ["setuptools", "distutils"];

/// Whether a call to the row named `evidence` loads the module its first
/// argument names. With one string literal that is an ordinary import.
pub(super) fn loads_a_named_module(evidence: &str) -> bool {
    matches!(evidence, "__import__" | "importlib.import_module")
}

/// The keyword that names the module of `__import__` and `import_module`.
pub(super) const MODULE_KEYWORD: &str = "name";

/// Python joins a module path's segments with `.`.
const MODULE_SEPARATOR: u8 = b'.';

/// The import pattern that names `module` whole or as its package.
///
/// Both tiers and the alias resolver ask this one question, so one file gives
/// one answer whichever tier reads it.
pub(super) fn import_pattern(module: &str) -> Option<(&'static str, Capability)> {
    IMPORT_PATTERNS
        .iter()
        .copied()
        .find(|&(pattern, _)| matches_module_prefix(module, pattern, MODULE_SEPARATOR))
}

/// Whether importing `module` makes a `setup.py` the script a build runs: it
/// names a build library as any of its segments, as `numpy.distutils` does.
pub(super) fn is_build_module(module: &str) -> bool {
    module
        .split(char::from(MODULE_SEPARATOR))
        .any(|segment| BUILD_MODULES.contains(&segment))
}
