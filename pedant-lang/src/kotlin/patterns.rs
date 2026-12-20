//! What each Kotlin import, call, and declaration means: the tables both tiers
//! read, and the one way a name is matched against them.
//!
//! Kotlin on the JVM imports `java.lang.*` and `kotlin.*` without an import
//! line, so `ProcessBuilder`, `Runtime`, `System`, and `Class` are matched at
//! their call sites rather than through an import.

use pedant_types::Capability;

use crate::string_analysis::matches_module_prefix;

/// Kotlin joins a qualified name's segments with `.`.
pub(super) const SEPARATOR: u8 = b'.';

/// Import prefix mapped to capability. First match wins, and the pattern is the
/// evidence.
pub(super) const IMPORT_PATTERNS: &[(&str, Capability)] = &[
    // Network
    ("java.net.Socket", Capability::Network),
    ("java.net.ServerSocket", Capability::Network),
    ("java.net.DatagramSocket", Capability::Network),
    ("java.net.URL", Capability::Network),
    ("java.net.HttpURLConnection", Capability::Network),
    ("java.net.http", Capability::Network),
    ("javax.net", Capability::Network),
    ("java.nio.channels.SocketChannel", Capability::Network),
    ("okhttp3", Capability::Network),
    ("retrofit2", Capability::Network),
    ("io.ktor.client", Capability::Network),
    ("io.ktor.server", Capability::Network),
    ("io.ktor.network", Capability::Network),
    ("io.grpc", Capability::Network),
    ("org.apache.http", Capability::Network),
    ("com.android.volley", Capability::Network),
    // Filesystem
    ("java.nio.file.Files", Capability::FileRead),
    ("okio.FileSystem", Capability::FileRead),
    // Process execution
    ("org.apache.commons.exec", Capability::ProcessExec),
    // Env access
    ("io.github.cdimascio.dotenv", Capability::EnvAccess),
    // Crypto
    ("javax.crypto", Capability::Crypto),
    ("java.security", Capability::Crypto),
    ("org.bouncycastle", Capability::Crypto),
    ("com.google.crypto.tink", Capability::Crypto),
    ("android.security.keystore", Capability::Crypto),
    // FFI
    ("com.sun.jna", Capability::Ffi),
    ("java.lang.foreign", Capability::Ffi),
    ("kotlinx.cinterop", Capability::Ffi),
    // Unsafe
    ("sun.misc.Unsafe", Capability::UnsafeCode),
    ("jdk.internal.misc.Unsafe", Capability::UnsafeCode),
    // Compile-time processors
    ("com.google.devtools.ksp.processing", Capability::ProcMacro),
    ("javax.annotation.processing", Capability::ProcMacro),
    (
        "org.jetbrains.kotlin.compiler.plugin",
        Capability::ProcMacro,
    ),
    // Code built at runtime
    ("javax.script", Capability::DynamicCode),
    ("kotlin.script.experimental", Capability::DynamicCode),
];

/// A call of a type or function by its own name: a constructor, or a Gradle
/// DSL call. The name is the evidence.
pub(super) const NAMED_CALLS: &[(&str, Capability)] = &[
    ("ProcessBuilder", Capability::ProcessExec),
    ("commandLine", Capability::ProcessExec),
    ("FileInputStream", Capability::FileRead),
    ("FileReader", Capability::FileRead),
    ("RandomAccessFile", Capability::FileRead),
    ("FileOutputStream", Capability::FileWrite),
    ("FileWriter", Capability::FileWrite),
    ("URLClassLoader", Capability::DynamicCode),
    ("DexClassLoader", Capability::DynamicCode),
    ("PathClassLoader", Capability::DynamicCode),
    ("InMemoryDexClassLoader", Capability::DynamicCode),
];

/// `Date()` reads the clock; `Date(millis)` does not.
pub(super) const CLOCK_DATE: (&str, &str) = ("Date", "Date()");

/// A Gradle block that runs a process: a call, bare or on any receiver, whose
/// only argument is a trailing lambda.
pub(super) const PROCESS_BLOCKS: &[&str] = &["exec", "javaexec"];

/// A call of a member of a named receiver. The pattern is the evidence; a
/// receiver chain that runs through a call states it as `()`.
pub(super) const QUALIFIED_CALLS: &[(&str, Capability)] = &[
    ("Runtime.getRuntime().exec", Capability::ProcessExec),
    ("providers.exec", Capability::ProcessExec),
    ("project.exec", Capability::ProcessExec),
    ("System.getenv", Capability::EnvAccess),
    ("providers.environmentVariable", Capability::EnvAccess),
    ("System.loadLibrary", Capability::Ffi),
    ("System.load", Capability::Ffi),
    ("System.currentTimeMillis", Capability::SystemTime),
    ("System.nanoTime", Capability::SystemTime),
    ("Instant.now", Capability::SystemTime),
    ("LocalDate.now", Capability::SystemTime),
    ("LocalDateTime.now", Capability::SystemTime),
    ("ZonedDateTime.now", Capability::SystemTime),
    ("Clock.System.now", Capability::SystemTime),
    ("Class.forName", Capability::DynamicCode),
    ("MethodHandles.lookup", Capability::DynamicCode),
    ("Files.readAllBytes", Capability::FileRead),
    ("Files.readString", Capability::FileRead),
    ("Files.newInputStream", Capability::FileRead),
    ("Files.lines", Capability::FileRead),
    ("Files.list", Capability::FileRead),
    ("Files.write", Capability::FileWrite),
    ("Files.writeString", Capability::FileWrite),
    ("Files.delete", Capability::FileWrite),
    ("Files.createFile", Capability::FileWrite),
    ("Files.createDirectories", Capability::FileWrite),
    ("Files.move", Capability::FileWrite),
    ("Files.copy", Capability::FileWrite),
    ("Files.newOutputStream", Capability::FileWrite),
];

/// A member call on any receiver, by member name. The name is the evidence.
///
/// Kotlin is read without types, so a receiver is not known to be a `File`, a
/// `Path`, or a `URL`. The spec accepts that a rebound name can mislead a name
/// match; only `readText` and `readBytes` change meaning, on a receiver that is
/// visibly a URL.
pub(super) const MEMBER_CALLS: &[(&str, Capability)] = &[
    ("openConnection", Capability::Network),
    ("openStream", Capability::Network),
    ("readText", Capability::FileRead),
    ("readBytes", Capability::FileRead),
    ("readLines", Capability::FileRead),
    ("forEachLine", Capability::FileRead),
    ("useLines", Capability::FileRead),
    ("bufferedReader", Capability::FileRead),
    ("inputStream", Capability::FileRead),
    ("listFiles", Capability::FileRead),
    ("walk", Capability::FileRead),
    ("writeText", Capability::FileWrite),
    ("writeBytes", Capability::FileWrite),
    ("appendText", Capability::FileWrite),
    ("outputStream", Capability::FileWrite),
    ("bufferedWriter", Capability::FileWrite),
    ("printWriter", Capability::FileWrite),
    ("delete", Capability::FileWrite),
    ("deleteRecursively", Capability::FileWrite),
    ("mkdirs", Capability::FileWrite),
    ("createNewFile", Capability::FileWrite),
    ("renameTo", Capability::FileWrite),
    ("copyTo", Capability::FileWrite),
    ("defineClass", Capability::DynamicCode),
];

/// A read through a URL: `(member, evidence)`. Only the tree tier can see that
/// a receiver is a URL, so only it reads this table.
#[cfg(feature = "ts-kotlin")]
pub(super) const URL_READS: &[(&str, &str)] =
    &[("readText", "URL.readText"), ("readBytes", "URL.readBytes")];

/// A Gradle task registered by the type `Exec`: `(member, evidence)`.
pub(super) const EXEC_REGISTRATIONS: &[(&str, &str)] =
    &[("register", "register<Exec>"), ("create", "create<Exec>")];

/// The task type whose registration runs a process.
pub(super) const EXEC_TASK: &str = "Exec";

/// A script file annotation that fetches and loads code before a `.kts` script
/// runs: `(annotation, evidence)`.
pub(super) const SCRIPT_ANNOTATIONS: &[(&str, &str)] = &[
    ("DependsOn", "@file:DependsOn"),
    ("Repository", "@file:Repository"),
];

/// What a script file annotation gives: the code it loads, and the fetch.
pub(super) const SCRIPT_ANNOTATION_CAPABILITIES: [Capability; 2] =
    [Capability::DynamicCode, Capability::Network];

/// The function modifier that binds native code.
pub(super) const EXTERNAL: &str = "external";

/// The Gradle plugin type, and the targets that make a class one.
pub(super) const PLUGIN: &str = "Plugin";
pub(super) const PLUGIN_TARGETS: &[&str] = &["Project", "Settings", "Gradle"];

/// The import row an imported name matches, if any.
///
/// A wildcard import of a package brings in the classes the package holds
/// directly, so `import java.net.*` matches `java.net.Socket`. It brings in no
/// subpackage: `import java.lang.*` does not match `java.lang.foreign`, and
/// `import java.*` matches no class of `java.net`.
pub(super) fn import_pattern(name: &str, wildcard: bool) -> Option<(&'static str, Capability)> {
    IMPORT_PATTERNS.iter().copied().find(|&(pattern, _)| {
        matches_module_prefix(name, pattern, SEPARATOR) || (wildcard && is_class_of(pattern, name))
    })
}

/// Whether `pattern` names a class that sits directly in `package`. Kotlin and
/// Java name classes in upper camel case and packages in lower case, so the
/// last segment's first letter tells the two apart.
fn is_class_of(pattern: &str, package: &str) -> bool {
    pattern
        .rsplit_once(char::from(SEPARATOR))
        .is_some_and(|(parent, class)| {
            parent == package && class.starts_with(|first: char| first.is_ascii_uppercase())
        })
}

/// Whether qualified name `path` is `pattern`, or ends with it on a segment
/// boundary: `java.lang.System.getenv` names `System.getenv`.
pub(super) fn names(path: &str, pattern: &str) -> bool {
    path.strip_suffix(pattern)
        .is_some_and(|head| head.is_empty() || head.as_bytes().last() == Some(&SEPARATOR))
}

/// The first row of `table` that `path` names. The text tier matches fragments
/// rather than resolved names, so only the tree tier asks this.
#[cfg(feature = "ts-kotlin")]
pub(super) fn row_named<T: Copy>(
    path: &str,
    table: &'static [(&'static str, T)],
) -> Option<(&'static str, T)> {
    table
        .iter()
        .copied()
        .find(|&(pattern, _)| names(path, pattern))
}

/// Whether a supertype `Plugin<target>` makes a class a Gradle plugin.
pub(super) fn is_gradle_plugin(type_name: &str, target: &str) -> bool {
    names(type_name, PLUGIN) && PLUGIN_TARGETS.iter().any(|known| names(target, known))
}

/// Whether `character` can continue a Kotlin identifier.
pub(super) fn is_identifier(character: char) -> bool {
    character.is_alphanumeric() || character == '_'
}
