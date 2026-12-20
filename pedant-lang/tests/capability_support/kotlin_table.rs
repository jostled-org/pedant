//! The spec's Kotlin capability table, one source line per cell.
//!
//! Each line states the findings it must produce, by column, so a line number is
//! never written by hand: it is the line's place in [`TABLE`]. The lines with
//! no findings are the scaffolding a Kotlin file needs, and the near misses a
//! name match must not take.

use pedant_types::{Capability, FindingOrigin};

/// One finding a line states: what, the evidence, the one-based column, and
/// how it was found.
pub(crate) type Cell = (Capability, &'static str, usize, FindingOrigin);

/// One line of the table source and every finding it states.
pub(crate) type Line = (&'static str, &'static [Cell]);

const IMPORT: FindingOrigin = FindingOrigin::Import;
const SITE: FindingOrigin = FindingOrigin::CodeSite;

const NETWORK: Capability = Capability::Network;
const READ: Capability = Capability::FileRead;
const WRITE: Capability = Capability::FileWrite;
const EXEC: Capability = Capability::ProcessExec;
const ENV: Capability = Capability::EnvAccess;
const CRYPTO: Capability = Capability::Crypto;
const FFI: Capability = Capability::Ffi;
const UNSAFE: Capability = Capability::UnsafeCode;
const TIME: Capability = Capability::SystemTime;
const MACRO: Capability = Capability::ProcMacro;
const DYNAMIC: Capability = Capability::DynamicCode;

/// Every row of the spec's capability table, in a file that runs as ordinary
/// program code.
pub(crate) const TABLE: &[Line] = &[
    ("package probe", &[]),
    ("", &[]),
    (
        "import java.net.Socket",
        &[(NETWORK, "java.net.Socket", 1, IMPORT)],
    ),
    (
        "import java.net.ServerSocket",
        &[(NETWORK, "java.net.ServerSocket", 1, IMPORT)],
    ),
    (
        "import java.net.DatagramSocket",
        &[(NETWORK, "java.net.DatagramSocket", 1, IMPORT)],
    ),
    (
        "import java.net.URL",
        &[(NETWORK, "java.net.URL", 1, IMPORT)],
    ),
    (
        "import java.net.HttpURLConnection",
        &[(NETWORK, "java.net.HttpURLConnection", 1, IMPORT)],
    ),
    (
        "import java.net.http.HttpClient",
        &[(NETWORK, "java.net.http", 1, IMPORT)],
    ),
    (
        "import javax.net.ssl.SSLSocketFactory",
        &[(NETWORK, "javax.net", 1, IMPORT)],
    ),
    (
        "import java.nio.channels.SocketChannel",
        &[(NETWORK, "java.nio.channels.SocketChannel", 1, IMPORT)],
    ),
    (
        "import okhttp3.OkHttpClient",
        &[(NETWORK, "okhttp3", 1, IMPORT)],
    ),
    (
        "import retrofit2.Retrofit",
        &[(NETWORK, "retrofit2", 1, IMPORT)],
    ),
    (
        "import io.ktor.client.HttpClient as KtorClient",
        &[(NETWORK, "io.ktor.client", 1, IMPORT)],
    ),
    (
        "import io.ktor.server.engine.embeddedServer",
        &[(NETWORK, "io.ktor.server", 1, IMPORT)],
    ),
    (
        "import io.ktor.network.sockets.aSocket",
        &[(NETWORK, "io.ktor.network", 1, IMPORT)],
    ),
    (
        "import io.grpc.ManagedChannel",
        &[(NETWORK, "io.grpc", 1, IMPORT)],
    ),
    (
        "import org.apache.http.client.HttpClient as ApacheClient",
        &[(NETWORK, "org.apache.http", 1, IMPORT)],
    ),
    (
        "import com.android.volley.RequestQueue",
        &[(NETWORK, "com.android.volley", 1, IMPORT)],
    ),
    (
        "import java.nio.file.Files",
        &[(READ, "java.nio.file.Files", 1, IMPORT)],
    ),
    (
        "import okio.FileSystem",
        &[(READ, "okio.FileSystem", 1, IMPORT)],
    ),
    (
        "import org.apache.commons.exec.CommandLine",
        &[(EXEC, "org.apache.commons.exec", 1, IMPORT)],
    ),
    (
        "import io.github.cdimascio.dotenv.dotenv",
        &[(ENV, "io.github.cdimascio.dotenv", 1, IMPORT)],
    ),
    (
        "import javax.crypto.Cipher",
        &[(CRYPTO, "javax.crypto", 1, IMPORT)],
    ),
    (
        "import java.security.MessageDigest",
        &[(CRYPTO, "java.security", 1, IMPORT)],
    ),
    (
        "import org.bouncycastle.crypto.Digest",
        &[(CRYPTO, "org.bouncycastle", 1, IMPORT)],
    ),
    (
        "import com.google.crypto.tink.Aead",
        &[(CRYPTO, "com.google.crypto.tink", 1, IMPORT)],
    ),
    (
        "import android.security.keystore.KeyGenParameterSpec",
        &[(CRYPTO, "android.security.keystore", 1, IMPORT)],
    ),
    (
        "import com.sun.jna.Native",
        &[(FFI, "com.sun.jna", 1, IMPORT)],
    ),
    (
        "import java.lang.foreign.Linker",
        &[(FFI, "java.lang.foreign", 1, IMPORT)],
    ),
    (
        "import kotlinx.cinterop.CPointer",
        &[(FFI, "kotlinx.cinterop", 1, IMPORT)],
    ),
    (
        "import sun.misc.Unsafe",
        &[(UNSAFE, "sun.misc.Unsafe", 1, IMPORT)],
    ),
    (
        "import jdk.internal.misc.Unsafe as InternalUnsafe",
        &[(UNSAFE, "jdk.internal.misc.Unsafe", 1, IMPORT)],
    ),
    (
        "import com.google.devtools.ksp.processing.SymbolProcessor",
        &[(MACRO, "com.google.devtools.ksp.processing", 1, IMPORT)],
    ),
    (
        "import javax.annotation.processing.Processor",
        &[(MACRO, "javax.annotation.processing", 1, IMPORT)],
    ),
    (
        "import org.jetbrains.kotlin.compiler.plugin.CompilerPluginRegistrar",
        &[(MACRO, "org.jetbrains.kotlin.compiler.plugin", 1, IMPORT)],
    ),
    (
        "import javax.script.ScriptEngineManager",
        &[(DYNAMIC, "javax.script", 1, IMPORT)],
    ),
    (
        "import kotlin.script.experimental.api.ScriptCompilationConfiguration",
        &[(DYNAMIC, "kotlin.script.experimental", 1, IMPORT)],
    ),
    // A wildcard import brings in every class the table names below it.
    (
        "import java.net.*",
        &[(NETWORK, "java.net.Socket", 1, IMPORT)],
    ),
    // Near misses: a class that only begins with a named one, and the path
    // types, which name a file without touching it.
    ("import java.net.URLEncoder", &[]),
    ("import java.io.File", &[]),
    // A wildcard imports a package's classes, never its subpackages: neither
    // `java.lang.foreign` nor `java.net.Socket` comes in through these.
    ("import java.lang.*", &[]),
    ("import java.*", &[]),
    ("", &[]),
    (
        "fun probe(file: File, path: Path, url: URL, loader: Loader, urls: Array<URL>) {",
        &[],
    ),
    // network
    (
        "    URL(\"u\").openConnection()",
        &[(NETWORK, "openConnection", 5, SITE)],
    ),
    ("    url.openStream()", &[(NETWORK, "openStream", 5, SITE)]),
    (
        "    URL(\"u\").readText()",
        &[(NETWORK, "URL.readText", 5, SITE)],
    ),
    (
        "    URL(\"u\").readBytes()",
        &[(NETWORK, "URL.readBytes", 5, SITE)],
    ),
    (
        "    URI(\"u\").toURL().readText()",
        &[(NETWORK, "URL.readText", 5, SITE)],
    ),
    // file_read
    ("    file.readText()", &[(READ, "readText", 5, SITE)]),
    ("    file.readBytes()", &[(READ, "readBytes", 5, SITE)]),
    ("    file.readLines()", &[(READ, "readLines", 5, SITE)]),
    (
        "    file.forEachLine { }",
        &[(READ, "forEachLine", 5, SITE)],
    ),
    ("    file.useLines { }", &[(READ, "useLines", 5, SITE)]),
    (
        "    file.bufferedReader()",
        &[(READ, "bufferedReader", 5, SITE)],
    ),
    ("    file.inputStream()", &[(READ, "inputStream", 5, SITE)]),
    ("    file.listFiles()", &[(READ, "listFiles", 5, SITE)]),
    ("    file.walk()", &[(READ, "walk", 5, SITE)]),
    (
        "    Files.readAllBytes(path)",
        &[(READ, "Files.readAllBytes", 5, SITE)],
    ),
    (
        "    Files.readString(path)",
        &[(READ, "Files.readString", 5, SITE)],
    ),
    (
        "    Files.newInputStream(path)",
        &[(READ, "Files.newInputStream", 5, SITE)],
    ),
    ("    Files.lines(path)", &[(READ, "Files.lines", 5, SITE)]),
    ("    Files.list(path)", &[(READ, "Files.list", 5, SITE)]),
    (
        "    FileInputStream(file)",
        &[(READ, "FileInputStream", 5, SITE)],
    ),
    ("    FileReader(file)", &[(READ, "FileReader", 5, SITE)]),
    (
        "    RandomAccessFile(file, \"r\")",
        &[(READ, "RandomAccessFile", 5, SITE)],
    ),
    // file_write
    (
        "    file.writeText(\"t\")",
        &[(WRITE, "writeText", 5, SITE)],
    ),
    (
        "    file.writeBytes(bytes)",
        &[(WRITE, "writeBytes", 5, SITE)],
    ),
    (
        "    file.appendText(\"t\")",
        &[(WRITE, "appendText", 5, SITE)],
    ),
    (
        "    file.outputStream()",
        &[(WRITE, "outputStream", 5, SITE)],
    ),
    (
        "    file.bufferedWriter()",
        &[(WRITE, "bufferedWriter", 5, SITE)],
    ),
    ("    file.printWriter()", &[(WRITE, "printWriter", 5, SITE)]),
    ("    file.delete()", &[(WRITE, "delete", 5, SITE)]),
    (
        "    file.deleteRecursively()",
        &[(WRITE, "deleteRecursively", 5, SITE)],
    ),
    ("    file.mkdirs()", &[(WRITE, "mkdirs", 5, SITE)]),
    (
        "    file.createNewFile()",
        &[(WRITE, "createNewFile", 5, SITE)],
    ),
    ("    file.renameTo(file)", &[(WRITE, "renameTo", 5, SITE)]),
    ("    file.copyTo(file)", &[(WRITE, "copyTo", 5, SITE)]),
    (
        "    Files.write(path, bytes)",
        &[(WRITE, "Files.write", 5, SITE)],
    ),
    (
        "    Files.writeString(path, \"t\")",
        &[(WRITE, "Files.writeString", 5, SITE)],
    ),
    (
        "    Files.delete(path)",
        &[(WRITE, "Files.delete", 5, SITE)],
    ),
    (
        "    Files.createFile(path)",
        &[(WRITE, "Files.createFile", 5, SITE)],
    ),
    (
        "    Files.createDirectories(path)",
        &[(WRITE, "Files.createDirectories", 5, SITE)],
    ),
    (
        "    Files.move(path, path)",
        &[(WRITE, "Files.move", 5, SITE)],
    ),
    (
        "    Files.copy(path, path)",
        &[(WRITE, "Files.copy", 5, SITE)],
    ),
    (
        "    Files.newOutputStream(path)",
        &[(WRITE, "Files.newOutputStream", 5, SITE)],
    ),
    (
        "    FileOutputStream(file)",
        &[(WRITE, "FileOutputStream", 5, SITE)],
    ),
    ("    FileWriter(file)", &[(WRITE, "FileWriter", 5, SITE)]),
    // process_exec
    (
        "    ProcessBuilder(\"ls\")",
        &[(EXEC, "ProcessBuilder", 5, SITE)],
    ),
    (
        "    Runtime.getRuntime().exec(\"ls\")",
        &[(EXEC, "Runtime.getRuntime().exec", 5, SITE)],
    ),
    ("    exec { }", &[(EXEC, "exec", 5, SITE)]),
    ("    javaexec { }", &[(EXEC, "javaexec", 5, SITE)]),
    (
        "    providers.exec { }",
        &[(EXEC, "providers.exec", 5, SITE)],
    ),
    ("    project.exec { }", &[(EXEC, "project.exec", 5, SITE)]),
    (
        "    commandLine(\"git\")",
        &[(EXEC, "commandLine", 5, SITE)],
    ),
    (
        "    tasks.register<Exec>(\"e\")",
        &[(EXEC, "register<Exec>", 5, SITE)],
    ),
    (
        "    tasks.create<Exec>(\"e\")",
        &[(EXEC, "create<Exec>", 5, SITE)],
    ),
    // However long a chain is, its end names the call.
    (
        "    a.b.c.d.e.f.g.h.i.j.providers.exec { }",
        &[(EXEC, "providers.exec", 5, SITE)],
    ),
    (
        "    a.b().c().d().e().commandLine(\"git\")",
        &[(EXEC, "commandLine", 5, SITE)],
    ),
    (
        "    a.b().c().d().toUri().toURL().readText()",
        &[(NETWORK, "URL.readText", 5, SITE)],
    ),
    // Gradle injects `ExecOperations` under any name.
    ("    execOperations.exec { }", &[(EXEC, "exec", 5, SITE)]),
    (
        "    operations.javaexec { }",
        &[(EXEC, "javaexec", 5, SITE)],
    ),
    // A member call without a lambda is not Gradle's block.
    ("    database.exec(query)", &[]),
    // Exposed runs SQL through an `exec` that takes arguments and a lambda.
    (
        "    database.exec(\"SELECT 1\") { rows -> rows.next() }",
        &[],
    ),
    ("    exec(\"SELECT 1\") { rows -> rows.next() }", &[]),
    // Inside a `tasks { }` block the registration names no receiver.
    (
        "    register<Exec>(\"e\")",
        &[(EXEC, "register<Exec>", 5, SITE)],
    ),
    // env_access
    (
        "    System.getenv(\"HOME\")",
        &[(ENV, "System.getenv", 5, SITE)],
    ),
    (
        "    providers.environmentVariable(\"HOME\")",
        &[(ENV, "providers.environmentVariable", 5, SITE)],
    ),
    // ffi
    (
        "    System.loadLibrary(\"n\")",
        &[(FFI, "System.loadLibrary", 5, SITE)],
    ),
    ("    System.load(\"n\")", &[(FFI, "System.load", 5, SITE)]),
    // system_time
    (
        "    System.currentTimeMillis()",
        &[(TIME, "System.currentTimeMillis", 5, SITE)],
    ),
    (
        "    System.nanoTime()",
        &[(TIME, "System.nanoTime", 5, SITE)],
    ),
    ("    Instant.now()", &[(TIME, "Instant.now", 5, SITE)]),
    ("    LocalDate.now()", &[(TIME, "LocalDate.now", 5, SITE)]),
    (
        "    LocalDateTime.now()",
        &[(TIME, "LocalDateTime.now", 5, SITE)],
    ),
    (
        "    ZonedDateTime.now()",
        &[(TIME, "ZonedDateTime.now", 5, SITE)],
    ),
    (
        "    Clock.System.now()",
        &[(TIME, "Clock.System.now", 5, SITE)],
    ),
    ("    Date()", &[(TIME, "Date()", 5, SITE)]),
    // dynamic_code
    (
        "    Class.forName(\"C\")",
        &[(DYNAMIC, "Class.forName", 5, SITE)],
    ),
    (
        "    URLClassLoader(urls)",
        &[(DYNAMIC, "URLClassLoader", 5, SITE)],
    ),
    (
        "    DexClassLoader(a, b, c, d)",
        &[(DYNAMIC, "DexClassLoader", 5, SITE)],
    ),
    (
        "    PathClassLoader(a, b)",
        &[(DYNAMIC, "PathClassLoader", 5, SITE)],
    ),
    (
        "    InMemoryDexClassLoader(a, b)",
        &[(DYNAMIC, "InMemoryDexClassLoader", 5, SITE)],
    ),
    (
        "    loader.defineClass(n, bytes, 0, 1)",
        &[(DYNAMIC, "defineClass", 5, SITE)],
    ),
    (
        "    MethodHandles.lookup()",
        &[(DYNAMIC, "MethodHandles.lookup", 5, SITE)],
    ),
    // A fully qualified call names the same row its short form does.
    (
        "    java.lang.ProcessBuilder(\"ls\")",
        &[(EXEC, "ProcessBuilder", 5, SITE)],
    ),
    // Near misses: a date from a value, a name that only ends like a row, a
    // path value, and a call written only in a comment.
    ("    Date(0)", &[]),
    ("    MyProcessBuilder(\"ls\")", &[]),
    ("    File(\"x\")", &[]),
    ("    Path.of(\"y\")", &[]),
    ("    // ProcessBuilder(\"comment\")", &[]),
    ("}", &[]),
    ("", &[]),
    ("external fun native(): Int", &[(FFI, "external", 1, SITE)]),
];

/// The table as one Kotlin source.
pub(crate) fn table_source() -> String {
    TABLE.iter().map(|(line, _)| format!("{line}\n")).collect()
}
