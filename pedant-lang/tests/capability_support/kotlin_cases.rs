//! What the Kotlin scanner reports: the spec's capability table, import
//! aliases, script file annotations, string templates, the endpoint rule for
//! build-time files, and the text tier.

use pedant_types::{
    Capability, CapabilityAnalysis, ExecutionContext, FindingOrigin, Language,
    SymbolAttributionStatus,
};

use crate::language_probe::{FlatRow, analysis_for, assert_flat_sequence};

/// A tail no Kotlin grammar reads whole, which sends a source to the text tier.
pub(super) const BROKEN_TAIL: &str = "\nfun broken( {\n";

/// One written-down finding: what, its evidence, its line and column, and how
/// it was found. The language is Kotlin on every row.
type Occurrence = (Capability, &'static str, usize, usize, FindingOrigin);

/// The analysis of one Kotlin source at `path`.
pub(super) fn kotlin(source: &str, path: &str) -> CapabilityAnalysis {
    analysis_for(source, path, Language::Kotlin)
}

/// The rows a case states, in the projection the comparison reads.
fn stated(occurrences: &[Occurrence]) -> Box<[FlatRow<'static>]> {
    occurrences
        .iter()
        .map(|&(capability, evidence, line, column, origin)| {
            (
                capability,
                evidence,
                line,
                column,
                Some(origin),
                Some(Language::Kotlin),
            )
        })
        .collect()
}

/// Assert an analysis states exactly `occurrences`, each in `context`.
fn assert_findings(
    analysis: &CapabilityAnalysis,
    path: &str,
    occurrences: &[Occurrence],
    context: Option<ExecutionContext>,
) {
    assert_flat_sequence(analysis, path, &stated(occurrences));
    assert_one_context(analysis, path, context);
}

/// Assert every finding of an analysis carries `context`.
pub(super) fn assert_one_context(
    analysis: &CapabilityAnalysis,
    path: &str,
    context: Option<ExecutionContext>,
) {
    for finding in &analysis.profile.findings {
        assert_eq!(
            finding.execution_context, context,
            "{path}: every finding carries the file's context, but {finding:?} does not"
        );
    }
}

/// 2.T3: every cell of the spec's table, at its line and column, read from the
/// tree.
#[cfg(feature = "ts-kotlin")]
#[test]
fn capability_table_reports_each_cell() {
    use crate::kotlin_table::{TABLE, table_source};

    let path = "src/main/kotlin/Probe.kt";
    let analysis = kotlin(&table_source(), path);
    let occurrences: Box<[Occurrence]> = TABLE
        .iter()
        .enumerate()
        .flat_map(|(index, (_, cells))| {
            cells
                .iter()
                .map(move |&(capability, evidence, column, origin)| {
                    (capability, evidence, index + 1, column, origin)
                })
        })
        .collect();
    assert_findings(&analysis, path, &occurrences, None);
    assert_eq!(
        analysis.symbol_attribution,
        SymbolAttributionStatus::Complete,
        "the table parses whole, so the tree tier read it"
    );
}

/// 2.T4: `import x.Y as Z` binds `Z` to `x.Y`, so a call through the alias is a
/// call of `x.Y`, and the same call with no such import names nothing.
#[cfg(feature = "ts-kotlin")]
#[test]
fn import_alias_binds_the_alias() {
    const BODY: &str = concat!(
        "\n",                             // 4
        "fun run() {\n",                  // 5
        "    Launcher(\"ls\").start()\n", // 6
        "    Sys.getenv(\"HOME\")\n",     // 7
        "}\n",                            // 8
    );
    let aliased = format!(
        "{}{}{}{BODY}",
        "import java.lang.ProcessBuilder as Launcher\n", // 1
        "import java.lang.System as Sys\n",              // 2
        "import java.net.Socket as Wire\n",              // 3
    );
    let path = "src/main/kotlin/Run.kt";
    assert_findings(
        &kotlin(&aliased, path),
        path,
        &[
            (
                Capability::Network,
                "java.net.Socket",
                3,
                1,
                FindingOrigin::Import,
            ),
            (
                Capability::ProcessExec,
                "ProcessBuilder",
                6,
                5,
                FindingOrigin::CodeSite,
            ),
            (
                Capability::EnvAccess,
                "System.getenv",
                7,
                5,
                FindingOrigin::CodeSite,
            ),
        ],
        None,
    );

    let unbound = format!("\n\n\n{BODY}");
    let findings = kotlin(&unbound, path).into_profile().findings;
    assert!(
        findings.is_empty(),
        "with no alias, `Launcher` and `Sys` name nothing, got {findings:?}"
    );
}

/// 2.T4: a file or path value is not a file-system access.
#[test]
fn path_values_alone_report_nothing() {
    let source = concat!(
        "import java.io.File\n",
        "import java.nio.file.Path\n",
        "import java.nio.file.Paths\n",
        "\n",
        "val file = File(\"x\")\n",
        "val path = Path.of(\"y\")\n",
        "val other = Paths.get(\"z\")\n",
    );
    let findings = kotlin(source, "src/main/kotlin/Paths.kt")
        .into_profile()
        .findings;
    assert!(
        findings.is_empty(),
        "a path value touches no file, got {findings:?}"
    );
}

/// 2.T4: `@file:DependsOn` and `@file:Repository` fetch and load code before a
/// Kotlin script runs, so in a `.kts` file each gives `dynamic_code` and
/// `network`. In a `.kt` file the annotations are inert.
#[test]
fn kts_file_annotations_report_dynamic_code_and_network() {
    let source = concat!(
        "@file:DependsOn(\"org.example:lib:1.0\")\n", // 1
        "@file:Repository(\"https://repo.example.test/maven\")\n", // 2
        "\n",                                         // 3
        "println(\"ok\")\n",                          // 4
    );
    let literal = (
        Capability::Network,
        "https://repo.example.test/maven",
        2,
        18,
        FindingOrigin::StringLiteral,
    );
    let script = "tools/fetch.main.kts";
    assert_findings(
        &kotlin(source, script),
        script,
        &[
            (
                Capability::DynamicCode,
                "@file:DependsOn",
                1,
                1,
                FindingOrigin::Attribute,
            ),
            (
                Capability::Network,
                "@file:DependsOn",
                1,
                1,
                FindingOrigin::Attribute,
            ),
            (
                Capability::DynamicCode,
                "@file:Repository",
                2,
                1,
                FindingOrigin::Attribute,
            ),
            (
                Capability::Network,
                "@file:Repository",
                2,
                1,
                FindingOrigin::Attribute,
            ),
            literal,
        ],
        None,
    );

    let plain = "tools/Fetch.kt";
    assert_findings(&kotlin(source, plain), plain, &[literal], None);
}

/// 2.T4: a string template's literal parts reach string analysis, joined; its
/// substitutions do not, whether `$name`, `${expression}`, or the `$$` form of
/// a multi-dollar string.
#[test]
fn template_literal_parts_are_read_substitutions_are_not() {
    let source = concat!(
        "val version = \"v1\"\n",                                     // 1
        "val api = \"https://api.example.test/$version/items\"\n",    // 2
        "val hidden = \"${\"https://inner.example.test\"}\"\n",       // 3
        "val named = \"$api\"\n",                                     // 4
        "val raw = $$\"https://raw.example.test/$$version/$tail\"\n", // 5
        "val multi = \"\"\"https://multi.example.test/${version}\n",  // 6
        "end\"\"\"\n",                                                // 7
    );
    let path = "src/main/kotlin/Links.kt";
    assert_findings(
        &kotlin(source, path),
        path,
        &[
            (
                Capability::Network,
                "https://api.example.test//items",
                2,
                11,
                FindingOrigin::StringLiteral,
            ),
            (
                Capability::Network,
                "https://raw.example.test//$tail",
                5,
                11,
                FindingOrigin::StringLiteral,
            ),
            (
                Capability::Network,
                "https://multi.example.test/\nend",
                6,
                13,
                FindingOrigin::StringLiteral,
            ),
        ],
        None,
    );
}

/// The context the table gives every build-time file.
pub(super) const BUILD_HOOK: Option<ExecutionContext> = Some(ExecutionContext::BuildHook);

/// The three literals the endpoint rule is stated over.
const LITERALS: &str = concat!(
    "val mirror = \"https://repo.example.test/maven\"\n", // 1
    "val pem = \"-----BEGIN PRIVATE KEY-----\"\n",        // 2
    "val key = \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\n", // 3
);

/// The two key-material findings every context keeps.
const KEY_ROWS: [Occurrence; 2] = [
    (
        Capability::Crypto,
        "-----BEGIN PRIVATE KEY-----",
        2,
        11,
        FindingOrigin::StringLiteral,
    ),
    (
        Capability::Crypto,
        "0123456789abcdef…cdef",
        3,
        11,
        FindingOrigin::StringLiteral,
    ),
];

/// 2.T6 (Invariant 7): in a build-time file a URL literal is configuration
/// Gradle resolves, so it gives no `network` finding; a PEM block and a key
/// literal give `crypto` there and everywhere else.
#[test]
fn build_hook_endpoint_literal_reports_no_network() {
    for path in ["build.gradle.kts", "buildSrc/src/main/kotlin/Repos.kt"] {
        assert_findings(&kotlin(LITERALS, path), path, &KEY_ROWS, BUILD_HOOK);
    }

    let runtime = "src/main/kotlin/A.kt";
    let endpoint = (
        Capability::Network,
        "https://repo.example.test/maven",
        1,
        14,
        FindingOrigin::StringLiteral,
    );
    assert_findings(
        &kotlin(LITERALS, runtime),
        runtime,
        &[endpoint, KEY_ROWS[0], KEY_ROWS[1]],
        None,
    );
}

/// A Gradle script the text tier reads: an import, a call written only in a
/// comment (which no tree tier reports), and a Gradle `exec` block.
const TEXT_TIER_SOURCE: &str = concat!(
    "import java.net.Socket\n",             // 1
    "\n",                                   // 2
    "// ProcessBuilder(\"comment\")\n",     // 3
    "exec { commandLine(\"git\") }\n",      // 4
    "val home = System.getenv(\"HOME\")\n", // 5
    "tasks { register<Exec>(\"git\") }\n",  // 6
);

/// What the text tier reports for [`TEXT_TIER_SOURCE`].
const TEXT_TIER_ROWS: [Occurrence; 6] = [
    (
        Capability::Network,
        "java.net.Socket",
        1,
        1,
        FindingOrigin::Import,
    ),
    (
        Capability::ProcessExec,
        "ProcessBuilder",
        3,
        4,
        FindingOrigin::CodeSite,
    ),
    (
        Capability::ProcessExec,
        "exec",
        4,
        1,
        FindingOrigin::CodeSite,
    ),
    (
        Capability::ProcessExec,
        "commandLine",
        4,
        8,
        FindingOrigin::CodeSite,
    ),
    (
        Capability::EnvAccess,
        "System.getenv",
        5,
        12,
        FindingOrigin::CodeSite,
    ),
    (
        Capability::ProcessExec,
        "register<Exec>",
        6,
        9,
        FindingOrigin::CodeSite,
    ),
];

/// Assert a source took the text tier: its rows, its context, and no callable
/// claim.
fn assert_text_tier(source: &str) {
    let path = "build.gradle.kts";
    let analysis = kotlin(source, path);
    assert_findings(&analysis, path, &TEXT_TIER_ROWS, BUILD_HOOK);
    assert_eq!(
        analysis.symbol_attribution,
        SymbolAttributionStatus::Unavailable,
        "no complete tree stands behind a text-tier reading"
    );
}

/// 2.T7 (Invariant 2): a build without the grammar reads Kotlin through the
/// text tier and reports attribution as unavailable.
#[cfg(not(feature = "ts-kotlin"))]
#[test]
fn text_tier_reports_without_the_grammar() {
    assert_text_tier(TEXT_TIER_SOURCE);
}

/// 2.T7: a tree with a syntax error takes the same text tier, so the call in
/// the comment reports here and nowhere a tree was read.
#[cfg(feature = "ts-kotlin")]
#[test]
fn error_tree_falls_back_to_the_text_tier() {
    assert_text_tier(&format!("{TEXT_TIER_SOURCE}{BROKEN_TAIL}"));
}

/// A name ends where its letters do, in any alphabet: a longer name that holds
/// a listed one is another name, in either tier.
#[test]
fn a_longer_name_in_any_alphabet_is_another_name() {
    let path = "src/main/kotlin/A.kt";
    for name in ["myProcessBuilder", "éProcessBuilder", "外ProcessBuilder"] {
        let whole = format!("val a = {name}(\"ls\")\n");
        let broken = format!("{whole}{BROKEN_TAIL}");
        for source in [whole, broken] {
            let found = kotlin(&source, path).profile.findings;
            assert!(found.is_empty(), "{source}: {found:?}");
        }
    }
}

/// One `@file:[…]` list holds several annotations, and one line holds several
/// file annotations. Each fetches code in either tier.
#[test]
fn every_file_annotation_on_a_line_reports() {
    let path = "tools/fetch.main.kts";
    let list = "@file:[Suppress(\"x\") DependsOn(\"a:b:1\")]\n";
    let pair = "@file:JvmName(\"Fetch\") @file:DependsOn(\"a:b:1\")\n";
    let qualified = "@file:org.jetbrains.kotlin.mainKts.DependsOn(\"a:b:1\")\n";
    for (line, column) in [(list, 1), (pair, 24), (qualified, 1)] {
        let expected = [Capability::DynamicCode, Capability::Network].map(|capability| {
            (
                capability,
                "@file:DependsOn",
                1,
                column,
                FindingOrigin::Attribute,
            )
        });
        assert_findings(&kotlin(line, path), path, &expected, None);
        let broken = format!("{line}{BROKEN_TAIL}");
        assert_findings(&kotlin(&broken, path), path, &expected, None);
    }
}
