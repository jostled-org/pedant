//! The identity a feature profile states, and the receipt the configuration
//! harness compares across profiles.
//!
//! The identity predicate is compared across profiles, so it indexes an
//! empty repository: equal admitted bytes, equal authorities, equal limits, and
//! equal project keys in all of them. What is left to differ is the enabled
//! language vector and the graph-coverage vector, which is exactly the claim
//! under test.
//!
//! The second predicate runs in every profile too. It indexes one source of each
//! language, and states which of them this profile reads.
//!
//! The cross-profile comparison itself belongs to the shell harness that runs
//! this predicate once for each profile. A test process links one profile and cannot see
//! another, so the receipt line below is how it hands its answer over.

use pedant_snippet::{CodeIntelligenceIndex, CodeIntelligenceLimits};
use pedant_types::{Language, StructureKind};

use super::root::TempRoot;

/// This profile's language vectors are exact, and its empty index states one
/// identity under them.
#[test]
fn code_intelligence_revision_language_profiles_change_identity() {
    let repository = TempRoot::new();
    let state = CodeIntelligenceIndex::build(
        repository.canonical(),
        &[],
        CodeIntelligenceLimits::default(),
    )
    .expect("an empty repository indexes in every profile");
    let index = state.index();

    assert!(
        index.files().is_empty(),
        "an empty repository admits no source, so the corpus cannot differ between profiles"
    );
    assert!(index.projects().is_empty(), "and states no project key");
    assert!(
        state.issues().is_empty(),
        "an empty repository refuses nothing"
    );

    assert_eq!(
        index.enabled_languages(),
        &*expected_languages(),
        "the enabled-language vector is the one this profile's features select"
    );
    assert_eq!(
        index.graph_coverage(),
        &*expected_coverage(),
        "the graph-coverage vector is the one this profile's features select"
    );
    assert!(
        index
            .graph_coverage()
            .iter()
            .all(|language| index.enabled_languages().contains(language)),
        "a build cannot resolve a language it cannot read"
    );

    // The receipt the configuration harness reads. One line, three fields, and
    // the revision last so a shell reading it needs no quoting rules.
    //
    // A test process links one profile and cannot compare itself with another,
    // so the comparison is the harness's. libtest captures stdout for a passing
    // test, which is why the receipt also goes to the path the harness names:
    // a printed line the caller never sees is not a receipt.
    let receipt = format!(
        "languages={} coverage={} revision={}",
        vector(index.enabled_languages()),
        vector(index.graph_coverage()),
        index.revision()
    );
    println!("[code-intelligence-identity] {receipt}");
    if let Ok(path) = std::env::var("PEDANT_CODE_INTELLIGENCE_RECEIPT") {
        std::fs::write(&path, format!("{receipt}\n"))
            .unwrap_or_else(|error| panic!("the receipt is written to {path}: {error}"));
    }
}

/// One source in each language the workspace parses, in the order the published
/// vector claims.
const SOURCES: &[(Language, &str, &str)] = &[
    (Language::Rust, "a.rs", "fn a() {}\n"),
    (Language::Python, "a.py", "def a():\n    return 1\n"),
    (Language::JavaScript, "a.js", "function a() {}\n"),
    (Language::TypeScript, "a.ts", "function a(): void {}\n"),
    (Language::Go, "a.go", "package a\n\nfunc a() {}\n"),
    (Language::Bash, "a.sh", "a() {\n  true\n}\n"),
    (Language::Kotlin, "a.kt", "fun a() {}\n"),
    (Language::Cpp, "a.cpp", "void a(){}"),
    (Language::Cuda, "a.cu", "__global__ void a(){}"),
    (Language::Hip, "a.hip", "__global__ void a(){}"),
    (Language::Java, "a.java", "class a{}"),
    (Language::CSharp, "a.cs", "class a{}"),
];

/// A build reads every source in a language it links, and passes over the rest
/// in silence.
#[test]
fn code_intelligence_profiles_admit_only_their_own_languages() {
    let repository = TempRoot::new();
    for (_, path, contents) in SOURCES {
        std::fs::write(repository.canonical().join(path), contents)
            .expect("the fixture source is written");
    }
    let state = CodeIntelligenceIndex::build(
        repository.canonical(),
        &[],
        CodeIntelligenceLimits::default(),
    )
    .expect("a repository of twelve languages indexes in every profile");

    let enabled = expected_languages();
    let mut expected: Vec<&str> = SOURCES
        .iter()
        .filter(|(language, _, _)| enabled.contains(language))
        .map(|(_, path, _)| *path)
        .collect();
    expected.sort_unstable();
    let admitted: Vec<&str> = state
        .index()
        .files()
        .iter()
        .map(|file| file.path())
        .collect();
    assert_eq!(admitted, expected);
    assert!(state.issues().is_empty(), "{:?}", state.issues());
    for path in admitted {
        let outline = state
            .outline_file(path)
            .unwrap_or_else(|error| panic!("{path} outlines: {error}"));
        // Some languages state the file's module or package beside it.
        let functions = outline.result().structures().iter().filter(|structure| {
            matches!(
                structure.kind(),
                StructureKind::Function | StructureKind::Class
            )
        });
        assert_eq!(functions.count(), 1, "{path} states its one declaration");
    }
}

/// Every language this profile's features select an inventory for.
///
/// One row per language, each pairing the feature that selects it with the
/// language it selects, kept in the order the published vector claims. A gate
/// and its language written as separate statements are two places a profile can
/// be wrong; a boxed slice rather than a `Vec` because the caller compares it
/// and drops it.
fn expected_languages() -> Box<[Language]> {
    selected(&[
        (cfg!(feature = "lang-rust"), Language::Rust),
        (cfg!(feature = "lang-python"), Language::Python),
        (cfg!(feature = "lang-javascript"), Language::JavaScript),
        (cfg!(feature = "lang-typescript"), Language::TypeScript),
        (cfg!(feature = "lang-go"), Language::Go),
        (cfg!(feature = "lang-bash"), Language::Bash),
        (cfg!(feature = "lang-kotlin"), Language::Kotlin),
        (cfg!(feature = "lang-cpp"), Language::Cpp),
        (cfg!(feature = "lang-cuda"), Language::Cuda),
        (cfg!(feature = "lang-hip"), Language::Hip),
        (cfg!(feature = "lang-java"), Language::Java),
        (cfg!(feature = "lang-csharp"), Language::CSharp),
    ])
}

/// Every language this profile's features select a graph producer for.
fn expected_coverage() -> Box<[Language]> {
    selected(&[
        (cfg!(feature = "graph-rust"), Language::Rust),
        (cfg!(feature = "graph-python"), Language::Python),
        (cfg!(feature = "graph-ecmascript"), Language::JavaScript),
        (cfg!(feature = "graph-ecmascript"), Language::TypeScript),
        (cfg!(feature = "graph-go"), Language::Go),
        (cfg!(feature = "graph-bash"), Language::Bash),
        (cfg!(feature = "graph-kotlin"), Language::Kotlin),
        (cfg!(feature = "graph-cpp"), Language::Cpp),
        (cfg!(feature = "graph-cuda"), Language::Cuda),
        (cfg!(feature = "graph-hip"), Language::Hip),
        (cfg!(feature = "graph-java"), Language::Java),
        (cfg!(feature = "graph-csharp"), Language::CSharp),
    ])
}

/// The languages whose gate this profile enables, in the order stated.
fn selected(rows: &[(bool, Language)]) -> Box<[Language]> {
    rows.iter()
        .filter_map(|(enabled, language)| enabled.then_some(*language))
        .collect()
}

/// One language vector, as a receipt spells it.
fn vector(languages: &[Language]) -> String {
    match languages.is_empty() {
        true => "none".to_owned(),
        false => languages
            .iter()
            .map(|language| format!("{language:?}"))
            .collect::<Vec<_>>()
            .join(","),
    }
}
