//! Which syntax language, and which capability language, a path and its
//! source name: extensions, manifests, shebangs, and the rules where the two
//! questions disagree.

use std::path::Path;

use pedant_syntax::{FileClassification, SyntaxLanguage, classify_path, detect_language};
use pedant_types::Language;

use crate::variants::ALL_LANGUAGES;

#[test]
fn rust_is_syntax_only() {
    let path = Path::new("pedant-syntax/src/lib.rs");
    let source = "fn main() {}\n";

    assert_eq!(
        pedant_syntax::syntax_language(path, source),
        Some(SyntaxLanguage::Rust)
    );
    assert_eq!(classify_path(path), FileClassification::Rust);
    assert_eq!(classify_path(path).language(), None);
    assert_eq!(detect_language(path, source), None);
}

#[test]
fn a_svelte_component_is_a_container_with_no_language_of_its_own() {
    let path = Path::new("web/src/App.svelte");
    let source = "<script>let a;</script>\n";

    assert_eq!(classify_path(path), FileClassification::Component);
    assert_eq!(classify_path(path).language(), None);
    assert_eq!(detect_language(path, source), None);
    assert_eq!(pedant_syntax::syntax_language(path, source), None);
    // A shebang names no language for a component either: capability
    // routing and syntax dispatch read the same rule.
    let shebang = "#!/bin/bash\n<p>x</p>\n";
    assert_eq!(detect_language(path, shebang), None);
    assert_eq!(pedant_syntax::syntax_language(path, shebang), None);
}

#[test]
fn tsx_precedes_typescript_classification() {
    let tsx = Path::new("web/App.tsx");
    assert_eq!(
        pedant_syntax::syntax_language(tsx, ""),
        Some(SyntaxLanguage::Tsx)
    );
    assert_eq!(
        classify_path(tsx),
        FileClassification::Source(Language::TypeScript),
        "capability classification of .tsx is unchanged"
    );

    for path in ["web/app.ts", "web/app.mts"] {
        assert_eq!(
            pedant_syntax::syntax_language(Path::new(path), ""),
            Some(SyntaxLanguage::TypeScript),
            "{path} keeps the TypeScript grammar"
        );
    }
    assert_eq!(
        SyntaxLanguage::from(Language::TypeScript),
        SyntaxLanguage::TypeScript,
        "capability TypeScript never converts to Tsx"
    );
}

/// `(path, source, expected)` over manifest, shebang, and unsupported rules.
///
/// `.jsx` and `.cts` are here because they were `Unsupported` until the
/// extension arms named them: every such file answered nothing, so a row
/// that only asserts the language would have passed before the arms
/// existed too. `.jsx` names the plain JavaScript grammar rather than a JSX
/// dialect of its own, which the JavaScript backend's own case extracts
/// through.
const DETECTION_CASES: [(&str, &str, Option<SyntaxLanguage>); 23] = [
    ("a.cpp", "", Some(SyntaxLanguage::Cpp)),
    ("a.cu", "", Some(SyntaxLanguage::Cuda)),
    ("a.hip", "", Some(SyntaxLanguage::Hip)),
    ("A.java", "", Some(SyntaxLanguage::Java)),
    ("a.cs", "", Some(SyntaxLanguage::CSharp)),
    ("pkg/package.json", "", None),
    ("pkg/pyproject.toml", "", None),
    ("pkg/Makefile", "", None),
    ("pkg/notes.txt", "", None),
    ("pkg/hook", "", None),
    (
        "pkg/hook",
        "#!/usr/bin/env python3\nimport os\n",
        Some(SyntaxLanguage::Python),
    ),
    (
        "pkg/hook",
        "#!/bin/bash\necho hi\n",
        Some(SyntaxLanguage::Bash),
    ),
    (
        "pkg/hook",
        "#!/usr/bin/env node\n",
        Some(SyntaxLanguage::JavaScript),
    ),
    ("pkg/app.py", "", Some(SyntaxLanguage::Python)),
    ("pkg/setup.py", "", Some(SyntaxLanguage::Python)),
    ("pkg/app.js", "", Some(SyntaxLanguage::JavaScript)),
    ("web/App.jsx", "", Some(SyntaxLanguage::JavaScript)),
    ("pkg/app.ts", "", Some(SyntaxLanguage::TypeScript)),
    ("web/mod.cts", "", Some(SyntaxLanguage::TypeScript)),
    ("pkg/main.go", "", Some(SyntaxLanguage::Go)),
    ("pkg/run.sh", "", Some(SyntaxLanguage::Bash)),
    (
        "app/src/main/kotlin/App.kt",
        "",
        Some(SyntaxLanguage::Kotlin),
    ),
    ("app/build.gradle.kts", "", Some(SyntaxLanguage::Kotlin)),
];

/// The two languages `DETECTION_CASES` states no row for, named rather than
/// left to a weaker check.
///
/// Rust and TSX fail this table's parity assertion by design, because
/// capability detection disagrees with syntax dispatch about them: it
/// answers `None` for Rust and `TypeScript` for `.tsx`.
/// `rust_is_syntax_only` and `tsx_precedes_typescript_classification` state
/// their rules instead.
const DETECTION_EXEMPT: [SyntaxLanguage; 2] = [SyntaxLanguage::Rust, SyntaxLanguage::Tsx];

/// Assert every syntax language reaches [`DETECTION_CASES`], or is exempt.
///
/// The table is a fixed list, so a new language could otherwise arrive
/// with a detection rule and no row. Exemption is exact in both directions:
/// an exempt language that gains a row fails here too, so the list cannot
/// go stale.
///
/// Its own case rather than a call from the table test below. The guard
/// reads nothing from that test, and as a case the harness names it: a
/// deleted or reordered call site can no longer retire it in silence.
#[test]
fn every_language_states_a_detection_rule() {
    for language in ALL_LANGUAGES {
        let listed = DETECTION_CASES
            .iter()
            .any(|(.., expected)| *expected == Some(language));
        assert_eq!(
            listed,
            !DETECTION_EXEMPT.contains(&language),
            "{language:?} states a detection rule here unless a named test states it"
        );
    }
}

/// Whether a file is extractable never depends on its shebang.
///
/// A manifest filename claims a path before any extension does. Falling
/// through to the shebang rule would make the same file one language for one
/// author and another for the next. `setup.py` is source as well as a manifest,
/// so its classification names Python; any other manifest names nothing.
#[test]
fn a_manifest_answers_the_same_with_and_without_a_shebang() {
    for (path, expected) in [
        ("pkg/setup.py", Some(SyntaxLanguage::Python)),
        ("pkg/package.json", None),
        ("pkg/pyproject.toml", None),
        ("pkg/Makefile", None),
        ("pkg/justfile", None),
    ] {
        let path = Path::new(path);
        for source in ["", "#!/usr/bin/env node\nconsole.log(1)\n"] {
            assert_eq!(
                pedant_syntax::syntax_language(path, source),
                expected,
                "{} with source {source:?}",
                path.display()
            );
        }
    }
}

/// `env` takes its own options before the interpreter it runs.
///
/// `#!/usr/bin/env -S python3` resolved to `-S`, which names no language,
/// so a script written the portable way went undetected.
#[test]
fn env_options_precede_the_interpreter_name() {
    let path = Path::new("pkg/hook");
    for source in [
        "#!/usr/bin/env -S python3\nimport os\n",
        "#!/usr/bin/env -S python3 -u\nimport os\n",
    ] {
        assert_eq!(
            pedant_syntax::syntax_language(path, source),
            Some(SyntaxLanguage::Python),
            "{source:?} names python3"
        );
        assert_eq!(
            detect_language(path, source),
            Some(Language::Python),
            "{source:?} names python3 for capability routing too"
        );
    }
}

#[test]
fn manifest_shebang_and_unsupported_paths_follow_existing_rules() {
    for (path, source, expected) in DETECTION_CASES {
        let path = Path::new(path);
        assert_eq!(
            pedant_syntax::syntax_language(path, source),
            expected,
            "{} with source {source:?}",
            path.display()
        );
        if pedant_syntax::navigation_only(path).is_some() {
            assert_eq!(detect_language(path, source), None);
            continue;
        }
        assert_eq!(
            pedant_syntax::syntax_language(path, source),
            detect_language(path, source).map(SyntaxLanguage::from),
            "non-Rust syntax detection tracks the existing capability rules"
        );
    }
}
