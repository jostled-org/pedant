//! Kotlin paths classify as Kotlin source in every build.
//!
//! Classification reads the path alone, so the sources below are not Kotlin:
//! a rule that read the text would answer something else for them. Ungated,
//! because a build without `ts-kotlin` still routes a `.kt` file to Kotlin
//! capability analysis, which falls back to its text tier there.

use std::path::Path;

use pedant_syntax::{FileClassification, SyntaxLanguage, classify_path, detect_language};
use pedant_types::Language;

/// A source that is no Kotlin at all: a shell script with a Python shebang.
const NOT_KOTLIN: &str = "#!/usr/bin/env python3\necho 'not kotlin'\n";

/// Every path form the spec names: plain and script sources, and the three
/// Gradle Kotlin scripts, which are Kotlin source rather than manifests.
const KOTLIN_PATHS: [&str; 5] = [
    "app/src/main/kotlin/App.kt",
    "tools/release.kts",
    "build.gradle.kts",
    "settings.gradle.kts",
    "gradle/init.gradle.kts",
];

/// 2.T2 (Invariant 1): every Kotlin path is `Source(Kotlin)`, whatever its
/// text says, and syntax dispatch names the Kotlin grammar for it.
#[test]
fn kotlin_paths_classify_as_kotlin_source() {
    for path in KOTLIN_PATHS.map(Path::new) {
        assert_eq!(
            classify_path(path),
            FileClassification::Source(Language::Kotlin),
            "{} is Kotlin source",
            path.display()
        );
        assert_eq!(
            detect_language(path, NOT_KOTLIN),
            Some(Language::Kotlin),
            "{} names Kotlin from its path, not from its shebang",
            path.display()
        );
        assert_eq!(
            pedant_syntax::syntax_language(path, NOT_KOTLIN),
            Some(SyntaxLanguage::Kotlin),
            "{} dispatches to the Kotlin grammar",
            path.display()
        );
    }

    // A path with no extension names Kotlin through its shebang.
    let script = Path::new("tools/release");
    let shebang = "#!/usr/bin/env kotlin\nprintln(1)\n";
    assert_eq!(detect_language(script, shebang), Some(Language::Kotlin));
    assert_eq!(
        pedant_syntax::syntax_language(script, shebang),
        Some(SyntaxLanguage::Kotlin)
    );

    // A Groovy build script is another language this crate does not read.
    assert_eq!(
        classify_path(Path::new("build.gradle")),
        FileClassification::Unsupported
    );

    assert_eq!(
        SyntaxLanguage::from(Language::Kotlin),
        SyntaxLanguage::Kotlin
    );
}
