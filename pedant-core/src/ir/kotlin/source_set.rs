//! What a Kotlin file's path says about its code.

use std::path::Path;

/// Whether `path` is in a source set that Gradle, or its Android or
/// Multiplatform plugin, names for tests: the component after the last `src`
/// component is `test`, `testFixtures`, `testDemo`, `androidTestRelease`,
/// `commonTest`, and the like. An earlier `src` is where the project stands,
/// and says nothing about the file. The file's own name is no source set.
pub fn is_gradle_test_source(path: &str) -> bool {
    let mut set = None;
    for component in path.rsplit(['/', '\\']).skip(1) {
        if component == "src" {
            return set.is_some_and(names_tests);
        }
        set = Some(component);
    }
    false
}

/// `test` alone, or `test` with a variant's name after it, which starts in
/// upper case. `testing` is a package.
fn names_tests(set: &str) -> bool {
    let variant = set.strip_prefix("test");
    variant.is_some_and(|variant| !variant.starts_with(|first: char| !first.is_uppercase()))
        || set.starts_with("androidTest")
        || set.ends_with("Test")
}

/// Whether a Kotlin source at `path` is a script, which no other file can
/// import and whose own code is its main program: every one but a `.kt` file.
pub fn is_kotlin_script(path: &str) -> bool {
    Path::new(path)
        .extension()
        .is_none_or(|extension| extension != "kt")
}
