//! Which Go files a program wrote.

/// Whether a source says that a program generated it, as the Go tools read it:
/// a line `// Code generated … DO NOT EDIT.` before the package clause.
pub fn is_generated_go(source: &str) -> bool {
    source
        .lines()
        .take_while(|line| !line.starts_with("package "))
        .any(|line| line.starts_with("// Code generated ") && line.ends_with(" DO NOT EDIT."))
}
