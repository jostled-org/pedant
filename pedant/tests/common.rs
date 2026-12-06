//! The wire-shape assertion shared by every root that reads a published
//! capability payload.
//!
//! Cargo links this file as a root of its own and each sharing root also
//! declares it as a module, so it holds only what every one of them uses. Runs
//! of the binary live in `package_support/`, under the shared process guard.

/// The published capability wire shapes carry no lexical symbol data: symbol
/// evidence is a library projection, not an operator or persisted surface.
///
/// `subject` names the payload under test, so a failure says which surface
/// leaked.
pub fn assert_no_symbol_fields(payload: &str, subject: &str) {
    for field in ["\"symbols\"", "\"symbol_attribution\""] {
        assert!(
            !payload.contains(field),
            "{subject} must not carry {field}: {payload}"
        );
    }
}
