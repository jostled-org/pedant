//! Which tier reads a JavaScript or TypeScript source, and the envelope both
//! end in.

use std::sync::Arc;

// `SyntaxLanguage` is ungated because `analyze` and `grammar_enabled` name it
// in every configuration.
use pedant_syntax::SyntaxLanguage;
#[cfg(any(feature = "ts-javascript", feature = "ts-typescript"))]
use pedant_syntax::tree_sitter::{ParsedSyntax, parse_bound};
use pedant_types::{CapabilityAnalysis, CapabilityFinding, Language};

use super::patterns::CALL_SITE_PATTERNS;
use super::text_tier::detect_imports;
use crate::attribution;
use crate::string_analysis::{
    EndpointLiterals, anywhere, detect_call_sites, detect_string_literal_findings,
    scan_js_string_literals,
};

/// Analyze JavaScript or TypeScript source for capability findings.
///
/// `language` tags every finding; `syntax` selects the grammar. The two differ
/// for `.tsx`, which carries capability [`Language::TypeScript`] and needs the
/// TSX grammar — the caller resolves that distinction and passes it here.
pub(crate) fn analyze(
    path: &Arc<str>,
    source: &str,
    language: Language,
    syntax: SyntaxLanguage,
) -> CapabilityAnalysis {
    let mut findings = Vec::new();

    #[cfg(any(feature = "ts-javascript", feature = "ts-typescript"))]
    let bound = ts_analyze(path, source, language, syntax, &mut findings);

    // This build links no JavaScript or TypeScript grammar, so `grammar_enabled`
    // answers false for every syntax and no session can exist.
    #[cfg(not(any(feature = "ts-javascript", feature = "ts-typescript")))]
    let bound = grammar_enabled(syntax).then_some(());

    if bound.is_none() {
        text_tier(path, source, language, &mut findings);
    }
    literal_findings(path, source, language, &mut findings);

    #[cfg(any(feature = "ts-javascript", feature = "ts-typescript"))]
    let analysis = attribution::symbols::seal(bound, language, findings.into_boxed_slice());
    #[cfg(not(any(feature = "ts-javascript", feature = "ts-typescript")))]
    let analysis = attribution::envelope::unavailable(findings.into_boxed_slice());
    analysis
}

/// Read `source` with the text tier alone: imports, call sites, and literals,
/// with no callable claim. The reading for a source no grammar parses whole,
/// such as a Svelte component the Svelte grammar cannot read.
pub(crate) fn analyze_text(
    path: &Arc<str>,
    source: &str,
    language: Language,
) -> CapabilityAnalysis {
    let mut findings = Vec::new();
    text_tier(path, source, language, &mut findings);
    literal_findings(path, source, language, &mut findings);
    attribution::envelope::unavailable(findings.into_boxed_slice())
}

/// Imports and call sites, read line by line.
fn text_tier(
    path: &Arc<str>,
    source: &str,
    language: Language,
    findings: &mut Vec<CapabilityFinding>,
) {
    detect_imports(path, source, language, findings);
    detect_call_sites(
        path,
        source,
        CALL_SITE_PATTERNS,
        anywhere,
        language,
        findings,
    );
}

/// URL, address, and key-material literals.
fn literal_findings(
    path: &Arc<str>,
    source: &str,
    language: Language,
    findings: &mut Vec<CapabilityFinding>,
) {
    let literals = scan_js_string_literals(source);
    detect_string_literal_findings(
        path,
        &literals,
        language,
        EndpointLiterals::Report,
        findings,
    );
}

/// Structured extraction through tree-sitter, returning the session that did it.
///
/// `None` means this build links no grammar for `syntax`, or the parser failed
/// outright, and the caller owes the file a text scan. The session travels
/// back rather than dying here, because attribution asks it the same questions
/// detection just did.
#[cfg(any(feature = "ts-javascript", feature = "ts-typescript"))]
fn ts_analyze<'source>(
    path: &Arc<str>,
    source: &'source str,
    language: Language,
    syntax: SyntaxLanguage,
    findings: &mut Vec<CapabilityFinding>,
) -> Option<ParsedSyntax<'source>> {
    let parsed = grammar_enabled(syntax)
        .then(|| parse_bound(source, syntax))
        .flatten()?;
    findings.extend(super::tree_tier::read(
        parsed.root(),
        source.as_bytes(),
        path,
        language,
    ));
    Some(parsed)
}

/// Whether this crate's own features link a grammar for `syntax`.
///
/// `pedant_syntax::tree_sitter::parse` answers from the feature set of the whole
/// build, and Cargo unifies features across every member that names
/// `pedant-syntax`. In a build where `pedant-lang/ts-typescript` is off but some
/// other member turns on `pedant-syntax/ts-typescript`, asking `parse` alone
/// would take a `.ts` file down the tree-sitter path that this crate's manifest
/// says is off. The decision is this crate's, so it is made here, and a syntax
/// this build has no feature for falls through to the regex scanner.
///
/// `Tsx` rides `ts-typescript` because one grammar crate ships both tables.
///
/// Every variant names both arms — the `true` its feature enables and the
/// `false` its feature leaves — so the match is exhaustive in every
/// configuration and a new [`SyntaxLanguage`] fails to compile here rather than
/// silently picking a side.
fn grammar_enabled(syntax: SyntaxLanguage) -> bool {
    match syntax {
        #[cfg(feature = "ts-javascript")]
        SyntaxLanguage::JavaScript => true,
        #[cfg(not(feature = "ts-javascript"))]
        SyntaxLanguage::JavaScript => false,
        #[cfg(feature = "ts-typescript")]
        SyntaxLanguage::TypeScript | SyntaxLanguage::Tsx => true,
        #[cfg(not(feature = "ts-typescript"))]
        SyntaxLanguage::TypeScript | SyntaxLanguage::Tsx => false,
        // This module analyzes no other syntax; `analyze_file` dispatches them
        // to their own scanners.
        SyntaxLanguage::Rust
        | SyntaxLanguage::Python
        | SyntaxLanguage::Go
        | SyntaxLanguage::Bash
        | SyntaxLanguage::Cpp
        | SyntaxLanguage::Cuda
        | SyntaxLanguage::Hip
        | SyntaxLanguage::Java
        | SyntaxLanguage::CSharp
        | SyntaxLanguage::Kotlin => false,
    }
}
