//! Which tier reads a Python source, and the envelope both end in.

use std::sync::Arc;

#[cfg(feature = "ts-python")]
use pedant_syntax::{
    SyntaxLanguage,
    tree_sitter::{ParsedSyntax, parse_bound},
};
#[cfg(feature = "ts-python")]
use pedant_types::CapabilityFinding;
use pedant_types::{CapabilityAnalysis, Language};

use super::context::{endpoint_literals, execution_context, tag};
use super::text_tier;
use crate::attribution;
use crate::string_analysis::{QuotedDialect, detect_string_literal_findings, scan_string_literals};

/// Analyze Python source for capabilities, and attribute them to callables.
///
/// The structured tier binds one parse session, uses it for detection, and
/// hands it to attribution. A build without the grammar, and a parser that
/// produced no tree, take the text tier and report attribution as unavailable.
/// Every finding then takes the one context the file's name and imports choose.
pub(crate) fn analyze(path: &Arc<str>, source: &str) -> CapabilityAnalysis {
    let mut findings = Vec::new();
    let mut imports_build_module = false;

    #[cfg(feature = "ts-python")]
    let bound = ts_analyze(path, source, &mut findings, &mut imports_build_module);

    // No grammar in this build, so no session can exist and the text tier is
    // the only path.
    #[cfg(not(feature = "ts-python"))]
    let bound: Option<()> = None;

    if bound.is_none() {
        imports_build_module = text_tier::detect_imports(path, source, &mut findings);
        text_tier::detect_calls(path, source, &mut findings);
    }
    let context = execution_context(path, source, imports_build_module);

    // Python ends a line at any unquoted `#`, including one with no space in
    // front of it: `x=1#note` is a comment. A tripled quote opens a string that
    // spans lines.
    let literals = scan_string_literals(source, QuotedDialect::Python);
    detect_string_literal_findings(
        path,
        &literals,
        Language::Python,
        endpoint_literals(context),
        &mut findings,
    );
    tag(&mut findings, context);

    #[cfg(feature = "ts-python")]
    let analysis = attribution::symbols::seal(bound, Language::Python, findings.into_boxed_slice());
    #[cfg(not(feature = "ts-python"))]
    let analysis = attribution::envelope::unavailable(findings.into_boxed_slice());
    analysis
}

/// Detect through the Python grammar, returning the session that did it.
///
/// `None` means no tree: the caller owes the file its text-tier scan. The
/// session travels back rather than dying here, because attribution asks it the
/// same questions detection just did.
#[cfg(feature = "ts-python")]
fn ts_analyze<'source>(
    path: &Arc<str>,
    source: &'source str,
    findings: &mut Vec<CapabilityFinding>,
    imports_build_module: &mut bool,
) -> Option<ParsedSyntax<'source>> {
    let parsed = parse_bound(source, SyntaxLanguage::Python)?;
    *imports_build_module = super::tree_tier::detect(path, &parsed, source, findings);
    Some(parsed)
}
