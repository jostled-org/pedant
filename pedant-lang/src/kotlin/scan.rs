//! Which tier reads a Kotlin source, and the envelope both end in.

use std::sync::Arc;

#[cfg(feature = "ts-kotlin")]
use pedant_syntax::{
    SyntaxLanguage,
    tree_sitter::{ParsedSyntax, parse_bound},
};
use pedant_types::{CapabilityAnalysis, Language};

#[cfg(feature = "ts-kotlin")]
use super::context::Reading;
use super::context::{endpoint_literals, execution_context, is_script, tag};
use super::text_tier;
use crate::attribution;
use crate::string_analysis::{detect_string_literal_findings, scan_kotlin_string_literals};

/// Analyze Kotlin source for capabilities, and attribute them to callables.
///
/// The tree tier reads a source the grammar parses whole. A build without the
/// grammar, a parser that produced no tree, and a tree that recovered from an
/// error all take the text tier, and report attribution as unavailable. Every
/// finding then takes the one context the file's path and declarations choose.
pub(crate) fn analyze(path: &Arc<str>, source: &str) -> CapabilityAnalysis {
    let script = is_script(path);

    #[cfg(feature = "ts-kotlin")]
    let mut tree_reading = None;
    #[cfg(feature = "ts-kotlin")]
    let bound = tree_analyze(path, source, script, &mut tree_reading);
    #[cfg(feature = "ts-kotlin")]
    let reading = tree_reading.unwrap_or_else(|| text_tier::read(source, path, script));

    // No grammar in this build, so no tree can exist and the text tier is the
    // only path.
    #[cfg(not(feature = "ts-kotlin"))]
    let reading = text_tier::read(source, path, script);
    let context = execution_context(path, reading.declares_plugin);
    let mut findings = reading.findings;

    // A template's literal parts are read; its substitutions are not.
    let literals = scan_kotlin_string_literals(source);
    detect_string_literal_findings(
        path,
        &literals,
        Language::Kotlin,
        endpoint_literals(context),
        &mut findings,
    );
    tag(&mut findings, context);

    #[cfg(feature = "ts-kotlin")]
    let analysis = attribution::symbols::seal(bound, Language::Kotlin, findings.into_boxed_slice());
    #[cfg(not(feature = "ts-kotlin"))]
    let analysis = attribution::envelope::unavailable(findings.into_boxed_slice());
    analysis
}

/// Bind the one parse session, and read the tree when it parsed whole.
///
/// `None` means no tree: the caller owes the file its text-tier scan. A tree
/// that recovered from an error states only part of the file, so `reading`
/// stays empty and the text tier reads the whole of it. The session travels
/// back either way, because attribution asks it whether it is complete.
#[cfg(feature = "ts-kotlin")]
fn tree_analyze<'source>(
    path: &Arc<str>,
    source: &'source str,
    script: bool,
    reading: &mut Option<Reading>,
) -> Option<ParsedSyntax<'source>> {
    let parsed = parse_bound(source, SyntaxLanguage::Kotlin)?;
    *reading = (!parsed.has_errors())
        .then(|| super::tree_tier::read(parsed.root(), source.as_bytes(), path, script));
    Some(parsed)
}
