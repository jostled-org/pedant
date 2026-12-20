//! The style entries for JavaScript, TypeScript, and Svelte. Capability
//! detection for these files belongs to `pedant-lang`; these judge style alone.

use crate::check_config::CheckConfig;
use crate::ir;
use crate::violation::Violation;

use super::source::SourceAnalysis;

/// Run the style checks over one JavaScript or TypeScript source.
///
/// Capability detection for scripts belongs to `pedant-lang`; this judges
/// style alone. A source the grammar cannot read whole is refused rather than
/// judged on a recovered tree.
pub fn analyze_script(
    file_path: &str,
    source: &str,
    dialect: ir::script::ScriptDialect,
    config: &CheckConfig,
) -> Result<Box<[Violation]>, ir::script::ScriptParseError> {
    let facts = ir::script::extract_script(source, dialect)?;
    Ok(judge(file_path, facts, config).violations)
}

/// Judge the style of a Svelte component.
///
/// Every script check judges each region of its scripts and markup, and each
/// violation names the line and column the author wrote. The Svelte checks
/// judge the component's runes, props, Svelte 4 syntax, and `{@html}` tags. A
/// component the Svelte grammar cannot read whole, or a region its script
/// grammar cannot read, is refused.
pub fn analyze_component(
    file_path: &str,
    source: &str,
    config: &CheckConfig,
) -> Result<Box<[Violation]>, ir::script::ScriptParseError> {
    let facts = ir::script::extract_component(source)?;
    Ok(judge(file_path, facts, config).violations)
}

/// Judge the style of a JavaScript or TypeScript file, or of a Svelte
/// component, chosen by its path. `None` for a file that is neither, Kotlin
/// included.
#[deprecated(note = "use analyze_source_style, which judges Kotlin as well")]
pub fn analyze_script_style(
    file_path: &str,
    source: &str,
    config: &CheckConfig,
) -> Option<Result<Box<[Violation]>, ir::script::ScriptParseError>> {
    judge_by_path(file_path, source, config)
        .map(|judged| judged.map(|analysis| analysis.violations))
}

/// Judge the style of a script or a component, chosen by its path. `None` for
/// a file that is neither.
///
/// One rule for every caller: a `.svelte` path is a component, and any other
/// path is a script when [`ir::script::ScriptDialect::detect`] names a dialect.
pub(super) fn judge_by_path(
    file_path: &str,
    source: &str,
    config: &CheckConfig,
) -> Option<Result<SourceAnalysis, ir::script::ScriptParseError>> {
    let path = std::path::Path::new(file_path);
    let facts = match pedant_syntax::classify_path(path) {
        pedant_syntax::FileClassification::Component => ir::script::extract_component(source),
        _ => ir::script::extract_script(source, ir::script::ScriptDialect::detect(path, source)?),
    };
    Some(facts.map(|facts| judge(file_path, facts, config)))
}

fn judge(file_path: &str, facts: ir::script::ScriptFacts, config: &CheckConfig) -> SourceAnalysis {
    let file_path: std::sync::Arc<str> = std::sync::Arc::from(file_path);
    SourceAnalysis {
        fn_fingerprints: facts.fingerprints(),
        violations: crate::style::check_script(&file_path, facts, config).into_boxed_slice(),
        unread: Box::new([]),
    }
}
