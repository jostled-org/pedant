//! Capabilities of a Svelte component.
//!
//! Each region of the component is read as the script it is, by the same
//! JavaScript and TypeScript analysis a `.js` or `.ts` file takes, and every
//! finding and callable is moved back to where the author wrote it. Literal
//! attribute values are read for the same literals a script's strings are.
//!
//! A component the Svelte grammar cannot read whole, or any component in a
//! build without that grammar, takes the text tier over its whole source, as
//! a script takes it without its grammar.

use std::path::Path;
use std::sync::Arc;

use pedant_types::{CapabilityAnalysis, Language};

use crate::javascript;

/// Analyze a Svelte component for capability findings.
///
/// Every finding names `path` and its line and column in the component. The
/// language of a script region is its `lang`; markup follows the instance
/// script. The text tier, which reads no `lang`, reports JavaScript.
pub fn analyze_component(path: &Path, source: &str) -> CapabilityAnalysis {
    let file: Arc<str> = path.to_string_lossy().into();
    read(&file, source)
}

/// The regions when the grammar reads the component whole, else the text.
#[cfg(feature = "ts-svelte")]
fn read(file: &Arc<str>, source: &str) -> CapabilityAnalysis {
    match pedant_syntax::svelte::component(source) {
        Ok(component) => regions::read(file, &component),
        Err(_) => text(file, source),
    }
}

/// This build links no Svelte grammar, so every component is text.
#[cfg(not(feature = "ts-svelte"))]
fn read(file: &Arc<str>, source: &str) -> CapabilityAnalysis {
    text(file, source)
}

fn text(file: &Arc<str>, source: &str) -> CapabilityAnalysis {
    javascript::analyze_text(file, source, Language::JavaScript)
}

#[cfg(feature = "ts-svelte")]
mod regions {
    use std::sync::Arc;

    use pedant_syntax::SyntaxLanguage;
    use pedant_syntax::svelte::{Component, Region};
    use pedant_types::{CapabilityAnalysis, SourceLocation};

    use crate::attribution;
    use crate::javascript;
    use crate::string_analysis::{EndpointLiterals, detect_string_literal_findings};

    /// Every region's analysis, relocated, after the markup's literal values.
    pub(super) fn read(file: &Arc<str>, component: &Component) -> CapabilityAnalysis {
        component
            .regions
            .iter()
            .map(|region| region_analysis(file, region))
            .fold(markup_values(file, component), CapabilityAnalysis::merge)
    }

    fn region_analysis(file: &Arc<str>, region: &Region) -> CapabilityAnalysis {
        let syntax = SyntaxLanguage::from(region.language);
        let mut analysis = javascript::analyze(file, &region.code, region.language, syntax);
        analysis
            .profile
            .findings
            .iter_mut()
            .for_each(|finding| relocate(&mut finding.location, region));
        analysis.symbols.iter_mut().for_each(|entry| {
            relocate(&mut entry.symbol.declaration, region);
            entry
                .profile
                .findings
                .iter_mut()
                .for_each(|finding| relocate(&mut finding.location, region));
        });
        analysis
    }

    fn relocate(location: &mut SourceLocation, region: &Region) {
        let position = region.locate(location.line, location.column);
        location.line = position.line;
        location.column = position.column;
    }

    /// The literals of the markup's attribute values. Markup declares no
    /// callable, so the reading states no callable claim.
    fn markup_values(file: &Arc<str>, component: &Component) -> CapabilityAnalysis {
        let literals: Vec<_> = component
            .values
            .iter()
            .map(|value| {
                (
                    value.text.clone(),
                    value.position.line,
                    value.position.column,
                )
            })
            .collect();
        let mut findings = Vec::new();
        detect_string_literal_findings(
            file,
            &literals,
            component.markup,
            EndpointLiterals::Report,
            &mut findings,
        );
        attribution::envelope::not_applicable(findings.into_boxed_slice())
    }
}
