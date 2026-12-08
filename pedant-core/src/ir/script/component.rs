//! A Svelte component's facts: its regions read as the scripts they are, at
//! the positions the author wrote, with the markup's own constructs beside.

use pedant_syntax::Language;
use pedant_syntax::svelte::{
    self, Component, ComponentPosition, ExpressionSite, Region, RegionRole,
};

use crate::ir::IrSpan;

use super::ScriptDialect;
use super::error::ScriptParseError;
use super::extract::{Walked, walk};
use super::facts::{ScriptFacts, ScriptSite, ScriptSiteKind};

/// The elements Svelte 5 replaces: slots with snippets, and a dynamic
/// component with the component value itself.
const LEGACY_ELEMENTS: &[&str] = &["slot", "svelte:fragment", "svelte:component"];

/// The directive prefixes Svelte 5 replaces: event attributes and snippet
/// parameters.
const LEGACY_DIRECTIVES: &[&str] = &["on:", "let:"];

/// Where a region's code starts: the `(` of a wrapper the author never wrote,
/// which relocates to the region's start. A template wrapper's own function
/// starts here, and a `{@html}` tag is reported here.
const REGION_START: IrSpan = IrSpan { line: 1, column: 0 };

/// Parse a Svelte component and state the facts of every region.
///
/// A component the Svelte grammar cannot read whole is refused, as is a
/// region its script grammar cannot read; that error names the region's place
/// in the component. The line count is the whole file's.
pub fn extract_component(source: &str) -> Result<ScriptFacts, ScriptParseError> {
    let component = svelte::component(source).map_err(ScriptParseError::Component)?;
    let mut merged = Walked::default();
    let mut template = Vec::new();
    for region in &component.regions {
        let walked = region_facts(region)?;
        if binds_template_names(&region.role) {
            template.extend_from_slice(walked.runes.declared());
        }
        merged.absorb(walked);
    }
    merged.sites.extend(markup_sites(&component));
    let bound = bound_names(&component);
    Ok(merged.into_facts(
        dialect_of(component.markup),
        source.lines().count(),
        &bound,
        &template,
    ))
}

/// One region's walk, with its wrapper's function dropped, the constructs it
/// keeps moved to its sites, and every position moved into the component.
fn region_facts(region: &Region) -> Result<Walked, ScriptParseError> {
    let mut walked = walk(&region.code, dialect_of(region.language))
        .map_err(|error| relocate_error(error, region))?;
    if binds_template_names(&region.role) {
        walked
            .functions
            .retain(|function| function.span != REGION_START);
    }
    let constructs = std::mem::take(&mut walked.constructs);
    if region.role != RegionRole::ModuleScript {
        walked.sites.extend(constructs);
    }
    if region.role == RegionRole::Expression(ExpressionSite::Html) && !walked.literal {
        walked.sites.push(ScriptSite {
            kind: ScriptSiteKind::RawHtml,
            span: REGION_START,
            detail: None,
        });
    }
    walked.relocate(|span| into_component(span, region));
    Ok(walked)
}

/// Whether a region binds names for the markup around it: an `{#each}`,
/// `{:then}`, or `{:catch}` binding, or a snippet's parameters, each parsed in
/// a wrapper function the author never wrote, or a `{let …}` or `{const …}`
/// declaration tag, whose `let` markup can assign. A `{@const}` binds a name
/// too, but no markup can assign it, so it shadows no write.
fn binds_template_names(role: &RegionRole) -> bool {
    matches!(
        role,
        RegionRole::Binding | RegionRole::Parameters | RegionRole::DeclarationTag
    )
}

/// The language's grammar. A region is JavaScript or TypeScript.
fn dialect_of(language: Language) -> ScriptDialect {
    match language {
        Language::TypeScript => ScriptDialect::TypeScript,
        _ => ScriptDialect::JavaScript,
    }
}

/// A span in a region's code, moved to where the component holds it.
fn into_component(span: IrSpan, region: &Region) -> IrSpan {
    from_position(region.locate(span.line, span.column + 1))
}

/// A component position as a span, whose column counts from zero.
fn from_position(position: ComponentPosition) -> IrSpan {
    IrSpan {
        line: position.line,
        column: position.column.saturating_sub(1),
    }
}

/// A region's syntax error, at its place in the component.
fn relocate_error(error: ScriptParseError, region: &Region) -> ScriptParseError {
    match error {
        ScriptParseError::Syntax {
            dialect,
            line,
            column,
        } => {
            let at = region.locate(line, column);
            ScriptParseError::Syntax {
                dialect,
                line: at.line,
                column: at.column,
            }
        }
        other => other,
    }
}

/// The markup's own sites: Svelte 4 directives and elements.
fn markup_sites(component: &Component) -> Vec<ScriptSite> {
    let directives = component
        .directives
        .iter()
        .filter(|directive| {
            LEGACY_DIRECTIVES
                .iter()
                .any(|prefix| directive.text.starts_with(prefix))
        })
        .map(|directive| legacy(directive.text.clone(), directive.position));
    let elements = component
        .elements
        .iter()
        .filter(|element| LEGACY_ELEMENTS.contains(&&*element.text))
        .map(|element| legacy(format!("<{}>", element.text).into(), element.position));
    directives.chain(elements).collect()
}

fn legacy(spelling: Box<str>, position: ComponentPosition) -> ScriptSite {
    ScriptSite {
        kind: ScriptSiteKind::LegacySyntax,
        span: from_position(position),
        detail: Some(spelling),
    }
}

/// The names markup writes through `bind:`: the bound expression when it is a
/// name, and the directive's own name, which `bind:value` alone binds.
fn bound_names(component: &Component) -> Vec<Box<str>> {
    let shorthand = component
        .directives
        .iter()
        .filter_map(|directive| directive.text.strip_prefix("bind:"))
        .map(Box::from);
    let expressions = component
        .regions
        .iter()
        .filter(|region| {
            matches!(&region.role,
                RegionRole::Expression(ExpressionSite::Attribute(name)) if name.starts_with("bind:"))
        })
        .filter_map(|region| bound_name(&region.code));
    shorthand.chain(expressions).collect()
}

/// The name an expression region's `(name)` holds, if it is one name.
fn bound_name(code: &str) -> Option<Box<str>> {
    let inner = code.strip_prefix('(')?.strip_suffix(')')?.trim();
    let is_name = !inner.is_empty()
        && inner
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c == '$');
    is_name.then(|| Box::from(inner))
}
