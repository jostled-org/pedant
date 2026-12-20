//! The one walk that states a Kotlin source's facts.

use pedant_syntax::SyntaxLanguage;
use pedant_syntax::tree_sitter::{first_error, parse_bound, walk_levels};

use crate::ir::CallableContents;
use crate::ir::around::Around;

use super::error::KotlinParseError;
use super::facts::KotlinFacts;
use super::graph::Connections;
use super::sites::Sites;
use super::{callables, nesting, syntax, types};

/// Parse `source` as Kotlin and state its facts.
///
/// A tree the parser had to recover is refused with the position of its first
/// error: a recovered tree holds code the parser guessed at, and a check that
/// judged it would report what the author never wrote.
pub fn extract_kotlin(source: &str) -> Result<KotlinFacts, KotlinParseError> {
    let parsed = parse_bound(source, SyntaxLanguage::Kotlin).ok_or(KotlinParseError::NoTree)?;
    let root = parsed.root();
    if let Some(error) = first_error(root) {
        let start = error.start_position();
        return Err(KotlinParseError::Syntax {
            line: start.row + 1,
            column: start.column + 1,
        });
    }

    let bytes = source.as_bytes();
    let mut control_flow = Vec::new();
    let mut found_callables = Vec::new();
    let mut contents = CallableContents::default();
    let mut found_types = Vec::new();
    let mut graph = Connections::new(root, bytes);
    let mut sites = Sites::new(bytes);
    let mut around = Around::new(root, nesting::construct);
    walk_levels(root, |node, depth| {
        let callable = callables::callable(node, bytes);
        around.enter(
            node,
            depth,
            callable.as_ref().map(|_| found_callables.len()),
        );
        found_callables.extend(callable);
        control_flow.extend(around.control_flow());
        contents.add(around.callable(), syntax::part(node, bytes));
        found_types.extend(types::kotlin_type(node, bytes));
        graph.visit(node, depth, around.holder(depth));
        sites.visit(node, depth, around.holder(depth));
    });
    Ok(KotlinFacts {
        line_count: source.lines().count(),
        control_flow: control_flow.into_boxed_slice(),
        callables: found_callables.into_boxed_slice(),
        contents,
        types: found_types.into_boxed_slice(),
        type_graph: graph.into_fact(),
        sites: sites.into_facts(),
    })
}
