//! The one walk that states a Python source's facts.

use pedant_syntax::SyntaxLanguage;
use pedant_syntax::tree_sitter::{first_error, parse_bound, walk_levels};

use crate::ir::CallableContents;
use crate::ir::around::Around;

use super::callables::Callables;
use super::error::PythonParseError;
use super::facts::PythonFacts;
use super::sites::Sites;
use super::{nesting, syntax};

/// Parse `source` as Python and state its facts.
///
/// A tree the parser had to recover is refused with the position of its first
/// error: a recovered tree holds code the parser guessed at, and a check that
/// judged it would report what the author never wrote.
pub fn extract_python(source: &str) -> Result<PythonFacts, PythonParseError> {
    let parsed = parse_bound(source, SyntaxLanguage::Python).ok_or(PythonParseError::NoTree)?;
    let root = parsed.root();
    if let Some(error) = first_error(root) {
        let start = error.start_position();
        return Err(PythonParseError::Syntax {
            line: start.row + 1,
            column: start.column + 1,
        });
    }

    let bytes = source.as_bytes();
    let mut control_flow = Vec::new();
    let mut callables = Callables::new(bytes);
    let mut contents = CallableContents::default();
    let mut sites = Sites::new(bytes);
    let mut around = Around::new(root, nesting::construct);
    walk_levels(root, |node, depth| {
        let holder = around.holder(depth);
        let callable = callables.visit(node, depth, holder);
        around.enter(node, depth, callable);
        control_flow.extend(around.control_flow());
        contents.add(around.callable(), syntax::part(node, bytes));
        sites.visit(node, depth);
    });
    let (callables, classes) = callables.into_facts();
    Ok(PythonFacts {
        line_count: source.lines().count(),
        control_flow: control_flow.into_boxed_slice(),
        callables,
        contents,
        classes,
        sites: sites.into_facts(),
    })
}
