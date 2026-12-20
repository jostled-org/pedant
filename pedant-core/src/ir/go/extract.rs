//! The one parse that states a Go source's facts.

use pedant_syntax::SyntaxLanguage;
use pedant_syntax::go::GoFactLimits;
use pedant_syntax::tree_sitter::{first_error, parse_bound, walk_levels};

use crate::ir::ControlFlowFact;
use crate::ir::around::Around;

use super::callables::Callables;
use super::error::GoParseError;
use super::facts::GoFacts;
use super::names::Names;
use super::nesting;
use super::sites::Sites;

/// Parse `source` as Go and state its facts.
///
/// A tree the parser had to recover is refused with the position of its first
/// error: a recovered tree holds code the parser guessed at, and a check that
/// judged it would report what the author never wrote.
pub fn extract_go(source: &str) -> Result<GoFacts, GoParseError> {
    let parsed = parse_bound(source, SyntaxLanguage::Go).ok_or(GoParseError::NoTree)?;
    let root = parsed.root();
    if let Some(error) = first_error(root) {
        let start = error.start_position();
        return Err(GoParseError::Syntax {
            line: start.row + 1,
            column: start.column + 1,
        });
    }

    let inventory = parsed.go_file_facts(GoFactLimits::UNBOUNDED)?;
    let names = Names::new(&inventory);
    let mut control_flow = Vec::new();
    let mut callables = Callables::new(&inventory, &names, source);
    let mut sites = Sites::new(names, source);
    let mut around = Around::new(root, nesting::construct);
    walk_levels(root, |node, depth| {
        around.enter(node, depth, callables.visit(node));
        control_flow.extend(around.control_flow().map(|flow| {
            match nesting::is_error_guard(node, source.as_bytes()) {
                true => ControlFlowFact {
                    parent_branch: None,
                    ..flow
                },
                false => flow,
            }
        }));
        sites.visit(node, depth, around.holder(depth));
    });
    let (callables, contents, types) = callables.into_facts();
    Ok(GoFacts {
        line_count: source.lines().count(),
        control_flow: control_flow.into_boxed_slice(),
        callables,
        contents,
        types,
        sites: sites.into_facts(),
    })
}
