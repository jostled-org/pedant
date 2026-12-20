//! The facts one walk extracts from a JavaScript, TypeScript, or TSX source:
//! control flow with its depth and enclosing branch, functions, classes, and
//! the sites the script checks judge.

use std::path::Path;

use pedant_core::ir::IrSpan;
use pedant_core::ir::script::{
    ScriptBranch, ScriptControlKind, ScriptDialect, ScriptFacts, ScriptParseError, ScriptSiteKind,
    extract_script,
};

/// A source with nested control flow, an `else if` chain, and a callback.
const NESTING: &str = "\
function load(a, b) {
  if (a) {
    for (const x of b) {
      if (x) { use(x); } else if (b) { other(); } else { last(); }
    }
  }
  items.forEach((item) => {
    while (item) { item = next(item); }
  });
}
";

/// A source with one site of each runtime pattern, and a near miss beside most.
const RUNTIME: &str = "\
try { run(); } catch (e) {}
try { run(); } catch (e) { throw new Error('failed: ' + e.message); }
try { run(); } catch (e) { throw new Error('failed', { cause: e }); }
try { run(); } catch (e) { throw new Wrapped(e); }
try { run(); } catch (e) { const f = () => { throw new Error('later'); }; f(); }
items.forEach(async (item) => { await save(item); });
items.forEach((item) => save(item));
new Promise(async (resolve) => resolve(await load()));
const copy = JSON.parse(JSON.stringify(state));
const v = a ? b : c ? d : e;
console.log('debug', v);
console.error('kept');
";

/// A TypeScript source with type-level sites, a `this` parameter, a class, and
/// a method signature.
const TYPED: &str = "\
// @ts-ignore
let a: any = x as unknown as Foo;
const b = y!.z;
function h(this: Window, p: number, q: string) {}
class K {
  m() { return this.inner.m(1); }
  n() { return other.inner.n(1); }
}
interface I { sig(a: string, b: string): void }
const handler = async (r: Req) => { await go(r); };
const inc = x => x + 1;
";

/// A TSX component: JSX that only the TSX grammar reads.
const COMPONENT: &str = "\
export const View = ({ a, b }: Props) => (
  <div>{a ? <A /> : b ? <B /> : null}</div>
);
";

/// The facts of a source that must parse.
fn facts(source: &str, dialect: ScriptDialect) -> ScriptFacts {
    extract_script(source, dialect).expect("the fixture parses")
}

/// A zero-based column span on a one-based line, as the facts state it.
fn at(line: usize, column: usize) -> IrSpan {
    IrSpan { line, column }
}

pub(crate) fn script_dialect_follows_the_path() {
    let rows: &[(&str, &str, Option<ScriptDialect>)] = &[
        ("a.js", "", Some(ScriptDialect::JavaScript)),
        ("a.jsx", "", Some(ScriptDialect::JavaScript)),
        ("a.mjs", "", Some(ScriptDialect::JavaScript)),
        ("a.cjs", "", Some(ScriptDialect::JavaScript)),
        ("a.ts", "", Some(ScriptDialect::TypeScript)),
        ("a.mts", "", Some(ScriptDialect::TypeScript)),
        ("a.cts", "", Some(ScriptDialect::TypeScript)),
        ("a.tsx", "", Some(ScriptDialect::Tsx)),
        (
            "bin/tool",
            "#!/usr/bin/env node\n",
            Some(ScriptDialect::JavaScript),
        ),
        ("a.rs", "", None),
        ("a.py", "", None),
        ("package.json", "{}", None),
    ];
    for &(path, source, expected) in rows {
        assert_eq!(
            ScriptDialect::detect(Path::new(path), source),
            expected,
            "{path}"
        );
    }
}

pub(crate) fn script_facts_record_depth_branch_and_else_links() {
    let facts = facts(NESTING, ScriptDialect::JavaScript);
    let flow: Vec<_> = facts
        .control_flow
        .iter()
        .map(|cf| (cf.kind, cf.span, cf.depth, cf.parent_branch))
        .collect();
    assert_eq!(
        flow,
        [
            (ScriptControlKind::If, at(2, 2), 1, None),
            (
                ScriptControlKind::ForIn,
                at(3, 4),
                2,
                Some(ScriptBranch::If)
            ),
            (ScriptControlKind::If, at(4, 6), 3, Some(ScriptBranch::If)),
            (ScriptControlKind::If, at(4, 30), 3, Some(ScriptBranch::If)),
            (ScriptControlKind::While, at(8, 4), 1, None),
        ],
        "an `else if` sits at its head's depth, and a callback adds no level"
    );
    let chains: Vec<_> = facts
        .control_flow
        .iter()
        .map(|cf| (cf.chain_len, cf.else_span))
        .collect();
    assert_eq!(
        chains,
        [
            (None, None),
            (None, None),
            (Some(3), Some(at(4, 25))),
            (None, Some(at(4, 50))),
            (None, None),
        ],
        "only the head carries the chain length; each link carries its own `else`"
    );
    assert_eq!(facts.line_count, 10);
}

pub(crate) fn script_facts_name_functions_and_count_their_parts() {
    let nesting = facts(NESTING, ScriptDialect::JavaScript);
    let typed = facts(TYPED, ScriptDialect::TypeScript);
    let component = facts(COMPONENT, ScriptDialect::Tsx);
    let all = [nesting, typed, component];
    let rows: Vec<_> = all
        .iter()
        .flat_map(|facts| facts.functions.iter())
        .map(|f| (&*f.name, f.span, f.param_count, f.body_line_count))
        .collect();
    assert_eq!(
        rows,
        [
            ("load", at(1, 0), 2, 10),
            ("<anonymous>", at(7, 16), 1, 3),
            ("h", at(4, 0), 2, 1),
            ("m", at(6, 2), 0, 1),
            ("n", at(7, 2), 0, 1),
            ("sig", at(9, 14), 2, 0),
            ("handler", at(10, 16), 1, 1),
            ("inc", at(11, 12), 1, 1),
            ("View", at(1, 20), 1, 3),
        ],
        "a `this` parameter is not counted, and a signature has no body"
    );
}

pub(crate) fn script_facts_count_class_methods_and_forwarders() {
    let typed = facts(TYPED, ScriptDialect::TypeScript);
    let classes: Vec<_> = typed
        .classes
        .iter()
        .map(|c| (&*c.name, c.span, c.method_count, c.forwarder_count))
        .collect();
    assert_eq!(classes, [("K", at(5, 0), 2, 1)]);
}

pub(crate) fn script_facts_locate_each_site() {
    let runtime = facts(RUNTIME, ScriptDialect::JavaScript);
    let typed = facts(TYPED, ScriptDialect::TypeScript);
    let component = facts(COMPONENT, ScriptDialect::Tsx);
    let all = [runtime, typed, component];
    let sites: Vec<_> = all
        .iter()
        .flat_map(|facts| facts.sites.iter())
        .map(|site| (site.kind, site.span, site.detail.as_deref()))
        .collect();
    assert_eq!(
        sites,
        [
            (ScriptSiteKind::EmptyCatch, at(1, 15), None),
            (ScriptSiteKind::ThrowWithoutCause, at(2, 27), None),
            (ScriptSiteKind::AsyncForEachCallback, at(6, 14), None),
            (ScriptSiteKind::AsyncPromiseExecutor, at(8, 0), None),
            (ScriptSiteKind::JsonRoundTrip, at(9, 13), None),
            (ScriptSiteKind::TernaryInTernary, at(10, 10), None),
            (ScriptSiteKind::ConsoleCall, at(11, 0), Some("console.log")),
            (
                ScriptSiteKind::SuppressionDirective,
                at(1, 0),
                Some("@ts-ignore")
            ),
            (ScriptSiteKind::AnyType, at(2, 7), None),
            (ScriptSiteKind::AssertionOfAssertion, at(2, 13), None),
            (ScriptSiteKind::NonNullAssertion, at(3, 10), None),
            (ScriptSiteKind::TernaryInTernary, at(2, 8), None),
        ]
    );
}

/// A `for` header runs before the loop, as a Rust iterator does, so it adds
/// no level; a callback adds none and resets none, as a Rust closure does.
pub(crate) fn script_depth_skips_for_headers_and_carries_through_callbacks() {
    let source = "\
for (const x of list.filter((i) => { if (i) { return true; } return false; })) {}
if (a) {
  list.map((x) => { if (x) { go(); } });
}
";
    let facts = facts(source, ScriptDialect::JavaScript);
    let flow: Vec<_> = facts
        .control_flow
        .iter()
        .map(|cf| (cf.kind, cf.span.line, cf.depth, cf.parent_branch))
        .collect();
    assert_eq!(
        flow,
        [
            (ScriptControlKind::ForIn, 1, 1, None),
            (ScriptControlKind::If, 1, 1, None),
            (ScriptControlKind::If, 2, 1, None),
            (ScriptControlKind::If, 3, 2, Some(ScriptBranch::If)),
        ]
    );
}

/// A site found on a call can lie after one found inside that call's callee;
/// the facts still come in source order.
pub(crate) fn script_sites_come_in_source_order() {
    let facts = facts(
        "console.log(x).forEach(async (y) => y);\n",
        ScriptDialect::JavaScript,
    );
    let sites: Vec<_> = facts
        .sites
        .iter()
        .map(|site| (site.kind, site.span))
        .collect();
    assert_eq!(
        sites,
        [
            (ScriptSiteKind::ConsoleCall, at(1, 0)),
            (ScriptSiteKind::AsyncForEachCallback, at(1, 23)),
        ]
    );
}

/// A source the grammar cannot read whole has no facts: a check run over a
/// recovered tree would judge code the parser guessed at.
pub(crate) fn script_extraction_refuses_a_tree_with_errors() {
    let broken = extract_script("const a = 1;\nfunction (\n", ScriptDialect::JavaScript);
    assert!(
        matches!(broken, Err(ScriptParseError::Syntax { line: 2, .. })),
        "got {broken:?}"
    );
    let jsx_as_typescript = extract_script(COMPONENT, ScriptDialect::TypeScript);
    assert!(
        matches!(jsx_as_typescript, Err(ScriptParseError::Syntax { .. })),
        "plain TypeScript does not read JSX, got {jsx_as_typescript:?}"
    );
}
