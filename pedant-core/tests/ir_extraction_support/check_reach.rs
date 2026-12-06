//! Each style check reaches every position its construct can occupy.
//!
//! A type nested inside a signature or field type, an attribute on a `use`
//! item, the iterator of a `for` loop, and a binding inside a nested `fn` each
//! sit in a position that one extraction rule decides. These cases hold each
//! rule to the finding a reader of the source expects.
//!
//! A submodule of `tests/ir_extraction.rs`, reached through a `#[path]`
//! attribute and not a test root of its own: this directory carries no
//! `main.rs`, so cargo declares no test executable for it.

use std::sync::Arc;

use pedant_core::check_config::{CheckConfig, PatternCheck};
use pedant_core::lint::analyze;
use pedant_core::violation::ViolationType;

use super::{parse_and_extract, permissive_config};

/// The lines on which `analyze` reports `kind` for `source` under `config`.
fn finding_lines(
    source: &str,
    config: &CheckConfig,
    kind: fn(&ViolationType) -> bool,
) -> Vec<usize> {
    analyze("test.rs", source, config, None)
        .expect("source should parse")
        .violations
        .iter()
        .filter(|violation| kind(&violation.violation_type))
        .map(|violation| violation.line)
        .collect()
}

fn pattern_check(patterns: &[&str]) -> PatternCheck {
    PatternCheck {
        enabled: true,
        patterns: patterns.iter().map(|pattern| Arc::from(*pattern)).collect(),
    }
}

fn forbidding_types(patterns: &[&str]) -> CheckConfig {
    CheckConfig {
        forbid_types: pattern_check(patterns),
        ..permissive_config()
    }
}

fn is_forbidden_type(kind: &ViolationType) -> bool {
    matches!(kind, ViolationType::ForbiddenType { .. })
}

fn is_clone_in_loop(kind: &ViolationType) -> bool {
    *kind == ViolationType::CloneInLoop
}

fn checking_clone_in_loop() -> CheckConfig {
    CheckConfig {
        check_clone_in_loop: true,
        ..permissive_config()
    }
}

// ── forbidden-type below the top level of a signature or field ─────────

/// `Box<dyn Error>` inside a `Result` return type is still a `Box<dyn Error>`.
#[test]
fn forbidden_type_matches_a_type_nested_in_a_return_type() {
    let source = r#"fn load() -> Result<(), Box<dyn std::error::Error>> {
    Ok(())
}
"#;
    assert_eq!(
        finding_lines(
            source,
            &forbidding_types(&["Box<dyn*Error*>"]),
            is_forbidden_type
        ),
        vec![1],
        "the boxed error inside the return type is a forbidden type"
    );
}

/// `Arc<String>` inside a `Vec` parameter is still an `Arc<String>`.
#[test]
fn forbidden_type_matches_a_type_nested_in_a_parameter_type() {
    let source = r#"use std::sync::Arc;

fn take(names: Vec<Arc<String>>) -> usize {
    names.len()
}
"#;
    assert_eq!(
        finding_lines(
            source,
            &forbidding_types(&["Arc<String>"]),
            is_forbidden_type
        ),
        vec![3],
        "the Arc<String> inside the parameter type is a forbidden type"
    );
}

/// `Arc<String>` inside an `Option` field is still an `Arc<String>`.
#[test]
fn forbidden_type_matches_a_type_nested_in_a_field_type() {
    let source = r#"use std::sync::Arc;

struct Holder {
    name: Option<Arc<String>>,
}
"#;
    assert_eq!(
        finding_lines(
            source,
            &forbidding_types(&["Arc<String>"]),
            is_forbidden_type
        ),
        vec![4],
        "the Arc<String> inside the field type is a forbidden type"
    );
}

/// The same nested type in a body `let` already reports, so a signature and a
/// body agree once the signature reaches its nested types.
#[test]
fn forbidden_type_matches_a_type_nested_in_a_body_annotation() {
    let source = r#"use std::sync::Arc;

fn hold() {
    let names: Vec<Arc<String>> = Vec::new();
    drop(names);
}
"#;
    assert_eq!(
        finding_lines(
            source,
            &forbidding_types(&["Arc<String>"]),
            is_forbidden_type
        ),
        vec![4],
        "the Arc<String> inside the body annotation is a forbidden type"
    );
}

/// A signature and a body report a wildcard forbidden type equally often: each
/// written type whose text matches is one finding, nested ones included.
#[test]
fn forbidden_type_counts_agree_between_a_signature_and_a_body() {
    let source = r#"use std::sync::Arc;

fn take(names: Vec<Arc<str>>) {
    let copy: Vec<Arc<str>> = names;
    drop(copy);
}
"#;
    assert_eq!(
        finding_lines(source, &forbidding_types(&["*Arc*"]), is_forbidden_type),
        vec![3, 3, 4, 4],
        "the outer Vec and the inner Arc match, in the parameter and in the body"
    );
}

/// A type in a signature's generics or `where` clause is a written type too.
#[test]
fn forbidden_type_matches_a_type_in_a_generic_bound() {
    let source = r#"fn load<E>() -> Option<E>
where
    E: From<Box<dyn std::error::Error>>,
{
    None
}
"#;
    assert_eq!(
        finding_lines(
            source,
            &forbidding_types(&["Box<dyn*Error*>"]),
            is_forbidden_type
        ),
        vec![3],
        "the boxed error in the where clause is a forbidden type"
    );
}

/// A `self` receiver writes no type, so it records no type reference.
#[test]
fn receiver_records_no_type_reference() {
    let ir = parse_and_extract("struct S;\nimpl S {\n    fn get(&self, n: u8) -> u8 { n }\n}\n");
    let params: Vec<&str> = ir
        .type_refs
        .iter()
        .filter(|fact| fact.context == pedant_core::ir::TypeRefContext::Param)
        .map(|fact| &*fact.text)
        .collect();
    assert_eq!(params, vec!["u8"], "only the written parameter type");
}

// ── attributes on a `use` item ──────────────────────────────────────────

/// An attribute on a `use` item is an attribute like any other.
#[test]
fn forbidden_attribute_matches_an_attribute_on_a_use_item() {
    let source = r#"#[allow(unused_imports)]
use std::fmt;
"#;
    let config = CheckConfig {
        forbid_attributes: pattern_check(&["allow(*)"]),
        ..permissive_config()
    };
    assert_eq!(
        finding_lines(source, &config, |kind| matches!(
            kind,
            ViolationType::ForbiddenAttribute { .. }
        )),
        vec![1],
        "the allow on the use item is a forbidden attribute"
    );
}

/// The IR states the attribute on a `use` item, as it does for any item.
#[test]
fn use_item_attribute_is_an_attribute_fact() {
    let ir = parse_and_extract("#[allow(unused_imports)]\nuse std::fmt;\n");
    let texts: Vec<&str> = ir.attributes.iter().map(|fact| &*fact.text).collect();
    assert_eq!(
        texts,
        vec!["allow(unused_imports)"],
        "the use item's attribute is recorded"
    );
}

/// A restricted visibility and a grouped tree still give one import site per
/// leaf: the walk that reaches the attributes records no second site.
#[test]
fn use_item_walk_records_each_import_once() {
    let ir = parse_and_extract("mod a { pub(in crate::a) use std::{fmt, io::Write}; }\n");
    let imports: Vec<&str> = ir
        .reference_sites
        .iter()
        .filter(|site| site.kind == pedant_types::ReferenceKind::Import)
        .map(|site| &*site.text)
        .collect();
    assert_eq!(
        imports,
        vec!["std::fmt", "std::io::Write"],
        "one import site per leaf"
    );
}

/// A doc comment on a `use` item is string literal text, as it is on every
/// other item.
#[test]
fn use_item_doc_comment_is_a_string_literal_like_any_item_doc() {
    let ir = parse_and_extract("/// formatting\nuse std::fmt;\n/// entry\nfn run() {}\n");
    let literals: Vec<(&str, usize)> = ir
        .string_literals
        .iter()
        .map(|fact| (&*fact.value, fact.span.line))
        .collect();
    assert_eq!(
        literals,
        vec![(" formatting", 1), (" entry", 3)],
        "the use item's doc text is recorded as the fn's is"
    );
}

// ── clone-in-loop and what a loop evaluates once ───────────────────────

/// A `for` loop evaluates its iterator expression once, before the first
/// iteration, so a clone there does not allocate per iteration.
#[test]
fn clone_in_for_iterator_is_not_clone_in_loop() {
    let source = r#"fn each(names: Vec<String>) {
    for name in names.clone() {
        drop(name);
    }
}
"#;
    assert_eq!(
        finding_lines(source, &checking_clone_in_loop(), is_clone_in_loop),
        Vec::<usize>::new(),
        "the iterator clone runs once"
    );
}

/// The body of a loop whose iterator is cloned is still inside the loop, so a
/// clone of the pattern binding there is a clone in a loop.
#[test]
fn clone_in_for_body_is_clone_in_loop_after_a_cloned_iterator() {
    let source = r#"fn each(names: Vec<String>) {
    for name in names.clone() {
        let copy = name.clone();
        drop(copy);
    }
}
"#;
    assert_eq!(
        finding_lines(source, &checking_clone_in_loop(), is_clone_in_loop),
        vec![3],
        "only the body clone runs per iteration"
    );
}

/// An inner `for` evaluates its iterator once per outer iteration, so a clone
/// there is still a clone in a loop.
#[test]
fn clone_in_inner_for_iterator_is_clone_in_loop() {
    let source = r#"fn each(names: Vec<String>) {
    for _ in 0..2 {
        for name in names.clone() {
            drop(name);
        }
    }
}
"#;
    assert_eq!(
        finding_lines(source, &checking_clone_in_loop(), is_clone_in_loop),
        vec![3],
        "the inner iterator clone runs once per outer iteration"
    );
}

/// A `while` condition is evaluated on every iteration, so a clone there is a
/// clone in a loop.
#[test]
fn clone_in_while_condition_is_clone_in_loop() {
    let source = r#"fn spin(names: Vec<String>) {
    while names.clone().is_empty() {
        break;
    }
}
"#;
    assert_eq!(
        finding_lines(source, &checking_clone_in_loop(), is_clone_in_loop),
        vec![2],
        "the condition clone runs on every iteration"
    );
}

// ── refcounted bindings inside a nested `fn` ───────────────────────────

/// A refcounted loop binding stays refcounted when its function is nested in
/// another function, so its clone is a refcount bump and not clone-in-loop.
#[test]
fn nested_fn_refcounted_binding_clone_is_not_clone_in_loop() {
    let nested = r#"use std::sync::Arc;

fn outer() {
    fn inner(handles: Vec<Arc<str>>) {
        for handle in &handles {
            let copy = handle.clone();
            drop(copy);
        }
    }
}
"#;
    assert_eq!(
        finding_lines(nested, &checking_clone_in_loop(), is_clone_in_loop),
        Vec::<usize>::new(),
        "the nested fn's Arc element clone is a refcount bump"
    );
}

/// A nested fn's refcounted bindings do not make the enclosing fn's binding of
/// the same name refcounted: the outer `String` clone is still a deep copy.
#[test]
fn nested_fn_refcounted_binding_does_not_mark_the_outer_binding() {
    let source = r#"use std::sync::Arc;

fn outer(handles: Vec<String>) {
    fn inner(handles: Vec<Arc<str>>) {
        for handle in &handles {
            drop(handle.clone());
        }
    }
    for handle in &handles {
        drop(handle.clone());
    }
}
"#;
    assert_eq!(
        finding_lines(source, &checking_clone_in_loop(), is_clone_in_loop),
        vec![10],
        "the outer String element clone is a deep copy in a loop"
    );
}

/// The same function at item level reports nothing, which fixes the nested
/// case's expectation to the unnested result.
#[test]
fn item_level_refcounted_binding_clone_is_not_clone_in_loop() {
    let unnested = r#"use std::sync::Arc;

fn inner(handles: Vec<Arc<str>>) {
    for handle in &handles {
        let copy = handle.clone();
        drop(copy);
    }
}
"#;
    assert_eq!(
        finding_lines(unnested, &checking_clone_in_loop(), is_clone_in_loop),
        Vec::<usize>::new(),
        "the item-level fn's Arc element clone is a refcount bump"
    );
}
