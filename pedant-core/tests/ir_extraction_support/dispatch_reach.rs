//! Dynamic dispatch and default-hasher checks reach every type a signature,
//! field, or body writes, nested ones included, and report each written form
//! once.
//!
//! A submodule of `tests/ir_extraction.rs`, reached through a `#[path]`
//! attribute and not a test root of its own: this directory carries no
//! `main.rs`, so cargo declares no test executable for it.

use pedant_core::check_config::CheckConfig;
use pedant_core::lint::analyze;

use super::permissive_config;

fn checking_dispatch() -> CheckConfig {
    CheckConfig {
        check_dyn_return: true,
        check_dyn_param: true,
        check_dyn_field: true,
        check_vec_box_dyn: true,
        check_default_hasher: true,
        ..permissive_config()
    }
}

fn dispatch_findings(source: &str) -> Vec<(usize, String)> {
    analyze("test.rs", source, &checking_dispatch(), None)
        .expect("source should parse")
        .violations
        .iter()
        .map(|violation| (violation.line, violation.violation_type.to_string()))
        .collect()
}

/// A trait object nested in a return type is dynamic dispatch in that return
/// type, reported once at the pointer that holds it.
#[test]
fn dyn_return_reports_a_nested_trait_object_once() {
    let source = r#"fn load() -> Result<(), Box<dyn std::error::Error>> {
    Ok(())
}
"#;
    assert_eq!(
        dispatch_findings(source),
        vec![(1, "dyn-return".to_string())],
        "one finding for the one boxed trait object"
    );
}

/// A reference to a trait object and a boxed one each report once: the bare
/// `dyn` inside the pointer is the same dispatch.
#[test]
fn dyn_param_reports_each_pointer_once() {
    let source = r#"trait Handler {}

fn take(first: &dyn Handler, second: Option<Box<dyn Handler>>) {}
"#;
    assert_eq!(
        dispatch_findings(source),
        vec![(3, "dyn-param".to_string()), (3, "dyn-param".to_string())],
        "one finding per written pointer"
    );
}

/// A field holding a callable trait object whose argument is another boxed
/// trait object writes two dispatches, and each reports once.
#[test]
fn dyn_field_reports_each_written_trait_object() {
    let source = r#"trait Sink {}

struct Hook {
    run: Box<dyn Fn(Box<dyn Sink>)>,
}
"#;
    assert_eq!(
        dispatch_findings(source),
        vec![(4, "dyn-field".to_string()), (4, "dyn-field".to_string())],
        "the outer Fn object and the Sink object"
    );
}

/// `Vec<Box<dyn T>>` is a vec-box-dyn finding at the `Vec` and a dispatch
/// finding at the `Box` it holds: two written types, one finding each.
#[test]
fn vec_box_dyn_parameter_reports_the_vec_and_the_box() {
    let source = r#"trait Plugin {}

fn load(plugins: Vec<Box<dyn Plugin>>) {}
"#;
    assert_eq!(
        dispatch_findings(source),
        vec![(3, "vec-box-dyn".to_string()), (3, "dyn-param".to_string())],
        "the Vec and the Box it holds"
    );
}

/// A default-hasher map nested in a field or parameter type reports once.
#[test]
fn default_hasher_reports_a_nested_map_once() {
    let source = r#"use std::collections::HashMap;

struct Index {
    entries: Option<HashMap<u64, String>>,
}

fn take(index: Vec<HashMap<u64, String>>) {}
"#;
    assert_eq!(
        dispatch_findings(source),
        vec![
            (4, "default-hasher".to_string()),
            (7, "default-hasher".to_string())
        ],
        "one finding per nested map"
    );
}

/// Every spelling of the standard default hasher reports, whether the map
/// leaves it out or writes it, under any path that names it.
#[test]
fn default_hasher_reports_every_spelling_of_the_std_random_state() {
    let source = r#"use std::collections::hash_map::{self, RandomState};
use std::collections::{HashMap, HashSet};

struct Maps {
    bare: HashMap<u64, u8, RandomState>,
    full: HashMap<u64, u8, std::collections::hash_map::RandomState>,
    hash: HashSet<u64, std::hash::RandomState>,
    rooted: HashSet<u64, ::std::hash::RandomState>,
    module: HashMap<u64, u8, hash_map::RandomState>,
    omitted: HashSet<u64>,
}
"#;
    assert_eq!(
        dispatch_findings(source),
        (5..=10)
            .map(|line| (line, "default-hasher".to_string()))
            .collect::<Vec<_>>(),
        "one finding per map whose hasher is the std RandomState"
    );
}

/// A map that names any other hasher, including another crate's type that
/// shares the name `RandomState`, reports nothing.
#[test]
fn default_hasher_ignores_a_custom_hasher() {
    let source = r#"use std::collections::{HashMap, HashSet};
use std::hash::BuildHasherDefault;

struct Maps {
    foreign: HashMap<u64, u8, ahash::RandomState>,
    defaulted: HashMap<u64, u8, BuildHasherDefault<Fnv>>,
    custom: HashSet<u64, FastState>,
    nested: HashSet<u64, std::hash::RandomState::Inner>,
}
"#;
    assert_eq!(dispatch_findings(source), Vec::new(), "no default hasher");
}

/// A generic bound that names a trait object is not a parameter type, so no
/// dispatch check reports it.
#[test]
fn trait_object_in_a_generic_bound_is_not_dyn_param() {
    let source = r#"fn take<E: Into<Box<dyn std::error::Error>>>(error: E) {}
"#;
    assert_eq!(
        dispatch_findings(source),
        Vec::<(usize, String)>::new(),
        "the bound is not a parameter type"
    );
}
