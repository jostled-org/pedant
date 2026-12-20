//! What a short Go source states at the edge of one fact: a name that is bound
//! and not read, a field that belongs to no named type, and a specification
//! whose group never closes.
//!
//! A submodule of `tests/enclosing_unit.rs`, reached through a `#[path]`
//! attribute.

use pedant_syntax::go::GoFactLimits;

use crate::go_fact_source::facts;
use crate::go_facts::text_of;

/// The names a short declaration binds are no references. An assignment spells
/// the same list, and each name in it is a value written.
#[test]
fn an_assigned_name_is_a_reference_and_a_bound_one_is_not() {
    let source = "package p\n\nfunc run() {\n\tone, two := 1, 2\n\tone, two = 3, 4\n}\n";
    let stated = facts(source, GoFactLimits::UNBOUNDED).expect("the source states facts");
    let bound: Vec<&str> = stated.bindings().iter().map(|bound| bound.name()).collect();
    assert_eq!(bound, ["one", "two"]);
    let read: Vec<(&str, usize)> = stated
        .references()
        .iter()
        .map(|reference| (reference.name(), reference.span().start_line()))
        .collect();
    assert_eq!(read, [("one", 4), ("two", 4)]);
}

/// A struct written anywhere but as the type's own body belongs to no named
/// type, so its fields are no members of the type around it.
#[test]
fn the_fields_of_an_unnamed_struct_are_not_declared() {
    let source = "package p\n\ntype Outer[T struct{ Inner int }] struct {\n\tHeld T\n}\n";
    let stated = facts(source, GoFactLimits::UNBOUNDED).expect("the source states facts");
    assert!(!stated.has_errors());
    let names: Vec<&str> = stated
        .declarations()
        .iter()
        .map(|declared| declared.name())
        .collect();
    assert_eq!(names, ["Outer", "Held"]);
}

/// A group that was never closed still holds its specification, so the
/// specification keeps its own extent.
#[test]
fn a_spec_in_an_unclosed_group_keeps_its_own_extent() {
    let source = "package p\n\ntype (\n\tA int";
    let stated = facts(source, GoFactLimits::UNBOUNDED).expect("the source states facts");
    assert!(stated.has_errors());
    let spans: Vec<&str> = stated
        .declarations()
        .iter()
        .map(|declared| text_of(source, declared.span()))
        .collect();
    assert_eq!(spans, ["A int"]);
}
