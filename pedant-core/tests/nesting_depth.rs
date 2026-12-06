#![cfg(feature = "checks")]
//! A closure is a value, not a control-flow nesting level. Combinator chains
//! like `.or_else(|| …).map(|pos| …)` are flat code, so they must not inflate
//! `max-depth`; genuine `if`/`match`/loop nesting still does, including nesting
//! that lives *inside* a closure body.

use pedant_core::check_config::CheckConfig;
use pedant_core::ir::{ControlFlowKind, extract};
use pedant_core::lint::analyze;
use pedant_core::violation::ViolationType;

fn parse_and_extract(source: &str) -> pedant_core::ir::FileIr {
    let syntax = syn::parse_file(source).expect("parse failed");
    extract("test.rs", &syntax)
}

fn config_max_depth(max_depth: usize) -> CheckConfig {
    CheckConfig {
        max_depth,
        ..CheckConfig::default()
    }
}

fn max_depth_count(source: &str, max_depth: usize) -> usize {
    analyze("test.rs", source, &config_max_depth(max_depth), None)
        .expect("analyze failed")
        .violations
        .iter()
        .filter(|v| v.violation_type == ViolationType::MaxDepth)
        .count()
}

/// A `match` arm holding a `.or_else(|| … .map(|pos| …))` combinator chain — two
/// stacked closures, no real nesting. At `max_depth = 2` this must be clean;
/// counting the closures would report a phantom depth-3 violation.
#[test]
fn combinator_closures_do_not_add_depth() {
    let source = r#"
        fn body(s: &str) -> &str {
            match s.strip_prefix('[') {
                Some(inner) => inner
                    .strip_suffix(']')
                    .or_else(|| inner.rfind("]:").map(|pos| &inner[..pos]))
                    .unwrap_or(inner),
                None => s,
            }
        }
    "#;
    assert_eq!(
        max_depth_count(source, 2),
        0,
        "a match plus a two-closure combinator chain is depth 1, not 3"
    );
}

/// Three nested `match` expressions are genuine nesting: depth 3 must still trip
/// `max-depth` at limit 2.
#[test]
fn real_match_nesting_still_trips_max_depth() {
    let source = r#"
        fn deep(a: bool, b: bool, c: bool) -> u8 {
            match a {
                true => match b {
                    true => match c { true => 1, false => 2 },
                    false => 3,
                },
                false => 4,
            }
        }
    "#;
    assert_eq!(
        max_depth_count(source, 2),
        1,
        "three nested matches is depth 3 and must exceed limit 2"
    );
}

/// A closure is transparent to depth, but control flow *inside* it is not: the
/// `if` in the closure body sits at depth 1 (the closure adds nothing), so the
/// fact carries depth 1 rather than 2.
#[test]
fn control_flow_inside_closure_counts_from_parent_depth() {
    let ir =
        parse_and_extract("fn f() { let g = |x: i32| { if x > 0 { let _ = x; } }; let _ = g; }");

    let closure = ir
        .control_flow
        .iter()
        .find(|cf| cf.kind == ControlFlowKind::Closure)
        .expect("closure fact present");
    assert_eq!(closure.depth, 0, "a closure does not add a nesting level");

    let inner_if = ir
        .control_flow
        .iter()
        .find(|cf| cf.kind == ControlFlowKind::If)
        .expect("if fact present");
    assert_eq!(
        inner_if.depth, 1,
        "the if inside the closure is depth 1, not 2 — the closure is transparent"
    );
}

fn violation_lines(source: &str, config: &CheckConfig, kind: &ViolationType) -> Vec<usize> {
    analyze("test.rs", source, config, None)
        .expect("analyze failed")
        .violations
        .iter()
        .filter(|v| &v.violation_type == kind)
        .map(|v| v.line)
        .collect()
}

/// An `else if` continues its chain at the level of the leading `if`. It is not
/// an `if` nested inside an `if`, so the default config reports no nested-if.
#[test]
fn else_if_link_is_not_a_nested_if() {
    let source = r#"fn pick(a: bool, b: bool) -> u8 {
    if a {
        1
    } else if b {
        2
    } else {
        3
    }
}
"#;
    assert_eq!(
        violation_lines(source, &CheckConfig::default(), &ViolationType::NestedIf),
        Vec::<usize>::new(),
        "an `else if` link is a branch of its chain, not a nested `if`"
    );
}

/// An `if` in the body of an `else if` is nested once. Only that inner `if`
/// reports nested-if, not the link that holds it.
#[test]
fn if_inside_else_if_body_is_the_only_nested_if() {
    let source = r#"fn pick(a: bool, b: bool, c: bool) -> u8 {
    if a {
        1
    } else if b {
        if c {
            2
        } else {
            3
        }
    } else {
        4
    }
}
"#;
    assert_eq!(
        violation_lines(source, &CheckConfig::default(), &ViolationType::NestedIf),
        vec![5],
        "only the `if c` on line 5 nests inside an `if`"
    );
}

/// Every link of an `if`/`else if` chain sits at the depth of its leading `if`.
#[test]
fn else_if_links_share_the_depth_of_their_head() {
    let ir = parse_and_extract(
        "fn pick(n: u8) -> u8 { if n == 0 { 0 } else if n == 1 { 1 } else if n == 2 { 2 } else { 3 } }",
    );
    let depths: Vec<usize> = ir
        .control_flow
        .iter()
        .filter(|cf| cf.kind == ControlFlowKind::If)
        .map(|cf| cf.depth)
        .collect();
    assert_eq!(
        depths,
        vec![1, 1, 1],
        "the head and both `else if` links are one level deep"
    );
}

/// A long flat chain is an else-chain finding, not a depth finding. At the
/// default `max_depth = 3`, five links report no max-depth.
#[test]
fn long_else_if_chain_does_not_exceed_max_depth() {
    let source = r#"fn pick(n: u8) -> u8 {
    if n == 0 {
        0
    } else if n == 1 {
        1
    } else if n == 2 {
        2
    } else if n == 3 {
        3
    } else if n == 4 {
        4
    } else {
        5
    }
}
"#;
    assert_eq!(
        violation_lines(source, &CheckConfig::default(), &ViolationType::MaxDepth),
        Vec::<usize>::new(),
        "a flat chain of five links is depth 1"
    );
}

const FIVE_LINK_CHAIN: &str = r#"fn pick(n: u8) -> u8 {
    if n == 0 {
        0
    } else if n == 1 {
        1
    } else if n == 2 {
        2
    } else if n == 3 {
        3
    } else {
        4
    }
}
"#;

/// A chain reports one else-chain finding, at its leading `if`, however many
/// links it has.
#[test]
fn else_chain_reports_once_at_the_head_of_the_chain() {
    assert_eq!(
        violation_lines(
            FIVE_LINK_CHAIN,
            &CheckConfig::default(),
            &ViolationType::ElseChain
        ),
        vec![2],
        "one finding for the chain, at the leading `if`"
    );
}

/// `forbid_else` reports every `else` token of a chain, the `else if` links
/// and the final `else`.
#[test]
fn forbid_else_reports_every_else_token_of_a_chain() {
    let config = CheckConfig {
        forbid_else: true,
        ..CheckConfig::default()
    };
    assert_eq!(
        violation_lines(FIVE_LINK_CHAIN, &config, &ViolationType::ForbiddenElse),
        vec![4, 6, 8, 10],
        "each of the four `else` tokens reports"
    );
}

/// A chain inside an `if` body is a chain of its own: it reports one
/// else-chain finding at its leading `if`. Each of its links sits in the outer
/// `if` body as the leading `if` does, so each is a nested-if there.
#[test]
fn chain_inside_an_if_body_reports_its_own_else_chain() {
    let source = r#"fn pick(a: bool, n: u8) -> u8 {
    if a {
        if n == 0 {
            0
        } else if n == 1 {
            1
        } else if n == 2 {
            2
        } else {
            3
        }
    } else {
        4
    }
}
"#;
    let config = CheckConfig::default();
    assert_eq!(
        violation_lines(source, &config, &ViolationType::ElseChain),
        vec![3],
        "the inner chain has four branches and reports at its own head"
    );
    assert_eq!(
        violation_lines(source, &config, &ViolationType::NestedIf),
        vec![3, 5, 7],
        "every link of the inner chain sits inside the outer `if` body"
    );
}

/// A chain inside a match arm takes the arm's context at every link: each link
/// is an if-in-match, and none is a nested-if.
#[test]
fn chain_inside_a_match_arm_takes_the_arm_context_at_every_link() {
    let source = r#"fn pick(m: Option<u8>) -> u8 {
    match m {
        Some(n) => {
            if n == 0 {
                0
            } else if n == 1 {
                1
            } else {
                2
            }
        }
        None => 3,
    }
}
"#;
    let config = CheckConfig::default();
    assert_eq!(
        violation_lines(source, &config, &ViolationType::IfInMatch),
        vec![4, 6],
        "both links sit in the match arm"
    );
    assert_eq!(
        violation_lines(source, &config, &ViolationType::NestedIf),
        Vec::<usize>::new(),
        "the `else if` link is not nested in the leading `if`"
    );
}

/// Control flow in a link's condition and body is one level below the chain.
#[test]
fn link_body_nests_one_level_below_the_chain() {
    let ir = parse_and_extract(
        "fn pick(a: bool, b: bool) -> u8 { if a { 0 } else if b { match a { _ => 1 } } else { 2 } }",
    );
    let depths: Vec<(ControlFlowKind, usize)> = ir
        .control_flow
        .iter()
        .map(|cf| (cf.kind, cf.depth))
        .collect();
    assert_eq!(
        depths,
        vec![
            (ControlFlowKind::If, 1),
            (ControlFlowKind::If, 1),
            (ControlFlowKind::Match, 2)
        ],
        "the match inside the `else if` body is one level deeper than the chain"
    );
}
