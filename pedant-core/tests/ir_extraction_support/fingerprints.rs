//! Structural fingerprints: identical bodies hash alike, different shapes do not.
//!
//! A submodule of `tests/ir_extraction.rs`, reached through a `#[path]`
//! attribute and not a test root of its own: this directory carries no
//! `main.rs`, so cargo declares no test executable for it.

use pedant_core::ir::extract::compute_fingerprints;

use super::parse_and_extract;

// ── Step 4/5: Structural fingerprints ───────────────────────────────
// 5.T1: These tests serve as the regression guard for compute_fingerprints
// after rebucketing removal. All outputs must remain identical.

// 4.T1: Identical function bodies produce matching hashes
#[test]
fn test_identical_functions_same_hashes() {
    let source = r#"
        fn alpha(x: i32) -> i32 {
            let a = vec![1, 2, 3];
            if x > 0 {
                a.len() as i32
            } else {
                0
            }
        }

        fn beta(y: i32) -> i32 {
            let b = vec![1, 2, 3];
            if y > 0 {
                b.len() as i32
            } else {
                0
            }
        }
    "#;
    let ir = parse_and_extract(source);
    let fingerprints = compute_fingerprints(&ir);

    assert_eq!(fingerprints.len(), 2);
    let alpha = fingerprints.iter().find(|f| &*f.name == "alpha").unwrap();
    let beta = fingerprints.iter().find(|f| &*f.name == "beta").unwrap();

    assert_eq!(alpha.skeleton_hash, beta.skeleton_hash);
    assert_eq!(alpha.exact_hash, beta.exact_hash);
}

// 4.T2: Same structure, different method names → same skeleton, different exact
#[test]
fn test_parametric_functions_same_skeleton_different_exact() {
    let source = r#"
        struct Ui;
        impl Ui {
            fn panels(&self) -> Vec<i32> { vec![] }
            fn overlays(&self) -> Vec<i32> { vec![] }
        }

        fn render_panels(ui: &Ui) -> usize {
            let items = ui.panels();
            if items.is_empty() {
                return 0;
            }
            items.len()
        }

        fn render_overlays(ui: &Ui) -> usize {
            let items = ui.overlays();
            if items.is_empty() {
                return 0;
            }
            items.len()
        }
    "#;
    let ir = parse_and_extract(source);
    let fingerprints = compute_fingerprints(&ir);

    let panels = fingerprints
        .iter()
        .find(|f| &*f.name == "render_panels")
        .unwrap();
    let overlays = fingerprints
        .iter()
        .find(|f| &*f.name == "render_overlays")
        .unwrap();

    assert_eq!(
        panels.skeleton_hash, overlays.skeleton_hash,
        "skeleton hashes should match for parametric duplicates"
    );
    assert_ne!(
        panels.exact_hash, overlays.exact_hash,
        "exact hashes should differ when method names differ"
    );
}

// 4.T3: Different control flow structure → different skeleton
#[test]
fn test_different_structure_different_skeleton() {
    let source = r#"
        fn with_branch(x: i32) -> i32 {
            if x > 0 {
                match x {
                    1 => 1,
                    _ => 2,
                }
            } else {
                0
            }
        }

        fn with_loop(x: i32) -> i32 {
            let mut sum = 0;
            for i in 0..x {
                sum += i;
            }
            sum
        }
    "#;
    let ir = parse_and_extract(source);
    let fingerprints = compute_fingerprints(&ir);

    let branch = fingerprints
        .iter()
        .find(|f| &*f.name == "with_branch")
        .unwrap();
    let loopy = fingerprints
        .iter()
        .find(|f| &*f.name == "with_loop")
        .unwrap();

    assert_ne!(
        branch.skeleton_hash, loopy.skeleton_hash,
        "different control flow should produce different skeleton hashes"
    );
}

// 4.T4: Trivial getter has low fact count
#[test]
fn test_trivial_functions_low_fact_count() {
    let source = r#"
        struct Config { value: i32 }

        impl Config {
            fn value(&self) -> i32 {
                self.value
            }
        }
    "#;
    let ir = parse_and_extract(source);
    let fingerprints = compute_fingerprints(&ir);

    let getter = fingerprints.iter().find(|f| &*f.name == "value").unwrap();
    assert!(
        getter.fact_count < 3,
        "trivial getter should have low fact_count, got {}",
        getter.fact_count
    );
}

/// Every kind of fact a fingerprint folds in, over three functions.
const EVERY_FACT: &str = r#"
use std::collections::BTreeMap;

pub struct Store { rows: BTreeMap<String, Vec<u8>> }

impl Store {
    pub fn load(&mut self, name: &str, limit: usize) -> Option<usize> {
        let key = name.trim().to_owned();
        let row = self.rows.get(&key)?;
        for byte in row.iter().take(limit) {
            if *byte == 0 {
                return None;
            } else if *byte > 9 {
                continue;
            }
        }
        while self.rows.len() > limit {
            self.rows.pop_first();
        }
        match row.len() {
            0 => None,
            count => Some(count),
        }
    }

    fn clear(&mut self) {
        loop {
            let last: Option<(String, Vec<u8>)> = self.rows.pop_last();
            if last.is_none() { break; }
        }
    }
}

fn nothing() {}
"#;

/// The hashes as they were before any other language had one. A stored
/// fingerprint stays valid only while these hold.
#[test]
fn rust_fingerprints_keep_their_values() {
    let ir = parse_and_extract(EVERY_FACT);
    let prints = compute_fingerprints(&ir);
    let actual: Vec<_> = prints
        .iter()
        .map(|print| {
            (
                &*print.name,
                print.fn_index,
                print.skeleton_hash,
                print.exact_hash,
                print.fact_count,
            )
        })
        .collect();
    let recorded = [
        ("load", 0, 1180603135943564016, 18175967730184230330, 23),
        ("clear", 1, 13108696532935253685, 7357497580632963163, 10),
        ("nothing", 2, 14697393393154090847, 5618888146721150879, 0),
    ];
    assert_eq!(actual, recorded);
}

/// Two functions of one shape, `a` and `b`, in each family other than Rust:
/// a loop over a parameter, a branch in it, a call in that, and an
/// assignment.
const FAMILIES: &[(&str, &str)] = &[
    #[cfg(feature = "script-checks")]
    (
        "a.ts",
        "function a(x) {\n  for (const y of x) { if (y) { g(y); } }\n  let z = 1;\n}\nfunction b(x) {\n  for (const y of x) { if (y) { g(y); } }\n  let z = 1;\n}\n",
    ),
    #[cfg(feature = "kotlin-checks")]
    (
        "A.kt",
        "fun a(x: List<Int>) {\n    for (y in x) { if (y > 0) { g(y) } }\n    val z = 1\n}\nfun b(x: List<Int>) {\n    for (y in x) { if (y > 0) { g(y) } }\n    val z = 1\n}\n",
    ),
    #[cfg(feature = "go-checks")]
    (
        "a.go",
        "package p\nfunc a(x []int) {\n\tfor _, y := range x { if y > 0 { g(y) } }\n\tz := 1\n\th(z)\n}\nfunc b(x []int) {\n\tfor _, y := range x { if y > 0 { g(y) } }\n\tz := 1\n\th(z)\n}\n",
    ),
    #[cfg(feature = "python-checks")]
    (
        "a.py",
        "def a(x):\n    for y in x:\n        if y:\n            g(y)\n    z = 1\ndef b(x):\n    for y in x:\n        if y:\n            g(y)\n    z = 1\n",
    ),
    #[cfg(feature = "bash-checks")]
    (
        "a.sh",
        "a() {\n  for y in \"$1\"; do\n    if [ \"$y\" ]; then g \"$y\"; fi\n  done\n  z=1\n}\nb() {\n  for y in \"$1\"; do\n    if [ \"$y\" ]; then g \"$y\"; fi\n  done\n  z=1\n}\n",
    ),
];

/// The fingerprint of each function the style pass reads at `path`.
#[cfg(any(
    feature = "bash-checks",
    feature = "go-checks",
    feature = "kotlin-checks",
    feature = "python-checks",
    feature = "script-checks"
))]
fn family_prints(path: &str, source: &str) -> Box<[pedant_core::ir::FnFingerprint]> {
    let config = pedant_core::check_config::CheckConfig::default();
    pedant_core::lint::analyze_source_style(path, source, &config)
        .unwrap_or_else(|| panic!("{path} has a style pass"))
        .unwrap_or_else(|error| panic!("{path}: {error}"))
        .fn_fingerprints
}

/// Two functions of one shape hash alike in each family, and a function in
/// one family never hashes like one in another.
#[test]
fn each_family_fingerprints_its_own_functions() {
    let mut skeletons = std::collections::BTreeMap::new();
    #[cfg(any(
        feature = "bash-checks",
        feature = "go-checks",
        feature = "kotlin-checks",
        feature = "python-checks",
        feature = "script-checks"
    ))]
    for (path, source) in FAMILIES {
        let prints = family_prints(path, source);
        let names: Vec<&str> = prints.iter().map(|print| &*print.name).collect();
        assert_eq!(names, ["a", "b"], "{path}");
        let (a, b) = (&prints[0], &prints[1]);
        assert_eq!(a.skeleton_hash, b.skeleton_hash, "{path}");
        assert_eq!(a.exact_hash, b.exact_hash, "{path}");
        assert!(a.fact_count >= 4, "{path}: {}", a.fact_count);
        let earlier = skeletons.insert(a.skeleton_hash, *path);
        assert_eq!(earlier, None, "{path} hashes like another family");
    }
    assert_eq!(skeletons.len(), FAMILIES.len());
}
