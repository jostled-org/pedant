//! The closed `pedant-snippet` feature table, written down.
//!
//! The features are the whole selection surface of the code-intelligence
//! product: which languages a build parses, which graph producers it links, and
//! — by what they never name — which parts of the linter it cannot reach. A
//! table read out of the manifest would agree with whatever the manifest says,
//! so it could not reject an eleventh feature, a language that quietly became
//! unconditional, or a forwarding entry that reached the judgment surface.

/// One `pedant-snippet` feature and the exact set it selects.
pub(crate) struct FeatureRow {
    /// The feature name a consumer selects.
    pub(crate) feature: &'static str,
    /// Everything it turns on, in manifest order.
    pub(crate) selects: &'static [&'static str],
}

/// The complete `[features]` table, closed.
///
/// `default` is the installed binary's selection: all seven supported languages
/// and both graph producers. Every other row is one language or one graph
/// producer, so a library consumer names the profile it wants.
pub(crate) const FEATURE_ROWS: &[FeatureRow] = &[
    FeatureRow {
        feature: "default",
        selects: &[
            "lang-rust",
            "lang-go",
            "lang-javascript",
            "lang-typescript",
            "lang-python",
            "lang-bash",
            "lang-kotlin",
            "lang-cpp",
            "lang-cuda",
            "lang-hip",
            "lang-java",
            "lang-csharp",
            "graph-rust",
            "graph-go",
            "graph-ecmascript",
            "graph-python",
            "graph-cpp",
            "graph-cuda",
            "graph-hip",
            "graph-java",
            "graph-kotlin",
            "graph-csharp",
            "graph-bash",
        ],
    },
    FeatureRow {
        feature: "lang-rust",
        selects: &["pedant-syntax/rust"],
    },
    FeatureRow {
        feature: "lang-go",
        selects: &["pedant-syntax/ts-go"],
    },
    FeatureRow {
        feature: "lang-javascript",
        selects: &["pedant-syntax/ts-javascript"],
    },
    FeatureRow {
        feature: "lang-typescript",
        selects: &["pedant-syntax/ts-typescript"],
    },
    FeatureRow {
        feature: "lang-python",
        selects: &["pedant-syntax/ts-python"],
    },
    FeatureRow {
        feature: "lang-bash",
        selects: &["pedant-syntax/ts-bash"],
    },
    FeatureRow {
        feature: "lang-kotlin",
        selects: &["pedant-syntax/ts-kotlin"],
    },
    FeatureRow {
        feature: "_graph",
        selects: &["dep:pedant-core", "dep:pedant-graph"],
    },
    FeatureRow {
        feature: "lang-cpp",
        selects: &["pedant-syntax/ts-cpp"],
    },
    FeatureRow {
        feature: "lang-cuda",
        selects: &["pedant-syntax/ts-cuda"],
    },
    FeatureRow {
        feature: "lang-hip",
        selects: &["pedant-syntax/ts-hip"],
    },
    FeatureRow {
        feature: "lang-java",
        selects: &["pedant-syntax/ts-java"],
    },
    FeatureRow {
        feature: "lang-csharp",
        selects: &["pedant-syntax/ts-csharp"],
    },
    FeatureRow {
        feature: "graph-cpp",
        selects: &["lang-cpp", "_local", "_producer"],
    },
    FeatureRow {
        feature: "graph-python",
        selects: &["lang-python", "_local", "_producer"],
    },
    FeatureRow {
        feature: "graph-java",
        selects: &["lang-java", "_local", "_producer"],
    },
    FeatureRow {
        feature: "graph-kotlin",
        selects: &["lang-kotlin", "_local", "_producer"],
    },
    FeatureRow {
        feature: "graph-csharp",
        selects: &["lang-csharp", "_local", "_producer"],
    },
    FeatureRow {
        feature: "graph-bash",
        selects: &["lang-bash", "_local", "_producer"],
    },
    FeatureRow {
        feature: "_producer",
        selects: &["_graph"],
    },
    FeatureRow {
        feature: "_direct",
        selects: &["_graph"],
    },
    FeatureRow {
        feature: "_local",
        selects: &["_direct", "pedant-graph/local"],
    },
    FeatureRow {
        feature: "graph-rust",
        selects: &["lang-rust", "_producer"],
    },
    FeatureRow {
        feature: "graph-go",
        selects: &["lang-go", "_producer", "_direct", "pedant-graph/go"],
    },
    FeatureRow {
        feature: "graph-ecmascript",
        selects: &["lang-typescript", "lang-javascript", "_local", "_producer"],
    },
    FeatureRow {
        feature: "graph-cuda",
        selects: &["lang-cuda", "graph-cpp"],
    },
    FeatureRow {
        feature: "graph-hip",
        selects: &["lang-hip", "graph-cpp"],
    },
    FeatureRow {
        feature: "test-support",
        selects: &[],
    },
];

/// The seven language features, in the order the closed language table states
/// them.
pub(crate) const LANGUAGE_FEATURES: &[&str] = &[
    "lang-rust",
    "lang-go",
    "lang-javascript",
    "lang-typescript",
    "lang-python",
    "lang-bash",
    "lang-kotlin",
    "lang-cpp",
    "lang-cuda",
    "lang-hip",
    "lang-java",
    "lang-csharp",
];

/// The two graph-producer features.
pub(crate) const GRAPH_FEATURES: &[&str] = &[
    "graph-rust",
    "graph-go",
    "graph-ecmascript",
    "graph-python",
    "graph-cpp",
    "graph-cuda",
    "graph-hip",
    "graph-java",
    "graph-kotlin",
    "graph-csharp",
    "graph-bash",
];

/// Feature names no `pedant-snippet` row may select, at any depth of spelling.
///
/// The judgment surface, the semantic tier, rust-analyzer, the proof-only
/// resolution probe, and ECMAScript resolution are all reachable through a
/// single mistyped forwarding entry, and every one of them would link a
/// toolchain or a policy engine into a navigation binary.
pub(crate) const FORBIDDEN_FEATURE_FRAGMENTS: &[&str] = &[
    "checks",
    "semantic",
    "ra_ap",
    "line-index",
    "resolution-test-support",
];
