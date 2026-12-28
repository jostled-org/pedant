//! Incoming uncertainty belongs to the selected function, including when
//! the caller's edge was filtered out or no generated spelling survived.
use super::fixture::{handle, whole_page};
use super::selection::kinds;
use crate::index::fixture::Repository;
use crate::index::harness::indexed;
use pedant_snippet::{
    CodeIntelligenceIndexer, CodeIntelligenceLimits, CodeIntelligenceState, EdgeCertainty,
    EdgeKind, GraphCertainty, RelationDirection, RelationNeighborhood, RelationQuery,
    StructureCoverage,
};

const KERNELS: &str = "src/kernels.rs";
const DECLARATIONS: &str = r#"
#[cube(launch)] pub fn add_one() {}
#[vendor::inline] pub fn hidden() {}
#[inline] #[must_use] #[cfg_attr(test, inline)] pub fn plain() {}
pub fn body() { unknown!(); }
"#;

fn repository() -> Repository {
    Repository::of(&[
        (
            "Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\nedition='2024'\n",
        ),
        (KERNELS, DECLARATIONS),
        (
            "src/lib.rs",
            "mod kernels; fn run() { kernels::add_one::AddOne::new(); kernels::add_one::launch(); kernels::plain(); }",
        ),
    ])
}

fn callers(state: &CodeIntelligenceState, name: &str) -> RelationQuery {
    RelationQuery {
        structure: handle(state, KERNELS, name),
        project: None,
        direction: RelationDirection::Incoming,
        edges: kinds(&[EdgeKind::Call]),
        max_depth: 1,
    }
}

fn answer(state: &CodeIntelligenceState, query: &RelationQuery) -> RelationNeighborhood {
    let [row] = state
        .query_relations(query, &whole_page())
        .expect("query")
        .into_result()
        .into_vec()
        .try_into()
        .expect("one instance");
    row
}

fn assert_warning(row: &RelationNeighborhood) {
    assert_eq!(row.coverage(), StructureCoverage::Possible);
    let json = serde_json::to_value(row).expect("wire answer");
    assert_eq!(
        json["incoming_gaps"],
        serde_json::json!(["macro_expansion"])
    );
}

#[test]
fn attribute_macro_warning_survives_filtering_and_absent_callers() {
    let repo = repository();
    let state = indexed(&repo);
    let mut query = callers(&state, "add_one");
    let row = answer(&state, &query);
    assert_eq!(row.edges().len(), 2);
    let graph = state
        .index()
        .project(row.project())
        .expect("project")
        .graph();
    for edge in row.edges() {
        assert_eq!(edge.certainty(), GraphCertainty::Possible);
        assert_eq!(graph.node(edge.source()).expect("caller").name(), "run");
        assert_eq!(edge.target(), row.seed());
    }
    assert_warning(&row);
    query.edges.certainties = Box::from([EdgeCertainty::Resolved]);
    let filtered = answer(&state, &query);
    assert!(filtered.edges().is_empty());
    assert_warning(&filtered);
    assert_warning(&answer(&state, &callers(&state, "hidden")));
    query.direction = RelationDirection::Outgoing;
    assert_eq!(
        answer(&state, &query).coverage(),
        StructureCoverage::Resolved
    );
    query.direction = RelationDirection::Both;
    query.edges = kinds(&[EdgeKind::Reference]);
    assert_eq!(
        answer(&state, &query).coverage(),
        StructureCoverage::Resolved
    );
    for name in ["plain", "body"] {
        let control = answer(&state, &callers(&state, name));
        assert_eq!(control.coverage(), StructureCoverage::Resolved);
        assert!(
            serde_json::to_value(control)
                .expect("control")
                .get("incoming_gaps")
                .is_none()
        );
    }
}

#[test]
fn editing_only_an_attribute_invalidates_possible_edges_in_unchanged_callers() {
    let repo = repository();
    let mut indexer = CodeIntelligenceIndexer::new(CodeIntelligenceLimits::default());
    let before = indexer.index(repo.root(), &[]).expect("before");
    let query = callers(&before, "add_one");
    assert_warning(&answer(&before, &query));
    repo.write(
        KERNELS,
        &DECLARATIONS.replace("#[cube(launch)]", "#[inline]"),
    );
    let after = indexer.index(repo.root(), &[]).expect("after");
    assert!(after.query_relations(&query, &whole_page()).is_err());
    let control = answer(&after, &callers(&after, "add_one"));
    assert_eq!(control.coverage(), StructureCoverage::Resolved);
    assert!(control.edges().is_empty());
    let fresh = indexed(&repo);
    assert_eq!(
        serde_json::to_value(control).expect("cached"),
        serde_json::to_value(answer(&fresh, &callers(&fresh, "add_one"))).expect("fresh")
    );
}
