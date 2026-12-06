//! Taint propagation and reachability from public entry points.

use pedant_core::AnalyzeError;
use pedant_core::check_config::{CheckConfig, GateConfig};
use pedant_core::gate::{GateInputSummary, evaluate_gate_rules};
use pedant_core::lint::analyze;
use pedant_types::Capability;

use crate::fixtures::{
    dataflow_file_analysis, dataflow_lib_path, dataflow_line, dataflow_source,
    dataflow_workspace_root, line_of,
};

// --- Step 3 (DataFlow): Taint propagation ---

/// 3.T1: trace_taints detects env var flowing to network sink.
#[test]
fn test_trace_taints_env_to_network() {
    let root = dataflow_workspace_root();
    let ctx =
        crate::fixtures::load_semantic_context(&root).expect("dataflow workspace should load");
    let file = dataflow_lib_path();

    let analysis = ctx
        .analyze_file(&file)
        .expect("should produce file analysis");
    let summary = analysis.function("leak_env").expect("should find leak_env");
    let taints = summary.taint_flows();

    assert_eq!(
        taints.len(),
        1,
        "should find one taint flow in leak_env, got: {taints:?}"
    );
    assert_eq!(
        taints[0].source_capability,
        Some(pedant_types::Capability::EnvAccess)
    );
    assert_eq!(
        taints[0].sink_capability,
        Some(pedant_types::Capability::Network)
    );
}

/// 3.T2: trace_taints returns empty for safe env usage (no flow to sink).
#[test]
fn test_trace_taints_no_flow() {
    let root = dataflow_workspace_root();
    let ctx =
        crate::fixtures::load_semantic_context(&root).expect("dataflow workspace should load");
    let file = dataflow_lib_path();

    let analysis = ctx
        .analyze_file(&file)
        .expect("should produce file analysis");
    let summary = analysis.function("safe_env").expect("should find safe_env");
    let taints = summary.taint_flows();

    assert!(
        taints.is_empty(),
        "safe_env should have no taint flows, got: {taints:?}"
    );
}

// --- Step 4: Reachability from public entry points ---

/// 4.T1: Public function is reachable.
#[test]
fn test_is_reachable_public_fn() {
    let root = dataflow_workspace_root();
    let ctx =
        crate::fixtures::load_semantic_context(&root).expect("dataflow workspace should load");
    let file = dataflow_lib_path();

    let analysis = ctx
        .analyze_file(&file)
        .expect("should produce file analysis");

    // reachable_network() is pub and uses TcpStream.
    assert!(
        analysis.is_line_reachable(dataflow_line("pub fn reachable_network() {")),
        "pub fn reachable_network should be reachable"
    );
}

/// 4.T2: Private function never called is unreachable.
#[test]
fn test_is_reachable_dead_code() {
    let root = dataflow_workspace_root();
    let ctx =
        crate::fixtures::load_semantic_context(&root).expect("dataflow workspace should load");
    let file = dataflow_lib_path();

    let analysis = ctx
        .analyze_file(&file)
        .expect("should produce file analysis");

    // unreachable_private() is private and never called.
    assert!(
        !analysis.is_line_reachable(dataflow_line("fn unreachable_private() {")),
        "private fn unreachable_private should not be reachable"
    );
}

/// A private method is unreachable when nothing calls it, even when a public
/// method elsewhere in the file shares its name.
#[test]
fn test_is_reachable_private_method_sharing_public_name() {
    let analysis = dataflow_file_analysis();
    let line = line_of(&dataflow_source(), "let hidden_marker = 2;");

    assert!(
        !analysis.is_line_reachable(line),
        "HiddenImpl::shared_name (line {line}) is private and never called; \
         VisibleApi::shared_name being public must not make it reachable"
    );
}

// --- Network source to process execution ---

/// Data read from the network that reaches a process execution is a
/// `Network` → `ProcessExec` taint flow, and the gate denies it as
/// `network-to-exec`.
#[test]
fn test_network_read_reaching_exec_fires_network_to_exec() {
    let root = dataflow_workspace_root();
    let ctx =
        crate::fixtures::load_semantic_context(&root).expect("dataflow workspace should load");
    let file_path = dataflow_lib_path();
    let source = dataflow_source();

    let result = analyze(&file_path, &source, &CheckConfig::default(), Some(&ctx))
        .expect("the dataflow fixture should analyze");
    let summary =
        GateInputSummary::from_analysis(&result.capabilities.profile.findings, &result.data_flows);
    let verdicts = evaluate_gate_rules(&summary, &GateConfig::default());

    let taint_flows: Vec<_> = result
        .data_flows
        .iter()
        .filter(|f| f.source_capability.is_some())
        .map(|f| (f.source_capability, f.sink_capability))
        .collect();
    assert!(
        result.data_flows.iter().any(|f| {
            f.source_capability == Some(Capability::Network)
                && f.sink_capability == Some(Capability::ProcessExec)
        }),
        "exec_from_network passes network-read data to Command::new; expected a \
         Network -> ProcessExec flow, got taint flows: {taint_flows:?}"
    );
    assert!(
        verdicts.iter().any(|v| v.rule == "network-to-exec"),
        "the network-to-exec rule should fire, got: {:?}",
        verdicts.iter().map(|v| &v.rule).collect::<Vec<_>>()
    );
}

/// A call that resolves only to a trait's declaration reaches the file's
/// implementation of it: private `<Quiet as Greeter>::greet` is reachable
/// through public `greet_any`.
#[test]
fn test_is_reachable_through_trait_dispatch() {
    let analysis = dataflow_file_analysis();
    let line = line_of(&dataflow_source(), "let quiet_marker = 3;");

    assert!(
        analysis.is_line_reachable(line),
        "`<Quiet as Greeter>::greet` (line {line}) is called through `Greeter::greet`"
    );
}

/// Two `#[cfg]` alternatives at one path are two definitions: the call
/// reaches the one the target compiles and leaves the other unreachable.
#[test]
fn test_is_reachable_tells_cfg_alternatives_apart() {
    let analysis = dataflow_file_analysis();
    let source = dataflow_source();
    let unix = line_of(&source, "\"unix\"");
    let other = line_of(&source, "\"other\"");
    let (active, inactive) = match cfg!(unix) {
        true => (unix, other),
        false => (other, unix),
    };

    assert!(
        analysis.is_line_reachable(active),
        "the compiled `platform_label` (line {active}) is called by `greet_quietly`"
    );
    assert!(
        !analysis.is_line_reachable(inactive),
        "the `platform_label` the target does not compile (line {inactive}) is \
         never called"
    );
}

/// A stream bound from a network call is network state, not data read from
/// the network: using it raises no taint flow.
#[test]
fn test_stream_is_not_a_source_of_its_own_flows() {
    let analysis = dataflow_file_analysis();
    let summary = analysis
        .function("configure_stream")
        .expect("should find configure_stream");

    assert!(
        summary.taint_flows().is_empty(),
        "configure_stream only configures its own stream, got: {:?}",
        summary.taint_flows()
    );
}

/// A data flow's columns count characters, as every other IR column does:
/// non-ASCII text before a site on its line does not move it.
#[test]
fn test_data_flow_columns_count_characters() {
    let root = dataflow_workspace_root();
    let ctx =
        crate::fixtures::load_semantic_context(&root).expect("dataflow workspace should load");
    let source = dataflow_source();
    let source_line = line_of(&source, "/* ü */");
    let sink_line = line_of(&source, "/* é */");

    let result = analyze(
        &dataflow_lib_path(),
        &source,
        &CheckConfig::default(),
        Some(&ctx),
    )
    .expect("the dataflow fixture should analyze");
    let flow = result
        .data_flows
        .iter()
        .find(|f| f.source_span.line == source_line && f.sink_span.line == sink_line)
        .expect("leak_env_after_accent should report its env-to-network flow");

    assert_eq!(
        (flow.source_span.column, flow.sink_span.column),
        (
            char_column(&source, source_line, "std::env::var"),
            char_column(&source, sink_line, "TcpStream::connect"),
        ),
        "each span should count the characters before its site"
    );
}

/// A workspace that loaded another text of the file than the one analyzed
/// is stale: `analyze` refuses with a typed error naming the file, rather than
/// report the old text's flows, or fewer of them, against the new one.
#[test]
fn test_analyze_refuses_a_workspace_holding_another_text() {
    let root = dataflow_workspace_root();
    let ctx =
        crate::fixtures::load_semantic_context(&root).expect("dataflow workspace should load");
    let file_path = dataflow_lib_path();
    let edited = format!(
        "// edited after the workspace loaded\n{}",
        dataflow_source()
    );

    let syntactic = analyze(&file_path, &edited, &CheckConfig::default(), None);
    assert!(
        syntactic.is_ok(),
        "the edited text parses, so only the stale workspace can refuse it: {:?}",
        syntactic.err()
    );

    let semantic = analyze(&file_path, &edited, &CheckConfig::default(), Some(&ctx));
    match semantic {
        Err(AnalyzeError::SemanticSourceMismatch(mismatch)) => assert_eq!(
            &*mismatch.file, file_path,
            "the refusal should name the stale file"
        ),
        other => panic!(
            "expected a semantic source mismatch, got {:?}",
            other.map(|result| result.data_flows.len())
        ),
    }
}

/// The 0-based character column of `needle` on the 1-based `line`.
fn char_column(source: &str, line: usize, needle: &str) -> usize {
    let text = source.lines().nth(line - 1).expect("the line should exist");
    let byte = text.find(needle).expect("the line should hold the needle");
    text[..byte].chars().count()
}

/// A line belongs to the innermost function whose span holds it. After a
/// nested function ends, the outer function's answer holds again; inside the
/// nested one, the nested one's answer does.
#[test]
fn test_is_reachable_answers_for_the_innermost_function() {
    let analysis = dataflow_file_analysis();
    let source = dataflow_source();
    let after_nested = line_of(&source, "let after_nested_marker = 5;");
    let inside_nested = line_of(&source, "let nested_marker = 4;");

    assert!(
        analysis.is_line_reachable(after_nested),
        "line {after_nested} is in public `outer_with_nested`, after its nested function"
    );
    assert!(
        !analysis.is_line_reachable(inside_nested),
        "line {inside_nested} is in `outer_with_nested::nested_never_called`, which \
         nothing calls"
    );
}
