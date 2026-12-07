//! Gate dispatch and the file/stdin capability mode.
//!
//! Dispatch is the first thing that happens: a project run never touches the
//! file analyzer, and a file or stdin run never loads a project, builds a
//! graph, or names a topology type.

use std::io::{self, Write};
use std::process::ExitCode;

use pedant_core::GateConfig;
use pedant_core::gate::{GateScope, evaluate_capability_gate};

use crate::analysis::{AnalysisAccumulator, AnalysisContext, AnalysisRequest, run_analysis};
use crate::config::GateArgs;

use super::project;

/// Run the gate in whichever of its three input modes the caller selected.
pub(crate) fn run(args: GateArgs, stderr: &mut impl Write) -> ExitCode {
    match args.input.project.as_deref() {
        Some(root) => run_project(root, &args, stderr),
        None => run_files(args, stderr),
    }
}

/// The Cargo-project mode: judge declared module boundaries, or exit 2.
fn run_project(root: &str, args: &GateArgs, stderr: &mut impl Write) -> ExitCode {
    let report = match project::evaluate(
        root,
        args.config.as_deref(),
        crate::command::semantic_enabled(args),
    ) {
        Ok(report) => report,
        Err(error) => {
            crate::report_error(stderr, format_args!("error: {error}"));
            return ExitCode::from(2);
        }
    };
    let mut stdout = io::stdout().lock();
    if let Err(exit) = crate::output::write_project_gate_output(
        args.format,
        report.tier,
        &report.targets,
        &report.verdicts,
        &mut stdout,
        stderr,
    ) {
        return exit;
    }
    crate::output::compute_exit_code(false, false, &report.verdicts)
}

/// The file and stdin mode: capability and data-flow rules, judged per
/// (language, execution context) group by the core gate.
fn run_files(args: GateArgs, stderr: &mut impl Write) -> ExitCode {
    let file_config = match crate::command::load_file_config(args.config.as_deref(), stderr) {
        Ok(cfg) => cfg,
        Err(exit) => return exit,
    };
    let base_config = crate::command::check_config_from(file_config.as_ref());
    let files =
        match crate::command::resolve_input_files(&args.input.files, args.input.stdin, stderr) {
            Ok(files) => files,
            Err(exit) => return exit,
        };
    let mut acc = AnalysisAccumulator::with_capacity(files.len());
    let semantic = crate::command::load_semantic(&args, &files, stderr);
    let ctx = AnalysisContext {
        base_config: &base_config,
        file_config: file_config.as_ref(),
        flags: None,
        semantic: semantic.as_ref(),
        script_style: false,
    };
    let request = AnalysisRequest {
        files: &files,
        stdin: args.input.stdin,
        collect_source_hash: false,
    };
    std::mem::drop(run_analysis(&request, &ctx, &mut acc, stderr));
    let analysis_tier = pedant_core::determine_analysis_tier(semantic.as_ref(), &acc.data_flows);
    let defaults = GateConfig::default();
    let gate_config = file_config.as_ref().map_or(&defaults, |cfg| &cfg.gate);
    let verdicts = evaluate_capability_gate(
        &acc.findings,
        &acc.data_flows,
        gate_config,
        gate_scope(args.cross_language),
    );
    let mut stdout = io::stdout().lock();
    if let Err(exit) = crate::output::write_gate_output(
        args.format,
        analysis_tier,
        acc.had_error,
        &verdicts,
        &mut stdout,
        stderr,
    ) {
        return exit;
    }
    crate::output::compute_exit_code(acc.had_error, false, &verdicts)
}

/// The grouping `--cross-language` selects: languages merge, contexts never do.
fn gate_scope(cross_language: bool) -> GateScope {
    match cross_language {
        true => GateScope::CrossLanguage,
        false => GateScope::PerLanguage,
    }
}
