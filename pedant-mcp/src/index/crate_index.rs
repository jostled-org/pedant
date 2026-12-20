use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use pedant_core::gate::{GateScope, GateVerdict, evaluate_capability_gate};
use pedant_core::lint::{SourceAnalysis, analyze_source_style};
use pedant_core::project::FileShape;
use pedant_core::{AnalysisResult, Config, GateConfig, SemanticContext};
use pedant_lang::FileClassification;
use pedant_types::{CapabilityAnalysis, CapabilityProfile, SymbolAttributionStatus};

use super::analyze_at::AnalyzeAt;
use super::config::WorkspaceConfig;
use super::layout::{CrateLayout, FileRole, package_files};
use super::{IndexError, Unreadable};

/// Cached analysis results for a single crate.
pub(super) struct CrateIndex {
    pub(super) layout: CrateLayout,
    pub(super) files: BTreeMap<Box<str>, AnalysisResult>,
    /// Per-file shapes for the whole-crate project checks, keyed like `files`.
    pub(super) shapes: BTreeMap<Box<str>, FileShape>,
    pub(super) profile: CapabilityProfile,
    pub(super) gate_verdicts: Box<[GateVerdict]>,
}

/// One file's analysis.
pub(super) struct Analyzed {
    /// What the analysis found.
    pub(super) result: AnalysisResult,
    /// The file's shape, when it is a Rust file the project checks read.
    pub(super) shape: Option<FileShape>,
    /// Why the file's style could not be judged: a source the grammar could
    /// not read whole. Its capabilities are in `result` all the same. Boxed,
    /// because it is rare and an error is many times the size of a result.
    pub(super) unjudged: Option<Box<IndexError>>,
}

impl CrateIndex {
    /// Store one file's analysis, keeping `shapes` aligned with `files`.
    ///
    /// Gives back why the file's style could not be judged, if it could not,
    /// for the caller to mark the file degraded.
    pub(super) fn insert(&mut self, key: Box<str>, analyzed: Analyzed) -> Option<Box<IndexError>> {
        match analyzed.shape {
            Some(shape) => self.shapes.insert(key.clone(), shape),
            None => self.shapes.remove(key.as_ref()),
        };
        self.files.insert(key, analyzed.result);
        analyzed.unjudged
    }

    /// Drop one file's analysis and shape. Returns whether the crate held it.
    pub(super) fn remove(&mut self, key: &str) -> bool {
        self.shapes.remove(key);
        self.files.remove(key).is_some()
    }
}

/// Build the index for a single crate: every file its layout holds, each
/// analyzed by the role the layout gives it.
///
/// Returns the entries the walk could not read beside the index, so the
/// caller records them as degraded and keeps serving the rest.
pub(super) fn build_crate_index(
    layout: CrateLayout,
    config: &WorkspaceConfig,
    semantic: Option<&SemanticContext>,
) -> Result<(CrateIndex, Box<[Unreadable]>), IndexError> {
    let mut crate_index = CrateIndex {
        layout,
        files: BTreeMap::new(),
        shapes: BTreeMap::new(),
        profile: CapabilityProfile {
            findings: Box::new([]),
        },
        gate_verdicts: Box::new([]),
    };
    let (paths, unreadable) = indexed_files(&crate_index.layout);
    let mut unreadable = unreadable.into_vec();
    for path in paths {
        let Some(role) = crate_index.layout.role(&path) else {
            continue;
        };
        let analyzed = match analyze_role(role, &path, config, || semantic) {
            Ok(Some(analyzed)) => analyzed,
            Ok(None) => continue,
            // A file that cannot be read costs itself, not the index.
            Err(error @ IndexError::Io { .. }) => {
                unreadable.push(Unreadable { path, error });
                continue;
            }
            Err(error) => return Err(error),
        };
        if let Some(error) = crate_index.insert(path.to_string_lossy().into(), analyzed) {
            unreadable.push(Unreadable {
                path,
                error: *error,
            });
        }
    }
    recompute_aggregates(&mut crate_index, config.gate());
    Ok((crate_index, unreadable.into_boxed_slice()))
}

/// Every candidate file of a crate, its build script first wherever the
/// manifest put it, and the entries the walk could not read.
fn indexed_files(layout: &CrateLayout) -> (Box<[PathBuf]>, Box<[Unreadable]>) {
    let script = layout.build_script().filter(|script| script.is_file());
    let (walked, unreadable) = package_files(layout.root());
    let paths = script
        .map(Path::to_path_buf)
        .into_iter()
        .chain(
            walked
                .into_iter()
                .filter(|path| Some(path.as_path()) != script),
        )
        .collect();
    (paths, unreadable)
}

/// Analyze one file the way its role requires.
///
/// Returns `None` when a `[overrides]` rule disables analysis for a Rust
/// file's path, matching the CLI's per-file `resolve_for_path` contract. Any other
/// file under such a rule keeps its capabilities and gets no style, which is
/// what the CLI reports for it.
/// `semantic` gives the semantic workspace; it is called only for a Rust file
/// the overrides leave in, so a file they keep out never loads one.
pub(super) fn analyze_role<'s>(
    role: FileRole,
    path: &Path,
    config: &WorkspaceConfig,
    semantic: impl FnOnce() -> Option<&'s SemanticContext>,
) -> Result<Option<Analyzed>, IndexError> {
    match role {
        FileRole::RustSource => analyze_rust(path, config, semantic, analyze_source_at),
        FileRole::BuildScript => analyze_rust(path, config, semantic, analyze_build_script_at),
        FileRole::NonRust => analyze_non_rust(path, config).map(Some),
        FileRole::Manifest => Ok(Some(Analyzed {
            result: analyze_manifest_file(path)?,
            shape: None,
            unjudged: None,
        })),
    }
}

/// Resolve path overrides for a Rust file, then get the semantic workspace and
/// analyze it.
fn analyze_rust<'s>(
    path: &Path,
    config: &WorkspaceConfig,
    semantic: impl FnOnce() -> Option<&'s SemanticContext>,
    analyze: AnalyzeAt,
) -> Result<Option<Analyzed>, IndexError> {
    let path_str = path.to_string_lossy();
    let Some(cfg) = config.resolve_for_path(&path_str) else {
        return Ok(None);
    };
    let (result, shape) = analyze(path, &path_str, &cfg, semantic())?;
    Ok(Some(Analyzed {
        result,
        shape: Some(shape),
        unjudged: None,
    }))
}

/// Recompute a crate's aggregated profile and gate verdicts from its cached file results.
pub(super) fn recompute_aggregates(crate_index: &mut CrateIndex, gate_config: &GateConfig) {
    crate_index.profile = aggregate_profile(&crate_index.files);
    crate_index.gate_verdicts =
        compute_gate_verdicts(&crate_index.profile, &crate_index.files, gate_config);
}

/// Collect all per-file capability findings into a single aggregated profile.
fn aggregate_profile(files: &BTreeMap<Box<str>, AnalysisResult>) -> CapabilityProfile {
    let findings_count: usize = files
        .values()
        .map(|r| r.capabilities.profile.findings.len())
        .sum();
    let mut all_findings = Vec::with_capacity(findings_count);
    all_findings.extend(
        files
            .values()
            .flat_map(|r| r.capabilities.profile.findings.iter().cloned()),
    );
    CapabilityProfile {
        findings: all_findings.into(),
    }
}

/// Judge a crate's findings and flows per language and execution context, so a
/// build script, an install hook, and the runtime code of one crate never
/// combine into one verdict.
fn compute_gate_verdicts(
    profile: &CapabilityProfile,
    files: &BTreeMap<Box<str>, AnalysisResult>,
    gate_config: &GateConfig,
) -> Box<[GateVerdict]> {
    let data_flows: Box<[_]> = files
        .values()
        .flat_map(|r| r.data_flows.iter().cloned())
        .collect::<Vec<_>>()
        .into_boxed_slice();
    evaluate_capability_gate(
        &profile.findings,
        &data_flows,
        gate_config,
        GateScope::PerLanguage,
    )
}

/// Analyze a non-Rust file: its capabilities, and its style when its language
/// has checks.
fn analyze_non_rust(path: &Path, config: &WorkspaceConfig) -> Result<Analyzed, IndexError> {
    let source = read_file(path)?;
    let mut result = analyze_non_rust_or_manifest(path, &source);
    let path_str = path.to_string_lossy();
    let unjudged = match judge_style(&path_str, &source, config) {
        Ok(Some(analysis)) => {
            result.violations = analysis.violations;
            result.fn_fingerprints = analysis.fn_fingerprints;
            IndexError::unread(&path_str, analysis.unread).map(Box::new)
        }
        Ok(None) => None,
        Err(error) => Some(Box::new(error)),
    };
    Ok(Analyzed {
        result,
        shape: None,
        unjudged,
    })
}

/// The style of a source in any language but Rust, under its own path's config.
/// A file in a language without checks, and a path an override disables, has
/// none.
fn judge_style(
    path_str: &str,
    source: &str,
    config: &WorkspaceConfig,
) -> Result<Option<SourceAnalysis>, IndexError> {
    config
        .resolve_for_path(path_str)
        .and_then(|cfg| analyze_source_style(path_str, source, &cfg))
        .transpose()
        .map_err(|refusal| IndexError::style(path_str, refusal))
}

/// Analyze a non-Rust source file or manifest via `pedant-lang`.
///
/// Tries language detection first; if the file is a recognized language, analyzes
/// it as source. Manifest analysis runs too, so a file that is both (`.go` with
/// `//go:generate`) states both.
fn analyze_non_rust_or_manifest(path: &Path, source: &str) -> AnalysisResult {
    let language = match pedant_lang::classify_path(path) {
        FileClassification::Component => Some(pedant_lang::analyze_component(path, source)),
        _ => pedant_lang::detect_language(path, source)
            .map(|lang| pedant_lang::analyze_file(path, source, lang)),
    };
    let manifest = pedant_lang::analyze_manifest(path, source);

    // Each analysis states its own attribution, and `CapabilityAnalysis::merge`
    // owns the rule for reducing two of them to one: source findings first, then
    // manifest findings, under the combined attribution claim. The index stores
    // that combination rather than a hand-written one, so a file that is both a
    // source and a manifest is honest about the weaker of the two.
    let combined = match language {
        Some(analysis) => analysis.merge(manifest),
        None => manifest,
    };
    let attribution = combined.symbol_attribution;

    analysis_result_from_profile(combined.into_profile(), attribution)
}

/// Analyze a manifest or hook-entrypoint file via `pedant-lang`.
fn analyze_manifest_file(path: &Path) -> Result<AnalysisResult, IndexError> {
    let source = read_file(path)?;
    let analysis = pedant_lang::analyze_manifest(path, &source);
    let attribution = analysis.symbol_attribution;
    Ok(analysis_result_from_profile(
        analysis.into_profile(),
        attribution,
    ))
}

/// Build an `AnalysisResult` from a flat profile, with no violations, no data
/// flows, and no symbol projection.
fn analysis_result_from_profile(
    profile: CapabilityProfile,
    symbol_attribution: SymbolAttributionStatus,
) -> AnalysisResult {
    AnalysisResult {
        violations: Box::new([]),
        capabilities: CapabilityAnalysis {
            profile,
            symbol_attribution,
            symbols: Box::new([]),
        },
        data_flows: std::sync::Arc::from([]),
        fn_fingerprints: Box::new([]),
    }
}

/// Analyze a source file with a pre-computed path string.
fn analyze_source_at(
    path: &Path,
    path_str: &str,
    config: &Config,
    semantic: Option<&SemanticContext>,
) -> Result<(AnalysisResult, FileShape), IndexError> {
    let source = read_file(path)?;
    pedant_core::analyze_with_shape(path_str, &source, config, semantic).map_err(|e| {
        IndexError::RustAnalysis {
            path: path_str.into(),
            source: e,
        }
    })
}

/// Analyze a build script with a pre-computed path string.
fn analyze_build_script_at(
    path: &Path,
    path_str: &str,
    config: &Config,
    semantic: Option<&SemanticContext>,
) -> Result<(AnalysisResult, FileShape), IndexError> {
    let source = read_file(path)?;
    pedant_core::analyze_build_script_with_shape(path_str, &source, config, semantic).map_err(|e| {
        IndexError::RustAnalysis {
            path: path_str.into(),
            source: e,
        }
    })
}

fn read_file(path: &Path) -> Result<String, IndexError> {
    fs::read_to_string(path).map_err(|e| IndexError::Io {
        path: path.to_string_lossy().into(),
        source: e,
    })
}
