use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

use crate::config::FailOn;
use crate::github::escape_message;

use super::attestation::{CrateAttestation, collect_attestations, visit_attestations};
use super::baseline::{prune_stale_baselines, write_baseline_file};
use super::compare::compare_attestation;
use super::coverage::CoverageGap;
use super::debug_output::emit_debug_package;
use super::error::SupplyChainError;
use super::github_output::emit_github_output;
use super::policy::load_policy;
use super::report::{Report, should_fail};
use super::vendor::{current_workspace_root, vendor_cargo_deps};

pub(crate) fn run_init(baseline_path: &str, stderr: &mut impl Write) -> ExitCode {
    run_write_mode(
        "initialized",
        baseline_path,
        stderr,
        write_current_baselines,
    )
}

pub(crate) fn run_update(baseline_path: &str, stderr: &mut impl Write) -> ExitCode {
    run_write_mode("updated", baseline_path, stderr, update_current_baselines)
}

pub(crate) fn run_verify(
    baseline_path: &str,
    fail_on: FailOn,
    debug_package: Option<&str>,
    stderr: &mut impl Write,
) -> ExitCode {
    match verify_current_workspace(Path::new(baseline_path), debug_package, stderr) {
        Ok(report) => finalize_verify(report, fail_on, stderr),
        Err(error) => report_failure(stderr, &error),
    }
}

/// Init and update differ only in the writer and the verb they report.
fn run_write_mode(
    verb: &str,
    baseline_path: &str,
    stderr: &mut impl Write,
    write: impl FnOnce(&Path) -> Result<usize, SupplyChainError>,
) -> ExitCode {
    match write(Path::new(baseline_path)) {
        Ok(count) => {
            std::mem::drop(writeln!(
                std::io::stdout().lock(),
                "{verb} {count} cargo baseline(s)"
            ));
            ExitCode::from(0)
        }
        Err(error) => report_failure(stderr, &error),
    }
}

fn report_failure(stderr: &mut impl Write, error: &SupplyChainError) -> ExitCode {
    crate::report_error(stderr, format_args!("error: {error}"));
    ExitCode::from(2)
}

/// Vendor the locked dependency set and write a baseline for every crate.
fn refresh_baselines(baseline_root: &Path) -> Result<Box<[CrateAttestation]>, SupplyChainError> {
    let attestations = attest_current_workspace()?;
    for attestation in &attestations {
        write_baseline_file(baseline_root, attestation)?;
    }
    Ok(attestations)
}

fn write_current_baselines(baseline_root: &Path) -> Result<usize, SupplyChainError> {
    Ok(refresh_baselines(baseline_root)?.len())
}

/// Update additionally drops baselines the current dependency set no longer has.
fn update_current_baselines(baseline_root: &Path) -> Result<usize, SupplyChainError> {
    let attestations = refresh_baselines(baseline_root)?;
    prune_stale_baselines(baseline_root, &attestations)?;
    Ok(attestations.len())
}

fn attest_current_workspace() -> Result<Box<[CrateAttestation]>, SupplyChainError> {
    let workspace_root = current_workspace_root()?;
    let vendor = vendor_cargo_deps(&workspace_root)?;
    collect_attestations(&vendor.vendor_root())
}

fn verify_current_workspace(
    baseline_root: &Path,
    debug_package: Option<&str>,
    stderr: &mut impl Write,
) -> Result<Report, SupplyChainError> {
    let root = current_workspace_root()?;
    let policy = load_policy(&root)?;
    let vendor = vendor_cargo_deps(&root)?;
    let mut report = Report::default();
    let mut emitted_debug = false;

    visit_attestations(&vendor.vendor_root(), |directory, package, result| {
        if let Some(member) = package.filter(|member| debug_package == Some(member.name())) {
            emit_debug_package(stderr, member, result.as_ref().ok());
            emitted_debug = true;
        }
        match result {
            Ok(attestation) => compare_package(&mut report, baseline_root, directory, attestation),
            Err(error) => report
                .coverage_gaps
                .push(CoverageGap::refusal(directory, package, error, &policy)),
        }
        Ok(())
    })?;

    if let (Some(name), false) = (debug_package, emitted_debug) {
        std::mem::drop(writeln!(
            stderr,
            "debug-package: {name} not found in vendored Cargo dependencies"
        ));
    }

    Ok(report)
}

fn compare_package(
    report: &mut Report,
    baseline_root: &Path,
    directory: &Path,
    attestation: CrateAttestation,
) {
    match compare_attestation(baseline_root, &attestation) {
        Ok(findings) => report.findings.extend(findings),
        Err(error) => report.coverage_gaps.push(CoverageGap::comparison(
            directory,
            attestation.name,
            attestation.version,
            error,
        )),
    }
}

/// Print the findings, publish them, and pick the exit code.
fn finalize_verify(report: Report, fail_on: FailOn, stderr: &mut impl Write) -> ExitCode {
    let clean = report.findings.is_empty() && report.coverage_gaps.is_empty();
    if !clean {
        print_findings(&report);
    }
    for gap in &report.coverage_gaps {
        print_gap(gap, stderr);
    }
    if let Err(error) = emit_github_output(&report) {
        return report_failure(stderr, &error);
    }

    if clean {
        std::mem::drop(writeln!(
            std::io::stdout().lock(),
            "All dependencies match baselines."
        ));
        return ExitCode::from(0);
    }

    if report.coverage_gaps.iter().any(|gap| !gap.accepted) {
        return ExitCode::from(2);
    }
    match should_fail(&report.findings, fail_on) {
        true => ExitCode::from(1),
        false => ExitCode::from(0),
    }
}

/// Findings double as GitHub workflow commands, so Actions annotates the run.
fn print_findings(report: &Report) {
    let mut stdout = std::io::stdout().lock();
    std::mem::drop(writeln!(
        stdout,
        "=== Supply Chain Check: {} finding(s){} ===",
        report.findings.len(),
        match report.coverage_gaps.len() {
            0 => String::new(),
            count => format!(", {count} coverage gap(s)"),
        }
    ));
    for finding in &report.findings {
        std::mem::drop(writeln!(
            stdout,
            "::{}::{}",
            finding.level.annotation_level().command(),
            escape_message(&format!(
                "[{}] {}@{} — {}",
                finding.ecosystem, finding.name, finding.version, finding.detail
            ))
        ));
    }
}

fn print_gap(gap: &CoverageGap, stderr: &mut impl Write) {
    let (level, decision) = match gap.accepted {
        true => ("warning", "accepted"),
        false => ("error", "unaccepted"),
    };
    let name = gap.name.as_deref().unwrap_or(&gap.directory);
    let identity = gap
        .version
        .as_deref()
        .map_or_else(|| name.to_owned(), |version| format!("{name}@{version}"));
    let mut stdout = std::io::stdout().lock();
    for cause in &gap.errors {
        let mut message = format!(
            "[cargo] {identity} — verification incomplete ({}, {decision}): {}",
            gap.stage, cause.detail
        );
        if let Some(reason) = &cause.reason {
            message.push_str(&format!(" — reviewed exception: {reason}"));
        }
        std::mem::drop(writeln!(stdout, "::{level}::{}", escape_message(&message)));
        if !gap.accepted {
            crate::report_error(
                stderr,
                format_args!("error: {name}: {}", escape_message(&cause.detail)),
            );
        }
    }
}
