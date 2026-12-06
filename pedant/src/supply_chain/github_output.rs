use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Write;
use std::path::Path;

use tempfile::NamedTempFile;

use super::error::{SupplyChainError, path_text};
use super::report::{Report, overall_status};

/// Publish `status` and `report` to `$GITHUB_OUTPUT` when running in Actions.
///
/// Outside Actions the variable is unset and this is a no-op. An empty value
/// is unset too. A set value that cannot be written is an error, and the run
/// then leaves no report file behind: the output is opened before the report
/// exists, and the report is kept only after both lines are written.
pub(super) fn emit_github_output(report: &Report) -> Result<(), SupplyChainError> {
    let Some(github_output) = github_output_path() else {
        return Ok(());
    };

    let fail = output_error(&github_output);
    let mut output = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&github_output)
        .map_err(&fail)?;
    let report_file = write_report(report)?;
    writeln!(output, "status={}", overall_status(&report.findings)).map_err(&fail)?;
    writeln!(output, "report={}", report_file.path().display()).map_err(&fail)?;
    report_file
        .into_temp_path()
        .keep()
        .map_err(|error| SupplyChainError::PersistReport(error.error))?;
    Ok(())
}

/// `$GITHUB_OUTPUT`, unless it is unset or empty.
fn github_output_path() -> Option<OsString> {
    std::env::var_os("GITHUB_OUTPUT").filter(|value| !value.is_empty())
}

fn output_error(github_output: &OsStr) -> impl Fn(std::io::Error) -> SupplyChainError {
    let path = path_text(Path::new(github_output));
    move |source| SupplyChainError::GithubOutput {
        path: path.clone(),
        source,
    }
}

/// Write the report to a temporary file that is deleted on drop until kept.
fn write_report(report: &Report) -> Result<NamedTempFile, SupplyChainError> {
    let file = NamedTempFile::new().map_err(SupplyChainError::PersistReport)?;
    serde_json::to_writer_pretty(file.as_file(), report).map_err(|source| {
        SupplyChainError::ReportSerialize {
            path: path_text(file.path()),
            source,
        }
    })?;
    Ok(file)
}
