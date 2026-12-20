use clap::{Args, Parser, Subcommand, ValueEnum};
use pedant_core::check_config::{CheckConfig, ConfigFile};

/// Selects how command output is rendered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum OutputFormat {
    /// One record per line or human-readable text.
    #[default]
    Text,
    /// Machine-readable JSON.
    Json,
    /// GitHub Actions workflow commands, rendered as inline PR annotations.
    Github,
}

/// Threshold for failing supply-chain verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum FailOn {
    /// Fail only when the same version's content hash changes.
    #[default]
    HashMismatch,
    /// Fail on hash mismatches and newly added capabilities.
    NewCapability,
    /// Fail on hash mismatches, new capabilities, and missing baselines.
    NewDependency,
    /// Never fail; report findings only.
    None,
}

/// Top-level CLI.
#[derive(Parser, Debug)]
#[command(name = "pedant")]
#[command(about = "An opinionated Rust linter, with special focus on AI-generated code")]
#[command(version)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

/// Top-level commands.
#[derive(Subcommand, Debug)]
pub enum Command {
    /// Run style checks on Rust, JavaScript, TypeScript, Svelte, Kotlin, Go, Python, and Bash source files.
    Check(CheckArgs),
    /// Output capability profile as JSON.
    Capabilities(CapabilitiesArgs),
    /// Output capability attestation as JSON.
    Attestation(AttestationArgs),
    /// Evaluate gate rules against a capability profile.
    Gate(GateArgs),
    /// Compare two capability profiles or attestations.
    Diff(DiffArgs),
    /// Show detailed rationale for a check.
    Explain(ExplainArgs),
    /// List all available checks.
    ListChecks,
    /// Manage and verify dependency baselines.
    SupplyChain(SupplyChainArgs),
}

/// Shared file input flags.
#[derive(Args, Debug, Clone)]
pub struct FileInputArgs {
    /// Files to analyze
    #[arg(required_unless_present = "stdin")]
    pub files: Vec<String>,

    /// Read a single source file from stdin
    #[arg(long)]
    pub stdin: bool,
}

/// Shared style/config flags.
#[derive(Args, Debug, Clone)]
pub struct ConfigArgs {
    /// Maximum nesting depth. Unset means honor the config file (default 3).
    #[arg(short = 'd', long)]
    pub max_depth: Option<usize>,

    /// Config file path
    #[arg(short = 'c', long)]
    pub config: Option<String>,

    /// Disable nested-if check
    #[arg(long)]
    pub no_nested_if: bool,

    /// Disable if-in-match check
    #[arg(long)]
    pub no_if_in_match: bool,

    /// Disable nested-match check
    #[arg(long)]
    pub no_nested_match: bool,

    /// Disable match-in-if check
    #[arg(long)]
    pub no_match_in_if: bool,

    /// Disable else-chain check
    #[arg(long)]
    pub no_else_chain: bool,

    /// Override the long-function-body line ceiling
    #[arg(long, value_name = "N")]
    pub max_function_body: Option<usize>,

    /// Disable long-function-body check
    #[arg(long)]
    pub no_long_function_body: bool,

    /// Disable module-root-definitions check
    #[arg(long)]
    pub no_module_root_definitions: bool,

    /// Denial line ceiling for large-source-file (enables the check)
    #[arg(long, value_name = "N")]
    pub max_source_file_lines: Option<usize>,

    /// Warning line ceiling for large-source-file (enables the check)
    #[arg(long, value_name = "N")]
    pub warn_source_file_lines: Option<usize>,

    /// Disable large-source-file check
    #[arg(long)]
    pub no_large_source_file: bool,

    /// Inherent-method ceiling for high-method-count (enables the check)
    #[arg(long, value_name = "N")]
    pub max_methods: Option<usize>,

    /// Count pure forwarders toward high-method-count
    #[arg(long)]
    pub count_forwarders: bool,

    /// Disable high-method-count check
    #[arg(long)]
    pub no_high_method_count: bool,

    /// Disable item-visibility-policy check
    #[arg(long)]
    pub no_item_visibility_policy: bool,

    /// Disable ungated-test-api check
    #[arg(long)]
    pub no_ungated_test_api: bool,

    /// Disable conflicting-module-root check
    #[arg(long)]
    pub no_conflicting_module_root: bool,

    /// Disable flat-module-family check
    #[arg(long)]
    pub no_flat_module_family: bool,

    /// Disable feature-boundary check
    #[arg(long)]
    pub no_feature_boundary: bool,

    /// Disable scattered-inherent-impl check
    #[arg(long)]
    pub no_scattered_inherent_impl: bool,
}

impl ConfigArgs {
    /// Merge CLI flags with the file config, with CLI taking precedence.
    pub fn to_check_config(&self, file_config: Option<&ConfigFile>) -> CheckConfig {
        let mut base = crate::command::check_config_from(file_config);
        self.apply_to(&mut base);
        base
    }

    /// Lay every CLI flag over `base`, whichever config source produced it.
    ///
    /// The flags are the caller's explicit word for this run, so they beat
    /// the file's base and its per-path overrides alike. A `--no-X` flag beats
    /// the threshold flag that would otherwise enable the same check.
    pub fn apply_to(&self, base: &mut CheckConfig) {
        if let Some(max_depth) = self.max_depth {
            base.max_depth = max_depth;
        }
        base.check_nested_if = base.check_nested_if && !self.no_nested_if;
        base.check_if_in_match = base.check_if_in_match && !self.no_if_in_match;
        base.check_nested_match = base.check_nested_match && !self.no_nested_match;
        base.check_match_in_if = base.check_match_in_if && !self.no_match_in_if;
        base.check_else_chain = base.check_else_chain && !self.no_else_chain;
        // Supplying a threshold on the CLI signals intent to run the check, so
        // it enables long-function-body even when the file config leaves it off.
        if let Some(max_body) = self.max_function_body {
            base.max_function_body_lines = max_body;
            base.check_long_function_body = true;
        }
        base.check_long_function_body =
            base.check_long_function_body && !self.no_long_function_body;
        base.check_module_root_definitions =
            base.check_module_root_definitions && !self.no_module_root_definitions;
        // Either threshold flag signals intent to run large-source-file.
        if let Some(deny) = self.max_source_file_lines {
            base.source_file_deny_lines = deny;
            base.check_large_source_file = true;
        }
        if let Some(warn) = self.warn_source_file_lines {
            base.source_file_warn_lines = warn;
            base.check_large_source_file = true;
        }
        base.check_large_source_file = base.check_large_source_file && !self.no_large_source_file;
        if let Some(max_methods) = self.max_methods {
            base.max_methods = max_methods;
            base.check_high_method_count = true;
        }
        base.count_forwarders = base.count_forwarders || self.count_forwarders;
        base.check_high_method_count = base.check_high_method_count && !self.no_high_method_count;
        base.check_item_visibility_policy =
            base.check_item_visibility_policy && !self.no_item_visibility_policy;
        base.check_ungated_test_api = base.check_ungated_test_api && !self.no_ungated_test_api;
        base.check_conflicting_module_root =
            base.check_conflicting_module_root && !self.no_conflicting_module_root;
        base.check_flat_module_family =
            base.check_flat_module_family && !self.no_flat_module_family;
        base.check_feature_boundary = base.check_feature_boundary && !self.no_feature_boundary;
        base.check_scattered_inherent_impl =
            base.check_scattered_inherent_impl && !self.no_scattered_inherent_impl;
    }
}

#[derive(Args, Debug, Clone)]
pub struct CheckArgs {
    #[command(flatten)]
    pub input: FileInputArgs,

    #[command(flatten)]
    pub config: ConfigArgs,

    /// Output format: text, json, or github
    #[arg(short = 'f', long, value_enum, default_value_t = OutputFormat::Text)]
    pub format: OutputFormat,

    /// Only output violations, no summary
    #[arg(short = 'q', long)]
    pub quiet: bool,

    /// Enable semantic analysis via rust-analyzer for type-aware checks
    #[cfg(feature = "semantic")]
    #[arg(long)]
    pub semantic: bool,
}

#[derive(Args, Debug, Clone)]
pub struct CapabilitiesArgs {
    #[command(flatten)]
    pub input: FileInputArgs,

    /// Enable semantic analysis via rust-analyzer for reachability annotations
    #[cfg(feature = "semantic")]
    #[arg(long)]
    pub semantic: bool,
}

#[derive(Args, Debug, Clone)]
pub struct AttestationArgs {
    #[command(flatten)]
    pub input: FileInputArgs,

    /// Crate name for attestation output
    #[arg(long, value_name = "NAME")]
    pub crate_name: String,

    /// Crate version for attestation output
    #[arg(long, value_name = "VERSION")]
    pub crate_version: String,

    /// Enable semantic analysis via rust-analyzer for reachability annotations
    #[cfg(feature = "semantic")]
    #[arg(long)]
    pub semantic: bool,
}

/// The gate's three mutually exclusive input modes.
///
/// The group is required and single-valued, so `pedant gate` names exactly one
/// of a file list, stdin, or one Cargo project root.
#[derive(Args, Debug, Clone)]
#[group(required = true, multiple = false)]
pub struct GateInputArgs {
    /// Files to analyze
    pub files: Vec<String>,

    /// Read a single source file from stdin
    #[arg(long)]
    pub stdin: bool,

    /// Cargo project root to judge against declared module boundaries
    #[arg(long, value_name = "ROOT")]
    pub project: Option<String>,
}

#[derive(Args, Debug, Clone)]
pub struct GateArgs {
    #[command(flatten)]
    pub input: GateInputArgs,

    /// Config file path
    #[arg(short = 'c', long)]
    pub config: Option<String>,

    /// Output format: text, json, or github
    #[arg(short = 'f', long, value_enum, default_value_t = OutputFormat::Text)]
    pub format: OutputFormat,

    /// Merge findings across all languages for gate evaluation
    #[arg(long, conflicts_with = "project")]
    pub cross_language: bool,

    /// Enable semantic analysis via rust-analyzer for flow-aware gate rules
    #[cfg(feature = "semantic")]
    #[arg(long)]
    pub semantic: bool,
}

#[derive(Args, Debug, Clone)]
pub struct DiffArgs {
    /// Old capability profile or attestation path
    pub old: String,

    /// New capability profile or attestation path
    pub new: String,
}

#[derive(Args, Debug, Clone)]
pub struct ExplainArgs {
    /// Check code to explain
    pub code: String,
}

#[derive(Args, Debug, Clone)]
pub struct SupplyChainArgs {
    #[command(subcommand)]
    pub command: SupplyChainCommand,
}

#[derive(Subcommand, Debug, Clone)]
pub enum SupplyChainCommand {
    /// Create baseline attestations for the current Cargo dependency tree.
    Init(SupplyChainWriteArgs),
    /// Refresh baseline attestations after dependency changes.
    Update(SupplyChainWriteArgs),
    /// Verify current Cargo dependencies against committed baselines.
    Verify(SupplyChainVerifyArgs),
}

#[derive(Args, Debug, Clone)]
pub struct SupplyChainWriteArgs {
    /// Where baseline attestations are stored
    #[arg(long, default_value = ".pedant/baselines")]
    pub baseline_path: String,
}

#[derive(Args, Debug, Clone)]
pub struct SupplyChainVerifyArgs {
    /// Where baseline attestations are stored
    #[arg(long, default_value = ".pedant/baselines")]
    pub baseline_path: String,

    /// Fail threshold
    #[arg(long, value_enum, default_value_t = FailOn::HashMismatch)]
    pub fail_on: FailOn,

    /// Print hashed input details for one vendored crate
    #[arg(long, value_name = "CRATE")]
    pub debug_package: Option<String>,
}
