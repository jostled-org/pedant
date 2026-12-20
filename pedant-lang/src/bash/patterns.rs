//! The Bash command tables.

use pedant_types::Capability;

/// Network commands: the command name at a word boundary mapped to capability.
///
/// Also read by `manifest.rs`, which scans recipe bodies with this group alone.
pub(crate) const NETWORK_COMMAND_PATTERNS: &[(&str, Capability)] = &[
    ("curl", Capability::Network),
    ("wget", Capability::Network),
    ("nc", Capability::Network),
    ("ncat", Capability::Network),
    ("ssh", Capability::Network),
    ("scp", Capability::Network),
    ("rsync", Capability::Network),
];

const FILE_WRITE_COMMAND_PATTERNS: &[(&str, Capability)] = &[
    ("cp", Capability::FileWrite),
    ("mv", Capability::FileWrite),
    ("rm", Capability::FileWrite),
    ("mkdir", Capability::FileWrite),
    ("touch", Capability::FileWrite),
    ("tee", Capability::FileWrite),
    ("dd", Capability::FileWrite),
];

/// Process-execution commands, also read by `manifest.rs`. A shell given a
/// `-c` string is decided by its words, in `runtime_code.rs`.
pub(crate) const PROCESS_EXEC_COMMAND_PATTERNS: &[(&str, Capability)] = &[
    ("exec", Capability::ProcessExec),
    ("eval", Capability::ProcessExec),
];

/// Commands that run code built at runtime, also read by `manifest.rs`. The
/// forms a name alone cannot tell are in `runtime_code.rs`.
pub(crate) const DYNAMIC_CODE_COMMAND_PATTERNS: &[(&str, Capability)] =
    &[("eval", Capability::DynamicCode)];

const CLOCK_COMMAND_PATTERNS: &[(&str, Capability)] = &[("date", Capability::SystemTime)];

const ENV_COMMAND_PATTERNS: &[(&str, Capability)] = &[
    ("env", Capability::EnvAccess),
    ("printenv", Capability::EnvAccess),
    ("export", Capability::EnvAccess),
];

const CRYPTO_COMMAND_PATTERNS: &[(&str, Capability)] = &[
    ("openssl", Capability::Crypto),
    ("gpg", Capability::Crypto),
    ("ssh-keygen", Capability::Crypto),
];

/// The whole Bash command vocabulary, one group per capability.
///
/// Three of the groups are `pub(crate)` because `manifest.rs` scans with them
/// alone. Restating their rows in a flat table made a new network command a
/// three-place edit with nothing checking that all three landed, so the groups
/// are the single source and the flat table below is derived from them.
const COMMAND_PATTERN_GROUPS: &[&[(&str, Capability)]] = &[
    NETWORK_COMMAND_PATTERNS,
    FILE_WRITE_COMMAND_PATTERNS,
    PROCESS_EXEC_COMMAND_PATTERNS,
    ENV_COMMAND_PATTERNS,
    CRYPTO_COMMAND_PATTERNS,
    DYNAMIC_CODE_COMMAND_PATTERNS,
    CLOCK_COMMAND_PATTERNS,
];

const COMMAND_PATTERN_COUNT: usize = NETWORK_COMMAND_PATTERNS.len()
    + FILE_WRITE_COMMAND_PATTERNS.len()
    + PROCESS_EXEC_COMMAND_PATTERNS.len()
    + ENV_COMMAND_PATTERNS.len()
    + CRYPTO_COMMAND_PATTERNS.len()
    + DYNAMIC_CODE_COMMAND_PATTERNS.len()
    + CLOCK_COMMAND_PATTERNS.len();

/// Flatten the groups into one table at compile time, in group order.
const fn flatten_command_groups() -> [(&'static str, Capability); COMMAND_PATTERN_COUNT] {
    let mut table = [("", Capability::Network); COMMAND_PATTERN_COUNT];
    let mut written = 0;
    let mut group = 0;
    while group < COMMAND_PATTERN_GROUPS.len() {
        let rows = COMMAND_PATTERN_GROUPS[group];
        let mut row = 0;
        while row < rows.len() {
            table[written] = rows[row];
            written += 1;
            row += 1;
        }
        group += 1;
    }
    table
}

/// Every command pattern, flattened. Both scanners read this one table.
///
/// A `static` rather than a `const`: both readers take it by reference, and a
/// by-value `const` would leave that to rvalue static promotion instead of
/// naming the one allocation outright.
pub(super) static COMMAND_PATTERNS: [(&str, Capability); COMMAND_PATTERN_COUNT] =
    flatten_command_groups();
