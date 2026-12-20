//! Kotlin backend: the structure table, current Kotlin syntax, the recovery
//! refusal, and the enclosing units the table narrows to.
//!
//! Kotlin's structure table is stated here rather than in the shared
//! structure-inventory fixtures, which run only where every other grammar is
//! linked. This module needs `ts-kotlin` alone, so the Kotlin proof runs in the
//! one-grammar build that a consumer of Kotlin alone compiles.

/// The current-Kotlin syntax rows the structure cases read.
mod current_syntax;
/// The written-down structure table the cases below read.
mod rows;
/// The structure table and current Kotlin syntax, as whole inventories.
mod structures;
/// The recovery refusal and the enclosing units. Crate-visible because the
/// kind-coverage case reads its rows beside every other backend's.
pub(crate) mod units;
