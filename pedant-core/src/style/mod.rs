mod common;
mod control_flow;
mod dispatch;
mod dyn_dispatch;
#[cfg(any(feature = "kotlin-checks", feature = "script-checks"))]
mod extent;
mod forbidden;
#[cfg(feature = "kotlin-checks")]
mod kotlin;
mod mixed_concerns;
mod module_root;
mod naming;
#[cfg(feature = "script-checks")]
mod script;
mod size;
mod test_api;
mod visibility;

pub use dispatch::check_style;
#[cfg(feature = "kotlin-checks")]
pub use kotlin::check_kotlin;
#[cfg(feature = "script-checks")]
pub use script::check_script;
