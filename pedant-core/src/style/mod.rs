mod common;
mod control_flow;
mod dispatch;
mod dyn_dispatch;
mod forbidden;
mod mixed_concerns;
mod module_root;
mod naming;
#[cfg(feature = "script-checks")]
mod script;
mod size;
mod test_api;
mod visibility;

pub use dispatch::check_style;
#[cfg(feature = "script-checks")]
pub use script::check_script;
