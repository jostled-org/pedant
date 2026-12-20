#[cfg(feature = "bash-checks")]
mod bash;
mod common;
mod control_flow;
mod dispatch;
mod dyn_dispatch;
#[cfg(any(
    feature = "bash-checks",
    feature = "go-checks",
    feature = "kotlin-checks",
    feature = "python-checks",
    feature = "script-checks"
))]
mod extent;
mod forbidden;
#[cfg(feature = "go-checks")]
mod go;
#[cfg(feature = "kotlin-checks")]
mod kotlin;
mod mixed_concerns;
mod module_root;
mod naming;
#[cfg(feature = "python-checks")]
mod python;
#[cfg(feature = "script-checks")]
mod script;
mod size;
mod test_api;
mod visibility;

#[cfg(feature = "bash-checks")]
pub use bash::check_bash;
pub use dispatch::check_style;
#[cfg(feature = "go-checks")]
pub use go::check_go;
#[cfg(feature = "kotlin-checks")]
pub use kotlin::check_kotlin;
#[cfg(feature = "python-checks")]
pub use python::check_python;
#[cfg(feature = "script-checks")]
pub use script::check_script;
