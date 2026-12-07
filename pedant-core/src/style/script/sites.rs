//! The checks that judge one site each: what TypeScript and JavaScript can say
//! that Rust has no word for.

use std::sync::Arc;

use crate::check_config::CheckConfig;
use crate::ir::script::{ScriptSite, ScriptSiteKind};
use crate::style::common::emit_violation;
use crate::violation::{Violation, ViolationType};

pub(super) fn check_sites(
    sites: &[ScriptSite],
    config: &CheckConfig,
    fp: &Arc<str>,
    violations: &mut Vec<Violation>,
) {
    for site in sites {
        let (enabled, violation_type) = judgment(site.kind, config);
        if enabled {
            emit_violation(violations, fp, site.span, violation_type, message(site));
        }
    }
}

/// The switch and the check that judge a kind of site.
fn judgment(kind: ScriptSiteKind, config: &CheckConfig) -> (bool, ViolationType) {
    match kind {
        ScriptSiteKind::AnyType => (config.check_explicit_any, ViolationType::ExplicitAny),
        ScriptSiteKind::AssertionOfAssertion => (
            config.check_double_assertion,
            ViolationType::DoubleAssertion,
        ),
        ScriptSiteKind::NonNullAssertion => (
            config.check_non_null_assertion,
            ViolationType::NonNullAssertion,
        ),
        ScriptSiteKind::SuppressionDirective => {
            (config.check_ts_suppression, ViolationType::TsSuppression)
        }
        ScriptSiteKind::EmptyCatch => (config.check_empty_catch, ViolationType::EmptyCatch),
        ScriptSiteKind::ThrowWithoutCause => (
            config.check_dropped_error_cause,
            ViolationType::DroppedErrorCause,
        ),
        ScriptSiteKind::AsyncForEachCallback => {
            (config.check_async_foreach, ViolationType::AsyncForEach)
        }
        ScriptSiteKind::AsyncPromiseExecutor => (
            config.check_async_promise_executor,
            ViolationType::AsyncPromiseExecutor,
        ),
        ScriptSiteKind::JsonRoundTrip => (config.check_json_clone, ViolationType::JsonClone),
        ScriptSiteKind::TernaryInTernary => {
            (config.check_nested_ternary, ViolationType::NestedTernary)
        }
        ScriptSiteKind::ConsoleCall => (config.check_console_log, ViolationType::ConsoleLog),
        ScriptSiteKind::EffectAssignsOneName => (
            config.check_effect_as_derived,
            ViolationType::EffectAsDerived,
        ),
        ScriptSiteKind::UnwrittenState => (
            config.check_state_never_written,
            ViolationType::StateNeverWritten,
        ),
        ScriptSiteKind::UnbindablePropWrite => (
            config.check_unbindable_prop_write,
            ViolationType::UnbindablePropWrite,
        ),
        ScriptSiteKind::StoreImport => (
            config.check_store_in_component,
            ViolationType::StoreInComponent,
        ),
        ScriptSiteKind::LegacySyntax => (
            config.check_svelte_legacy_syntax,
            ViolationType::SvelteLegacySyntax,
        ),
        ScriptSiteKind::RawHtml => (config.check_raw_html, ViolationType::RawHtml),
    }
}

/// The Svelte 5 form that replaces one Svelte 4 spelling.
fn legacy_advice(spelling: Option<&str>) -> &'static str {
    match spelling.unwrap_or_default() {
        "export let" => "is Svelte 4 syntax, declare props with `$props()`",
        "$:" => "is Svelte 4 syntax, use `$derived` for a value or `$effect` for a side effect",
        "createEventDispatcher" => "is Svelte 4 syntax, take a callback prop instead",
        "$$props" | "$$restProps" => "is Svelte 4 syntax, use a rest element in `$props()`",
        "$$slots" | "<slot>" | "<svelte:fragment>" => {
            "is Svelte 4 syntax, take snippets as props and render them with `{@render}`"
        }
        "<svelte:component>" => "is Svelte 4 syntax, render the component value as a tag",
        spelling if spelling.starts_with("let:") => {
            "is Svelte 4 syntax, pass the value to a snippet parameter"
        }
        spelling if spelling.starts_with("on:") => {
            "is Svelte 4 syntax, use an event attribute such as `onclick`"
        }
        _ => "is Svelte 4 syntax that runes replace",
    }
}

/// What the violation says. A site that names its spelling opens with it.
fn message(site: &ScriptSite) -> String {
    let advice = match site.kind {
        ScriptSiteKind::AnyType => {
            "`any` switches type checking off for this value, use `unknown` and narrow it"
        }
        ScriptSiteKind::AssertionOfAssertion => {
            "an assertion through another assertion forces an unrelated type, fix the types or check the value at runtime"
        }
        ScriptSiteKind::NonNullAssertion => {
            "`!` asserts a value is present without checking, narrow it or handle the absent case"
        }
        ScriptSiteKind::SuppressionDirective => {
            "hides type errors, fix them or use `@ts-expect-error` with a reason"
        }
        ScriptSiteKind::EmptyCatch => {
            "empty catch swallows the error, handle it, rethrow it, or let it propagate"
        }
        ScriptSiteKind::ThrowWithoutCause => {
            "error thrown in a catch drops the caught error, pass it as the `cause`"
        }
        ScriptSiteKind::AsyncForEachCallback => {
            "`forEach` does not await an async callback, use `for…of` with `await` or `Promise.all`"
        }
        ScriptSiteKind::AsyncPromiseExecutor => {
            "an async Promise executor loses what it throws after its first `await`, make the enclosing function async"
        }
        ScriptSiteKind::JsonRoundTrip => {
            "`JSON.parse(JSON.stringify(…))` drops dates, maps, and `undefined`, use `structuredClone`"
        }
        ScriptSiteKind::TernaryInTernary => {
            "ternary nested in a ternary, use `if` statements or a lookup object"
        }
        ScriptSiteKind::ConsoleCall => "left in source, use the project's logger or remove it",
        ScriptSiteKind::EffectAssignsOneName => {
            "is only assigned by an `$effect`, declare it with `$derived`"
        }
        ScriptSiteKind::UnwrittenState => {
            "is `$state` that nothing writes, declare it with `const` and no rune"
        }
        ScriptSiteKind::UnbindablePropWrite => {
            "is a prop without `$bindable()`, so the parent overwrites this write: mark it bindable, call a callback prop, or copy it into `$state`"
        }
        ScriptSiteKind::StoreImport => {
            "a store in a component, use `$state` and `$derived`, or share state from a `.svelte.ts` module"
        }
        ScriptSiteKind::LegacySyntax => legacy_advice(site.detail.as_deref()),
        ScriptSiteKind::RawHtml => {
            "`{@html}` inserts markup unescaped, render the value as text or sanitize it first"
        }
    };
    match &site.detail {
        Some(spelling) => format!("`{spelling}` {advice}"),
        None => advice.to_string(),
    }
}
