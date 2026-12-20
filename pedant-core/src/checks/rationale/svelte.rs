//! The rationales of checks that judge a Svelte component or a rune module.

use crate::violation::CheckRationale;

pub(in crate::checks) const EFFECT_AS_DERIVED: CheckRationale = CheckRationale {
    problem: "An effect that only assigns a value from others runs after the render, so the value is stale for one frame and every read of it pays a second update. Svelte cannot see the dependency at compile time.",
    fix: "Declare the value with `$derived(expression)`, or `$derived.by(() => …)` for a body.",
    exception: "None. An effect that also does other work is not flagged.",
    llm_specific: true,
};

pub(in crate::checks) const STATE_NEVER_WRITTEN: CheckRationale = CheckRationale {
    problem: "Reactive state that is never assigned never changes, so the rune adds a signal and its tracking for a constant, and tells the reader to expect a change that never comes.",
    fix: "Declare it with `const` and no rune. Objects and arrays are not flagged, because a method call can change them.",
    exception: "None.",
    llm_specific: true,
};

pub(in crate::checks) const UNBINDABLE_PROP_WRITE: CheckRationale = CheckRationale {
    problem: "A prop the parent owns is overwritten the next time the parent renders, so a local write to it is lost without warning, and the parent never learns of it.",
    fix: "Mark the prop `$bindable()` and bind it in the parent, call a callback prop, or copy the prop into local `$state`.",
    exception: "None.",
    llm_specific: true,
};

pub(in crate::checks) const STORE_IN_COMPONENT: CheckRationale = CheckRationale {
    problem: "In Svelte 5 a component's own reactive values are runes. A store adds subscriptions, the `$store` prefix, and a second model of reactivity for state that `$state` and `$derived` hold directly.",
    fix: "Use `$state` and `$derived` in the component, and a `.svelte.js` or `.svelte.ts` module for state that components share. A component's `<script module>` is not flagged.",
    exception: "A component that subscribes to a library's store, kept in a path override that records why.",
    llm_specific: true,
};

pub(in crate::checks) const SVELTE_LEGACY_SYNTAX: CheckRationale = CheckRationale {
    problem: "`export let`, `$:`, `on:` directives, slots, `createEventDispatcher`, and `$$props` are the Svelte 4 model. A component that uses them runs in legacy mode, and mixing them with runes is an error.",
    fix: "Use `$props()`, `$derived` or `$effect`, event attributes such as `onclick`, snippets with `{@render}`, callback props, and rest props.",
    exception: "A component mid-migration, kept in a path override that records why.",
    llm_specific: true,
};

pub(in crate::checks) const RAW_HTML: CheckRationale = CheckRationale {
    problem: "`{@html}` inserts a string as markup with no escaping. Any part of it that a user controls can run script in the page.",
    fix: "Render the value as text with `{value}`, or sanitize it with a vetted sanitizer before it reaches `{@html}`. A string literal is not flagged.",
    exception: "Markup the build produces from trusted sources, kept in a path override that records why.",
    llm_specific: false,
};
