# Configure Pedant

Save the rules your team shares in `.pedant.toml` at the project root. Run [Pedant](../README.md) from that directory.

## Choose a configuration file

For checks and gates, Pedant uses the first file it finds in this order.

1. The file you pass with `--config`.
2. `.pedant.toml` in the working directory. For `gate --project <ROOT>`, Pedant looks in `<ROOT>`.
3. `$XDG_CONFIG_HOME/pedant/config.toml`. If `XDG_CONFIG_HOME` is unset, empty, or relative, Pedant uses `~/.config/pedant/config.toml`.

Project settings replace the global file. Compare the [project example](../examples/project-config.toml) with the [global example](../examples/global-config.toml).

`supply-chain verify` reads [missing-module exceptions](../examples/supply-chain-check.md#review-a-missing-module) only from a regular `.pedant.toml` beside the workspace lockfile. Global rules and path overrides cannot authorize an exception. A missing file gives verification an empty rule set. A symlink, unreadable file or invalid configuration stops verification before Cargo runs.

## Set a project policy

This example lowers the nesting limit from three to two. It forbids `.unwrap()` and `.expect(…)` in production code and allows both in tests. It also raises the [quick start](../README.md#try-pedant) verdict from `info` to `warn`.

```toml
max_depth = 2
forbid_else = true
check_clone_in_loop = true

[forbid_calls]
enabled = true
patterns = [".unwrap()", ".expect(*)"]

[gate]
env-access-network = "warn"

[overrides."tests/**"]
max_depth = 5

[overrides."tests/**".forbid_calls]
enabled = false
```

```bash
pedant check --config .pedant.toml src tests
pedant gate --config .pedant.toml src
```

Use `deny` to fail the gate, `warn` or `info` to report a finding, and `false` to disable a rule. See the [gate rules](../examples/capability-detection.md#gate-rules) for defaults. For Cargo project checks, see [module boundary rules](../examples/capability-detection.md#module-boundary-rules).

## Enable more style checks

Place these keys **above** the first table header in `.pedant.toml`. The example enables four structural checks with their default thresholds.

```toml
check_long_function_body = true
max_function_body_lines = 120
check_large_source_file = true
source_file_warn_lines = 500
source_file_deny_lines = 1000
check_high_method_count = true
max_methods = 40
check_module_root_definitions = true
```

For language-specific [style checks](style-checks.md), use the corresponding switch. For example, `explicit-any` uses `check_explicit_any`.

```toml
# JavaScript, TypeScript, and Svelte
check_explicit_any = true
check_empty_catch = true
check_console_log = true
check_svelte_legacy_syntax = true
check_raw_html = true

# Kotlin, Go, Python, and Bash
check_not_null_assertion = true
check_swallowed_cancellation = true
check_discarded_error = true
check_blocking_in_async = true
check_unchecked_cd = true
```

## Resolve conflicting settings

Pedant applies the longest matching override pattern to each file. A narrower override must repeat any settings it needs from a broader one. A discovered `build.rs` uses its own path.

Command-line flags take priority over file settings and path overrides. A threshold flag such as `--max-function-body`, `--max-methods`, `--max-source-file-lines`, or `--warn-source-file-lines` also enables the check.

If you pass both a threshold and a `--no-` flag for the same check, the latter disables it. Run `pedant check --help` for the full list.
