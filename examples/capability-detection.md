# Capability Detection

Use [Pedant](../README.md) to see which operations a program might perform. `pedant capabilities` reports evidence from the source. `pedant gate` applies rules to that evidence.

## Usage

```bash
# Scan a source directory
pedant capabilities src

# Include scripts in the scan
pedant capabilities src scripts

# Pipe source and get JSON output
echo 'use std::net::TcpStream;' | pedant capabilities --stdin
```

Pedant searches directories recursively. It skips dot directories, `node_modules`, and directories with a `CACHEDIR.TAG` file, such as Cargo's `target/`. Pass a file directly to include it.

## Capabilities

| Capability | What triggers it |
|---|---|
| `network` | `std::net`, `tokio::net`, `reqwest`, `hyper`, `ureq`, `curl`, `tungstenite` imports; URL and IP string literals |
| `file_read` | `std::fs::read`, `tokio::fs::File::open`, `walkdir`, `glob` |
| `file_write` | `std::fs::write`, `std::fs::File::create`, `File::create_new`, `std::fs::remove_file`, `tempfile`, and other write-side fs functions |
| `process_exec` | `std::process::Command`, `tokio::process::Command`, `duct` |
| `env_access` | `std::env::var`, `var_os`, `vars`, `vars_os`, `dotenvy`, `envy` imports |
| `unsafe_code` | `unsafe` blocks, `unsafe fn`, `unsafe impl` |
| `ffi` | `extern` blocks, `#[link]` attributes, `libc`, `nix`, `winapi`, `windows_sys` imports |
| `crypto` | `ring`, `rustls`, `openssl`, `aes`, `sha2`, `hmac`, `ed25519_dalek`, `x25519_dalek` imports; PEM blocks, hex-encoded keys, base58 private keys, key prefixes, credential prefixes in string literals |
| `system_time` | `std::time::SystemTime`, `std::time::Instant`, `chrono`, `time` imports |
| `proc_macro` | `#[proc_macro]`, `#[proc_macro_derive]`, `#[proc_macro_attribute]` attributes |
| `dynamic_code` | JavaScript and TypeScript: `eval(…)`, `new Function(…)`, `Function(…)`, an import of `vm`, a `setTimeout` or `setInterval` given a string, and `import(…)` or `require(…)` of a computed name. Kotlin: `Class.forName(…)`, `MethodHandles.lookup()`, a class loader such as `URLClassLoader(…)`, an import of `javax.script`, and `@file:DependsOn` in a script |

Pedant also detects `dynamic_code` in other languages. Examples include Go's `plugin.Open`, Python's `eval` and computed imports, and Bash's `source <(…)` or `bash -c "$cmd"`.

## Output

Each finding includes the capability type, source location, and evidence (the import path, attribute, or literal that triggered detection).

```json
{
  "findings": [
    {
      "capability": "network",
      "location": {
        "file": "src/client.rs",
        "line": 3,
        "column": 1
      },
      "evidence": "reqwest::Client"
    },
    {
      "capability": "unsafe_code",
      "location": {
        "file": "src/ffi.rs",
        "line": 10,
        "column": 5
      },
      "evidence": "unsafe block"
    }
  ]
}
```

## Multi-Language Support

Beyond Rust, pedant detects capabilities in Python, JavaScript/TypeScript, Svelte, Go, Bash, and Kotlin. Pass any supported file to the CLI — language detection is automatic via file extension or shebang line.

```bash
# Scan a mixed project
pedant capabilities src scripts

# Gate rules evaluate per language and execution context by default
pedant gate src scripts

# Merge languages for combined gate evaluation (contexts stay apart)
pedant gate --cross-language src scripts
```

| Language | Extensions | Detection method |
|----------|-----------|-----------------|
| Python | `.py` | Tree-sitter AST + regex fallback |
| JavaScript | `.js`, `.jsx`, `.mjs`, `.cjs` | Tree-sitter AST + regex fallback |
| TypeScript | `.ts`, `.tsx`, `.mts`, `.cts` | Tree-sitter AST + regex fallback |
| Svelte | `.svelte` | Svelte grammar, then each region as JavaScript or TypeScript + regex fallback |
| Go | `.go` | Tree-sitter AST + regex fallback |
| Bash | `.sh`, `.bash`, `.zsh` | Tree-sitter AST + regex fallback |
| Kotlin | `.kt`, `.kts` | Tree-sitter AST + line-scan fallback |

Rust findings preserve the spelling and one-based location of each import (`import`) and expression (`code_site`). For example, `use std::fs::write as save` and `save(...)` produce separate findings for one capability. The call belongs to its enclosing function. A qualified reference to a function can also be evidence without a call. MCP findings include the column and the origin when known.

Explicit grouped and renamed imports follow lexical scope. Bare filesystem modules and the `File` type imply no operation. `ExitCode`, `exit` and `abort` imply no child process. Glob imports, conditional conflicts, cross-file re-exports and macro expansion can hide operations.

In Python, `import subprocess` gives `process_exec`. A call to `Y()` after `from X import Y` uses the rule for `X.Y`. Go's `import "net/http"` and Bash's `curl` both give `network`.

### JavaScript, TypeScript, and Svelte

Pedant treats `node:fs` and `fs` alike. The syntax tree distinguishes a `fetch` call from a comment, a string, or a call to `prefetch`.

| Operation | Capability |
| --- | --- |
| Write through an `fs`, `fs/promises`, or `fs-extra` binding | `file_write` |
| `new WebSocket(…)` or `navigator.sendBeacon(…)` | `network` |
| `Bun.spawn(…)` or `Deno.Command` | `process_exec` |
| `Deno.env` | `env_access` |
| `Date.now()`, `performance.now()`, or a bare `new Date()` | `system_time` |

In Svelte, each script's `lang` selects JavaScript or TypeScript. Markup expressions follow the instance script. Pedant treats literal attributes such as an image URL as strings. Findings name the region's language and the location in the original component. If parsing fails, Pedant scans the whole component with regular expressions.

### Python build scripts

Pedant treats `setup.py` as a build hook if it imports `setuptools` or `distutils`, or passes `cmdclass` to `setup()`. In that case, Pedant treats a URL literal as package metadata. A network call still gives a `network` finding. Other files named `setup.py` use the runtime rules.

### Kotlin and Gradle

Pedant recognizes `ProcessBuilder(…)`, `Runtime.getRuntime().exec(…)`, `System.getenv(…)`, and `Class.forName(…)` without explicit imports. It reports `file_read` for `readText()` unless it sees a `URL(…)` receiver, which gives `network`. A `java.io.File` or `Path` alone only names a path. If the grammar cannot parse the file, Pedant scans it line by line.

Gradle runs some Kotlin files at build time. Pedant assigns their findings to the `build_hook` context.

| File | Context |
|------|---------|
| a name that ends in `.gradle.kts` | `build_hook` |
| any file below a `buildSrc` directory | `build_hook` |
| a file that declares a class or object implementing `Plugin<Project>`, `Plugin<Settings>`, or `Plugin<Gradle>` | `build_hook` |
| any other `.kt` or `.kts` file | `runtime` |

An endpoint literal in a `build_hook` Kotlin file gives no `network` finding. A Gradle URL is configuration, such as a repository mirror, and Gradle resolves it. A network API call still gives `network`, and key material still gives `crypto`.

### Manifest Analysis

Package manifests are scanned for lifecycle hook capabilities:

| File | What's detected |
|------|----------------|
| `package.json` | `scripts` hooks (`preinstall`, `postinstall`, etc.) |
| `setup.py` | `cmdclass` overrides |
| `pyproject.toml` | Build backend references |
| `Makefile` / `justfile` | Recipe commands |
| `.go` files | `//go:generate` directives |

Capability-combination rules evaluate per group: one language in one execution context. Each hook finding carries its own context:

- `install_hook` for `package.json` hooks, which also carry the language `java_script`
- `build_hook` for `setup.py`, `pyproject.toml`, `Makefile`, `justfile`, and the Kotlin files that Gradle runs
- `generator` for `//go:generate`

A Rust file that reads an environment variable and a Python file that calls `requests` do not combine to trigger `env-access-network`. A Bash script and a `Makefile` recipe are both Bash. But one runs at runtime and one at build time, so they do not combine either.

Use `--cross-language` to merge languages for combined evaluation. Execution contexts stay apart in that mode too: an npm `postinstall` hook never joins the rules that judge a Rust proc macro. With `--semantic`, the gate judges Rust data flows in the Rust runtime group, even when that group holds no capability finding. The MCP server judges each crate the same way, without `--cross-language`.

## String Literal Analysis

Beyond import scanning, pedant inspects string literals for:

- **Hardcoded endpoints** — URLs (`http://`, `https://`, `ws://`, `wss://`), IPv4 addresses (e.g. `192.168.1.1:8080`), and IPv6 addresses (e.g. `[::1]:8080`). These produce `network` findings. Strings shorter than 8 characters are skipped.
- **PEM key material** — PEM-encoded keys and certificates (`-----BEGIN PRIVATE KEY-----`, `-----BEGIN CERTIFICATE-----`, etc.). These produce `crypto` findings.
- **Hex-encoded keys** — Pure hex strings at known private key sizes (64, 96, or 128+ chars). Covers Ed25519, X25519, AES-256, P-384, and combined keypair formats. These produce `crypto` findings.
- **Base58 private keys** — Bitcoin WIF keys (51-52 chars starting with 5/K/L) and Solana keypairs (64-88 base58 chars). These produce `crypto` findings.
- **Known key prefixes** — `AGE-SECRET-KEY-1` (age encryption), `xprv` (BIP32 extended private keys), `ed25519:` (NEAR protocol), `0x` + 64 hex chars (Ethereum-style private keys). These produce `crypto` findings.
- **Credential prefixes** — `AKIA` + 16 chars (AWS access key IDs), `ghp_`/`gho_`/`ghs_`/`ghr_` + 36 chars (GitHub tokens), `sk-`/`sk_live_`/`sk_test_` + 24+ chars (Stripe/OpenAI-style secrets). These produce `crypto` findings.

Evidence for key material longer than 40 characters is truncated (first 16 characters + `…` + last 4 characters), so pedant's output does not leak a full secret. PEM blocks are key material and are truncated too. Endpoint evidence shows the full string.

## Gate Rules

Gate rules evaluate capability profiles for suspicious combinations. Run with `pedant gate`:

```bash
pedant gate src
```

`pedant gate` takes exactly one input mode: a file list, `--stdin`, or one Cargo project through `--project <ROOT>`. The 25 capability and data-flow rules below run in file and stdin mode. Project mode runs the four module-boundary rules instead; see [Module Boundary Rules](#module-boundary-rules).

25 built-in rules across six categories:

**Compile-time execution** — build scripts and proc macros run at compile time with no sandboxing.

| Rule | Condition | Default Severity |
|------|-----------|-----------------|
| `build-script-network` | build_script + Network | deny |
| `build-script-exec` | build_script + ProcessExec | warn |
| `build-script-download-exec` | build_script + Network + ProcessExec | deny |
| `build-script-file-write` | build_script + FileWrite | warn |
| `proc-macro-network` | ProcMacro + Network | deny |
| `proc-macro-exec` | ProcMacro + ProcessExec | deny |
| `proc-macro-file-write` | ProcMacro + FileWrite | deny |

**Runtime capability combinations** — suspicious pairings of runtime capabilities.

| Rule | Condition | Default Severity |
|------|-----------|-----------------|
| `env-access-network` | EnvAccess + Network | info |
| `key-material-network` | Embedded key material + Network | warn |
| `network-dynamic-code` | Network + DynamicCode | warn |

**Data flow (taint tracking)** — requires `--semantic`. Tracks data from sources to sinks.

| Rule | Condition | Default Severity |
|------|-----------|-----------------|
| `env-to-network` | Environment variable → network sink | deny |
| `file-to-network` | File read → network sink | deny |
| `network-to-exec` | Network source → process execution | deny |

**Quality** — requires `--semantic`. Detects error handling and assignment issues.

| Rule | Condition | Default Severity |
|------|-----------|-----------------|
| `dead-store` | Value assigned then overwritten before read | warn |
| `discarded-result` | Result-returning function called without binding | warn |
| `partial-error-handling` | Result handled on some paths, dropped on others | warn |
| `swallowed-ok` | `.ok()` on Result where resulting Option is discarded | warn |
| `immutable-growable` | Vec or String never mutated after construction | info |

**Performance** — requires `--semantic`. Detects allocation and iteration waste.

| Rule | Condition | Default Severity |
|------|-----------|-----------------|
| `repeated-call` | Same function called with identical arguments | info |
| `unnecessary-clone` | Clone called but original never used | info |
| `allocation-in-loop` | Heap allocation inside loop body | info |
| `redundant-collect` | Collect followed immediately by re-iteration | info |

**Concurrency** — requires `--semantic`. Detects deadlock risks in async code.

| Rule | Condition | Default Severity |
|------|-----------|-----------------|
| `lock-across-await` | Lock guard held across .await point | deny |
| `inconsistent-lock-order` | Same locks acquired in different orders | deny |
| `unobserved-spawn` | Thread/task spawned with dropped JoinHandle | warn |

Configure in `.pedant.toml`:

```toml
[gate]
# Disable a rule
build-script-exec = false

# Override severity
env-access-network = "warn"

# To disable all gate rules, uncomment the next line.
# enabled = false
```

Exit codes: `0` clean or warn-only, `1` deny-level verdict, `2` error.

## Module Boundary Rules

`pedant gate --project <ROOT>` checks one Cargo project against its declared module boundaries. Pedant checks each workspace member's library, binary, and build script targets separately. Each result uses the label `<package-dir-or-dot>#<kind>:<target-name>`.

Examples, integration tests, benchmarks, and non-member path dependencies do not get separate results. Project mode excludes file arguments, `--stdin`, and `--cross-language`.

```bash
pedant gate --project .
pedant gate --project . --format json
pedant gate --project . --config ci/gate.toml
```

Judgment reads only relationships the selected tier proved: resolved `Call`, `Import`, `Implementation`, and `Reference` edges. Ambiguous candidates and Cargo dependency edges are excluded, so no blocking verdict rests on a guess.

| Rule | Condition | Default Severity |
|------|-----------|-----------------|
| `large-scc` | Cyclic component above `max-scc-members` | warn |
| `boundary-crossing-scc` | Cycle spans more than one declared module | deny |
| `misplaced-symbol` | Foreign-edge count and share both meet their thresholds | warn |
| `low-module-cohesion` | Enough outgoing edges, internal share below the threshold | warn |

Configure in `.pedant.toml`. Each rule key takes `false`, `true`, or a severity name; unknown keys, wrong types, out-of-range integers, and percentages above 100 are rejected.

```toml
[gate.module-boundary]
enabled = true
boundary-crossing-scc = "deny"
misplaced-symbol = "warn"

max-scc-members = 8
misplaced-symbol-min-foreign-edges = 3
misplaced-symbol-min-affinity-percent = 60
low-module-cohesion-min-outgoing-edges = 4
low-module-cohesion-min-percent = 50

max-nodes = 250000
max-references = 1000000
max-edges = 1000000
max-selected-edges = 1000000
```

Project mode resolves configuration in one order: an explicit `--config` path, read as written relative to the working directory; then `<project-root>/.pedant.toml`; then the global config; then the defaults. A missing file advances to the next source; any other failure is fatal.

Text and GitHub state the tier and every analyzed target before any verdict. JSON carries both in the same envelope, so a clean run stays observable in every format:

```
$ pedant gate --project .
analysis-tier: syntactic
target: ".#lib:demo"
warn: low-module-cohesion — internal-edge cohesion is below the configured threshold; target=".#lib:demo"; subject={"ordinal":5,"label":"demo::left","location":{"path":"src/lib.rs","line":1,"column":5}}; measurement={"kind":"low_module_cohesion","internal_edges":0,"boundary_edges":4}
```

JSON appends `analyzed_targets` after the existing envelope fields and attaches the triggering evidence to each verdict:

```json
{
  "analysis_tier": "syntactic",
  "had_error": false,
  "gate_verdicts": [
    {
      "rule": "boundary-crossing-scc",
      "severity": "deny",
      "rationale": "cycle crosses declared module partitions",
      "evidence": {
        "domain": "module_boundary",
        "evidence": {
          "target": ".#lib:demo",
          "subject": { "ordinal": 4, "label": "scc::demo::left::up", "location": { "path": "src/left.rs", "line": 2, "column": 8 } },
          "measurement": {
            "kind": "component",
            "cyclic": true,
            "members": [
              { "ordinal": 4, "label": "demo::left::up", "location": { "path": "src/left.rs", "line": 2, "column": 8 } },
              { "ordinal": 7, "label": "demo::right::down", "location": { "path": "src/right.rs", "line": 2, "column": 8 } }
            ],
            "partitions": [
              { "ordinal": 5, "label": "demo::left", "location": { "path": "src/lib.rs", "line": 1, "column": 5 } },
              { "ordinal": 6, "label": "demo::right", "location": { "path": "src/lib.rs", "line": 2, "column": 5 } }
            ]
          }
        }
      }
    }
  ],
  "analyzed_targets": [".#lib:demo"]
}
```

File and stdin output keeps its exact previous bytes, because absent evidence is omitted.

Exit codes: `0` clean or advisory-only, `1` deny-level verdict, `2` any project, snapshot, resolution, graph, analysis, projection, or write failure — with no verdict and no success payload.

## Attestation

Attestation wraps a capability profile with crate identity and a SHA-256 source hash for reproducibility:

```bash
pedant attestation --crate-name my-crate --crate-version 0.1.0 src

# From stdin
echo 'use std::net::TcpStream;' | pedant attestation --stdin --crate-name test --crate-version 0.1.0
```

Output:

```json
{
  "spec_version": "0.1.0",
  "source_hash": "a1b2c3...",
  "crate_name": "my-crate",
  "crate_version": "0.1.0",
  "analysis_tier": "syntactic",
  "timestamp": 1741737600,
  "profile": {
    "findings": [...]
  }
}
```

The `analysis_tier` field is `"syntactic"` for default analysis or `"semantic"` when `--semantic` is used (type resolution via rust-analyzer). The source hash covers all analyzed file contents in deterministic (sorted path) order.

## Build Scripts

Build scripts (`build.rs` or custom paths from `Cargo.toml`'s `[package].build`) are automatically discovered and analyzed. Findings from build scripts carry `"execution_context": "build_hook"` in the JSON output, distinguishing compile-time capabilities from runtime capabilities. The `location.file` field identifies which file triggered each finding.

Build script discovery works by walking up from each source file to find a `Cargo.toml`, then checking for the build script path. Each crate root is only scanned once, even when multiple source files are passed.

## Diffing

Compare two capability profiles or attestations to see what changed:

```bash
# Diff two bare profiles
pedant diff old_profile.json new_profile.json

# Diff two attestations (profiles are extracted automatically)
pedant diff old_attestation.json new_attestation.json

# Mix formats — one attestation, one bare profile
pedant diff attestation.json profile.json
```

Output:

```json
{
  "added": [
    {
      "capability": "file_read",
      "location": { "file": "src/lib.rs", "line": 1, "column": 1 },
      "origin": "import",
      "evidence": "std::fs::read"
    }
  ],
  "removed": [
    {
      "capability": "network",
      "location": { "file": "src/lib.rs", "line": 1, "column": 1 },
      "origin": "import",
      "evidence": "std::net::TcpStream"
    }
  ],
  "new_capabilities": ["file_read"],
  "dropped_capabilities": ["network"]
}
```

Across all languages, `added` and `removed` include changed endpoint literals. A literal alone neither establishes nor retains the `network` kind in `new_capabilities` or `dropped_capabilities`. A first network API import or call still triggers an upgrade alert when a URL was already present. Legacy findings without an origin still count. Profiles and gates retain the literal evidence. A literal-only change still exits 1. Compare both revisions with the same analyzer and review baseline changes.

Exit codes: `0` no changes, `1` differences found, `2` error.

Format detection uses the `spec_version` key as a discriminant — files containing it are parsed as attestations, others as bare profiles.

## Semantic Analysis

With the `semantic` feature enabled (`cargo install pedant --features semantic`), pedant resolves types through aliases using rust-analyzer's analysis engine. This eliminates false positives where type aliases hide the real type:

- `type Handle = Arc<Inner>` — `clone()` on `Handle` is correctly identified as a cheap refcount bump
- `type MyMap = HashMap<K, V>` — default hasher check fires through the alias
- `use reqwest as http` — capability detection resolves the alias to its canonical path

```bash
pedant capabilities --semantic src
```

Semantic analysis requires a Cargo workspace. For file scans, Pedant can fall back to syntax if it cannot load the workspace. In project mode, `pedant gate --semantic --project .` must resolve every target in one semantic context. If any target fails, Pedant exits with code 2 and emits no verdict.

## MCP Server

Configure your MCP client to launch `pedant-mcp` in the Cargo workspace. For Claude Code, run these commands.

```bash
cargo install pedant-mcp

claude mcp add --transport stdio --scope user pedant -- pedant-mcp
```

For one project, replace `--scope user` with `--scope project`. Restart Claude Code after setup. The server finds the Cargo workspace from the working directory, indexes its crates, and watches for file changes.

Tools: `query_capabilities`, `query_gate_verdicts`, `query_violations`, `search_by_capability`, `explain_finding`, `audit_crate`, `find_structural_duplicates`.

For semantic analysis in the MCP server, set `PEDANT_SEMANTIC=1` before starting (requires the `semantic` feature to be compiled in).
