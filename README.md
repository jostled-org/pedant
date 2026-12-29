# Pedant

[![crates.io](https://img.shields.io/crates/v/pedant)](https://crates.io/crates/pedant)
[![docs.rs](https://img.shields.io/docsrs/pedant-core)](https://docs.rs/pedant-core)
[![CI](https://github.com/jostled-org/pedant/actions/workflows/ci.yml/badge.svg)](https://github.com/jostled-org/pedant/actions/workflows/ci.yml)
[![downloads](https://img.shields.io/crates/d/pedant)](https://crates.io/crates/pedant)
[![dependencies](https://deps.rs/crate/pedant/latest/status.svg)](https://deps.rs/crate/pedant)
[![license](https://img.shields.io/crates/l/pedant)](LICENSE-MIT)

Pedant is a static analysis toolkit for code review. It finds evidence of what code can do, such as reading files, running commands, or connecting to a server. You can compare those capabilities across dependency updates, enforce project rules, and trace calls back to their definitions.

## Choose a tool

| Task | Tool | Interface |
| --- | --- | --- |
| Review a change, check style, or verify Cargo dependencies | [`pedant`](#try-pedant) | CLI and [GitHub Actions](docs/ci.md) |
| Find a definition or see who calls it | [`pedant-snippet`](#navigate-a-repository) | CLI, Rust library, and MCP server |
| Ask an AI assistant about findings in a Cargo workspace | [`pedant-mcp`](#connect-an-ai-assistant) | MCP server |

## Try Pedant

Install the CLI with Rust 1.98 or later. The `gate` command checks the capabilities it finds against a set of rules. Try it on a function that reads a server address and opens a connection.

```bash
cargo install pedant

pedant gate --stdin <<'RS'
fn connect() -> std::io::Result<std::net::TcpStream> {
    let addr = std::env::var("SERVER_ADDR").unwrap_or_default();
    std::net::TcpStream::connect(addr)
}
RS
```

```text
info: env-access-network — Reading environment variables and accessing network — review for credential harvesting
```

With the default rules, Pedant flags the combination of environment access and networking. It cannot tell you whether the program sends a secret. In this example, `SERVER_ADDR` supplies the destination. An `info` verdict leaves the exit status at zero.

To see the evidence, replace `gate` with `capabilities` in the command above. The JSON points to `std::env::var` on line 2 and `TcpStream::connect` on line 3.

## Review a project

Run these commands from a project root. Replace `src` with the files or directories you want to review. Pedant searches directories recursively.

| Question | Command | What to look for |
| --- | --- | --- |
| What can this code do? | `pedant capabilities src` | [Findings](examples/capability-detection.md) with file, line, and evidence |
| Which combinations need review? | `pedant gate src` | [Gate rules](examples/capability-detection.md#gate-rules) and their severity |
| Where does the code break our conventions? | `pedant check src` | [Style checks](docs/style-checks.md) such as nested conditions and discarded errors |
| Do cycles cross Rust module boundaries? | `pedant gate --project .` | [Module boundary verdicts](examples/capability-detection.md#module-boundary-rules) for each Cargo target |
| What changed between scans? | `pedant diff before.json after.json` | [Changes](examples/capability-detection.md#diffing) in evidence and capabilities |

For `check` and `gate`, a denial exits with code 1. An analysis error exits with code 2. Use [`.pedant.toml`](docs/configuration.md) to enable checks, adjust thresholds, and set rule severity.

### Review a dependency update

In a Cargo workspace, start with dependencies you have reviewed. Run `pedant supply-chain init` once and commit the generated `.pedant/baselines/` directory.

After a lockfile change, run `pedant supply-chain verify --fail-on new-dependency`. This flags new dependencies, new capabilities, and changes to the hashed source of the same version. Review the findings before accepting a new baseline with `pedant supply-chain update`.

If one dependency cannot be verified, Pedant still checks the others. An unaccepted gap exits with code 2 even under `--fail-on none`. The [supply chain guide](examples/supply-chain-check.md#review-a-missing-module) explains how to review a specific missing module and see which package remains unchecked.

## Navigate a repository

```bash
cargo install pedant-snippet
pedant-snippet search connect --mode exact --format text
```

Run the search in the repository you want to explore. Each match identifies a file, line range, declaration kind, qualified name, and ID. The [navigation guide](docs/navigation.md) walks from a search result to its callers and explains when a call is uncertain.

## Connect an AI assistant

Both servers use the Model Context Protocol (MCP) over standard input and output. Configure your client to launch the [navigation server](docs/navigation.md#connect-an-mcp-client) with `pedant-snippet mcp --root .` in the repository.

For capability findings, gate verdicts, and style checks, install the [analysis server](examples/capability-detection.md#mcp-server).

```bash
cargo install pedant-mcp
```

Set the client command to `pedant-mcp` and the working directory to your Cargo workspace.

## Language support

| Language | Style and capability checks | Definitions and callers |
| --- | --- | --- |
| Rust, Python, JavaScript, TypeScript, Go, Bash, Kotlin | Yes | Yes |
| Svelte | Yes | No |
| C++, CUDA, HIP, Java, C# | No | Yes |

The table describes the default builds on `main`. For changes that have yet to reach crates.io, follow the [source build instructions](docs/navigation.md#build-from-source).

For Rust type resolution and data flow analysis, install the [semantic feature](examples/capability-detection.md#semantic-analysis).

```bash
cargo install pedant --features semantic
pedant gate --semantic src
```

## Inside the workspace

The [workspace](Cargo.toml) contains three tools and five supporting libraries.

| Crate | Responsibility |
| --- | --- |
| [`pedant-types`](pedant-types/) | Shared types for findings, source locations, and symbols |
| [`pedant-syntax`](pedant-syntax/) | Language detection, parsing, and declaration boundaries |
| [`pedant-lang`](pedant-lang/) | Capability detection for languages other than Rust |
| [`pedant-core`](pedant-core/) | Rust analysis, style checks, rule evaluation, and symbol resolution |
| [`pedant-graph`](pedant-graph/) | Call graphs, dependency paths, and cycle analysis |

[CLI migration guide](docs/migrating-from-flat-cli.md) · [Claude Code hook](examples/pedant-claude-code-hook.md) · [Changelog](./CHANGELOG.md)

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
