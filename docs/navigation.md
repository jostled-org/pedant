# Find definitions and callers

[Pedant](../README.md) ships `pedant-snippet` as a command-line tool, a Rust library, and a Model Context Protocol (MCP) server. The index reads repository files without writing to them, starting other programs, opening sockets, or contacting a language server.

## Build from source

This guide covers the default features on `main`. From the root of a Pedant checkout, install the tool you need.

```bash
cargo install --path pedant-snippet --locked
cargo install --path pedant --locked
cargo install --path pedant-mcp --locked
```

For a published release, use the [installation commands](../README.md#choose-a-tool) in the README. Earlier releases may support fewer languages.

## Walk from a name to its callers

Start in an empty directory. Save these two functions as `prices.py`.

```python
def subtotal(items):
    return sum(items)

def total(items, shipping):
    return subtotal(items) + shipping
```

### 1. Locate the definition

```bash
pedant-snippet search subtotal --mode exact --format text
pedant-snippet outline prices.py --format text
pedant-snippet at prices.py 5 --format text
```

The search returns the definition on lines 1–2. The outline shows both functions. Line 5 belongs to `total`, so `at` returns its source.

### 2. Read the exact declaration

JSON is the default output. Each search match has a handle with an index revision and a numeric ID. The following Bash example uses `jq` to select the declaration in `prices.py`.

```bash
match=$(pedant-snippet search subtotal --mode exact |
  jq -er '.result[] | select(.path == "prices.py") | .handle')
revision=$(jq -r '.revision' <<< "$match")
id=$(jq -r '.id' <<< "$match")
pedant-snippet read "$revision" "$id" --format text
```

Use both parts of the handle together. If the index changes, repeat the search to get a fresh handle.

### 3. Find callers

```bash
pedant-snippet relations "$revision" "$id" \
  --direction incoming --max-depth 1 --edge-kind call \
  --certainty resolved --certainty possible
```

The result contains one resolved call from `total` to `subtotal`. For callees, start at `total` and change the direction to `outgoing`. Use `both` for both directions.

All commands default to the working directory. To inspect another repository, pass the same `--root` path to each command. Use `pedant-snippet list-projects` to see the projects and their IDs. A declaration can belong to several projects. Supply `--project-id` to limit a relation query to one of them.

## Interpret a partial answer

In the example, Pedant can see both ends of the call from `total` to `subtotal`. That edge has `certainty: resolved`. The index has no definition for Python's built-in `sum`, so that call appears under `unresolved` with the reason `missing_definition`.

An edge with `certainty: possible` identifies a candidate. Overloads, templates, macros, and dynamic dispatch can leave several candidates or none.

| JSON field | Meaning |
| --- | --- |
| `call_gaps` | Why a returned call is uncertain |
| `unresolved` | Reference sites with no linked target |
| `incoming_gaps` | Reasons the requested declaration may have other callers, even when the filter hides possible calls |
| `unassigned_calls` | Project-wide counts of unlinked calls by reason for the local resolvers. These counts do not identify a particular target. |

JSON omits empty warning fields. Text output lists incoming reasons after the unresolved count, then per-call reasons and project counts.

For example, a Rust attribute macro can generate a method that calls a function. Pedant can report a possible call to the attributed function without expanding the macro. A direct call keeps its own certainty. Check coverage and gaps before concluding that a declaration has no callers.

## Language support

The default build supports search, outline, exact reads, point lookup, callers, and callees for all the languages below.

| Language | Files | Graph feature | How Pedant finds targets |
| --- | --- | --- | --- |
| Rust | `.rs` | `graph-rust` | Cargo targets and their module trees |
| Go | `.go` | `graph-go` | Packages in Go modules |
| TypeScript | `.ts`, `.tsx`, `.mts`, `.cts` | `graph-ecmascript` | Local declarations, relative imports and re-exports. JSX components are references |
| JavaScript | `.js`, `.jsx`, `.mjs`, `.cjs` | `graph-ecmascript` | Local declarations, relative imports and literal CommonJS bindings |
| Python | `.py` | `graph-python` | Lexical scopes and local package imports under the nearest `pyproject.toml` or repository root |
| C++ | `.cpp`, `.cc`, `.cxx`, `.C`, `.hpp`, `.hh`, `.hxx`, `.ipp`, `.inl` | `graph-cpp` | Qualified names and quoted includes. Only an included `.h` joins the graph |
| CUDA | `.cu`, `.cuh` | `graph-cuda` | C++ lookup plus kernel launches |
| HIP | `.hip` | `graph-hip` | CUDA-compatible launches. A literal kernel passed to `hipLaunchKernelGGL` is a possible target |
| Java | `.java` | `graph-java` | Packages, classes and explicit imports within a Java source set |
| Kotlin | `.kt`, `.kts` | `graph-kotlin` | Packages, classes, objects and renamed imports within a Kotlin source set |
| C# | `.cs` | `graph-csharp` | Namespaces, partial types and imports under the nearest `.csproj` |
| Bash | `.sh`, `.bash`, `.zsh` | `graph-bash` | Shell functions and literal `source` or `.` paths. Runtime working directories make sourced calls possible |

Without a manifest, local lookup groups indexed files by directory or repository root. It needs evidence from scope, imports, or includes. An unrelated script can define a function with the same name without becoming a target.

For JavaScript and TypeScript, Pedant reads `files`, `include`, `exclude`, and `compilerOptions.allowJs` from the nearest configuration. It accepts comments and trailing commas. For C#, the project file sets a boundary. Pedant does not evaluate MSBuild, install packages, or resolve bindings between languages.

A build with only `lang-*` features exposes the first five commands below. In a mixed build, `syntax_only` means the declaration has no graph project.

## Connect an MCP client

Configure a stdio client to launch `pedant-snippet mcp --root .` from the repository. The server updates its index when files change. For Claude Code, register it with this command.

```bash
claude mcp add --transport stdio --scope user pedant-snippet -- pedant-snippet mcp --root .
```

The CLI and MCP server use the same library operations and return the same JSON for the same query and index.

| Command | Tool | Answers |
| --- | --- | --- |
| `list-projects` | `list_projects` | Which projects did the index find? |
| `search` | `search_symbols` | Where is this name defined? |
| `outline` | `outline_file` | Which declarations does this file contain? |
| `read` | `read_structure` | What is the exact source of this declaration? |
| `at` | `structure_at` | Which declaration encloses this position? |
| `relations` | `query_relations` | Which declarations call or reference this one? |
| `path` | `find_path` | What is the shortest path between two declarations? |
| `graph` | `analyze_graph` | What does a graph analysis show for this project? |

For capability findings, gate verdicts, and style violations, use [`pedant-mcp`](../examples/capability-detection.md#mcp-server).
