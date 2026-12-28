# Review Cargo dependency changes

Run `pedant supply-chain verify` to compare the Rust source in your dependencies with a baseline you trust. Use the same check in [GitHub Actions](../docs/ci.md#verify-cargo-dependencies) to review changes on pull requests.

## How it works

Pedant runs `cargo vendor` for the dependencies in `Cargo.lock`. For each package, it starts at the library, binary, and build script entry points. It follows `mod` declarations and hashes the reachable Rust files with SHA-256.

The hash excludes package metadata, Cargo checksum files, and Rust files outside the module graph. For example, an unreferenced test fixture under `src/` can change without affecting the hash.

## Trust model

The first baseline records the dependencies you have today. If one already contains unwanted code, future comparisons will treat that code as part of the baseline. Review the source and [capability findings](capability-detection.md) before you accept it.

## Setup

From the workspace root, run the following commands with [Pedant](../README.md#try-pedant) and Cargo installed.

```bash
pedant supply-chain init
pedant supply-chain verify --fail-on new-dependency
```

Pedant writes an [attestation](capability-detection.md#attestation) for each package. Each file records the package name, version, source hash, and capability profile.

```text
.pedant/baselines/
  cargo/
    serde/1.0.228.json
    tokio/1.44.2.json
    reqwest/0.12.18.json
```

Commit `.pedant/baselines/` alongside `Cargo.lock`. Keep the local CLI and the [CI workflow](../docs/ci.md) on the same Pedant revision.

## Workflow

### Dependency update

Update the dependency and compare it with the current baseline.

```bash
cargo update -p serde
pedant supply-chain verify --fail-on new-dependency
```

A version bump alone can pass. If a parser gains network access, check which import or call introduced it. For a new dependency, review the whole profile.

Once you accept the changes, refresh the baselines.

```bash
pedant supply-chain update
pedant supply-chain verify --fail-on new-dependency
```

`update` also removes baselines for old versions and crates that left the tree. Review the diff and commit the baselines with the lockfile.

### Same version, different source

```text
=== Supply Chain Check: 1 finding(s) ===
::error::[cargo] chrono@0.4.44 — content changed (baseline: 95efb4cf... current: deadbeef...)
```

This means the source hash changed for the same package version. A moved version tag is one possible cause. Check which files changed before you replace a baseline.

## Configuration

### Fail-on levels

Pass `--fail-on` to the CLI or set `fail-on` in the action. Each threshold includes all findings listed above it.

| Level | What fails the check |
| --- | --- |
| `hash-mismatch` (default) | Source changes for the same name and version |
| `new-capability` | Also fails when an existing dependency gains a capability |
| `new-dependency` | Also fails when a dependency has no baseline |

Use `none` to report findings without failing on them. The `analysis-incomplete` status is advisory at every level. Inspect the report to see which parts of the scan were incomplete.

### Inputs

The [action](../.github/actions/supply-chain-check/action.yml) also accepts `baseline-path` (default `.pedant/baselines`) and `debug-package` (unset by default). The corresponding CLI flags are `--baseline-path` and `--debug-package`.

## Outputs

The action exposes `status` and `report`. The status gives the most severe finding or `clean`. The report points to a JSON file with all findings.

To read the status in a later step, give the verification step `id: supply-chain` and use this step after it.

```yaml
- name: Show verification status
  if: always()
  env:
    STATUS: ${{ steps.supply-chain.outputs.status }}
  run: echo "$STATUS"
```

## Debugging mismatches

To compare local and CI inputs for a crate, pass its name.

```bash
pedant supply-chain verify --debug-package cc
```

Pedant prints the crate version, aggregate `source_hash`, and each hashed file's relative path, byte length, and SHA-256 digest. Compare both runs with the same Pedant revision and lockfile.
