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

Use `none` to report comparison findings without failing on them. The `analysis-incomplete` status is advisory at every level. It can occur when an older baseline lacks complete capability analysis.

### Review a missing module

When a dependency cannot be verified, Pedant continues comparing the others. For example, the published `rustls-webpki` 0.103.17 archive declares a test helper but omits its source. Review the archive and the diagnostic before committing an exception to the workspace `.pedant.toml` beside `Cargo.lock`.

```toml
[[supply-chain.missing-module]]
crate = "rustls-webpki"
version = "0.103.17"
target-kind = "lib"
target = "webpki"
declared-in = "src/lib.rs"
module = "test_utils"
attempted = "src/test_utils.rs"
reason = "The published archive omits the test helper declared in src/lib.rs."
```

**The entire package remains unverified.** Pedant prints the reason and skips its hash comparison. A same-version change in another dependency still fails at the default threshold. Neither `init` nor `update` accepts exceptions. Incomplete input prevents all baseline writes and pruning.

Every field is required. Use the exact version, target kind (`lib`, `bin`, or `build-script`), name and package-relative paths. Each distinct missing declaration needs its own rule. A different version, an unreadable source, a parse error or a broken symlink remains a failure. If the source returns, verification automatically resumes for that package. Remove obsolete rules.

Upgrade the CLI and pinned Action together before adding rules. Older config readers may reject the section. Remove it before rolling back. Existing baseline files need no conversion.

### Inputs

The [action](../.github/actions/supply-chain-check/action.yml) also accepts `baseline-path` (default `.pedant/baselines`) and `debug-package` (unset by default). The corresponding CLI flags are `--baseline-path` and `--debug-package`.

## Outputs

The action exposes `status` and `report`. Status precedence is `hash-mismatch`, `new-capability`, `new-dependency`, `verification-incomplete`, `analysis-incomplete`, then `clean`. A stronger finding can coexist with a gap.

`report` points to JSON containing `findings` and, when present, `coverage_gaps`. Each gap identifies the failed stage, vendor directory, package name and version when known, whether it was `accepted`, and its `errors`. Matched errors carry the review `reason`. Inspect this array even when the command succeeds.

| Exit | Meaning |
| --- | --- |
| 2 | Any unaccepted gap, even with `none`, or an operational failure such as failed vendoring. A completed scan publishes its report even with rejected gaps. |
| 1 | A comparison meets the chosen threshold and there are no unaccepted gaps. |
| 0 | No unaccepted gaps or blocking findings. Reviewed gaps still appear as warnings. |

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
