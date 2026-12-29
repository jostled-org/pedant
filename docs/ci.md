# Run Pedant in GitHub Actions

Use [Pedant](../README.md) to check source changes on pull requests. For Cargo projects, you can also compare dependency source with a reviewed baseline.

## Check source changes

Save this workflow as `.github/workflows/pedant.yml`. It assumes the project keeps its source in `src/`.

```yaml
name: Pedant
"on":
  pull_request:

permissions:
  contents: read

jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - uses: dtolnay/rust-toolchain@29eef336d9b2848a0b548edc03f92a220660cdb8
      - name: Check style and structure
        uses: jostled-org/pedant/.github/actions/pedant-check@e0766a83edfabb932a78bb7e8106d7b3e8962d4a
        with:
          paths: src
      - name: Evaluate capability rules
        uses: jostled-org/pedant/.github/actions/pedant-gate@e0766a83edfabb932a78bb7e8106d7b3e8962d4a
        with:
          paths: src
```

Each action builds the CLI from the pinned Pedant commit with `cargo build --release --locked`. Update the Pedant pins together when you upgrade. The CLI reads your [project configuration](configuration.md).

Both actions accept space-separated paths such as `src scripts`. Pedant walks directories recursively. For a workspace, set `working-directory` to its root and pass paths relative to that directory.

- [`pedant-check`](../.github/actions/pedant-check/action.yml) annotates the affected lines. Include the whole source tree for checks that compare files.
- [`pedant-gate`](../.github/actions/pedant-gate/action.yml) reports verdicts for a group of findings. Pass the crate's normal sources so Pedant discovers `build.rs`. If you pass `build.rs` directly, Pedant treats it as ordinary source.

Warnings leave the step green. A denial fails it with exit code 1. An analysis error exits with code 2.

To reproduce the annotations locally, run these commands with the same paths.

```bash
pedant check --format github src
pedant gate --format github src
```

To check [Cargo module boundaries](../examples/capability-detection.md#module-boundary-rules), run `pedant gate --project . --format github` separately.

## Verify Cargo dependencies

Review your current dependencies, run `pedant supply-chain init` locally, and commit `.pedant/baselines/`. Then append this step to the job.

```yaml
      - name: Verify dependency baselines
        uses: jostled-org/pedant/.github/actions/supply-chain-check@e0766a83edfabb932a78bb7e8106d7b3e8962d4a
        with:
          fail-on: new-dependency
```

The [supply chain action](../.github/actions/supply-chain-check/action.yml) defaults to blocking changes in hashed source for the same package version. The example also blocks new capabilities and new dependencies.

When the check fails, inspect the report before updating the baseline. On revisions with [coverage reporting](../examples/supply-chain-check.md#outputs), inspect `coverage_gaps` even when the status names a stronger finding. Give the reporting step `if: always()` so it can read results on failure. Upgrade the pinned Action and local readers to a revision that supports the policy before adding missing-module exceptions.
