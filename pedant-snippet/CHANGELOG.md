# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.11.0](https://github.com/jostled-org/pedant/compare/pedant-snippet-v0.10.0...pedant-snippet-v0.11.0) - 2026-12-29

### Fixed

- *(supply-chain)* [**breaking**] keep verifying independent dependencies

## [0.10.0](https://github.com/jostled-org/pedant/compare/pedant-snippet-v0.9.0...pedant-snippet-v0.10.0) - 2026-12-29

### Added

- *(snippet)* [**breaking**] support navigation and call graphs in 12 languages

### Fixed

- correct rust capability evidence and attribute macro callers

### Other

- introduce pedant with a quick start and focused guides
- name Jostled, LLC in copyright notices and ship both licenses

### Changed

- [**breaking**] Add local project authorities, callers and callees for ten languages. Enable every producer by default. Report possible call reasons and counts of unassigned calls. Refresh revision handles and cursors.
- Report possible Rust callers through attribute-generated paths. Incoming call queries expose `incoming_gaps` in JSON and a final gap column in text. Refresh revision handles and cursors after upgrading.

## [0.9.0](https://github.com/jostled-org/pedant/compare/pedant-snippet-v0.8.0...pedant-snippet-v0.9.0) - 2026-12-20

### Added

- [**breaking**] check go, python, and bash style and read their runtime code
- [**breaking**] check kotlin style and index kotlin in pedant-snippet

### Fixed

- *(kotlin)* end text-tier names at any non-identifier character

## [0.8.0](https://github.com/jostled-org/pedant/compare/pedant-snippet-v0.7.2...pedant-snippet-v0.8.0) - 2026-12-20

### Added

- [**breaking**] detect capabilities in kotlin and bound deeply nested sources

## [0.7.2](https://github.com/jostled-org/pedant/compare/pedant-snippet-v0.7.1...pedant-snippet-v0.7.2) - 2026-12-10

### Other

- update Cargo.lock dependencies

## [0.7.1](https://github.com/jostled-org/pedant/compare/pedant-snippet-v0.7.0...pedant-snippet-v0.7.1) - 2026-12-09

### Other

- updated the following local packages: pedant-syntax, pedant-core, pedant-graph

## [0.7.0](https://github.com/jostled-org/pedant/compare/pedant-snippet-v0.6.2...pedant-snippet-v0.7.0) - 2026-12-08

### Added

- [**breaking**] add JS, TS and Svelte style checks and a dynamic_code capability

### Fixed

- [**breaking**] confine file opens, judge gates per language, split enrichment

## [0.6.2](https://github.com/jostled-org/pedant/compare/pedant-snippet-v0.6.1...pedant-snippet-v0.6.2) - 2026-12-05

### Other

- *(deps)* update workspace dependencies

## [0.6.1](https://github.com/jostled-org/pedant/compare/pedant-snippet-v0.6.0...pedant-snippet-v0.6.1) - 2026-10-24

### Fixed

- *(snippet)* never publish an index of a tree that never existed

### Other

- add downloads and dependencies badges to the readmes

## [0.6.0](https://github.com/jostled-org/pedant/compare/pedant-snippet-v0.5.1...pedant-snippet-v0.6.0) - 2026-10-24

### Fixed

- *(ci)* allow zlib license and keep tokio net out of pedant-snippet

### Other

- *(deps)* [**breaking**] update workspace dependencies and raise MSRV to 1.98

## [0.5.1](https://github.com/jostled-org/pedant/compare/pedant-snippet-v0.5.0...pedant-snippet-v0.5.1) - 2026-08-31

### Other

- updated the following local packages: pedant-core, pedant-graph

## [0.5.0](https://github.com/jostled-org/pedant/compare/pedant-snippet-v0.4.1...pedant-snippet-v0.5.0) - 2026-08-30

### Added

- [**breaking**] implement code-intelligence-index-and-surfaces

### Fixed

- *(ci)* repair hosted verification boundaries

## [0.4.1](https://github.com/jostled-org/pedant/compare/pedant-snippet-v0.4.0...pedant-snippet-v0.4.1) - 2026-08-23

### Other

- updated the following local packages: pedant-syntax

## [0.4.0](https://github.com/jostled-org/pedant/compare/pedant-snippet-v0.3.0...pedant-snippet-v0.4.0) - 2026-08-18

### Added

- [**breaking**] implement module-boundary-integrity

## [0.2.0](https://github.com/jostled-org/pedant/compare/pedant-snippet-v0.1.0...pedant-snippet-v0.2.0) - 2026-08-02

### Fixed

- [**breaking**] consume pedant-syntax 0.2.0 so packaged builds use one pedant-types version

## [0.1.0](https://github.com/jostled-org/pedant/releases/tag/pedant-snippet-v0.1.0) - 2026-08-02

### Added

- [**breaking**] implement syntax-substrate-and-snippet-tool
- *(checks)* [**breaking**] count high-method-count across files, add scattered-inherent-impl
- *(checks)* [**breaking**] add feature-boundary check over Cargo metadata
- *(checks)* [**breaking**] add flat-module-family check
- *(checks)* [**breaking**] add project-level pass and conflicting-module-root check
- *(checks)* [**breaking**] add ungated-test-api check
- *(checks)* [**breaking**] add item-visibility-policy check
- *(checks)* [**breaking**] add forwarder-aware high-method-count check
- *(checks)* [**breaking**] add large-source-file check with warn/deny severity
- *(checks)* [**breaking**] add module-root-definitions check
- *(checks)* [**breaking**] add long-function-body check
- *(cli)* [**breaking**] migrate to subcommands and cargo supply-chain
- add supply chain check action and rewrite documentation
- [**breaking**] high-param-count check, immutable-growable detection, structural duplicate tool
- [**breaking**] add data flow analysis with taint tracking and reachability
- add pedant-mcp server for MCP-based capability queries
- [**breaking**] auto-discover and analyze build scripts for capability detection
- [**breaking**] add IR extraction, let-underscore-result check, and extract pedant-core library
- [**breaking**] add --diff flag to compare capability profiles

### Fixed

- match glob overrides against absolute paths and opt-in MCP semantic

### Other

- *(supply-chain)* gate on new-dependency to catch injected crates
- correct the README against what pedant actually does
- [**breaking**] split semantic.rs into submodules and fix audit findings
- separate linting and capability detection in README
- add attestation usage to README and capability detection guide
- add capability detection guide and update READMEs
- add generic-naming to README, examples, and fix CI glob
- rewrite README following org guidelines
- updated README and added example configs
- update install instructions to use crates.io
- pedant 0.1.0
