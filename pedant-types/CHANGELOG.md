# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.21.0](https://github.com/jostled-org/pedant/compare/pedant-types-v0.20.0...pedant-types-v0.21.0) - 2026-12-29

### Added

- *(snippet)* [**breaking**] support navigation and call graphs in 12 languages

### Fixed

- correct rust capability evidence and attribute macro callers

### Other

- name Jostled, LLC in copyright notices and ship both licenses

### Changed

- [**breaking**] Extend `Language` with C++, CUDA, HIP, Java and C# and `SymbolKind` with classes.
- Exclude network string literals from added and dropped capability kinds while preserving every finding in `CapabilityDiff`.

## [0.20.0](https://github.com/jostled-org/pedant/compare/pedant-types-v0.19.0...pedant-types-v0.20.0) - 2026-12-20

### Added

- [**breaking**] detect capabilities in kotlin and bound deeply nested sources

## [0.19.0](https://github.com/jostled-org/pedant/compare/pedant-types-v0.18.2...pedant-types-v0.19.0) - 2026-12-08

### Added

- [**breaking**] add JS, TS and Svelte style checks and a dynamic_code capability

### Fixed

- [**breaking**] confine file opens, judge gates per language, split enrichment

## [0.18.2](https://github.com/jostled-org/pedant/compare/pedant-types-v0.18.1...pedant-types-v0.18.2) - 2026-12-05

### Other

- *(deps)* update workspace dependencies

## [0.18.1](https://github.com/jostled-org/pedant/compare/pedant-types-v0.18.0...pedant-types-v0.18.1) - 2026-10-24

### Other

- add downloads and dependencies badges to the readmes

## [0.18.0](https://github.com/jostled-org/pedant/compare/pedant-types-v0.17.0...pedant-types-v0.18.0) - 2026-10-24

### Other

- *(deps)* [**breaking**] update workspace dependencies and raise MSRV to 1.98

## [0.17.0](https://github.com/jostled-org/pedant/compare/pedant-types-v0.16.0...pedant-types-v0.17.0) - 2026-08-30

### Added

- [**breaking**] implement code-intelligence-index-and-surfaces

## [0.16.0](https://github.com/jostled-org/pedant/compare/pedant-types-v0.15.1...pedant-types-v0.16.0) - 2026-08-23

### Added

- *(resolution)* [**breaking**] widen the shared report vocabulary for Go

## [0.15.1](https://github.com/jostled-org/pedant/compare/pedant-types-v0.15.0...pedant-types-v0.15.1) - 2026-08-18

### Added

- *(types)* add symbol-attributed capability analysis envelope

## [0.14.0](https://github.com/jostled-org/pedant/compare/pedant-types-v0.13.0...pedant-types-v0.14.0) - 2026-08-02

### Added

- [**breaking**] implement syntax-substrate-and-snippet-tool

## [0.13.0](https://github.com/jostled-org/pedant/compare/pedant-types-v0.12.0...pedant-types-v0.13.0) - 2026-07-15

### Other

- *(deps)* [**breaking**] update workspace dependencies and raise MSRV to 1.96

## [0.12.0](https://github.com/jostled-org/pedant/compare/pedant-types-v0.11.0...pedant-types-v0.12.0) - 2026-06-12

### Added

- [**breaking**] record skipped-file analysis errors in attestations
- *(supply-chain)* [**breaking**] surface rust-version in cargo attestations

## [0.11.0](https://github.com/jostled-org/pedant/compare/pedant-types-v0.10.1...pedant-types-v0.11.0) - 2026-04-25

### Fixed

- *(supply-chain)* [**breaking**] separate hashing from dependency analysis

## [0.10.1](https://github.com/jostled-org/pedant/compare/pedant-types-v0.10.0...pedant-types-v0.10.1) - 2026-04-20

### Other

- release

## [0.10.0](https://github.com/jostled-org/pedant/compare/pedant-types-v0.9.0...pedant-types-v0.10.0) - 2026-04-20

### Added

- [**breaking**] multi-language capability detection, semantic cache, and CLI stream fix

### Fixed

- bump pedant-types to 0.10.0 and register all crates with release-plz

## [0.9.0](https://github.com/jostled-org/pedant/compare/pedant-types-v0.8.0...pedant-types-v0.9.0) - 2026-03-25

### Added

- [**breaking**] add data flow analysis with taint tracking and reachability

## [0.8.0](https://github.com/jostled-org/pedant/compare/pedant-types-v0.7.0...pedant-types-v0.8.0) - 2026-03-23

### Other

- [**breaking**] audit fixes and single-crate MCP support

## [0.7.0](https://github.com/jostled-org/pedant/compare/pedant-types-v0.6.0...pedant-types-v0.7.0) - 2026-03-22

### Added

- [**breaking**] add gate rules engine for capability profile evaluation

## [0.6.0](https://github.com/jostled-org/pedant/compare/pedant-types-v0.5.0...pedant-types-v0.6.0) - 2026-03-21

### Added

- [**breaking**] auto-discover and analyze build scripts for capability detection

## [0.4.0](https://github.com/jostled-org/pedant/compare/pedant-types-v0.3.0...pedant-types-v0.4.0) - 2026-03-14

### Added

- [**breaking**] add --diff flag to compare capability profiles

## [0.3.0](https://github.com/jostled-org/pedant/compare/pedant-types-v0.2.1...pedant-types-v0.3.0) - 2026-03-13

### Other

- [**breaking**] audit remediation across pedant and pedant-types

## [0.2.1](https://github.com/jostled-org/pedant/compare/pedant-types-v0.2.0...pedant-types-v0.2.1) - 2026-03-08

### Other

- add capability detection guide and update READMEs

## [0.2.0](https://github.com/jostled-org/pedant/compare/pedant-types-v0.1.2...pedant-types-v0.2.0) - 2026-03-08

### Added

- *(pedant)* [**breaking**] add capability detection for unsafe, ffi, crypto, time, proc macros, and string literals

## [0.1.2](https://github.com/jostled-org/pedant/compare/pedant-types-v0.1.1...pedant-types-v0.1.2) - 2026-03-07

### Other

- *(pedant-types)* add README for crates.io

## [0.1.1](https://github.com/jostled-org/pedant/compare/pedant-types-v0.1.0...pedant-types-v0.1.1) - 2026-03-07

### Other

- release

## [0.1.0](https://github.com/jostled-org/pedant/releases/tag/pedant-types-v0.1.0) - 2026-03-07

### Other

- [**breaking**] restructure into cargo workspace with pedant-types crate
